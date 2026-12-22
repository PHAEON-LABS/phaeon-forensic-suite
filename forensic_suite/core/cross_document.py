"""Privacy-safe correlation across several PDF documents.

Two questions are answered for every pair of PDFs in one run:

* Origin: do the documents share a lineage (document identifiers), images
  or most of their visible text?
* Version disclosure: does one document hide a region under a black box
  while a related version shows readable text at the same place?

Text is compared only as keyed digests (HMAC-SHA256 with a random key per
run). Payloads contain document ids, page numbers, counts, bounded
similarity values and reason codes; never text, identifiers or digests.
Raw text is only written by the explicit export function.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import unicodedata
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from forensic_suite.utils.files import ensure_dir, safe_name

CROSS_DOCUMENT_SCHEMA = "cross_document_correlation_v1"
CROSS_DOCUMENT_RESULT_NAME = "cross_document.json"
MAX_CROSS_DOCUMENTS = 32
MAX_REPORTED_PAIRS = 64
MAX_REPORTED_PAGES = 32
PAGE_SIZE_TOLERANCE = 2.0
LINE_TOLERANCE = 2.0
PAGE_MATCH_MIN_CONTAINMENT = 0.5
PAGE_MATCH_MIN_SHARED = 2
DOCUMENT_TEXT_OVERLAP_THRESHOLD = 0.5
DOCUMENT_TEXT_MIN_SHARED = 3
REGION_MIN_FRAGMENT_COVERAGE = 0.5
VISIBLE_MATCH_MIN_OVERLAP = 0.5

ORIGIN_SAME_LINEAGE = "same_lineage"
ORIGIN_LIKELY_RELATED = "likely_related"
ORIGIN_UNRELATED = "unrelated"
ORIGIN_STATES = (ORIGIN_SAME_LINEAGE, ORIGIN_LIKELY_RELATED, ORIGIN_UNRELATED)

EVIDENCE_SHARED_IDENTIFIER = "shared_document_identifier"
EVIDENCE_SHARED_IMAGE = "shared_image_stream"
EVIDENCE_TEXT_OVERLAP = "text_overlap_high"
EVIDENCE_SAME_PRODUCER = "same_producer"
ORIGIN_EVIDENCE = (
    EVIDENCE_SHARED_IDENTIFIER,
    EVIDENCE_SHARED_IMAGE,
    EVIDENCE_TEXT_OVERLAP,
    EVIDENCE_SAME_PRODUCER,
)

STATUS_SINGLE = "single_document"
STATUS_NO_RELATED = "no_related_documents"
STATUS_RELATED = "related_no_disclosure"
STATUS_DISCLOSURE = "disclosure_detected"
STATUS_FAILED = "analysis_failed"
SUMMARY_STATUSES = (
    STATUS_SINGLE,
    STATUS_NO_RELATED,
    STATUS_RELATED,
    STATUS_DISCLOSURE,
    STATUS_FAILED,
)

DOCUMENT_ANALYZED = "analyzed"
DOCUMENT_UNSUPPORTED = "unsupported"
DOCUMENT_SKIPPED = "skipped"
DOCUMENT_STATUSES = (DOCUMENT_ANALYZED, DOCUMENT_UNSUPPORTED, DOCUMENT_SKIPPED)

NOTICE = (
    "Cross-document correlation compares keyed digests of visible text, "
    "document identifiers and image streams. It reports document ids, "
    "pages, counts and reason codes only. A disclosure means a related "
    "version shows readable text where another version has a black box; "
    "it does not prove which version is authoritative."
)
EXPORT_CAUTION = (
    "CAUTION: this export contains text that one document version hides "
    "under a black box and another version shows. Handle it as sensitive."
)

_WORD = re.compile(r"\w+", re.UNICODE)


class _Keyer:
    def __init__(self) -> None:
        self._key = secrets.token_bytes(32)

    def digest(self, value: str) -> str:
        return hmac.new(
            self._key,
            value.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:32]


def _normalize(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def _tokens(text: str) -> list[str]:
    return _WORD.findall(_normalize(text))


def _area(box: Sequence[float]) -> float:
    return max(0.0, box[2] - box[0]) * max(0.0, box[3] - box[1])


def _intersection(a: Sequence[float], b: Sequence[float]) -> float:
    return _area(
        (max(a[0], b[0]), max(a[1], b[1]), min(a[2], b[2]), min(a[3], b[3]))
    )


def _coverage(inner: Sequence[float], outer: Sequence[float]) -> float:
    area = _area(inner)
    return _intersection(inner, outer) / area if area > 0 else 0.0


def _lines(fragments: Iterable[Mapping[str, Any]]) -> list[str]:
    """Group fragments into visual lines (by vertical centre, then x)."""

    rows: list[tuple[float, list[Mapping[str, Any]]]] = []

    for fragment in sorted(
        fragments,
        key=lambda item: (-(item["bbox"][1] + item["bbox"][3]) / 2, item["bbox"][0]),
    ):
        centre = (fragment["bbox"][1] + fragment["bbox"][3]) / 2

        for row_centre, members in rows:
            if abs(row_centre - centre) <= LINE_TOLERANCE:
                members.append(fragment)
                break
        else:
            rows.append((centre, [fragment]))

    return [
        " ".join(
            str(item["text"])
            for item in sorted(members, key=lambda item: item["bbox"][0])
        )
        for _, members in rows
    ]


def _shingles(lines: Iterable[str], keyer: _Keyer) -> set[str]:
    values: set[str] = set()

    for line in lines:
        tokens = _tokens(line)

        if not tokens:
            continue

        if len(tokens) < 3:
            values.add(keyer.digest(" ".join(tokens)))
            continue

        for index in range(len(tokens) - 2):
            values.add(keyer.digest(" ".join(tokens[index:index + 3])))

    return values


def _page_profile(
    page: Mapping[str, Any],
    keyer: _Keyer,
    keep_text: bool,
) -> dict[str, Any]:
    visible = []
    covered = []

    for fragment in page.get("fragments", []):
        normalized = _normalize(str(fragment.get("text", "")))

        if not normalized:
            continue

        entry = {
            "bbox": tuple(float(value) for value in fragment["bbox"]),
            "order": int(fragment.get("order", 0)),
            "characters": int(fragment.get("characters", len(normalized))),
            "digest": keyer.digest(normalized),
        }

        if keep_text:
            entry["text"] = str(fragment.get("text", ""))

        (covered if fragment.get("covered") else visible).append(entry)

    line_source = [
        {"bbox": fragment["bbox"], "text": fragment.get("text", "")}
        for fragment in page.get("fragments", [])
        if not fragment.get("covered")
    ]

    return {
        "page_number": int(page.get("page_number", 0)),
        "page_size": tuple(float(value) for value in page.get("page_size", (0, 0))),
        "analysis_skipped": bool(page.get("analysis_skipped")),
        "visible": visible,
        "covered": covered,
        "overlays": [
            tuple(float(value) for value in box)
            for box in page.get("overlays", [])
        ],
        "shingles": _shingles(_lines(line_source), keyer),
    }


def build_document_profile(
    layers: Mapping[str, Any],
    keyer: _Keyer,
    *,
    keep_text: bool = False,
) -> dict[str, Any]:
    identifiers = layers.get("identifiers") or {}
    raw_ids = [identifiers.get("trailer_id"), *identifiers.get("xmp_ids", [])]
    pages = [
        _page_profile(page, keyer, keep_text)
        for page in layers.get("pages", [])
    ]
    shingles: set[str] = set()

    for page in pages:
        shingles |= page["shingles"]

    producer = identifiers.get("producer")

    return {
        "sha256": str(layers.get("source_sha256", "")),
        "page_count": int(layers.get("page_count", len(pages))),
        "pages": pages,
        "shingles": shingles,
        "identifiers": {
            keyer.digest("id:" + _normalize(str(value)).strip("<>{}[]() ").removeprefix("uuid:").removeprefix("xmp.did:"))
            for value in raw_ids
            if value
        },
        "images": {
            keyer.digest("img:" + str(value))
            for value in layers.get("image_digests", [])
        },
        "producer": keyer.digest("producer:" + str(producer)) if producer else None,
    }


def _origin(a: Mapping[str, Any], b: Mapping[str, Any]) -> tuple[str, list[str], float]:
    evidence = []

    if a["identifiers"] & b["identifiers"]:
        evidence.append(EVIDENCE_SHARED_IDENTIFIER)

    if a["images"] & b["images"]:
        evidence.append(EVIDENCE_SHARED_IMAGE)

    shared = len(a["shingles"] & b["shingles"])
    smaller = min(len(a["shingles"]), len(b["shingles"]))
    overlap = shared / smaller if smaller else 0.0

    if shared >= DOCUMENT_TEXT_MIN_SHARED and overlap >= DOCUMENT_TEXT_OVERLAP_THRESHOLD:
        evidence.append(EVIDENCE_TEXT_OVERLAP)

    if a["producer"] and a["producer"] == b["producer"]:
        evidence.append(EVIDENCE_SAME_PRODUCER)

    if EVIDENCE_SHARED_IDENTIFIER in evidence:
        state = ORIGIN_SAME_LINEAGE
    elif EVIDENCE_TEXT_OVERLAP in evidence or EVIDENCE_SHARED_IMAGE in evidence:
        state = ORIGIN_LIKELY_RELATED
    else:
        state = ORIGIN_UNRELATED

    return state, evidence, round(overlap, 4)


def _same_size(a: Sequence[float], b: Sequence[float]) -> bool:
    return (
        abs(a[0] - b[0]) <= PAGE_SIZE_TOLERANCE
        and abs(a[1] - b[1]) <= PAGE_SIZE_TOLERANCE
    )


def _match_page(
    page: Mapping[str, Any],
    other: Mapping[str, Any],
    origin_state: str,
) -> tuple[Mapping[str, Any] | None, str | None]:
    best = None
    best_score = 0.0

    for candidate in other["pages"]:
        if candidate["analysis_skipped"] or not _same_size(
            page["page_size"], candidate["page_size"]
        ):
            continue

        shared = len(page["shingles"] & candidate["shingles"])

        if not page["shingles"] or shared < PAGE_MATCH_MIN_SHARED:
            continue

        score = shared / len(page["shingles"])

        if score > best_score or (
            score == best_score
            and best is not None
            and candidate["page_number"] == page["page_number"]
        ):
            best, best_score = candidate, score

    if best is not None and best_score >= PAGE_MATCH_MIN_CONTAINMENT:
        return best, "text"

    if origin_state == ORIGIN_SAME_LINEAGE:
        for candidate in other["pages"]:
            if (
                candidate["page_number"] == page["page_number"]
                and not candidate["analysis_skipped"]
                and _same_size(page["page_size"], candidate["page_size"])
            ):
                return candidate, "lineage_page_index"

    return None, None


def _disclosures(
    source: Mapping[str, Any],
    other: Mapping[str, Any],
    origin_state: str,
) -> tuple[int, list[dict[str, Any]]]:
    matched_pages = 0
    findings = []

    for page in source["pages"]:
        # Only pages with a black box can disclose anything; skipping the
        # rest keeps the page matching bounded for long documents.
        if page["analysis_skipped"] or not page["overlays"]:
            continue

        counterpart, basis = _match_page(page, other, origin_state)

        if counterpart is None:
            continue

        matched_pages += 1

        for overlay_index, overlay in enumerate(page["overlays"], start=1):
            disclosed = []

            for fragment in counterpart["visible"]:
                if _coverage(fragment["bbox"], overlay) < REGION_MIN_FRAGMENT_COVERAGE:
                    continue

                shown_in_source = any(
                    visible["digest"] == fragment["digest"]
                    and _coverage(fragment["bbox"], visible["bbox"]) >= VISIBLE_MATCH_MIN_OVERLAP
                    for visible in page["visible"]
                )

                if not shown_in_source:
                    disclosed.append(fragment)

            if not disclosed:
                continue

            also_covered = any(
                covered["digest"] == fragment["digest"]
                for covered in page["covered"]
                for fragment in disclosed
            )
            finding = {
                "page_number": page["page_number"],
                "other_page_number": counterpart["page_number"],
                "overlay_id": overlay_index,
                "page_match_basis": basis,
                "fragment_count": len(disclosed),
                "character_count": sum(item["characters"] for item in disclosed),
                "also_recoverable_in_source": also_covered,
                "_fragments": sorted(disclosed, key=lambda item: (-item["bbox"][3], item["bbox"][0])),
                "_overlay_bbox": overlay,
            }
            findings.append(finding)

    return matched_pages, findings


def _empty_payload(documents: list[dict[str, Any]], status: str) -> dict[str, Any]:
    return {
        "schema": CROSS_DOCUMENT_SCHEMA,
        "status": status,
        "document_count": len(documents),
        "analyzed_document_count": sum(
            item["status"] == DOCUMENT_ANALYZED for item in documents
        ),
        "compared_pair_count": 0,
        "related_pair_count": 0,
        "disclosure_pair_count": 0,
        "disclosed_region_count": 0,
        "disclosed_character_count": 0,
        "documents": documents,
        "origin_groups": [],
        "pairs": [],
        "pairs_truncated": False,
        "notice": NOTICE,
    }


def _document_entry(index: int, path: Path) -> dict[str, Any]:
    return {
        "id": f"doc-{index}",
        "document_name": safe_name(path.name),
        "sha256_prefix": "",
        "page_count": 0,
        "status": DOCUMENT_SKIPPED,
        "reason_code": "",
    }


def _collect(
    source_paths: Sequence[Path],
    *,
    keep_text: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any] | None]]:
    from forensic_suite.engines.pdf_structure import extract_pdf_text_layers

    keyer = _Keyer()
    unique = sorted(
        {Path(path).expanduser().resolve() for path in source_paths},
        key=lambda item: str(item),
    )
    documents = []
    profiles: list[dict[str, Any] | None] = []

    for index, path in enumerate(unique, start=1):
        entry = _document_entry(index, path)
        documents.append(entry)

        if len(unique) < 2:
            profiles.append(None)
            continue

        if index > MAX_CROSS_DOCUMENTS:
            entry["reason_code"] = "document_limit"
            profiles.append(None)
            continue

        try:
            layers = extract_pdf_text_layers(path)
        except Exception:
            entry["status"] = DOCUMENT_UNSUPPORTED
            entry["reason_code"] = "unreadable_or_unsupported"
            profiles.append(None)
            continue

        profile = build_document_profile(layers, keyer, keep_text=keep_text)
        entry["status"] = DOCUMENT_ANALYZED
        entry["sha256_prefix"] = profile["sha256"][:16]
        entry["page_count"] = profile["page_count"]
        profiles.append(profile)

    return documents, profiles


def _analyze(
    source_paths: Sequence[Path],
    *,
    keep_text: bool,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    documents, profiles = _collect(source_paths, keep_text=keep_text)
    analyzed = [
        index for index, profile in enumerate(profiles) if profile is not None
    ]

    if len(analyzed) < 2:
        return _empty_payload(documents, STATUS_SINGLE), []

    payload = _empty_payload(documents, STATUS_NO_RELATED)
    pairs = []
    raw_findings = []
    parent = {index: index for index in analyzed}

    def root(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    for position, first in enumerate(analyzed):
        for second in analyzed[position + 1:]:
            a, b = profiles[first], profiles[second]
            state, evidence, overlap = _origin(a, b)
            payload["compared_pair_count"] += 1

            if state == ORIGIN_UNRELATED:
                continue

            payload["related_pair_count"] += 1
            parent[root(second)] = root(first)

            for source_index, other_index in ((first, second), (second, first)):
                matched, findings = _disclosures(
                    profiles[source_index], profiles[other_index], state
                )
                pages = sorted({item["page_number"] for item in findings})
                pair = {
                    "source_id": documents[source_index]["id"],
                    "other_id": documents[other_index]["id"],
                    "origin_state": state,
                    "origin_evidence": evidence,
                    "text_overlap": overlap,
                    "matched_page_count": matched,
                    "disclosed_region_count": len(findings),
                    "disclosed_fragment_count": sum(item["fragment_count"] for item in findings),
                    "disclosed_character_count": sum(item["character_count"] for item in findings),
                    "disclosed_pages": pages[:MAX_REPORTED_PAGES],
                    "also_recoverable_region_count": sum(
                        bool(item["also_recoverable_in_source"]) for item in findings
                    ),
                }

                if findings:
                    payload["disclosure_pair_count"] += 1
                    payload["disclosed_region_count"] += len(findings)
                    payload["disclosed_character_count"] += pair["disclosed_character_count"]

                    for item in findings:
                        raw_findings.append(
                            {
                                "source": documents[source_index],
                                "other": documents[other_index],
                                **item,
                            }
                        )

                if findings or source_index == first:
                    pairs.append(pair)

    groups: dict[int, list[str]] = {}

    for index in analyzed:
        groups.setdefault(root(index), []).append(documents[index]["id"])

    payload["origin_groups"] = [
        {"group_id": f"group-{number}", "document_ids": members}
        for number, members in enumerate(
            (members for members in groups.values() if len(members) > 1),
            start=1,
        )
    ]
    pairs.sort(key=lambda item: (-item["disclosed_region_count"], item["source_id"], item["other_id"]))
    payload["pairs"] = pairs[:MAX_REPORTED_PAIRS]
    payload["pairs_truncated"] = len(pairs) > MAX_REPORTED_PAIRS

    if payload["disclosed_region_count"]:
        payload["status"] = STATUS_DISCLOSURE
    elif payload["related_pair_count"]:
        payload["status"] = STATUS_RELATED

    return payload, raw_findings


def analyze_cross_document_set(source_paths: Sequence[Path]) -> dict[str, Any]:
    """Privacy-safe correlation payload for the given PDF paths."""

    try:
        payload, _ = _analyze(source_paths, keep_text=False)
    except Exception:
        documents = [
            _document_entry(index, Path(path))
            for index, path in enumerate(sorted(map(str, source_paths)), start=1)
        ]
        return _empty_payload(documents, STATUS_FAILED)

    return payload


def cross_document_disclosure_texts(source_paths: Sequence[Path]) -> list[dict[str, Any]]:
    """Readable disclosures for the Klartext mode (never for payloads)."""

    unique = sorted(
        {Path(path).expanduser().resolve() for path in source_paths},
        key=lambda item: str(item),
    )
    by_id = {f"doc-{index}": str(path) for index, path in enumerate(unique, start=1)}
    _, findings = _analyze(unique, keep_text=True)

    return [
        {
            "source_path": by_id.get(item["source"]["id"], ""),
            "page_number": item["page_number"],
            "other_document_name": item["other"]["document_name"],
            "other_page_number": item["other_page_number"],
            "also_recoverable_in_source": bool(item["also_recoverable_in_source"]),
            "lines": [str(fragment.get("text", "")) for fragment in item["_fragments"]],
        }
        for item in findings
    ]


def pdf_source_paths(documents: Iterable[Any]) -> tuple[Path, ...]:
    paths = set()

    for document in documents:
        metadata = getattr(document, "metadata", {})

        if (
            isinstance(metadata, Mapping)
            and metadata.get("source_kind") == "pdf"
            and metadata.get("source_path")
        ):
            paths.add(Path(str(metadata["source_path"])))

    return tuple(sorted(paths, key=str))


def _bounded_int(value: Any, limit: int = 1_000_000_000) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0

    return min(max(number, 0), limit)


def _choice(value: Any, choices: Sequence[str], default: str) -> str:
    return value if value in choices else default


def _doc_id(value: Any) -> str:
    text = str(value)
    return text if re.fullmatch(r"doc-\d{1,3}", text) else ""


def sanitized_cross_document_payload(value: Any) -> dict[str, Any] | None:
    """Rebuild a payload from untrusted data, keeping only safe fields."""

    if not isinstance(value, Mapping) or value.get("schema") != CROSS_DOCUMENT_SCHEMA:
        return None

    documents = []

    for item in list(value.get("documents") or [])[:MAX_CROSS_DOCUMENTS * 2]:
        if not isinstance(item, Mapping) or not _doc_id(item.get("id")):
            continue

        prefix = str(item.get("sha256_prefix", ""))
        documents.append(
            {
                "id": _doc_id(item.get("id")),
                "document_name": safe_name(str(item.get("document_name", "")))[:160],
                "sha256_prefix": prefix if re.fullmatch(r"[0-9a-f]{0,16}", prefix) else "",
                "page_count": _bounded_int(item.get("page_count"), 100_000),
                "status": _choice(item.get("status"), DOCUMENT_STATUSES, DOCUMENT_SKIPPED),
                "reason_code": _choice(
                    item.get("reason_code"),
                    ("", "document_limit", "unreadable_or_unsupported"),
                    "",
                ),
            }
        )

    pairs = []

    for item in list(value.get("pairs") or [])[:MAX_REPORTED_PAIRS]:
        if not isinstance(item, Mapping):
            continue

        source_id, other_id = _doc_id(item.get("source_id")), _doc_id(item.get("other_id"))

        if not source_id or not other_id:
            continue

        try:
            overlap = round(min(max(float(item.get("text_overlap", 0.0)), 0.0), 1.0), 4)
        except (TypeError, ValueError):
            overlap = 0.0

        pairs.append(
            {
                "source_id": source_id,
                "other_id": other_id,
                "origin_state": _choice(item.get("origin_state"), ORIGIN_STATES, ORIGIN_UNRELATED),
                "origin_evidence": [
                    code for code in list(item.get("origin_evidence") or [])[:8]
                    if code in ORIGIN_EVIDENCE
                ],
                "text_overlap": overlap,
                "matched_page_count": _bounded_int(item.get("matched_page_count")),
                "disclosed_region_count": _bounded_int(item.get("disclosed_region_count")),
                "disclosed_fragment_count": _bounded_int(item.get("disclosed_fragment_count")),
                "disclosed_character_count": _bounded_int(item.get("disclosed_character_count")),
                "disclosed_pages": [
                    _bounded_int(page, 100_000)
                    for page in list(item.get("disclosed_pages") or [])[:MAX_REPORTED_PAGES]
                    if _bounded_int(page, 100_000)
                ],
                "also_recoverable_region_count": _bounded_int(item.get("also_recoverable_region_count")),
            }
        )

    groups = []

    for number, item in enumerate(list(value.get("origin_groups") or [])[:MAX_CROSS_DOCUMENTS], start=1):
        if not isinstance(item, Mapping):
            continue

        members = [
            _doc_id(member) for member in list(item.get("document_ids") or [])[:MAX_CROSS_DOCUMENTS]
            if _doc_id(member)
        ]

        if len(members) > 1:
            groups.append({"group_id": f"group-{number}", "document_ids": members})

    payload = {
        "schema": CROSS_DOCUMENT_SCHEMA,
        "status": _choice(value.get("status"), SUMMARY_STATUSES, STATUS_FAILED),
        "documents": documents,
        "origin_groups": groups,
        "pairs": pairs,
        "pairs_truncated": bool(value.get("pairs_truncated")),
        "notice": NOTICE,
    }

    for key in (
        "document_count",
        "analyzed_document_count",
        "compared_pair_count",
        "related_pair_count",
        "disclosure_pair_count",
        "disclosed_region_count",
        "disclosed_character_count",
    ):
        payload[key] = _bounded_int(value.get(key))

    return payload


STATUS_LABELS_DE = {
    STATUS_SINGLE: "weniger als zwei auswertbare PDFs",
    STATUS_NO_RELATED: "keine zusammengehörigen Dokumente",
    STATUS_RELATED: "zusammengehörige Dokumente, keine Offenlegung",
    STATUS_DISCLOSURE: "Offenlegung durch andere Fassung",
    STATUS_FAILED: "Abgleich fehlgeschlagen",
}
ORIGIN_LABELS_DE = {
    ORIGIN_SAME_LINEAGE: "gleiche Herkunft",
    ORIGIN_LIKELY_RELATED: "wahrscheinlich verwandt",
    ORIGIN_UNRELATED: "nicht verwandt",
}


def format_cross_document_summary(payload: Mapping[str, Any] | None) -> str:
    if not isinstance(payload, Mapping):
        return ""

    lines = [
        "Dokumentübergreifender Abgleich: "
        + STATUS_LABELS_DE.get(str(payload.get("status")), str(payload.get("status"))),
        (
            f"PDFs {payload.get('analyzed_document_count', 0)}/"
            f"{payload.get('document_count', 0)} | Paare {payload.get('compared_pair_count', 0)}"
            f" | verwandt {payload.get('related_pair_count', 0)}"
            f" | offengelegte Bereiche {payload.get('disclosed_region_count', 0)}"
            f" ({payload.get('disclosed_character_count', 0)} Zeichen)"
        ),
    ]
    names = {
        item.get("id"): item.get("document_name", "")
        for item in payload.get("documents", [])
        if isinstance(item, Mapping)
    }

    for pair in payload.get("pairs", []):
        if not isinstance(pair, Mapping) or not pair.get("disclosed_region_count"):
            continue

        pages = ", ".join(str(page) for page in pair.get("disclosed_pages", []))
        lines.append(
            f"- {names.get(pair.get('source_id'), pair.get('source_id'))}: "
            f"{pair.get('disclosed_region_count')} geschwärzte Bereiche auf Seite {pages} "
            f"sind in {names.get(pair.get('other_id'), pair.get('other_id'))} lesbar "
            f"({ORIGIN_LABELS_DE.get(str(pair.get('origin_state')), '')})."
        )

    return "\n".join(lines)


def write_cross_document_result(payload: Mapping[str, Any], target: Path) -> Path:
    safe = sanitized_cross_document_payload(payload) or {}
    ensure_dir(target.parent)
    temporary = target.with_suffix(target.suffix + ".tmp")

    try:
        temporary.write_text(
            json.dumps(safe, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)

    return target


def load_cross_document_result(target: Path) -> dict[str, Any] | None:
    try:
        return sanitized_cross_document_payload(
            json.loads(target.read_text(encoding="utf-8"))
        )
    except Exception:
        return None


def write_cross_document_disclosures(
    source_paths: Sequence[Path],
    target_path: Path,
) -> Path:
    """Explicit opt-in export: write the text a related version discloses."""

    payload, findings = _analyze(source_paths, keep_text=True)
    target = target_path.expanduser().resolve()
    lines = [
        "Forensic Suite cross-document disclosure export",
        EXPORT_CAUTION,
        NOTICE,
        "",
        f"Status: {payload['status']}",
        f"Documents: {payload['document_count']}",
        f"Disclosed regions: {payload['disclosed_region_count']}",
        "",
    ]

    for number, item in enumerate(findings, start=1):
        box = ", ".join(f"{value:.1f}" for value in item["_overlay_bbox"])
        lines.extend(
            [
                f"Region {number}:",
                f"  redacted_in: {item['source']['document_name']} "
                f"(sha256 {item['source']['sha256_prefix']}), page {item['page_number']}, box [{box}]",
                f"  readable_in: {item['other']['document_name']} "
                f"(sha256 {item['other']['sha256_prefix']}), page {item['other_page_number']}",
                f"  also_recoverable_in_redacted_version: {'yes' if item['also_recoverable_in_source'] else 'no'}",
            ]
        )
        lines.extend(
            f"  text_{index}: {fragment.get('text', '')}"
            for index, fragment in enumerate(item["_fragments"], start=1)
        )
        lines.append("")

    if not findings:
        lines.append("No disclosed regions were found.")

    ensure_dir(target.parent)
    temporary = target.with_suffix(target.suffix + ".tmp")

    try:
        temporary.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)

    return target
