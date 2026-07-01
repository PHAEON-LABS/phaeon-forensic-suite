from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence


SCHEMA_VERSION = 1


class AnalysisVerdict(str, Enum):
    SECURE = "secure"
    SUSPICIOUS = "suspicious"
    UNSAFE = "unsafe"
    INCONCLUSIVE = "inconclusive"
    ERROR = "error"

    @property
    def label_de(self) -> str:
        return {
            self.SECURE: "Keine auffälligen Restspuren",
            self.SUSPICIOUS: "Mögliche Restspuren",
            self.UNSAFE: "Unsichere Schwärzung",
            self.INCONCLUSIVE: "Nicht ausreichend beurteilbar",
            self.ERROR: "Analysefehler",
        }[self]


class FindingSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            self.INFO: 0,
            self.LOW: 1,
            self.MEDIUM: 2,
            self.HIGH: 3,
            self.CRITICAL: 4,
        }[self]


class EvidenceLevel(str, Enum):
    INCONCLUSIVE = "inconclusive"
    POSSIBLE = "possible"
    PROBABLE = "probable"
    CONFIRMED = "confirmed"

    @property
    def rank(self) -> int:
        return {
            self.INCONCLUSIVE: 0,
            self.POSSIBLE: 1,
            self.PROBABLE: 2,
            self.CONFIRMED: 3,
        }[self]


@dataclass(frozen=True)
class Finding:
    code: str
    title: str
    message: str
    severity: FindingSeverity
    evidence: EvidenceLevel
    source: str
    confidence: float | None = None
    region: tuple[int, int, int, int] | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.code.strip():
            raise ValueError("Finding.code darf nicht leer sein.")

        if not self.title.strip():
            raise ValueError("Finding.title darf nicht leer sein.")

        if not self.message.strip():
            raise ValueError("Finding.message darf nicht leer sein.")

        if not self.source.strip():
            raise ValueError("Finding.source darf nicht leer sein.")

        if self.confidence is not None:
            if not 0.0 <= self.confidence <= 1.0:
                raise ValueError(
                    "Finding.confidence muss zwischen 0 und 1 liegen."
                )

        if self.region is not None:
            if len(self.region) != 4:
                raise ValueError(
                    "Finding.region muss aus x, y, Breite und Höhe bestehen."
                )

            x, y, width, height = self.region

            if x < 0 or y < 0 or width <= 0 or height <= 0:
                raise ValueError(
                    "Finding.region enthält ungültige Koordinaten."
                )

        metadata = dict(self.metadata)
        _ensure_jsonable(metadata, "Finding.metadata")
        object.__setattr__(self, "metadata", metadata)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "code": self.code,
            "title": self.title,
            "message": self.message,
            "severity": self.severity.value,
            "evidence": self.evidence.value,
            "source": self.source,
            "metadata": dict(self.metadata),
        }

        if self.confidence is not None:
            payload["confidence"] = self.confidence

        if self.region is not None:
            payload["region"] = list(self.region)

        return payload

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> Finding:
        region_value = payload.get("region")
        region = (
            tuple(int(value) for value in region_value)
            if region_value is not None
            else None
        )

        return cls(
            code=str(payload["code"]),
            title=str(payload["title"]),
            message=str(payload["message"]),
            severity=FindingSeverity(payload["severity"]),
            evidence=EvidenceLevel(payload["evidence"]),
            source=str(payload["source"]),
            confidence=(
                float(payload["confidence"])
                if payload.get("confidence") is not None
                else None
            ),
            region=region,
            metadata=dict(payload.get("metadata", {})),
        )


@dataclass(frozen=True)
class PageAnalysisResult:
    page_number: int
    findings: tuple[Finding, ...] = ()
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    source_kind: str = "unknown"
    image_size: tuple[int, int] | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.page_number < 1:
            raise ValueError(
                "PageAnalysisResult.page_number muss mindestens 1 sein."
            )

        findings = tuple(self.findings)
        errors = tuple(str(value) for value in self.errors)
        warnings = tuple(str(value) for value in self.warnings)
        metadata = dict(self.metadata)

        if self.image_size is not None:
            width, height = self.image_size

            if width <= 0 or height <= 0:
                raise ValueError(
                    "PageAnalysisResult.image_size ist ungültig."
                )

        _ensure_jsonable(metadata, "PageAnalysisResult.metadata")

        object.__setattr__(self, "findings", findings)
        object.__setattr__(self, "errors", errors)
        object.__setattr__(self, "warnings", warnings)
        object.__setattr__(self, "metadata", metadata)

    @property
    def verdict(self) -> AnalysisVerdict:
        return derive_verdict(
            findings=self.findings,
            has_errors=bool(self.errors),
        )

    @property
    def highest_severity(self) -> FindingSeverity:
        if not self.findings:
            return FindingSeverity.INFO

        return max(
            (
                finding.severity
                for finding in self.findings
            ),
            key=lambda severity: severity.rank,
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "page_number": self.page_number,
            "verdict": self.verdict.value,
            "verdict_label_de": self.verdict.label_de,
            "findings": [
                finding.to_dict()
                for finding in self.findings
            ],
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "source_kind": self.source_kind,
            "metadata": dict(self.metadata),
        }

        if self.image_size is not None:
            payload["image_size"] = list(self.image_size)

        return payload

    @classmethod
    def from_dict(
        cls,
        payload: Mapping[str, Any],
    ) -> PageAnalysisResult:
        image_size_value = payload.get("image_size")
        image_size = (
            tuple(int(value) for value in image_size_value)
            if image_size_value is not None
            else None
        )

        page = cls(
            page_number=int(payload["page_number"]),
            findings=tuple(
                Finding.from_dict(item)
                for item in payload.get("findings", [])
            ),
            errors=tuple(payload.get("errors", [])),
            warnings=tuple(payload.get("warnings", [])),
            source_kind=str(
                payload.get("source_kind", "unknown")
            ),
            image_size=image_size,
            metadata=dict(payload.get("metadata", {})),
        )

        stored_verdict = payload.get("verdict")

        if (
            stored_verdict is not None
            and page.verdict.value != stored_verdict
        ):
            raise ValueError(
                "Gespeichertes Seitenurteil passt nicht "
                "zu den enthaltenen Befunden."
            )

        return page


@dataclass(frozen=True)
class CrossPageFinding:
    code: str
    title: str
    message: str
    pages: tuple[int, ...]
    severity: FindingSeverity
    evidence: EvidenceLevel
    source: str = "cross_page"
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.code.strip():
            raise ValueError(
                "CrossPageFinding.code darf nicht leer sein."
            )

        pages = tuple(sorted(set(int(value) for value in self.pages)))

        if not pages or pages[0] < 1:
            raise ValueError(
                "CrossPageFinding.pages enthält ungültige Seiten."
            )

        metadata = dict(self.metadata)
        _ensure_jsonable(metadata, "CrossPageFinding.metadata")

        object.__setattr__(self, "pages", pages)
        object.__setattr__(self, "metadata", metadata)

    def as_finding(self) -> Finding:
        return Finding(
            code=self.code,
            title=self.title,
            message=self.message,
            severity=self.severity,
            evidence=self.evidence,
            source=self.source,
            metadata={
                **dict(self.metadata),
                "pages": list(self.pages),
            },
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "title": self.title,
            "message": self.message,
            "pages": list(self.pages),
            "severity": self.severity.value,
            "evidence": self.evidence.value,
            "source": self.source,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(
        cls,
        payload: Mapping[str, Any],
    ) -> CrossPageFinding:
        return cls(
            code=str(payload["code"]),
            title=str(payload["title"]),
            message=str(payload["message"]),
            pages=tuple(int(value) for value in payload["pages"]),
            severity=FindingSeverity(payload["severity"]),
            evidence=EvidenceLevel(payload["evidence"]),
            source=str(payload.get("source", "cross_page")),
            metadata=dict(payload.get("metadata", {})),
        )


@dataclass(frozen=True)
class DocumentAnalysisResult:
    source_name: str
    pages: tuple[PageAnalysisResult, ...]
    expected_pages: int | None = None
    cross_page_findings: tuple[CrossPageFinding, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.source_name.strip():
            raise ValueError(
                "DocumentAnalysisResult.source_name darf nicht leer sein."
            )

        pages = tuple(
            sorted(
                self.pages,
                key=lambda page: page.page_number,
            )
        )
        page_numbers = [
            page.page_number
            for page in pages
        ]

        if len(page_numbers) != len(set(page_numbers)):
            raise ValueError(
                "Seitennummern dürfen nicht doppelt vorkommen."
            )

        if self.expected_pages is not None:
            if self.expected_pages < 1:
                raise ValueError(
                    "expected_pages muss mindestens 1 sein."
                )

            if pages and page_numbers[-1] > self.expected_pages:
                raise ValueError(
                    "Eine analysierte Seite liegt außerhalb "
                    "der erwarteten Seitenzahl."
                )

        cross_page_findings = tuple(
            self.cross_page_findings
        )
        metadata = dict(self.metadata)
        _ensure_jsonable(metadata, "DocumentAnalysisResult.metadata")

        object.__setattr__(self, "pages", pages)
        object.__setattr__(
            self,
            "cross_page_findings",
            cross_page_findings,
        )
        object.__setattr__(self, "metadata", metadata)

    @property
    def analyzed_pages(self) -> int:
        return len(self.pages)

    @property
    def total_pages(self) -> int:
        if self.expected_pages is not None:
            return self.expected_pages

        if not self.pages:
            return 0

        return max(
            page.page_number
            for page in self.pages
        )

    @property
    def missing_pages(self) -> tuple[int, ...]:
        if self.expected_pages is None:
            return ()

        present = {
            page.page_number
            for page in self.pages
        }

        return tuple(
            page_number
            for page_number in range(
                1,
                self.expected_pages + 1,
            )
            if page_number not in present
        )

    @property
    def verdict(self) -> AnalysisVerdict:
        page_verdicts = [
            page.verdict
            for page in self.pages
        ]

        cross_verdict = derive_verdict(
            findings=tuple(
                finding.as_finding()
                for finding in self.cross_page_findings
            ),
            has_errors=False,
        )

        verdicts = [*page_verdicts, cross_verdict]

        if AnalysisVerdict.UNSAFE in verdicts:
            return AnalysisVerdict.UNSAFE

        if AnalysisVerdict.SUSPICIOUS in verdicts:
            return AnalysisVerdict.SUSPICIOUS

        if self.missing_pages:
            return AnalysisVerdict.INCONCLUSIVE

        if (
            AnalysisVerdict.ERROR in verdicts
            or AnalysisVerdict.INCONCLUSIVE in verdicts
        ):
            return AnalysisVerdict.INCONCLUSIVE

        if not self.pages:
            return AnalysisVerdict.INCONCLUSIVE

        return AnalysisVerdict.SECURE

    @property
    def page_counts(self) -> dict[str, int]:
        counts = {
            verdict.value: 0
            for verdict in AnalysisVerdict
        }

        for page in self.pages:
            counts[page.verdict.value] += 1

        return counts

    @property
    def critical_pages(self) -> tuple[int, ...]:
        priority = {
            AnalysisVerdict.UNSAFE: 0,
            AnalysisVerdict.SUSPICIOUS: 1,
            AnalysisVerdict.ERROR: 2,
            AnalysisVerdict.INCONCLUSIVE: 3,
            AnalysisVerdict.SECURE: 4,
        }

        ranked = sorted(
            self.pages,
            key=lambda page: (
                priority[page.verdict],
                -page.highest_severity.rank,
                page.page_number,
            ),
        )

        return tuple(
            page.page_number
            for page in ranked
            if page.verdict != AnalysisVerdict.SECURE
        )

    @property
    def summary_de(self) -> str:
        counts = self.page_counts
        parts = [
            f"{self.total_pages} Seiten insgesamt",
            f"{self.analyzed_pages} analysiert",
            (
                f"{counts[AnalysisVerdict.UNSAFE.value]} "
                "unsicher"
            ),
            (
                f"{counts[AnalysisVerdict.SUSPICIOUS.value]} "
                "auffällig"
            ),
            (
                f"{counts[AnalysisVerdict.INCONCLUSIVE.value]} "
                "nicht ausreichend beurteilbar"
            ),
            (
                f"{counts[AnalysisVerdict.ERROR.value]} "
                "mit Analysefehler"
            ),
        ]

        if self.missing_pages:
            parts.append(
                f"{len(self.missing_pages)} fehlend"
            )

        return ", ".join(parts)

    def page(
        self,
        page_number: int,
    ) -> PageAnalysisResult:
        for page in self.pages:
            if page.page_number == page_number:
                return page

        raise KeyError(
            f"Seite {page_number} ist nicht vorhanden."
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "source_name": self.source_name,
            "expected_pages": self.expected_pages,
            "total_pages": self.total_pages,
            "analyzed_pages": self.analyzed_pages,
            "missing_pages": list(self.missing_pages),
            "verdict": self.verdict.value,
            "verdict_label_de": self.verdict.label_de,
            "summary_de": self.summary_de,
            "page_counts": self.page_counts,
            "critical_pages": list(self.critical_pages),
            "pages": [
                page.to_dict()
                for page in self.pages
            ],
            "cross_page_findings": [
                finding.to_dict()
                for finding in self.cross_page_findings
            ],
            "metadata": dict(self.metadata),
        }

    def to_json(
        self,
        *,
        indent: int | None = 2,
    ) -> str:
        return json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            indent=indent,
            sort_keys=True,
        )

    def write_json(
        self,
        path: Path,
    ) -> None:
        target = path.expanduser().resolve()
        temporary = target.with_suffix(
            target.suffix + ".tmp"
        )
        target.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        try:
            temporary.write_text(
                self.to_json() + "\n",
                encoding="utf-8",
            )
            temporary.replace(target)
        finally:
            temporary.unlink(missing_ok=True)

    @classmethod
    def build(
        cls,
        *,
        source_name: str,
        pages: Sequence[PageAnalysisResult],
        expected_pages: int | None = None,
        metadata: Mapping[str, Any] | None = None,
        detect_patterns: bool = True,
        additional_cross_page_findings: Sequence[
            CrossPageFinding
        ] = (),
        repeated_finding_exclusions: Iterable[str] = (),
    ) -> DocumentAnalysisResult:
        page_tuple = tuple(pages)
        cross_findings = tuple(
            (
                detect_cross_page_patterns(
                    page_tuple,
                    repeated_finding_exclusions=(
                        repeated_finding_exclusions
                    ),
                )
                if detect_patterns
                else ()
            )
            + tuple(additional_cross_page_findings)
        )

        return cls(
            source_name=source_name,
            pages=page_tuple,
            expected_pages=expected_pages,
            cross_page_findings=cross_findings,
            metadata=dict(metadata or {}),
        )

    @classmethod
    def from_dict(
        cls,
        payload: Mapping[str, Any],
    ) -> DocumentAnalysisResult:
        schema_version = int(
            payload.get("schema_version", 0)
        )

        if schema_version != SCHEMA_VERSION:
            raise ValueError(
                f"Nicht unterstützte Schema-Version: {schema_version}"
            )

        result = cls(
            source_name=str(payload["source_name"]),
            pages=tuple(
                PageAnalysisResult.from_dict(item)
                for item in payload.get("pages", [])
            ),
            expected_pages=(
                int(payload["expected_pages"])
                if payload.get("expected_pages") is not None
                else None
            ),
            cross_page_findings=tuple(
                CrossPageFinding.from_dict(item)
                for item in payload.get(
                    "cross_page_findings",
                    [],
                )
            ),
            metadata=dict(payload.get("metadata", {})),
            schema_version=schema_version,
        )

        stored_verdict = payload.get("verdict")

        if (
            stored_verdict is not None
            and result.verdict.value != stored_verdict
        ):
            raise ValueError(
                "Gespeichertes Dokumenturteil passt nicht "
                "zu den enthaltenen Befunden."
            )

        return result

    @classmethod
    def from_json(
        cls,
        content: str,
    ) -> DocumentAnalysisResult:
        payload = json.loads(content)

        if not isinstance(payload, dict):
            raise ValueError(
                "Das Dokumentergebnis muss ein JSON-Objekt sein."
            )

        return cls.from_dict(payload)


def derive_verdict(
    *,
    findings: Iterable[Finding],
    has_errors: bool,
) -> AnalysisVerdict:
    items = tuple(findings)

    for finding in items:
        if (
            finding.severity.rank
            >= FindingSeverity.HIGH.rank
            and finding.evidence.rank
            >= EvidenceLevel.PROBABLE.rank
        ):
            return AnalysisVerdict.UNSAFE

    for finding in items:
        if (
            finding.severity.rank
            >= FindingSeverity.MEDIUM.rank
            and finding.evidence.rank
            >= EvidenceLevel.POSSIBLE.rank
        ):
            return AnalysisVerdict.SUSPICIOUS

    if has_errors and not items:
        return AnalysisVerdict.ERROR

    if has_errors:
        return AnalysisVerdict.INCONCLUSIVE

    if any(
        finding.evidence == EvidenceLevel.INCONCLUSIVE
        for finding in items
    ):
        return AnalysisVerdict.INCONCLUSIVE

    return AnalysisVerdict.SECURE


def detect_cross_page_patterns(
    pages: Sequence[PageAnalysisResult],
    *,
    repeated_finding_exclusions: Iterable[str] = (),
) -> tuple[CrossPageFinding, ...]:
    findings: list[CrossPageFinding] = []
    grouped: dict[str, list[tuple[int, Finding]]] = {}
    excluded_repeated_codes = {
        str(code)
        for code in repeated_finding_exclusions
    }

    for page in pages:
        for finding in page.findings:
            grouped.setdefault(
                finding.code,
                [],
            ).append(
                (page.page_number, finding)
            )

    for code, matches in sorted(grouped.items()):
        if code in excluded_repeated_codes:
            continue

        page_numbers = tuple(
            sorted(
                {
                    page_number
                    for page_number, _ in matches
                }
            )
        )

        if len(page_numbers) < 2:
            continue

        strongest_severity = max(
            (
                finding.severity
                for _, finding in matches
            ),
            key=lambda severity: severity.rank,
        )
        strongest_evidence = max(
            (
                finding.evidence
                for _, finding in matches
            ),
            key=lambda evidence: evidence.rank,
        )
        representative = matches[0][1]

        findings.append(
            CrossPageFinding(
                code=f"repeated:{code}",
                title=(
                    f"Wiederkehrender Befund: "
                    f"{representative.title}"
                ),
                message=(
                    f"Der Befund tritt auf {len(page_numbers)} "
                    f"Seiten auf: "
                    + ", ".join(
                        str(value)
                        for value in page_numbers
                    )
                    + "."
                ),
                pages=page_numbers,
                severity=strongest_severity,
                evidence=strongest_evidence,
                metadata={
                    "original_code": code,
                    "occurrences": len(matches),
                },
            )
        )

    method_pages: dict[str, set[int]] = {}

    for page in pages:
        raw_methods = page.metadata.get(
            "redaction_methods",
            [],
        )

        if isinstance(raw_methods, str):
            methods = [raw_methods]
        else:
            methods = [
                str(value)
                for value in raw_methods
            ]

        for method in methods:
            normalized = method.strip()

            if normalized:
                method_pages.setdefault(
                    normalized,
                    set(),
                ).add(page.page_number)

    if len(method_pages) > 1:
        affected_pages = tuple(
            sorted(
                {
                    page_number
                    for values in method_pages.values()
                    for page_number in values
                }
            )
        )

        findings.append(
            CrossPageFinding(
                code="mixed_redaction_methods",
                title="Unterschiedliche Schwärzungsmethoden",
                message=(
                    "Im Dokument wurden mehrere "
                    "Schwärzungsmethoden erkannt."
                ),
                pages=affected_pages,
                severity=FindingSeverity.LOW,
                evidence=EvidenceLevel.POSSIBLE,
                metadata={
                    "methods": {
                        method: sorted(values)
                        for method, values
                        in sorted(method_pages.items())
                    }
                },
            )
        )

    declared_states: dict[str, set[int]] = {}

    for page in pages:
        state = page.metadata.get(
            "declared_redaction_state"
        )

        if state is None:
            continue

        normalized = str(state).strip().lower()

        if normalized:
            declared_states.setdefault(
                normalized,
                set(),
            ).add(page.page_number)

    if len(declared_states) > 1:
        affected_pages = tuple(
            sorted(
                {
                    page_number
                    for values in declared_states.values()
                    for page_number in values
                }
            )
        )

        findings.append(
            CrossPageFinding(
                code="contradictory_redaction_states",
                title="Widersprüchliche Seitenbewertungen",
                message=(
                    "Seiten desselben Dokuments weisen "
                    "widersprüchliche Schwärzungszustände auf."
                ),
                pages=affected_pages,
                severity=FindingSeverity.MEDIUM,
                evidence=EvidenceLevel.PROBABLE,
                metadata={
                    "states": {
                        state: sorted(values)
                        for state, values
                        in sorted(declared_states.items())
                    }
                },
            )
        )

    return tuple(findings)


def _ensure_jsonable(
    value: Any,
    label: str,
) -> None:
    try:
        json.dumps(value)
    except (TypeError, ValueError) as error:
        raise ValueError(
            f"{label} muss JSON-kompatibel sein."
        ) from error
