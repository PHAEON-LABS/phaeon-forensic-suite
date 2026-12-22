"""Privacy-safe inventory of PDF attachments.

The inventory answers *what kind* of files a PDF carries, not *what* they
contain. It never decodes attachment streams, never returns file names,
descriptions or content, and is bounded in size. An embedded PDF or office
document inside a redacted PDF is a strong review hint, because it can be an
unredacted source document.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

import pikepdf

ATTACHMENT_INVENTORY_SCHEMA = "pdf_attachment_inventory_v1"
MAX_ATTACHMENT_ITEMS = 32
MAX_NAME_TREE_NODES = 2_000
MAX_NAME_TREE_DEPTH = 16

KIND_PDF = "pdf"
KIND_OFFICE = "office_document"
KIND_IMAGE = "image"
KIND_TEXT = "text"
KIND_ARCHIVE = "archive"
KIND_EXECUTABLE = "executable_or_script"
KIND_OTHER = "other"
KIND_UNKNOWN = "unknown"
ATTACHMENT_KINDS = (
    KIND_PDF,
    KIND_OFFICE,
    KIND_IMAGE,
    KIND_TEXT,
    KIND_ARCHIVE,
    KIND_EXECUTABLE,
    KIND_OTHER,
    KIND_UNKNOWN,
)
DOCUMENT_KINDS = frozenset({KIND_PDF, KIND_OFFICE})

_MIME_KINDS = {
    "application/pdf": KIND_PDF,
    "application/msword": KIND_OFFICE,
    "application/rtf": KIND_OFFICE,
    "text/rtf": KIND_OFFICE,
    "application/vnd.ms-excel": KIND_OFFICE,
    "application/vnd.ms-powerpoint": KIND_OFFICE,
    "application/zip": KIND_ARCHIVE,
    "application/x-zip-compressed": KIND_ARCHIVE,
    "application/gzip": KIND_ARCHIVE,
    "application/x-gzip": KIND_ARCHIVE,
    "application/x-7z-compressed": KIND_ARCHIVE,
    "application/x-rar-compressed": KIND_ARCHIVE,
    "application/vnd.rar": KIND_ARCHIVE,
    "application/x-tar": KIND_ARCHIVE,
    "application/x-msdownload": KIND_EXECUTABLE,
    "application/x-dosexec": KIND_EXECUTABLE,
    "application/vnd.microsoft.portable-executable": KIND_EXECUTABLE,
    "application/x-executable": KIND_EXECUTABLE,
    "application/x-sh": KIND_EXECUTABLE,
    "application/javascript": KIND_EXECUTABLE,
    "text/javascript": KIND_EXECUTABLE,
}
_MIME_PREFIX_KINDS = (
    ("application/vnd.openxmlformats-officedocument.", KIND_OFFICE),
    ("application/vnd.oasis.opendocument.", KIND_OFFICE),
    ("image/", KIND_IMAGE),
    ("text/", KIND_TEXT),
)
_EXTENSION_KINDS = {
    "pdf": KIND_PDF,
    "doc": KIND_OFFICE,
    "docx": KIND_OFFICE,
    "odt": KIND_OFFICE,
    "rtf": KIND_OFFICE,
    "xls": KIND_OFFICE,
    "xlsx": KIND_OFFICE,
    "ods": KIND_OFFICE,
    "ppt": KIND_OFFICE,
    "pptx": KIND_OFFICE,
    "odp": KIND_OFFICE,
    "png": KIND_IMAGE,
    "jpg": KIND_IMAGE,
    "jpeg": KIND_IMAGE,
    "tif": KIND_IMAGE,
    "tiff": KIND_IMAGE,
    "gif": KIND_IMAGE,
    "bmp": KIND_IMAGE,
    "txt": KIND_TEXT,
    "csv": KIND_TEXT,
    "xml": KIND_TEXT,
    "json": KIND_TEXT,
    "md": KIND_TEXT,
    "zip": KIND_ARCHIVE,
    "7z": KIND_ARCHIVE,
    "rar": KIND_ARCHIVE,
    "gz": KIND_ARCHIVE,
    "tar": KIND_ARCHIVE,
    "exe": KIND_EXECUTABLE,
    "dll": KIND_EXECUTABLE,
    "bat": KIND_EXECUTABLE,
    "cmd": KIND_EXECUTABLE,
    "ps1": KIND_EXECUTABLE,
    "sh": KIND_EXECUTABLE,
    "js": KIND_EXECUTABLE,
    "vbs": KIND_EXECUTABLE,
    "jar": KIND_EXECUTABLE,
}


def _get(container: Any, key: str) -> Any:
    try:
        return container.get(key)
    except Exception:
        return None


def _is_dict(value: Any) -> bool:
    return isinstance(value, (pikepdf.Dictionary, pikepdf.Stream, dict))


def _is_stream(value: Any) -> bool:
    return isinstance(value, pikepdf.Stream)


def _is_string(value: Any) -> bool:
    return isinstance(value, (pikepdf.String, str))


def _decode_name(value: Any) -> str:
    """Decode #xx escapes of a PDF name such as /application#2Fpdf."""

    return re.sub(
        r"#([0-9A-Fa-f]{2})",
        lambda match: chr(int(match.group(1), 16)),
        str(value),
    )


def _object_key(value: Any) -> tuple[Any, ...]:
    try:
        objgen = value.objgen
        if objgen and objgen != (0, 0):
            return ("ref", int(objgen[0]), int(objgen[1]))
    except Exception:
        pass

    return ("object", id(value))


def _mime_kind(value: Any) -> str | None:
    if value is None:
        return None

    mime = _decode_name(value).lstrip("/").strip().lower()

    if not mime or "/" not in mime:
        return None

    if mime in _MIME_KINDS:
        return _MIME_KINDS[mime]

    for prefix, kind in _MIME_PREFIX_KINDS:
        if mime.startswith(prefix):
            return kind

    return KIND_OTHER


def _extension_kind(name: Any) -> str | None:
    if name is None:
        return None

    try:
        text = str(name)
    except Exception:
        return None

    text = text.replace("\\", "/").rsplit("/", 1)[-1]

    if "." not in text:
        return None

    extension = text.rsplit(".", 1)[-1].strip().lower()

    if not extension or len(extension) > 8:
        return None

    return _EXTENSION_KINDS.get(extension, KIND_OTHER)


def _non_negative_int(value: Any) -> int | None:
    try:
        number = int(value)
    except Exception:
        return None

    return number if number >= 0 else None


def _describe_filespec(filespec: Any) -> dict[str, Any]:
    """Return kind, embedded flag and size without names or content."""

    embedded_stream = None
    name = None

    if _is_dict(filespec):
        embedded = _get(filespec, "/EF")

        if _is_dict(embedded):
            for key in ("/UF", "/F"):
                candidate = _get(embedded, key)
                if _is_stream(candidate):
                    embedded_stream = candidate
                    break

        for key in ("/UF", "/F"):
            candidate = _get(filespec, key)
            if _is_string(candidate):
                name = candidate
                break
    elif _is_string(filespec):
        # A plain string file specification refers to an external file.
        name = filespec

    kind = None
    size = None

    if embedded_stream is not None:
        kind = _mime_kind(_get(embedded_stream, "/Subtype"))
        params = _get(embedded_stream, "/Params")
        size = _non_negative_int(_get(params, "/Size")) if _is_dict(params) else None

        if size is None:
            size = _non_negative_int(_get(embedded_stream, "/Length"))

    if kind is None:
        kind = _extension_kind(name) or KIND_UNKNOWN

    return {
        "embedded": embedded_stream is not None,
        "kind": kind,
        "size_bytes": size,
        "stream": embedded_stream,
    }


def _name_tree_filespecs(root: Any) -> list[Any]:
    names = _get(root, "/Names") if root is not None else None
    tree = _get(names, "/EmbeddedFiles") if _is_dict(names) else None
    found: list[Any] = []
    visited = 0
    stack = [(tree, 0)] if _is_dict(tree) else []

    while stack and visited < MAX_NAME_TREE_NODES:
        node, depth = stack.pop()
        visited += 1
        pairs = _get(node, "/Names")

        if pairs is not None:
            try:
                values = list(pairs)
            except Exception:
                values = []

            for index in range(1, len(values), 2):
                found.append(values[index])

        kids = _get(node, "/Kids")

        if kids is not None and depth < MAX_NAME_TREE_DEPTH:
            try:
                for kid in reversed(list(kids)):
                    if _is_dict(kid):
                        stack.append((kid, depth + 1))
            except Exception:
                continue

    return found


def build_attachment_inventory(pdf: Any) -> dict[str, Any]:
    """Inventory FileAttachment annotations and the EmbeddedFiles tree."""

    entries: list[dict[str, Any]] = []
    seen_streams: set[tuple[Any, ...]] = set()

    def add(filespec: Any, source: str, page_number: int | None) -> None:
        description = _describe_filespec(filespec)
        stream = description.pop("stream")

        if stream is not None:
            key = _object_key(stream)
            if key in seen_streams:
                return
            seen_streams.add(key)

        entries.append(
            {
                "source": source,
                "page_number": page_number,
                **description,
            }
        )

    try:
        pages = list(pdf.pages)
    except Exception:
        pages = []

    for page_number, page in enumerate(pages, start=1):
        try:
            annotations = page.obj.get("/Annots")
            annotation_list = list(annotations) if annotations is not None else []
        except Exception:
            annotation_list = []

        for annotation in annotation_list:
            if str(_get(annotation, "/Subtype")) != "/FileAttachment":
                continue
            add(_get(annotation, "/FS"), "annotation", page_number)

    try:
        root = pdf.Root
    except Exception:
        root = None

    for filespec in _name_tree_filespecs(root):
        add(filespec, "name_tree", None)

    return attachment_inventory_payload(entries)


def attachment_inventory_payload(entries: list[Mapping[str, Any]]) -> dict[str, Any]:
    kinds = {kind: 0 for kind in ATTACHMENT_KINDS}
    items = []

    for index, entry in enumerate(entries, start=1):
        kind = entry.get("kind") if entry.get("kind") in ATTACHMENT_KINDS else KIND_UNKNOWN
        kinds[kind] += 1

        if len(items) < MAX_ATTACHMENT_ITEMS:
            page_number = _non_negative_int(entry.get("page_number"))
            items.append(
                {
                    "id": f"attachment-{index}",
                    "source": "annotation" if entry.get("source") == "annotation" else "name_tree",
                    "page_number": page_number if page_number else None,
                    "embedded": bool(entry.get("embedded")),
                    "kind": kind,
                    "size_bytes": _non_negative_int(entry.get("size_bytes")),
                }
            )

    embedded_count = sum(bool(entry.get("embedded")) for entry in entries)

    return {
        "schema": ATTACHMENT_INVENTORY_SCHEMA,
        "attachment_count": len(entries),
        "embedded_count": embedded_count,
        "external_reference_count": len(entries) - embedded_count,
        "embedded_document_count": sum(
            bool(entry.get("embedded")) and entry.get("kind") in DOCUMENT_KINDS
            for entry in entries
        ),
        "kinds": {kind: count for kind, count in kinds.items() if count},
        "items": items,
        "items_truncated": len(entries) > MAX_ATTACHMENT_ITEMS,
        "notice": (
            "Attachment inventory lists kinds and sizes only. File names, "
            "descriptions and attachment content are never decoded or "
            "exposed."
        ),
    }


def empty_attachment_inventory() -> dict[str, Any]:
    return attachment_inventory_payload([])


def sanitized_attachment_inventory(value: Any) -> dict[str, Any] | None:
    """Rebuild an inventory from untrusted data, keeping only safe fields."""

    if not isinstance(value, Mapping):
        return None

    if value.get("schema") != ATTACHMENT_INVENTORY_SCHEMA:
        return None

    raw_items = value.get("items")
    entries = []

    if isinstance(raw_items, list):
        for item in raw_items[:MAX_ATTACHMENT_ITEMS]:
            if isinstance(item, Mapping):
                entries.append(
                    {
                        "source": item.get("source"),
                        "page_number": item.get("page_number"),
                        "embedded": item.get("embedded") is True,
                        "kind": item.get("kind"),
                        "size_bytes": item.get("size_bytes"),
                    }
                )

    payload = attachment_inventory_payload(entries)
    total = _non_negative_int(value.get("attachment_count"))

    if total is not None and total > len(entries):
        # Items were capped upstream; keep the reported totals bounded by
        # their own consistency instead of trusting arbitrary values.
        embedded = min(_non_negative_int(value.get("embedded_count")) or 0, total)
        documents = min(
            _non_negative_int(value.get("embedded_document_count")) or 0,
            embedded,
        )
        payload["attachment_count"] = total
        payload["embedded_count"] = embedded
        payload["external_reference_count"] = total - embedded
        payload["embedded_document_count"] = documents
        payload["items_truncated"] = True

    return payload
