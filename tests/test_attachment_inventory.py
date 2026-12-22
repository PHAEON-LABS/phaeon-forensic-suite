import json
import tempfile
import unittest
from pathlib import Path

from pypdf import PdfWriter
from pypdf.generic import (
    ArrayObject,
    DecodedStreamObject,
    DictionaryObject,
    NameObject,
    NumberObject,
    TextStringObject,
)

from forensic_suite.core.attachment_inventory import (
    ATTACHMENT_INVENTORY_SCHEMA,
    MAX_ATTACHMENT_ITEMS,
    sanitized_attachment_inventory,
)
from forensic_suite.core.pdf_validation_corpus import (
    PDF_TEXT_COMMAND,
    _add_basic_page,
    _write_pdf,
)
from forensic_suite.engines.pdf_structure import analyze_pdf_structure
from forensic_suite.server.dashboard import DASHBOARD_HTML


PRIVATE_NAME = "Mandant-Mueller-Original.pdf"
PRIVATE_CONTENT = b"PRIVATE_ATTACHMENT_CONTENT"


def _embedded_stream(writer, *, mime=None, size=None, content=PRIVATE_CONTENT):
    stream = DecodedStreamObject()
    stream.set_data(content)
    stream[NameObject("/Type")] = NameObject("/EmbeddedFile")

    if mime is not None:
        stream[NameObject("/Subtype")] = NameObject(
            "/" + mime.replace("/", "#2F")
        )

    if size is not None:
        stream[NameObject("/Params")] = DictionaryObject(
            {NameObject("/Size"): NumberObject(size)}
        )

    return writer._add_object(stream)


def _filespec(writer, name, stream=None):
    filespec = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Filespec"),
            NameObject("/F"): TextStringObject(name),
        }
    )

    if stream is not None:
        filespec[NameObject("/EF")] = DictionaryObject({NameObject("/F"): stream})

    return writer._add_object(filespec)


def _annotation(writer, filespec):
    return writer._add_object(
        DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Annot"),
                NameObject("/Subtype"): NameObject("/FileAttachment"),
                NameObject("/Rect"): ArrayObject(
                    [NumberObject(value) for value in (540, 740, 560, 760)]
                ),
                NameObject("/FS"): filespec,
            }
        )
    )


def _name_tree(writer, entries):
    values = []

    for name, filespec in entries:
        values.extend([TextStringObject(name), filespec])

    writer._root_object[NameObject("/Names")] = DictionaryObject(
        {
            NameObject("/EmbeddedFiles"): DictionaryObject(
                {NameObject("/Names"): ArrayObject(values)}
            )
        }
    )


def _analyze(build) -> dict:
    with tempfile.TemporaryDirectory(prefix="forensic-attach-") as temporary:
        path = Path(temporary) / "attach.pdf"
        writer = PdfWriter()
        _add_basic_page(writer, PDF_TEXT_COMMAND)
        build(writer)
        _write_pdf(writer, path)
        return analyze_pdf_structure(path)


def _signals(result: dict) -> set[str]:
    return {
        signal["id"]
        for signal in result["document_history"]["signals"]
        if signal["status"] == "review"
    }


class AttachmentInventoryTests(unittest.TestCase):
    def test_embedded_pdf_annotation_is_a_document_attachment(self):
        def build(writer):
            stream = _embedded_stream(writer, mime="application/pdf", size=26)
            writer.pages[0][NameObject("/Annots")] = ArrayObject(
                [_annotation(writer, _filespec(writer, PRIVATE_NAME, stream))]
            )

        result = _analyze(build)
        inventory = result["attachment_inventory"]
        serialized = json.dumps(result, ensure_ascii=False)

        self.assertEqual(inventory["schema"], ATTACHMENT_INVENTORY_SCHEMA)
        self.assertEqual(inventory["embedded_document_count"], 1)
        self.assertEqual(
            inventory["items"],
            [
                {
                    "id": "attachment-1",
                    "source": "annotation",
                    "page_number": 1,
                    "embedded": True,
                    "kind": "pdf",
                    "size_bytes": 26,
                }
            ],
        )
        self.assertIn("embedded_document_attachment", _signals(result))
        self.assertNotIn("Mueller", serialized)
        self.assertNotIn(PRIVATE_CONTENT.decode(), serialized)

    def test_external_reference_is_reported_separately(self):
        def build(writer):
            writer.pages[0][NameObject("/Annots")] = ArrayObject(
                [_annotation(writer, _filespec(writer, PRIVATE_NAME))]
            )

        result = _analyze(build)
        inventory = result["attachment_inventory"]

        self.assertEqual(inventory["external_reference_count"], 1)
        self.assertEqual(inventory["embedded_document_count"], 0)
        self.assertEqual(inventory["items"][0]["kind"], "pdf")
        self.assertFalse(inventory["items"][0]["embedded"])
        self.assertIn("external_file_reference", _signals(result))
        self.assertNotIn("embedded_document_attachment", _signals(result))

    def test_plain_string_file_specification_is_external(self):
        def build(writer):
            writer.pages[0][NameObject("/Annots")] = ArrayObject(
                [_annotation(writer, TextStringObject("notes.docx"))]
            )

        inventory = _analyze(build)["attachment_inventory"]

        self.assertEqual(inventory["external_reference_count"], 1)
        self.assertEqual(inventory["items"][0]["kind"], "office_document")

    def test_name_tree_attachments_are_inventoried(self):
        def build(writer):
            _name_tree(
                writer,
                [
                    ("a", _filespec(writer, "table.csv", _embedded_stream(writer, mime="text/csv"))),
                    ("b", _filespec(writer, "draft.docx", _embedded_stream(writer))),
                ],
            )

        result = _analyze(build)
        inventory = result["attachment_inventory"]

        self.assertEqual(inventory["kinds"], {"office_document": 1, "text": 1})
        self.assertEqual(inventory["embedded_document_count"], 1)
        self.assertEqual({item["source"] for item in inventory["items"]}, {"name_tree"})
        self.assertIsNone(inventory["items"][0]["page_number"])

    def test_same_stream_in_annotation_and_name_tree_counts_once(self):
        def build(writer):
            stream = _embedded_stream(writer, mime="application/pdf")
            filespec = _filespec(writer, PRIVATE_NAME, stream)
            writer.pages[0][NameObject("/Annots")] = ArrayObject(
                [_annotation(writer, filespec)]
            )
            _name_tree(writer, [("x", filespec)])

        inventory = _analyze(build)["attachment_inventory"]

        self.assertEqual(inventory["attachment_count"], 1)
        self.assertEqual(inventory["items"][0]["source"], "annotation")

    def test_mime_type_takes_precedence_over_extension(self):
        def build(writer):
            stream = _embedded_stream(writer, mime="application/x-msdownload")
            writer.pages[0][NameObject("/Annots")] = ArrayObject(
                [_annotation(writer, _filespec(writer, "invoice.pdf", stream))]
            )

        inventory = _analyze(build)["attachment_inventory"]

        self.assertEqual(inventory["items"][0]["kind"], "executable_or_script")
        self.assertEqual(inventory["embedded_document_count"], 0)

    def test_unknown_kind_without_mime_or_extension(self):
        def build(writer):
            stream = _embedded_stream(writer)
            writer.pages[0][NameObject("/Annots")] = ArrayObject(
                [_annotation(writer, _filespec(writer, "README", stream))]
            )

        inventory = _analyze(build)["attachment_inventory"]

        self.assertEqual(inventory["items"][0]["kind"], "unknown")

    def test_item_list_is_bounded(self):
        def build(writer):
            _name_tree(
                writer,
                [
                    (f"n{index}", _filespec(writer, f"f{index}.txt", _embedded_stream(writer, content=bytes([index]))))
                    for index in range(MAX_ATTACHMENT_ITEMS + 8)
                ],
            )

        inventory = _analyze(build)["attachment_inventory"]

        self.assertEqual(inventory["attachment_count"], MAX_ATTACHMENT_ITEMS + 8)
        self.assertEqual(len(inventory["items"]), MAX_ATTACHMENT_ITEMS)
        self.assertTrue(inventory["items_truncated"])

    def test_pdf_without_attachments_has_empty_inventory(self):
        inventory = _analyze(lambda writer: None)["attachment_inventory"]

        self.assertEqual(inventory["attachment_count"], 0)
        self.assertEqual(inventory["items"], [])


class SanitizedAttachmentInventoryTests(unittest.TestCase):
    def test_unknown_fields_and_names_are_dropped(self):
        payload = sanitized_attachment_inventory(
            {
                "schema": ATTACHMENT_INVENTORY_SCHEMA,
                "attachment_count": 1,
                "file_name": PRIVATE_NAME,
                "items": [
                    {
                        "source": "annotation",
                        "page_number": 2,
                        "embedded": True,
                        "kind": "<script>",
                        "size_bytes": -5,
                        "name": PRIVATE_NAME,
                    }
                ],
            }
        )
        serialized = json.dumps(payload)

        self.assertNotIn("Mueller", serialized)
        self.assertEqual(payload["items"][0]["kind"], "unknown")
        self.assertIsNone(payload["items"][0]["size_bytes"])
        self.assertNotIn("file_name", payload)

    def test_wrong_schema_is_rejected(self):
        self.assertIsNone(sanitized_attachment_inventory({"schema": "other"}))
        self.assertIsNone(sanitized_attachment_inventory("not a mapping"))

    def test_truncated_totals_stay_consistent(self):
        payload = sanitized_attachment_inventory(
            {
                "schema": ATTACHMENT_INVENTORY_SCHEMA,
                "attachment_count": 50,
                "embedded_count": 999,
                "embedded_document_count": 999,
                "items": [{"source": "name_tree", "embedded": True, "kind": "pdf"}],
            }
        )

        self.assertEqual(payload["attachment_count"], 50)
        self.assertEqual(payload["embedded_count"], 50)
        self.assertEqual(payload["embedded_document_count"], 50)
        self.assertEqual(payload["external_reference_count"], 0)
        self.assertTrue(payload["items_truncated"])



class AttachmentDashboardTests(unittest.TestCase):
    def test_dashboard_renders_inventory_with_escaped_values(self):
        self.assertIn(
            "renderAttachmentInventory(\n                    documentResult.attachment_inventory",
            DASHBOARD_HTML,
        )
        function = DASHBOARD_HTML.split(
            "function renderAttachmentInventory", 1
        )[1].split("function renderImageRecoverability", 1)[0]

        for field in (
            "inventory.attachment_count",
            "inventory.embedded_count",
            "inventory.external_reference_count",
            "inventory.embedded_document_count",
            "item.page_number",
            "attachmentKindLabel(item.kind)",
            "item.size_bytes",
            "inventory.notice",
        ):
            self.assertIn("escapeHtml(" + field, function, field)

        self.assertNotIn("innerHTML", function)
        self.assertNotIn("name", function.replace("document_name", ""))

if __name__ == "__main__":
    unittest.main()
