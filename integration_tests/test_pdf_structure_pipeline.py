from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from pypdf import PdfWriter
from pypdf.generic import (
    DecodedStreamObject,
    DictionaryObject,
    NameObject,
)

from integration_tests.runtime_diagnostics import (
    report_recoverability_runtime,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SECRET_TEXT = "SYNTHETIC_SECRET_MUST_NOT_LEAK"


def json_text(value) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
    )


def assert_secret_absent(testcase: unittest.TestCase, value) -> None:
    testcase.assertNotIn(
        SECRET_TEXT,
        json_text(value),
    )


def create_synthetic_pdf(path: Path) -> None:
    """
    Uses a synthetic marker string only to verify that PDF text
    content does not leak into stored analysis results.
    """
    writer = PdfWriter()
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject(
                "/Helvetica"
            ),
        }
    )
    font_reference = writer._add_object(font)

    first = writer.add_blank_page(
        width=612,
        height=792,
    )
    first[NameObject("/Resources")] = DictionaryObject(
        {
            NameObject("/Font"): DictionaryObject(
                {
                    NameObject("/F1"): font_reference,
                }
            )
        }
    )
    first_stream = DecodedStreamObject()
    first_stream.set_data(
        (
            "BT /F1 12 Tf 100 700 Td "
            f"({SECRET_TEXT}) Tj ET\n"
            "0 g 95 688 240 28 re f\n"
        ).encode("ascii")
    )
    first[NameObject("/Contents")] = writer._add_object(
        first_stream
    )

    second = writer.add_blank_page(
        width=612,
        height=792,
    )
    second[NameObject("/Resources")] = DictionaryObject(
        {
            NameObject("/Font"): DictionaryObject(
                {
                    NameObject("/F1"): font_reference,
                }
            )
        }
    )
    second_stream = DecodedStreamObject()
    second_stream.set_data(
        b"BT /F1 12 Tf 100 700 Td "
        b"(SYNTHETIC PAGE TWO ONLY) Tj ET\n"
    )
    second[NameObject("/Contents")] = writer._add_object(
        second_stream
    )

    with path.open("wb") as handle:
        writer.write(handle)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()

    with path.open("rb") as handle:
        while True:
            block = handle.read(1024 * 1024)

            if not block:
                break

            digest.update(block)

    return digest.hexdigest()


def pipeline_environment(base: Path) -> dict[str, str]:
    environment = {
        "FORENSIC_BASE_DIR": str(base),
        "FORENSIC_STARTUP_HOUSEKEEPING": "0",
        "PYTHONPATH": str(PROJECT_ROOT),
    }

    for key in (
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "TESSDATA_PREFIX",
    ):
        value = os.environ.get(key)

        if value is not None:
            environment[key] = value

    return environment


class PdfStructurePipelineIntegrationTests(unittest.TestCase):
    def test_pdf_structure_inventory_is_attached_to_pipeline_results(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-structure-pipeline-"
        ) as temporary:
            base = Path(temporary)
            input_dir = base / "input"
            input_dir.mkdir(parents=True)

            source = input_dir / "synthetic-structure.pdf"
            create_synthetic_pdf(source)
            before_hash = sha256_file(source)

            summary_path = base / "pipeline-summary.json"

            script = textwrap.dedent(
                f"""
                import json
                from pathlib import Path

                from forensic_suite.core.pipeline import analyze_all

                results = analyze_all(
                    profile="eco",
                    preset="quick",
                    input_selector="synthetic-structure",
                )
                documents = tuple(getattr(results, "documents", ()))
                document_paths = tuple(
                    getattr(results, "document_paths", ())
                )
                payload = {{
                    "result_count": len(results),
                    "results_are_list": isinstance(results, list),
                    "has_documents": hasattr(results, "documents"),
                    "has_document_paths": hasattr(
                        results,
                        "document_paths",
                    ),
                    "document_count": len(documents),
                    "document_paths": [
                        str(path)
                        for path in document_paths
                    ],
                    "documents": [
                        document.to_dict()
                        for document in documents
                    ],
                }}
                Path({str(summary_path)!r}).write_text(
                    json.dumps(payload, ensure_ascii=False),
                    encoding="utf-8",
                )
                """
            )

            completed = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    script,
                ],
                cwd=PROJECT_ROOT,
                env=pipeline_environment(base),
                text=True,
                capture_output=True,
                timeout=240,
                check=False,
            )

            self.assertEqual(
                completed.returncode,
                0,
                msg=(
                    "Pipeline-Fehler:\n"
                    f"STDOUT:\n{completed.stdout}\n"
                    f"STDERR:\n{completed.stderr}"
                ),
            )
            self.assertEqual(
                before_hash,
                sha256_file(source),
            )

            summary = json.loads(
                summary_path.read_text(encoding="utf-8")
            )

            self.assertTrue(summary["results_are_list"])
            self.assertTrue(summary["has_documents"])
            self.assertTrue(summary["has_document_paths"])
            self.assertEqual(summary["result_count"], 2)
            self.assertEqual(summary["document_count"], 1)

            document = summary["documents"][0]
            raw_result = document["pages"][0]["metadata"]["raw_result"]
            report_recoverability_runtime(
                test_name="pdf_structure_pipeline",
                preset="quick",
                recoverability=raw_result.get("image_recoverability"),
            )
            self.assertEqual(
                document["source_name"],
                "synthetic-structure.pdf",
            )
            self.assertEqual(document["total_pages"], 2)
            self.assertEqual(document["analyzed_pages"], 2)
            self.assertEqual(document["missing_pages"], [])
            self.assertNotIn(
                document["verdict"],
                {"unsafe", "suspicious"},
            )

            pages = document["pages"]
            self.assertEqual(
                [
                    page["page_number"]
                    for page in pages
                ],
                [1, 2],
            )

            first_page = pages[0]
            second_page = pages[1]
            self.assertNotIn(
                first_page["verdict"],
                {"unsafe", "suspicious"},
            )
            self.assertNotIn(
                second_page["verdict"],
                {"unsafe", "suspicious"},
            )

            inventory = document["metadata"][
                "pdf_structure_inventory"
            ]
            self.assertEqual(inventory["page_count"], 2)
            self.assertFalse(
                inventory["privacy"][
                    "extracted_text_stored"
                ]
            )
            self.assertGreaterEqual(
                inventory["summary"][
                    "text_fragments"
                ],
                2,
            )

            first_structure = first_page["metadata"][
                "pdf_structure"
            ]
            second_structure = second_page["metadata"][
                "pdf_structure"
            ]
            self.assertEqual(
                first_structure["page_number"],
                1,
            )
            self.assertEqual(
                second_structure["page_number"],
                2,
            )
            self.assertGreaterEqual(
                first_structure[
                    "overlay_candidate_count"
                ],
                1,
            )
            self.assertGreaterEqual(
                first_structure[
                    "text_overlay_overlap_count"
                ],
                1,
            )
            self.assertEqual(
                second_structure[
                    "overlay_candidate_count"
                ],
                0,
            )
            self.assertEqual(
                second_structure[
                    "text_overlay_overlap_count"
                ],
                0,
            )

            first_codes = {
                finding["code"]
                for finding in first_page["findings"]
            }
            second_codes = {
                finding["code"]
                for finding in second_page["findings"]
            }
            self.assertIn(
                "pdf_text_overlay_candidates",
                first_codes,
            )
            self.assertNotIn(
                "pdf_text_overlay_candidates",
                second_codes,
            )

            document_paths = [
                Path(path)
                for path in summary["document_paths"]
            ]
            self.assertEqual(len(document_paths), 1)
            document_json_path = document_paths[0]
            self.assertTrue(document_json_path.is_file())

            document_json = document_json_path.read_text(
                encoding="utf-8"
            )
            self.assertNotIn(SECRET_TEXT, document_json)
            assert_secret_absent(self, summary)
            assert_secret_absent(self, document["metadata"])
            for page in pages:
                assert_secret_absent(self, page)
                assert_secret_absent(self, page["metadata"])
                assert_secret_absent(self, page["warnings"])
                for finding in page["findings"]:
                    assert_secret_absent(
                        self,
                        finding["metadata"],
                    )


if __name__ == "__main__":
    unittest.main()
