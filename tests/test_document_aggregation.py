from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from forensic_suite.core.document_aggregation import (
    AnalysisRunResults,
    aggregate_job_results,
    build_document_results,
    page_result_from_job_record,
)
from forensic_suite.core.document_results import (
    AnalysisVerdict,
)


def done_record(
    *,
    source_path: str,
    item_name: str,
    page_number: int | None,
    ordinal: int,
    regions: list[dict] | None = None,
) -> dict:
    return {
        "ordinal": ordinal,
        "item_key": f"key-{ordinal}",
        "item_name": item_name,
        "source_path": source_path,
        "page_number": page_number,
        "status": "done",
        "attempts": 1,
        "error_text": None,
        "result_decode_error": None,
        "result": {
            "name": item_name,
            "shape": [1200, 900, 3],
            "filters": ["00_original"],
            "paths": {
                "00_original": f"/tmp/{item_name}.png"
            },
            "ocr": [
                {
                    "filter": "00_original",
                    "psm": 6,
                    "score": 10,
                    "text": "Test",
                }
            ],
            "best": {
                "filter": "00_original",
                "psm": 6,
                "score": 10,
                "text": "Test",
            },
            "regions": list(regions or []),
            "analysis_preset": "quick",
        },
    }


class DocumentAggregationTests(unittest.TestCase):
    def test_single_image_becomes_one_page_document(self):
        record = done_record(
            source_path="/input/photo.png",
            item_name="photo",
            page_number=None,
            ordinal=1,
        )

        documents = build_document_results(
            job_records=[record],
            manifest_records=[record],
        )

        self.assertEqual(len(documents), 1)
        self.assertEqual(documents[0].total_pages, 1)
        self.assertEqual(documents[0].pages[0].page_number, 1)
        self.assertEqual(
            documents[0].pages[0].source_kind,
            "image",
        )

    def test_pdf_pages_are_grouped_by_source(self):
        first = done_record(
            source_path="/input/document.pdf",
            item_name="document_page_1",
            page_number=1,
            ordinal=1,
        )
        second = done_record(
            source_path="/input/document.pdf",
            item_name="document_page_2",
            page_number=2,
            ordinal=2,
        )

        documents = build_document_results(
            job_records=[first, second],
            manifest_records=[first, second],
        )

        self.assertEqual(len(documents), 1)
        self.assertEqual(documents[0].total_pages, 2)
        self.assertEqual(
            [page.page_number for page in documents[0].pages],
            [1, 2],
        )

    def test_failed_page_is_preserved(self):
        failed = {
            "ordinal": 2,
            "item_key": "key-2",
            "item_name": "document_page_2",
            "source_path": "/input/document.pdf",
            "page_number": 2,
            "status": "failed",
            "attempts": 1,
            "error_text": "Renderfehler",
            "result": None,
            "result_decode_error": None,
        }

        page = page_result_from_job_record(failed)

        self.assertEqual(page.errors, ("Renderfehler",))
        self.assertEqual(
            page.verdict,
            AnalysisVerdict.ERROR,
        )

    def test_missing_selected_page_makes_document_inconclusive(self):
        first = done_record(
            source_path="/input/document.pdf",
            item_name="document_page_1",
            page_number=1,
            ordinal=1,
        )
        manifest_second = {
            **first,
            "ordinal": 2,
            "item_key": "key-2",
            "item_name": "document_page_2",
            "page_number": 2,
        }

        documents = build_document_results(
            job_records=[first],
            manifest_records=[first, manifest_second],
        )

        self.assertEqual(
            documents[0].missing_pages,
            (2,),
        )
        self.assertEqual(
            documents[0].verdict,
            AnalysisVerdict.INCONCLUSIVE,
        )

    def test_raw_result_is_preserved_in_page_metadata(self):
        record = done_record(
            source_path="/input/scan.tiff",
            item_name="scan_page_1",
            page_number=1,
            ordinal=1,
            regions=[{"x": 1, "y": 2, "w": 3, "h": 4}],
        )

        page = page_result_from_job_record(record)

        self.assertIn(
            "raw_result",
            page.metadata,
        )
        self.assertEqual(
            page.metadata["raw_result"]["analysis_preset"],
            "quick",
        )
        self.assertEqual(
            page.image_size,
            (900, 1200),
        )

    def test_low_level_regions_do_not_mark_page_unsafe(self):
        record = done_record(
            source_path="/input/scan.tiff",
            item_name="scan_page_1",
            page_number=1,
            ordinal=1,
            regions=[{"x": 1, "y": 2, "w": 3, "h": 4}],
        )

        page = page_result_from_job_record(record)

        self.assertEqual(
            page.verdict,
            AnalysisVerdict.INCONCLUSIVE,
        )
        self.assertIn(
            "assessment_scope_incomplete",
            [
                finding.code
                for finding in page.findings
            ],
        )

    def test_results_remain_list_compatible(self):
        wrapped = AnalysisRunResults(
            [{"name": "page"}],
            documents=(),
            document_paths=(),
        )

        self.assertIsInstance(wrapped, list)
        self.assertEqual(len(wrapped), 1)
        self.assertEqual(wrapped[0]["name"], "page")

    def test_aggregate_writes_document_json(self):
        record = done_record(
            source_path="/input/photo.png",
            item_name="photo",
            page_number=None,
            ordinal=1,
        )

        with tempfile.TemporaryDirectory(
            prefix="forensic-document-aggregation-"
        ) as temporary:
            documents, paths = aggregate_job_results(
                job_records=[record],
                manifest_records=[record],
                output_dir=Path(temporary),
            )

            self.assertEqual(len(documents), 1)
            self.assertEqual(len(paths), 1)
            self.assertTrue(paths[0].is_file())

            payload = json.loads(
                paths[0].read_text(encoding="utf-8")
            )

            self.assertEqual(
                payload["source_name"],
                "photo.png",
            )
            self.assertEqual(
                len(payload["pages"]),
                1,
            )


if __name__ == "__main__":
    unittest.main()
