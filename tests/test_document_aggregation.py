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


def pdf_structure_result() -> dict:
    return {
        "schema_version": 1,
        "source_name": "document.pdf",
        "source_sha256": "0" * 64,
        "file_size_bytes": 1200,
        "pdf_header": "%PDF-1.4",
        "page_count": 2,
        "privacy": {
            "extracted_text_stored": False,
            "text_geometry_is_estimated": True,
            "unexpected_secret": "SENSITIVE TEST VALUE",
        },
        "summary": {
            "text_fragments": 3,
            "overlay_candidates": 2,
            "text_overlay_overlaps": 1,
            "annotations": 1,
            "images": 0,
            "form_xobjects": 1,
            "transparency_states": 1,
            "unexpected_secret": "SENSITIVE TEST VALUE",
        },
        "pages": [
            {
                "page_number": 1,
                "page_size": [612.0, 792.0],
                "decoded_content_bytes": 100,
                "text_fragment_count": 1,
                "text_character_count": 21,
                "filled_rectangle_count": 1,
                "overlay_candidate_count": 1,
                "text_overlay_overlap_count": 1,
                "overlay_candidates": [
                    {
                        "bbox": [95.0, 688.0, 275.0, 716.0],
                        "page_area_ratio": 0.01,
                        "fill_alpha": 1.0,
                        "fill_color_class": "black",
                    }
                ],
                "text_overlay_overlaps": [
                    {
                        "overlap_ratio": 0.9,
                        "rectangle_painted_after_text": True,
                        "geometry_estimated": True,
                    }
                ],
                "pdf_recoverability": {
                    "schema": "pdf_recoverability_page_v1",
                    "page_number": 1,
                    "status": "recoverable_text_confirmed",
                    "fragment_count": 1,
                    "character_count": 21,
                    "sample_count": 1,
                    "samples": [
                        {
                            "text_sha256": "a" * 64,
                            "masked_preview": "SE******************",
                            "character_count": 21,
                            "confidence": "high",
                            "reason": (
                                "Textfragment überschneidet "
                                "späteres deckendes "
                                "Rechteck-Overlay."
                            ),
                            "raw_text": "SENSITIVE TEST VALUE",
                        }
                    ],
                    "reason": (
                        "Textoperatoren bleiben vorhanden."
                    ),
                    "notice": "privacy-safe notice",
                },
                "warnings": [],
                "analysis_skipped": False,
                "extracted_text": "SENSITIVE TEST VALUE",
                "structure": {
                    "annotation_count": 1,
                    "image_xobject_count": 0,
                    "form_xobject_count": 0,
                    "transparency_state_count": 0,
                    "warnings": [],
                },
            },
            {
                "page_number": 2,
                "page_size": [612.0, 792.0],
                "decoded_content_bytes": 80,
                "text_fragment_count": 2,
                "text_character_count": 42,
                "filled_rectangle_count": 1,
                "overlay_candidate_count": 1,
                "text_overlay_overlap_count": 0,
                "overlay_candidates": [],
                "text_overlay_overlaps": [],
                "pdf_recoverability": {
                    "schema": "pdf_recoverability_page_v1",
                    "page_number": 2,
                    "status": "no_recoverable_content_detected",
                    "fragment_count": 0,
                    "character_count": 0,
                    "sample_count": 0,
                    "samples": [],
                    "reason": "Keine Überdeckung erkannt.",
                    "notice": "privacy-safe notice",
                },
                "warnings": [],
                "analysis_skipped": False,
                "structure": {
                    "annotation_count": 0,
                    "image_xobject_count": 0,
                    "form_xobject_count": 1,
                    "transparency_state_count": 1,
                    "warnings": [],
                },
            },
        ],
        "warnings": [],
        "unexpected_secret": "SENSITIVE TEST VALUE",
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
        self.assertNotIn(
            "pdf_structure_inventory",
            documents[0].metadata,
        )
        self.assertNotIn(
            "pdf_structure_document_summary",
            documents[0].metadata,
        )
        self.assertFalse(
            [
                finding
                for finding in documents[0].cross_page_findings
                if finding.code.startswith("pdf_")
            ]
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

    def test_pdf_structure_pages_are_matched_by_page_number(self):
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
            pdf_structure_results={
                "/input/document.pdf": pdf_structure_result()
            },
        )

        first_page = documents[0].page(1)
        second_page = documents[0].page(2)

        self.assertEqual(
            first_page.metadata["pdf_structure"][
                "text_fragment_count"
            ],
            1,
        )
        self.assertEqual(
            first_page.metadata["pdf_recoverability"]["status"],
            "recoverable_text_confirmed",
        )
        self.assertNotIn(
            "raw_text",
            json.dumps(
                first_page.metadata["pdf_recoverability"],
                ensure_ascii=False,
            ),
        )
        self.assertEqual(
            second_page.metadata["pdf_structure"][
                "text_fragment_count"
            ],
            2,
        )
        self.assertEqual(
            documents[0].metadata["pdf_recoverability"][
                "recoverable_page_count"
            ],
            1,
        )

    def test_pdf_structure_text_is_not_copied_to_page_json(self):
        record = done_record(
            source_path="/input/document.pdf",
            item_name="document_page_1",
            page_number=1,
            ordinal=1,
        )

        documents = build_document_results(
            job_records=[record],
            manifest_records=[record],
            pdf_structure_results={
                "/input/document.pdf": pdf_structure_result()
            },
        )

        serialized = json.dumps(
            documents[0].to_dict(),
            ensure_ascii=False,
        )

        self.assertNotIn(
            "SENSITIVE TEST VALUE",
            serialized,
        )
        self.assertNotIn(
            "raw_text",
            serialized,
        )

    def test_pdf_structure_candidates_do_not_escalate_verdict(self):
        record = done_record(
            source_path="/input/document.pdf",
            item_name="document_page_1",
            page_number=1,
            ordinal=1,
        )

        documents = build_document_results(
            job_records=[record],
            manifest_records=[record],
            pdf_structure_results={
                "/input/document.pdf": pdf_structure_result()
            },
        )

        codes = {
            finding.code
            for finding in documents[0].page(1).findings
        }

        self.assertIn(
            "pdf_text_overlay_candidates",
            codes,
        )
        self.assertIn(
            "pdf_recoverable_text_confirmed",
            codes,
        )
        self.assertNotIn(
            documents[0].page(1).verdict,
            {
                AnalysisVerdict.UNSAFE,
                AnalysisVerdict.SUSPICIOUS,
            },
        )
        self.assertNotIn(
            documents[0].verdict,
            {
                AnalysisVerdict.UNSAFE,
                AnalysisVerdict.SUSPICIOUS,
            },
        )

    def test_pdf_structure_error_is_preserved_as_warning(self):
        record = done_record(
            source_path="/input/document.pdf",
            item_name="document_page_1",
            page_number=1,
            ordinal=1,
        )

        documents = build_document_results(
            job_records=[record],
            manifest_records=[record],
            pdf_structure_errors={
                "/input/document.pdf": "PdfStructureError"
            },
        )

        page = documents[0].page(1)

        self.assertIn(
            "PDF-Strukturinventur nicht abgeschlossen: "
            "PdfStructureError.",
            page.warnings,
        )
        self.assertEqual(
            page.metadata["pdf_structure"]["error_type"],
            "PdfStructureError",
        )

    def test_invalid_pdf_structure_result_is_ignored(self):
        record = done_record(
            source_path="/input/document.pdf",
            item_name="document_page_1",
            page_number=1,
            ordinal=1,
        )

        documents = build_document_results(
            job_records=[record],
            manifest_records=[record],
            pdf_structure_results={
                "/input/document.pdf": "invalid"
            },
        )

        self.assertNotIn(
            "pdf_structure_inventory",
            documents[0].metadata,
        )
        self.assertNotIn(
            "pdf_structure",
            documents[0].page(1).metadata,
        )

    def test_invalid_pdf_structure_pages_are_ignored(self):
        record = done_record(
            source_path="/input/document.pdf",
            item_name="document_page_1",
            page_number=1,
            ordinal=1,
        )
        structure = {
            **pdf_structure_result(),
            "pages": [
                None,
                {"page_number": "ungueltig"},
                {"page_number": -1},
            ],
        }

        documents = build_document_results(
            job_records=[record],
            manifest_records=[record],
            pdf_structure_results={
                "/input/document.pdf": structure
            },
        )

        self.assertNotIn(
            "pdf_structure",
            documents[0].page(1).metadata,
        )

    def test_missing_pdf_structure_page_does_not_affect_page(self):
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
        structure = {
            **pdf_structure_result(),
            "pages": [
                pdf_structure_result()["pages"][0],
            ],
        }

        documents = build_document_results(
            job_records=[first, second],
            manifest_records=[first, second],
            pdf_structure_results={
                "/input/document.pdf": structure
            },
        )

        self.assertIn(
            "pdf_structure",
            documents[0].page(1).metadata,
        )
        self.assertNotIn(
            "pdf_structure",
            documents[0].page(2).metadata,
        )

    def test_pdf_structure_warnings_none_and_bad_counts_are_safe(self):
        record = done_record(
            source_path="/input/document.pdf",
            item_name="document_page_1",
            page_number=1,
            ordinal=1,
        )
        structure = {
            **pdf_structure_result(),
            "warnings": None,
            "summary": {
                "text_fragments": "nicht numerisch",
                "overlay_candidates": -5,
                "text_overlay_overlaps": None,
                "annotations": object(),
            },
            "pages": [
                {
                    **pdf_structure_result()["pages"][0],
                    "warnings": None,
                    "text_fragment_count": "nicht numerisch",
                    "overlay_candidate_count": -7,
                    "overlay_candidates": [
                        {
                            "bbox": [
                                float("inf"),
                                1,
                                2,
                                3,
                            ],
                            "fill_color_class": (
                                "SENSITIVE TEST VALUE"
                            ),
                        }
                    ],
                    "structure": {
                        "warnings": None,
                        "annotation_count": object(),
                    },
                }
            ],
        }

        documents = build_document_results(
            job_records=[record],
            manifest_records=[record],
            pdf_structure_results={
                "/input/document.pdf": structure
            },
        )

        page_structure = documents[0].page(1).metadata[
            "pdf_structure"
        ]

        self.assertEqual(
            page_structure["warning_count"],
            0,
        )
        self.assertEqual(
            page_structure["text_fragment_count"],
            0,
        )
        self.assertEqual(
            page_structure["overlay_candidate_count"],
            0,
        )
        self.assertEqual(
            page_structure["overlay_candidates_sample"],
            [],
        )

    def test_pdf_structure_unknown_fields_are_not_copied(self):
        record = done_record(
            source_path="/input/document.pdf",
            item_name="document_page_1",
            page_number=1,
            ordinal=1,
        )

        documents = build_document_results(
            job_records=[record],
            manifest_records=[record],
            pdf_structure_results={
                "/input/document.pdf": pdf_structure_result()
            },
        )

        serialized = json.dumps(
            documents[0].to_dict(),
            ensure_ascii=False,
        )

        self.assertNotIn(
            "unexpected_secret",
            serialized,
        )
        self.assertNotIn(
            "SENSITIVE TEST VALUE",
            serialized,
        )

    def test_repeated_pdf_structure_findings_do_not_escalate(self):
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
            pdf_structure_results={
                "/input/document.pdf": pdf_structure_result()
            },
        )

        cross_codes = {
            finding.code
            for finding in documents[0].cross_page_findings
        }

        self.assertNotIn(
            "repeated:pdf_structure_inventory",
            cross_codes,
        )
        self.assertNotIn(
            documents[0].verdict,
            {
                AnalysisVerdict.UNSAFE,
                AnalysisVerdict.SUSPICIOUS,
            },
        )

    def test_repeated_pdf_text_overlay_pages_create_cross_page_finding(self):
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
        structure = pdf_structure_result()
        structure["pages"][1] = {
            **structure["pages"][1],
            "overlay_candidate_count": 1,
            "text_overlay_overlap_count": 1,
            "text_overlay_overlaps": [
                {
                    "overlap_ratio": 0.5,
                    "rectangle_painted_after_text": True,
                    "geometry_estimated": True,
                    "extracted_text": "SENSITIVE TEST VALUE",
                }
            ],
            "pdf_recoverability": {
                **structure["pages"][0]["pdf_recoverability"],
                "page_number": 2,
            },
        }

        documents = build_document_results(
            job_records=[second, first],
            manifest_records=[first, second],
            pdf_structure_results={
                "/input/document.pdf": structure
            },
        )

        findings = {
            finding.code: finding
            for finding in documents[0].cross_page_findings
        }

        self.assertNotIn(
            "repeated:pdf_text_overlay_candidates",
            findings,
        )
        self.assertEqual(
            findings[
                "pdf_repeated_text_overlay_candidates"
            ].pages,
            (1, 2),
        )
        self.assertEqual(
            findings[
                "pdf_multi_page_recoverable_text"
            ].pages,
            (1, 2),
        )
        self.assertNotIn(
            documents[0].verdict,
            {
                AnalysisVerdict.UNSAFE,
                AnalysisVerdict.SUSPICIOUS,
            },
        )

    def test_pdf_mixed_overlay_pattern_separates_page_lists(self):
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
        structure = pdf_structure_result()
        structure["pages"][1] = {
            **structure["pages"][1],
            "overlay_candidate_count": 0,
            "text_overlay_overlap_count": 0,
        }

        documents = build_document_results(
            job_records=[first, second],
            manifest_records=[first, second],
            pdf_structure_results={
                "/input/document.pdf": structure
            },
        )

        summary = documents[0].metadata[
            "pdf_structure_document_summary"
        ]
        findings = {
            finding.code: finding
            for finding in documents[0].cross_page_findings
        }

        self.assertEqual(
            summary["overlay_candidate_pages"],
            [1],
        )
        self.assertEqual(
            findings[
                "pdf_mixed_overlay_candidate_pattern"
            ].metadata["pages_with_overlay_candidates"],
            [1],
        )
        self.assertEqual(
            findings[
                "pdf_mixed_overlay_candidate_pattern"
            ].metadata["pages_without_overlay_candidates"],
            [2],
        )

    def test_page_without_inventory_is_not_without_overlay(self):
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
        structure = {
            **pdf_structure_result(),
            "pages": [
                pdf_structure_result()["pages"][0],
            ],
        }

        documents = build_document_results(
            job_records=[first, second],
            manifest_records=[first, second],
            pdf_structure_results={
                "/input/document.pdf": structure
            },
        )

        cross_codes = {
            finding.code
            for finding in documents[0].cross_page_findings
        }

        self.assertNotIn(
            "pdf_mixed_overlay_candidate_pattern",
            cross_codes,
        )

    def test_skipped_pdf_structure_page_is_not_without_overlay(self):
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
        structure = pdf_structure_result()
        structure["pages"][1] = {
            **structure["pages"][1],
            "analysis_skipped": True,
            "overlay_candidate_count": 0,
            "text_overlay_overlap_count": 0,
        }

        documents = build_document_results(
            job_records=[first, second],
            manifest_records=[first, second],
            pdf_structure_results={
                "/input/document.pdf": structure
            },
        )

        summary = documents[0].metadata[
            "pdf_structure_document_summary"
        ]
        cross_codes = {
            finding.code
            for finding in documents[0].cross_page_findings
        }

        self.assertEqual(
            summary["skipped_or_unavailable_pages"],
            [2],
        )
        self.assertNotIn(
            "pdf_mixed_overlay_candidate_pattern",
            cross_codes,
        )

    def test_missing_pdf_structure_page_creates_document_coverage_finding(self):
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
        structure = {
            **pdf_structure_result(),
            "pages": [
                pdf_structure_result()["pages"][0],
            ],
        }

        documents = build_document_results(
            job_records=[first, second],
            manifest_records=[first, second],
            pdf_structure_results={
                "/input/document.pdf": structure
            },
        )

        summary = documents[0].metadata[
            "pdf_structure_document_summary"
        ]
        findings = {
            finding.code: finding
            for finding in documents[0].cross_page_findings
        }

        self.assertFalse(summary["coverage_complete"])
        self.assertEqual(
            summary["missing_inventory_pages"],
            [2],
        )
        self.assertEqual(
            findings[
                "pdf_structure_coverage_incomplete"
            ].pages,
            (2,),
        )

    def test_full_pdf_structure_coverage_is_reported(self):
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
            job_records=[second, first],
            manifest_records=[first, second],
            pdf_structure_results={
                "/input/document.pdf": pdf_structure_result()
            },
        )

        summary = documents[0].metadata[
            "pdf_structure_document_summary"
        ]

        self.assertTrue(summary["coverage_complete"])
        self.assertEqual(summary["selected_pages"], [1, 2])
        self.assertEqual(
            summary["pages_with_inventory"],
            [1, 2],
        )
        self.assertEqual(
            summary["missing_inventory_pages"],
            [],
        )

    def test_selected_pdf_pages_do_not_mark_unselected_pages_missing_inventory(self):
        manifest_records = [
            done_record(
                source_path="/input/document.pdf",
                item_name=f"document_page_{page_number}",
                page_number=page_number,
                ordinal=page_number,
            )
            for page_number in range(1, 5)
        ]
        selected = [
            manifest_records[1],
            manifest_records[3],
        ]
        base_pages = pdf_structure_result()["pages"]
        structure = {
            **pdf_structure_result(),
            "page_count": 4,
            "pages": [
                {
                    **base_pages[0],
                    "page_number": 2,
                    "overlay_candidate_count": 1,
                },
                {
                    **base_pages[1],
                    "page_number": 4,
                    "overlay_candidate_count": 0,
                },
            ],
        }

        documents = build_document_results(
            job_records=selected,
            manifest_records=manifest_records,
            pdf_structure_results={
                "/input/document.pdf": structure
            },
        )

        summary = documents[0].metadata[
            "pdf_structure_document_summary"
        ]

        self.assertEqual(summary["expected_page_count"], 4)
        self.assertEqual(summary["selected_page_count"], 2)
        self.assertEqual(summary["selected_pages"], [2, 4])
        self.assertTrue(summary["coverage_complete"])
        self.assertEqual(summary["missing_inventory_pages"], [])
        self.assertEqual(
            documents[0].missing_pages,
            (1, 3),
        )

    def test_pdf_structure_summary_and_findings_are_order_stable(self):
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
        structure = pdf_structure_result()
        reversed_structure = {
            **structure,
            "pages": list(reversed(structure["pages"])),
        }

        ordered = build_document_results(
            job_records=[first, second],
            manifest_records=[first, second],
            pdf_structure_results={
                "/input/document.pdf": structure
            },
        )[0]
        reversed_result = build_document_results(
            job_records=[second, first],
            manifest_records=[second, first],
            pdf_structure_results={
                "/input/document.pdf": reversed_structure
            },
        )[0]

        self.assertEqual(
            ordered.metadata["pdf_structure_document_summary"],
            reversed_result.metadata[
                "pdf_structure_document_summary"
            ],
        )
        self.assertEqual(
            [
                finding.to_dict()
                for finding in ordered.cross_page_findings
            ],
            [
                finding.to_dict()
                for finding in reversed_result.cross_page_findings
            ],
        )

    def test_many_pdf_page_references_are_limited_transparently(self):
        page_count = 205
        records = [
            done_record(
                source_path="/input/document.pdf",
                item_name=f"document_page_{page_number}",
                page_number=page_number,
                ordinal=page_number,
            )
            for page_number in range(1, page_count + 1)
        ]
        template = pdf_structure_result()["pages"][0]
        structure = {
            **pdf_structure_result(),
            "page_count": page_count,
            "pages": [
                {
                    **template,
                    "page_number": page_number,
                    "overlay_candidate_count": 1,
                    "text_overlay_overlap_count": 1,
                }
                for page_number in range(1, page_count + 1)
            ],
        }

        document = build_document_results(
            job_records=records,
            manifest_records=records,
            pdf_structure_results={
                "/input/document.pdf": structure
            },
        )[0]
        summary = document.metadata[
            "pdf_structure_document_summary"
        ]
        findings = {
            finding.code: finding
            for finding in document.cross_page_findings
        }
        repeated = findings[
            "pdf_repeated_text_overlay_candidates"
        ]

        self.assertEqual(summary["selected_page_count"], page_count)
        self.assertEqual(len(summary["selected_pages"]), 200)
        self.assertTrue(summary["page_references_truncated"])
        self.assertEqual(len(repeated.pages), 200)
        self.assertEqual(
            repeated.metadata["page_count"],
            page_count,
        )
        self.assertTrue(
            repeated.metadata["page_references_truncated"]
        )
        self.assertNotIn(
            "repeated:pdf_structure_inventory",
            findings,
        )

    def test_pdf_document_summary_does_not_copy_unknown_text_fields(self):
        record = done_record(
            source_path="/input/document.pdf",
            item_name="document_page_1",
            page_number=1,
            ordinal=1,
        )

        documents = build_document_results(
            job_records=[record],
            manifest_records=[record],
            pdf_structure_results={
                "/input/document.pdf": pdf_structure_result()
            },
        )

        serialized = json.dumps(
            documents[0].to_dict(),
            ensure_ascii=False,
            sort_keys=True,
        )

        self.assertIn(
            "pdf_structure_document_summary",
            documents[0].metadata,
        )
        self.assertNotIn(
            "SENSITIVE TEST VALUE",
            serialized,
        )
        self.assertNotIn('"extracted_text":', serialized)
        self.assertNotIn("unexpected_secret", serialized)

    def test_pdf_cross_page_findings_keep_non_pdf_generic_patterns(self):
        first = done_record(
            source_path="/input/document.pdf",
            item_name="document_page_1",
            page_number=1,
            ordinal=1,
            regions=[{"x": 1, "y": 2, "w": 3, "h": 4}],
        )
        second = done_record(
            source_path="/input/document.pdf",
            item_name="document_page_2",
            page_number=2,
            ordinal=2,
            regions=[{"x": 5, "y": 6, "w": 7, "h": 8}],
        )

        documents = build_document_results(
            job_records=[first, second],
            manifest_records=[first, second],
            pdf_structure_results={
                "/input/document.pdf": pdf_structure_result()
            },
        )

        cross_codes = [
            finding.code
            for finding in documents[0].cross_page_findings
        ]

        self.assertNotIn(
            "repeated:pdf_structure_inventory",
            cross_codes,
        )
        self.assertIn(
            "repeated:dark_regions_detected",
            cross_codes,
        )
        self.assertEqual(
            len(cross_codes),
            len(set(cross_codes)),
        )


if __name__ == "__main__":
    unittest.main()
