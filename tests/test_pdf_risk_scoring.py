from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from forensic_suite.core.document_results import (
    PageAnalysisResult,
)
from forensic_suite.core.document_history import (
    sanitized_document_history,
)
from forensic_suite.core.pdf_risk_scoring import (
    score_pdf_document_structure,
    score_pdf_page_structure,
)
from forensic_suite.core.pdf_structure_integration import (
    pdf_structure_document_summary,
    sanitized_pdf_page_structure,
)
from forensic_suite.core.pdf_validation_corpus import (
    PDF_TEXT_MARKER,
    generate_corpus,
)
from forensic_suite.engines.pdf_structure import (
    analyze_pdf_structure,
)


FORBIDDEN_WORDING = (
    "confirmed reconstruction",
    "confirmed manipulation",
    "bestaetigte rekonstruktion",
    "bestaetigte manipulation",
    "bewiesene manipulation",
)


def corpus_risks(root: Path) -> dict[str, dict]:
    generated = generate_corpus(
        root
        / "fixtures"
        / "generated"
        / "pdf_validation_corpus"
    )
    results = {}

    for item in generated:
        path = (
            root
            / "fixtures"
            / "generated"
            / "pdf_validation_corpus"
            / str(item["file_name"])
        )
        analysis = analyze_pdf_structure(path)
        pages = []

        for page in analysis["pages"]:
            structure = sanitized_pdf_page_structure(page)
            risk = score_pdf_page_structure(structure)
            pages.append(
                PageAnalysisResult(
                    page_number=int(page["page_number"]),
                    source_kind="pdf",
                    metadata={
                        "pdf_structure": structure,
                        "pdf_structure_risk": risk,
                    },
                )
            )

        summary = pdf_structure_document_summary(
            pages=tuple(pages),
            expected_pages=int(analysis["page_count"]),
        )
        results[str(item["name"])] = {
            "pages": [
                page.metadata["pdf_structure_risk"]
                for page in pages
            ],
            "document": score_pdf_document_structure(
                summary=summary,
                pages=tuple(pages),
                document_history=sanitized_document_history(
                    analysis.get("document_history")
                ),
            ),
            "document_history": sanitized_document_history(
                analysis.get("document_history")
            ),
        }

    return results


class PdfRiskScoringTests(unittest.TestCase):
    def test_overlay_corpus_cases_are_suspicious_or_unsafe(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-risk-"
        ) as temporary:
            risks = corpus_risks(Path(temporary))

        for name in (
            "black_overlay_redaction",
            "white_overlay_redaction",
            "form_xobject_overlay",
        ):
            self.assertIn(
                risks[name]["pages"][0]["level"],
                {"suspicious", "unsafe"},
            )

    def test_rectangle_before_text_is_review_not_suspicious(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-risk-"
        ) as temporary:
            risks = corpus_risks(Path(temporary))

        page_risk = risks["rectangle_before_text"]["pages"][0]

        self.assertEqual(page_risk["level"], "review")
        self.assertEqual(
            page_risk["signals"]["text_overlay_overlaps"],
            0,
        )
        self.assertEqual(
            page_risk["signals"][
                "recoverable_text_fragments"
            ],
            0,
        )

    def test_transparent_rectangle_is_review_not_unsafe(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-risk-"
        ) as temporary:
            risks = corpus_risks(Path(temporary))

        page_risk = risks["transparent_rectangle"]["pages"][0]

        self.assertEqual(page_risk["level"], "review")
        self.assertNotEqual(page_risk["level"], "unsafe")
        self.assertEqual(
            page_risk["signals"][
                "recoverable_text_fragments"
            ],
            1,
        )
        self.assertGreaterEqual(
            page_risk["signals"]["transparency_states"],
            1,
        )

    def test_form_xobject_is_review_signal(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-risk-"
        ) as temporary:
            risks = corpus_risks(Path(temporary))

        page_risk = risks["form_xobject_background"]["pages"][0]

        self.assertIn(
            page_risk["level"],
            {"review", "suspicious"},
        )
        self.assertEqual(
            page_risk["signals"]["text_overlay_overlaps"],
            0,
        )
        self.assertGreaterEqual(
            page_risk["signals"]["form_xobjects"],
            1,
        )

    def test_expanded_structure_signals_are_conservative(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-risk-"
        ) as temporary:
            risks = corpus_risks(Path(temporary))

        mask_risk = risks[
            "soft_mask_image_mask_marker"
        ]["pages"][0]
        layer_risk = risks[
            "optional_content_group_marker"
        ]["pages"][0]

        self.assertIn(
            mask_risk["level"],
            {"review", "suspicious"},
        )
        self.assertNotEqual(mask_risk["level"], "unsafe")
        self.assertGreaterEqual(
            mask_risk["signals"]["soft_masks"],
            1,
        )
        self.assertGreaterEqual(
            mask_risk["signals"]["image_masks"],
            1,
        )
        self.assertGreaterEqual(
            layer_risk["signals"]["optional_content_groups"],
            1,
        )

    def test_document_history_signals_are_conservative(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-risk-"
        ) as temporary:
            risks = corpus_risks(Path(temporary))

        embedded = risks["embedded_file_marker"]
        javascript = risks["document_javascript_action_marker"]
        metadata = risks["metadata_timestamp_inconsistency"]

        for item in (embedded, javascript, metadata):
            self.assertIn(
                item["document"]["level"],
                {"review", "suspicious"},
            )
            self.assertNotEqual(item["document"]["level"], "unsafe")
            self.assertGreaterEqual(
                item["document"]["signals"][
                    "document_history_signals"
                ],
                1,
            )

        self.assertGreaterEqual(
            embedded["document"]["signals"]["embedded_files"],
            1,
        )
        self.assertGreaterEqual(
            javascript["document"]["signals"][
                "javascript_actions"
            ],
            1,
        )
        self.assertEqual(
            metadata["document"]["signals"][
                "timestamp_inconsistencies"
            ],
            1,
        )

    def test_repeated_overlay_escalates_document_risk(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-risk-"
        ) as temporary:
            risks = corpus_risks(Path(temporary))

        repeated = risks["multi_page_repeated_overlay"]
        max_page_score = max(
            page["score"]
            for page in repeated["pages"]
        )

        self.assertGreater(
            repeated["document"]["score"],
            max_page_score,
        )
        self.assertEqual(
            repeated["document"]["signals"][
                "recoverable_text_pages"
            ],
            3,
        )
        self.assertIn(
            repeated["document"]["level"],
            {"suspicious", "unsafe"},
        )

    def test_scoring_output_is_deterministic(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-risk-a-"
        ) as first, tempfile.TemporaryDirectory(
            prefix="forensic-pdf-risk-b-"
        ) as second:
            first_risks = corpus_risks(Path(first))
            second_risks = corpus_risks(Path(second))

        self.assertEqual(first_risks, second_risks)

    def test_scoring_is_privacy_safe_and_careful(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-pdf-risk-"
        ) as temporary:
            root = Path(temporary)
            risks = corpus_risks(root)
            serialized = json.dumps(
                risks,
                ensure_ascii=False,
                sort_keys=True,
            )

        lowered = serialized.lower()

        self.assertNotIn(PDF_TEXT_MARKER, serialized)
        self.assertNotIn(str(root), serialized)

        for phrase in FORBIDDEN_WORDING:
            self.assertNotIn(phrase, lowered)

        self.assertIn("not proof of manipulation", lowered)
        self.assertIn(
            "recoverable text was detected because text data "
            "remains present behind a later visual overlay",
            lowered,
        )


if __name__ == "__main__":
    unittest.main()
