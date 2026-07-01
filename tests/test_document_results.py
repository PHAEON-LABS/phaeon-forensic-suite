from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from forensic_suite.core.document_results import (
    AnalysisVerdict,
    CrossPageFinding,
    DocumentAnalysisResult,
    EvidenceLevel,
    Finding,
    FindingSeverity,
    PageAnalysisResult,
)


def make_finding(
    *,
    code: str = "example",
    severity: FindingSeverity = FindingSeverity.LOW,
    evidence: EvidenceLevel = EvidenceLevel.POSSIBLE,
) -> Finding:
    return Finding(
        code=code,
        title="Testbefund",
        message="Technischer Testbefund.",
        severity=severity,
        evidence=evidence,
        source="unit_test",
        confidence=0.8,
    )


class DocumentResultTests(unittest.TestCase):
    def test_secure_pages_produce_secure_document(self):
        result = DocumentAnalysisResult.build(
            source_name="document.pdf",
            pages=(
                PageAnalysisResult(page_number=1),
                PageAnalysisResult(page_number=2),
            ),
            expected_pages=2,
        )

        self.assertEqual(
            result.verdict,
            AnalysisVerdict.SECURE,
        )
        self.assertEqual(result.total_pages, 2)
        self.assertEqual(result.missing_pages, ())

    def test_one_unsafe_page_makes_document_unsafe(self):
        unsafe = make_finding(
            severity=FindingSeverity.HIGH,
            evidence=EvidenceLevel.CONFIRMED,
        )

        result = DocumentAnalysisResult.build(
            source_name="document.pdf",
            pages=(
                PageAnalysisResult(page_number=1),
                PageAnalysisResult(
                    page_number=2,
                    findings=(unsafe,),
                ),
                PageAnalysisResult(page_number=3),
            ),
            expected_pages=3,
        )

        self.assertEqual(
            result.verdict,
            AnalysisVerdict.UNSAFE,
        )
        self.assertEqual(result.critical_pages, (2,))

    def test_suspicious_page_is_not_hidden_by_secure_pages(self):
        suspicious = make_finding(
            severity=FindingSeverity.MEDIUM,
            evidence=EvidenceLevel.POSSIBLE,
        )

        result = DocumentAnalysisResult.build(
            source_name="scan.pdf",
            pages=(
                PageAnalysisResult(page_number=1),
                PageAnalysisResult(
                    page_number=2,
                    findings=(suspicious,),
                ),
                PageAnalysisResult(page_number=3),
            ),
        )

        self.assertEqual(
            result.verdict,
            AnalysisVerdict.SUSPICIOUS,
        )

    def test_missing_page_makes_document_inconclusive(self):
        result = DocumentAnalysisResult.build(
            source_name="scan.pdf",
            pages=(
                PageAnalysisResult(page_number=1),
                PageAnalysisResult(page_number=3),
            ),
            expected_pages=3,
        )

        self.assertEqual(result.missing_pages, (2,))
        self.assertEqual(
            result.verdict,
            AnalysisVerdict.INCONCLUSIVE,
        )

    def test_page_error_becomes_document_inconclusive(self):
        result = DocumentAnalysisResult.build(
            source_name="scan.pdf",
            pages=(
                PageAnalysisResult(
                    page_number=1,
                    errors=("Renderfehler",),
                ),
                PageAnalysisResult(page_number=2),
            ),
        )

        self.assertEqual(
            result.page(1).verdict,
            AnalysisVerdict.ERROR,
        )
        self.assertEqual(
            result.verdict,
            AnalysisVerdict.INCONCLUSIVE,
        )

    def test_repeated_finding_becomes_cross_page_finding(self):
        repeated = make_finding(
            code="overlay_text",
            severity=FindingSeverity.HIGH,
            evidence=EvidenceLevel.PROBABLE,
        )

        result = DocumentAnalysisResult.build(
            source_name="document.pdf",
            pages=(
                PageAnalysisResult(
                    page_number=1,
                    findings=(repeated,),
                ),
                PageAnalysisResult(
                    page_number=4,
                    findings=(repeated,),
                ),
            ),
            expected_pages=4,
        )

        codes = {
            finding.code
            for finding in result.cross_page_findings
        }

        self.assertIn(
            "repeated:overlay_text",
            codes,
        )

    def test_mixed_redaction_methods_are_recorded(self):
        result = DocumentAnalysisResult.build(
            source_name="document.pdf",
            pages=(
                PageAnalysisResult(
                    page_number=1,
                    metadata={
                        "redaction_methods": [
                            "vector_overlay"
                        ]
                    },
                ),
                PageAnalysisResult(
                    page_number=2,
                    metadata={
                        "redaction_methods": [
                            "raster_paint"
                        ]
                    },
                ),
            ),
        )

        codes = {
            finding.code
            for finding in result.cross_page_findings
        }

        self.assertIn(
            "mixed_redaction_methods",
            codes,
        )
        self.assertEqual(
            result.verdict,
            AnalysisVerdict.SECURE,
        )

    def test_contradictory_states_make_document_suspicious(self):
        result = DocumentAnalysisResult.build(
            source_name="document.pdf",
            pages=(
                PageAnalysisResult(
                    page_number=1,
                    metadata={
                        "declared_redaction_state": "secure"
                    },
                ),
                PageAnalysisResult(
                    page_number=2,
                    metadata={
                        "declared_redaction_state": "unsafe"
                    },
                ),
            ),
        )

        self.assertEqual(
            result.verdict,
            AnalysisVerdict.SUSPICIOUS,
        )

    def test_additional_info_cross_page_finding_keeps_unsafe_verdict(self):
        unsafe = make_finding(
            severity=FindingSeverity.HIGH,
            evidence=EvidenceLevel.CONFIRMED,
        )
        neutral_cross_page = CrossPageFinding(
            code="pdf_structure_coverage_incomplete",
            title="Unvollständige PDF-Strukturabdeckung",
            message="Technischer Abdeckungshinweis.",
            pages=(1,),
            severity=FindingSeverity.INFO,
            evidence=EvidenceLevel.CONFIRMED,
            source="pdf_structure",
        )

        result = DocumentAnalysisResult.build(
            source_name="document.pdf",
            pages=(
                PageAnalysisResult(
                    page_number=1,
                    findings=(unsafe,),
                ),
            ),
            additional_cross_page_findings=(
                neutral_cross_page,
            ),
        )

        self.assertEqual(
            result.verdict,
            AnalysisVerdict.UNSAFE,
        )

    def test_additional_info_cross_page_finding_keeps_suspicious_verdict(self):
        suspicious = make_finding(
            severity=FindingSeverity.MEDIUM,
            evidence=EvidenceLevel.POSSIBLE,
        )
        neutral_cross_page = CrossPageFinding(
            code="pdf_mixed_overlay_candidate_pattern",
            title="Gemischtes PDF-Overlay-Muster",
            message="Technischer Musterhinweis.",
            pages=(1,),
            severity=FindingSeverity.INFO,
            evidence=EvidenceLevel.POSSIBLE,
            source="pdf_structure",
        )

        result = DocumentAnalysisResult.build(
            source_name="document.pdf",
            pages=(
                PageAnalysisResult(
                    page_number=1,
                    findings=(suspicious,),
                ),
            ),
            additional_cross_page_findings=(
                neutral_cross_page,
            ),
        )

        self.assertEqual(
            result.verdict,
            AnalysisVerdict.SUSPICIOUS,
        )

    def test_build_accepts_previous_keyword_arguments(self):
        result = DocumentAnalysisResult.build(
            source_name="document.pdf",
            pages=(PageAnalysisResult(page_number=1),),
            expected_pages=1,
            metadata={"case": "compatibility"},
            detect_patterns=False,
        )

        self.assertEqual(result.total_pages, 1)
        self.assertEqual(
            result.metadata["case"],
            "compatibility",
        )
        self.assertEqual(result.cross_page_findings, ())

    def test_page_lookup_preserves_page_details(self):
        finding = make_finding()

        result = DocumentAnalysisResult.build(
            source_name="photo-set",
            pages=(
                PageAnalysisResult(
                    page_number=7,
                    findings=(finding,),
                    source_kind="photo",
                    image_size=(1600, 1200),
                ),
            ),
        )

        page = result.page(7)

        self.assertEqual(page.source_kind, "photo")
        self.assertEqual(page.image_size, (1600, 1200))
        self.assertEqual(page.findings[0].code, "example")

    def test_duplicate_page_numbers_are_rejected(self):
        with self.assertRaises(ValueError):
            DocumentAnalysisResult.build(
                source_name="document.pdf",
                pages=(
                    PageAnalysisResult(page_number=1),
                    PageAnalysisResult(page_number=1),
                ),
            )

    def test_json_roundtrip_preserves_result(self):
        finding = Finding(
            code="text_under_overlay",
            title="Text unter Überlagerung",
            message="Textobjekt bleibt vorhanden.",
            severity=FindingSeverity.CRITICAL,
            evidence=EvidenceLevel.CONFIRMED,
            source="pdf_structure",
            confidence=0.99,
            region=(10, 20, 300, 80),
            metadata={"object_id": 12},
        )

        original = DocumentAnalysisResult.build(
            source_name="document.pdf",
            pages=(
                PageAnalysisResult(
                    page_number=1,
                    findings=(finding,),
                    source_kind="pdf",
                    image_size=(2480, 3508),
                ),
            ),
            expected_pages=1,
            metadata={"case": "test"},
        )

        restored = DocumentAnalysisResult.from_json(
            original.to_json()
        )

        self.assertEqual(
            restored.to_dict(),
            original.to_dict(),
        )

    def test_atomic_json_write(self):
        result = DocumentAnalysisResult.build(
            source_name="document.pdf",
            pages=(PageAnalysisResult(page_number=1),),
        )

        with tempfile.TemporaryDirectory(
            prefix="forensic-result-"
        ) as temporary:
            target = Path(temporary) / "result.json"
            result.write_json(target)

            payload = json.loads(
                target.read_text(encoding="utf-8")
            )

            self.assertEqual(
                payload["verdict"],
                "secure",
            )
            self.assertFalse(
                target.with_suffix(".json.tmp").exists()
            )

    def test_invalid_confidence_is_rejected(self):
        with self.assertRaises(ValueError):
            Finding(
                code="invalid",
                title="Ungültig",
                message="Ungültige Konfidenz.",
                severity=FindingSeverity.LOW,
                evidence=EvidenceLevel.POSSIBLE,
                source="unit_test",
                confidence=1.5,
            )

    def test_critical_pages_are_sorted_by_priority(self):
        suspicious = make_finding(
            code="suspicious",
            severity=FindingSeverity.MEDIUM,
            evidence=EvidenceLevel.POSSIBLE,
        )
        unsafe = make_finding(
            code="unsafe",
            severity=FindingSeverity.HIGH,
            evidence=EvidenceLevel.CONFIRMED,
        )

        result = DocumentAnalysisResult.build(
            source_name="document.pdf",
            pages=(
                PageAnalysisResult(
                    page_number=1,
                    findings=(suspicious,),
                ),
                PageAnalysisResult(
                    page_number=2,
                    errors=("Fehler",),
                ),
                PageAnalysisResult(
                    page_number=3,
                    findings=(unsafe,),
                ),
            ),
        )

        self.assertEqual(
            result.critical_pages,
            (3, 1, 2),
        )

    def test_summary_contains_document_counts(self):
        result = DocumentAnalysisResult.build(
            source_name="document.pdf",
            pages=(
                PageAnalysisResult(page_number=1),
                PageAnalysisResult(
                    page_number=2,
                    errors=("Fehler",),
                ),
            ),
            expected_pages=3,
        )

        self.assertIn(
            "3 Seiten insgesamt",
            result.summary_de,
        )
        self.assertIn(
            "2 analysiert",
            result.summary_de,
        )
        self.assertIn(
            "1 fehlend",
            result.summary_de,
        )


if __name__ == "__main__":
    unittest.main()
