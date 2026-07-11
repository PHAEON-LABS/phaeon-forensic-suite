from __future__ import annotations

import json
import unittest

from forensic_suite.core.document_aggregation import (
    build_document_results,
)
from forensic_suite.core.forensic_mode import (
    forensic_mode_policy,
)
from forensic_suite.core.forensic_workspace import (
    DOCUMENT_HISTORY,
    EVIDENCE_AREAS,
    EXTENSION_POINTS,
    IMAGE_FORENSICS,
    IMAGE_MANIPULATION,
    IMAGE_RECOVERABILITY,
    PDF_RECOVERABILITY,
    UNIFIED_WORKSPACE,
    EXPLAINABLE_FORENSICS,
    FORENSIC_CORRELATION,
    FORENSIC_CONFIDENCE,
    INVESTIGATION_ENGINE,
    build_forensic_workspace_metadata,
    sanitized_forensic_workspace,
)

from tests.test_document_aggregation import done_record


class ForensicWorkspaceTests(unittest.TestCase):
    def test_standard_policy_is_privacy_safe(self):
        policy = forensic_mode_policy()

        self.assertFalse(policy.enabled)
        self.assertFalse(policy.raw_content_enabled)
        self.assertFalse(policy.debug_details_enabled)
        self.assertEqual(policy.to_dict()["mode"], "standard")

    def test_forensic_mode_is_explicit_opt_in(self):
        standard = forensic_mode_policy()
        forensic = forensic_mode_policy(forensic_mode=True)

        self.assertFalse(standard.enabled)
        self.assertTrue(forensic.enabled)
        self.assertFalse(forensic.raw_content_enabled)
        self.assertFalse(forensic.debug_details_enabled)

    def test_workspace_model_is_deterministic(self):
        first = build_forensic_workspace_metadata(
            source_kind="pdf",
            selected_pages=[3, 1, 3, "bad"],
            mode_policy=forensic_mode_policy(forensic_mode=True),
        )
        second = build_forensic_workspace_metadata(
            source_kind="pdf",
            selected_pages=[3, 1, 3, "bad"],
            mode_policy=forensic_mode_policy(forensic_mode=True),
        )

        self.assertEqual(first, second)
        self.assertEqual(first["selected_pages"], [1, 3])
        self.assertEqual(
            json.dumps(first, sort_keys=True),
            json.dumps(second, sort_keys=True),
        )

    def test_extension_areas_exist(self):
        self.assertEqual(
            EVIDENCE_AREAS,
            (
                PDF_RECOVERABILITY,
                IMAGE_FORENSICS,
                IMAGE_RECOVERABILITY,
                IMAGE_MANIPULATION,
                DOCUMENT_HISTORY,
                UNIFIED_WORKSPACE,
                EXPLAINABLE_FORENSICS,
                FORENSIC_CORRELATION,
                FORENSIC_CONFIDENCE,
                INVESTIGATION_ENGINE,
            ),
        )

        for area in EVIDENCE_AREAS:
            self.assertIn(area, EXTENSION_POINTS)
            self.assertGreater(
                len(EXTENSION_POINTS[area]),
                0,
            )

    def test_sanitized_workspace_drops_unknown_fields(self):
        payload = build_forensic_workspace_metadata(
            source_kind="pdf",
            selected_pages=[1],
            mode_policy=forensic_mode_policy(forensic_mode=True),
        )
        payload["source_path"] = "/private/case/document.pdf"
        payload["raw_text"] = "SECRET RAW TEXT"
        payload["evidence_areas"][0]["extension_points"].append(
            {
                "id": "raw_pdf_operator_dump",
                "status": "debug",
            }
        )

        sanitized = sanitized_forensic_workspace(payload)
        serialized = json.dumps(
            sanitized,
            sort_keys=True,
            ensure_ascii=False,
        )

        self.assertNotIn("/private/case", serialized)
        self.assertNotIn("SECRET RAW TEXT", serialized)
        self.assertNotIn("raw_pdf_operator_dump", serialized)

    def test_workspace_wording_avoids_unsupported_certainty(self):
        payload = build_forensic_workspace_metadata(
            source_kind="pdf",
            selected_pages=[1],
            mode_policy=forensic_mode_policy(forensic_mode=True),
        )
        lowered = json.dumps(
            payload,
            sort_keys=True,
        ).casefold()

        self.assertNotIn("guaranteed", lowered)
        self.assertNotIn("always", lowered)
        self.assertNotIn("all redactions can be reversed", lowered)
        self.assertNotIn("all redactions are reversible", lowered)

    def test_aggregation_records_standard_workspace(self):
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
        workspace = documents[0].metadata["forensic_workspace"]

        self.assertEqual(workspace["mode"], "standard")
        self.assertFalse(workspace["forensic_mode_enabled"])
        self.assertFalse(workspace["raw_content_enabled"])

    def test_aggregation_records_forensic_workspace(self):
        record = done_record(
            source_path="/input/document.pdf",
            item_name="document_page_1",
            page_number=1,
            ordinal=1,
        )

        documents = build_document_results(
            job_records=[record],
            manifest_records=[record],
            mode_policy=forensic_mode_policy(forensic_mode=True),
        )
        workspace = documents[0].metadata["forensic_workspace"]

        self.assertEqual(workspace["mode"], "forensic")
        self.assertTrue(workspace["forensic_mode_enabled"])
        self.assertFalse(workspace["raw_content_enabled"])
        self.assertEqual(
            [area["area"] for area in workspace["evidence_areas"]],
            list(EVIDENCE_AREAS),
        )


if __name__ == "__main__":
    unittest.main()
