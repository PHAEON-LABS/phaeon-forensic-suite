from __future__ import annotations

import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
AUDIT_JSON = ROOT / "docs" / "unredacter-integration-audit.json"
AUDIT_MD = ROOT / "docs" / "unredacter-integration-audit.md"


class UnredacterAuditTests(unittest.TestCase):
    def setUp(self):
        self.raw_json = AUDIT_JSON.read_text(encoding="utf-8")
        self.audit = json.loads(self.raw_json)
        self.markdown = AUDIT_MD.read_text(encoding="utf-8")

    def test_audit_classification_is_deterministic_and_complete(self):
        allowed = set(self.audit["classifications"])
        capabilities = self.audit["capabilities"]
        self.assertEqual(
            [item["id"] for item in capabilities],
            [item["id"] for item in json.loads(self.raw_json)["capabilities"]],
        )
        self.assertEqual(len(capabilities), len({item["id"] for item in capabilities}))
        self.assertTrue(all(item["classification"] in allowed for item in capabilities))
        self.assertEqual(allowed, {
            "already_supported", "stronger_in_forensic_suite", "useful_candidate",
            "needs_rewrite", "unsafe_or_unreliable",
            "license_or_dependency_review_required", "not_relevant",
        })

    def test_audit_is_privacy_safe_and_copies_no_sample_or_source(self):
        combined = self.raw_json + self.markdown
        self.assertIsNone(re.search(r"/(?:home|Users)/[^\s\"']+", combined))
        self.assertNotIn("data:image/", combined)
        self.assertNotIn("secret.png", combined)
        self.assertNotIn("guessable_characters =", combined)
        self.assertFalse(self.audit["license"]["code_copied"])
        self.assertFalse(self.audit["integration_decision"]["code_integrated"])

    def test_candidate_is_quarantined_and_wording_is_cautious(self):
        candidate = self.audit["candidate_evaluation"]
        self.assertEqual(candidate["phase_1_result"], "quarantined_for_future_research")
        self.assertEqual(self.audit["integration_decision"]["candidate_count"], 1)
        combined = (self.raw_json + self.markdown).casefold()
        for unsupported in (
            "guaranteed recovery", "confirmed reconstruction",
            "all redactions are reversible",
        ):
            self.assertNotIn(unsupported, combined)


if __name__ == "__main__":
    unittest.main()
