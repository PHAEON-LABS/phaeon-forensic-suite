from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forensic_suite.core.evaluation import EVALUATION_CASES, DOMAINS, _Observation, normalized_case_hash, run_evaluation, write_evaluation_reports
from forensic_suite.core.evaluation_metrics import binary_metrics, compare_baseline, multiclass_metrics

ROOT = Path(__file__).resolve().parents[1]


def _without_runtime_fields(value):
    if isinstance(value, dict):
        return {
            key: _without_runtime_fields(item)
            for key, item in value.items()
            if "runtime" not in key
        }
    if isinstance(value, list):
        return [_without_runtime_fields(item) for item in value]
    return value


class EvaluationTests(unittest.TestCase):
    def test_binary_metrics_and_zero_division(self):
        value = binary_metrics([(True, True), (True, False), (False, True), (False, False)])
        self.assertEqual((value["true_positives"], value["false_positives"], value["true_negatives"], value["false_negatives"]), (1, 1, 1, 1))
        self.assertEqual(value["f1_score"], 0.5)
        self.assertEqual(binary_metrics([])["precision"], 0.0)

    def test_allowed_state_metrics(self):
        value = multiclass_metrics([("high", "medium", frozenset({"medium", "high"})), ("low", "low", frozenset({"low"}))])
        self.assertEqual(value["exact_accuracy"], 0.5)
        self.assertEqual(value["allowed_state_accuracy"], 1.0)

    def test_dataset_ids_fingerprints_order_and_bounds_are_stable(self):
        self.assertEqual(tuple(case.domain for case in EVALUATION_CASES if case.domain not in DOMAINS), ())
        self.assertEqual(len(EVALUATION_CASES), len({case.case_id for case in EVALUATION_CASES}))
        self.assertTrue(all(case.fingerprint == case.fingerprint and len(case.fingerprint) == 64 for case in EVALUATION_CASES))
        self.assertTrue(all(0 < case.runtime_budget_seconds <= 15 for case in EVALUATION_CASES))
        self.assertIn("eval:pdf-recovery:black-overlay", {case.case_id for case in EVALUATION_CASES})
        result = run_evaluation(domains=["pipeline_competition"])
        self.assertEqual([row["case_id"] for row in result["cases"]], sorted(row["case_id"] for row in result["cases"]))

    def test_cross_document_cases_evaluated_and_negative_controls_remain_negative(self):
        result = run_evaluation(domains=["correlation", "pipeline_competition"], repeat=2)
        self.assertEqual(result["status_counts"]["unsupported"], 0)
        self.assertEqual(result["status_counts"]["evaluated"], 11)
        self.assertEqual(result["overall_metrics"]["evaluated"], result["status_counts"]["evaluated"])
        self.assertEqual(result["hard_negative_false_positive_count"], 0)
        self.assertTrue(result["determinism"]["stable"])
        self.assertEqual(result["coverage_percentage"], 100.0)

    def test_skipped_cases_are_not_confusion_matrix_negatives(self):
        result = run_evaluation(max_runtime_seconds=0.001)
        self.assertGreater(result["status_counts"]["skipped"], 0)
        self.assertEqual(result["overall_metrics"]["evaluated"], result["status_counts"]["evaluated"])
        self.assertLess(result["overall_metrics"]["evaluated"], result["case_count"])

    def test_normalized_hash_and_report_privacy(self):
        result = run_evaluation(domains=["pdf_recoverability"], repeat=2)
        self.assertTrue(all(len(row["normalized_output_hash"]) == 64 for row in result["cases"]))
        row = dict(result["cases"][0])
        before = normalized_case_hash(row)
        row["runtime_seconds"] = 999
        self.assertEqual(before, normalized_case_hash(row))
        serialized = json.dumps(result)
        for forbidden in ("/home/", "/private/", "raw_ocr_text", "raw_recovered_text", "raw_pixels", "CORPUS_MARKER_SHOULD_NOT_APPEAR", "evaluation candidate token"):
            self.assertNotIn(forbidden, serialized)
        with tempfile.TemporaryDirectory() as temporary:
            self.assertTrue(all(path.exists() for path in write_evaluation_reports(result, Path(temporary))))

    def test_normalized_outputs_are_stable_across_repeats(self):
        first = run_evaluation(domains=["pipeline_competition"], repeat=1)
        second = run_evaluation(domains=["pipeline_competition"], repeat=3)
        self.assertEqual(
            {row["case_id"]: row["normalized_output_hash"] for row in first["cases"]},
            {row["case_id"]: row["normalized_output_hash"] for row in second["cases"]},
        )
        self.assertIn("macro_average", first["review_state_metrics"])

    def test_report_payload_is_deterministic_except_runtime_fields(self):
        first = run_evaluation(domains=["pipeline_competition"], repeat=2)
        second = run_evaluation(domains=["pipeline_competition"], repeat=2)
        self.assertEqual(_without_runtime_fields(first), _without_runtime_fields(second))

    def test_negative_control_promotion_fails_quality_gate(self):
        observation = _Observation(True, "strong_review_candidate", ("cross_family_support",), (("page_count", 1), ("pipeline_count", 1), ("preset", "test"), ("region_count", 0), ("timeout_count", 0)))
        with patch("forensic_suite.core.evaluation._observe", return_value=observation):
            result = run_evaluation(case_ids=["eval:pipeline:isolated"])
        self.assertEqual(result["hard_negative_false_positive_count"], 1)
        self.assertFalse(result["quality_gates"]["passed"])

    def test_baseline_comparison_detects_regressions(self):
        baseline = {"overall_metrics": {"false_positives": 0, "false_negatives": 0, "precision": 1, "recall": 1, "f1_score": 1}, "runtime": {"total_seconds": 1}, "determinism": {"stable": True}}
        current = {"overall_metrics": {"false_positives": 1, "false_negatives": 1, "precision": .5, "recall": .5, "f1_score": .5}, "runtime": {"total_seconds": 2}, "determinism": {"stable": False}}
        comparison = compare_baseline(current, baseline)
        self.assertTrue(comparison["regression"])
        self.assertIn("determinism_regression", comparison["reasons"])

    def test_case_level_baseline_regressions_are_reported(self):
        baseline = {"overall_metrics": {}, "cases": [{"case_id": "negative", "status": "evaluated", "expected_label": False, "observed_label": False}]}
        current = {"overall_metrics": {}, "cases": [{"case_id": "negative", "status": "evaluated", "expected_label": False, "observed_label": True}]}
        comparison = compare_baseline(current, baseline)
        self.assertEqual(comparison["new_false_positive_case_ids"], ["negative"])

    def test_runtime_diagnostics_are_bounded_and_wording_is_cautious(self):
        result = run_evaluation(domains=["pipeline_competition"], repeat=2)
        self.assertLessEqual(result["performance"]["pipeline_count"], 8)
        self.assertEqual(result["performance"]["timeout_count"], 0)
        self.assertIn("does not establish", result["notice"].lower())
        self.assertTrue(all(row["runtime_budget_seconds"] <= 30 for row in result["cases"]))

    def test_generated_reports_are_ignored(self):
        completed = subprocess.run(["git", "check-ignore", "reports/evaluation/evaluation.json"], cwd=ROOT, capture_output=True, text=True, check=False)
        self.assertEqual(completed.returncode, 0)

    def test_cli_does_not_overwrite_its_baseline(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            baseline = output / "evaluation.json"
            baseline.write_text("baseline sentinel\n", encoding="utf-8")
            completed = subprocess.run(
                [str(ROOT / "forensic_evaluate.py"), "--baseline", str(baseline), "--output-dir", str(output)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertEqual(baseline.read_text(encoding="utf-8"), "baseline sentinel\n")


if __name__ == "__main__":
    unittest.main()
