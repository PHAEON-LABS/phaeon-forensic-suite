from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from forensic_suite.core.benchmark import (
    BENCHMARK_CASES,
    DIFFICULTIES,
    DOMAINS,
    compare_benchmark_baseline,
    fixture_fingerprint,
    run_benchmark,
    write_benchmark_reports,
)


ROOT = Path(__file__).resolve().parents[1]


class BenchmarkTests(unittest.TestCase):
    def test_ids_domains_difficulties_and_fingerprints_are_stable(self):
        ids = [case.case_id for case in BENCHMARK_CASES]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(case.domain in DOMAINS for case in BENCHMARK_CASES))
        self.assertTrue(all(case.difficulty in DIFFICULTIES for case in BENCHMARK_CASES))
        for case in BENCHMARK_CASES:
            self.assertEqual(case.fingerprint, case.fingerprint)
            self.assertEqual(len(case.fingerprint), 64)

    def test_fixture_generation_is_deterministic(self):
        selected = [
            next(case for case in BENCHMARK_CASES if case.fixture_generator == name)
            for name in ("small_partial_overlay", "blurred_noisy_text", "tiled_pattern")
        ]
        for case in selected:
            self.assertEqual(fixture_fingerprint(case), fixture_fingerprint(case))

    def test_filtering_and_ordering_are_deterministic(self):
        result = run_benchmark(domains=["pipeline_competition"], difficulties=["hard", "adversarial"], repeat=1)
        self.assertTrue(all(row["domain"] == "pipeline_competition" for row in result["cases"]))
        self.assertTrue(all(row["difficulty"] in {"hard", "adversarial"} for row in result["cases"]))
        self.assertEqual([row["case_id"] for row in result["cases"]], sorted(row["case_id"] for row in result["cases"]))

    def test_ambiguous_cases_use_allowed_outcomes_not_binary_metrics(self):
        result = run_benchmark(case_ids=["bench:pdf-visual:slight-offset"], repeat=2)
        self.assertEqual(result["ambiguous_metrics"]["evaluated"], 1)
        self.assertEqual(result["ambiguous_metrics"]["allowed_state_accuracy"], 1.0)
        self.assertEqual(result["binary_metrics"]["evaluated"], 0)

    def test_unsupported_and_malformed_cases_are_honest(self):
        result = run_benchmark(domains=["malformed_or_partial_input"], repeat=2)
        self.assertEqual(result["case_count"], 5)
        self.assertEqual(result["binary_metrics"]["evaluated"], 0)
        self.assertEqual(result["honesty"]["unexpected_error_count"], 0)
        self.assertEqual(result["status_counts"]["unsupported"] + result["status_counts"]["error"], 5)

    def test_nested_form_cases_are_evaluated_not_unsupported(self):
        result = run_benchmark(
            case_ids=[
                "bench:pdf-recovery:nested-form",
                "bench:pdf-recovery:nested-form-clipped",
                "bench:pdf-structure:nested-form",
            ],
            repeat=2,
        )
        by_id = {row["case_id"]: row for row in result["cases"]}
        self.assertEqual(result["status_counts"]["unsupported"], 0)
        self.assertEqual(by_id["bench:pdf-recovery:nested-form"]["observed_state"], "recoverable_text_confirmed")
        self.assertEqual(by_id["bench:pdf-recovery:nested-form-clipped"]["observed_state"], "no_recoverable_content_detected")
        self.assertTrue(all(row["passed"] and row["stable"] for row in result["cases"]))
        self.assertEqual(result["hard_negative_false_positive_count"], 0)

    def test_clipping_cases_respect_the_active_clip(self):
        result = run_benchmark(
            case_ids=[
                "bench:pdf-recovery:clip-window",
                "bench:pdf-recovery:clip-hidden",
                "bench:pdf-recovery:clip-unresolved",
            ],
            repeat=2,
        )
        by_id = {row["case_id"]: row for row in result["cases"]}
        self.assertEqual(by_id["bench:pdf-recovery:clip-window"]["observed_state"], "recoverable_text_confirmed")
        self.assertEqual(by_id["bench:pdf-recovery:clip-hidden"]["observed_state"], "no_recoverable_content_detected")
        self.assertEqual(by_id["bench:pdf-recovery:clip-unresolved"]["observed_state"], "possible_recoverable_text")
        self.assertTrue(all(row["passed"] and row["stable"] for row in result["cases"]))
        self.assertEqual(result["hard_negative_false_positive_count"], 0)

    def test_object_stream_and_damaged_xref_are_evaluated(self):
        result = run_benchmark(
            case_ids=[
                "bench:pdf-structure:object-stream",
                "bench:pdf-structure:xref-variant",
                "bench:pdf-recovery:object-stream",
                "bench:pdf-recovery:damaged-xref",
            ],
            repeat=2,
        )
        by_id = {row["case_id"]: row for row in result["cases"]}
        self.assertEqual(result["status_counts"]["unsupported"], 0)
        self.assertEqual(result["status_counts"]["error"], 0)
        self.assertEqual(by_id["bench:pdf-recovery:object-stream"]["observed_state"], "recoverable_text_confirmed")
        self.assertEqual(by_id["bench:pdf-recovery:damaged-xref"]["observed_state"], "recoverable_text_confirmed")
        self.assertTrue(all(row["passed"] and row["stable"] for row in result["cases"]))

    def test_polygon_overlays_follow_paint_order(self):
        result = run_benchmark(
            case_ids=[
                "bench:pdf-recovery:polygon-overlay",
                "bench:pdf-recovery:polygon-background",
            ],
            repeat=2,
        )
        by_id = {row["case_id"]: row for row in result["cases"]}
        self.assertEqual(by_id["bench:pdf-recovery:polygon-overlay"]["observed_state"], "recoverable_text_confirmed")
        self.assertEqual(by_id["bench:pdf-recovery:polygon-background"]["observed_state"], "no_recoverable_content_detected")
        self.assertTrue(all(row["passed"] and row["stable"] for row in result["cases"]))
        self.assertEqual(result["hard_negative_false_positive_count"], 0)

    def test_attachment_cases_are_evaluated_history_signals(self):
        result = run_benchmark(
            case_ids=[
                "bench:history:attachment-annotation",
                "bench:history:external-file-reference",
            ],
            repeat=2,
        )
        self.assertEqual(result["status_counts"]["unsupported"], 0)
        self.assertTrue(all(row["passed"] and row["stable"] for row in result["cases"]))
        self.assertEqual(
            {row["observed_state"] for row in result["cases"]},
            {"document_history_signals_detected"},
        )

    def test_repeated_symbol_hard_negative_remains_negative(self):
        result = run_benchmark(case_ids=["bench:image-recovery:repeated-symbols"], repeat=1)
        self.assertEqual(result["hard_negative_false_positive_count"], 0)
        self.assertTrue(result["quality_gates"]["passed"])

    def test_normalized_hash_excludes_runtime_noise(self):
        first = run_benchmark(case_ids=["bench:pipeline:baseline-cross-family"], repeat=1)
        second = run_benchmark(case_ids=["bench:pipeline:baseline-cross-family"], repeat=3)
        self.assertEqual(first["cases"][0]["normalized_output_hash"], second["cases"][0]["normalized_output_hash"])
        self.assertTrue(second["determinism"]["stable"])

    def test_baseline_comparison_detects_all_regression_classes(self):
        baseline = {
            "hard_negative_false_positive_count": 0,
            "binary_metrics": {"false_negatives": 0},
            "status_counts": {"unsupported": 0, "error": 0},
            "coverage_percentage": 100,
            "determinism": {"stable": True},
            "runtime": {"total_seconds": 1},
            "metrics_by_domain": {"x": {"precision": 1, "recall": 1, "f1_score": 1}},
            "metrics_by_difficulty": {},
            "runtime_by_domain": {"x": {"total_seconds": 1}},
            "runtime_by_difficulty": {},
        }
        current = {
            "hard_negative_false_positive_count": 1,
            "binary_metrics": {"false_negatives": 1},
            "status_counts": {"unsupported": 1, "error": 1},
            "coverage_percentage": 80,
            "determinism": {"stable": False},
            "runtime": {"total_seconds": 2},
            "metrics_by_domain": {"x": {"precision": .5, "recall": .5, "f1_score": .5}},
            "metrics_by_difficulty": {},
            "runtime_by_domain": {"x": {"total_seconds": 2}},
            "runtime_by_difficulty": {},
        }
        comparison = compare_benchmark_baseline(current, baseline)
        self.assertTrue(comparison["regression"])
        for reason in ("new_hard_negative_false_positives", "new_false_negatives", "unsupported_or_error_increase", "coverage_regression", "determinism_regression", "runtime_regression"):
            self.assertIn(reason, comparison["reasons"])
        self.assertIn("runtime_by_domain:x:runtime_regression", comparison["reasons"])

    def test_reports_are_private_bounded_and_ignored(self):
        result = run_benchmark(domains=["pipeline_competition", "malformed_or_partial_input"], repeat=1)
        serialized = json.dumps(result, sort_keys=True)
        for forbidden in ("/home/", "/private/", "raw_ocr", "raw_recovered", "raw_pixels", "stable boundary token"):
            self.assertNotIn(forbidden, serialized)
        self.assertLess(len(serialized), 1_000_000)
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_benchmark_reports(result, Path(temporary))
            self.assertTrue(all(path.exists() and path.stat().st_size < 1_000_000 for path in paths))
        ignored = subprocess.run(["git", "check-ignore", "reports/benchmark/benchmark.json"], cwd=ROOT, capture_output=True, text=True, check=False)
        self.assertEqual(ignored.returncode, 0)

    def test_runtime_and_repeat_bounds(self):
        self.assertTrue(all(0 < case.runtime_budget_seconds <= 20 for case in BENCHMARK_CASES))
        self.assertTrue(all(1 <= case.repeat_count <= 5 for case in BENCHMARK_CASES))
        result = run_benchmark(case_ids=["bench:pipeline:baseline-cross-family"], repeat=999)
        self.assertLessEqual(result["cases"][0]["runtime_budget_seconds"], 100)

    def test_wording_rejects_proof_and_universal_accuracy_claims(self):
        result = run_benchmark(case_ids=["bench:pipeline:baseline-cross-family"], repeat=1)
        notice = result["notice"].lower()
        self.assertIn("does not establish proof", notice)
        self.assertIn("universal accuracy", notice)

    def test_cli_refuses_to_overwrite_baseline(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            baseline = output / "benchmark.json"
            baseline.write_text("baseline sentinel\n", encoding="utf-8")
            completed = subprocess.run(
                [str(ROOT / "forensic_benchmark.py"), "--baseline", str(baseline), "--output-dir", str(output)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertEqual(baseline.read_text(encoding="utf-8"), "baseline sentinel\n")


if __name__ == "__main__":
    unittest.main()
