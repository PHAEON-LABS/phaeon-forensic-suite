from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from forensic_suite.core.robustness import (
    DOMAINS,
    FAMILIES,
    MAX_CASES,
    MAX_MUTATION_POINTS,
    ROBUSTNESS_CASES,
    benchmark_fixture_fingerprints,
    compare_robustness_baseline,
    fixture_fingerprint,
    production_overfitting_references,
    run_robustness,
    write_robustness_reports,
)


ROOT = Path(__file__).resolve().parents[1]


class RobustnessTests(unittest.TestCase):
    def test_registry_ids_families_domains_and_parameters_are_stable(self):
        self.assertEqual(len(ROBUSTNESS_CASES), 59)
        self.assertEqual(len(ROBUSTNESS_CASES), len({case.case_id for case in ROBUSTNESS_CASES}))
        self.assertTrue(all(case.case_id.startswith("robust:") for case in ROBUSTNESS_CASES))
        self.assertTrue(all(case.family in FAMILIES and case.domain in DOMAINS for case in ROBUSTNESS_CASES))
        self.assertTrue(all(len(case.fingerprint) == 64 and case.fingerprint == case.fingerprint for case in ROBUSTNESS_CASES))
        self.assertGreaterEqual(len({case.seed for case in ROBUSTNESS_CASES}), 40)
        self.assertEqual(
            {family: sum(case.family == family for case in ROBUSTNESS_CASES) for family in FAMILIES},
            {"holdout": 43, "metamorphic": 8, "mutation": 8},
        )

    def test_holdout_fixtures_are_deterministic_and_not_benchmark_duplicates(self):
        benchmark = benchmark_fixture_fingerprints()
        holdouts = [case for case in ROBUSTNESS_CASES if case.family == "holdout"]
        first = {case.case_id: fixture_fingerprint(case) for case in holdouts}
        second = {case.case_id: fixture_fingerprint(case) for case in holdouts}
        self.assertEqual(first, second)
        self.assertFalse(set(first.values()).intersection(benchmark))

    def test_metamorphic_relations_record_invariants_deterministically(self):
        result = run_robustness(families=["metamorphic"], repeat=2, repository_root=ROOT)
        self.assertEqual(result["metamorphic_metrics"]["evaluated"], 8)
        self.assertEqual(result["metamorphic_metrics"]["invariant_pass_rate"], 1.0)
        self.assertTrue(result["determinism"]["stable"])
        self.assertTrue(all(len(row["observed_sequence"]) == 2 for row in result["cases"]))

    def test_mutation_sweeps_are_ordered_bounded_and_report_transitions(self):
        first = run_robustness(families=["mutation"], repeat=1, repository_root=ROOT)
        second = run_robustness(families=["mutation"], repeat=1, repository_root=ROOT)
        self.assertEqual(
            [(row["case_id"], row["observed_sequence"], row["transition_points"]) for row in first["cases"]],
            [(row["case_id"], row["observed_sequence"], row["transition_points"]) for row in second["cases"]],
        )
        self.assertTrue(all(1 < len(row["mutation_values"]) <= MAX_MUTATION_POINTS for row in first["cases"]))
        self.assertEqual(first["mutation_metrics"]["monotonicity_rate"], 1.0)
        by_id = {row["case_id"]: row for row in first["cases"]}
        self.assertEqual(by_id["robust:mutation:pdf-overlap-width"]["transition_points"], [8])
        self.assertEqual(by_id["robust:mutation:manip-displacement"]["transition_points"], [24])
        self.assertEqual(by_id["robust:mutation:ocr-repeated-ratio"]["transition_points"], [0.5])
        self.assertLessEqual(
            len(by_id["robust:mutation:manip-copy-similarity"]["transition_points"]),
            1,
        )
        self.assertEqual(first["mutation_metrics"]["unstable_transition_count"], 0)

    def test_holdout_controls_pass_without_reclassifying_unsupported(self):
        result = run_robustness(families=["holdout"], repeat=1, repository_root=ROOT)
        self.assertEqual(result["status_counts"]["unsupported"], 0)
        self.assertEqual(result["holdout_metrics"]["evaluated"], 43)
        self.assertEqual(result["hard_negative_false_positive_count"], 0)
        self.assertEqual(result["false_negative_count"], 0)
        self.assertFalse(result["honesty"]["unsupported_or_error_counted_as_negative"])

    def test_nested_form_holdouts_are_evaluated_with_both_render_orders(self):
        result = run_robustness(
            case_ids=[
                "robust:holdout:pdf-recovery:nested-form",
                "robust:holdout:pdf-recovery:nested-form-background",
            ],
            repeat=2,
            repository_root=ROOT,
        )
        by_id = {row["case_id"]: row for row in result["cases"]}
        overlay = by_id["robust:holdout:pdf-recovery:nested-form"]
        background = by_id["robust:holdout:pdf-recovery:nested-form-background"]
        self.assertEqual(overlay["status"], "evaluated")
        self.assertTrue(overlay["passed"])
        self.assertEqual(overlay["observed_state"], "recoverable_text_confirmed")
        self.assertEqual(background["status"], "evaluated")
        self.assertTrue(background["passed"])
        self.assertEqual(background["observed_state"], "no_recoverable_content_detected")
        self.assertTrue(overlay["stable"] and background["stable"])

    def test_anti_overfitting_scan_is_clean_and_catches_fixture_reference(self):
        self.assertEqual(production_overfitting_references(ROOT), [])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            engines = root / "forensic_suite" / "engines"
            engines.mkdir(parents=True)
            (engines / "bad.py").write_text(
                'CASE = "bench:pdf-visual:small-partial"\n',
                encoding="utf-8",
            )
            findings = production_overfitting_references(root)
        self.assertEqual(findings[0]["token"], "bench:pdf-visual:small-partial")

    def test_reports_are_private_bounded_and_ignored(self):
        result = run_robustness(
            case_ids=[
                "robust:holdout:pdf-visual:left-small-9",
                "robust:holdout:image-recovery:contrast-four",
                "robust:mutation:pdf-render-order",
            ],
            repeat=2,
            repository_root=ROOT,
        )
        serialized = json.dumps(result, sort_keys=True)
        for forbidden in (
            "/home/",
            "/private/",
            "INDEPENDENT SYNTHETIC VALUE",
            "independent holdout token",
            "raw_ocr",
            "raw_recovered",
            "raw_pixels",
        ):
            self.assertNotIn(forbidden, serialized)
        self.assertLess(len(serialized), 1_000_000)
        with tempfile.TemporaryDirectory() as temporary:
            paths = write_robustness_reports(result, Path(temporary))
            self.assertTrue(all(path.exists() and path.stat().st_size < 1_000_000 for path in paths))
        ignored = subprocess.run(
            ["git", "check-ignore", "reports/robustness/robustness.json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ignored.returncode, 0)

    def test_filter_repeat_seed_and_runtime_limits_are_bounded(self):
        result = run_robustness(
            families=["holdout"],
            domains=["pdf_visual_redaction"],
            seed_sets=["phase1-a"],
            repeat=999,
            repository_root=ROOT,
        )
        self.assertLessEqual(result["case_count"], MAX_CASES)
        self.assertTrue(all(row["family"] == "holdout" and row["domain"] == "pdf_visual_redaction" for row in result["cases"]))
        self.assertTrue(all(row["runtime_budget_seconds"] <= 100 for row in result["cases"]))

    def test_baseline_comparison_detects_each_regression_class(self):
        baseline = {
            "hard_negative_false_positive_count": 0,
            "false_negative_count": 0,
            "coverage_percentage": 100,
            "metamorphic_metrics": {"invariant_pass_rate": 1},
            "mutation_metrics": {"monotonicity_rate": 1},
            "determinism": {"stable": True},
            "runtime": {"total_seconds": 1},
            "status_counts": {"unsupported": 0, "error": 0},
        }
        current = {
            "hard_negative_false_positive_count": 1,
            "false_negative_count": 1,
            "coverage_percentage": 80,
            "metamorphic_metrics": {"invariant_pass_rate": 0.5},
            "mutation_metrics": {"monotonicity_rate": 0.5},
            "determinism": {"stable": False},
            "runtime": {"total_seconds": 2},
            "status_counts": {"unsupported": 1, "error": 1},
        }
        comparison = compare_robustness_baseline(current, baseline)
        self.assertTrue(comparison["regression"])
        self.assertEqual(len(comparison["reasons"]), 8)

    def test_wording_and_cli_baseline_safety(self):
        result = run_robustness(
            case_ids=["robust:metamorphic:pdf-render-order"],
            repository_root=ROOT,
        )
        notice = result["notice"].lower()
        self.assertIn("do not establish proof", notice)
        self.assertIn("universal accuracy", notice)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            baseline = output / "robustness.json"
            baseline.write_text("baseline sentinel\n", encoding="utf-8")
            completed = subprocess.run(
                [str(ROOT / "forensic_robustness.py"), "--baseline", str(baseline), "--output-dir", str(output)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertEqual(baseline.read_text(encoding="utf-8"), "baseline sentinel\n")


if __name__ == "__main__":
    unittest.main()
