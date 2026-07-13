#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import site
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
VENV_PYTHON = ROOT / ".venv" / "bin" / "python"
VENV_SITE_PACKAGES = ROOT / ".venv" / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"

if VENV_SITE_PACKAGES.exists():
    site.addsitedir(str(VENV_SITE_PACKAGES))
if VENV_PYTHON.exists() and Path(sys.executable).resolve() != VENV_PYTHON.resolve():
    os.execv(str(VENV_PYTHON), [str(VENV_PYTHON), *sys.argv])

from forensic_suite.config import REPORT_DIR
from forensic_suite.core.robustness import (
    DOMAINS,
    FAMILIES,
    ROBUSTNESS_CASES,
    compare_robustness_baseline,
    run_robustness,
    write_robustness_reports,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run bounded independent forensic robustness characterization.")
    parser.add_argument("--family", action="append", choices=FAMILIES)
    parser.add_argument("--domain", action="append", choices=DOMAINS)
    parser.add_argument("--case", action="append", dest="case_ids")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--seed-set", action="append", dest="seed_sets")
    parser.add_argument("--output-dir", type=Path, default=REPORT_DIR / "robustness")
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--fail-on-regression", action="store_true")
    parser.add_argument("--runtime-tolerance", type=float, default=0.20)
    parser.add_argument("--max-runtime-seconds", type=float, default=300.0)
    parser.add_argument("--list-cases", action="store_true")
    args = parser.parse_args()

    if args.list_cases:
        for case in sorted(ROBUSTNESS_CASES, key=lambda item: item.case_id):
            print(f"{case.case_id}\t{case.family}\t{case.domain}\t{case.seed_set}\t{case.generator}")
        return 0

    output_json = args.output_dir / "robustness.json"
    if args.baseline and args.baseline.expanduser().resolve() == output_json.expanduser().resolve():
        parser.error("--baseline must not be the robustness output file")
    payload = run_robustness(
        families=args.family,
        domains=args.domain,
        case_ids=args.case_ids,
        seed_sets=args.seed_sets,
        repeat=args.repeat,
        max_runtime_seconds=args.max_runtime_seconds,
        repository_root=ROOT,
    )
    comparison = None
    if args.baseline:
        comparison = compare_robustness_baseline(
            payload,
            json.loads(args.baseline.read_text(encoding="utf-8")),
            runtime_tolerance=max(0.0, args.runtime_tolerance),
        )
        payload["baseline_comparison"] = comparison
    json_path, text_path = write_robustness_reports(payload, args.output_dir)
    counts = payload["status_counts"]
    metrics = payload["holdout_metrics"]
    print(f"Robustness: cases={payload['case_count']} families={payload['family_distribution']} domains={payload['domain_count']} evaluated={counts['evaluated']} unsupported={counts['unsupported']} skipped={counts['skipped']} error={counts['error']}")
    print(f"Holdout metrics: precision={metrics['precision']:.6f} recall={metrics['recall']:.6f} f1={metrics['f1_score']:.6f}")
    print(f"Hard-negative false positives: {payload['hard_negative_false_positive_count']}")
    print(f"Metamorphic pass rate: {payload['metamorphic_metrics']['invariant_pass_rate']:.6f}")
    print(f"Mutation monotonicity rate: {payload['mutation_metrics']['monotonicity_rate']:.6f}")
    print(f"Total runtime: {payload['runtime']['total_seconds']:.6f}s")
    print(f"Deterministic: {payload['determinism']['stable']}")
    print(f"Reports: {json_path.name}, {text_path.name}")
    if args.fail_on_regression and comparison and comparison["regression"]:
        return 2
    return 1 if counts["error"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
