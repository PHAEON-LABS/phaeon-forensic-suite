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
from forensic_suite.core.evaluation import DOMAINS, run_evaluation, write_evaluation_reports
from forensic_suite.core.evaluation_metrics import compare_baseline


def main() -> int:
    parser = argparse.ArgumentParser(description="Run bounded synthetic forensic signal evaluation.")
    parser.add_argument("--domain", action="append", choices=DOMAINS)
    parser.add_argument("--case", action="append", dest="case_ids")
    parser.add_argument("--output-dir", type=Path, default=REPORT_DIR / "evaluation")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--max-runtime-seconds", type=float, default=180.0)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--fail-on-regression", action="store_true")
    parser.add_argument("--metric-tolerance", type=float, default=0.0)
    parser.add_argument("--runtime-tolerance", type=float, default=0.20)
    args = parser.parse_args()
    report_json = args.output_dir / "evaluation.json"
    if args.baseline and args.baseline.expanduser().resolve() == report_json.expanduser().resolve():
        parser.error("--baseline must not be the evaluation output file")
    payload = run_evaluation(domains=args.domain, case_ids=args.case_ids, repeat=args.repeat, max_runtime_seconds=max(1.0, min(args.max_runtime_seconds, 900.0)))
    regression = None
    if args.baseline:
        regression = compare_baseline(
            payload,
            json.loads(args.baseline.read_text(encoding="utf-8")),
            metric_tolerance=max(0.0, args.metric_tolerance),
            runtime_tolerance=max(0.0, args.runtime_tolerance),
        )
        payload["baseline_comparison"] = regression
    json_path, text_path = write_evaluation_reports(payload, args.output_dir)
    counts = payload["status_counts"]
    print(f"Evaluation: cases={payload['case_count']} domains={payload['domain_count']} evaluated={counts['evaluated']} unsupported={counts['unsupported']} skipped={counts['skipped']} error={counts['error']}")
    print(f"Metrics: precision={payload['overall_metrics']['precision']:.6f} recall={payload['overall_metrics']['recall']:.6f} f1={payload['overall_metrics']['f1_score']:.6f}")
    print(f"Hard-negative false positives: {payload['hard_negative_false_positive_count']}")
    print(f"Total runtime: {payload['runtime']['total_seconds']:.6f}s")
    print(f"Deterministic: {payload['determinism']['stable']}")
    print(f"Reports: {json_path.name}, {text_path.name}")
    if args.fail_on_regression and regression and regression["regression"]:
        return 2
    return 0 if payload["quality_gates"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
