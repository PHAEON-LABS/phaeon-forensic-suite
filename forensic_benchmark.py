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
from forensic_suite.core.benchmark import (
    BENCHMARK_CASES,
    DIFFICULTIES,
    DOMAINS,
    compare_benchmark_baseline,
    run_benchmark,
    write_benchmark_reports,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run bounded deterministic forensic boundary benchmarks.")
    parser.add_argument("--domain", action="append", choices=DOMAINS)
    parser.add_argument("--difficulty", action="append", choices=DIFFICULTIES)
    parser.add_argument("--case", action="append", dest="case_ids")
    parser.add_argument("--repeat", type=int)
    parser.add_argument("--output-dir", type=Path, default=REPORT_DIR / "benchmark")
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--fail-on-regression", action="store_true")
    parser.add_argument("--max-runtime-seconds", type=float, default=300.0)
    parser.add_argument("--include-adversarial", action="store_true", help="Adversarial cases are included by default; retained for explicit automation.")
    parser.add_argument("--list-cases", action="store_true")
    parser.add_argument("--metric-tolerance", type=float, default=0.0)
    parser.add_argument("--runtime-tolerance", type=float, default=0.20)
    args = parser.parse_args()

    if args.list_cases:
        for case in sorted(BENCHMARK_CASES, key=lambda item: item.case_id):
            print(f"{case.case_id}\t{case.domain}\t{case.difficulty}\t{case.fixture_generator}")
        return 0

    output_json = args.output_dir / "benchmark.json"
    if args.baseline and args.baseline.expanduser().resolve() == output_json.expanduser().resolve():
        parser.error("--baseline must not be the benchmark output file")

    payload = run_benchmark(
        domains=args.domain,
        difficulties=args.difficulty,
        case_ids=args.case_ids,
        repeat=args.repeat,
        max_runtime_seconds=args.max_runtime_seconds,
    )
    comparison = None
    if args.baseline:
        comparison = compare_benchmark_baseline(
            payload,
            json.loads(args.baseline.read_text(encoding="utf-8")),
            metric_tolerance=max(0.0, args.metric_tolerance),
            runtime_tolerance=max(0.0, args.runtime_tolerance),
        )
        payload["baseline_comparison"] = comparison
    json_path, text_path = write_benchmark_reports(payload, args.output_dir)
    counts = payload["status_counts"]
    metrics = payload["binary_metrics"]
    print(f"Benchmark: cases={payload['case_count']} domains={payload['domain_count']} evaluated={counts['evaluated']} unsupported={counts['unsupported']} skipped={counts['skipped']} error={counts['error']}")
    print(f"Metrics: precision={metrics['precision']:.6f} recall={metrics['recall']:.6f} f1={metrics['f1_score']:.6f}")
    print(f"Hard-negative false positives: {payload['hard_negative_false_positive_count']}")
    print(f"Ambiguous allowed-state accuracy: {payload['ambiguous_metrics']['allowed_state_accuracy']:.6f}")
    print(f"Total runtime: {payload['runtime']['total_seconds']:.6f}s")
    print(f"Deterministic: {payload['determinism']['stable']}")
    print(f"Reports: {json_path.name}, {text_path.name}")
    if args.fail_on_regression and comparison and comparison["regression"]:
        return 2
    return 0 if not payload["honesty"]["unexpected_error_count"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
