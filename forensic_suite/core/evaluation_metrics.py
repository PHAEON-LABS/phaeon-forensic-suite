from __future__ import annotations

from collections import Counter
from statistics import mean, median
from typing import Any, Iterable, Mapping


def _ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 6) if denominator else 0.0


def binary_metrics(outcomes: Iterable[tuple[bool, bool]]) -> dict[str, Any]:
    counts = Counter()
    for expected, observed in outcomes:
        counts["tp" if expected and observed else "fn" if expected else "fp" if observed else "tn"] += 1
    tp, fp, tn, fn = (counts[key] for key in ("tp", "fp", "tn", "fn"))
    return {
        "true_positives": tp, "false_positives": fp,
        "true_negatives": tn, "false_negatives": fn,
        "precision": _ratio(tp, tp + fp), "recall": _ratio(tp, tp + fn),
        "sensitivity": _ratio(tp, tp + fn),
        "specificity": _ratio(tn, tn + fp),
        "false_positive_rate": _ratio(fp, fp + tn),
        "false_negative_rate": _ratio(fn, fn + tp),
        "f1_score": _ratio(2 * tp, 2 * tp + fp + fn),
        "evaluated": tp + fp + tn + fn,
        "confusion_matrix": {
            "expected_positive": {"observed_positive": tp, "observed_negative": fn},
            "expected_negative": {"observed_positive": fp, "observed_negative": tn},
        },
    }


def multiclass_metrics(outcomes: Iterable[tuple[str, str, frozenset[str]]]) -> dict[str, Any]:
    rows = list(outcomes)
    matrix: dict[str, Counter[str]] = {}
    exact = allowed = 0
    for expected, observed, allowed_states in rows:
        matrix.setdefault(expected, Counter())[observed] += 1
        exact += expected == observed
        allowed += observed in allowed_states
    labels = sorted({value for row in rows for value in (row[0], row[1])})
    per_class = {}
    for label in labels:
        tp = matrix.get(label, Counter())[label]
        fp = sum(matrix.get(expected, Counter())[label] for expected in labels if expected != label)
        fn = sum(matrix.get(label, Counter())[observed] for observed in labels if observed != label)
        per_class[label] = {
            "precision": _ratio(tp, tp + fp),
            "recall": _ratio(tp, tp + fn),
            "f1_score": _ratio(2 * tp, 2 * tp + fp + fn),
        }
    macro = {
        key: round(mean(item[key] for item in per_class.values()), 6) if per_class else 0.0
        for key in ("precision", "recall", "f1_score")
    }
    return {
        "evaluated": len(rows),
        "exact_accuracy": _ratio(exact, len(rows)),
        "allowed_state_accuracy": _ratio(allowed, len(rows)),
        "confusion_matrix": {
            expected: {observed: matrix.get(expected, Counter())[observed] for observed in labels}
            for expected in labels
        },
        "per_class": per_class,
        "macro_average": macro,
    }


def runtime_metrics(values: Iterable[float]) -> dict[str, float]:
    safe = [max(0.0, float(value)) for value in values]
    return {
        "mean_seconds": round(mean(safe), 6) if safe else 0.0,
        "median_seconds": round(median(safe), 6) if safe else 0.0,
        "max_seconds": round(max(safe), 6) if safe else 0.0,
        "total_seconds": round(sum(safe), 6),
    }


def compare_baseline(current: Mapping[str, Any], baseline: Mapping[str, Any], *, metric_tolerance: float = 0.0, runtime_tolerance: float = 0.20) -> dict[str, Any]:
    regressions = []
    current_metrics = current.get("overall_metrics", {})
    baseline_metrics = baseline.get("overall_metrics", {})
    for key in ("false_positives", "false_negatives"):
        if int(current_metrics.get(key, 0)) > int(baseline_metrics.get(key, 0)):
            regressions.append(f"new_{key}")
    current_rows = {str(row.get("case_id")): row for row in current.get("cases", []) if isinstance(row, Mapping) and row.get("status") == "evaluated"}
    baseline_rows = {str(row.get("case_id")): row for row in baseline.get("cases", []) if isinstance(row, Mapping) and row.get("status") == "evaluated"}
    new_false_positive_ids = sorted(
        case_id for case_id, row in current_rows.items()
        if row.get("expected_label") is False and row.get("observed_label") is True
        and not (baseline_rows.get(case_id, {}).get("expected_label") is False and baseline_rows.get(case_id, {}).get("observed_label") is True)
    )
    new_false_negative_ids = sorted(
        case_id for case_id, row in current_rows.items()
        if row.get("expected_label") is True and row.get("observed_label") is False
        and not (baseline_rows.get(case_id, {}).get("expected_label") is True and baseline_rows.get(case_id, {}).get("observed_label") is False)
    )
    if new_false_positive_ids and "new_false_positives" not in regressions:
        regressions.append("new_false_positives")
    if new_false_negative_ids and "new_false_negatives" not in regressions:
        regressions.append("new_false_negatives")
    for key in ("precision", "recall", "f1_score"):
        if float(current_metrics.get(key, 0.0)) + metric_tolerance < float(baseline_metrics.get(key, 0.0)):
            regressions.append(f"{key}_decrease")
    current_runtime = float(current.get("runtime", {}).get("total_seconds", 0.0))
    baseline_runtime = float(baseline.get("runtime", {}).get("total_seconds", 0.0))
    if baseline_runtime and current_runtime > baseline_runtime * (1.0 + runtime_tolerance):
        regressions.append("runtime_regression")
    if bool(baseline.get("determinism", {}).get("stable", True)) and not bool(current.get("determinism", {}).get("stable", False)):
        regressions.append("determinism_regression")
    return {
        "regression": bool(regressions), "reasons": sorted(regressions),
        "new_false_positive_case_ids": new_false_positive_ids,
        "new_false_negative_case_ids": new_false_negative_ids,
        "metric_tolerance": metric_tolerance, "runtime_tolerance": runtime_tolerance,
    }
