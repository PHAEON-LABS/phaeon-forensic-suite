# Benchmark Suite Phase 1

The benchmark registers 72 deterministic synthetic boundary cases across 12
domains. It is intentionally harder than the curated Evaluation Framework and
is designed to expose false positives, false negatives, threshold boundaries,
runtime regressions, and unsupported contracts honestly. Its metrics do not
establish proof, intent, legal certainty, universal accuracy, or expected
accuracy on external real-world material.

No production scoring or thresholds were changed for Phase 1. A lower result
on a harder fixture is retained when it accurately describes current behavior.

## Registry and difficulty

Every immutable case records a stable benchmark ID, domain, difficulty,
registered fixture-generator ID, expected outcome, allowed and forbidden
outcome sets, hard-negative and ambiguity flags, expected-unsupported status,
runtime budget, repeat count, and deterministic fingerprint. Fixture-generator
IDs map only to bounded local deterministic builders; generated PDFs and images
are temporary and are never committed.

The 72 cases are distributed as follows:

- 7 `baseline`
- 5 `moderate`
- 23 `hard`
- 20 `adversarial`
- 17 `ambiguous`

The domains are PDF visual redaction, PDF recoverability, PDF structure edge
cases, document history, image forensics, image recoverability, image
manipulation, pipeline competition, correlation, confidence, investigation
priority, and malformed or partial input.

Ambiguous cases have no forced binary ground truth. They pass when the observed
state is in their explicit allowed set and not in the forbidden set. Truncated,
corrupt, empty, unsupported-mode, and unreadable inputs must terminate safely;
their expected `unsupported` or `error` result remains visible and is never
counted as a true negative.

## Running the benchmark

```bash
./forensic_benchmark.py --repeat 2
./forensic_benchmark.py --list-cases
./forensic_benchmark.py --domain pdf_visual_redaction --difficulty hard
./forensic_benchmark.py --case bench:pdf-visual:small-partial
```

Other options include `--output-dir`, `--max-runtime-seconds`, `--baseline`,
`--fail-on-regression`, and `--include-adversarial`. Adversarial cases are part
of a normal full run; the last flag is retained for explicit automation.
Repeat overrides are capped at five. Case and suite budgets keep execution and
output bounded.

JSON and text reports are written beneath the ignored
`reports/benchmark/` directory by default. Reports contain stable IDs, states,
boolean expectations, bounded counts, metrics, hashes, failure reason codes,
and runtimes. They exclude fixture bytes, pixels, OCR or recovered text,
content streams, metadata values, and private paths.

## Metrics and regression comparison

Binary cases report TP, FP, TN, FN, precision, recall, specificity, false-
positive and false-negative rates, and F1 overall and by domain and difficulty.
Separate measures cover hard-negative false positives, ambiguous allowed-state
accuracy, coverage, status counts, runtime by domain/difficulty, repeat
stability, per-case variance, and bounded threshold observations.

```bash
./forensic_benchmark.py --repeat 2 \
  --baseline reports/benchmark/baselines/phase1.json \
  --fail-on-regression
```

Baseline files are read-only and never created or overwritten automatically.
Comparison detects new hard-negative false positives, new false negatives,
increased unsupported/error counts, lower coverage, deterministic-output
changes, and runtime regressions by domain and difficulty.

## Phase 1 observed boundaries

The validated two-repeat characterization evaluated 62 of 72 cases, reported
7 as explicitly unsupported and 3 malformed cases as expected errors, and had
no unexpected error. Coverage was 86.111%. Ambiguous allowed-state accuracy
was 1.0 and normalized outputs, scores, and states were deterministic. Runtime
is recorded in every report but remains an environment-specific observation
rather than a portable performance promise.

Across the 43 binary cases, precision was 0.785714, recall was 0.88, and F1 was
0.830189. Six designated hard negatives produced positive review signals:
repeated natural texture, tiled texture, screenshot-like edges, a copy-like
repeated pattern, repeated OCR-like symbols, and no-text OCR-like texture.
Small/partial and one-character PDF overlays exposed three false negatives
across visual-redaction and recoverability expectations. These measurements are
synthetic technical results, not conclusions about real documents or images.

The expected unsupported contracts are nested Form XObjects, object-stream
references, a safely readable malformed-xref variant, attachment annotations,
and cross-document correlation, plus two malformed/image-mode inputs that are
reported unsupported. Malformed PDFs may be reported as expected errors. This
honest accounting is part of the benchmark result, not a negative label.

## Quality gates and limits

The suite requires zero crashes, bounded runtime, deterministic fixture
fingerprints and repeats, privacy-safe reports, explicit unsupported/error
accounting, detection of known baseline positives, and allowed-set evaluation
for ambiguous cases. A hard-negative positive signal makes the strict quality
gate fail even when the runner itself completed correctly.

The fixtures remain synthetic and generated. External real-world validation,
cross-document correlation, and several complex PDF structure variants are
still missing or unsupported. Scripted OCR makes aggregation repeatable but
does not measure a locally installed OCR engine. OCR consensus is not confirmed
recovery, manipulation-review signals are not proof of manipulation, and
confidence or investigation priority remains a review aid rather than a legal
or forensic conclusion.

## Relationship to robustness testing

The benchmark measures registered difficult boundaries and is allowed to retain
known weaknesses honestly. The separate [Robustness and Generalization Suite](robustness-suite.md)
uses independently registered holdouts, metamorphic relations, and mutation
sweeps with different parameters and seeds. Its purpose is to detect whether a
benchmark improvement generalizes rather than merely fitting known fixtures.
Perfect benchmark metrics do not establish perfect holdout behavior or external
real-world accuracy.
