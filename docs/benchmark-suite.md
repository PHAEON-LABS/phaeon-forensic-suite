# Benchmark Suite Phase 1

The benchmark registers 92 deterministic synthetic boundary cases across 13
domains. It is intentionally harder than the curated Evaluation Framework and
is designed to expose false positives, false negatives, threshold boundaries,
runtime regressions, and unsupported contracts honestly. Its metrics do not
establish proof, intent, legal certainty, universal accuracy, or expected
accuracy on external real-world material.

Phase 1 first recorded weaknesses without changing production behavior to
protect a score. Benchmark-Driven Hardening Phase 1 then addressed generic
causes with regression coverage; production code contains no benchmark case
IDs, fixture names, or expected labels.

## Registry and difficulty

Every immutable case records a stable benchmark ID, domain, difficulty,
registered fixture-generator ID, expected outcome, allowed and forbidden
outcome sets, hard-negative and ambiguity flags, expected-unsupported status,
runtime budget, repeat count, and deterministic fingerprint. Fixture-generator
IDs map only to bounded local deterministic builders; generated PDFs and images
are temporary and are never committed.

The 92 cases are distributed as follows:

- 8 `baseline`
- 6 `moderate`
- 34 `hard`
- 26 `adversarial`
- 18 `ambiguous`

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

## Phase 1 result after hardening

The validated two-repeat characterization evaluated 62 of 72 cases, reported
7 as explicitly unsupported and 3 malformed cases as expected errors, and had
no unexpected error. Coverage was 86.111%. Ambiguous allowed-state accuracy
was 1.0 and normalized outputs, scores, and states were deterministic. Runtime
is recorded in every report but remains an environment-specific observation
rather than a portable performance promise.

After generic hardening, precision, recall, and F1 are each 1.0 on the current
binary cases, with zero hard-negative false positives. The earlier repeated
texture, interface-edge, OCR-like texture, repeated-symbol, and small/partial
PDF boundary failures remain covered as regression cases. This result applies
only to this deterministic synthetic registry and does not estimate external
real-world accuracy.

The 2.21-dev two-repeat run evaluates 87 of 92 cases with 2 unsupported and
3 expected errors (coverage 94.565%), precision/recall/F1 of 1.0 and zero
hard-negative false positives. The new `scan_redaction` domain covers dye
marker over toner, multi-line boxes and backlit photos plus the hard
negatives opaque marker, uneven light, heavy JPEG, dark photo texture and
inverted heading bars (`docs/scan-redaction-analysis.md`). The 2.20-dev
two-repeat run evaluated 79 of 84 cases with 2 explicitly
unsupported and 3 expected errors (coverage 94.048%), precision/recall/F1 of
1.0 and zero hard-negative false positives. Cross-document correlation is an
evaluated contract now: `bench:correlation:cross-document` (a version shows
text that the other version removed under a black box) plus the hard
negatives `cross-document-consistent` and `cross-document-unrelated`
(`docs/cross-document-correlation.md`). The 2.18-dev run evaluated 76 of 82 cases with 3 explicitly
unsupported and 3 expected errors (coverage 92.683%); attachment annotations
are evaluated cases now (`docs/attachment-inventory.md`). The 2.17-dev run
evaluated 74 of 81 cases with 4 explicitly
unsupported and 3 expected errors (coverage 91.358%), including the polygon
overlay cases from `docs/polygon-overlays.md`. The 2.16-dev run evaluated 72
of 79 cases with 4 explicitly unsupported and 3 expected errors
(coverage 91.139%), precision/recall/F1 of
1.0, zero hard-negative false positives and deterministic output. Object
streams and damaged cross-reference tables are evaluated cases now, see
`docs/object-streams-and-xref.md`.

The earlier 2.15-dev two-repeat run evaluated 68 of 77 cases with 6 explicitly
unsupported and 3 expected errors (coverage 88.312%), precision/recall/F1 of
1.0, zero hard-negative false positives, ambiguous allowed-state accuracy of
1.0, and deterministic output. The clipping cases `clip-window`,
`clip-hidden` and `clip-unresolved` are described in
`docs/clipping-paths.md`.

Since 2.14-dev nested Form XObjects are no longer an unsupported contract.
`bench:pdf-structure:nested-form` and `bench:pdf-recovery:nested-form` use a
three-level form chain with a scaled outer matrix, and
`bench:pdf-recovery:nested-form-clipped` is a hard negative whose overlay only
stays out of the text line because the inner form BBox clips it.

The remaining expected unsupported results are two malformed/image-mode
inputs. Malformed PDFs may be reported as expected errors. This
honest accounting is part of the benchmark result, not a negative label.

## Quality gates and limits

The suite requires zero crashes, bounded runtime, deterministic fixture
fingerprints and repeats, privacy-safe reports, explicit unsupported/error
accounting, detection of known baseline positives, and allowed-set evaluation
for ambiguous cases. A hard-negative positive signal makes the strict quality
gate fail even when the runner itself completed correctly.

The fixtures remain synthetic and generated. External real-world validation
and several complex PDF structure variants are still missing or unsupported. Scripted OCR makes aggregation repeatable but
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
