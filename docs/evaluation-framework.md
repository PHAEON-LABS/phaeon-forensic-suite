# Evaluation Framework Phase 1

The validated 2.13 checkpoint run registers 42 cases across 10 domains: 41 are
evaluated, one cross-document correlation case is explicitly unsupported, and
coverage is 97.619%. With two repeats, normalized deterministic outputs remain
stable. The run has zero hard-negative false positives and precision, recall,
and F1 of 1.0 on this current synthetic, curated dataset only. These figures do
not establish external or universal real-world accuracy.

The framework measures deterministic technical signals against synthetic
fixture expectations. It does not establish proof, intent, legal conclusions,
or forensic certainty. Production scoring is not adjusted to improve metrics.

Current 2.21-dev result: 56 registered in 11 domains, 56 evaluated, none
unsupported, precision/recall/F1 of 1.0 and zero hard-negative false
positives. The new `scan_redaction` domain adds two positives (dye marker,
backlit photo) and two negative controls (opaque marker, inverted heading
bar), see `docs/scan-redaction-analysis.md`.

Previous 2.20-dev result: 52 registered, 52 evaluated, none unsupported,
precision/recall/F1 of 1.0 and zero hard-negative false positives. The
former cross-document placeholder is replaced by three evaluated cases: a
disclosing version pair and two negative controls (consistent pair,
unrelated document), see `docs/cross-document-correlation.md`.

Previous 2.18-dev result: 50 registered, 49 evaluated, one unsupported,
precision/recall/F1 of 1.0, zero hard-negative false positives, and
deterministic normalized output. The two Form XObject overlay cases were
corrected from negative controls to positives (their fixture paints the same
black box as the black-overlay case, only through a Form XObject); two new
`form-xobject-background` negative controls replace them. Since 2.15-dev the
`clip-hidden-overlay` negative controls cover an opaque box that the active
clipping path removes from the text line.

Run `./forensic_evaluate.py`; local JSON and text reports are written to the
ignored `reports/evaluation/` directory. Reports contain stable IDs, fixture
names, labels, states, bounded counts, metrics, hashes, reasons, and runtimes,
never raw PDF/OCR content, pixels, streams, or private paths.

## Dataset and coverage

Immutable cases record stable IDs and fingerprints, domain, synthetic fixture,
binary expectation, expected/forbidden signals, optional allowed states,
negative-control status, and runtime budget. Phase 1 registers ten domains:
PDF visual redaction, PDF recoverability, document history, image forensics,
image recoverability, image manipulation, pipeline competition, correlation,
confidence, and investigation priority.

PDF cases execute existing corpus builders and the real structure analyzer.
Image statistics and manipulation cases execute real deterministic analyzers.
Recoverability and competition use scripted OCR observations to avoid local OCR
version variance. Correlation, confidence, and investigation execute the real
engines against privacy-safe synthetic document metadata. Cross-document
cases build two synthetic PDF versions and run the real cross-document
analysis.

The initial registry includes black and white overlays, rectangles before and
after text, transparency, Form XObjects, layers/OCG, incremental-update,
embedded-file, JavaScript/action, metadata, and plain PDF controls. Image cases
include solid, low-contrast, channel-specific, noisy, copied-patch,
repeated-texture, alpha, resampling, JPEG, and recompression fixtures.

## Metrics and stability

Binary metrics include TP, FP, TN, FN, precision, recall/sensitivity,
specificity, false-positive and false-negative rates, and F1. Multiclass helpers
provide exact and allowed-state accuracy, a confusion matrix, per-class values,
and macro averages. Coverage keeps
`evaluated`, `unsupported`, `skipped`, and `error` separate.

Cases record runtime and budgets plus bounded pipeline, region, preset, and
timeout counts. Per-domain and overall aggregates include mean, median, maximum,
and total runtime. Memory is reported as `not_collected` because Phase 1 has no
robust cross-platform standard-library estimate. Repetition
compares normalized observations and hashes while excluding runtime fields.

CLI options include `--domain`, `--case`, `--output-dir`, `--repeat`,
`--max-runtime-seconds`, `--baseline`, and `--fail-on-regression`. Baselines are
read-only. `--metric-tolerance` and `--runtime-tolerance` adjust comparison
thresholds. Comparison detects new false positives/negatives, metric decreases,
runtime regression, and determinism regression. No baseline is overwritten.

Initial gates require no hard-negative false positives, no loss of known PDF
recoverability cases, deterministic output, bounded runtime, honest unsupported
coverage, and privacy-safe reports. Comparison tolerances are explicit.

Reports and baselines are local inputs/outputs. The runner never overwrites a
baseline, and generated reports, fixtures, exports, images, and baselines must
not be committed. A suite runtime limit skips remaining cases explicitly; it
does not silently convert them into true negatives.

## Relationship to the benchmark suite

The Phase 1 evaluation dataset is deliberately curated and verifies known
deterministic contracts. The separate [Benchmark Suite](benchmark-suite.md)
uses harder boundary, adversarial, ambiguous, and malformed fixtures to expose
threshold weaknesses and unsupported areas. Its lower metrics do not contradict
the evaluation result: the two suites answer different questions, and neither
establishes real-world forensic accuracy.

The additional [Robustness and Generalization Suite](robustness-suite.md) is a
third synthetic layer. Unlike the curated evaluation, it does not primarily
verify known stable contracts; unlike the benchmark, it does not reuse the
registered boundary fixtures as holdout evidence. It uses new fixed seeds and
parameters, paired metamorphic transformations, and ordered mutation sweeps.

Real-world external validation remains a separate fourth activity requiring
representative governed samples and defensible ground truth. Curated evaluation,
benchmarking, and independent synthetic robustness results cannot substitute for
that evidence.
