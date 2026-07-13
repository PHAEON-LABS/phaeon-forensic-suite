# Robustness and Generalization Suite Phase 1

The robustness suite is an independent synthetic characterization layer for
checking whether behavior seen in the curated evaluation and boundary benchmark
generalizes to new deterministic parameter combinations. It does not establish
proof, intent, legal conclusions, universal accuracy, or real-world external
validity.

Phase 1 is intentionally a first-pass measurement. Production detection and
scoring thresholds are not tuned in response to its results. New false positives,
false negatives, invariant failures, and unstable transitions remain visible for
a later hardening phase unless a crash, privacy leak, or clearly generic framework
defect requires correction.

## Registry and families

The separately registered dataset contains 43 cases across PDF visual redaction,
PDF recoverability, image recoverability, and image manipulation:

- 27 `holdout` cases use new dimensions, coordinates, font sizes, colors, seeds,
  image layouts, and transformations that are not primary evaluation or benchmark
  fixtures.
- 8 `metamorphic` cases compare paired inputs whose core state should remain the
  same or change predictably.
- 8 `mutation` cases sweep one bounded parameter at a time and report ordered
  states and transition points.

One nested-Form PDF recoverability case is explicitly unsupported. It contributes
to coverage and honesty accounting, never to the negative class.

Fixture bytes, PDFs, images, pixels, content streams, OCR text, recovered text,
and private paths are never included in reports. Stable fixture fingerprints,
case IDs, bounded numeric parameters, states, reason codes, counts, runtimes, and
normalized hashes are recorded instead. Generated fixtures exist only in managed
temporary directories.

## Running

```bash
./forensic_robustness.py --repeat 2
./forensic_robustness.py --family holdout
./forensic_robustness.py --domain image_manipulation
./forensic_robustness.py --case robust:mutation:pdf-overlap-width
./forensic_robustness.py --list-cases
```

Other options are `--seed-set`, `--output-dir`, `--baseline`,
`--fail-on-regression`, `--runtime-tolerance`, and
`--max-runtime-seconds`. A baseline is read-only and cannot be the active report
path. Reports are written below ignored `reports/robustness/` as
`robustness.json` and `robustness.txt`.

## Metrics and gates

The report includes holdout precision, recall, F1, false positives and false
negatives; hard-negative false-positive count; metamorphic invariant pass rate;
mutation monotonicity and transition counts; repeat determinism; explicit
unsupported/error counts; family/domain runtimes; and coverage.

Quality gates check zero crashes, deterministic repeats, privacy-safe bounded
output, no strong hard-negative finding, metamorphic invariants, honest
unsupported/error states, bounded runtime, and absence of benchmark IDs or
fixture-generator names in production engine code. A failed quality gate remains
reported but does not turn a hard negative into an ambiguous case.

Phase 1 currently preserves every designated holdout positive but exposes new
hard-negative review signals in punctuation-like OCR, independently generated
motifs, UI-like layouts, and legitimate whole-image resizing. These are
characterization findings for a later benchmark-driven hardening phase, not proof
of manipulation or recovery.

## Metamorphic and mutation scope

PDF relations cover joint translation, uniform scale, irrelevant metadata,
equivalent dark color classes, and moving an overlay before its text. Image
relations cover lossless re-save, mild global brightness, and deterministic whole
image resize without copy-move creation.

Mutation sweeps cover PDF overlap width, overlay thickness, rectangle distance,
and render order; OCR repeated-token ratio and independent-family support; and
copy similarity and displacement. Transition points are empirical boundaries for
these synthetic inputs, not portable forensic thresholds.

## Relationship to other validation layers

- The curated evaluation verifies known stable contracts and positive controls.
- The benchmark stresses known hard, adversarial, ambiguous, and malformed
  boundaries.
- This robustness suite uses independent holdouts plus relations and parameter
  sweeps to check generalization beyond those registered fixtures.
- Real-world external validation requires separately governed representative
  documents, ground truth, sampling methodology, and privacy controls. None of
  the three synthetic suites substitutes for it.

Perfect evaluation or benchmark metrics therefore do not imply perfect holdout
behavior or expected accuracy on external material.
