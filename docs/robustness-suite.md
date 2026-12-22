# Robustness and Generalization Suite Phase 1

The robustness suite is an independent synthetic characterization layer for
checking whether behavior seen in the curated evaluation and boundary benchmark
generalizes to new deterministic parameter combinations. It does not establish
proof, intent, legal conclusions, universal accuracy, or real-world external
validity.

Phase 1 was intentionally a first-pass measurement. Robustness-Driven Hardening
Phase 2 addresses generic text-shape, repeated-pattern, evidence-dependence, and
global-versus-local resampling causes exposed by that measurement. Production
code still contains no robustness case IDs, fixture names, seeds, dimensions, or
expected labels.

## Registry and families

The separately registered dataset contains 52 cases across PDF visual redaction,
PDF recoverability, image recoverability, image manipulation and scanned
redactions:

- 36 `holdout` cases use new dimensions, coordinates, font sizes, colors, seeds,
  image layouts, and transformations that are not primary evaluation or benchmark
  fixtures.
- 8 `metamorphic` cases compare paired inputs whose core state should remain the
  same or change predictably.
- 8 `mutation` cases sweep one bounded parameter at a time and report ordered
  states and transition points.

Until 2.13-dev the nested-Form PDF recoverability case was explicitly
unsupported. Since 2.14-dev the analyzer traverses Form XObjects with composed
matrices, BBox clipping, inherited resources and one global paint order (see
`docs/form-xobject-recoverability.md`). The case is evaluated as a positive with
unchanged fixture bytes, and the independent hard negative
`robust:holdout:pdf-recovery:nested-form-background` paints the same nested form
before the text. Incomplete traversals are reported as unsupported, never as
negatives.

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

The Phase 2 hardening retains every designated holdout positive and removes the
four Phase 1 hard-negative findings. Repeated-symbol OCR now has one monotonic
transition, while the copy-similarity sweep has no state oscillation. These
synthetic outcomes remain characterization evidence, not proof of manipulation,
recovery, general real-world accuracy, or an absence of other false positives.

The validated two-repeat result for 2.21-dev evaluates all 52 cases; four
scanned-redaction holdouts (larger dye marker page, smaller backlit page,
larger opaque marker page, larger dark photo texture) use unseen seeds and
scales. The validated two-repeat result for 2.17-dev evaluated all 48 cases with no
unsupported contract; the holdouts `clip-window` and `clip-hidden` cover
clipping paths, `polygon-overlay` and `polygon-background` cover polygon
overlays. Holdout precision, recall, and
F1 are each 1.0, with zero hard-negative false positives. Metamorphic pass rate
and mutation monotonicity are each 1.0, there are zero unstable transitions,
and normalized output is deterministic. Unsupported status is not a negative
class.

## Hardened boundary rules

OCR text-shape scoring uses Unicode-aware alphanumeric tokens. Symbol dominance
adds a continuous penalty up to 18 score units. A repeated token contributes its
dominance ratio times 25; long character runs contribute their covered-character
ratio times 12; highly periodic sequences add their periodicity score times 8.
Symbol-only output is not candidate-eligible. A short mixed identifier or Unicode
token remains eligible when it has a meaningful token or a non-zero alphanumeric
transition. These are deterministic review-ranking boundaries, not language or
dictionary judgments.

Copy-move support requires at least four distinctive neighborhoods in a coherent
displacement cluster, cluster density of at least 0.6, and local entropy of at
least 3. Broad matching buckets are capped at 32 positions. Widespread matches
with at least six pairs, twelve neighborhoods, and three displacements establish
repeated-pattern context; many coherent displacement alternatives suppress the
copy interpretation. A bounded 1.125 scale comparison requires a unique cluster
with at least five supporting neighborhoods. This preserves compact exact,
brightness-adjusted, blurred, and lightly scaled copied regions while reducing
tiled, motif, and interface-edge matches.

Whole-image periodicity is informational. A resampling review signal requires a
local score of at least 0.14 and at least 0.10 disagreement from the local median,
plus an independently localized noise or sharpness region. ELA and JPEG-grid
measures share one compression-derived family for page-level signal counting.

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
