# Image Manipulation Detection Phase 2

Synthetic copied-patch and repeated-pattern controls are tracked by the
[Evaluation Framework](evaluation-framework.md); review signals remain cautious
technical outcomes rather than manipulation conclusions.

The [Benchmark Suite](benchmark-suite.md) adds legitimate resizing,
recompression, repeated natural/tiled textures, screenshot-like edges, altered
copy candidates, and ambiguous compositing-style fixtures. Generic
repeated-pattern, copy-support, and localized-resampling hardening now keeps all
designated benchmark and robustness hard negatives negative. This synthetic
result is not evidence that real-world false positives are absent.

Explainable Forensics ranks image review findings supported by several independent analysis families above a single weak signal. These deterministic statistical inconsistencies require contextual forensic review and are not proof of manipulation, authorship, cause, or intent.

Page-level manipulation aggregation treats ELA and JPEG-grid measures as one
compression-derived family. Noise, sharpness, localized resampling, alpha, and
coherent copy-move support remain distinct only when their evidence is not
explained by broad repeated-pattern context. Multiple independent families
outrank one weak family, but no correlation state means proven manipulation.

Image-manipulation review confidence rewards independent families and traceable regions. ELA without noise/sharpness support and isolated copy-move candidates receive contradiction penalties. This domain remains separate from recoverability and never means confirmed manipulation.

Image Manipulation Detection Phase 2 records deterministic classical
forensic signals that may require review. It does not use AI and does
not prove that an image was manipulated.

The review wording is intentional: image inconsistencies can have
benign causes such as compression, resizing, transparency workflows,
screen captures, or export settings. Multiple signals can raise review
priority, but they are still contextual indicators.

## Signals

Phase 2 implements a bounded set of numeric signals:

- Error Level Analysis for JPEG sources by recompressing in memory at a
  fixed quality and measuring difference statistics.
- JPEG indicators including source format, JPEG presence, quantization
  table count, quantization fingerprint hash, block-grid score, and a
  conservative possible double-compression indicator.
- Local noise inconsistency using bounded regional high-pass residual
  statistics.
- Local sharpness inconsistency using bounded regional Laplacian
  variance statistics.
- Alpha/transparency inconsistency using alpha presence, non-opaque
  pixel ratio, and abrupt alpha-boundary indicators.
- Horizontal and vertical bounded periodic interpolation indicators. Global
  periodicity is informational; review requires localized disagreement and an
  independently localized noise or sharpness region. Unsuitable sources are
  explicitly `unsupported`; a signal is not proof.
- Deterministic grayscale copy-move candidates with stable IDs, separated bbox
  pairs, brightness-tolerant low-frequency similarity, displacement-cluster
  density, neighborhood entropy, and support counts. Broad buckets and candidate
  counts are capped; repeated-pattern prevalence is contextual and candidates
  are never described as confirmed cloning.
- Three fixed-quality in-memory JPEG recompressions, assessed together
  with block-grid phase and ELA. No single indicator establishes manipulation.

For non-JPEG sources, ELA and JPEG-specific indicators are reported as
`unsupported` rather than silently treating the absence of JPEG data as
evidence.

## Region Model

Regional findings are capped and privacy-safe. Each region records:

- stable region ID
- bounded `[x, y, width, height]` bbox
- signal type
- numeric score
- confidence string
- reason code

Regions never contain raw pixels, source image crops, ELA images, or
private filesystem paths.

## States

Page-level states are:

- `no_significant_signal`
- `weak_review_signal`
- `review_required`
- `multiple_inconsistency_signals`
- `unsupported`

These are review states, not manipulation verdicts. The suite must not
mark a document unsafe based only on ELA, noise, or sharpness
statistics.

## Privacy

Standard API, dashboard, CLI, and HTML report output includes only
counts, states, reason codes, hashes, numeric summaries, and bounded
region metadata. It does not embed source images, raw pixels, generated
ELA images, enhanced images, raw OCR text, or private paths.

Forensic mode may add safe numeric evidence-graph references such as
ELA mean difference, noise inconsistency, sharpness inconsistency,
bboxes, and scores. It still does not expose raw pixels by default.

## Integration

Image manipulation analysis is attached to page metadata and summarized
at document level. The unified evidence graph adds
`image_manipulation_signal` nodes and support edges from bounded region
nodes to page-level manipulation signals. Compact report and dashboard
sections show the state, signal counts, ELA summary, JPEG indicators,
noise/sharpness inconsistency, alpha indicators, unsupported extension
states, and region tables.

Manipulation review regions may provide spatial context for bounded regional
recoverability analysis. OCR enhancement success in such an area raises review
priority only; it is neither proof of manipulation nor confirmed recovery.
