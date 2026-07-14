# Image Recoverability Phase 1

Recoverability candidates and hard negatives are measured by the
[Evaluation Framework](evaluation-framework.md). Scripted OCR observations keep
evaluation independent of local OCR versions.

The [Benchmark Suite](benchmark-suite.md) adds threshold-near text, degraded
and partially occluded text, repeated-symbol controls, and no-text textures.
Scripted deterministic observations isolate aggregation behavior from local OCR
versions. Generic text-shape hardening now keeps the registered OCR-like
textures and repeated-symbol controls negative; the perfect current synthetic
result is not evidence of real-world OCR accuracy or confirmed recovery.

Cross-family OCR support can produce an `image_recoverability_candidate` explanation. It remains a human-review candidate, not confirmed recovery; raw OCR text and pixels are excluded from explanations and default presentation.

Correlation groups distinguish an isolated OCR pipeline from independent cross-family support. Duplicate pipelines from the same transformation family do not inflate independence. Spatial overlap with an image inconsistency region raises review priority only.

Image recoverability confidence rewards cross-family agreement, stable metrics, and spatial traceability. It penalizes isolated pipelines, absent spatial traces, and enhanced OCR that does not improve baseline confidence. It never means confirmed recovery.

Image Recoverability Phase 1 runs a fixed set of deterministic,
classical image enhancement pipelines and compares their OCR metrics
against baseline OCR. It is a review aid for weak, obscured,
low-contrast, channel-specific, uneven-background, blurred, noisy, or
partially hidden image content.

It does not use AI. It does not claim that every redaction can be
reversed. OCR output from an enhanced pipeline is a candidate that
requires validation.

The [Unredacter Integration Phase 1 audit](unredacter-integration-audit.md)
reviewed block-pixelation hypothesis matching. No code or dependency was
integrated: the technique requires a bounded evidence model and synthetic
negative controls before it could meet recoverability and privacy rules.

## Pipeline Set

The Phase 1 pipeline set is bounded and ordered. Pipeline IDs are stable
and use the `ir_` prefix. The current set contains 28 pipelines and is
capped below 30 pipelines. It includes:

- baseline grayscale and baseline luminance
- contrast stretch, histogram equalization, CLAHE, and local background
  normalization
- gamma 0.5, 0.75, 1.5, and 2.0
- red, green, blue, HSV value, LAB luminance, and YCrCb luma/chroma
  channels
- top-hat, bottom-hat, light opening, and light closing
- Otsu, inverted Otsu, adaptive threshold, and inverted adaptive
  threshold
- mild high-pass and unsharp masking

There is no combinatorial pipeline engine in Phase 1.

The quick analysis preset records an explicit `unsupported` /
not-attempted image recoverability payload instead of running OCR
competition. Standard, deep, and expert run bounded adaptive selections
of at most 8, 16, and 28 pipelines respectively.

## Recorded Metrics

For each pipeline the result records:

- stable pipeline ID
- ordered transformation steps
- success or error status
- runtime in milliseconds
- output dimensions
- OCR text length and word count
- mean OCR confidence when available
- high-confidence token count
- text hash and masked preview
- safe image summary values such as entropy, contrast, edge density,
  and sharpness

Raw enhanced images are not embedded in API, dashboard, CLI, or HTML
report output by default.

Enhanced images can be written only through the explicit local export
described in [Image Recoverability Export](image-recoverability-export.md).
The export is separate from result presentation and does not add image paths
or pixels to API, dashboard, default report, or evidence-graph metadata.

## Ranking

Candidate ranking compares each pipeline with the baseline pipelines.
The deterministic score considers:

- confidence improvement
- high-confidence token improvement
- word-count improvement
- consistency with other pipelines
- penalties for noisy or implausible OCR

States are:

- `no_improvement`
- `weak_candidate`
- `possible_recovery`
- `multi_pipeline_support`
- `review_required`
- `unsupported`

A single OCR result is never treated as confirmed recovery.
`multi_pipeline_support` means multiple pipelines produced consistent
candidate OCR; it still requires review.

## Pipeline Competition

Pipeline Competition Phase 1 groups OCR candidates before presentation.
Grouping uses deterministic whitespace normalization, conservative case
normalization, punctuation-aware tokenization, token sequence
comparison, and bounded edit similarity. The grouping is intentionally
conservative: very short strings and unrelated token sequences are not
merged just because they look superficially similar.

Each candidate group records:

- stable `pcg_` group ID
- supporting pipeline IDs
- pipeline support count
- independent transformation families
- representative masked preview and candidate hash
- token and character counts
- mean and maximum confidence
- confidence spread
- consistency score
- baseline support
- deterministic ranking score
- review state

Transformation families are:

- `baseline`
- `contrast`
- `gamma`
- `color_channel`
- `morphology`
- `threshold`
- `sharpening_frequency`

Competition states are:

- `isolated_candidate`
- `weak_multi_pipeline_support`
- `multi_pipeline_support`
- `cross_family_support`
- `strong_review_candidate`

The competition score rewards support from multiple pipelines, support
from different transformation families, high OCR confidence, stable
token sequences, and improvement over baseline. It penalizes isolated
outputs, support from near-identical families only, very short strings,
implausible OCR, and large confidence spread.

Even `strong_review_candidate` is still a review state. OCR consensus
alone is not confirmed recovery.

## Privacy

Standard mode shows counts, scores, pipeline IDs, hashes, masked
previews, and safe image metrics. It does not expose raw OCR candidate
text, raw pixels, enhanced images, or private paths.

Forensic mode may add safe graph references such as pipeline IDs,
candidate group IDs, and candidate hashes. Raw candidate text still
requires a separate explicit export or future debug option.

The controlled image export deliberately remains masked/hash-only. The
existing recovered-text permission applies to the separate PDF text export;
it does not authorize image OCR text.

OCR competition uses conservative normalization, cross-family support,
baseline comparison, plausibility penalties, and bounded candidate grouping to
reduce isolated/noisy false positives. These controls improve review ranking;
they do not turn pipeline agreement into confirmed recovery.

Text-shape plausibility is language-agnostic and Unicode-aware. Candidate ranking
records only bounded numeric ratios and counts for alphanumeric and punctuation
content, unique characters, transition diversity, repeated tokens, longest runs,
and short-period repetition. Symbol-only output is not candidate-eligible, while
short mixed identifiers and non-Latin alphanumeric tokens remain eligible.
Repetition penalties increase continuously with dominance rather than relying on
a dictionary or a fixture-specific rejection rule.

## Integration

Image recoverability is attached to page metadata and summarized at the
document level. The unified evidence graph adds recoverability nodes for
image candidates and links candidate-group nodes to their page-level
recoverability signal. If image forensic review signals are present,
the graph may correlate those signals with image recoverability
candidates.

## Adaptive regional analysis

Pipeline selection is deterministic and signal-driven. Low contrast selects
contrast/CLAHE/local contrast and gamma; channel imbalance selects channel
pipelines; dark backgrounds select inverted threshold/bottom-hat; uneven
backgrounds select adaptive threshold/local contrast; low sharpness selects
mild unsharp processing unless noise-like edge density argues against it.

The selector caps are `quick=2`, `standard=8`, `deep=16`, and `expert=28`
pipelines; the production quick preset skips competition entirely to preserve
its runtime contract. At most four deterministic regions are evaluated and each uses at
most three selected pipelines. Region output contains only stable IDs, bounded
bboxes, masked preview/hash, family support, confidence and robustness metrics.
No OCR consensus is confirmed recovery.

## Runtime diagnostics and process limits

Recoverability runtime reporting is deliberately content-free. It may report
the preset, selected pipeline count, selected region count, and a fixed OCR
timeout reason code. It does not report OCR text, exception messages, input
paths, or enhanced pixels. Each OCR call remains bounded by the configured
governor timeout and the recoverability-specific maximum.

The integration runner adds an outer per-test deadline and owns a separate
process group for every test. On timeout it terminates the group, including
nested Python and Tesseract children, then escalates to a forced stop only
after a short grace period. This outer limit does not replace or loosen the
inner OCR and CLI timeouts.

Restricted sandboxes may impose shared process, CPU, or memory limits across
the runner, pipeline threads, and Tesseract subprocesses. A sandbox-contention
timeout should be distinguished from a runtime regression by running the test
alone and repeating the complete suite. A failure that follows the same test
across those runs is treated as deterministic; an isolated outer timeout with
otherwise passing repetitions is recorded as environment contention.
