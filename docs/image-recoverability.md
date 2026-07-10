# Image Recoverability Phase 1

Image Recoverability Phase 1 runs a fixed set of deterministic,
classical image enhancement pipelines and compares their OCR metrics
against baseline OCR. It is a review aid for weak, obscured,
low-contrast, channel-specific, uneven-background, blurred, noisy, or
partially hidden image content.

It does not use AI. It does not claim that every redaction can be
reversed. OCR output from an enhanced pipeline is a candidate that
requires validation.

## Pipeline Set

The Phase 1 pipeline set is bounded and ordered. Pipeline IDs are stable
and use the `ir_` prefix. The current set is capped below 30 pipelines
and includes:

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

The quick and standard analysis presets record an explicit
`unsupported` / not-attempted image recoverability payload instead of
running the full OCR comparison pass. Deep and expert presets run the
Phase 1 comparison automatically.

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

## Privacy

Standard mode shows counts, scores, pipeline IDs, hashes, masked
previews, and safe image metrics. It does not expose raw OCR candidate
text, raw pixels, enhanced images, or private paths.

Forensic mode may add safe graph references such as pipeline IDs and
candidate hashes. Raw candidate text still requires a separate explicit
export or future debug option.

## Integration

Image recoverability is attached to page metadata and summarized at the
document level. The unified evidence graph adds recoverability nodes for
image candidates and links them to their page. If image forensic review
signals are present, the graph may correlate those signals with image
recoverability candidates.
