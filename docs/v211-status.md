# Forensic Suite 2.11-dev Status

Current clean HEAD at the start of checkpoint preparation:
`bc75239 Add controlled image recoverability export`

The previous annotated `v2.10-dev` checkpoint remains unchanged and resolves
to commit `5eed4be`. This document summarizes the four development commits
after that checkpoint and the validated state prepared for `v2.11-dev`.

## Changes Since v2.10-dev

- `7d8dea6 Expand image manipulation analysis`
- `9ac2901 Add adaptive regional image recoverability`
- `391148f Stabilize recoverability integration tests`
- `bc75239 Add controlled image recoverability export`

Together these changes extend deterministic image review, bound regional OCR
work, harden nested-process testing, and add an explicit local visual export
without changing the privacy-safe default presentation model.

## Image Manipulation Phase 2

Image Manipulation Detection Phase 2 adds bounded classical review signals:

- horizontal and vertical periodic interpolation/resampling indicators
- three fixed-quality in-memory JPEG recompressions assessed with ELA and
  block-grid context
- deterministic grayscale copy-move candidates with stable IDs, separated
  bbox pairs, similarity, displacement, and bounded support counts
- existing ELA/JPEG, local noise, local sharpness, and alpha-boundary signals

Unsuitable inputs retain explicit unsupported states. Copy-move output is
capped at eight candidates, and manipulation regions remain capped at twelve
in the sanitized payload. These are review signals, not manipulation verdicts.

## Adaptive Regional Image Recoverability

Pipeline selection is deterministic and signal-driven. Low contrast, channel
imbalance, dark background, uneven illumination, and low sharpness select a
bounded subset of the 28 stable enhancement pipelines. At most four regions
are evaluated, with at most three selected pipelines per region.

Current production preset behavior:

- Quick: competition skipped; a not-attempted payload is recorded
- Standard: at most 8 selected pipelines
- Deep: at most 16 selected pipelines
- Expert: at most 28 selected pipelines
- Regional candidates: at most 4 per page
- Regional pipelines: at most 3 per region

Regional results contain stable IDs, bounded bboxes, hashes, masked previews,
family support, confidence, and robustness metrics. They contain no raw pixels
or OCR text.

## OCR Competition And False-Positive Handling

Pipeline Competition uses conservative normalization, punctuation-aware token
comparison, bounded edit similarity, baseline comparison, transformation
family diversity, plausibility penalties, and deterministic ranking. Isolated,
short, noisy, same-family-only, or unstable candidates are penalized. Multiple
pipelines can increase review support, but OCR consensus is not confirmed
recovery.

## Integration-Test Supervision And Diagnostics

The integration runner discovers and executes all three integration tests
individually. Each test receives its own process group and a default outer
300-second timeout in addition to its internal CLI/subprocess timeout. On an
outer timeout the complete group, including nested Python/Tesseract children,
is terminated and then killed only after a five-second grace period.

Per-test output records the stable test ID, elapsed seconds, status, and a
fixed timeout reason. Recoverability diagnostics record only preset, selected
pipeline count, selected region count, and OCR-timeout count. They do not log
private paths or raw OCR text. Runtime variance in restricted sandboxes remains
possible and must be distinguished from a repeatable test failure.

## Controlled Image Recoverability Export

Enhanced-image export is explicit opt-in through:

```text
--export-image-recoverability DIR
--export-top-image-pipelines N
--export-image-regions
```

The destination is required and must not already exist. A successful package
contains deterministic PNG names, atomic JSON/TXT manifests, and a static
local HTML comparison page with inline CSS and escaped dynamic values. It has
no CDN, external JavaScript, network dependency, source-derived filename, or
absolute artifact reference.

Current package limits:

- at most 16 represented pages
- at most 8 top full-image pipelines per page; default 3
- at most 4 regions per page
- at most 3 pipelines per region
- at most 64 total files, including manifests and HTML
- at most 1400 pixels on the largest exported image dimension

Exports are built in a temporary sibling directory and published atomically.
Collisions are rejected, sources are never overwritten, and partial output is
removed after failure. The manifest uses safe relative artifact IDs only.

## Current Validation Counts

Latest validated checkpoint counts:

- PDF validation corpus: 16 cases, status OK
- Unit/regression suite: 211 tests OK
- Integration suite: 3 tests OK
- `check_project.sh`: OK
- `check_release.sh`: OK
- tracked/staged repository guard: OK

## Privacy And Default-Output Policy

- Standard mode remains the default for CLI, API, dashboard, and HTML report.
- Forensic mode is explicit and does not itself enable raw content or exports.
- Normal output contains bounded counts, states, reason codes, scores, hashes,
  masked previews, safe geometry, and stable evidence IDs only.
- Raw OCR text, raw pixels, enhanced images, private paths, PDF streams,
  JavaScript bodies, embedded file contents, and raw metadata values remain
  excluded from normal presentation.
- Raw OCR text also remains excluded from the controlled image export. The
  separate PDF recovered-text export has its own explicit path and narrow
  object-model policy.
- Image export is explicit opt-in, destination-required, bounded, local, and
  never embedded automatically in API/dashboard/report output.
- Default evidence graphs do not store absolute export destinations. Explicit
  export manifests may use safe relative artifact IDs.
- Generated reports, fixtures, output, logs, distributions, releases, text
  exports, image exports, and generated/enhanced/altered image directories are
  local artifacts and must remain ignored and unstaged.

## Known Limitations

- OCR consensus is not confirmed recovery.
- Regional enhancement success still requires review.
- Copy-move candidates are not confirmed cloning.
- Resampling, JPEG, ELA, and noise signals are not proof of manipulation.
- Raw OCR text remains excluded from normal output and the controlled image
  export.
- Image export is explicit opt-in and bounded; it is not a complete evidence
  archive or a raw-pixel export.
- Synthetic fixtures do not cover all real-world documents or images.
- No AI explanation layer exists yet.
- Sharpness and alpha inconsistencies are contextual review signals only.
- PDF text geometry is estimated and PDF recoverability covers only supported
  object-model cases.
- OCR behavior depends on the local Tesseract installation and resource limits.
- Deterministic risk scores and review states are not legal or forensic
  certainty scores.

## Next Milestones

1. Tag the validated documentation checkpoint as `v2.11-dev` only after an
   explicit tag request.
2. Expand real-world and synthetic benign/adversarial image fixtures without
   weakening privacy or deterministic bounds.
3. Add broader end-to-end coverage for Standard/Deep export workflows while
   keeping generated packages temporary and untracked.
4. Improve spatial correlation between manipulation regions, recoverability
   regions, and evidence groups without promoting correlation to proof.
5. Evaluate an optional local AI explanation layer only after a separate
   privacy, provenance, and non-certainty design review.
6. Continue PDF revision/history and object-model coverage with bounded,
   content-minimizing analysis.
