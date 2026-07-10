# Forensic Suite 2.10-dev Status

Current clean HEAD at the start of checkpoint preparation:
`1125255 Add image manipulation analysis phase one`

This document summarizes the current 2.10-dev state after the Forensic
Mode, PDF recoverability, document history, evidence graph, image
recoverability, pipeline competition, and image manipulation phase-one
work.

## Major Changes Since v2.9-dev

The `v2.9-dev` tag remains the PDF structure/risk checkpoint. The
2.10-dev line adds a broader privacy-safe forensic workspace:

- Forensic Mode and Forensic Workspace metadata.
- PDF recoverability for PDF text objects that remain behind later
  visual overlays.
- Controlled recovered-text export.
- Recoverability trace metadata and visual trace rendering.
- Expanded PDF structure signals.
- PDF Document History Analysis Phase 1.
- Unified Evidence Graph Phase 1.
- Image Forensics Phase 1.
- Image Recoverability Phase 1 with 28 deterministic enhancement
  pipelines.
- Pipeline Competition Phase 1 for image recoverability candidates.
- Image Manipulation Detection Phase 1.

## Forensic Mode

Forensic Mode is an explicit opt-in policy. Standard mode remains the
default for CLI, API, dashboard, and report output.

The workspace model records evidence areas, selected pages, source kind,
and presentation-policy flags. Forensic mode may add safe references
such as fragment IDs, pipeline IDs, hashes, bboxes, and numeric scores.
It does not automatically expose raw recovered text, PDF streams,
JavaScript bodies, embedded file content, raw pixels, enhanced images,
or private paths.

## PDF Recoverability

PDF recoverability covers the narrow object-model case where PDF text
operators remain in the content stream and are visually covered by later
overlays. It does not claim that all redactions can be reversed.

Page and document summaries include status, fragment counts, character
counts, masked previews, hashes, confidence, reasons, and trace counts.
Recovered text is not shown in default output.

## Controlled Recovered-Text Export

Raw recovered text remains opt-in. It is available only through an
explicit export path and is not written by default analysis, document
aggregation, API responses, dashboard views, CLI summaries, or HTML
reports.

## Trace Metadata And Visual Rendering

Recoverability traces link text fragments to covering overlays using
safe metadata:

- page number
- fragment ID
- overlay ID
- text and overlay bboxes
- overlap ratio and area
- reason code
- confidence

Presentation adds bounded visual trace rectangles for review without
including raw PDF text.

## Expanded PDF Structure Signals

The PDF structure layer now tracks additional privacy-safe counts and
page lists for:

- clipping paths
- soft masks
- image masks
- nested Form XObjects
- optional content groups and marked content
- incremental updates
- object streams
- xref anomalies
- document and page actions
- JavaScript action markers
- file attachments and embedded-file references

These signals support review and risk context. They are not proof of
manipulation or data leakage.

## Document History Analysis

Document History Analysis Phase 1 records count-only structural signals
for revision and history review:

- repeated EOF markers
- previous xref pointers
- incremental revision markers
- object streams
- embedded-file references
- file-attachment annotations
- document/page actions
- JavaScript action markers
- metadata timestamp inconsistencies

Raw metadata values, embedded file contents, JavaScript bodies, and raw
PDF streams are not exposed.

## Unified Evidence Graph

The Unified Evidence Graph correlates document, page, PDF structure,
recoverability, document history, image forensics, image manipulation,
pipeline competition, OCR availability, page findings, cross-page
findings, and risk nodes.

Graph output is bounded and privacy-safe:

- 200 nodes
- 400 edges
- 120 page groups
- small capped safe-reference lists

Standard mode includes stable IDs, categories, reason codes, counts,
confidence, severity, and page numbers. Forensic mode may add safe
numeric or hashed references only.

## Image Forensics

Image Forensics Phase 1 records deterministic classical image
statistics:

- dimensions and pixel count
- color mode, channel count, and bit depth
- luminance histogram and summary values
- contrast, entropy, sharpness, and edge density
- channel statistics and imbalance
- saturation
- alpha presence
- safe compression metadata

These are review signals only and do not prove manipulation.

## Image Recoverability

Image Recoverability Phase 1 runs 28 fixed deterministic enhancement
pipelines with stable `ir_` IDs. The set includes baseline, contrast,
gamma, color-channel, morphology, threshold, high-pass, and unsharp
pipelines.

Deep and expert presets run the OCR comparison. Quick and standard
presets record a not-attempted payload to keep runtime bounded.

Recorded output includes pipeline IDs, ordered steps, runtime, output
dimensions, OCR length/count metrics, confidence metrics, hashes,
masked previews, and safe image summaries. Raw OCR candidate text and
enhanced images are not exposed by default.

## Pipeline Competition

Pipeline Competition Phase 1 groups OCR candidates using conservative
normalization, token comparison, and bounded edit similarity. It ranks
repeated candidates above isolated outputs and rewards support across
different transformation families.

Competition output includes group IDs, supporting pipeline IDs, family
counts, masked preview, candidate hash, confidence metrics,
consistency score, baseline support, ranking score, and review state.
OCR consensus is never treated as confirmed recovery.

## Image Manipulation Analysis Phase One

Image Manipulation Detection Phase 1 records deterministic numeric
signals:

- Error Level Analysis for JPEG sources
- JPEG format, quantization, fingerprint, block-grid, and conservative
  double-compression indicators
- local noise inconsistency
- local sharpness inconsistency
- alpha/transparency indicators
- bounded region metadata
- explicit unsupported states for resampling and copy-move detection

Generated ELA images, raw pixels, source crops, enhanced images, and
private paths are not embedded in default output.

## Current Validation Counts

Latest validation for this checkpoint:

- PDF validation corpus: 16 cases, status OK.
- Regression suite: 194 tests OK.
- Integration suite: 3 tests OK.
- `check_project.sh`: OK.
- Repository guard: OK.

The release check is part of the final checkpoint validation sequence.

## Privacy And Default Output Policy

Default output is privacy-safe by design:

- Standard mode is the default.
- Raw recovered text is opt-in only.
- Raw OCR candidate text is not shown in standard presentation.
- Raw pixels, generated ELA images, enhanced images, and source crops
  are not embedded by default.
- Private paths are removed from public presentation payloads.
- Raw PDF streams, raw operators, embedded file contents, JavaScript
  bodies, and raw metadata values are not shown.
- Reports, generated fixtures, output images, logs, release archives,
  and recovered-text exports remain generated artifacts and must not be
  committed.

## Known Limitations

- OCR consensus is not confirmed recovery.
- ELA, noise, and sharpness signals are not proof of manipulation.
- Resampling and copy-move detection are currently unsupported or
  placeholder areas.
- Image recoverability results require contextual review.
- Raw recovered text remains opt-in.
- Synthetic corpus coverage is not exhaustive.
- PDF text geometry is estimated from PDF operators and font metrics;
  it is not pixel-perfect rendering proof.
- PDF recoverability covers only supported object-model cases and does
  not handle every redaction method.
- Image recoverability runs OCR and depends on local Tesseract behavior.
- Risk scoring is deterministic and conservative, but it is not a legal
  or forensic certainty score.

## Next Milestones

1. Freeze and tag the 2.10-dev checkpoint after validation.
2. Add additional integration coverage for forensic mode and
   image-manipulation summaries through full CLI runs.
3. Expand the synthetic corpus for clipping paths, masks, optional
   content, nested forms, resampling fixtures, and benign manipulation
   controls.
4. Add explicit export flows for image recoverability artifacts if
   needed, keeping standard output privacy-safe.
5. Improve unsupported resampling and copy-move areas only when robust,
   bounded deterministic detectors are available.
