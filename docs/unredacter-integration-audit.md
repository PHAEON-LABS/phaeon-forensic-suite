# Unredacter Integration Phase 1 Audit

## Decision

The local Unredacter checkout was audited at revision `fc383c7`. Phase 1 is
audit-only: no Unredacter code, fixture, image, dependency, or generated output
was copied or integrated. None of the reviewed techniques passed every gate for
measurable benefit, deterministic operation, privacy-safe defaults, current
dependencies, bounded execution, and clear regression tests.

The machine-readable companion
[`unredacter-integration-audit.json`](unredacter-integration-audit.json) is the
canonical ordered capability inventory.

## License and dependencies

Unredacter declares GPLv3 in both `LICENSE` and `package.json`. Direct source
reuse remains `license_or_dependency_review_required`; this audit is not a
license-compatibility determination. Forensic-Suite has no repository license
file establishing compatibility for importing GPL-covered code, so no code was
copied.

The implementation depends on Electron 9, TypeScript, Jimp, Sharp, Lodash, and
browser font rasterization. These dependencies were not added. The old desktop
dependency tree would require separate maintenance and supply-chain review.

## Observed design

Unredacter is a local Electron demonstration for one narrow case: manually
cropped text obscured by fixed-size block pixelation. It renders candidate text
with hard-coded browser CSS, re-applies block averaging, aligns the result using
manual offsets, and ranks candidates by raster difference. Recursive search
extends guesses from a hard-coded character set to a hard-coded maximum length.

It does not parse PDFs, extract PDF text, inspect operators or content streams,
associate source-object geometry, process clipping paths, traverse Form
XObjects, inspect incremental revisions, run OCR, apply general enhancement
pipelines, or produce a bounded forensic report. There is no CLI and no
automated test suite. Its raster input and demonstration asset were not copied.

## Capability classification

| Area | Classification | Comparison |
| --- | --- | --- |
| PDF parsing and text extraction | `stronger_in_forensic_suite` / `not_relevant` | Forensic-Suite parses structure and produces bounded recoverability traces; Unredacter has no PDF support. |
| Overlay detection and object ordering | `stronger_in_forensic_suite` | Forensic-Suite tracks geometry and paint order. Unredacter starts from a manually cropped raster. |
| Content streams, clipping, and Form XObjects | `stronger_in_forensic_suite` | Unredacter has no corresponding representation or traversal. |
| Incremental revisions | `stronger_in_forensic_suite` | Forensic-Suite has document-history signals; Unredacter has none. |
| Channel, contrast, gamma, morphology, and threshold pipelines | `stronger_in_forensic_suite` | Forensic-Suite has a fixed bounded family set. Unredacter only re-simulates block averaging. |
| OCR and candidate competition | `stronger_in_forensic_suite` | Forensic-Suite compares OCR metrics, baselines, families, stability, and masked/hash-only output. Unredacter performs no OCR. |
| Raster-difference candidate scoring | `needs_rewrite` | It is coupled to manual font, CSS, crop, block, and offset assumptions. |
| Pixelation hypothesis matching | `useful_candidate` | Novel as future bounded research; it is not accepted for Phase 1. |
| Recursive text guessing | `unsafe_or_unreliable` | It guesses missing text from a supplied alphabet and presentation model without independent evidence or calibrated uncertainty. |
| Candidate display/export | `unsafe_or_unreliable` | Guesses and image data appear directly in the UI, conflicting with safe default presentation. |
| Desktop runtime | `license_or_dependency_review_required` | Electron/Jimp/Sharp and browser rasterization add license, dependency, and reproducibility work. |
| Local processing | `already_supported` | Source analysis found no remote analysis service; Forensic-Suite already requires local operation. |
| Evidence and review model | `stronger_in_forensic_suite` | Unredacter has no graph, explanation, correlation, confidence, or investigation layer. |
| Demonstration assets | `not_relevant` | Existing assets are not suitable forensic fixtures and were not copied. |

Forensic-Suite's PDF structure inventory, recoverability decisions, trace
metadata, visual trace presentation, expanded structure signals, document
history, image forensics, image recoverability, pipeline competition, and image
manipulation analysis were each checked against the audited source. Its evidence
graph, explanations, correlations, confidence model, and investigation plan
were also compared. The machine-readable inventory records these comparisons
individually; no audited capability is stronger in any of these areas.

## Explicit gap review

PDF operator sequence handling, later-overlay text extraction, text/object
geometry, clipping paths, Form XObjects, and incremental revisions are absent
from Unredacter and already represented more strongly in Forensic-Suite.

Image channel separation, contrast, gamma, morphology, thresholding, OCR
candidate scoring, and controlled candidate export are also already stronger in
Forensic-Suite. Unredacter contributes no independent enhancement transform
that can be added with current dependencies.

Its special heuristic is block-pixelation hypothesis matching. This is not
ordinary enhancement or OCR: it enumerates possible strings and selects the
rendering most similar to observed blocks. It can demonstrate why pixelation is
unsafe, but a close match does not establish that the guessed text was present.

## Candidate: bounded pixelation analysis

- Source: `src/preload.ts:guessRecursive` and `src/main.ts:redact`.
- Purpose: compare re-rendered text hypotheses with a block-pixelated raster.
- Current equivalent: none; image recoverability operates on observed pixels
  and OCR candidates rather than guessed source strings.
- Possible benefit: on newly generated synthetic fixtures, measure whether
  block averages distinguish a small, explicitly supplied hypothesis set better
  than chance.
- Risks: hypothesis bias, false reconstruction, font mismatch, rasterizer
  differences, crop/offset sensitivity, exponential search, and disclosure of
  guesses.
- Privacy: unacceptable if raw guesses or pixels enter normal results; a future
  design would need counts, hashes, metrics, and explicit export only.
- Determinism: requires a fixed integer renderer and font asset, stable
  ordering, strict candidate/time/memory caps, and repeatability tests.
- Dependencies: the Electron/Jimp/Sharp implementation is not accepted.
- Tests: synthetic positives, visually similar negatives, wrong-font and wrong-
  block-size controls, false-positive rate, runtime/memory caps, repeated-result
  equality, and presentation privacy.
- Proposed target after an independent redesign:
  `forensic_suite/engines/image_recoverability.py`, not a parallel subsystem.

The candidate is quarantined for future research. Baseline and
after-integration evaluation are not applicable in Phase 1; behavior, runtime,
memory use, dependencies, evidence graph, and presentation remain unchanged.

## Rejected and quarantined behavior

Recursive recovery of unrestricted text is rejected because it guesses missing
content without independent evidence and lacks suitable bounds for untrusted
input. Direct display of guessed text and image data is rejected for default
output. Manual CSS/font calibration is rejected as a forensic invariant.
Browser-dependent rasterization is rejected as a stable cross-platform
measurement basis. No general reversibility, recovery assurance, attribution,
intent, or legal conclusion is adopted.

Future work must be an independent clean implementation after license review,
use only synthetic fixtures, report review candidates rather than recovered
truth, remain local and deterministic, and preserve existing evidence,
confidence, investigation, privacy, and export boundaries.

## 2.12 checkpoint disposition

The audit remains audit-only for the 2.12 development checkpoint. Unredacter
code was not integrated because GPLv3 compatibility has not been established
for this repository and the reviewed browser/font-dependent guessing approach
did not satisfy the reliability, boundedness, privacy, and deterministic
quality gates. This disposition does not claim that the audited demonstration
is universally ineffective; it records why it is unsuitable for integration
under the current Forensic-Suite requirements.
