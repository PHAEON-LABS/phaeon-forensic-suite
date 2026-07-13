# Forensic Suite 2.12-dev Status

Current clean HEAD at the start of checkpoint preparation:
`e1d8622 Add forensic evaluation framework`

The annotated `v2.11-dev` checkpoint remains unchanged and resolves to commit
`3eec6f0`. This document summarizes the development work after that checkpoint
and the state being prepared for `v2.12-dev`. It does not create the tag.

## Changes Since v2.11-dev

The post-checkpoint history contains two maintenance/synchronization commits
followed by six feature, audit, and evaluation commits:

- `897a54c Delete forensic_suite/config.py.backup-20260629-123440`
- `3771a9a Merge remote-tracking branch 'origin/main'`
- `8091a11 Add explainable forensic findings`
- `793b9ed Add forensic correlation engine`
- `afcb212 Add forensic confidence engine`
- `9ae0571 Add forensic investigation engine`
- `64fdd14 Audit unredacter integration candidates`
- `e1d8622 Add forensic evaluation framework`

No production scoring was changed merely to improve evaluation metrics.

## Explainable Forensics Phase 1

Explainable Forensics turns privacy-safe technical signals into bounded,
deterministic review explanations. Each explanation separates observed facts,
an inferred interpretation, alternatives, limitations, and a recommended
review action. Stable IDs and deterministic ranking preserve traceability.

PDF recoverability still requires the supported object-model case of text data
followed by a later overlapping visual overlay. Cross-family OCR remains a
candidate for review, and image inconsistencies remain contextual signals.
Explanations are not factual, legal, intent, or attribution conclusions.

## Correlation Engine Phase 1

The Correlation Engine groups signals that refer to the same document, page,
object, or bounded image region. It uses fixed signal-family and module
taxonomies, deduplicates repeated support, and records independence,
traceability, alternatives, and limitations. Correlation raises review
priority only; it does not convert technical support into proof.

Cross-document correlation is not implemented in Phase 1 and remains an
explicitly unsupported evaluation contract.

## Confidence Engine Phase 1

Confidence is calculated separately for PDF recoverability, image
recoverability, image-manipulation review, document history, cross-page
patterns, and overall document review priority. Each section exposes bounded
dimensions for evidence strength, independence, traceability, reproducibility,
coverage, data quality, uncertainty, contradictions, and unsupported scope.

Confidence is a review aid. Its scores and levels are not probabilities of
truth, legal standards, intent attribution, or forensic certainty.

## Investigation Engine Phase 1

The Investigation Engine converts safe evidence, explanations, correlations,
confidence, recoverability, history, risk, and image signals into a stable
ranked review plan. Items include target type, supporting safe IDs, reasons,
recommended actions, limitations, estimated effort, and completion criteria.

High or urgent priority means inspect earlier; it does not mean the underlying
hypothesis is more likely true or legally established.

## Unredacter Integration Audit

The local Unredacter checkout was reviewed without copying code, dependencies,
fixtures, images, or generated output. Direct reuse remains unsuitable because
GPLv3 compatibility has not been established for this repository. The audited
Electron/browser/font-dependent pixelation guessing approach also did not meet
the current reliability, boundedness, deterministic, privacy, and regression
requirements.

The narrow pixelation-hypothesis concept remains quarantined as possible future
research requiring an independent clean design and license review. No
Unredacter code was integrated.

## Evaluation Framework Phase 1

The framework evaluates expected technical signals and fixture outcomes. It
does not establish legal or forensic certainty and is not an external accuracy
study. The current dataset is deterministic, synthetic, curated, and designed
around known supported behaviors and hard negative controls.

The registered domains are:

1. PDF visual redaction
2. PDF recoverability
3. PDF document history
4. image forensics
5. image recoverability
6. image manipulation
7. pipeline competition
8. correlation
9. confidence
10. investigation priority

The runner reports TP, FP, TN, FN, precision, recall/sensitivity, specificity,
false-positive rate, false-negative rate, F1, multiclass/allowed-state
accuracy, confusion matrices, runtime, bounded diagnostics, and repeat
stability. Baseline comparisons detect classification, metric, runtime, and
determinism regressions without overwriting the baseline.

Unsupported, skipped, and error cases are reported separately. They are never
silently converted into negatives or included in TP/FP/TN/FN.

## Current Validated Counts

- Unit/regression suite: 270 tests OK
- Integration suite: 3 tests OK
- PDF validation corpus: 16 cases, status OK
- Evaluation registry: 42 cases across 10 domains
- Evaluated: 41
- Explicitly unsupported: 1 cross-document correlation case
- Skipped: 0
- Error: 0
- Evaluation coverage: 97.619%
- Hard-negative false positives: 0
- Precision: 1.0 on the current deterministic synthetic evaluation set
- Recall: 1.0 on the current deterministic synthetic evaluation set
- F1: 1.0 on the current deterministic synthetic evaluation set
- Repeat count: 2
- Normalized deterministic output: stable

These metrics describe only the current curated fixtures. They do not imply
universal accuracy, performance on arbitrary documents, or validated
real-world forensic sensitivity or specificity.

## Privacy And Default-Output Policy

- Standard mode remains the default for CLI, API, dashboard, and reports.
- Forensic mode is explicit opt-in and does not itself enable raw content or
  exports.
- Default output contains bounded counts, states, reason codes, scores, hashes,
  masked previews, safe geometry, and stable IDs.
- Raw recovered PDF text requires the existing explicit recovered-text export.
- Raw OCR candidate text remains excluded from standard output and the
  controlled image-recoverability export.
- Raw pixels, enhanced images, source crops, PDF streams/operators, JavaScript
  bodies, embedded-file contents, raw metadata values, and private paths remain
  excluded from default presentation.
- Controlled image export remains local, bounded, destination-required, and
  independent of forensic mode.
- Reports, evaluation reports/baselines, generated fixtures, output, logs,
  distributions, releases, recovered-text exports, image-recoverability
  exports, and generated/enhanced/altered images remain ignored local
  artifacts and must not be staged or committed.
- No evaluation or analysis content is sent to an external service.

## Known Limitations

- Synthetic and curated metrics do not establish real-world accuracy.
- Independent external real-world validation is still missing.
- Cross-document correlation remains unsupported.
- Unsupported cases are reported and are not counted as negative outcomes.
- OCR consensus is not confirmed recovery.
- Manipulation-review signals are not proof of manipulation, cloning, cause,
  authorship, or intent.
- Confidence and investigation priority are review aids, not probabilities or
  legal conclusions.
- Unredacter code was not integrated because of licensing and reliability
  concerns.
- Image recoverability depends on local OCR behavior outside the scripted
  deterministic evaluation observations.
- PDF geometry is estimated and recoverability covers only supported PDF
  object-model cases, not every redaction method.
- Runtime varies by host even when normalized technical output is stable.
- The evaluation registry is intentionally bounded and does not represent all
  benign, adversarial, malformed, or real-world documents and images.

## Next Milestones

1. Create `v2.12-dev` only after explicit tag authorization and a clean final
   invariant check.
2. Add independently sourced, legally reviewable real-world validation cases
   with privacy-safe ground-truth handling.
3. Expand benign/adversarial and malformed controls without tuning production
   behavior merely to improve metrics.
4. Design a bounded cross-document correlation contract before changing its
   unsupported status.
5. Store any accepted evaluation baseline locally under ignored report paths;
   never overwrite or commit it automatically.
6. Continue conservative PDF object-model and image review coverage while
   preserving explicit unsupported states and safe default presentation.
7. Revisit pixelation research only through an independent clean design after
   license, privacy, false-positive, and reproducibility review.
