# Confidence Engine Phase 1

The [Evaluation Framework](evaluation-framework.md) evaluates strong and weak
confidence outcomes against synthetic document metadata. It does not alter
production confidence scoring to improve evaluation metrics.

The validated 2.13 evaluation result applies only to the current curated
synthetic fixtures. It does not calibrate confidence against real-world case
frequency, ground truth, or legal standards.

Confidence Engine Phase 1 summarizes deterministic review support without replacing the underlying evidence. Confidence is not truth, proof, intent attribution, or legal certainty. No AI or network access is used.

The engine always keeps these domains separate: PDF recoverability, image recoverability, image-manipulation review, document history, cross-page patterns, and overall document review priority. A high score in one domain does not transfer to another domain.

## Dimensions

Each domain exposes a 0–100 review score and the separate dimensions evidence strength, evidence independence, traceability, reproducibility, analysis coverage, data quality, uncertainty, contradiction/alternative-hypothesis penalty, and unsupported-scope penalty. Positive factors, negative factors, limitations, coverage, and safe supporting references explain every result.

Levels are `insufficient_evidence`, `low`, `moderate`, `substantial`, and `high_review_priority`. These labels never mean proven, certain, confirmed manipulation, guaranteed recovery, or legally established.

## Domain formula

The bounded domain formula is:

`30% evidence strength + 20% independence + 15% traceability + 10% reproducibility + 15% coverage + 10% data quality - contradiction/alternative penalties - unsupported-scope penalty`.

Correlation scores and independence values are used by maximum or unique stable ID, not by summing duplicate nodes. Page, region, object, correlation, explanation, and evidence references are capped. Repeated near-duplicate observations therefore cannot inflate independence.

Contradictions include enhanced OCR that does not improve baseline confidence, recoverability candidates without spatial traces, overlays without later-overlay ordering traces, ELA without noise or sharpness support, isolated copy-move candidates that may reflect repeated texture, metadata inconsistencies without revision structure, incomplete PDF coverage, missing/error pages, and unsupported modules.

## Overall composition

Overall review confidence is deliberately not an average. It uses 75% of the strongest domain, no more than 15 points of support from other domains that each have their own correlation and moderate independence, and 10% analysis coverage, followed by the unsupported-scope penalty. This preserves strong technical review signals while preventing unrelated weak domains from diluting or inflating the result.

## Privacy

Standard mode shows dimensions, factors, limitations, coverage, and uncertainty without node/correlation/explanation IDs or diagnostic metrics. Forensic mode may add safe IDs and bounded numeric diagnostics. Neither mode exposes recovered text, OCR text, pixels, PDF streams/operators, JavaScript bodies, embedded content, or private paths by default.

Investigation Engine Phase 1 uses confidence as one bounded priority input. Confidence never replaces review value: incomplete coverage can create an early completion task even when evidence strength is low.
