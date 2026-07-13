# Correlation Engine Phase 1

The [Evaluation Framework](evaluation-framework.md) checks supported synthetic
correlation outcomes and negative controls. Cross-document correlation remains
explicitly unsupported and is reported as coverage rather than counted as a
negative result.

Correlation Engine Phase 1 groups privacy-safe technical signals that support the same document, page, object, or image region. It is deterministic and rule-based. It does not use AI or network access.

Each group has a stable ID, category, bounded score, confidence, independence score, contributing modules and signal families, safe references, observed facts, a cautious interpretation, alternatives, limitations, and a recommended review action. A correlation raises review priority only; it is not proof, a legal conclusion, or an attribution of intent.

The engine supports visual-redaction, recoverability/history, cross-page overlay, image-recoverability consensus, multi-family image inconsistency, shared recoverability/manipulation region, active-content/history, and incomplete-scope groups.

## Independence and scoring

The fixed family taxonomy maps related signals to their originating modules. A family and module contribute at most once to independence, even when many duplicate or near-duplicate nodes exist. Repeated deterministic observations add only a small capped traceability bonus. Shared page or region references improve traceability. Unsupported modules, incomplete coverage, and weak spatial association reduce the score. Scores are capped at 100 and sorted with stable deterministic tie-breakers.

States are `isolated_signal`, `weak_correlation`, `multi_signal_review`, `independent_support`, and `strong_review_priority`. None of these states means confirmed recovery or proven manipulation.

## Privacy and limits

Output is capped at 16 groups per document and four per page. Standard mode omits supporting node IDs, explanation IDs, and region/object references. Forensic mode may show those safe references plus numeric metrics. Neither mode exposes recovered text, OCR text, pixels, streams/operators, JavaScript bodies, embedded file content, or private absolute paths by default.

Confidence Engine Phase 1 consumes bounded correlation scores, unique families/modules, traceability, alternatives, and safe references as explainable factors. Duplicate correlations are deduplicated and cannot increase confidence independence.

Investigation items link correlation IDs to concrete review targets and actions. Near-duplicate correlations for the same target/hypothesis are merged and cannot create repeated priority items.
