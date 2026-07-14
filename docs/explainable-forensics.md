# Explainable Forensics Phase 1

For the 2.13 development checkpoint, these explanation contracts are included
in the deterministic synthetic evaluation path through correlation,
confidence, and investigation fixtures. Evaluation measures expected technical
outcomes only and does not make an explanation a finding of fact or legal
conclusion.

Phase 1 converts privacy-safe forensic signals into deterministic technical explanations. It uses fixed rules only: no external AI, model inference, or network access is used.

Each explanation separates observed facts, an inferred interpretation, alternative explanations, limitations, and a recommended review action. Stable IDs are derived from the category, affected pages, and reason codes. Ranking rewards independent evidence families and page/object/region traceability, penalizes incomplete or weak support, and uses stable tie-breaking. Output is capped at 20 explanations per document and four per page.

Supported categories are `recoverable_pdf_text`, `possible_visual_redaction`, `document_history_revision`, `embedded_or_active_content`, `image_recoverability_candidate`, `image_manipulation_review`, `cross_page_pattern`, and `incomplete_analysis_scope`.

Confirmed PDF recoverability requires a trace showing text data followed by a later overlapping visual overlay. An overlay painted before text does not qualify. Cross-family OCR consensus remains a review candidate, not confirmed recovery. Statistical image inconsistencies remain contextual review signals and are not proof of manipulation.

Standard mode presents concise explanations without evidence node IDs, reason codes, ranking metrics, or private implementation details. Forensic mode may add safe IDs, hashes, reason codes, counts, and object/fragment/region references. Neither mode exposes raw recovered text, raw OCR text, pixels, streams, JavaScript bodies, embedded content, or private paths by default.

The explanations are technical review aids. They are not legal conclusions, do not identify an actor, do not attribute intent, and do not mean that every redaction is reversible.

Correlation Engine Phase 1 can reference explanation IDs as cautious supporting context. An explanation contributes only when it applies to the correlated page or document scope; it does not convert a correlation into proof.

Confidence sections may link explanation IDs as review context and count them once. Alternatives and limitations contribute to uncertainty and penalties; explanation wording remains available so a confidence score never replaces its basis.

Investigation items reuse explanation facts, limitations, and recommended actions as bounded context. Explanation IDs are shown only in forensic mode and do not turn a review recommendation into a conclusion.
