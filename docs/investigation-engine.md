# Investigation Engine Phase 1

The [Evaluation Framework](evaluation-framework.md) evaluates high-priority and
negative-control investigation outcomes against synthetic document metadata.
Production priority scoring is unchanged.

Evaluation priority outcomes are fixture expectations, not evidence that a
high-ranked item is true. Confidence and investigation priority remain review
aids and do not establish legal or forensic conclusions.

Investigation Engine Phase 1 converts privacy-safe evidence, explanations, correlations, confidence sections, risk, recoverability, history, and image-analysis signals into a deterministic review plan. It recommends what to inspect first. It does not make legal conclusions, attribute intent, determine guilt, or replace human review.

Each item has a stable ID, rank, bounded priority score and level, review target, safe references, supporting IDs, observed facts, priority reason, recommended action, expected review value, limitations, and completion criteria. Levels are `informational`, `low`, `medium`, `high`, and `urgent_review`. Urgent review means inspect first, not most likely true.

## Priority formula

Priority combines 35% base review value, 25% domain confidence, 15% strongest matching correlation, 10% independence, 5% data quality, bounded traceability/repeated-page bonuses, and—only for completion tasks—a separate bounded incomplete-scope value. Contradiction, unsupported-scope, and high-uncertainty penalties reduce priority.

Inputs enter by bounded maximum or unique stable ID. Repeated nodes, duplicate correlations, and near-duplicate explanations do not add repeatedly. Items with the same category, target type, page set, and region/object set are merged while supporting IDs are preserved. Output is capped at 24 items and two items per page/category.

Review value is not certainty. A missing-analysis item can be high priority despite low evidence strength, while a technically strong image signal remains only a review task. PDF recoverability never implies manipulation, image inconsistency never implies recoverable text, and history signals never imply intent.

## Plan summary and completion

The summary includes counts by priority/category/target, top pages and regions, incomplete/contradiction counts, and a bounded workload estimate. Completion criteria include manual trace review, controlled export review when explicitly authorized, missing-page analysis, unsupported-module reruns, active-content inventory review without execution, contradiction resolution, candidate-region classification, and recording no legal or intent conclusion.

## Privacy

Standard mode shows concise ranked actions, pages, reasons, limitations, and completion criteria. Forensic mode may add safe confidence/correlation/explanation/evidence IDs, region/object references, reason metrics, hashes, and numeric values. The plan never creates an export automatically and never exposes recovered text, OCR text, pixels, streams/operators, JavaScript bodies, embedded content, or private paths by default.
