# Forensic Mode and Workspace Foundation

The [Unredacter Integration Phase 1 audit](unredacter-integration-audit.md)
did not change forensic-mode output. Guessed text and raster hypotheses remain
excluded from default and forensic presentation; no external code, fixture, or
dependency was integrated.

Technical explanations follow the same privacy boundary. Standard mode shows concise review-safe content. Forensic mode may additionally show safe evidence IDs, reason codes, ranking metrics, and bounded object/fragment/region references. It does not enable raw text, OCR output, pixels, streams, JavaScript bodies, embedded content, or private paths by default.

Correlations follow the same boundary. Standard mode shows category, state, bounded score, confidence, independent family/module counts, pages, and cautious review text. Forensic mode may additionally show safe evidence/explanation IDs and bounded region/object references.

Confidence follows the same boundary. Standard mode shows domain scores, levels, separate dimensions, positive/negative factors, coverage, uncertainty, and limitations. Forensic mode may add safe correlation/explanation/evidence IDs and bounded numeric diagnostics; it does not expose raw content.

Investigation plans follow the same boundary. Standard mode shows concise ranked actions, pages, reasons, limitations, and completion criteria. Forensic mode may add safe supporting IDs, region/object references, reason metrics, hashes, and numeric values. Raw content still requires an existing explicit export flow and is never enabled by the plan itself.

Forensic-Suite has two presentation policies:

- Standard mode is the default. It keeps reports, API payloads,
  dashboard views, and CLI summaries privacy-safe. It may show
  counts, hashes, masked previews, page references, confidence, and
  reasons, but it must not reveal recovered raw text automatically.
- Forensic mode is explicit opt-in for deeper local expert analysis.
  It may enable additional local evidence collection and richer
  metadata, but raw recovered content and debug details still require
  a separate explicit export or debug option.

Forensic mode does not imply broad reversibility. It only permits the
suite to run or organize deeper checks where the source document still
contains analyzable data. A finding can confirm that PDF text data
remains behind a later visual overlay; it cannot prove that every
redaction technique is recoverable.

## Current 2.13 Status

The 2.10 foundation and the 2.11-2.13 development lines include:

- An explicit forensic mode policy model.
- A deterministic forensic workspace metadata model.
- Six evidence areas:
  - `pdf_recoverability`
  - `image_forensics`
  - `image_recoverability`
  - `image_manipulation`
  - `document_history`
  - `unified_workspace`
- Safe integration into document aggregation and result presentation.
- CLI opt-in with `--forensic-mode`.
- Explicit controlled image-recoverability export with a required new
  destination directory. It remains opt-in independently of forensic mode.
- Count-only PDF structure context for clipping paths, masks,
  optional content groups, nested forms, incremental updates, object
  streams, and xref anomalies. These are supporting review signals, not
  proof of recovered content.
- PDF Document History Analysis Phase 1 for safe counts of incremental
  revision markers, multiple EOF markers, previous xref pointers,
  object streams, embedded-file references, file-attachment annotations,
  document/page actions, JavaScript action markers, and metadata
  timestamp inconsistency. Embedded file contents, JavaScript bodies,
  raw metadata values, and raw PDF streams are not exposed.
- Unified Evidence Graph Phase 1, which correlates PDF structure,
  recoverability, document history, risk scoring, page findings, OCR
  availability, and cross-page findings using stable node IDs, edge
  reason codes, safe counts, and page references.
- Image Forensics Phase 1, which records deterministic classical image
  statistics such as dimensions, color/channel counts, luminance
  summary, entropy, contrast, sharpness, edge density, channel
  imbalance, saturation, alpha presence, and safe compression metadata.
  These are review signals only, not proof of manipulation.
- Image Recoverability Phase 1, which runs a bounded deterministic set
  of classical enhancement pipelines and compares OCR metrics against
  baseline OCR. Standard output shows pipeline IDs, counts, scores,
  hashes, masked previews, and safe metrics only. Candidate OCR is not
  confirmed recovery.
- Pipeline Competition Phase 1 for image recoverability, which groups
  repeated OCR candidates across enhancement pipelines and
  transformation families. It ranks cross-family support above isolated
  OCR output, but still treats all OCR consensus as review-only.
- Image Manipulation Detection Phase 2, which adds bounded resampling,
  multi-quality JPEG recompression, and deterministic separated copy-move
  candidates to the existing ELA, JPEG, local noise, local sharpness, and
  alpha/transparency review signals. None is proof of manipulation.
- Explainable Forensics, Correlation, Confidence, and Investigation Phase 1,
  which organize safe technical signals into deterministic review context
  without turning scores or priority into legal conclusions.
- Evaluation Framework Phase 1, which evaluates curated synthetic fixture
  contracts while keeping unsupported, skipped, and error coverage separate
  from binary metrics.
- Benchmark Suite and Benchmark-Driven Hardening Phase 1, plus the independent
  Robustness and Generalization Suite Phase 1 and Robustness-Driven Hardening
  Phase 2. Perfect current synthetic metrics do not broaden forensic-mode
  claims or permit stronger certainty wording.

The current implementation does not add heavy image-forensics
dependencies, does not render full PDF pages, and does not expose
recovered raw text by default.

## Roadmap Areas

PDF recoverability expansion:

- clipping paths: count-only review signal
- soft masks: count-only review signal
- image masks: count-only review signal
- nested Form XObjects: count-only review signal; recoverability remains
  explicitly unsupported
- optional content groups and layers: count-only review signal
- incremental updates: count-only document-history signal
- object streams: count-only structure signal
- xref anomalies: count-only structure signal

Image recoverability, manipulation, and image forensics:

- deterministic classical statistics: implemented as Phase 1
- deterministic enhancement and OCR comparison: implemented as Image
  Recoverability Phase 1
- histogram and channel analysis: basic privacy-safe summaries
- alpha/compression indicators: safe review signals
- ELA: implemented as image manipulation review signal for JPEG sources
- noise analysis: implemented as bounded regional inconsistency signal
- sharpness analysis: implemented as bounded regional inconsistency
  signal
- clone detection: bounded deterministic copy-move candidates implemented in
  Phase 2; candidates are not confirmed cloning
- resampling indicators: bounded horizontal and vertical periodic indicators
  implemented in Phase 2, with explicit unsupported states for unsuitable data

Document history analysis:

- embedded files: count-only reference signal
- metadata revisions: safe revision/timestamp indicators only
- incremental PDF revisions: EOF and previous-xref count signals
- deleted or unused objects: explicit unsupported placeholder where
  robust inventory is not yet available
- JavaScript and actions: count-only type signals, no script bodies
- attachment inventory: count-only annotations and embedded-file
  references

Unified Forensic Workspace:

- unified finding timeline: planned beyond Phase 1
- evidence categories: implemented for page, PDF structure,
  recoverability, image pipeline competition groups, document history,
  risk, cross-page, OCR, and page findings
- page and object references: safe page references and forensic-mode
  fragment/overlay IDs where available
- confidence and reason model: safe confidence strings and reason codes
- standard-vs-forensic presentation policy: default graph is
  privacy-safe; forensic mode may add safe references, not raw content
- cross-document correlation: implemented in 2.20-dev with keyed digests,
  count-only payloads and an explicit text export
  (`docs/cross-document-correlation.md`)

## Safety Rules

- Standard mode remains the default.
- Forensic mode must be explicit opt-in.
- Raw recovered text is not shown in normal CLI, API, dashboard, or HTML
  report output.
- Raw recovered content requires an explicit export or future explicit
  debug option.
- Private filesystem paths must not appear in public presentation
  payloads.
- Raw PDF operators, content streams, and debug dumps must not be
  included in default output.
- Evidence graph nodes and edges must use stable IDs, counts, hashes,
  reason codes, and page numbers rather than raw content.
- Image-forensics output must not include raw pixels or embedded source
  images in API, dashboard, CLI, or default report output.
- Image-recoverability output must not include raw enhanced images,
  raw pixels, private paths, or raw OCR candidate text in standard API,
  dashboard, CLI, or default report output.
- Pipeline competition output may include group IDs, pipeline IDs,
  transformation family counts, hashes, masked previews, and scores; it
  must not expose raw OCR text in standard presentation.
- Image-manipulation output may include states, signal counts, numeric
  summaries, reason codes, bounded region bboxes, and capped copy-move
  candidate bbox pairs with similarity and displacement; it must not
  expose raw pixels, source crops, generated ELA images, enhanced
  images, or private paths.
- Wording must stay careful: avoid absolute certainty or claims that
  every redaction is reversible.
- Adaptive regional recoverability may expose pipeline IDs, reason codes,
  bounded bboxes, hashes, masked previews and numeric robustness metrics.
  Existing policy does not authorize raw OCR text or raw pixels by default.
- `--forensic-mode` never starts an image export. Enhanced images require
  `--export-image-recoverability DIR`; regional crops additionally require
  `--export-image-regions`. The controlled export still excludes raw OCR text.
- Export artifact references are relative IDs inside the explicit manifest.
  Absolute export destinations are not copied into result or evidence-graph
  metadata.
