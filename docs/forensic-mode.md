# Forensic Mode and Workspace Foundation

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

## Current 2.10 Status

The 2.10 foundation adds:

- An explicit forensic mode policy model.
- A deterministic forensic workspace metadata model.
- Four evidence areas:
  - `pdf_recoverability`
  - `image_forensics`
  - `document_history`
  - `unified_workspace`
- Safe integration into document aggregation and result presentation.
- CLI opt-in with `--forensic-mode`.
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

The current implementation does not add heavy image-forensics
dependencies, does not render full PDF pages, and does not expose
recovered raw text by default.

## Roadmap Areas

PDF recoverability expansion:

- clipping paths: count-only review signal
- soft masks: count-only review signal
- image masks: count-only review signal
- nested Form XObjects: count-only review signal
- optional content groups and layers: count-only review signal
- incremental updates: count-only document-history signal
- object streams: count-only structure signal
- xref anomalies: count-only structure signal

Image recoverability and image forensics:

- ELA
- noise analysis
- clone detection
- histogram and channel analysis
- resampling indicators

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

- unified finding timeline
- evidence categories
- page and object references
- confidence and reason model
- standard-vs-forensic presentation policy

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
- Wording must stay careful: avoid absolute certainty or claims that
  every redaction is reversible.
