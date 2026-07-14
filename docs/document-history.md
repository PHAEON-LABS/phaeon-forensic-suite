# PDF Document History Analysis Phase 1

Revision structures combined with metadata consistency signals can produce a document-history explanation. Embedded files, actions, and JavaScript markers produce a separate active-content review explanation. Counts and marker types are reported; content bodies and metadata values remain hidden by default.

Correlation groups may link revision/history signals with recoverability or active-content markers. These signals may come from different revisions or legitimate workflows; the correlation does not establish execution, cause, actor, or intent.

Document-history confidence rewards revision structure and bounded active-content markers. Metadata inconsistency without revision evidence is penalized. The score describes review support only and cannot imply intent.

Document History Analysis Phase 1 detects structural PDF signals that
may indicate revision history, embedded material, actions, or metadata
inconsistency relevant to forensic review.

Phase 1 is count-only and privacy-safe by default. It does not extract
embedded files, does not show JavaScript bodies, does not show raw
metadata values, and does not expose raw PDF operators or content
streams.

## Signals

Current safe signals include:

- incremental PDF revision count from repeated EOF markers
- multiple `%%EOF` marker count
- previous xref pointer count
- object stream count
- embedded-file reference count
- file-attachment annotation count
- document-level action count
- document-level JavaScript action marker count
- page-level action count
- page-level JavaScript action marker count
- metadata timestamp inconsistency count
- unused object inventory as an explicit unsupported placeholder

The [Benchmark Suite](benchmark-suite.md) exercises benign repeated EOF
markers, metadata-only changes, embedded/action inventories, and explicit
unsupported structure contracts. These count-based markers can justify review,
but cannot determine whether a revision or attachment is suspicious.

These signals are supporting review indicators. They are not proof of
manipulation, not proof of data leakage, and not evidence that all
redactions are reversible.

## Presentation Policy

Standard mode and forensic mode both keep default output safe:

- reports show status, counts, reason codes, and safe references only
- API and dashboard payloads exclude embedded file contents and script
  bodies
- raw metadata values are not shown because they may contain personal
  information
- private paths are not included in presentation payloads
- forensic mode may expose extra safe counts or object/page references
  in future work, but raw embedded material and raw JavaScript still
  require a separate explicit debug/export policy

## Current Limits

These limitations remain unchanged in the 2.13 development checkpoint.

Unused or deleted object inventory is not yet robustly implemented.
Phase 1 records this as unsupported instead of guessing. Full PDF
revision reconstruction, embedded file extraction, JavaScript analysis,
and page rendering are out of scope for this phase.
