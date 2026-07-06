# Quality Plan

## Required Test Layers

- Unit tests for parsing and normalization.
- Regression tests for known document structures.
- Integration tests for end-to-end pipeline behavior.
- Privacy tests for report redaction.
- Determinism tests for repeated runs.

## Reporting Rule

Every multi-page analysis must provide:

- a document-wide summary,
- page-level details,
- cross-page findings,
- uncertainty notes.
