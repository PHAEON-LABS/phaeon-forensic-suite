# Forensic Suite 2.9-dev Status

Current clean HEAD: `54b5cd3 Add PDF structure risk scoring`

This document summarizes the current 2.9-dev state after the PDF structure,
presentation, validation corpus, and risk scoring work.

## Feature Overview

### PDF Structure Inventory

The PDF structure analyzer inventories PDF structure without storing extracted
text content. It records privacy-safe counts and technical metadata for:

- text fragments and estimated text geometry
- filled rectangles and overlay candidates
- text/overlay overlap candidates
- annotations
- transparency states
- Form XObjects
- direct PDF structure warnings

The analyzer treats these as structural signals. They can indicate possible
visual redaction or a review need, but they are not proof of manipulation.

Manual command:

```bash
./forensic_pdf_structure.py input.pdf --output structure.json
```

### Document-Wide PDF Summary

PDF structure data is integrated into document aggregation. The document
summary tracks selected pages, pages with inventory, incomplete coverage, and
page lists for overlay, text/overlay, annotation, transparency, and Form
XObject signals.

Document JSON is written under:

```text
reports/document_results/
```

These files are generated analysis artifacts and are intentionally ignored by
Git.

### Safe Result Presentation Layer

The result presentation layer converts document results into display-safe
payloads for CLI, API, dashboard, and HTML report output. It removes raw
document paths, raw OCR/result payloads, extracted PDF text, and unknown
metadata fields before display.

Displayed values are limited to sanitized names, counts, page references,
finding codes, risk scores, and careful explanatory text.

### PDF Validation Corpus

The deterministic synthetic corpus covers:

- black overlay redaction
- white overlay redaction
- rectangle before text
- rectangle after text
- transparent rectangle
- alpha blending
- Form XObject overlay
- square annotation
- multi-page repeated overlay pattern
- rotated text overlay

Runner:

```bash
./forensic_pdf_validation_corpus.py
```

Generated PDFs are written to:

```text
fixtures/generated/pdf_validation_corpus/
```

Generated reports are written to:

```text
reports/v29-pdf-validation-corpus.txt
reports/v29-pdf-validation-corpus.json
```

Both generated fixture and report locations are ignored by Git.

### PDF Structure Risk Scoring

`forensic_suite/core/pdf_risk_scoring.py` converts structure signals into:

- numeric score
- risk level: `safe`, `review`, `suspicious`, `unsafe`
- human-readable reasons
- page-level scoring
- document-level scoring

Current weighting is conservative:

- `text_overlay_overlaps`: strong signal
- `overlay_candidates`: medium signal
- `transparency_states`: medium signal
- `annotations`: medium signal
- `form_xobjects`: review signal
- repeated cross-page overlay patterns: escalation signal
- incomplete PDF structure coverage: review signal

Risk wording deliberately uses cautious language such as possible visual
redaction, structural signal, requires review, and not proof of manipulation.

## Integration Points

### CLI

The CLI prints document-wide PDF summaries and risk scoring through the safe
presentation layer after analysis.

```bash
./run_cli.sh --preset quick --limit 1
```

CLI help:

```bash
./run_cli.sh --help
```

### API

The server exposes sanitized document results through:

```text
GET /api/document-results
```

The API response includes document/page PDF structure summaries and risk
scoring fields, but not private input paths, raw OCR text, extracted PDF text,
or unknown metadata.

### Dashboard

The local dashboard renders document results, PDF structure coverage, PDF risk,
document-wide findings, and page-level status. Dynamic values are escaped in
the browser before insertion.

```bash
./start_server.sh
```

### HTML Report

The HTML report includes the document summary, PDF structure coverage, PDF
risk score/level, and caution text. It uses the same safe presentation model
and does not expose raw document contents.

## Privacy And Sanitizing Guarantees

The current 2.9-dev implementation is designed to avoid storing or presenting:

- extracted PDF text
- OCR text in PDF structure reports
- raw private source paths in presentation output
- unknown PDF analyzer metadata
- generated real-world documents
- generated corpus PDFs in Git

The repository guard rejects sensitive local paths such as `input/`,
`reports/`, `projects/`, `logs/`, `fixtures/generated/`, databases, local
settings, and obvious secret literals.

## Current Test Status

Current full unit suite:

```text
122 tests OK
```

Required commands for this status:

```bash
./forensic_pdf_validation_corpus.py
./run_tests.sh
.venv/bin/python tools/repository_guard.py --tracked --staged
```

Additional release or integration checks:

```bash
./run_integration_tests.sh
./check_project.sh
./check_release.sh
```

## Known Limitations

- PDF text geometry is estimated from PDF operators and font size; it is not a
  pixel-perfect rendering proof.
- Overlay and text/overlay findings are structural candidates, not confirmed
  reconstruction and not proof of manipulation.
- Transparent, annotation, and Form XObject signals require human review in
  document context.
- Risk scoring is deterministic and conservative, but it is not a legal or
  forensic certainty score.
- The validation corpus is synthetic and intentionally small; it does not
  represent all PDFs found in the wild.
- Generated reports and generated PDFs are local artifacts and should not be
  committed.

## Next Recommended Milestones

1. Add integration tests that exercise PDF risk scoring through a full CLI run.
2. Add dashboard/API schema snapshots for document result payloads.
3. Expand the synthetic corpus with clipping paths, nested Form XObjects, and
   image-mask cases.
4. Add a compact report section that links risk reasons to page numbers.
5. Add release notes for the 2.9 line once the development state is frozen.
