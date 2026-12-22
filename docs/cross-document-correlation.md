# Cross-document correlation

Since 2.20-dev the suite compares all PDFs of one analysis run with each
other (schema `cross_document_correlation_v1`). It answers two questions:

1. **Origin** – do two PDFs belong together?
2. **Version disclosure** – does one version hide a region under a black box
   while a related version shows readable text at the same place?

## Origin

Every pair of analyzed PDFs is classified:

| State | Condition |
|---|---|
| `same_lineage` | a shared document identifier: permanent trailer `/ID`, XMP `DocumentID` or `OriginalDocumentID` |
| `likely_related` | high overlap of visible text (`text_overlap_high`) or a shared image stream (`shared_image_stream`) |
| `unrelated` | none of the above |

`same_producer` (same Producer/Creator) is recorded as supporting evidence
only; it never makes two PDFs related on its own. Related PDFs are merged
into origin groups.

## Version disclosure

For each related pair and each direction, every page of the redacting
version that contains a black box is matched to a page of the other version
with the same page size and at least 50 % of its visible word 3-grams. A fully redacted page (no
visible text) is matched by page number only when both PDFs share a
document identifier.

A region is disclosed when a black, opaque overlay box of the redacting
version covers at least half of a text fragment that is visible in the other
version, and the redacting version does not show the same text at that
place itself. Text that the other version also hides under a box is not a
disclosure (that case is reported by the single-document recoverability
analysis). `also_recoverable_in_source` marks disclosures whose text is also
still present under the box of the redacting version.

## Privacy

- Text, identifiers and image streams are compared only as HMAC-SHA256
  digests with a random key per run; digests never leave memory.
- The payload, `reports/cross_document.json`, the HTML report, the text
  summary and the dashboard show document ids and names (as in the document
  results), SHA-256 prefixes, page numbers, counts, bounded overlap values
  and reason codes.
- Readable text is written only by the explicit export
  `--export-cross-document-text FILE`, with a caution header.

## Where it appears

- CLI: summary "Dokumentübergreifender Abgleich" after the document results
- HTML report: section "Dokumentübergreifender Abgleich"
- Server: `GET /api/cross-document`, dashboard card of the same name
- `reports/cross_document.json` (sanitized, rewritten on every run)

## Limits

- Only black rectangle and rectangular polygon overlays count as redaction
  boxes; white boxes, image-based redactions and rasterized (scanned) pages
  are not compared.
- Layouts must be the same: text that moved between versions is not mapped
  to the box of the other version.
- At most 32 PDFs per run are compared; further PDFs are listed as skipped.
- A disclosure shows that another version contains the text, not which
  version is authoritative.

## Tests

```bash
PYTHONPATH="$PWD" python3 -m unittest tests.test_cross_document -v
```

Evaluation and benchmark cover a disclosing version pair, a consistent pair
(the other version keeps the text under a box) and an unrelated document
with text at the position of the box.
