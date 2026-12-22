# Cross-document correlation

Since 2.20-dev the suite compares all PDFs of one analysis run with each
other (schema `cross_document_correlation_v1`). It answers two questions:

1. **Origin** – do two PDFs belong together?
2. **Version disclosure** – does one version hide a region under a redaction box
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
version that contains a redaction box is matched to a page of the other version
with the same page size and at least 50 % of its visible word 3-grams. A fully redacted page (no
visible text) is matched by page number only when both PDFs share a
document identifier.

A region is disclosed when an opaque redaction box of the redacting
version covers at least half of a text fragment that is visible in the other
version, and the redacting version does not show the same text at that
place itself.

Redaction boxes (since 2.23-dev):

- black rectangles and rectangular polygons (`black`);
- white rectangles (`white`, white-out), but only when no text of the same
  page is painted on top of them later; a white panel under text is a
  background, not a redaction;
- image XObjects that are one uniform dark or bright area (`image`): at
  least 90 % of the pixels darker than 60 or brighter than 235 (8-bit gray,
  RGB, CMYK, ICC-based or JPEG; masked and other encoded images are
  skipped). Such images also count as overlays in the single-document
  recoverability analysis.

Shifted layouts (since 2.23-dev): the words of both pages are aligned in
reading order, with every box as a placeholder. For each box the nearest
matched words before and after it are anchors.

- Both anchors in place: the box is compared geometrically (`geometry`).
- Both anchors moved by the same vertical offset (an inserted line, a new
  header, a margin change): the box is moved by that offset and compared
  geometrically (`shifted_geometry`).
- Otherwise (changed line spacing, reflow): the words of the other version
  between the anchors are the disclosed text (`text_sequence`). This needs
  a gap of only boxes in the redacting version, or box and text runs that
  mirror boxes and text runs of the other version (two versions redacting
  different lines). Gaps with edited text are skipped; at most 40 words per
  gap, 8 at the page edge.

Per pair the payload counts `disclosed_region_kinds` (`black`, `white`,
`image`) and `shifted_layout_region_count`; the export names `box_kind` and
`matched_by` for every region. Text that the other version also hides under a box is not a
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

- Rasterized (scanned) pages are not compared; see the scan redaction
  analysis for those.
- Curved or rotated vector boxes, transparent boxes and images with masks
  do not count as redaction boxes.
- A box next to edited text in a reflowed layout is skipped instead of
  guessed.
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
