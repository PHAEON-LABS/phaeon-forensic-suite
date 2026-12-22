# Combining captures of the same page (scan fusion)

Since 2.25-dev a run compares all captures that have no text layer (image
files and scanned PDF pages, at most 24 per run). Captures of the same paper
page, typically a scan in reflected light and a photo against the light,
are combined.

## How it works

1. **Pairing and registration.** ORB features (6000 per capture, computed
   once on a CLAHE view scaled to 1600 px, plus the mirrored capture) are
   matched with a ratio test (0.75); a RANSAC homography maps the darker
   capture (the backlit photo) onto the brighter one (the reference). A pair
   needs at least 40 inliers, an inlier ratio of 0.2 and a convex mapped
   outline covering 20 % to 2500 % of the reference. At most 16 pairs, the
   strongest first.
2. **Ink check.** After warping, at least 80 % of the printed text of the
   reference must reappear dark in the photo; otherwise the pair is dropped
   (different page with similar layout).
3. **Boxes.** Every dark redaction box of the reference is analysed again in
   the registered photo with the scan redaction channel analysis. A box that
   is `structure_detected` only in the photo counts as revealed and is read
   by text recognition in the photo.
4. **Light covers.** Both captures are normalised against their local paper
   brightness. Regions that are dark in the photo but carry no ink in the
   reference (text height estimated from the page) are grouped into line
   candidates and read normally and mirrored with Tesseract:
   - mirrored reading clearly better (> 5 points, >= 50 %): `back_side`
     (print on the back of the sheet), only counted;
   - normal reading >= 50 % and plausible (a word of four or more letters or
     digits, mostly alphanumeric, no mixed-case pattern of mirrored text):
     `hidden_text` when the reference shows a cover (brightness differs from
     the surrounding paper or the cover has visible edges), otherwise
     `photo_only_text` (unconfirmed);
   - everything else: `unreadable`.

   Candidates come largest first; fragments mostly inside an earlier
   candidate are skipped. At most 24 candidates per pair.

## Output

- `reports/scan_fusion.json` (`scan_fusion_v1`): status, capture and pair
  counts, per pair the document names and page numbers, inliers, ink
  agreement, mirrored flag and the counts `revealed_box_count`,
  `hidden_text_count`, `photo_only_text_count`, `back_side_count`. No text,
  no pixels, no coordinates.
- CLI summary and HTML report section "Aufnahmen kombinieren".
- Klartext mode: per finding the recognised text with confidence, and the
  scan crop, the registered photo crop and the normalised photo crop, in the
  desktop app, the dashboard and `--klartext`. The test page evaluation
  counts these lines as source `second_capture`.

Statuses: `too_few_captures`, `no_matching_captures`,
`pairs_without_findings`, `findings`, `analysis_failed`.

## Limits

- Only captures of the whole page or a large part of it register; close-ups
  of a single line usually do not.
- Covers that are opaque against the light too stay unreadable.
- Very faint text under thick correction fluid may stay below the 50 %
  reading threshold; the crops in Klartext mode still help.
- PDF pages with a text layer are not compared here (see the cross-document
  correlation for those).

## Tests

```bash
PYTHONPATH="$PWD" python3 -m unittest tests.test_scan_fusion -v
```

Evaluation, benchmark and robustness include synthetic pairs: text under
correction tape, an opaque box readable only against the light, back-side
print only (hard negative) and a different page (hard negative).
