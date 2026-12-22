# Pixelated and blurred text (obscured text)

Since 2.26-dev every page image (scans, photos, screenshots, rendered PDF
pages) is checked for text-sized regions that were pixelated or blurred.
Readable results come from comparing renderings of candidate text with the
region; they are shown only in Klartext mode.

## Detection (every page, about 0.2 s per A4 page at 300 dpi)

Text-sized regions are found as connected areas that differ from the paper
(more than 12 grey levels) after closing gaps between letters. A region
must be 8 to 240 px high, at least 1.5 times as wide as high and less than
half the page.

- **Pixelated:** horizontal and vertical brightness steps above a noise
  floor of 4 grey levels must fall at least 85 % on one regular grid (block
  size 4 to 40 px; the largest block that is still almost as regular as the
  best one wins, since multiples score alike). The complete grid cells must
  take at least four grey levels. A QR code or a checkerboard has two and is
  not reported.
- **Blurred:** the region's sharpness (99th percentile of the gradient
  relative to its contrast) is below half the median sharpness of the text
  regions on the same page, and its height is 0.6 to 1.8 times the median
  line height. At least three text regions are needed as reference, so a
  scan that is soft everywhere is not reported.

Page payload `obscured_text_analysis_v1`: region id, kind, bounding box,
block size, grid offset, grid score and sharpness ratio. No pixels, no
text. Document summary `obscured_text_document_summary_v1`. Finding
`obscured_text_detected`.

## Recovery (Klartext mode only)

Fonts: the installed TrueType fonts DejaVu Sans/Serif, Liberation
Sans/Serif/Mono, FreeSans/FreeSerif, Noto Sans and, if present, Arial,
Verdana, Calibri and Times (at most 12).

- **Candidate ranking.** Candidates come from `kandidaten.txt` in the input
  folder (one per line, `#` starts a comment, at most 200) or from
  `--kandidaten DATEI`. Each candidate is rendered in every font at the
  sizes the region width allows. For pixelated regions it is averaged over
  the detected grid at every sub-block offset, using integral images. For
  blurred regions it is blurred with three radii estimated from the region
  width and compared at a few offsets. The fit pins the paper brightness
  and estimates the ink contrast, bounded by the darkest cell. The score is
  the remaining deviation relative to that contrast: 0.02 or less (blurred:
  0.03) counts as "gut".
- **Character search** (pixelated regions with a block size of at most 55 %
  of the region height): a beam search (width 40) over the characters
  `0-9 - / .` and the space. The first character fixes font, size and
  placement; a prefix is scored on the grid columns left of its pen
  position, a finished text on all columns. It is meant for numbers
  (account, phone, file and date numbers). A region that also contains
  letters gives no result.
- **Views:** the original crop; for blurred regions also Wiener
  deconvolution at three radii and unsharp masking.

The Klartext store, the desktop app, the dashboard and `--klartext` show per
region the ranked candidates and search results with their deviation, font
and size, plus the views. The test page evaluation counts the best match of
each region when it is "gut" (sources `pixel_candidate`, `pixel_search`).

## Limits

- Recovery only works when one of the installed fonts and its rendering
  resembles the original. Text from another rendering engine (other hinting
  or sub-pixel rendering, ClearType) leaves a higher deviation; the
  ranking can still point to the right candidate.
- The character search needs a block size of at most about half the
  character width. Coarser pixelation only allows candidate ranking.
- Strong blur leaves little information; the ranking then only separates
  candidates of clearly different length or shape.
- A match is a hypothesis, not proof.

## Tests

```bash
PYTHONPATH="$PWD" python3 -m unittest tests.test_obscured_text -v
```

Evaluation, benchmark and robustness cover pixelated numbers and names,
blurred names, and the hard negatives plain text, two-level block pattern,
smooth texture and a uniformly soft scan.
