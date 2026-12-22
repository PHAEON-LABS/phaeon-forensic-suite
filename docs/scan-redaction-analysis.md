# Scanned-redaction analysis

Since 2.21-dev every page image (scans, photos and rendered PDF pages) is
checked for dark redaction boxes (schema `scan_redaction_analysis_v1`). It
targets paper documents that were blacked out with a marker and then
scanned or photographed, including photos taken against the light.

## How it works

1. **Box detection:** pixels darker than 100 are opened with a kernel wider
   than text strokes, so printed text disappears and only filled areas
   remain. A box needs at least 20 x 10 px, 400 px², a fill ratio of 75 %,
   a mean brightness of at most 110 and less than 60 % of the page. At most
   32 boxes per page are analysed. Since 2.23-dev boxes tilted by 1 to 30
   degrees (a crooked scan or photo) are measured on their minimum-area
   rectangle and straightened before the channel analysis; the payload
   records `angle` and `rotated_rect`.
2. **Channels:** the interior of every box (edges trimmed) is split into
   blue, green, red, gray, Lab L/a/b and HSV value.
3. **Structure per channel:** a 3x3 median removes sensor noise, a wide
   Gaussian removes the slowly varying background (uneven light, marker
   streaks). Pixels darker than max(3 x noise, 4 levels) form components.
   A row of components counts as text-like when at least four of them have
   similar heights (variation <= 0.45) and share a baseline (spread <= 0.2
   x height), and rows like that hold at least 60 % of all components.
4. **Status per box:** `structure_detected` (a channel passes step 3 and
   the box has no light content), `weak_structure` (structure that is not
   text-like, or light content such as inverted heading text or paper
   showing through gaps), `uniform`, or `too_small`.

The page status is the strongest box status; the document summary lists
pages with structure. `structure_detected` also creates the page finding
`scan_redaction_structure`.

## Privacy

Payloads contain box geometry, fill ratio, mean brightness, the best
channel, counts and contrast ratios only; no pixels and no text. Enhanced
crops are written only by the explicit export:

```bash
./forensic_suite_cli.py --export-scan-redactions ~/schwaerzungen
./forensic_suite_cli.py --export-scan-redactions ~/schwaerzungen --export-all-scan-boxes
```

Per box it writes the original crop, a contrast-stretched and a CLAHE view
for every channel (best channel first) and a mirrored version of the best
channel (for photos taken from the back side against the light), plus a
`manifest.json` with a caution notice. By default only boxes with
structure or weak structure are exported; `--export-all-scan-boxes` adds
uniform boxes. The target directory must not exist yet.

## Text recognition (since 2.24-dev)

For boxes with structure or weak structure, the Klartext store and the
export also run Tesseract (`deu+eng`, block mode) on the best channel, its
CLAHE view, the gray CLAHE view and the original crop. Each view is scaled
to a line height of about 90 px, binarised with Otsu, turned into dark text
on white and padded. The reading with the highest mean word confidence
wins; mirrored views are tried when no reading reaches 70 %. Readings below
50 % or with fewer than three letters or digits are dropped.

- Klartext: `ocr` per box with lines, confidence, `certain` (>= 70 %), the
  view and whether it was mirrored.
- Export: `texterkennung.txt` with the suggestions; the manifest only counts
  them (`text_suggestion_count`).
- Payloads, reports and logs never contain recognised text.

Code: `forensic_suite/engines/scan_redaction_ocr.py`.

## Where it appears

- CLI text summary (document line "Scan-Schwärzungen" and page details)
- HTML report section "Scan-Schwärzungen" with a box table
- dashboard section of the same name
- document results JSON (`scan_redaction` on pages and documents)

## Second capture

A backlit photo of the same page can be combined with the scan; see
`docs/scan-fusion.md`.

## Limits

- Boxes tilted by more than 30 degrees are measured axis-aligned and
  usually fail the fill-ratio test.
- Only visible light is available in a scan or photo. Marker ink that is
  opaque in every visible channel (pigment or carbon based) stays
  `uniform`; infrared imaging may still differ.
- Scanner enhancements ("reduce bleed-through", text enhancement,
  black-and-white mode) can flatten boxes before the analysis sees them.
- Strongly textured dark photos and inverted heading bars are reported as
  `weak_structure`, not as text.
- `structure_detected` is a review signal. Whether the structure is
  readable has to be judged on the exported crops.
- Evidence graph, confidence and investigation priorities do not use the
  new signal yet.

## Tests

```bash
PYTHONPATH="$PWD" python3 -m unittest tests.test_scan_redaction -v
```

Evaluation (4 cases), benchmark (8 cases) and robustness (4 holdouts)
cover dye marker over toner, multi-line boxes, backlit photos and the hard
negatives opaque marker, uneven light, heavy JPEG, dark photo texture and
inverted heading bars.
