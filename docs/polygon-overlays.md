# Polygon Overlays in PDF Recoverability (2.17-dev)

Until 2.16-dev only rectangles drawn with `re` counted as opaque overlays.
Some redaction and drawing tools paint boxes as closed four-corner polygons
(`x1 y1 m x2 y2 l x3 y3 l x4 y4 l h f`). Such a black box over existing text
was not recorded at all, so the page reported
`no_recoverable_content_detected` although the text was still present under
the box.

## Contract since 2.17-dev

- A filled subpath built from `m` and `l` counts as a rectangle overlay when
  its corners, in page space after the CTM and form matrices, form an
  axis-aligned rectangle. Four corners are required; an explicit closing
  point equal to the start is accepted, and `h` is optional because filling
  closes the subpath.
- Each edge must change exactly one coordinate, so crossed ("bow-tie"),
  skewed, trapezoid, diamond and triangular shapes are never treated as boxes.
- Subpaths containing curves (`c`, `v`, `y`) are never treated as boxes.
- Only fill operators paint overlays; stroked polygons (`S`, `s`) are not
  overlays.
- Paint order, colour and alpha rules, form traversal, form BBox clipping
  and clipping paths apply exactly as for `re` rectangles. A polygon and `re`
  rectangles in the same path are recorded separately.
- The same rectangle recognition decides whether a polygon clip is exact
  (see `docs/clipping-paths.md`).

## Not covered

- Non-rectangular opaque polygons (curved or skewed boxes, or polygons
  rotated by angles other than multiples of 90°) are not counted as
  overlays. A text line hidden under such a shape is not reported as
  recoverable. Rotated `re` rectangles keep their previous bounding-box
  approximation.
- Shading fills (`sh`) and image-based overlays.

## Test coverage

- `tests/test_pdf_polygon_overlay.py`
- Corpus and evaluation: `polygon_overlay_redaction`
- Benchmark: `polygon-overlay` (positive), `polygon-background`
  (hard negative)
- Robustness holdouts: `polygon-overlay`, `polygon-background`
