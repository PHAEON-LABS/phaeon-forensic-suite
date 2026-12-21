# Clipping Paths in PDF Recoverability (2.15-dev)

Until 2.14-dev clipping paths (`W`, `W*`) were only counted. An opaque
rectangle that a clipping path removed from the text line still counted as an
overlay, which could report `recoverable_text_confirmed` for text that no
visible box covers. Since 2.15-dev the structure analyzer applies clipping
paths to overlay geometry.

## Contract

- The clip is part of the graphics state: `q` saves it, `Q` restores it, and
  Form XObjects inherit the caller's clip and cannot change it for the caller.
- `W`/`W*` take effect after the painting operator that ends the path, as in
  the PDF specification (`re W f` paints with the previous clip).
- Successive clips intersect. A clip is kept as a bounded union of page-space
  boxes (at most 64); each filled rectangle is cut into the visible pieces.
- Fully clipped rectangles are not recorded. Partly clipped ones carry
  `clip_state: "clipped"` and their reduced geometry.
- Form `/BBox` clipping from 2.14-dev still applies in addition.

## Unresolved clips

A clip is marked unresolved when it cannot be represented exactly:

- the path contains curves (`c`, `v`, `y`) or a subpath built from `m`/`l`
  that is not an axis-aligned rectangle (rectangular polygons such as the
  common page clip `0 0 m 612 0 l 612 792 l 0 792 l h W n` are exact),
- a clip rectangle is rotated or skewed by the CTM,
- `W*` (even-odd) is used with overlapping rectangles,
- the union would exceed 64 boxes.

While an unresolved clip is active, filled rectangles keep their unclipped
geometry, carry `clip_state: "unresolved"` and are never overlay candidates.
Overlaps with text can therefore at most be `possible_recoverable_text`, with
reason code `overlay_clip_unresolved`. Unresolved clips never produce a
confirmed finding and never hide an overlay.

Each page reports a `clipping` block with `clip_operations`,
`unresolved_clip_operations`, `clipped_rectangle_count` and
`unresolved_clip_rectangle_count`.

Since 2.17-dev the same rectangle recognition also turns filled rectangular
polygons into overlays, see `docs/polygon-overlays.md`.

## Not covered

- Text clipping modes (`Tr` 4–7) and clipping of text by paths.
- Soft masks, image masks and transparency groups.
- Annotation appearance streams.

## Test coverage

- `tests/test_pdf_clipping.py`: hidden, matching, partial, restored, ordered,
  intersecting, union, curved, rotated, even-odd, bounded and form-inherited
  clips.
- Corpus and evaluation: `clipping_hidden_overlay` negative control.
- Benchmark: `clip-window` (positive), `clip-hidden` (hard negative),
  `clip-unresolved` (ambiguous, only `possible_recoverable_text` allowed).
- Robustness holdouts: `clip-window` and `clip-hidden` with independent
  geometry.
