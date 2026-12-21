# Form XObject Recoverability (2.14-dev)

Forensic Suite 2.14-dev extends PDF recoverability from page-level rectangles
to rectangles and text that are painted through Form XObjects, including
nested Form XObjects. The contract stays deliberately narrow: it reports text
that is technically still present in the PDF object model and painted over by
a later opaque rectangle. It is not raster recovery and not proof that every
redaction is reversible.

## Why this was needed

Redaction tools and PDF editors frequently draw black boxes as reusable Form
XObjects (`/Fm1 Do`) instead of inline rectangles. Before 2.14-dev the
analyzer only counted such forms. pypdf skips form streams with empty or
missing resources entirely and evaluates the remaining forms in local coordinates
without the caller's transformation. A black box drawn through a form over
existing text was therefore reported as `no_recoverable_content_detected` –
a false negative.

## Traversal contract

The structure analyzer now traverses Form XObjects itself:

- Every `Do` of a `/Form` pushes a frame with the composed matrix
  `form /Matrix × caller CTM`. Rectangles and text inside the form are
  transformed into page space with that matrix.
- The form `/BBox` is transformed into page space and intersected with all
  enclosing form clips. Paint outside the clip is discarded; nothing outside
  the BBox can count as an overlay.
- Paint order uses one global operator sequence across page and forms, so
  "text before form overlay" and "form background before text" stay
  distinguishable.
- `Do` behaves as an implicit `q … Q`: fill colour, alpha and the graphics
  stack are restored afterwards. Unbalanced `Q` inside a form cannot pop the
  caller's state.
- Resources are taken from the form; forms without `/Resources` inherit the
  caller's resources (PDF 1.1 behaviour). ExtGState alpha is resolved from
  the frame's own resources.
- pypdf still decodes text, but only sees inert image placeholders for
  XObjects, so it never recurses on its own and no form text is emitted twice.

Traces gain the optional bounded fields `text_form_depth` and
`overlay_form_depth` (0 is omitted). Pages gain a `form_traversal` block with
the invocation count, maximum depth, and incomplete reasons.

## Limits and explicit failure states

| Limit | Value | Reason code |
| --- | --- | --- |
| Nesting depth | 8 | `form_xobject_depth_limit` |
| Form invocations per page | 256 | `form_xobject_invocation_limit` |
| Cycle on the active form stack | – | `form_xobject_cycle` |
| Decoded page + form content | 32 MiB | `form_xobject_content_budget` |
| Invalid `/Matrix`, `/BBox` or unreadable stream | – | `form_xobject_unreadable` |

A limited or failed traversal is never a negative result. If a page has no
finding and the traversal was incomplete, its recoverability status is
`recovery_unsupported`. Findings collected before a limit was hit remain
reported. Each reason appears as a review signal in the recoverability
structure context and as a page warning.

## Not covered

- Clipping paths (`W`/`W*`) are applied since 2.15-dev, see
  `docs/clipping-paths.md`.
- Non-rectangular paths, image masks, soft masks, and transparency groups are
  not treated as opaque overlays.
- Annotation appearance streams are not traversed.
- Text geometry remains an estimate from font size and character count.

## Ground-truth correction

The validation-corpus fixture `form_xobject_overlay` paints exactly the same
black 210×28 box as `black_overlay_redaction`, only via a Form XObject after
the text. Its earlier expectation `no_recoverable_content_detected` and the
two evaluation negative controls built on it encoded the former blind spot.
They now expect `recoverable_text_confirmed`. Negative-control coverage for
forms is kept by the new fixture `form_xobject_background`, which paints the
same form before the text.

The robustness holdout `robust:holdout:pdf-recovery:nested-form` keeps its
fixture bytes unchanged and is now evaluated as a positive case. A new
independent hard negative, `robust:holdout:pdf-recovery:nested-form-background`,
paints the nested form before the text.

The benchmark entry `bench:pdf-structure:nested-form` no longer is a
contract-pending placeholder. It and the new `bench:pdf-recovery:nested-form`
use an independent three-level fixture with a quarter-scale inner form; the
hard negative `bench:pdf-recovery:nested-form-clipped` only avoids the text
because its inner BBox clips the overlay.
