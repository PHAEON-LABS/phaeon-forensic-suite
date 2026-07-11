# Recoverability Engine Phase 1

Explainable Forensics reports confirmed recoverability only when the trace records a text object behind a later overlapping visual overlay. Rectangle-before-text ordering does not produce a confirmed recoverable-text explanation. The wording is deliberately limited to the traced PDF object model and never implies that all redactions are reversible.

The correlation engine links qualifying structure, recoverability, risk, and explanation nodes. It does not create a visual-redaction correlation for rectangle-before-text ordering.

PDF recoverability confidence rewards confirmed later-overlay ordering and page/object traces. Rectangle-before-text or an overlay without a qualifying recoverability trace remains insufficient or low and cannot imply image manipulation.

Forensic-Suite 2.10-dev adds a Phase 1 PDF recoverability check for a
narrow case: PDF text operators that remain in the content stream and are
painted over by later rectangle overlays. This is object-model recovery,
not raster or pixelation reversal.

## Useful Ideas From `~/unredacter`

The nearby `unredacter` project demonstrates an important product point:
some redaction methods leave enough signal behind to test candidate
content. Its useful ideas are:

- keep recovered or guessed content behind explicit user action;
- expose confidence or score information instead of unsupported certainty;
- make previews visible without treating them as automatic disclosure.

## What Is Not Reused

`unredacter` is an Electron/Jimp brute-force tool for pixelated images. It
depends on font and spacing replication, a guessed character set, repeated
rendering, and image scoring. That behavior is not imported into
Forensic-Suite because Phase 1 is PDF-specific and should not brute-force
unknown text.

Forensic-Suite Phase 1 therefore does not attempt to reverse all
redactions. It only reports that PDF text is technically still present
behind a later visual overlay when the structure analyzer can associate
text geometry with that overlay.

## Privacy Handling

Default presentation, API, dashboard, report, and CLI summaries expose only:

- page number;
- fragment count;
- character count;
- masked preview and SHA-256 hash;
- confidence and reason.

Raw recovered text is available only through an explicit export helper and
is not written by default analysis, document aggregation, API payloads, or
reports.
