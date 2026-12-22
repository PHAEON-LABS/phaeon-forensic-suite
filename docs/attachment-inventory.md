# Attachment Inventory (2.18-dev)

Until 2.17-dev the suite counted FileAttachment annotations and embedded
files, but could not say what was attached. For redaction review that is the
important question: an embedded PDF or office document inside a redacted PDF
can be the unredacted source.

## Contract

`analyze_pdf_structure` returns an `attachment_inventory`
(`pdf_attachment_inventory_v1`) built from

- FileAttachment annotations on every page (`/Annots` → `/FS`), and
- the catalog name tree `/Names` → `/EmbeddedFiles` (bounded: at most 2,000
  nodes, depth 16).

For each attachment it records only:

- `source`: `annotation` or `name_tree`, and the page number for annotations,
- `embedded`: whether an embedded file stream exists (`/EF`) or the file
  specification only references an external file,
- `kind`: `pdf`, `office_document`, `image`, `text`, `archive`,
  `executable_or_script`, `other` or `unknown`, taken from the embedded MIME
  subtype, otherwise from the file extension,
- `size_bytes`: the declared size (`/Params /Size`), otherwise the stored
  stream length.

The same embedded stream referenced from an annotation and the name tree is
counted once. At most 32 items are listed; totals stay exact and
`items_truncated` marks a capped list.

Attachment streams are never decoded. File names, descriptions and content
are never returned; the extension is only used to derive the kind.

## Document history signals

Two counts join the document history:

| Count | Reason code |
| --- | --- |
| `embedded_document_attachment_count` (embedded `pdf` or `office_document`) | `embedded_document_attachment` |
| `external_file_reference_count` | `external_file_reference` |

They are review signals, not proof of a leak. Attachments are often
legitimate (invoices, portfolios, forms).

The inventory is passed through document aggregation and the presentation
model after sanitizing, shown in the HTML report and the server dashboard as "PDF-Anhänge" and in
the text summary. The dashboard shows the totals, the kinds and the bounded
item table (source, page, embedded, kind, size); every value is escaped and
unknown kinds are shown as their escaped code.

## Test coverage

- `tests/test_attachment_inventory.py`
- Corpus and evaluation: `attached_source_document`,
  `external_attachment_reference`
- Benchmark: `bench:history:attachment-annotation` is an evaluated case now;
  new is `bench:history:external-file-reference`
