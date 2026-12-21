# Object Streams and Damaged Cross-Reference Tables (2.16-dev)

Until 2.15-dev the benchmark listed object streams and a readable xref
variant as contract-pending placeholders. Measurement showed:

- PDFs whose objects live in compressed object streams (`/ObjStm`, PDF 1.5
  and later) were already analyzed correctly.
- PDFs with a damaged but reconstructible cross-reference table (for example
  shifted byte offsets after an edit) failed completely. pypdf read them in
  non-strict mode, but pikepdf was opened without recovery and raised an
  error, so the whole structure analysis ended as an error.

## Contract since 2.16-dev

- pikepdf is opened strictly first. Only if that fails is the file reopened
  with qpdf cross-reference reconstruction.
- A reconstructed file is analyzed normally. The reconstruction is reported:
  `xref_reconstructed_count` (page structure and recoverability context
  signal `xref_reconstructed`), an increased `xref_anomaly_count`, and the
  first warning "Querverweistabelle beschädigt; Struktur wurde
  rekonstruiert."
- If reconstruction also fails, a `PdfStructureError` without file path is
  raised.
- qpdf warnings are returned without directory paths (file name only).
- Input files are never modified.

A damaged cross-reference table is a technical review signal. It is not proof
of manipulation; editors and transfers can also cause it.

## Test coverage

- `tests/test_pdf_xref_recovery.py`: reconstruction and reporting, object
  streams without reconstruction, strict opening of intact files, path-free
  error when reconstruction fails.
- Corpus: `object_stream_overlay`, `damaged_xref_overlay`.
- Benchmark: `bench:pdf-structure:object-stream` and
  `bench:pdf-structure:xref-variant` are evaluated cases now; new are
  `bench:pdf-recovery:object-stream` and `bench:pdf-recovery:damaged-xref`.
