# Klartext-Modus

Since 2.22-dev the readable findings can be shown directly in the
applications. By default the suite stays privacy-safe: reports, JSON
results, logs and the dashboard only show counts and reason codes.

## What it shows

Per document, after an analysis run with the mode enabled:

- **Text unter Abdeckung:** text that is still present under PDF overlays
  (the same content as `--export-recovered-text`).
- **Lesbar in anderer Fassung:** text that a related version shows where
  this version has a black box (cross-document version disclosure).
- **Scan-Balken:** for scanned or photographed redaction boxes with
  structure or weak structure the original crop, the best channel
  (contrast stretched and CLAHE) and a mirrored view for photos taken
  against the light from the back side.

## Switching it on

- **Desktop app:** checkbox "Klartext-Modus" next to the analysis mode;
  results appear in the tab "Klartext" beside the analysis log.
- **Dashboard:** checkbox "Klartext-Modus" in the analysis card; results
  appear in a section "Klartext" of every document result.
- **CLI:** `--klartext` for one run (the text is also printed),
  `--klartext-modus an|aus` to change the stored setting.

The setting is stored as `plaintext_mode` in the settings file and applies
to desktop app, dashboard and CLI alike. It takes effect with the next
analysis run.

## Storage

The content is written to `reports/klartext/` (one JSON file per document,
PNG crops, `index.json`). The directory is rebuilt on every run and removed
when a run happens with the mode switched off. Report HTML, document
results, `cross_document.json` and logs never contain the plaintext.

## Network access

The dashboard serves Klartext only to local clients (127.0.0.1/::1) unless
`FORENSIC_API_TOKEN` is set; with a token, every Klartext request needs it.
This protects LAN/NAS operation without a token.

## Tests

```bash
PYTHONPATH="$PWD" python3 -m unittest tests.test_plaintext_results -v
```

The desktop widget test needs PySide6 and is skipped without it.
