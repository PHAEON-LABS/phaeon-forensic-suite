# Tests

Die Tests verwenden ausschließlich temporäre Verzeichnisse und verändern
keine Eingabedokumente, Analyseergebnisse oder bestehende Jobdatenbank.

## Gesamte Testreihe

```bash
./run_tests.sh
```

## Einzelnes Testmodul

```bash
source .venv/bin/activate
FORENSIC_STARTUP_HOUSEKEEPING=0 \
python3 -m unittest tests.test_cli_safety -v
```

Geprüft werden unter anderem:

- Quick- und Standard-Presets
- adaptive OpenCV-Threadempfehlung
- Byte- und Anzahllimit des Vorschau-Caches
- sichere CLI-Hilfe ohne Jobstart
- sichere Benchmark-Bereinigung mit Dry-Run
- Isolation durch `FORENSIC_BASE_DIR`

## Vollständige lokale Qualitätsschranke

```bash
./check_project.sh
```

Vor jedem Commit wird automatisch geprüft:

- keine sensiblen oder erzeugten Dateien in Git
- keine offensichtlichen Zugangsdaten in kleinen Textdateien
- übereinstimmende Versionsangaben
- Python-Syntax
- vollständige Regressionstest-Suite

Der Hook liegt unter `.githooks/pre-commit` und wird lokal über
`core.hooksPath=.githooks` aktiviert.
