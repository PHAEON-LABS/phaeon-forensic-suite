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
