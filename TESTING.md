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

## End-to-End-Integrationstest

Der Integrationstest erzeugt ein synthetisches Dokument in einem temporären
Verzeichnis und führt die echte Quick-Pipeline über die CLI aus.

```bash
./run_integration_tests.sh
```

Geprüft werden:

- isolierte Ausführung über `FORENSIC_BASE_DIR`
- Quick-Preset mit exakt 9 Filtern
- erfolgreiche SQLite-Jobpersistenz
- erzeugte Ausgabedateien
- `--no-report` ohne HTML-Bericht
- Abschluss innerhalb von 180 Sekunden

## Vollständige Release-Prüfung

```bash
./check_release.sh
```

Diese Prüfung kombiniert die schnelle Qualitätsschranke mit dem echten
End-to-End-Smoke-Test. Sie läuft bewusst nicht bei jedem Commit.
