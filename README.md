# Forensic Suite v2

Lokales Linux-Werkzeug fuer Dokumentenanalyse.

## Funktionen

- PDF-, HEIC-, JPG-, PNG- und TIFF-Import
- Bildfilter, OCR mit Tesseract und Regionserkennung
- mehrseitige Dokumentergebnisse mit dokumentweiter Zusammenfassung
- datensparsame PDF-Strukturinventur
- PDF-Strukturrisiko fuer moegliche visuelle Schwaerzungen
- HTML-Report, PySide6-GUI und lokales Server-Dashboard

PDF-Struktursignale sind technische Hinweise. Sie koennen eine moegliche
visuelle Schwaerzung oder ein Review-Signal markieren, sind aber kein Nachweis
einer Manipulation und keine bestaetigte Wiederherstellung.

## Stand 2.9-dev

Der aktuelle Entwicklungsstand ist dokumentiert in:

```text
docs/v29-status.md
```

## Start

GUI:

```bash
cd ~/forensik-redaction-v2
./start_gui.sh
```

CLI:

```bash
./run_cli.sh --help
```

Server-Dashboard:

```bash
./start_server.sh
```

PDF-Validierungskorpus:

```bash
./forensic_pdf_validation_corpus.py
```
