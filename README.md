# Forensic Suite v2

Lokales Linux-Werkzeug fuer Dokumentenanalyse.

**Anleitung fuer Benutzer:** [`docs/ANLEITUNG.md`](docs/ANLEITUNG.md)
(Dateien vorbereiten, Analyse, Klartext, Exporte, eigene Testseite).

## Funktionen

- PDF-, HEIC-, JPG-, PNG- und TIFF-Import
- Bildfilter, OCR mit Tesseract und Regionserkennung
- mehrseitige Dokumentergebnisse mit dokumentweiter Zusammenfassung
- datensparsame PDF-Strukturinventur
- PDF-Strukturrisiko fuer moegliche visuelle Schwaerzungen
- Forensic Mode mit privacy-sicherer Standardpraesentation
- PDF-Recoverability fuer vorhandene Textobjekte hinter spaeteren
  Overlays, inklusive kontrolliertem recovered-text Export
- rekursive, begrenzte Auswertung (auch verschachtelter) Form-XObjects mit
  zusammengesetzter Geometrie, BBox-Clipping und expliziten
  Abbruchzustaenden
- Clipping-Pfade (`W`/`W*`) begrenzen die Overlay-Geometrie; nicht exakt
  darstellbare Clips werden nie als bestaetigter Befund gewertet
- Objekt-Streams und beschaedigte, rekonstruierbare Querverweistabellen
  werden ausgewertet; die Rekonstruktion wird als Signal ausgewiesen
- Schwaerzungsbalken als gefuellte Rechteck-Polygone (`m l l l h f`) werden
  wie `re`-Rechtecke als Overlay erkannt
- datenschutzsicheres Anhang-Inventar (Art, Groesse, eingebettet/extern,
  ohne Dateinamen und Inhalte); eingebettete PDF-/Office-Dokumente werden
  als Pruefsignal ausgewiesen
- Klartext-Modus (Desktop-App, Dashboard, `--klartext`): freigelegter Text,
  in anderen Fassungen lesbare Stellen und verstaerkte Scan-Ausschnitte
  direkt beim Ergebnis; Berichte und JSON bleiben ohne Klartext
- Scan-Schwaerzungen: dunkle Balken in Scans und Fotos werden je Farbkanal
  auf textartige Struktur geprueft (Edding ueber Toner, Durchlicht);
  verstaerkte Ausschnitte nur ueber `--export-scan-redactions DIR`
- dokumentuebergreifender Abgleich aller PDFs eines Laufs: gleiche Herkunft
  (Dokument-IDs, gemeinsame Bilder, Textueberdeckung) und Versionsabgleich,
  der geschwaerzte Bereiche findet, die eine andere Fassung lesbar zeigt;
  Klartext nur ueber `--export-cross-document-text`
- Dokumenthistorie, Evidence Graph und erweiterte PDF-Struktursignale
- Image Forensics, Image Recoverability, Pipeline Competition und
  Image Manipulation Phase 2 mit begrenzten Resampling-, Recompression-
  und Copy-Move-Kandidaten
- adaptiv begrenzte regionale Image-Recoverability und kontrollierter,
  expliziter Bildvergleichsexport
- deterministische technische Erklaerungen, Korrelationen, getrennte
  Confidence-Bereiche und priorisierte Untersuchungsschritte
- kuratierte synthetische Evaluation mit expliziter Coverage-, Laufzeit- und
  Stabilitaetsauswertung
- deterministischer Boundary-Benchmark mit schwierigeren, adversarialen und
  mehrdeutigen PDF-/Bildfaellen sowie ehrlicher Unsupported-/Fehlerausweisung
- unabhaengige Robustheits- und Generalisierungssuite mit Holdouts,
  metamorphen Relationen und geordneten Mutationsreihen
- thermisch kontrollierter Integrationstest-Runner mit Prozessgruppen,
  Laufzeitdiagnosen und bereinigten, runner-eigenen Temporaerverzeichnissen
- HTML-Report, PySide6-GUI und lokales Server-Dashboard

PDF-Struktursignale sind technische Hinweise. Sie koennen eine moegliche
visuelle Schwaerzung oder ein Review-Signal markieren, sind aber kein Nachweis
einer Manipulation und keine bestaetigte Wiederherstellung.

Bild-Recoverability, OCR-Konsens, ELA, Rausch- und Schaerfesignale sind
ebenfalls Review-Hinweise. Sie bestaetigen keine Wiederherstellung und
beweisen keine Manipulation.

## Stand 2.13-dev

Der aktuelle Entwicklungsstand ist dokumentiert in:

```text
docs/v213-status.md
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

Deterministische technische Evaluation (lokale, ignorierte Reports):

```bash
./forensic_evaluate.py --repeat 2
```

Details und Grenzen stehen in
[`docs/evaluation-framework.md`](docs/evaluation-framework.md).

Anspruchsvollerer deterministischer Benchmark (lokale, ignorierte Reports):

```bash
./forensic_benchmark.py --repeat 2
```

Der Benchmark ist absichtlich kein Accuracy-Versprechen. Aktuelle bekannte
Grenzen und die Interpretation der Ergebnisse beschreibt
[`docs/benchmark-suite.md`](docs/benchmark-suite.md).

Unabhaengige Robustheitspruefung (lokale, ignorierte Reports):

```bash
./forensic_robustness.py --repeat 2
```

Der aktuelle Entwicklungsstand `2.24-dev` umfasst 451
Unit-/Regressionstests und drei Integrationstests. Perfekte Metriken der drei synthetischen Suiten gelten nur
fuer deren deterministische, kuratierte Faelle; eine externe Realweltvalidierung
steht weiterhin aus.
