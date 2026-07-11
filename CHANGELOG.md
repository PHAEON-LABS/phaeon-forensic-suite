# Changelog

## 2.11-dev

- Image Manipulation Detection Phase 2 mit begrenzten Resampling-Signalen,
  drei festen JPEG-Recompression-Qualitaeten und deterministischen,
  getrennten Copy-Move-Kandidaten
- adaptive, signalgesteuerte Image-Recoverability mit Preset-Grenzen,
  maximal vier Regionen und maximal drei Pipelines je Region
- konservativere OCR-Pipeline-Competition und False-Positive-Behandlung;
  Konsens und regionale Verbesserung bleiben Review-Hinweise
- gehaerteter Integrationstest-Runner mit eigener Prozessgruppe je Test,
  aeusserem Timeout, Kindprozess-Bereinigung und datensparsamer Laufzeitdiagnose
- kontrollierter Image-Recoverability-Export mit explizitem Zielverzeichnis,
  Top-N-/Regionsoptionen, deterministischen PNGs/Manifesten und lokaler,
  statischer Vergleichsseite
- Exportgrenzen: maximal 16 Seiten, 8 Top-Pipelines je Seite, 4 Regionen,
  3 Pipelines je Region, 64 Dateien und 1400 Pixel Bilddimension
- Regressionstest-Stand: 211 Tests OK; Integrationstest-Stand: 3 Tests OK

Hinweis: OCR-Konsens, regionale Enhancement-Erfolge, Copy-Move-Kandidaten und
ELA-/JPEG-/Rausch-/Schaerfe-/Resampling-Signale bleiben pruefpflichtige
Hinweise. OCR-Rohtext und Bilder werden nicht automatisch ausgegeben.

## 2.10-dev

- Forensic Mode und Forensic Workspace mit privacy-sicherer
  Standardpraesentation und explizitem Opt-in fuer tieferes lokales Review
- PDF-Recoverability fuer vorhandene PDF-Textobjekte hinter spaeteren
  Overlays, inklusive Trace-Metadaten, visueller Trace-Renderings und
  kontrolliertem recovered-text Export
- Erweiterte PDF-Struktursignale fuer Clipping Paths, Soft Masks, Image
  Masks, nested Form XObjects, Optional Content Groups, Incremental Updates,
  Object Streams und XRef-Anomalien
- PDF Document History Analysis Phase 1 mit count-only Signalen fuer
  Revisionen, EOF-/XRef-Marker, Embedded-File-Referenzen, Actions,
  JavaScript-Marker und Metadaten-Zeitstempelinkonsistenzen
- Unified Evidence Graph Phase 1 fuer stabile, privacy-sichere Korrelation
  von Struktur-, Recoverability-, Historie-, Image-, OCR-, Risiko- und
  Seitenbefunden
- Image Forensics Phase 1 mit klassischen deterministischen Bildstatistiken
- Image Recoverability Phase 1 mit 28 festen Enhancement-Pipelines,
  objektivem OCR-Vergleich und privacy-sicherer Standardausgabe
- Pipeline Competition Phase 1 fuer konservative Kandidatengruppierung ueber
  mehrere Enhancement-Pipelines und Transformationsfamilien
- Image Manipulation Detection Phase 1 mit ELA/JPEG-, Noise-, Sharpness- und
  Alpha-Indikatoren sowie expliziten Unsupported-States fuer Resampling und
  Copy-Move
- Regressionstest-Stand: 194 Tests OK; Integrationstest-Stand: 3 Tests OK

Hinweis: OCR-Konsens ist keine bestaetigte Wiederherstellung. ELA-, Noise-
und Sharpness-Signale sind kein Manipulationsnachweis. Raw recovered text
bleibt Opt-in.

## 2.9-dev

- Datensparsame PDF-Strukturinventur mit Text-/Overlay-, Annotation-,
  Transparenz- und Form-XObject-Signalen
- Dokumentweite PDF-Strukturzusammenfassung mit Seitenabdeckung
- Sichere Ergebnis-Praesentation fuer CLI, API, Dashboard und HTML-Report
- Deterministischer synthetischer PDF-Validierungskorpus
- PDF-Strukturrisiko mit Score, Level und vorsichtigen Review-Hinweisen
- Datenschutz-Regressionen gegen rohe Texte, private Pfade und unbekannte
  Metadaten

Hinweis: PDF-Struktursignale sind technische Hinweise auf moegliche visuelle
Schwaerzung oder Review-Bedarf. Sie sind kein Nachweis einer Manipulation und
keine bestaetigte Wiederherstellung.

## 2.8.0

- Adaptive OpenCV-Threadsteuerung
- Schneller PNG-Arbeitsexport mit Kompressionsstufe 1
- Sichere CLI mit Hilfe, Dry-Run, Eingabefilter, Seitenlimit und Benchmark
- Korrekte Preset-Weitergabe durch Streaming und OCR
- Quick-Preset mit 9 Filtern und 2 OCR-Varianten
- Vorschau-LRU-Cache mit maximal 8 Bildern und etwa 64 MiB
- Manuelle Speicherübersicht und sichere Benchmark-Bereinigung
- Startup-Housekeeping für veraltete temporäre Dateien
- Validiertes Source-Release und Recovery-Backup
