# Tests

The deterministic [Evaluation Framework](docs/evaluation-framework.md) measures
synthetic signal quality, hard-negative behavior, runtime, coverage, and repeat
stability. Run `./forensic_evaluate.py --repeat 2`; reports remain ignored.
The harder [Benchmark Suite](docs/benchmark-suite.md) adds boundary,
adversarial, ambiguous, and malformed cases without changing production
thresholds to protect a score.
The independent [Robustness Suite](docs/robustness-suite.md) adds holdouts,
metamorphic relations, and bounded mutation sweeps without reusing benchmark
case IDs as production rules.

Die Tests verwenden ausschließlich temporäre Verzeichnisse und verändern
keine Eingabedokumente, Analyseergebnisse oder bestehende Jobdatenbank.

## Gesamte Testreihe

```bash
./run_tests.sh
```

Aktueller Stand fuer `2.25-dev`:

```text
470 Tests OK
```

Zusaetzliche validierte Mengen:

- 3 End-to-End-Integrationstests
- 23 deterministische PDF-Validierungskorpusfaelle
- 63 Evaluationsfaelle in 11 Domaenen
- 105 Benchmarkfaelle in 13 Domaenen und 5 Schwierigkeitsstufen
- 55 Robustheitsfaelle: 39 Holdouts, 8 metamorphe und 8 Mutationsfaelle

## Evaluation Framework

Der aktuelle Datensatz ist synthetisch und kuratiert. Er misst definierte
technische Signale und Fixture-Erwartungen; die Metriken sind keine Schaetzung
universeller oder realer forensischer Genauigkeit.

Wiederholung und Stabilitaetspruefung:

```bash
./forensic_evaluate.py --repeat 2
```

Der validierte Lauf umfasst 41 ausgewertete Faelle und einen explizit
unsupported Cross-Document-Correlation-Fall. Das entspricht 97.619% Coverage.
Unsupported, skipped und error werden separat ausgewiesen und nie als True
Negatives in TP/FP/TN/FN oder davon abgeleitete Metriken aufgenommen.

Read-only Baseline-Vergleich:

```bash
./forensic_evaluate.py --repeat 2 \
  --baseline reports/evaluation/baselines/v212-baseline.json
```

Regressionen als Exit-Code melden:

```bash
./forensic_evaluate.py --repeat 2 \
  --baseline reports/evaluation/baselines/v212-baseline.json \
  --fail-on-regression
```

Baselines werden nicht automatisch erzeugt oder ueberschrieben. Reports und
Baselines bleiben lokal unter dem ignorierten `reports/`-Baum. Repeat-Laeufe
vergleichen normalisierte Ausgaben, Scores und States ohne explizite
Laufzeitfelder; unerwartete Abweichungen verletzen die Determinismus-Gate.

## Benchmark Suite

Der Benchmark erweitert die kuratierte Evaluation um schwierigere
deterministische Grenzfaelle. Er erzwingt fuer mehrdeutige Faelle keine binaere
Ground Truth, sondern prueft erlaubte Outcome-Mengen. Erwartete Unsupported-
und Malformed-Resultate bleiben als `unsupported` oder `error` sichtbar und
gehen nie als True Negatives in die binaeren Metriken ein.

```bash
./forensic_benchmark.py --repeat 2
./forensic_benchmark.py --list-cases
./forensic_benchmark.py --domain image_manipulation --difficulty adversarial
```

Read-only Baseline-Vergleich mit Regressionsexit:

```bash
./forensic_benchmark.py --repeat 2 \
  --baseline reports/benchmark/baselines/phase1.json \
  --fail-on-regression
```

Der Vergleich erkennt neue Hard-Negative-Fehlalarme und False Negatives,
mehr Unsupported-/Error-Faelle, schlechtere Coverage oder Deterministik sowie
Laufzeitregressionen nach Domaene und Schwierigkeit. Baselines werden nie
automatisch ueberschrieben. Reports und Baselines unter `reports/benchmark/`
bleiben ignoriert und lokal.

Ein Repeat-Override wird auf fuenf Durchlaeufe begrenzt. Case- und
Suite-Laufzeitbudgets sind explizit; nach Erreichen eines Suite-Limits werden
verbleibende Faelle als `skipped` ausgewiesen. Report-Hashes normalisieren
Laufzeitfelder, nicht aber Outcomes, States oder bounded diagnostics.

## Einzelnes Testmodul

```bash
source .venv/bin/activate
FORENSIC_STARTUP_HOUSEKEEPING=0 \
python3 -m unittest tests.test_cli_safety -v
```

Geprüft werden unter anderem:

- Quick- und Standard-Presets
- feste Image-Recoverability-Grenzen: Quick ueberspringt die Competition,
  Standard maximal 8, Deep maximal 16 und Expert maximal 28 Pipelines;
  maximal 4 Regionen und maximal 3 Pipelines pro Region
- adaptive OpenCV-Threadempfehlung
- Byte- und Anzahllimit des Vorschau-Caches
- sichere CLI-Hilfe ohne Jobstart
- sichere Benchmark-Bereinigung mit Dry-Run
- Isolation durch `FORENSIC_BASE_DIR`
- PDF-Strukturinventur, Dokumentzusammenfassung und Risikoscoring
- PDF-Recoverability, kontrollierter recovered-text Export und Trace-Metadaten
- Dokumenthistorie, Forensic Workspace und Unified Evidence Graph
- Image Forensics, Image Recoverability, Pipeline Competition und
  Image Manipulation Review-Signale
- kontrollierter Image-Recoverability-Export: explizites Ziel, Top-N- und
  Dateigrenzen, deterministische Manifeste, HTML-Escaping, Kollisionsschutz,
  Quellbild-Unveraenderlichkeit und Bereinigung unvollstaendiger Exporte
- sichere Ergebnis-Praesentation ohne private Pfade oder Rohtexte
- deterministischer synthetischer PDF-Validierungskorpus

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

Der Runner startet jeden Test in einer eigenen Prozessgruppe und setzt
zusaetzlich zu den testinternen Subprozessgrenzen eine aeussere Frist von
standardmaessig 300 Sekunden. Bei einem Timeout wird zuerst die gesamte
Prozessgruppe beendet und nach einer kurzen Karenz erzwungen aufgeraeumt. So
bleiben insbesondere keine Python- oder Tesseract-Kindprozesse zurueck. Die
Frist kann fuer langsamere, kontrollierte Systeme begrenzt angepasst werden:

```bash
FORENSIC_INTEGRATION_TEST_TIMEOUT=600 ./run_integration_tests.sh
```

Die Ausgabe enthaelt pro Test den Namen, die Laufzeit und einen festen
Timeout-Grundcode. Recoverability-Diagnosen nennen nur Preset, ausgewaehlte
Pipeline- und Regionsanzahl sowie die Anzahl der OCR-Timeouts. Private Pfade
und OCR-Rohtext werden nicht ausgegeben.

In eingeschraenkten Sandboxen konkurrieren Test-Runner, Python-Pipeline,
Pipeline-Threads und die von pytesseract gestarteten Tesseract-Prozesse um
dieselben Prozess- und CPU-Grenzen. Ein einzelner Timeout ist deshalb noch
kein deterministischer Laufzeitfehler. Zur Einordnung zuerst jedes
Integrationsmodul einzeln und danach die gesamte Suite mindestens zweimal
ausfuehren; wiederholte Fehler desselben Tests gelten als reproduzierbar.

Aktueller Integrationstest-Stand fuer `2.13-dev`:

```text
3 Tests OK
```

Der validierte thermische Referenzlauf auf dem aktuellen Host benoetigte etwa
6.27 s fuer Quick, 12.95 s fuer PDF und 10.46 s fuer Mehrseiten-TIFF; die
vollstaendige Suite benoetigte etwa 31.94 s. Der Integrationsanteil von
`./check_release.sh` benoetigte etwa 28.43 s. Diese Werte sind
umgebungsabhaengige Evidenz und keine portable Laufzeitgarantie.
Weitere Details stehen in
[`docs/integration-runtime.md`](docs/integration-runtime.md).

Der Runner gibt vor und nach jedem Test eine inhalts- und pfadfreie
`INTEGRATION_GOVERNOR`-Diagnose aus. Der Hardware-Governor bleibt aktiviert und
wirksam; der Runner deaktiviert oder umgeht weder thermische Grenzwerte noch
innere OCR-/CLI-Timeouts. Jeder Test laeuft in einer eigenen Prozessgruppe. Die
validierten Laeufe hatten keine Timeouts und meldeten `active_children=0`.

Der Runner erstellt einen eigenen Temporaerbaum mit Owner-PID, reicht ihn als
`TMPDIR` an Kindprozesse weiter und entfernt nur diesen eindeutig benannten,
runner-eigenen Baum. Aktive fremde Laeufe bleiben unangetastet; neue ownerlose
Wurzeln erhalten eine Karenzzeit. Die validierten Laeufe meldeten
`temporary_cleanup_complete`.

## Vollständige Release-Prüfung

```bash
./check_release.sh
```

Diese Prüfung kombiniert die schnelle Qualitätsschranke mit dem echten
End-to-End-Smoke-Test. Sie läuft bewusst nicht bei jedem Commit.

## Baselines und Statuszaehlung

Evaluation, Benchmark und Robustheit unterstuetzen read-only Baseline-Dateien
unter ihren jeweils ignorierten Reportpfaden. Ein Baseline-Pfad darf nicht der
aktive Reportpfad sein; Baselines werden nie automatisch erzeugt,
ueberschrieben oder aktualisiert. Mit `--fail-on-regression` werden relevante
Metrik-, Coverage-, Determinismus-, Status- und Laufzeitverschlechterungen als
Fehlercode gemeldet.

`unsupported`, `skipped` und `error` bleiben getrennte Status. Sie werden nicht
als True Negatives oder andere binaere Klassen gezaehlt. Erwartete Fehler im
Benchmark bleiben als Fehler sichtbar und muessen ihrem registrierten Vertrag
entsprechen; unerwartete Fehler verletzen die Qualitaetsschranke.

## System-Doktor

Der System-Doktor prüft die lokale Installation, ohne Dokumentinhalte,
Umgebungsvariablen oder Zugangsdaten auszugeben.

```bash
./run_doctor.sh
```

Maschinenlesbare Ausgabe:

```bash
./run_doctor.sh --json
```

Strenger Modus, bei dem auch Warnungen einen Fehlercode auslösen:

```bash
./run_doctor.sh --strict
```

Geprüft werden Python, Kernmodule, optionale GUI-/Server-/OCR-Komponenten,
externe OCR-/PDF-Werkzeuge, verwaltete Verzeichnisse, freier Speicher,
SQLite-Integrität und der lokale Git-Hook.

## Datensparsames Support-Bundle

Das Support-Bundle enthält nur technische Diagnosedaten und niemals
Dokumente, OCR-Inhalte, Datenbankinhalte, Einstellungen, Umgebungswerte
oder rohe Log-Inhalte.

```bash
./run_support_bundle.sh
```

Ausgabe in ein bestimmtes Verzeichnis:

```bash
./run_support_bundle.sh --output-dir /tmp/forensic-support
```

Vorhandenes Bundle prüfen:

```bash
./run_support_bundle.sh --verify /pfad/zum/bundle.zip
```

Das Bundle enthält unter anderem den System-Doktor-Bericht,
Paketversionen, Speicherstatistiken, Git-Status ohne Remote-Adressen
und ein internes SHA-256-Manifest.

## Mehrseiten-Ergebnisstruktur

Die Mehrseiten-Ergebnisstruktur trennt:

- dokumentweites Gesamturteil
- seitenweise Befunde
- seitenübergreifende Muster
- fehlende oder fehlerhaft analysierte Seiten
- kritische Seiten in priorisierter Reihenfolge

Die Gesamtbewertung ist absichtlich kein Durchschnitt. Eine einzige
bestätigte unsichere Seite kann das gesamte Dokument als unsicher
einstufen.

Das JSON-Schema liegt in:

```text
forensic_suite/core/document_results.py
```

Die Regressionstests liegen in:

```text
tests/test_document_results.py
```

## Mehrseitige TIFF-Dateien

TIFF-Dateien mit mehreren Frames werden wie mehrseitige PDFs behandelt:

- ein Job-Eintrag pro TIFF-Seite
- 1-basierte Seitennummern
- Namen nach dem Muster `datei_page_1`
- getrennte Arbeitsverzeichnisse und Ergebnisse pro Seite
- Einzelbild-TIFFs behalten ihr bisheriges Verhalten

Abgedeckt durch:

```text
tests/test_loader.py
integration_tests/test_multipage_tiff.py
```

## Dokumentaggregation

Abgeschlossene Seiten werden nach `source_path` zu Dokumenten gruppiert.

Die Pipeline liefert weiterhin eine listenkompatible Sammlung der bisherigen
Seitenergebnisse. Zusätzlich stehen zur Verfügung:

- `results.documents`
- `results.document_paths`

Pro Quelldokument wird ein JSON-Ergebnis unter folgendem Pfad gespeichert:

```text
reports/document_results/
```

Das Dokument-JSON enthält:

- dokumentweites Urteil
- alle Seiten in Reihenfolge
- fehlende und fehlerhafte Seiten
- kritische Seiten
- seitenübergreifende Befunde
- die bisherigen Rohdaten je Seite in `metadata.raw_result`

Dunkle Regionen und vorhandene OCR-Ergebnisse werden zunächst nur als
technische Hinweise übernommen. Sie allein führen bewusst noch nicht zu
einem Urteil „unsichere Schwärzung“.

## Neutraler Bewertungsumfang

Die aktuelle Raster-, OCR- und Regionen-Analyse ist kein Nachweis einer
sicher entfernten Schwärzung. Solange PDF-Textobjekte, Überlagerungen,
Annotationen, Transparenzen und eingebettete Objekte nicht geprüft wurden,
wird `assessment_scope_incomplete` gesetzt und das Urteil bleibt
`inconclusive`.

## PDF-Strukturinventur

Die erste PDF-Strukturstufe nutzt:

- `pypdf==6.14.2` für Text- und Zeichenoperatoren
- `pikepdf==10.9.1` für Content-Streams und Objektressourcen
- `lxml==6.1.1` als gepinnte pikepdf-Abhängigkeit

Das Werkzeug speichert keine extrahierten Textinhalte. Erfasst werden nur
Zählwerte, geschätzte Geometrien, Zeichenreihenfolge und Objektarten.

Manueller Aufruf:

```text
./forensic_pdf_structure.py dokument.pdf --output struktur.json
```

Ein geometrischer Treffer wird ausdrücklich nur als technischer Kandidat
behandelt. Die Textbreite ist geschätzt und noch kein endgültiger Nachweis
einer unsicheren Schwärzung.

## Gehärtete PDF-Geometrie

Die Text-Bounding-Box berücksichtigt die beiden Achsen der kombinierten
Text- und Seitenmatrix. Gedrehte Textfragmente werden dadurch als
achsenparallele Hüllbox im Seitenkoordinatensystem inventarisiert.

Direkte Form-XObjects werden zusätzlich über
`/Resources` → `/XObject` → `/Subtype /Form` gezählt. Abweichungen zur
pikepdf-Hilfsmethode werden als Warnung protokolliert.

Seit `2.14-dev` werden Form-XObjects für die Recoverability rekursiv
ausgewertet (zusammengesetzte Matrix, BBox-Clipping, geerbte Ressourcen,
globale Malreihenfolge, Grenzen für Tiefe, Aufrufe, Zyklen und
Datenmenge). Gezielte Tests:

```bash
PYTHONPATH="$PWD" python3 -m unittest tests.test_pdf_form_recoverability -v
```

Details: `docs/form-xobject-recoverability.md`.

Seit `2.15-dev` werden Clipping-Pfade auf die Overlay-Geometrie angewendet:

```bash
PYTHONPATH="$PWD" python3 -m unittest tests.test_pdf_clipping -v
```

Details: `docs/clipping-paths.md`.

Seit `2.16-dev` werden Objekt-Streams und beschaedigte, rekonstruierbare
Querverweistabellen ausgewertet:

```bash
PYTHONPATH="$PWD" python3 -m unittest tests.test_pdf_xref_recovery -v
```

Details: `docs/object-streams-and-xref.md`.

Seit `2.17-dev` gelten gefuellte Rechteck-Polygone als Overlay:

```bash
PYTHONPATH="$PWD" python3 -m unittest tests.test_pdf_polygon_overlay -v
```

Details: `docs/polygon-overlays.md`.

Seit `2.18-dev` gibt es ein datenschutzsicheres Anhang-Inventar:

```bash
PYTHONPATH="$PWD" python3 -m unittest tests.test_attachment_inventory -v
```

Details: `docs/attachment-inventory.md`.

Seit `2.20-dev` werden alle PDFs eines Laufs miteinander abgeglichen
(Herkunft und Versionsabgleich):

```bash
PYTHONPATH="$PWD" python3 -m unittest tests.test_cross_document -v
```

Details: `docs/cross-document-correlation.md`.

Seit `2.21-dev` werden dunkle Balken in Scans und Fotos je Farbkanal auf
textartige Struktur geprueft:

```bash
PYTHONPATH="$PWD" python3 -m unittest tests.test_scan_redaction -v
```

Details: `docs/scan-redaction-analysis.md`.

Seit `2.22-dev` gibt es den Klartext-Modus fuer Desktop-App, Dashboard und
CLI (der Widget-Test wird ohne PySide6 uebersprungen):

```bash
PYTHONPATH="$PWD" python3 -m unittest tests.test_plaintext_results -v
```

Details: `docs/plaintext-mode.md`.

## PDF-Validierungskorpus und Risikoscoring

Der synthetische PDF-Validierungskorpus erzeugt deterministische kleine PDFs
unter:

```text
fixtures/generated/pdf_validation_corpus/
```

Diese Dateien sind lokale Testartefakte und werden nicht versioniert.

Der Runner schreibt:

```text
reports/v29-pdf-validation-corpus.txt
reports/v29-pdf-validation-corpus.json
```

Aufruf:

```bash
./forensic_pdf_validation_corpus.py
```

Das PDF-Risikoscoring prueft Strukturzaehlwerte und erzeugt Score, Level und
vorsichtige Gruende auf Seiten- und Dokumentebene. Begriffe wie moegliche
visuelle Schwaerzung, structural signal, requires review und not proof of
manipulation sind absichtlich konservativ. Das Scoring ist kein Nachweis einer
Manipulation und keine bestaetigte Wiederherstellung.

Abgedeckt durch:

```text
tests/test_pdf_validation_corpus.py
tests/test_pdf_risk_scoring.py
tests/test_result_presentation.py
```

Statusdokument:

```text
docs/v211-status.md
```

## Robustheits- und Generalisierungssuite

Die unabhängige Robustheitssuite wird mit folgendem Befehl ausgeführt:

```bash
./forensic_robustness.py --repeat 2
```

Sie registriert Holdout-, metamorphe und Mutationstests getrennt von Evaluation
und Benchmark. Lokale Berichte werden ausschließlich unter dem ignorierten Pfad
`reports/robustness/` erzeugt. PDFs, Bilder, Pixel, Content-Streams sowie rohe
OCR- oder wiederhergestellte Texte werden nicht in Berichte übernommen und nicht
versioniert.

Gezielte Aufrufe:

```bash
./forensic_robustness.py --family holdout
./forensic_robustness.py --domain pdf_recoverability
./forensic_robustness.py --case robust:mutation:pdf-overlap-width
./forensic_robustness.py --list-cases
```

Die vier Validierungsebenen sind bewusst getrennt:

1. Die kuratierte Evaluation prüft bekannte stabile Verträge.
2. Der Benchmark prüft schwierige, adversarielle und mehrdeutige Grenzen.
3. Die Robustheitssuite prüft neue Holdouts, Invarianten und geordnete
   Grenzwertmutationen.
4. Externe Realweltvalidierung benötigt separat kontrollierte repräsentative
   Daten und Ground Truth.

Perfekte synthetische Evaluation- oder Benchmarkwerte sind kein Nachweis
universeller oder realer Genauigkeit. In Phase 1 werden Produktionsschwellen
aufgrund von Robustheitsfehlern nicht nachjustiert; neue Schwächen werden für eine
spätere Härtungsphase sichtbar dokumentiert.

## Testseite mit bekanntem Text

Fuer Messungen an echtem Papier, echten Stiften und echten Scannern:

```bash
./forensic_testpage.py --erzeugen ~/testseite
# drucken, schwaerzen, scannen/fotografieren, nur die Bilder nach input/
./run_cli.sh --klartext --no-report
./forensic_testpage.py --auswerten
```

Die Auswertung nennt je Feld die Aehnlichkeit mit dem bekannten Text und
enthaelt keinen Text. Ablauf und Aufnahmetipps: `docs/ANLEITUNG.md`,
Abschnitt 6. Gezielte Tests:

```bash
PYTHONPATH="$PWD" python3 -m unittest tests.test_scan_redaction_ocr tests.test_test_page -v
```
