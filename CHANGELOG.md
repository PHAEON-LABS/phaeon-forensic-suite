# Changelog

## 2.26-dev

- Verpixelte und weichgezeichnete Textstellen (`obscured_text_analysis_v1`)
  auf jeder Seite: Raster-Erkennung (Blockgroesse 4-40 px, mindestens vier
  Graustufen, damit QR-Codes nicht zaehlen) und relative Unschaerfe
  gegenueber dem uebrigen Text derselben Seite; Befund
  `obscured_text_detected`, Dokumentzusammenfassung, Zeile in CLI und
  Bericht, HTML-Abschnitt
- Klartext-Modus: Kandidaten aus `kandidaten.txt` im Input-Ordner oder
  `--kandidaten DATEI` werden in den installierten Schriften gerendert,
  genauso verpixelt bzw. verwischt und nach Abweichung sortiert;
  Zahlensuche Zeichen fuer Zeichen (Strahlsuche) fuer verpixelte Zahlen;
  Wiener-Entfaltung und Unschaerfemaske fuer unscharfe Stellen; Anzeige in
  Desktop-App, Dashboard und CLI; Testseiten-Auswertung zaehlt gute Treffer
- Evaluation auf 128 Faelle begrenzt statt 64 (zuvor wurden ueberzaehlige
  Faelle stillschweigend nicht ausgefuehrt)
- Neue Faelle: Evaluation 66, Benchmark 112 (u. a. vier neue harte
  Gegenproben: normaler Text, Zwei-Stufen-Blockmuster, glatte Textur,
  durchgehend weicher Scan), Robustheit 59
- Stand: 487 Unit-/Regressionstests (ohne PySide6 3 uebersprungen),
  3 Integrationstests

## 2.25-dev

- Aufnahmen kombinieren (`scan_fusion_v1`): Bilddateien und Scan-Seiten
  ohne Textebene werden paarweise verglichen; Aufnahmen derselben Seite
  (Scan und Gegenlicht-Foto, auch schraeg, verkleinert oder gespiegelt
  fotografiert) werden per ORB-Merkmalen und RANSAC-Homographie
  uebereinandergelegt und ueber die wiedergefundene Druckschrift bestaetigt
- Deckende Balken werden im registrierten Gegenlicht-Foto erneut geprueft
  und gelesen
- Text unter hellen Abdeckungen (Korrekturband, Tipp-Ex, Papierstreifen):
  Schrift im Foto ohne Tinte im Scan wird normal und gespiegelt gelesen;
  Rueckseiten-Schrift wird erkannt und nur gezaehlt; ohne sichtbare
  Abdeckung im Scan als unbestaetigt markiert
- Ausgabe: `reports/scan_fusion.json` (nur Zaehlwerte), CLI-Zusammenfassung,
  HTML-Abschnitt "Aufnahmen kombinieren"; Text und Ausschnitte im
  Klartext-Modus (Desktop-App, Dashboard, CLI), Testseiten-Auswertung mit
  Quelle `second_capture`
- Texterkennung: kleine dunkle Reste am Ausschnittrand (Balken- und
  Abdeckungskanten) werden vor dem Lesen entfernt
- Neue Faelle: Evaluation 63, Benchmark 105, Robustheit 55 (zwei
  Fusions-Holdouts); Anleitung und `docs/scan-fusion.md` ergaenzt
- Stand: 470 Unit-/Regressionstests (ohne PySide6 2 uebersprungen),
  3 Integrationstests

## 2.24-dev

- Texterkennung in Scan-Schwaerzungsbalken: Balken mit (schwacher)
  Struktur werden im Klartext-Modus und im Scan-Export mit Tesseract
  gelesen (bester Kanal, CLAHE, Grau, Original; gespiegelt bei unsicherer
  Lesung); Vorschlag mit Sicherheit in Desktop-App, Dashboard und CLI,
  `texterkennung.txt` im Export; Payloads und Berichte bleiben ohne Text
- Testseite: `./forensic_testpage.py --erzeugen DIR` schreibt eine
  druckbare Seite mit acht bekannten Feldern und eine Loesungsdatei;
  `--auswerten` vergleicht den Klartext-Speicher damit und gibt nur
  Aehnlichkeitswerte aus (`--zeigen` fuer den gelesenen Text)
- Benutzeranleitung `docs/ANLEITUNG.md` (Scannen, Fotografieren, Analyse,
  Ergebnisse, Klartext, Exporte, Testseite, Fehlerbehebung, Grenzen)
- Stand: 451 Unit-/Regressionstests (1 ohne PySide6 uebersprungen),
  3 Integrationstests; Evaluation, Benchmark, Robustheit und Korpus
  unveraendert

## 2.23-dev

- Scan-Schwaerzungen: schraeg liegende Balken (1 bis 30 Grad, schief
  eingelegter Scan oder Handyfoto) werden ueber das kleinste umschliessende
  Rechteck erkannt und vor der Kanalanalyse gerade gedreht; Payload mit
  `angle` und `rotated_rect`, Export und Klartext zeigen den gerade
  gedrehten Ausschnitt
- PDF: einfarbig dunkle oder helle Bilder (XObject), die ueber Text liegen,
  zaehlen als Abdeckung (`source: image`), auch fuer die
  Einzeldokument-Wiederherstellung
- Dokumentuebergreifender Abgleich: weisse Balken (nur ohne spaeter
  daraufgesetzten Text) und Bild-Schwaerzungen zaehlen als
  Schwaerzungsbereiche; je Paar `disclosed_region_kinds`
- Fassungen mit verschobenem Layout: Woerter beider Seiten werden in
  Lesereihenfolge ausgerichtet; Balken werden ueber einen gemeinsamen
  Versatz der Nachbarwoerter (`shifted_geometry`) oder ueber die
  Textfolge zwischen den Ankern (`text_sequence`) zugeordnet; Luecken mit
  geaendertem Text werden uebersprungen; je Paar
  `shifted_layout_region_count`
- Korrektur: Text, der in einem neuen Textobjekt auf derselben Zeile
  weitergeht, bekam von pypdf die Position (0, 0); die Textposition wird
  jetzt selbst mitgefuehrt
- Neue Faelle: Evaluation 60 (weisser Balken, Bild-Balken, verschobenes
  Layout, verschobenes Layout ohne Offenlegung), Benchmark 101 (zusaetzlich
  schraege Scan-Balken, weisse Tabellenzellen, geaenderter Zeilenabstand,
  Bearbeitung statt Schwaerzung), Robustheit 53 (schraeger Holdout)
- Stand: 438 Unit-/Regressionstests (1 ohne PySide6 uebersprungen),
  3 Integrationstests

## 2.22-dev

- Klartext-Modus: freigelegter Text unter PDF-Abdeckungen, in verwandten
  Fassungen lesbare Stellen und verstaerkte Ausschnitte von
  Scan-Schwaerzungsbalken (Original, bester Kanal, CLAHE, gespiegelt)
  werden direkt beim Ergebnis angezeigt
- Desktop-App: Schalter "Klartext-Modus" und Reiter "Klartext" neben dem
  Analyseprotokoll; Text wird als reiner Text gesetzt
- Dashboard: Schalter in der Analysekarte und Abschnitt "Klartext" je
  Dokument; neue Endpunkte `GET /api/klartext`,
  `GET /api/klartext/image/{datei}` und `POST /api/klartext/mode`;
  ohne `FORENSIC_API_TOKEN` nur fuer lokale Clients
- CLI: `--klartext` (Lauf, mit Textausgabe) und `--klartext-modus an|aus`
- Speicher `reports/klartext/` wird je Lauf neu aufgebaut und bei
  ausgeschaltetem Modus entfernt; Berichte, JSON-Ergebnisse und Logs
  bleiben ohne Klartext
- Stand: 424 Unit-/Regressionstests (1 ohne PySide6 uebersprungen),
  3 Integrationstests; Korpus, Evaluation, Benchmark und Robustheit
  unveraendert

## 2.21-dev

- Analyse von Scan-Schwaerzungen (`scan_redaction_analysis_v1`) fuer jedes
  Seitenbild: dunkle, gefuellte Balken werden erkannt (Textstriche werden
  vorher wegmorphologisiert) und je Farbkanal (Blau, Gruen, Rot, Grau,
  Lab L/a/b, HSV-Helligkeit) nach Entrauschen und Hintergrundabzug auf
  textartige Struktur geprueft: mindestens vier Elemente gleicher Hoehe auf
  gemeinsamer Grundlinie, die zusammen den Grossteil der Elemente stellen
- Balken mit hellem Inhalt (invertierte Ueberschriften, Papier in Luecken)
  und unregelmaessige dunkle Texturen werden hoechstens als schwache
  Struktur gemeldet
- Seitenbefund `scan_redaction_structure`, Dokumentzusammenfassung, Ausgabe
  in CLI-Text, HTML-Bericht und Dashboard; Payloads nur mit Geometrie,
  Kennzahlen und Kanalnamen
- ausdruecklicher Export `--export-scan-redactions DIR` (verstaerkte
  Ausschnitte je Kanal, CLAHE, gespiegelt fuer Durchlicht-Fotos;
  `--export-all-scan-boxes` auch fuer gleichmaessige Balken)
- neue Domaene `scan_redaction`: 4 Evaluations-, 8 Benchmark- und
  4 Robustheitsfaelle
- Stand: 412 Unit-/Regressionstests, 3 Integrationstests, 23 PDF-Korpus-,
  56 Evaluations- (56 ausgewertet), 92 Benchmark- (87 ausgewertet,
  2 unsupported, 3 erwartete Fehler) und 52 Robustheitsfaelle; jeweils
  Precision/Recall/F1 1.0 ohne Hard-Negative-Fehlalarme

## 2.20-dev

- dokumentuebergreifender Abgleich (`cross_document_correlation_v1`) aller
  PDFs eines Laufs: Herkunft (`same_lineage` ueber Trailer-/ID oder
  XMP-DocumentID/OriginalDocumentID, `likely_related` ueber
  Textueberdeckung oder gemeinsame Bild-Streams, `same_producer` nur als
  Zusatzbeleg) und Herkunftsgruppen
- Versionsabgleich: schwarze Balken einer Fassung, unter denen eine
  verwandte Fassung lesbaren Text zeigt, werden als offengelegte Bereiche
  gemeldet (Seiten, Anzahlen, Zeichen); Seitenzuordnung ueber gleiche
  Seitengroesse und Wort-3-Gramme, voll geschwaerzte Seiten nur bei
  gemeinsamer Dokument-ID
- Vergleich nur ueber HMAC-Digests mit zufaelligem Schluessel pro Lauf;
  Ausgaben ohne Text, IDs und Digests; Klartext nur ueber
  `--export-cross-document-text FILE`
- Ausgabe in CLI-Zusammenfassung, HTML-Bericht, `reports/cross_document.json`,
  API `GET /api/cross-document` und Dashboard
- Evaluation und Benchmark: der Platzhalter `cross-document` ist ein
  ausgewerteter Fall, neu sind die harten Negativfaelle
  `cross-document-consistent` und `cross-document-unrelated`
- Stand: 396 Unit-/Regressionstests, 3 Integrationstests, 23 PDF-Korpus-,
  52 Evaluations- (52 ausgewertet), 84 Benchmark- (79 ausgewertet,
  2 unsupported, 3 erwartete Fehler) und 48 Robustheitsfaelle; jeweils
  Precision/Recall/F1 1.0 ohne Hard-Negative-Fehlalarme

## 2.19-dev

- Anhang-Inventar im Server-Dashboard: Abschnitt "PDF-Anhänge" mit Summen
  (eingebettet, externe Verweise, eingebettete Dokumente), Arten und der
  begrenzten Eintragstabelle (Quelle, Seite, eingebettet, Art, Groesse);
  alle Werte escaped, Hinweis bei gekuerzter Liste
- Stand: 375 Unit-/Regressionstests, 3 Integrationstests; Korpus,
  Evaluation, Benchmark und Robustheit unveraendert

## 2.18-dev

- datenschutzsicheres Anhang-Inventar (`attachment_inventory`,
  `pdf_attachment_inventory_v1`) aus FileAttachment-Annotationen und dem
  EmbeddedFiles-Namensbaum: Quelle, Seite, eingebettet/extern, Art (pdf,
  office_document, image, text, archive, executable_or_script, other,
  unknown) und Groesse; keine Dateinamen, keine Inhalte, keine Dekodierung;
  hoechstens 32 Eintraege, gleiche Streams werden einmal gezaehlt
- neue Historiensignale `embedded_document_attachment` (eingebettetes PDF
  oder Office-Dokument) und `external_file_reference`
- Inventar in Aggregation, Praesentationsmodell, HTML-Bericht und
  Textzusammenfassung
- Benchmark: `attachment-annotation` ist kein Platzhalter mehr, neu ist
  `external-file-reference`; 76 von 82 Faellen ausgewertet, 3 unsupported,
  3 erwartete Fehler
- Korpus und Evaluation: `attached_source_document`,
  `external_attachment_reference`
- Stand: 374 Unit-/Regressionstests, 3 Integrationstests, 23 PDF-Korpus-,
  50 Evaluations-, 82 Benchmark- und 48 Robustheitsfaelle; Evaluation,
  Benchmark und Robustheit jeweils Precision/Recall/F1 1.0 ohne
  Hard-Negative-Fehlalarme

## 2.17-dev

- gefuellte Rechteck-Polygone (`m l l l h f`) gelten als Overlay wie `re f`:
  Ecken nach CTM und Form-Matrizen achsparallel, vier Ecken, optionaler
  Schlusspunkt, `h` optional; gekreuzte, schiefe, trapez- und rautenfoermige
  Formen, Dreiecke und Teilpfade mit Kurven sind nie Overlays; gestrichene
  Polygone ebenfalls nicht; Malreihenfolge, Farbe, Alpha, Forms und Clips
  gelten unveraendert
- neue Faelle: Korpus und Evaluation `polygon_overlay_redaction`, Benchmark
  `polygon-overlay` und `polygon-background`, Robustheit
  `polygon-overlay` und `polygon-background`
- Stand: 361 Unit-/Regressionstests, 3 Integrationstests, 21 PDF-Korpus-,
  48 Evaluations-, 81 Benchmark- und 48 Robustheitsfaelle; Evaluation,
  Benchmark und Robustheit jeweils Precision/Recall/F1 1.0 ohne
  Hard-Negative-Fehlalarme

## 2.16-dev

- beschaedigte, aber rekonstruierbare Querverweistabellen fuehren nicht mehr
  zum Analyseabbruch: pikepdf wird zuerst strikt geoeffnet und nur bei einem
  Fehler mit qpdf-Rekonstruktion; die Rekonstruktion wird als
  `xref_reconstructed`-Signal, erhoehte `xref_anomaly_count` und Warnung
  ausgewiesen, nicht rekonstruierbare Dateien liefern einen pfadfreien
  `PdfStructureError`
- qpdf-Warnungen enthalten keine Verzeichnispfade mehr
- Objekt-Streams waren bereits unterstuetzt und sind jetzt abgesichert
- Benchmark: `object-stream` und `xref-variant` sind keine Platzhalter mehr,
  neu sind `bench:pdf-recovery:object-stream` und
  `bench:pdf-recovery:damaged-xref`; 72 von 79 Faellen ausgewertet,
  4 unsupported, 3 erwartete Fehler
- Korpus: `object_stream_overlay`, `damaged_xref_overlay`
- Stand: 349 Unit-/Regressionstests, 3 Integrationstests, 20 PDF-Korpus-,
  46 Evaluations-, 79 Benchmark- und 46 Robustheitsfaelle; Evaluation,
  Benchmark und Robustheit jeweils Precision/Recall/F1 1.0 ohne
  Hard-Negative-Fehlalarme

## 2.15-dev

- Clipping-Pfade (`W`/`W*`) werden auf die Overlay-Geometrie angewendet:
  Clip im Grafikzustand (`q`/`Q`, Vererbung in Form-XObjects), Wirkung erst
  nach dem Maloperator, Schnittmenge aufeinanderfolgender Clips, begrenzte
  Vereinigung aus Rechtecken; komplett weggeclippte Overlays zaehlen nicht
  mehr, teilweise geclippte nur mit sichtbarer Restflaeche
- nicht exakt darstellbare Clips (Kurven/Linien, gedrehte Rechtecke,
  ueberlappendes `W*`, mehr als 64 Rechtecke) gelten als unaufgeloest:
  betroffene Rechtecke sind nie Overlay-Kandidaten, Befunde hoechstens
  `possible_recoverable_text` mit Grund `overlay_clip_unresolved`
- Seiten enthalten einen `clipping`-Block mit Zaehlwerten
- neue Faelle: Korpus und Evaluation `clipping_hidden_overlay`
  (Negativkontrolle), Benchmark `clip-window`, `clip-hidden`,
  `clip-unresolved`, Robustheit `clip-window`, `clip-hidden`
- Stand: 344 Unit-/Regressionstests, 3 Integrationstests, 18 PDF-Korpus-,
  46 Evaluations-, 77 Benchmark- und 46 Robustheitsfaelle; Evaluation,
  Benchmark und Robustheit jeweils Precision/Recall/F1 1.0 ohne
  Hard-Negative-Fehlalarme

## 2.14-dev

- Form-XObject-Recoverability: rekursive, begrenzte Traversierung auch
  verschachtelter Form-XObjects mit zusammengesetzter Matrix
  (`/Matrix` × CTM), BBox-Clipping, geerbten Ressourcen, implizitem `q/Q`
  und einer globalen Malreihenfolge; Text in Forms wird ohne Duplikate in
  Seitenkoordinaten inventarisiert
- explizite Abbruchzustaende `form_xobject_depth_limit`,
  `form_xobject_invocation_limit`, `form_xobject_cycle`,
  `form_xobject_content_budget` und `form_xobject_unreadable`; ohne Befund
  wird eine unvollstaendige Traversierung als `recovery_unsupported`
  gemeldet, nie als negativ
- Traces enthalten optional `text_form_depth` und `overlay_form_depth`;
  Seiten enthalten einen `form_traversal`-Block
- Ground-Truth-Korrektur: `form_xobject_overlay` malt dieselbe schwarze Box
  wie `black_overlay_redaction` und ist jetzt ein Positivfall; neue
  Negativkontrolle `form_xobject_background` (Korpus und Evaluation)
- Robustheit: Nested-Form-Holdout wird mit unveraenderten Fixture-Bytes
  ausgewertet; neuer Hard-Negative `nested-form-background`
- Benchmark: `bench:pdf-structure:nested-form` ist kein Platzhalter mehr;
  neu sind `bench:pdf-recovery:nested-form` (dreifach verschachtelt,
  skalierte Matrix) und der Hard-Negative `nested-form-clipped`, der nur
  durch BBox-Clipping vom Text fernbleibt; 65 von 74 Faellen ausgewertet,
  6 unsupported, 3 erwartete Fehler
- Version in `VERSION`, `config.py` und CLI auf `2.14-dev` angehoben
- Stand: 328 Unit-/Regressionstests, 3 Integrationstests, 17 PDF-Korpus-,
  44 Evaluations-, 74 Benchmark- und 44 Robustheitsfaelle; Evaluation,
  Benchmark und Robustheit jeweils Precision/Recall/F1 1.0 ohne
  Hard-Negative-Fehlalarme

## 2.13-dev

- Benchmark Suite Phase 1 mit 72 deterministischen Faellen in 12 Domaenen,
  expliziten Ambiguitaets-, Unsupported- und erwarteten Fehlerzustaenden sowie
  read-only Baseline-Vergleich
- Benchmark-Driven Hardening Phase 1 fuer generische PDF-Geometrie-,
  OCR-Plausibilitaets- und Bildmustergrenzen; aktueller Lauf: 62 ausgewertet,
  7 unsupported, 3 erwartete Fehler, Precision/Recall/F1 jeweils 1.0 und keine
  Hard-Negative-Fehlalarme
- Robustness and Generalization Suite Phase 1 mit 27 Holdouts, 8 metamorphen
  Faellen und 8 Mutationsfaellen, getrennt von Evaluation und Benchmark
- Robustness-Driven Hardening Phase 2 fuer Unicode-faehige Textformpruefung,
  wiederholte Muster, Copy-Move-Evidenz und lokale statt globale
  Resampling-Signale
- aktueller Robustheitslauf: 42 von 43 Faellen ausgewertet, 1 nested-Form-Fall
  unsupported, Precision/Recall/F1, Metamorphie-Passrate und
  Mutationsmonotonie jeweils 1.0, keine instabilen Transitionen
- thermisch stabilisierter Integrationstest-Runner mit weiterhin wirksamem
  Hardware-Governor, eigener Prozessgruppe je Test, begrenztem Timeout,
  Kindprozessbereinigung und runner-eigenem Temporaerbaum
- Validierungsstand: 306 Unit-/Regressionstests, 3 Integrationstests und
  16 PDF-Korpusfaelle

Hinweis: Die perfekten Metriken gelten nur fuer die aktuellen
deterministischen, synthetischen und kuratierten Mengen. Unsupported- und
Fehlerfaelle bleiben explizit und werden nicht als negative Treffer gezaehlt.
Eine externe Realweltvalidierung steht aus; Review-Signale und Confidence- oder
Investigation-Ausgaben sind keine Beweise oder rechtlichen Schlussfolgerungen.

## 2.12-dev

- Explainable Forensics Phase 1 mit stabilen IDs, beobachteten Fakten,
  vorsichtigen Interpretationen, Alternativen, Grenzen und Review-Aktionen
- Correlation Engine Phase 1 fuer deterministische, begrenzte und
  privacy-sichere Signalgruppen ohne Duplikat-Inflation
- Confidence Engine Phase 1 mit getrennten Domaenen, nachvollziehbaren
  Dimensionen, Unsicherheit und Unsupported-Scope-Abzug
- Investigation Engine Phase 1 mit stabiler Priorisierung, Review-Zielen,
  Completion-Kriterien und vorsichtiger Nicht-Gewissheits-Semantik
- audit-only Unredacter-Vergleich; kein Quellcode, keine Assets und keine
  Abhaengigkeiten wurden wegen Lizenz-, Zuverlaessigkeits- und
  Datenschutzbedenken integriert
- Evaluation Framework Phase 1 mit 42 kuratierten synthetischen Faellen in
  10 Domaenen, binaeren und Multiclass-Metriken, Laufzeitbudgets,
  Repeat-Stabilitaet und read-only Baseline-Vergleich
- aktueller Evaluationslauf: 41 Faelle ausgewertet, 1 Fall explizit
  unsupported, 97.619% Coverage, 0 Hard-Negative-False-Positives und
  Precision/Recall/F1 von jeweils 1.0 auf diesem synthetischen Datensatz
- Validierungsstand: 270 Unit-/Regressionstests, 3 Integrationstests und
  16 PDF-Korpusfaelle

Hinweis: Die Evaluationswerte gelten nur fuer den aktuellen deterministischen,
synthetischen und kuratierten Datensatz. Sie sind keine Aussage ueber
universelle oder reale forensische Genauigkeit. Unsupported-Faelle werden
ausgewiesen und nicht als negative Treffer gezaehlt.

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
