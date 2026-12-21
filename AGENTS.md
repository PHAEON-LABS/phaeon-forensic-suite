# Forensic Suite – Projektanweisungen

## Geltungsbereich

* Diese Anweisungen gelten für das gesamte Repository.
* Untergeordnete `AGENTS.md`-Dateien dürfen diese Regeln nur konkretisieren,
  aber keine Sicherheits-, Datenschutz- oder Qualitätsanforderungen aufheben.

## Projektziel

* Die Forensic Suite untersucht Dokumente, PDFs, Scans und Fotos auf technisch
  nachvollziehbare Hinweise im Zusammenhang mit Schwärzungen, Überlagerungen,
  Dokumentstruktur und möglichen verbliebenen Informationen.
* Ergebnisse müssen nachvollziehbar, reproduzierbar und konservativ bewertet
  werden.
* Technische Hinweise dürfen nicht als sicherer Beweis dargestellt werden,
  wenn die Analyse das nicht hergibt.

## Mehrseitige Dokumente

* Mehrseitige Dokumente werden als ein zusammenhängender Analysefall
  behandelt.
* Jede Seite benötigt trotzdem eigene Ergebnisse, Befunde, Fehlerzustände und
  eine eigene Detailansicht.
* Zusätzlich muss eine dokumentweite Gesamtbewertung erzeugt werden.
* Das Dokumenturteil darf kein einfacher Durchschnitt der Seitenwerte sein.
* Harte Befunde, fehlende Seiten, Fehlerseiten, wiederkehrende Muster,
  Abweichungen und widersprüchliche Befunde müssen ausdrücklich berücksichtigt
  werden.
* Seitenübergreifende Befunde müssen nachvollziehbar auf die betroffenen Seiten
  verweisen.

## PDF-Analyse

* PDF-Strukturanalysen sollen möglichst einmal pro Quelldokument ausgeführt und
  anschließend den betreffenden Seiten zugeordnet werden.
* Extrahierte vertrauliche Textinhalte dürfen standardmäßig weder dauerhaft
  gespeichert noch ungefiltert protokolliert werden.
* Statt Inhalten sollen nach Möglichkeit datensparsame Metadaten, Zählwerte,
  Geometrien, Befundcodes und technische Eigenschaften gespeichert werden.
* PDF-Textobjekte, Overlays, Annotationen, Bilder, Form-XObjects,
  Transparenzen, Rotation und Seitengeometrie sind relevante Prüfbereiche.
* Strukturkandidaten allein dürfen nicht automatisch als bestätigte
  Wiederherstellung oder sicherer Datenabfluss bezeichnet werden.

## Sichere Dateiverarbeitung

* Alle Eingabedateien sind als nicht vertrauenswürdig zu behandeln.
* Dateigröße, Seitenzahl, dekodierte Datenmenge, Objektanzahl, Laufzeit und
  Arbeitsspeicher müssen begrenzt werden.
* Temporäre Dateien müssen kontrolliert erstellt und zuverlässig bereinigt
  werden.
* Keine Eingabedatei darf unbeabsichtigt überschrieben oder verändert werden.
* Keine vertraulichen Dokumentinhalte in Logs, Fehlermeldungen,
  Support-Bundles, Testartefakten oder Dateinamen übernehmen.
* Keine Netzwerkübertragung von Dokumenten oder Analyseinhalten ohne
  ausdrückliche Freigabe.

## Kompatibilität und Architektur

* Bestehende öffentliche Datenstrukturen, CLI-Aufrufe, Ergebnisformate und
  dokumentierte Funktionen dürfen nicht unbeabsichtigt gebrochen werden.
* Die listenkompatiblen Seitenergebnisse sowie `results.documents` und
  `results.document_paths` müssen erhalten bleiben, solange keine ausdrücklich
  freigegebene Migration erfolgt.
* Vorhandene Module sollen erweitert statt unnötig dupliziert werden.
* Neue Logik soll kleine, klar abgegrenzte Funktionen und nachvollziehbare
  Befundcodes verwenden.
* Große Refactorings dürfen nicht zusammen mit einer fachlichen
  Funktionsänderung vermischt werden.

## Tests und messbare Qualität

* Aktuelle bestätigte Basis für `2.17-dev`:

  * 361 Unit-Tests
  * 3 Integrationstests
* Jede Verhaltensänderung benötigt passende Unit-, Integrations- oder
  End-to-End-Tests.
* Fehlerfälle, Grenzwerte und Datenschutzverhalten müssen ebenfalls getestet
  werden.
* Tests dürfen nicht gelöscht, abgeschwächt oder übersprungen werden, nur damit
  eine Änderung erfolgreich erscheint.
* Der Arbeitsbaum muss nach Testläufen auf unbeabsichtigte Artefakte geprüft
  werden.
* Vorgesehene Prüfkommandos des Repositories sind insbesondere:

  * `./run_tests.sh`
  * `./run_integration_tests.sh`
  * `./check_project.sh`
  * `./check_release.sh`

## Arbeitsweise für Codex

* Vor Änderungen zuerst betroffene Dateien, Tests und vorhandene
  Schnittstellen untersuchen.
* Änderungen klein, überprüfbar und auf die aktuelle Aufgabe begrenzt halten.
* Keine Pakete installieren und keine externen Netzwerkzugriffe durchführen,
  sofern dies nicht ausdrücklich freigegeben wurde.
* Keine destruktiven Befehle verwenden.
* Keine vorhandenen Nutzeränderungen zurücksetzen oder überschreiben.
* Keinen Commit, Tag, Push oder Release ohne ausdrückliche Aufforderung
  erstellen.
* Nach jeder Änderung angeben:

  * welche Dateien geändert wurden,
  * welches Verhalten hinzugefügt oder geändert wurde,
  * welche Tests ausgeführt wurden,
  * welche Tests erfolgreich oder fehlgeschlagen sind,
  * welche offenen Risiken oder Grenzen verbleiben.
* Bei Unsicherheit konservativ handeln und Annahmen ausdrücklich kennzeichnen.
