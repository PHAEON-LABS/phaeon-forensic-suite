# Anleitung: Forensic Suite benutzen

Diese Anleitung beschreibt den Alltag mit dem Werkzeug: Dateien vorbereiten,
Analyse starten, Ergebnisse lesen, Text unter Schwärzungen sichtbar machen
und das Werkzeug mit einer eigenen Testseite prüfen.

Das Projekt liegt in `~/forensik-redaction-v2`. Alle Befehle werden dort
ausgeführt:

```bash
cd ~/forensik-redaction-v2
```

## 1. Was das Werkzeug findet

| Fall | Woran es scheitert | Was das Werkzeug tut |
| --- | --- | --- |
| PDF mit Balken über echtem Text | Der Text steht noch in der Datei | liest den Text unter dem Balken aus |
| Zwei Fassungen desselben PDFs | Eine Fassung zeigt, was die andere schwärzt | vergleicht die Fassungen, auch bei verschobenem Layout |
| Weiße Balken oder dunkle Bilder als Schwärzung im PDF | wie oben | zählt beides als Schwärzung |
| Gescanntes oder fotografiertes Papier mit Filzstift | Tinte ist in einem Farbkanal durchsichtig | verstärkt die Kanäle, erkennt den Text (OCR) und zeigt Ausschnitte |
| Verpixelte oder weichgezeichnete Stelle (Screenshot, Bild im PDF) | Ein Pixelblock ist der Mittelwert der Schrift darunter | vergleicht Kandidaten und sucht Zahlen Zeichen für Zeichen |
| Scan und Gegenlicht-Foto derselben Seite | Licht von hinten durchdringt Abdeckungen anders als Tinte | legt beide Aufnahmen übereinander, liest Balken im Foto und Text unter Korrekturband oder Tipp-Ex |
| Deckende Schwärzung (Pigmenttusche, Korrekturband, sauber geschwärztes PDF) | – | meldet „gleichmäßig“; mit sichtbarem Licht ist nichts zu holen |

Das Werkzeug beweist nichts. Es zeigt, wo Inhalt noch lesbar ist, und macht
ihn auf ausdrücklichen Wunsch sichtbar.

## 2. Dateien vorbereiten

Alle Dateien kommen in den Input-Ordner:

```text
~/forensik-redaction-v2/input/
```

Unterstützt: PDF, JPG, PNG, TIFF, BMP, WEBP, HEIC.

### Scannen (z. B. ScanSnap iX2500)

- Farbmodus **Farbe** (nicht Graustufen, nicht Schwarzweiß). Die
  Kanaltrennung braucht Farbe.
- Auflösung **600 dpi**, mindestens 300 dpi.
- **Ausschalten:** „Durchscheinen reduzieren“, „Text hervorheben“,
  „Hintergrund entfernen“, automatische Farbkorrektur. Diese Funktionen
  glätten genau die Unterschiede, die das Werkzeug sucht.
- Als JPG mit hoher Qualität oder als PNG/TIFF speichern, nicht als
  durchsuchbares PDF.

### Fotografieren gegen das Licht

- Blatt vor ein helles Fenster oder auf ein Tablet mit weißem Bild legen,
  kein Blitz.
- Von vorn fotografieren, möglichst gerade; Schrägen bis 30 Grad richtet das
  Werkzeug selbst.
- Scharf stellen, das Feld formatfüllend, keine Filter.
- Zusätzlich ein normales Foto ohne Gegenlicht machen.

Ein Foto von der Rückseite ist gespiegelt. Das Werkzeug probiert gespiegelte
Ansichten selbst, wenn die normale Lesung unsicher bleibt.

### Scan und Gegenlicht-Foto zusammen

Am meisten holt das Werkzeug heraus, wenn von derselben Seite **ein Scan und
ein Gegenlicht-Foto** im Input-Ordner liegen. Die Aufnahmen werden
automatisch einander zugeordnet und übereinandergelegt (auch schräg,
verkleinert oder gespiegelt fotografiert). Dann:

- werden deckende Balken, die im Scan gleichmäßig schwarz sind, im Foto
  erneut geprüft und gelesen;
- wird Text unter **hellen Abdeckungen** gesucht (Korrekturband, Tipp-Ex,
  aufgeklebte Papierstreifen): Stellen, an denen das Foto Schrift zeigt, der
  Scan aber keine Tinte;
- wird durchscheinende Schrift der Rückseite erkannt (sie ist im Foto
  gespiegelt) und nicht als Fund gemeldet.

Tipps: Seite im Foto vollständig und möglichst groß aufnehmen, das Licht
gleichmäßig von hinten. Ein Paar wird nur gebildet, wenn mindestens 80 % der
gedruckten Schrift des Scans im Foto wiederzufinden sind.

### Verpixelte und unscharfe Stellen

Screenshots am besten als PNG im Original verwenden, nicht erneut
abfotografiert oder verkleinert. Wenn du vermutest, was dort steht
(Namen, Kontonummern, Aktenzeichen), lege eine Datei `kandidaten.txt` in
den Input-Ordner, eine Vermutung pro Zeile:

```text
# Kandidaten für verpixelte Stellen
Erika Beispiel
Hans Muster
DE12 3456 7890
```

Das Werkzeug rendert jede Vermutung in den installierten Schriften,
verpixelt bzw. verwischt sie genauso und zeigt im Klartext die Reihenfolge
mit der Abweichung. Reine Zahlen in verpixelten Stellen sucht es auch ohne
Kandidaten, Zeichen für Zeichen. Über die Kommandozeile geht auch
`./run_cli.sh --klartext --kandidaten ~/meine-kandidaten.txt`.

### PDFs

Original-PDFs unverändert in den Input-Ordner legen, nicht drucken und neu
scannen. Mehrere Fassungen eines Dokuments (z. B. Entwurf und geschwärzte
Fassung) gemeinsam hineinlegen; der Abgleich passiert automatisch.

## 3. Analyse starten

### Desktop-App

```bash
./start_gui.sh
```

1. „Dateien neu laden“, damit die Dateien aus dem Input-Ordner erscheinen.
2. Analysemodus wählen: **Standard** für den Alltag, **Tiefenanalyse** für
   schwierige Scans.
3. Haken bei **Klartext-Modus** setzen, wenn der freigelegte Text direkt
   angezeigt werden soll.
4. „Komplettanalyse starten“.
5. Ergebnis im Reiter **Klartext** ansehen, Bericht über „Report öffnen“.

### Kommandozeile

```bash
./run_cli.sh --klartext
```

Nützliche Zusätze:

| Option | Wirkung |
| --- | --- |
| `--preset deep` | gründlichere Analyse |
| `--input NAME` | nur Dateien, deren Name `NAME` enthält |
| `--dry-run` | nur anzeigen, welche Seiten analysiert würden |
| `--no-report` | keinen HTML-Bericht schreiben |
| `--klartext-modus an` / `aus` | Klartext-Modus dauerhaft schalten |

### Dashboard im Browser

```bash
./start_server.sh
./open_server_dashboard.sh
```

Das Dashboard läuft unter `http://127.0.0.1:8765`. Klartext liefert der
Server nur an denselben Rechner aus. Für den Zugriff aus dem Netz
`./start_server_lan.sh` mit gesetztem `FORENSIC_API_TOKEN` verwenden.

## 4. Ergebnisse lesen

Der Bericht steht danach in `reports/report.html`. Er enthält keine
freigelegten Texte, nur Befunde und Zahlen; er kann weitergegeben werden.

### PDF-Befunde

- **Text unter Abdeckung:** Ein Balken liegt über Text, der in der Datei noch
  vorhanden ist. Im Klartext-Modus steht der Text darunter.
- **Verpixelt/unscharf:** Textstellen, die verpixelt oder weichgezeichnet
  wurden, mit Blockgröße. Im Klartext stehen die Kandidaten nach
  Abweichung sortiert („gut“ heißt: die verpixelte Darstellung des
  Kandidaten erklärt die Stelle fast vollständig) und das Ergebnis der
  Zahlensuche. Ein Treffer ist ein starker Hinweis, kein Beweis; er hängt
  davon ab, dass die Schrift auf deinem Rechner der Originalschrift ähnelt.
- **Aufnahmen kombinieren:** Scan und Gegenlicht-Foto derselben Seite.
  Gezählt werden Balken, die nur im Gegenlicht lesbar sind, Text unter
  heller Abdeckung (im Scan ist die Abdeckung sichtbar), Text nur im Foto
  (ohne sichtbare Abdeckung im Scan, unbestätigt) und Rückseiten-Schrift.
- **Dokumentübergreifender Abgleich:** Eine andere Fassung zeigt Text, den
  diese Fassung schwärzt. Angegeben wird, ob die Stelle über die Position,
  einen gemeinsamen Versatz (verschobenes Layout) oder den Textverlauf
  gefunden wurde, und ob es ein schwarzer Balken, ein weißer Balken oder eine
  Bild-Schwärzung war.

### Scan-Befunde

| Status | Bedeutung |
| --- | --- |
| Struktur erkannt | Im Balken ist in mindestens einem Farbkanal Schrift zu sehen; OCR-Vorschlag und Ausschnitte im Klartext |
| schwache Struktur | etwas Struktur, aber unsicher; Ausschnitte von Hand prüfen |
| gleichmäßig | im sichtbaren Licht nichts zu sehen |
| zu klein | Balken zu klein für eine Aussage |

Die **Texterkennung** ist ein Vorschlag. „sicher“ bedeutet eine mittlere
Erkennungssicherheit von mindestens 70 %, „unsicher“ 50 bis 70 %. Darunter
wird nichts angezeigt. Ziffern und Eigennamen immer mit den Ausschnitten
vergleichen.

## 5. Klartext und Exporte

Freigelegter Text erscheint nur auf ausdrücklichen Wunsch:

- **Klartext-Modus** (App, Dashboard, `--klartext`): Anzeige direkt beim
  Ergebnis. Der Speicher `reports/klartext/` wird bei jedem Lauf neu
  aufgebaut und beim Ausschalten gelöscht.
- **Exporte** in eine Datei oder ein neues Verzeichnis:

```bash
./run_cli.sh --export-recovered-text ~/funde/pdf-text.txt
./run_cli.sh --export-cross-document-text ~/funde/fassungen.txt
./run_cli.sh --export-scan-redactions ~/funde/scan-balken
```

Der Scan-Export enthält je Balken verstärkte Ausschnitte (je Farbkanal,
CLAHE, gespiegelt) und `texterkennung.txt` mit den OCR-Vorschlägen.
`--export-all-scan-boxes` nimmt auch gleichmäßige Balken auf.

Freigelegter Text ist vertraulich. Nicht in Chats, Tickets oder Bug-Reports
kopieren; für Rückfragen genügen Bericht und Zahlen.

## 6. Eigene Testseite: das Werkzeug prüfen

Mit einer Testseite mit bekanntem Text lässt sich messen, was das Werkzeug an
echten Stiften, Druckern und Scannern leistet.

1. Testseite erzeugen:

   ```bash
   ./forensic_testpage.py --erzeugen ~/testseite
   ```

   Im Verzeichnis liegen `testseite.pdf` und `loesung.json`.

2. `testseite.pdf` in Originalgröße ausdrucken (Laserdrucker oder
   Tintenstrahl; am besten beide ausprobieren).
3. Jedes Feld mit dem Stift abdecken, der darunter steht: Permanentmarker,
   Textmarker oder Filzstift, farbiger Filzstift, Kugelschreiber-Gekritzel,
   Korrekturband, Klebestreifen. Feld 8 bleibt als Kontrolle frei.
4. Trocknen lassen, dann scannen **und** gegen das Licht fotografieren
   (Abschnitt 2). Nur mit beiden Aufnahmen werden die Felder 6 und 7
   (Korrekturband, Klebestreifen) ausgewertet.
5. Nur die Scans und Fotos in den Input-Ordner legen, **nicht**
   `testseite.pdf` oder `loesung.json`.
6. Analyse mit Klartext starten:

   ```bash
   ./run_cli.sh --klartext --no-report
   ```

7. Auswerten:

   ```bash
   ./forensic_testpage.py --auswerten
   ```

   Die Ausgabe nennt je Feld die Ähnlichkeit mit dem bekannten Text,
   „erkannt“ (ab 90 %), „teilweise“ (ab 60 %) oder „nicht erkannt“, und die
   Quelle. Sie enthält keinen Text und kann geteilt werden.
   `--zeigen` gibt zusätzlich den gelesenen Text aus (nur lokal).

Am meisten sagt der Vergleich derselben Seite unter verschiedenen
Bedingungen: Scan gegen Gegenlicht-Foto, 300 gegen 600 dpi, Laser- gegen
Tintenstrahldruck.

## 7. Wenn etwas nicht klappt

| Problem | Abhilfe |
| --- | --- |
| Datei erscheint nicht | Dateiendung prüfen, „Dateien neu laden“ bzw. `./run_cli.sh --dry-run` |
| Scan meldet überall „gleichmäßig“ | Farbscan ohne Bildverbesserung wiederholen; Gegenlicht-Foto versuchen |
| Keine Texterkennung | `./run_doctor.sh` ausführen; Tesseract mit deutschem Sprachpaket (`tesseract-ocr-deu`) muss installiert sein |
| Texterkennung liefert Unsinn | Ausschnitte im Klartext ansehen; Bildschärfe und Auflösung erhöhen |
| Abgleich findet die Fassungen nicht | Beide Fassungen müssen PDFs mit Textebene sein; gescannte Fassungen werden nicht verglichen |
| Analyse zu langsam | `--preset quick` oder `--limit N` |

Ein Diagnosepaket ohne Dokumentinhalte erstellt `./run_support_bundle.sh`.

## 8. Grenzen

- Was im sichtbaren Licht deckend ist, bleibt deckend. Infrarot- oder
  UV-Aufnahmen kann das Werkzeug auswerten, aber nicht ersetzen.
- Sauber geschwärzte PDFs (Text entfernt, Balken eingesetzt) geben nur dann
  etwas preis, wenn eine andere Fassung vorliegt.
- Korrekturband, Tipp-Ex und Papierstreifen lassen sich nur mit einem
  zusätzlichen Gegenlicht-Foto auswerten; ein einzelner Scan zeigt darunter
  nichts.
- Ist die Abdeckung auch im Gegenlicht undurchsichtig (dicke Schichten,
  Alufolie, mehrere Lagen), ist auch dort nichts zu sehen.
- Verpixelte Stellen lassen sich nur mit passender Schrift zurückrechnen;
  grobe Verpixelung (Block größer als etwa eine halbe Zeichenbreite) erlaubt
  nur den Abgleich mit Kandidaten.
- Texterkennung und Ähnlichkeitswerte sind Hinweise, keine Beweise.
