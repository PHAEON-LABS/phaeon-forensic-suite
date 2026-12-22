from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from statistics import mean


PRESETS = (
    "quick",
    "standard",
    "deep",
    "expert",
)

PROFILES = (
    "auto",
    "eco",
    "balanced",
    "performance",
)


def positive_int(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "Es wird eine ganze Zahl erwartet."
        ) from exc

    if number < 1:
        raise argparse.ArgumentTypeError(
            "Der Wert muss mindestens 1 sein."
        )

    return number


def build_parser():
    parser = argparse.ArgumentParser(
        prog="forensic-suite",
        description=(
            "Lokale Dokumentanalyse mit Filtern, OCR, "
            "Checkpoints und HTML-Report."
        ),
    )

    parser.add_argument(
        "--version",
        action="version",
        version="Forensic Suite 2.25-dev",
    )

    parser.add_argument(
        "--preset",
        choices=PRESETS,
        default=None,
        help=(
            "Analysemodus nur für diesen Lauf. "
            "Die gespeicherte GUI-Einstellung bleibt unverändert."
        ),
    )

    parser.add_argument(
        "--profile",
        choices=PROFILES,
        default=None,
        help="Hardwareprofil für diesen Lauf.",
    )

    parser.add_argument(
        "--input",
        dest="input_selector",
        default=None,
        help=(
            "Filtert nach Dateipfad, Dateiname, Seitenname "
            "oder Item-Schlüssel."
        ),
    )

    parser.add_argument(
        "--limit",
        dest="item_limit",
        type=positive_int,
        default=None,
        help=(
            "Verarbeitet höchstens diese Anzahl Seiten "
            "nach Anwendung des Eingabefilters."
        ),
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Zeigt nur die geplanten Seiten und startet "
            "keine Analyse."
        ),
    )

    parser.add_argument(
        "--benchmark",
        action="store_true",
        help=(
            "Misst Laufzeit, maximale RAM-Nutzung, "
            "CPU-Last und Temperatur."
        ),
    )

    parser.add_argument(
        "--no-report",
        action="store_true",
        help="Erstellt nach der Analyse keinen HTML-Report.",
    )
    parser.add_argument(
        "--kandidaten",
        metavar="DATEI",
        default=None,
        help=(
            "Kandidatenliste (eine Zeile je Kandidat) für verpixelte und "
            "unscharfe Textstellen im Klartext-Modus. Standard: "
            "kandidaten.txt im Input-Ordner."
        ),
    )
    parser.add_argument(
        "--klartext",
        action="store_true",
        help=(
            "Klartext-Modus für diesen Lauf: freigelegter Text und "
            "verstärkte Scan-Ausschnitte werden für Desktop-App, "
            "Dashboard und diese Ausgabe bereitgestellt."
        ),
    )
    parser.add_argument(
        "--klartext-modus",
        choices=("an", "aus"),
        default=None,
        help="Klartext-Modus dauerhaft ein- oder ausschalten.",
    )
    parser.add_argument(
        "--forensic-mode",
        action="store_true",
        help=(
            "Aktiviert tiefere lokale Forensic-Workspace-"
            "Metadaten. Rohinhalte bleiben ohne separaten "
            "Export verborgen."
        ),
    )
    parser.add_argument(
        "--export-recovered-text",
        metavar="PATH",
        default=None,
        help=(
            "Schreibt recoverbaren PDF-Text nur nach ausdrücklicher "
            "Auswahl in diese Datei."
        ),
    )
    parser.add_argument(
        "--export-scan-redactions",
        metavar="DIR",
        default=None,
        help=(
            "Schreibt kontrastverstärkte Ausschnitte der Schwärzungsbalken "
            "aus Scans und Fotos (je Farbkanal, zusätzlich gespiegelt) nur "
            "nach ausdrücklicher Auswahl in ein neues Verzeichnis."
        ),
    )
    parser.add_argument(
        "--export-all-scan-boxes",
        action="store_true",
        help=(
            "Mit --export-scan-redactions auch gleichmäßige Balken "
            "ohne messbare Struktur exportieren."
        ),
    )
    parser.add_argument(
        "--export-cross-document-text",
        metavar="PATH",
        default=None,
        help=(
            "Schreibt Text, den eine andere Fassung unter einem "
            "schwarzen Balken lesbar zeigt, nur nach ausdrücklicher "
            "Auswahl in diese Datei."
        ),
    )
    parser.add_argument(
        "--export-image-recoverability",
        metavar="DIR",
        default=None,
        help=(
            "Exportiert ausgewaehlte Image-Recoverability-Bilder und "
            "eine lokale Vergleichsseite ausdruecklich in dieses neue "
            "Verzeichnis. OCR-Rohtext bleibt verborgen."
        ),
    )
    parser.add_argument(
        "--export-top-image-pipelines",
        metavar="N",
        type=positive_int,
        default=3,
        help="Exportiert hoechstens N Top-Pipelines pro Seite (maximal 8).",
    )
    parser.add_argument(
        "--export-image-regions",
        action="store_true",
        help="Nimmt begrenzte regionale Crops und Overlays in den Export auf.",
    )

    return parser


class ResourceMonitor:
    def __init__(self, interval=0.5):
        self.interval = float(interval)
        self.stop_event = threading.Event()
        self.thread = None
        self.samples = []

    def start(self):
        self.thread = threading.Thread(
            target=self._run,
            name="cli-resource-monitor",
            daemon=True,
        )
        self.thread.start()

    def stop(self):
        self.stop_event.set()

        if self.thread is not None:
            self.thread.join(timeout=3)

    def _temperature(self, psutil_module):
        try:
            values = []

            for entries in (
                psutil_module
                .sensors_temperatures(
                    fahrenheit=False
                )
                .values()
            ):
                for entry in entries:
                    if entry.current is not None:
                        values.append(
                            float(entry.current)
                        )

            return max(values) if values else None
        except Exception:
            return None

    def _run(self):
        try:
            import psutil
        except Exception:
            return

        process = psutil.Process(os.getpid())
        process.cpu_percent(interval=None)
        psutil.cpu_percent(interval=None)

        while not self.stop_event.wait(self.interval):
            try:
                processes = [process]

                try:
                    processes.extend(
                        process.children(
                            recursive=True
                        )
                    )
                except Exception:
                    pass

                rss = 0
                process_cpu = 0.0

                for current in processes:
                    try:
                        rss += (
                            current
                            .memory_info()
                            .rss
                        )
                        process_cpu += (
                            current
                            .cpu_percent(
                                interval=None
                            )
                        )
                    except Exception:
                        continue

                self.samples.append(
                    {
                        "timestamp": time.time(),
                        "rss_bytes": rss,
                        "process_cpu_percent": process_cpu,
                        "system_cpu_percent": (
                            psutil.cpu_percent(
                                interval=None
                            )
                        ),
                        "temperature_c": (
                            self._temperature(
                                psutil
                            )
                        ),
                    }
                )
            except Exception:
                continue

    def summary(self):
        if not self.samples:
            return {
                "samples": 0,
                "peak_rss_bytes": None,
                "average_system_cpu_percent": None,
                "peak_process_cpu_percent": None,
                "maximum_temperature_c": None,
            }

        temperatures = [
            sample["temperature_c"]
            for sample in self.samples
            if sample["temperature_c"] is not None
        ]

        return {
            "samples": len(self.samples),
            "peak_rss_bytes": max(
                sample["rss_bytes"]
                for sample in self.samples
            ),
            "average_system_cpu_percent": round(
                mean(
                    sample[
                        "system_cpu_percent"
                    ]
                    for sample in self.samples
                ),
                2,
            ),
            "peak_process_cpu_percent": round(
                max(
                    sample[
                        "process_cpu_percent"
                    ]
                    for sample in self.samples
                ),
                2,
            ),
            "maximum_temperature_c": (
                round(max(temperatures), 2)
                if temperatures
                else None
            ),
        }


def human_bytes(value):
    if value is None:
        return "nicht gemessen"

    size = float(value)

    for unit in (
        "B",
        "KiB",
        "MiB",
        "GiB",
    ):
        if size < 1024 or unit == "GiB":
            return f"{size:.2f} {unit}"

        size /= 1024

    return f"{size:.2f} GiB"


def print_plan(records, settings, *, forensic_mode=False):
    print(
        f"Analysemodus: {settings.preset} "
        f"({len(settings.enabled_filters)} Filter, "
        f"{len(settings.ocr_filters)} OCR-Varianten)"
    )
    print(
        "Forensic Mode: "
        + (
            "aktiviert (Rohinhalte bleiben exportpflichtig)"
            if forensic_mode
            else "Standard"
        )
    )
    print(
        f"Ausgewählte Seiten: {len(records)}"
    )
    print()

    for index, record in enumerate(
        records,
        start=1,
    ):
        page = record.get("page_number")
        page_text = (
            f", Seite {page}"
            if page is not None
            else ""
        )

        print(
            f"{index:3}. "
            f"{record.get('item_name', 'ohne Namen')}"
            f"{page_text}"
        )
        print(
            f"     {record.get('source_path', '')}"
        )


def save_benchmark(
    *,
    elapsed_seconds,
    monitor_summary,
    result_count,
    args,
):
    base_dir = Path(
        os.environ.get(
            "FORENSIC_BASE_DIR",
            str(
                Path.home()
                / "forensik-redaction-v2"
            ),
        )
    ).expanduser().resolve()

    report_dir = base_dir / "reports"
    report_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    timestamp = datetime.now().strftime(
        "%Y%m%d-%H%M%S"
    )

    path = (
        report_dir
        / f"cli-benchmark-{timestamp}.json"
    )

    payload = {
        "created_at": datetime.now().isoformat(
            timespec="seconds"
        ),
        "elapsed_seconds": round(
            elapsed_seconds,
            3,
        ),
        "result_count": result_count,
        "arguments": {
            "preset": args.preset,
            "profile": args.profile,
            "forensic_mode": bool(args.forensic_mode),
            "input_selector": args.input_selector,
            "item_limit": args.item_limit,
        },
        **monitor_summary,
    }

    path.write_text(
        json.dumps(
            payload,
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    return path, payload


def pdf_document_source_paths(documents):
    paths = []

    for document in documents:
        metadata = getattr(document, "metadata", {})

        if not isinstance(metadata, dict):
            continue

        if metadata.get("source_kind") != "pdf":
            continue

        source_path = metadata.get("source_path")

        if source_path:
            paths.append(Path(str(source_path)))

    return tuple(
        sorted(
            set(paths),
            key=lambda item: str(item),
        )
    )


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if (
        args.export_image_regions
        and not args.export_image_recoverability
    ):
        parser.error(
            "--export-image-regions erfordert "
            "--export-image-recoverability DIR"
        )
    if args.export_all_scan_boxes and not args.export_scan_redactions:
        parser.error(
            "--export-all-scan-boxes erfordert --export-scan-redactions DIR"
        )
    if args.export_top_image_pipelines > 8:
        parser.error(
            "--export-top-image-pipelines darf hoechstens 8 sein."
        )

    from forensic_suite.core.analysis_settings import (
        load_analysis_settings,
    )
    from forensic_suite.core.plaintext_results import (
        plaintext_mode_enabled,
        set_plaintext_mode,
    )

    if args.klartext_modus is not None:
        set_plaintext_mode(args.klartext_modus == "an")
        print(f"Klartext-Modus dauerhaft: {args.klartext_modus}")

    plaintext_active = plaintext_mode_enabled(True if args.klartext else None)

    from forensic_suite.core.pipeline import (
        analyze_all,
        plan_analysis,
    )

    settings = load_analysis_settings(
        preset_override=args.preset
    )

    if args.dry_run:
        records = plan_analysis(
            input_selector=(
                args.input_selector
            ),
            item_limit=args.item_limit,
        )

        print_plan(
            records,
            settings,
            forensic_mode=args.forensic_mode,
        )
        return 0 if records else 2

    monitor = (
        ResourceMonitor()
        if args.benchmark
        else None
    )

    started = time.perf_counter()

    if monitor is not None:
        monitor.start()

    try:
        results = analyze_all(
            progress=print,
            profile=args.profile,
            preset=args.preset,
            input_selector=(
                args.input_selector
            ),
            item_limit=args.item_limit,
            forensic_mode=args.forensic_mode,
            plaintext=plaintext_active,
            candidate_file=args.kandidaten,
        )
    except KeyboardInterrupt:
        print(
            "\nAnalyse durch Benutzer abgebrochen.",
            file=sys.stderr,
        )
        return 130
    finally:
        if monitor is not None:
            monitor.stop()

    elapsed = time.perf_counter() - started

    report = None

    if not args.no_report:
        from forensic_suite.reports.html_report import (
            make_report,
        )

        report = make_report(results)

    print()
    print("FERTIG.")
    print(
        "Ergebnisse:",
        len(results),
    )
    print(
        "Laufzeit:",
        f"{elapsed:.2f} Sekunden",
    )

    documents = tuple(
        getattr(results, "documents", ())
    )
    document_paths = tuple(
        getattr(results, "document_paths", ())
    )

    if documents:
        from forensic_suite.core.result_presentation import (
            format_documents_presentation,
        )

        print()
        print("DOKUMENTAUSWERTUNG")
        print("Dokumente:", len(documents))
        print()
        print(
            format_documents_presentation(
                documents
            )
        )

        for index, document in enumerate(
            documents,
            start=1,
        ):
            print(
                f"{index}. {document.source_name}: "
                f"{document.verdict.label_de}"
            )
            print(
                f"   {document.summary_de}"
            )

            if document.critical_pages:
                pages = ", ".join(
                    str(value)
                    for value in document.critical_pages
                )
                print(
                    f"   Kritische Seiten: {pages}"
                )

            if index <= len(document_paths):
                print(
                    "   Ergebnisdatei:",
                    document_paths[index - 1],
                )

    if plaintext_active:
        from forensic_suite.config import REPORT_DIR
        from forensic_suite.core.plaintext_results import (
            PLAINTEXT_DIR_NAME,
            format_plaintext_document,
            load_all_plaintext,
        )

        print()
        print("KLARTEXT")

        for plaintext_document in load_all_plaintext(REPORT_DIR / PLAINTEXT_DIR_NAME):
            if plaintext_document.get("has_content"):
                print(format_plaintext_document(plaintext_document))

        print(f"Scan-Ausschnitte: {REPORT_DIR / PLAINTEXT_DIR_NAME}")

    cross_document = getattr(results, "cross_document", None)

    if (
        isinstance(cross_document, dict)
        and cross_document.get("analyzed_document_count", 0) >= 2
    ):
        from forensic_suite.core.cross_document import (
            format_cross_document_summary,
        )

        print()
        print(format_cross_document_summary(cross_document))

    from forensic_suite.core.scan_fusion import format_scan_fusion_summary

    fusion_summary = format_scan_fusion_summary(getattr(results, "scan_fusion", None))

    if fusion_summary:
        print()
        print(fusion_summary)

    if args.export_cross_document_text:
        from forensic_suite.core.cross_document import (
            write_cross_document_disclosures,
        )

        cross_export_path = write_cross_document_disclosures(
            pdf_document_source_paths(documents),
            Path(args.export_cross_document_text),
        )
        print(
            "Cross-document-Export:",
            cross_export_path,
        )

    if args.export_recovered_text:
        from forensic_suite.core.pdf_recoverability import (
            write_recovered_pdf_texts,
        )

        export_path = Path(args.export_recovered_text)
        recovered_path = write_recovered_pdf_texts(
            pdf_document_source_paths(documents),
            export_path,
        )
        print(
            "Recovered-text-Export:",
            recovered_path,
        )

    if args.export_scan_redactions:
        from forensic_suite.core.scan_redaction import (
            export_scan_redactions,
        )

        scan_export_path = export_scan_redactions(
            results,
            Path(args.export_scan_redactions),
            include_uniform=args.export_all_scan_boxes,
        )
        print(
            "Scan-Schwärzungs-Export:",
            scan_export_path,
        )

    if args.export_image_recoverability:
        from forensic_suite.core.image_recoverability_export import (
            export_image_recoverability,
        )

        image_export_path = export_image_recoverability(
            results,
            Path(args.export_image_recoverability),
            top_n=args.export_top_image_pipelines,
            include_regions=args.export_image_regions,
        )
        print(
            "Image-Recoverability-Export:",
            image_export_path,
        )

    if report is not None:
        print("Report:", report)

    if monitor is not None:
        benchmark_path, summary = save_benchmark(
            elapsed_seconds=elapsed,
            monitor_summary=(
                monitor.summary()
            ),
            result_count=len(results),
            args=args,
        )

        print()
        print("BENCHMARK")
        print(
            "Maximaler RAM:",
            human_bytes(
                summary.get(
                    "peak_rss_bytes"
                )
            ),
        )
        print(
            "Durchschnittliche System-CPU:",
            summary.get(
                "average_system_cpu_percent"
            ),
            "%",
        )
        print(
            "Maximale Prozess-CPU:",
            summary.get(
                "peak_process_cpu_percent"
            ),
            "%",
        )
        print(
            "Maximale Temperatur:",
            summary.get(
                "maximum_temperature_c"
            ),
            "°C",
        )
        print(
            "Benchmark-Datei:",
            benchmark_path,
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
