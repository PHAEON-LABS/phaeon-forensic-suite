from __future__ import annotations

import re
import threading
from collections import deque
from datetime import datetime, timezone

from forensic_suite.core.analysis_settings import (
    load_analysis_settings,
    set_analysis_preset,
)
from forensic_suite.core.pipeline import (
    AnalysisCancelled,
    analyze_all,
)
from forensic_suite.reports.html_report import (
    make_report,
)
from forensic_suite.server.logging_setup import (
    configure_logging,
)


LOGGER = configure_logging()


def utc_now():
    return datetime.now(
        timezone.utc
    ).isoformat()


class ServerAnalysisState:
    def __init__(self):
        self._lock = threading.RLock()
        self._cancel_event = threading.Event()
        self._thread = None

        self._status = "idle"
        self._profile = None
        self._forensic_mode = False
        self._preset = (
            load_analysis_settings().preset
        )

        self._current = 0
        self._total = 0
        self._message = "Bereit"
        self._error = None
        self._report = None
        self._started_at = None
        self._finished_at = None

        self._messages = deque(
            maxlen=250
        )

    def _add_message(self, message):
        text = str(message)

        with self._lock:
            self._message = text
            self._messages.append(
                {
                    "time": utc_now(),
                    "message": text,
                }
            )

            match = re.search(
                r"\[(\d+)/(\d+)\]",
                text,
            )

            if match:
                self._current = int(
                    match.group(1)
                )

                self._total = int(
                    match.group(2)
                )

        LOGGER.info(text)

    def start(
        self,
        profile="auto",
        preset=None,
        forensic_mode=False,
    ):
        with self._lock:
            if (
                self._thread is not None
                and self._thread.is_alive()
            ):
                raise RuntimeError(
                    "Es läuft bereits eine Serveranalyse."
                )

            if preset:
                set_analysis_preset(preset)

            settings = load_analysis_settings()

            self._preset = settings.preset
            self._profile = profile
            self._forensic_mode = bool(forensic_mode)
            self._status = "starting"
            self._current = 0
            self._total = 0
            self._message = "Analyse wird vorbereitet."
            self._error = None
            self._report = None
            self._started_at = utc_now()
            self._finished_at = None
            self._messages.clear()
            self._cancel_event.clear()

            self._thread = threading.Thread(
                target=self._run,
                name="server-analysis",
                daemon=True,
            )

            self._thread.start()

        return self.status()

    def _run(self):
        with self._lock:
            self._status = "running"

        try:
            results = analyze_all(
                progress=self._add_message,
                should_cancel=(
                    self._cancel_event.is_set
                ),
                profile=self._profile,
                forensic_mode=self._forensic_mode,
            )

            report = make_report(results)

            with self._lock:
                self._status = "completed"
                self._report = str(report)
                self._message = (
                    "Analyse vollständig abgeschlossen."
                )

        except AnalysisCancelled:
            with self._lock:
                self._status = "cancelled"
                self._message = (
                    "Analyse wurde kontrolliert "
                    "abgebrochen."
                )

        except Exception as exc:
            LOGGER.exception(
                "Serveranalyse fehlgeschlagen"
            )

            with self._lock:
                self._status = "failed"
                self._error = str(exc)
                self._message = (
                    f"Analysefehler: {exc}"
                )

        finally:
            with self._lock:
                self._finished_at = utc_now()

    def cancel(self):
        with self._lock:
            if (
                self._thread is None
                or not self._thread.is_alive()
            ):
                return False

            self._cancel_event.set()
            self._status = "cancelling"
            self._message = (
                "Abbruch wurde angefordert."
            )

            return True

    def status(self):
        with self._lock:
            percent = 0

            if self._total:
                percent = round(
                    self._current
                    / self._total
                    * 100
                )

            elif self._status == "completed":
                percent = 100

            return {
                "status": self._status,
                "profile": self._profile,
                "forensic_mode": self._forensic_mode,
                "preset": self._preset,
                "current": self._current,
                "total": self._total,
                "percent": percent,
                "message": self._message,
                "error": self._error,
                "report": self._report,
                "started_at": self._started_at,
                "finished_at": self._finished_at,
                "messages": list(
                    self._messages
                ),
            }


SERVER_STATE = ServerAnalysisState()
