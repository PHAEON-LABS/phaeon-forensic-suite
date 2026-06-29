from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass
from typing import Callable

import psutil

from forensic_suite.config import SETTINGS_FILE


@dataclass(frozen=True)
class ResourceSettings:
    profile: str
    workers: int
    pdf_dpi: int
    analysis_max_dimension: int
    preview_max_dimension: int
    ocr_max_width: int
    ocr_timeout_seconds: int
    minimum_free_ram_mb: int
    maximum_temperature_c: float
    maximum_cpu_percent: float
    process_nice: int
    poll_seconds: float

    def to_dict(self):
        return asdict(self)


class HardwareGovernor:
    def __init__(self, requested_profile: str | None = None):
        self.logical_cpus = max(
            1,
            len(psutil.Process().cpu_affinity())
            if hasattr(psutil.Process(), "cpu_affinity")
            else (psutil.cpu_count(logical=True) or 1),
        )

        memory = psutil.virtual_memory()
        self.total_ram_mb = round(memory.total / 1024 / 1024)

        self.battery = self._read_battery()
        self.user_config = self._read_user_config()

        env_profile = os.getenv("FORENSIC_PROFILE")
        configured_profile = self.user_config.get("profile", "auto")

        wanted = (
            requested_profile
            or env_profile
            or configured_profile
            or "auto"
        ).lower()

        self.settings = self._build_settings(wanted)
        self._apply_process_priority()

    def _read_user_config(self):
        defaults = {
            "profile": "auto",
            "max_temperature_c": None,
            "minimum_free_ram_mb": None,
            "workers": None,
            "pdf_dpi": None,
            "analysis_max_dimension": None,
            "ocr_max_width": None,
            "ocr_timeout_seconds": None,
        }

        try:
            if SETTINGS_FILE.exists():
                loaded = json.loads(
                    SETTINGS_FILE.read_text(encoding="utf-8")
                )

                if isinstance(loaded, dict):
                    defaults.update(loaded)

        except (OSError, json.JSONDecodeError):
            pass

        return defaults

    @staticmethod
    def _read_battery():
        try:
            return psutil.sensors_battery()
        except (AttributeError, OSError):
            return None

    def _automatic_profile(self):
        running_on_battery = (
            self.battery is not None
            and not self.battery.power_plugged
        )

        if running_on_battery:
            return "eco"

        if self.logical_cpus <= 4 or self.total_ram_mb < 8192:
            return "eco"

        if self.logical_cpus <= 8 or self.total_ram_mb < 16384:
            return "balanced"

        return "performance"

    def _build_settings(self, profile):
        if profile not in {
            "auto",
            "eco",
            "balanced",
            "performance",
        }:
            profile = "auto"

        if profile == "auto":
            profile = self._automatic_profile()

        cpu = self.logical_cpus
        ram = self.total_ram_mb

        if profile == "eco":
            defaults = ResourceSettings(
                profile="eco",
                workers=1,
                pdf_dpi=190,
                analysis_max_dimension=2000,
                preview_max_dimension=1500,
                ocr_max_width=1000,
                ocr_timeout_seconds=10,
                minimum_free_ram_mb=max(700, round(ram * 0.15)),
                maximum_temperature_c=76.0,
                maximum_cpu_percent=75.0,
                process_nice=10,
                poll_seconds=2.0,
            )

        elif profile == "performance":
            defaults = ResourceSettings(
                profile="performance",
                workers=max(1, min(4, cpu - 1)),
                pdf_dpi=300,
                analysis_max_dimension=4000,
                preview_max_dimension=2200,
                ocr_max_width=1800,
                ocr_timeout_seconds=30,
                minimum_free_ram_mb=max(1200, round(ram * 0.08)),
                maximum_temperature_c=88.0,
                maximum_cpu_percent=97.0,
                process_nice=0,
                poll_seconds=1.0,
            )

        else:
            defaults = ResourceSettings(
                profile="balanced",
                workers=max(1, min(2, cpu - 1)),
                pdf_dpi=240,
                analysis_max_dimension=2800,
                preview_max_dimension=1800,
                ocr_max_width=1400,
                ocr_timeout_seconds=18,
                minimum_free_ram_mb=max(900, round(ram * 0.10)),
                maximum_temperature_c=82.0,
                maximum_cpu_percent=90.0,
                process_nice=5,
                poll_seconds=1.5,
            )

        overrides = self.user_config

        return ResourceSettings(
            profile=defaults.profile,
            workers=max(
                1,
                int(overrides["workers"])
                if overrides.get("workers") is not None
                else defaults.workers,
            ),
            pdf_dpi=max(
                100,
                int(overrides["pdf_dpi"])
                if overrides.get("pdf_dpi") is not None
                else defaults.pdf_dpi,
            ),
            analysis_max_dimension=max(
                1000,
                int(overrides["analysis_max_dimension"])
                if overrides.get("analysis_max_dimension") is not None
                else defaults.analysis_max_dimension,
            ),
            preview_max_dimension=defaults.preview_max_dimension,
            ocr_max_width=max(
                800,
                int(overrides["ocr_max_width"])
                if overrides.get("ocr_max_width") is not None
                else defaults.ocr_max_width,
            ),
            ocr_timeout_seconds=max(
                5,
                int(overrides["ocr_timeout_seconds"])
                if overrides.get("ocr_timeout_seconds") is not None
                else defaults.ocr_timeout_seconds,
            ),
            minimum_free_ram_mb=max(
                400,
                int(overrides["minimum_free_ram_mb"])
                if overrides.get("minimum_free_ram_mb") is not None
                else defaults.minimum_free_ram_mb,
            ),
            maximum_temperature_c=float(
                overrides["max_temperature_c"]
                if overrides.get("max_temperature_c") is not None
                else defaults.maximum_temperature_c
            ),
            maximum_cpu_percent=defaults.maximum_cpu_percent,
            process_nice=defaults.process_nice,
            poll_seconds=defaults.poll_seconds,
        )

    def _apply_process_priority(self):
        try:
            process = psutil.Process()
            process.nice(self.settings.process_nice)
        except (psutil.Error, PermissionError, OSError):
            pass

    @staticmethod
    def current_temperature():
        try:
            sensors = psutil.sensors_temperatures()
        except (AttributeError, OSError):
            return None

        values = []

        for entries in sensors.values():
            for entry in entries:
                if entry.current is not None:
                    values.append(float(entry.current))

        return max(values) if values else None

    def snapshot(self):
        memory = psutil.virtual_memory()
        temperature = self.current_temperature()

        battery_percent = None
        power_plugged = None

        if self.battery is not None:
            battery_percent = self.battery.percent
            power_plugged = self.battery.power_plugged

        return {
            "cpu_percent": psutil.cpu_percent(interval=0.15),
            "available_ram_mb": round(
                memory.available / 1024 / 1024
            ),
            "temperature_c": temperature,
            "battery_percent": battery_percent,
            "power_plugged": power_plugged,
        }

    def wait_until_safe(
        self,
        progress: Callable[[str], None] | None = None,
        should_cancel: Callable[[], bool] | None = None,
    ):
        last_message = 0.0

        while True:
            if should_cancel and should_cancel():
                return False

            snapshot = self.snapshot()
            reasons = []

            if (
                snapshot["available_ram_mb"]
                < self.settings.minimum_free_ram_mb
            ):
                reasons.append(
                    "zu wenig freier RAM "
                    f"({snapshot['available_ram_mb']} MB)"
                )

            temperature = snapshot["temperature_c"]

            if (
                temperature is not None
                and temperature
                >= self.settings.maximum_temperature_c
            ):
                reasons.append(
                    f"Temperatur {temperature:.1f} °C"
                )

            if not reasons:
                if (
                    snapshot["cpu_percent"]
                    > self.settings.maximum_cpu_percent
                ):
                    time.sleep(0.5)

                return True

            now = time.monotonic()

            if progress and now - last_message >= 5:
                progress(
                    "Ressourcenpause: "
                    + ", ".join(reasons)
                    + "."
                )
                last_message = now

            time.sleep(self.settings.poll_seconds)

    def describe(self):
        battery = "nicht erkannt"

        if self.battery is not None:
            mode = (
                "Netzbetrieb"
                if self.battery.power_plugged
                else "Akkubetrieb"
            )
            battery = f"{mode}, {self.battery.percent:.0f} %"

        return (
            f"Profil={self.settings.profile}, "
            f"CPU={self.logical_cpus} Threads, "
            f"RAM={self.total_ram_mb} MB, "
            f"Worker={self.settings.workers}, "
            f"PDF={self.settings.pdf_dpi} DPI, "
            f"Analysegrenze="
            f"{self.settings.analysis_max_dimension}px, "
            f"Akku={battery}"
        )
