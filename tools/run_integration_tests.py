#!/usr/bin/env python3
"""Run integration tests individually with bounded process cleanup."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from forensic_suite.core.resources import HardwareGovernor


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TEST_TIMEOUT_SECONDS = 300
TERMINATION_GRACE_SECONDS = 5
TEMPORARY_PREFIX = "forensic-integration-suite-"
OWNER_FILE = ".owner-pid"
UNOWNED_GRACE_SECONDS = 60


class IntegrationInterrupted(Exception):
    def __init__(self, signal_number: int):
        super().__init__(signal_number)
        self.signal_number = signal_number


def _test_ids() -> list[str]:
    suite = unittest.defaultTestLoader.discover(
        str(PROJECT_ROOT / "integration_tests"),
        pattern="test_*.py",
        top_level_dir=str(PROJECT_ROOT),
    )

    def flatten(value: unittest.TestSuite):
        for item in value:
            if isinstance(item, unittest.TestSuite):
                yield from flatten(item)
            else:
                yield item.id()

    return sorted(flatten(suite))


def _timeout_seconds() -> int:
    raw = os.environ.get("FORENSIC_INTEGRATION_TEST_TIMEOUT", "")
    try:
        value = int(raw) if raw else DEFAULT_TEST_TIMEOUT_SECONDS
    except ValueError:
        value = DEFAULT_TEST_TIMEOUT_SECONDS
    return max(30, min(value, 3600))


def _terminate_process_group(process: subprocess.Popen) -> str:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return "test_process_exited_at_timeout"

    try:
        process.wait(timeout=TERMINATION_GRACE_SECONDS)
        return "per_test_timeout_terminated"
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
        return "per_test_timeout_killed_after_grace"


def _governor_diagnostic(test_id: str, phase: str) -> None:
    governor = HardwareGovernor("eco")
    temperature = governor.current_temperature()
    threshold = governor.settings.maximum_temperature_c
    state = (
        "unavailable"
        if temperature is None
        else "engaged"
        if temperature >= threshold
        else "safe"
    )
    temperature_value = (
        "unavailable"
        if temperature is None
        else f"{temperature:.1f}"
    )
    print(
        f"INTEGRATION_GOVERNOR test={test_id} phase={phase} "
        f"state={state} temperature_c={temperature_value} "
        f"engage_c={threshold:.1f} release_below_c={threshold:.1f}",
        flush=True,
    )


def _child_environment(temporary_root: Path) -> dict[str, str]:
    environment = os.environ.copy()
    environment["TMPDIR"] = str(temporary_root)
    return environment


def _process_exists(process_id: int) -> bool:
    try:
        os.kill(process_id, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _remove_temporary_root(temporary_root: Path) -> str:
    if not temporary_root.name.startswith(TEMPORARY_PREFIX):
        return "refused_unowned_temporary_root"

    try:
        shutil.rmtree(temporary_root)
    except FileNotFoundError:
        return "already_removed"
    except OSError:
        return "temporary_cleanup_failed"
    return "temporary_cleanup_complete"


def _cleanup_stale_temporary_roots(parent: Path) -> tuple[int, int, int]:
    removed = 0
    active = 0
    failed = 0

    for temporary_root in sorted(parent.glob(f"{TEMPORARY_PREFIX}*")):
        owner_file = temporary_root / OWNER_FILE
        try:
            process_id = int(owner_file.read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            process_id = -1

        if process_id < 1:
            try:
                age_seconds = time.time() - temporary_root.stat().st_mtime
            except OSError:
                failed += 1
                continue
            if age_seconds < UNOWNED_GRACE_SECONDS:
                active += 1
                continue

        if process_id > 0 and _process_exists(process_id):
            active += 1
            continue

        result = _remove_temporary_root(temporary_root)
        if result in {"temporary_cleanup_complete", "already_removed"}:
            removed += 1
        else:
            failed += 1

    return removed, active, failed


def _raise_interrupted(signal_number, _frame) -> None:
    raise IntegrationInterrupted(signal_number)


def main() -> int:
    test_ids = _test_ids()
    timeout = _timeout_seconds()
    failures = 0
    suite_started = time.monotonic()
    temporary_parent = Path(tempfile.gettempdir())
    stale_removed, active_suites, stale_failed = (
        _cleanup_stale_temporary_roots(temporary_parent)
    )
    print(
        f"INTEGRATION_STALE_CLEANUP removed={stale_removed} "
        f"active_suites={active_suites} failed={stale_failed}",
        flush=True,
    )
    temporary_root = Path(tempfile.mkdtemp(prefix=TEMPORARY_PREFIX))
    (temporary_root / OWNER_FILE).write_text(
        str(os.getpid()),
        encoding="ascii",
    )
    active_process: subprocess.Popen | None = None
    active_test = "none"
    previous_handlers = {
        signal_number: signal.getsignal(signal_number)
        for signal_number in (signal.SIGINT, signal.SIGTERM)
    }

    for signal_number in previous_handlers:
        signal.signal(signal_number, _raise_interrupted)

    print(
        f"INTEGRATION_SUITE tests={len(test_ids)} "
        f"per_test_timeout_seconds={timeout}",
        flush=True,
    )

    try:
        for test_id in test_ids:
            active_test = test_id
            started = time.monotonic()
            _governor_diagnostic(test_id, "before")
            active_process = subprocess.Popen(
                [sys.executable, "-m", "unittest", test_id, "--verbose"],
                cwd=PROJECT_ROOT,
                env=_child_environment(temporary_root),
                start_new_session=True,
            )
            timeout_reason = "none"

            try:
                returncode = active_process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timeout_reason = _terminate_process_group(active_process)
                returncode = 124

            active_process = None
            elapsed = time.monotonic() - started
            status = "ok" if returncode == 0 else "failed"
            print(
                f"INTEGRATION_RUNTIME test={test_id} status={status} "
                f"elapsed_seconds={elapsed:.3f} "
                f"timeout_reason={timeout_reason} active_children=0",
                flush=True,
            )
            _governor_diagnostic(test_id, "after")
            failures += returncode != 0

        elapsed = time.monotonic() - suite_started
        print(
            f"INTEGRATION_SUITE_RESULT tests={len(test_ids)} "
            f"failures={failures} elapsed_seconds={elapsed:.3f}",
            flush=True,
        )
        return 1 if failures else 0
    except IntegrationInterrupted as interrupted:
        child_cleanup = "no_active_child"
        if active_process is not None and active_process.poll() is None:
            child_cleanup = _terminate_process_group(active_process)
        print(
            f"INTEGRATION_INTERRUPTED test={active_test} "
            f"signal={interrupted.signal_number} "
            f"child_cleanup={child_cleanup}",
            flush=True,
        )
        return 128 + interrupted.signal_number
    finally:
        if active_process is not None and active_process.poll() is None:
            _terminate_process_group(active_process)
        cleanup_result = _remove_temporary_root(temporary_root)
        print(
            f"INTEGRATION_CLEANUP result={cleanup_result} "
            "active_children=0",
            flush=True,
        )
        for signal_number, handler in previous_handlers.items():
            signal.signal(signal_number, handler)


if __name__ == "__main__":
    raise SystemExit(main())
