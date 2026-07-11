#!/usr/bin/env python3
"""Run integration tests individually with bounded process cleanup."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TEST_TIMEOUT_SECONDS = 300
TERMINATION_GRACE_SECONDS = 5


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


def main() -> int:
    test_ids = _test_ids()
    timeout = _timeout_seconds()
    failures = 0
    suite_started = time.monotonic()

    print(
        f"INTEGRATION_SUITE tests={len(test_ids)} "
        f"per_test_timeout_seconds={timeout}",
        flush=True,
    )

    for test_id in test_ids:
        started = time.monotonic()
        process = subprocess.Popen(
            [sys.executable, "-m", "unittest", test_id, "--verbose"],
            cwd=PROJECT_ROOT,
            env=os.environ.copy(),
            start_new_session=True,
        )
        timeout_reason = "none"

        try:
            returncode = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timeout_reason = _terminate_process_group(process)
            returncode = 124

        elapsed = time.monotonic() - started
        status = "ok" if returncode == 0 else "failed"
        print(
            f"INTEGRATION_RUNTIME test={test_id} status={status} "
            f"elapsed_seconds={elapsed:.3f} "
            f"timeout_reason={timeout_reason}",
            flush=True,
        )
        failures += returncode != 0

    elapsed = time.monotonic() - suite_started
    print(
        f"INTEGRATION_SUITE_RESULT tests={len(test_ids)} "
        f"failures={failures} elapsed_seconds={elapsed:.3f}",
        flush=True,
    )
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
