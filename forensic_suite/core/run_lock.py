from __future__ import annotations

import fcntl
import os
from contextlib import contextmanager

from forensic_suite.config import PROJECT_DIR


RUN_LOCK_FILE = PROJECT_DIR / "analysis.lock"


class AnalysisAlreadyRunning(RuntimeError):
    pass


@contextmanager
def analysis_lock():
    PROJECT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    handle = RUN_LOCK_FILE.open(
        "a+",
        encoding="utf-8",
    )

    try:
        try:
            fcntl.flock(
                handle.fileno(),
                fcntl.LOCK_EX | fcntl.LOCK_NB,
            )

        except BlockingIOError as exc:
            handle.seek(0)
            owner = handle.read().strip()

            message = (
                "Es läuft bereits eine Analyse."
            )

            if owner:
                message += f" Sperrdatei: {owner}"

            raise AnalysisAlreadyRunning(
                message
            ) from exc

        handle.seek(0)
        handle.truncate()

        handle.write(
            f"pid={os.getpid()}\n"
        )

        handle.flush()
        os.fsync(handle.fileno())

        yield

    finally:
        try:
            fcntl.flock(
                handle.fileno(),
                fcntl.LOCK_UN,
            )
        finally:
            handle.close()
