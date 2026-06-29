from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from forensic_suite.core.storage_management import (
    cleanup_benchmarks,
    storage_summary,
)


class StorageManagementTests(unittest.TestCase):
    def make_runs(self, base: Path, count: int = 4):
        root = base / "benchmarks"
        root.mkdir(parents=True)

        now = time.time()

        for index in range(count):
            run = root / f"run-{index}"
            run.mkdir()
            (run / "data.bin").write_bytes(
                b"x" * (index + 1) * 1024
            )
            timestamp = now - (count - index) * 3600
            run.touch()
            run.chmod(0o755)
            import os
            os.utime(run, (timestamp, timestamp))

    def test_preview_never_deletes(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-storage-test-"
        ) as temporary:
            base = Path(temporary)
            self.make_runs(base)

            result = cleanup_benchmarks(
                base,
                keep_latest=2,
                apply=False,
            )

            remaining = list(
                (base / "benchmarks").iterdir()
            )

            self.assertFalse(result["apply"])
            self.assertEqual(len(result["candidates"]), 2)
            self.assertEqual(len(remaining), 4)

    def test_apply_deletes_only_old_runs(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-storage-test-"
        ) as temporary:
            base = Path(temporary)
            self.make_runs(base)

            result = cleanup_benchmarks(
                base,
                keep_latest=2,
                apply=True,
            )

            remaining = list(
                (base / "benchmarks").iterdir()
            )

            self.assertTrue(result["apply"])
            self.assertEqual(len(result["deleted"]), 2)
            self.assertEqual(len(result["errors"]), 0)
            self.assertEqual(len(remaining), 2)

    def test_storage_summary_is_read_only(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-storage-test-"
        ) as temporary:
            base = Path(temporary)
            input_dir = base / "input"
            input_dir.mkdir()
            (input_dir / "sample.bin").write_bytes(
                b"1234"
            )

            entries = {
                entry.name: entry
                for entry in storage_summary(base)
            }

            self.assertEqual(entries["input"].bytes, 4)
            self.assertEqual(entries["input"].files, 1)
            self.assertTrue(
                (input_dir / "sample.bin").exists()
            )


if __name__ == "__main__":
    unittest.main()
