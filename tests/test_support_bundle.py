from __future__ import annotations

import hashlib
import tempfile
import unittest
import zipfile
from pathlib import Path

from forensic_suite.core.support_bundle import (
    ALLOWED_MEMBERS,
    create_support_bundle,
    verify_support_bundle,
)


class SupportBundleTests(unittest.TestCase):
    def make_base(self, root: Path) -> Path:
        for name in (
            "input",
            "output",
            "reports",
            "projects",
            "logs",
            "benchmarks",
            "backups",
        ):
            (root / name).mkdir(
                parents=True,
                exist_ok=True,
            )

        return root

    def test_documents_and_raw_logs_are_not_exported(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-support-"
        ) as temporary:
            base = self.make_base(Path(temporary))
            marker = "CANARY_DO_NOT_EXPORT_42"

            (base / "input" / "private.txt").write_text(
                marker,
                encoding="utf-8",
            )
            (base / "logs" / "runtime.log").write_text(
                marker,
                encoding="utf-8",
            )

            result = create_support_bundle(
                base_dir=base,
                project_root=base,
                version="2.9-dev",
                output_dir=base / "bundle",
            )

            with zipfile.ZipFile(
                result.archive,
                "r",
            ) as handle:
                combined = b"\n".join(
                    handle.read(name)
                    for name in handle.namelist()
                )

            self.assertNotIn(
                marker.encode("utf-8"),
                combined,
            )

    def test_archive_contains_only_allowlisted_members(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-support-"
        ) as temporary:
            base = self.make_base(Path(temporary))

            result = create_support_bundle(
                base_dir=base,
                project_root=base,
                version="2.9-dev",
                output_dir=base / "bundle",
            )

            with zipfile.ZipFile(
                result.archive,
                "r",
            ) as handle:
                self.assertEqual(
                    set(handle.namelist()),
                    set(ALLOWED_MEMBERS),
                )

    def test_doctor_path_is_sanitized(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-support-"
        ) as temporary:
            base = self.make_base(Path(temporary))

            result = create_support_bundle(
                base_dir=base,
                project_root=base,
                version="2.9-dev",
                output_dir=base / "bundle",
            )

            with zipfile.ZipFile(
                result.archive,
                "r",
            ) as handle:
                doctor = handle.read(
                    "doctor.json"
                ).decode("utf-8")

            self.assertNotIn(str(base), doctor)
            self.assertIn("<project>", doctor)

    def test_checksum_sidecar_matches_archive(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-support-"
        ) as temporary:
            base = self.make_base(Path(temporary))

            result = create_support_bundle(
                base_dir=base,
                project_root=base,
                version="2.9-dev",
                output_dir=base / "bundle",
            )

            expected = result.checksum.read_text(
                encoding="utf-8"
            ).split()[0]

            actual = hashlib.sha256(
                result.archive.read_bytes()
            ).hexdigest()

            self.assertEqual(expected, actual)

    def test_verifier_rejects_extra_member(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-support-"
        ) as temporary:
            base = self.make_base(Path(temporary))

            result = create_support_bundle(
                base_dir=base,
                project_root=base,
                version="2.9-dev",
                output_dir=base / "bundle",
            )

            with zipfile.ZipFile(
                result.archive,
                "a",
            ) as handle:
                handle.writestr(
                    "unexpected.txt",
                    "not allowed",
                )

            with self.assertRaises(ValueError):
                verify_support_bundle(
                    result.archive
                )


if __name__ == "__main__":
    unittest.main()
