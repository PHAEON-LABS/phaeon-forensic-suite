from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import run_integration_tests


class IntegrationRunnerTests(unittest.TestCase):
    def test_child_environment_uses_owned_temporary_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            environment = run_integration_tests._child_environment(root)

        self.assertEqual(environment["TMPDIR"], str(root))

    def test_temporary_cleanup_is_scoped_and_deterministic(self):
        owned = Path(
            tempfile.mkdtemp(
                prefix=run_integration_tests.TEMPORARY_PREFIX,
            )
        )
        (owned / "synthetic-state").write_text(
            "bounded test state",
            encoding="utf-8",
        )

        self.assertEqual(
            run_integration_tests._remove_temporary_root(owned),
            "temporary_cleanup_complete",
        )
        self.assertFalse(owned.exists())
        self.assertEqual(
            run_integration_tests._remove_temporary_root(owned),
            "already_removed",
        )

        with tempfile.TemporaryDirectory() as temporary:
            unowned = Path(temporary)
            self.assertEqual(
                run_integration_tests._remove_temporary_root(unowned),
                "refused_unowned_temporary_root",
            )
            self.assertTrue(unowned.exists())

    def test_stale_cleanup_preserves_active_suite(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            stale = parent / (
                run_integration_tests.TEMPORARY_PREFIX + "stale"
            )
            active = parent / (
                run_integration_tests.TEMPORARY_PREFIX + "active"
            )
            stale.mkdir()
            active.mkdir()
            (stale / run_integration_tests.OWNER_FILE).write_text(
                "2147483647",
                encoding="ascii",
            )
            (active / run_integration_tests.OWNER_FILE).write_text(
                str(run_integration_tests.os.getpid()),
                encoding="ascii",
            )

            removed, active_count, failed = (
                run_integration_tests._cleanup_stale_temporary_roots(
                    parent
                )
            )

            self.assertEqual((removed, active_count, failed), (1, 1, 0))
            self.assertFalse(stale.exists())
            self.assertTrue(active.exists())

    def test_stale_cleanup_gives_new_unowned_root_a_grace_period(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            new_root = parent / (
                run_integration_tests.TEMPORARY_PREFIX + "new"
            )
            new_root.mkdir()

            removed, active_count, failed = (
                run_integration_tests._cleanup_stale_temporary_roots(
                    parent
                )
            )

            self.assertEqual((removed, active_count, failed), (0, 1, 0))
            self.assertTrue(new_root.exists())

    def test_governor_diagnostic_is_bounded_and_path_free(self):
        governor = unittest.mock.Mock()
        governor.current_temperature.return_value = 70.25
        governor.settings.maximum_temperature_c = 76.0

        with patch.object(
            run_integration_tests,
            "HardwareGovernor",
            return_value=governor,
        ), patch("builtins.print") as print_mock:
            run_integration_tests._governor_diagnostic(
                "integration.test_case",
                "before",
            )

        message = print_mock.call_args.args[0]
        self.assertIn("state=safe", message)
        self.assertIn("temperature_c=70.2", message)
        self.assertIn("engage_c=76.0", message)
        self.assertNotIn(str(Path.home()), message)


if __name__ == "__main__":
    unittest.main()
