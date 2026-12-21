from __future__ import annotations

import unittest
from unittest.mock import patch

from tools.repository_guard import (
    GuardResult,
    combine,
    extract_versions,
    is_forbidden_path,
    scan_paths,
    validate_versions,
)


class RepositoryGuardTests(unittest.TestCase):
    def test_sensitive_directories_are_forbidden(self):
        forbidden = (
            "input/document.pdf",
            "output/work/page.png",
            "projects/jobs.sqlite3",
            "releases/v2.9/package.tar.gz",
            ".venv/bin/python",
            "settings.json",
            ".env",
            ".env.nas",
        )

        for path in forbidden:
            with self.subTest(path=path):
                self.assertTrue(is_forbidden_path(path))

    def test_source_paths_are_allowed(self):
        allowed = (
            "forensic_suite/config.py",
            "tests/test_cli_safety.py",
            "tools/repository_guard.py",
            "README.md",
        )

        for path in allowed:
            with self.subTest(path=path):
                self.assertFalse(is_forbidden_path(path))

    def test_project_versions_are_consistent(self):
        versions = extract_versions()

        self.assertEqual(
            set(versions.values()),
            {"2.15-dev"},
        )
        self.assertTrue(validate_versions().ok)

    def test_combine_collects_errors_and_warnings(self):
        result = combine(
            GuardResult(
                errors=("one",),
                warnings=(),
            ),
            GuardResult(
                errors=(),
                warnings=("two",),
            ),
        )

        self.assertEqual(result.errors, ("one",))
        self.assertEqual(result.warnings, ("two",))
        self.assertFalse(result.ok)

    def test_secret_literal_is_detected(self):
        fake = type(
            "FakePath",
            (),
            {
                "exists": lambda self: True,
                "is_file": lambda self: True,
                "stat": lambda self: type(
                    "Stat",
                    (),
                    {"st_size": 40},
                )(),
                "read_text": lambda self, encoding: (
                    'api_key="not-for-a-real-service"'
                ),
            },
        )()

        with patch(
            "tools.repository_guard.PROJECT_ROOT",
            type(
                "FakeRoot",
                (),
                {"__truediv__": lambda self, value: fake},
            )(),
        ):
            result = scan_paths(["example.txt"])

        self.assertFalse(result.ok)
        self.assertEqual(len(result.errors), 1)

    def test_normal_token_code_is_not_a_secret(self):
        fake = type(
            "FakePath",
            (),
            {
                "exists": lambda self: True,
                "is_file": lambda self: True,
                "stat": lambda self: type(
                    "Stat",
                    (),
                    {"st_size": 80},
                )(),
                "read_text": lambda self, encoding: (
                    "token = request.headers.get('X-Token')"
                ),
            },
        )()

        with patch(
            "tools.repository_guard.PROJECT_ROOT",
            type(
                "FakeRoot",
                (),
                {"__truediv__": lambda self, value: fake},
            )(),
        ):
            result = scan_paths(["dashboard.py"])

        self.assertTrue(result.ok)


if __name__ == "__main__":
    unittest.main()
