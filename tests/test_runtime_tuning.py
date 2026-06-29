from __future__ import annotations

import os
import unittest
from unittest.mock import patch

os.environ.setdefault("FORENSIC_STARTUP_HOUSEKEEPING", "0")

from forensic_suite.core.runtime_tuning import (
    recommend_opencv_threads,
)


class RuntimeTuningTests(unittest.TestCase):
    def test_adaptive_threads_for_four_cpu_system(self):
        with patch.dict(
            os.environ,
            {"FORENSIC_OPENCV_THREADS": ""},
            clear=False,
        ):
            self.assertEqual(
                recommend_opencv_threads(
                    1,
                    logical_cpus=4,
                ),
                4,
            )
            self.assertEqual(
                recommend_opencv_threads(
                    2,
                    logical_cpus=4,
                ),
                2,
            )
            self.assertEqual(
                recommend_opencv_threads(
                    4,
                    logical_cpus=4,
                ),
                1,
            )

    def test_explicit_thread_override(self):
        with patch.dict(
            os.environ,
            {"FORENSIC_OPENCV_THREADS": "3"},
            clear=False,
        ):
            self.assertEqual(
                recommend_opencv_threads(
                    8,
                    logical_cpus=4,
                ),
                3,
            )

    def test_invalid_override_is_safely_bounded(self):
        with patch.dict(
            os.environ,
            {"FORENSIC_OPENCV_THREADS": "invalid"},
            clear=False,
        ):
            self.assertEqual(
                recommend_opencv_threads(
                    1,
                    logical_cpus=4,
                ),
                1,
            )


if __name__ == "__main__":
    unittest.main()
