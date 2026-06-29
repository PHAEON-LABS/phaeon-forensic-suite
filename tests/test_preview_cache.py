from __future__ import annotations

import os
import unittest

import numpy as np

os.environ.setdefault("FORENSIC_STARTUP_HOUSEKEEPING", "0")

from forensic_suite.core.preview_cache import ByteLimitedLRU


class PreviewCacheTests(unittest.TestCase):
    def test_item_limit(self):
        cache = ByteLimitedLRU(
            max_items=2,
            max_bytes=20 * 1024 * 1024,
        )

        cache.put("one", np.zeros((100, 100), dtype=np.uint8))
        cache.put("two", np.zeros((100, 100), dtype=np.uint8))
        cache.put("three", np.zeros((100, 100), dtype=np.uint8))

        self.assertEqual(len(cache), 2)
        self.assertNotIn("one", cache)
        self.assertIn("two", cache)
        self.assertIn("three", cache)

    def test_lru_access_refreshes_order(self):
        cache = ByteLimitedLRU(
            max_items=2,
            max_bytes=20 * 1024 * 1024,
        )

        cache.put("one", np.zeros((100, 100), dtype=np.uint8))
        cache.put("two", np.zeros((100, 100), dtype=np.uint8))

        self.assertIsNotNone(cache.get("one"))

        cache.put("three", np.zeros((100, 100), dtype=np.uint8))

        self.assertIn("one", cache)
        self.assertNotIn("two", cache)
        self.assertIn("three", cache)

    def test_byte_limit(self):
        cache = ByteLimitedLRU(
            max_items=10,
            max_bytes=2 * 1024 * 1024,
        )

        image = np.zeros(
            (1024, 1024),
            dtype=np.uint8,
        )

        cache.put("one", image)
        cache.put("two", image)
        cache.put("three", image)

        self.assertLessEqual(
            cache.total_bytes,
            2 * 1024 * 1024,
        )
        self.assertEqual(len(cache), 2)

    def test_clear_releases_accounting(self):
        cache = ByteLimitedLRU(
            max_items=2,
            max_bytes=2 * 1024 * 1024,
        )

        cache.put(
            "one",
            np.zeros((512, 512), dtype=np.uint8),
        )
        cache.clear()

        self.assertEqual(len(cache), 0)
        self.assertEqual(cache.total_bytes, 0)


if __name__ == "__main__":
    unittest.main()
