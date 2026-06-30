from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PIL import Image

from forensic_suite.engines import loader


class LoaderTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(
            prefix="forensic-loader-"
        )
        self.input_dir = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def _save_single_tiff(
        self,
        name: str = "single.tiff",
    ) -> Path:
        target = self.input_dir / name
        Image.new(
            "RGB",
            (80, 60),
            (10, 20, 30),
        ).save(
            target,
            "TIFF",
            compression="tiff_deflate",
        )
        return target

    def _save_multipage_tiff(
        self,
        name: str = "multi.tiff",
    ) -> Path:
        target = self.input_dir / name
        first = Image.new(
            "RGB",
            (80, 60),
            (255, 0, 0),
        )
        second = Image.new(
            "RGB",
            (80, 60),
            (0, 255, 0),
        )
        first.save(
            target,
            "TIFF",
            save_all=True,
            append_images=[second],
            compression="tiff_deflate",
        )
        return target

    def test_single_frame_tiff_keeps_legacy_item(self):
        target = self._save_single_tiff()

        with patch.object(
            loader,
            "INPUT_DIR",
            self.input_dir,
        ):
            items = loader.scan_inputs()

        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].name, "single")
        self.assertEqual(items[0].path, target)
        self.assertEqual(items[0].kind, "image")
        self.assertIsNone(items[0].page)

    def test_multipage_tiff_creates_one_item_per_page(self):
        target = self._save_multipage_tiff()

        with patch.object(
            loader,
            "INPUT_DIR",
            self.input_dir,
        ):
            items = loader.scan_inputs()

        self.assertEqual(
            [item.name for item in items],
            [
                "multi_page_1",
                "multi_page_2",
            ],
        )
        self.assertEqual(
            [item.page for item in items],
            [1, 2],
        )
        self.assertTrue(
            all(item.path == target for item in items)
        )
        self.assertTrue(
            all(item.kind == "image" for item in items)
        )

    def test_multipage_tiff_pages_load_independently(self):
        target = self._save_multipage_tiff()

        first = loader.load_item(
            loader.InputItem(
                name="multi_page_1",
                path=target,
                kind="image",
                page=1,
            )
        )
        second = loader.load_item(
            loader.InputItem(
                name="multi_page_2",
                path=target,
                kind="image",
                page=2,
            )
        )

        self.assertEqual(
            tuple(int(value) for value in first[0, 0]),
            (0, 0, 255),
        )
        self.assertEqual(
            tuple(int(value) for value in second[0, 0]),
            (0, 255, 0),
        )

    def test_invalid_tiff_page_is_rejected(self):
        target = self._save_multipage_tiff()

        with self.assertRaises(RuntimeError):
            loader.load_image(
                target,
                page=3,
            )

    def test_multipage_description_contains_page(self):
        item = loader.InputItem(
            name="multi_page_2",
            path=Path("multi.tiff"),
            kind="image",
            page=2,
        )

        self.assertEqual(
            item.description,
            "TIFF – Seite 2",
        )


if __name__ == "__main__":
    unittest.main()
