from dataclasses import dataclass
from pathlib import Path

import cv2
# FORENSIC OPENCV THREAD LIMIT
from forensic_suite.core.runtime_tuning import configure_opencv as _configure_opencv
_configure_opencv(cv2)
del _configure_opencv
import numpy as np
from PIL import Image, ImageOps
from pdf2image import convert_from_path, pdfinfo_from_path
from pillow_heif import register_heif_opener

from forensic_suite.config import (
    INPUT_DIR,
    SUPPORTED_IMAGES,
    SUPPORTED_PDFS,
)

register_heif_opener()


@dataclass(frozen=True)
class InputItem:
    name: str
    path: Path
    kind: str
    page: int | None = None

    @property
    def description(self) -> str:
        if self.kind == "pdf":
            return f"PDF – Seite {self.page}"
        return self.path.suffix.upper().lstrip(".") or "Bild"


def pil_to_cv(image: Image.Image):
    image = ImageOps.exif_transpose(image).convert("RGB")
    array = np.array(image)
    return cv2.cvtColor(array, cv2.COLOR_RGB2BGR)


def load_image(path: Path):
    with Image.open(path) as image:
        return pil_to_cv(image)


def scan_inputs():
    """
    Ermittelt Dateien und PDF-Seiten, ohne die großen Bilddaten zu laden.
    """
    INPUT_DIR.mkdir(parents=True, exist_ok=True)
    items = []

    for path in sorted(INPUT_DIR.iterdir()):
        if not path.is_file():
            continue

        extension = path.suffix.lower()

        try:
            if extension in SUPPORTED_IMAGES:
                items.append(
                    InputItem(
                        name=path.stem,
                        path=path,
                        kind="image",
                    )
                )

            elif extension in SUPPORTED_PDFS:
                information = pdfinfo_from_path(str(path))
                page_count = int(information.get("Pages", 0))

                for page in range(1, page_count + 1):
                    items.append(
                        InputItem(
                            name=f"{path.stem}_page_{page}",
                            path=path,
                            kind="pdf",
                            page=page,
                        )
                    )

        except Exception as exc:
            print(f"[FEHLER] Indexierung von {path.name}: {exc}")

    return items


def load_item(item: InputItem, dpi: int = 300):
    """
    Lädt genau ein Bild oder genau eine PDF-Seite.
    """
    if item.kind == "image":
        return load_image(item.path)

    if item.kind == "pdf" and item.page is not None:
        pages = convert_from_path(
            str(item.path),
            dpi=dpi,
            first_page=item.page,
            last_page=item.page,
            thread_count=1,
        )

        if not pages:
            raise RuntimeError(
                f"PDF-Seite {item.page} konnte nicht geladen werden."
            )

        return pil_to_cv(pages[0])

    raise ValueError(f"Unbekannter Eingabetyp: {item.kind}")


def load_inputs(dpi: int = 300):
    """
    Kompatibilitätsfunktion für ältere Module.
    Neue Komponenten sollten scan_inputs() und load_item() verwenden.
    """
    loaded = []

    for item in scan_inputs():
        try:
            loaded.append((item.name, load_item(item, dpi=dpi)))
        except Exception as exc:
            print(f"[FEHLER] Laden von {item.name}: {exc}")

    return loaded
