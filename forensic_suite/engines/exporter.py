import os
import uuid
from pathlib import Path

import cv2

# FORENSIC OPENCV THREAD LIMIT
from forensic_suite.core.runtime_tuning import (
    configure_opencv as _configure_opencv,
)

_configure_opencv(cv2)
del _configure_opencv

from forensic_suite.config import WORK_DIR
from forensic_suite.utils.files import (
    ensure_dir,
    safe_name,
)


def _bounded_png_level(
    value,
    default,
):
    try:
        level = int(value)
    except (TypeError, ValueError):
        level = int(default)

    return max(0, min(9, level))


def png_compression_for(profile="work"):
    if profile == "archive":
        return _bounded_png_level(
            os.environ.get(
                "FORENSIC_ARCHIVE_PNG_COMPRESSION",
                "6",
            ),
            6,
        )

    return _bounded_png_level(
        os.environ.get(
            "FORENSIC_WORK_PNG_COMPRESSION",
            "1",
        ),
        1,
    )


def atomic_write_image(
    path,
    image,
    *,
    png_compression=None,
    profile="work",
):
    path = Path(path)
    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    temporary = path.with_name(
        f".{path.stem}.{uuid.uuid4().hex}"
        f".tmp{path.suffix}"
    )

    parameters = []

    if path.suffix.lower() == ".png":
        level = (
            png_compression_for(profile)
            if png_compression is None
            else _bounded_png_level(
                png_compression,
                png_compression_for(profile),
            )
        )

        parameters = [
            cv2.IMWRITE_PNG_COMPRESSION,
            level,
        ]

    success = cv2.imwrite(
        str(temporary),
        image,
        parameters,
    )

    if not success:
        temporary.unlink(
            missing_ok=True,
        )
        raise RuntimeError(
            "Bild konnte nicht geschrieben werden: "
            f"{path}"
        )

    os.replace(
        temporary,
        path,
    )


def atomic_write_archive_image(
    path,
    image,
):
    return atomic_write_image(
        path,
        image,
        profile="archive",
    )


def export_filters(
    document_name,
    filters,
):
    document_directory = (
        WORK_DIR
        / safe_name(document_name)
    )

    ensure_dir(document_directory)
    paths = {}

    for name, image in filters.items():
        path = (
            document_directory
            / f"{name}.png"
        )
        atomic_write_image(
            path,
            image,
            profile="work",
        )
        paths[name] = path

    return paths
