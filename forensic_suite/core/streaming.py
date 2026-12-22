from __future__ import annotations

import cv2
# FORENSIC OPENCV THREAD LIMIT
from forensic_suite.core.runtime_tuning import configure_opencv as _configure_opencv
_configure_opencv(cv2)
del _configure_opencv

from forensic_suite.config import WORK_DIR
from forensic_suite.core.analysis_settings import (
    load_analysis_settings,
)
from forensic_suite.core.analyzer import (
    detect_dark_regions,
)
from forensic_suite.engines.image_forensics import (
    analyze_image_forensics,
)
from forensic_suite.engines.image_recoverability import (
    analyze_image_recoverability,
    image_recoverability_not_attempted,
)
from forensic_suite.core.obscured_text import analyze_obscured_text
from forensic_suite.engines.scan_redaction import (
    analyze_scan_redactions,
)
from forensic_suite.engines.image_manipulation import (
    analyze_image_manipulation,
)
from forensic_suite.engines.exporter import (
    atomic_write_image,
)
from forensic_suite.engines.filter_registry import (
    apply_filter,
)
from forensic_suite.engines.loader import load_item
from forensic_suite.engines.ocr import (
    run as run_ocr,
)
from forensic_suite.utils.files import (
    ensure_dir,
    safe_name,
)


def resize_for_analysis(
    image,
    maximum_dimension,
):
    height, width = image.shape[:2]
    largest = max(height, width)

    if largest <= maximum_dimension:
        return image

    scale = maximum_dimension / largest

    return cv2.resize(
        image,
        (
            max(1, round(width * scale)),
            max(1, round(height * scale)),
        ),
        interpolation=cv2.INTER_AREA,
    )


def process_item_streaming(
    record,
    governor,
    progress=None,
    settings=None,
):
    item = record["item"]

    if settings is None:
        settings = load_analysis_settings()

    governor.wait_until_safe(
        progress=progress
    )

    image = load_item(
        item,
        dpi=governor.settings.pdf_dpi,
    )

    image = resize_for_analysis(
        image,
        governor.settings.analysis_max_dimension,
    )

    document_directory = (
        WORK_DIR / safe_name(item.name)
    )

    ensure_dir(document_directory)

    filter_names = []
    filter_paths = {}
    ocr_images = {}

    total_filters = len(
        settings.enabled_filters
    )

    for position, filter_name in enumerate(
        settings.enabled_filters,
        start=1,
    ):
        governor.wait_until_safe(
            progress=progress
        )

        try:
            result = apply_filter(
                image,
                filter_name,
            )

            path = (
                document_directory
                / f"{filter_name}.png"
            )

            atomic_write_image(
                path,
                result,
            )

            filter_names.append(filter_name)
            filter_paths[filter_name] = str(path)

            if filter_name in settings.ocr_filters:
                ocr_images[filter_name] = result

            else:
                del result

        except Exception as exc:
            if progress:
                progress(
                    f"Filterfehler {item.name} / "
                    f"{filter_name}: {exc}"
                )

        if (
            progress
            and total_filters >= 20
            and position % 10 == 0
        ):
            progress(
                f"{item.name}: "
                f"{position}/{total_filters} "
                "Filter abgeschlossen."
            )

    ocr = run_ocr(
        ocr_images,
        governor=governor,
        progress=progress,
        candidate_names=settings.ocr_filters,
    )

    regions = detect_dark_regions(image)
    image_forensics = analyze_image_forensics(
        image,
        source_path=item.path if item.kind == "image" else None,
    )
    image_manipulation = analyze_image_manipulation(
        image,
        source_path=item.path if item.kind == "image" else None,
    )
    scan_redaction = analyze_scan_redactions(image)
    obscured_text = analyze_obscured_text(image)
    if settings.preset == "quick":
        image_recoverability = image_recoverability_not_attempted(
            image, reason="Quick preset skips recoverability competition to keep runtime bounded."
        )
    else:
        image_recoverability = analyze_image_recoverability(
            image, governor=governor, progress=progress, preset=settings.preset,
        )
    best = ocr[0] if ocr else None

    shape = [
        int(value)
        for value in image.shape
    ]

    del image
    ocr_images.clear()

    return {
        "name": item.name,
        "shape": shape,
        "filters": filter_names,
        "paths": filter_paths,
        "ocr": ocr,
        "best": best,
        "regions": regions,
        "image_forensics": image_forensics,
        "image_recoverability": image_recoverability,
        "image_manipulation": image_manipulation,
        "scan_redaction": scan_redaction,
        "obscured_text": obscured_text,
        "analysis_preset": settings.preset,
    }
