import cv2
# FORENSIC OPENCV THREAD LIMIT
from forensic_suite.core.runtime_tuning import configure_opencv as _configure_opencv
_configure_opencv(cv2)
del _configure_opencv

from forensic_suite.core.analysis_settings import (
    load_analysis_settings,
)
from forensic_suite.engines.filters import (
    dark_mask,
    generate,
)
from forensic_suite.engines.ocr import (
    run as run_ocr,
)


def detect_dark_regions(
    image,
    min_area=500,
):
    grayscale = cv2.cvtColor(
        image,
        cv2.COLOR_BGR2GRAY,
    )

    mask = dark_mask(grayscale)

    contours, _ = cv2.findContours(
        mask,
        cv2.RETR_EXTERNAL,
        cv2.CHAIN_APPROX_SIMPLE,
    )

    regions = []
    height, width = image.shape[:2]

    for index, contour in enumerate(contours):
        x, y, region_width, region_height = (
            cv2.boundingRect(contour)
        )

        area = region_width * region_height

        if area < min_area:
            continue

        padding = 20

        x1 = max(0, x - padding)
        y1 = max(0, y - padding)

        x2 = min(
            width,
            x + region_width + padding,
        )

        y2 = min(
            height,
            y + region_height + padding,
        )

        regions.append(
            {
                "id": int(index),
                "x": int(x1),
                "y": int(y1),
                "w": int(x2 - x1),
                "h": int(y2 - y1),
                "area": int(area),
            }
        )

    regions.sort(
        key=lambda region: region["area"],
        reverse=True,
    )

    return regions


def analyze_document(
    name,
    image,
    governor=None,
    progress=None,
    settings=None,
):
    if settings is None:
        settings = load_analysis_settings()

    filters = generate(
        image,
        filter_names=settings.enabled_filters,
    )

    ocr = run_ocr(
        filters,
        governor=governor,
        progress=progress,
        candidate_names=settings.ocr_filters,
    )

    regions = detect_dark_regions(image)
    best = ocr[0] if ocr else None

    return {
        "name": name,
        "shape": [
            int(value)
            for value in image.shape
        ],
        "filters": filters,
        "ocr": ocr,
        "best": best,
        "regions": regions,
        "analysis_preset": settings.preset,
    }
