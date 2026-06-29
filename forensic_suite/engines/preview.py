import cv2
# FORENSIC OPENCV THREAD LIMIT
from forensic_suite.core.runtime_tuning import configure_opencv as _configure_opencv
_configure_opencv(cv2)
del _configure_opencv

from forensic_suite.engines.filter_registry import (
    apply_filter,
)


def resize_for_preview(
    image,
    max_dimension=1800,
):
    height, width = image.shape[:2]
    largest = max(height, width)

    if largest <= max_dimension:
        return image

    scale = max_dimension / largest

    return cv2.resize(
        image,
        (
            max(1, round(width * scale)),
            max(1, round(height * scale)),
        ),
        interpolation=cv2.INTER_AREA,
    )


def apply_preview_filter(
    image,
    filter_name,
    max_dimension=1800,
):
    resized = resize_for_preview(
        image,
        max_dimension=max_dimension,
    )

    return apply_filter(
        resized,
        filter_name,
    )
