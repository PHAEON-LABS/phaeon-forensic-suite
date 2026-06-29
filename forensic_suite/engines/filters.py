from forensic_suite.engines.filter_registry import (
    FILTER_SPECS,
    adaptive_threshold,
    adaptive_threshold_inv,
    apply_filter,
    blackhat,
    clahe,
    dark_mask,
    gray,
    highpass,
    laplace,
    normalize_image,
    roi_overlay,
    scharr,
    sobel,
    tophat,
)


def normalize(image):
    return normalize_image(image)


def threshold(image):
    return adaptive_threshold(image)


def threshold_inv(image):
    return adaptive_threshold_inv(image)


def generate(image, filter_names=None):
    names = (
        list(filter_names)
        if filter_names is not None
        else list(FILTER_SPECS.keys())
    )

    results = {}

    for name in names:
        if name not in FILTER_SPECS:
            continue

        results[name] = apply_filter(
            image,
            name,
        )

    return results
