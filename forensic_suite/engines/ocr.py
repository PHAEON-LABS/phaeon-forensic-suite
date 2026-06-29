import cv2
# FORENSIC OPENCV THREAD LIMIT
from forensic_suite.core.runtime_tuning import configure_opencv as _configure_opencv
_configure_opencv(cv2)
del _configure_opencv
import pytesseract


DEFAULT_OCR_FILTERS = {
    "03_clahe",
    "11_threshold_inv",
}


def resize_for_ocr(image, max_width):
    height, width = image.shape[:2]

    if width <= max_width:
        return image

    scale = max_width / width

    return cv2.resize(
        image,
        (
            max_width,
            max(1, round(height * scale)),
        ),
        interpolation=cv2.INTER_AREA,
    )


def score(text):
    if not text:
        return 0

    letters = sum(
        character.isalpha()
        for character in text
    )

    digits = sum(
        character.isdigit()
        for character in text
    )

    spaces = sum(
        character.isspace()
        for character in text
    )

    return letters * 2 + digits + spaces


def run(
    filters,
    governor=None,
    progress=None,
    candidate_names=None,
):
    results = []

    candidates = set(
        candidate_names
        if candidate_names is not None
        else DEFAULT_OCR_FILTERS
    )

    max_width = (
        governor.settings.ocr_max_width
        if governor is not None
        else 1200
    )

    timeout = (
        governor.settings.ocr_timeout_seconds
        if governor is not None
        else 10
    )

    for name, image in filters.items():
        if name not in candidates:
            continue

        if governor is not None:
            governor.wait_until_safe(
                progress=progress
            )

        try:
            prepared = resize_for_ocr(
                image,
                max_width=max_width,
            )

            if prepared.ndim == 3:
                prepared = cv2.cvtColor(
                    prepared,
                    cv2.COLOR_BGR2RGB,
                )

            text = pytesseract.image_to_string(
                prepared,
                lang="deu+eng",
                config="--psm 6",
                timeout=timeout,
            ).strip()

        except Exception as exc:
            text = (
                "OCR_FEHLER_ODER_TIMEOUT: "
                f"{exc}"
            )

        results.append(
            {
                "filter": name,
                "psm": 6,
                "score": score(text),
                "text": text,
            }
        )

    results.sort(
        key=lambda result: result["score"],
        reverse=True,
    )

    return results
