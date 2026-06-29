from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable

import cv2
# FORENSIC OPENCV THREAD LIMIT
from forensic_suite.core.runtime_tuning import configure_opencv as _configure_opencv
_configure_opencv(cv2)
del _configure_opencv
import numpy as np

try:
    from skimage.filters import (
        threshold_niblack,
        threshold_sauvola,
    )
except ImportError:
    threshold_niblack = None
    threshold_sauvola = None


FilterFunction = Callable[[np.ndarray], np.ndarray]


@dataclass(frozen=True)
class FilterSpec:
    name: str
    label: str
    group: str
    cost: int
    description: str
    function: FilterFunction


FILTER_SPECS: OrderedDict[str, FilterSpec] = OrderedDict()


def register(
    name,
    label,
    group,
    cost,
    description,
    function,
):
    FILTER_SPECS[name] = FilterSpec(
        name=name,
        label=label,
        group=group,
        cost=cost,
        description=description,
        function=function,
    )


def normalize_image(image):
    array = np.asarray(image)

    if array.dtype == np.uint8:
        return np.ascontiguousarray(array)

    finite = np.nan_to_num(
        array.astype(np.float32),
        nan=0.0,
        posinf=255.0,
        neginf=0.0,
    )

    normalized = cv2.normalize(
        finite,
        None,
        0,
        255,
        cv2.NORM_MINMAX,
    )

    return np.ascontiguousarray(
        normalized.astype(np.uint8)
    )


def gray(image):
    if image.ndim == 2:
        return normalize_image(image)

    return cv2.cvtColor(
        image,
        cv2.COLOR_BGR2GRAY,
    )


def clahe(image, clip=2.5, grid=8):
    grayscale = gray(image)

    engine = cv2.createCLAHE(
        clipLimit=float(clip),
        tileGridSize=(int(grid), int(grid)),
    )

    return engine.apply(grayscale)


def highpass(image):
    grayscale = gray(image)

    blurred = cv2.GaussianBlur(
        grayscale,
        (0, 0),
        9,
    )

    return normalize_image(
        cv2.addWeighted(
            grayscale,
            1.8,
            blurred,
            -0.8,
            0,
        )
    )


def laplace(image):
    result = cv2.Laplacian(
        gray(image),
        cv2.CV_64F,
    )

    return normalize_image(np.abs(result))


def sobel(image):
    grayscale = gray(image)

    x = cv2.Sobel(
        grayscale,
        cv2.CV_64F,
        1,
        0,
        ksize=3,
    )

    y = cv2.Sobel(
        grayscale,
        cv2.CV_64F,
        0,
        1,
        ksize=3,
    )

    return normalize_image(
        cv2.magnitude(x, y)
    )


def scharr(image):
    grayscale = gray(image)

    x = cv2.Scharr(
        grayscale,
        cv2.CV_64F,
        1,
        0,
    )

    y = cv2.Scharr(
        grayscale,
        cv2.CV_64F,
        0,
        1,
    )

    return normalize_image(
        cv2.magnitude(x, y)
    )


def adaptive_threshold(image):
    grayscale = gray(image)

    return cv2.adaptiveThreshold(
        grayscale,
        255,
        cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
        cv2.THRESH_BINARY,
        31,
        5,
    )


def adaptive_threshold_inv(image):
    grayscale = gray(image)

    return cv2.adaptiveThreshold(
        grayscale,
        255,
        cv2.ADAPTIVE_THRESH_MEAN_C,
        cv2.THRESH_BINARY_INV,
        31,
        8,
    )


def blackhat(image, width=25, height=25):
    kernel = cv2.getStructuringElement(
        cv2.MORPH_RECT,
        (int(width), int(height)),
    )

    return cv2.morphologyEx(
        gray(image),
        cv2.MORPH_BLACKHAT,
        kernel,
    )


def tophat(image, width=25, height=25):
    kernel = cv2.getStructuringElement(
        cv2.MORPH_RECT,
        (int(width), int(height)),
    )

    return cv2.morphologyEx(
        gray(image),
        cv2.MORPH_TOPHAT,
        kernel,
    )


def dark_mask(image, threshold_value=85):
    grayscale = gray(image)

    mask = cv2.inRange(
        grayscale,
        0,
        int(threshold_value),
    )

    kernel = np.ones(
        (7, 7),
        dtype=np.uint8,
    )

    return cv2.morphologyEx(
        mask,
        cv2.MORPH_CLOSE,
        kernel,
    )


def roi_overlay(image, mask=None):
    if image.ndim == 2:
        output = cv2.cvtColor(
            image,
            cv2.COLOR_GRAY2BGR,
        )
    else:
        output = image.copy()

    if mask is None:
        mask = dark_mask(image)

    contours, _ = cv2.findContours(
        mask,
        cv2.RETR_EXTERNAL,
        cv2.CHAIN_APPROX_SIMPLE,
    )

    cv2.drawContours(
        output,
        contours,
        -1,
        (0, 255, 255),
        3,
    )

    return output


def channel(image, index):
    if image.ndim == 2:
        return image

    return cv2.split(image)[index]


def channel_difference(image, first, second):
    channels = cv2.split(image)

    return normalize_image(
        cv2.absdiff(
            channels[first],
            channels[second],
        )
    )


def equalize(image):
    return cv2.equalizeHist(gray(image))


def contrast_stretch(image):
    grayscale = gray(image)

    low, high = np.percentile(
        grayscale,
        (1.0, 99.0),
    )

    if high <= low:
        return grayscale.copy()

    stretched = (
        grayscale.astype(np.float32) - low
    ) * (255.0 / (high - low))

    return np.clip(
        stretched,
        0,
        255,
    ).astype(np.uint8)


def gamma_correct(image, gamma):
    inverse = 1.0 / float(gamma)

    table = np.array(
        [
            ((value / 255.0) ** inverse) * 255
            for value in range(256)
        ],
        dtype=np.uint8,
    )

    return cv2.LUT(
        gray(image),
        table,
    )


def unsharp(image):
    grayscale = gray(image)

    blurred = cv2.GaussianBlur(
        grayscale,
        (0, 0),
        2.0,
    )

    return cv2.addWeighted(
        grayscale,
        1.7,
        blurred,
        -0.7,
        0,
    )


def median_denoise(image):
    return cv2.medianBlur(
        gray(image),
        5,
    )


def bilateral_denoise(image):
    return cv2.bilateralFilter(
        gray(image),
        9,
        65,
        65,
    )


def nlm_denoise(image):
    return cv2.fastNlMeansDenoising(
        gray(image),
        None,
        12,
        7,
        21,
    )


def otsu(image):
    _, result = cv2.threshold(
        gray(image),
        0,
        255,
        cv2.THRESH_BINARY + cv2.THRESH_OTSU,
    )

    return result


def triangle(image):
    _, result = cv2.threshold(
        gray(image),
        0,
        255,
        cv2.THRESH_BINARY + cv2.THRESH_TRIANGLE,
    )

    return result


def sauvola(image):
    grayscale = gray(image)

    if threshold_sauvola is None:
        return adaptive_threshold(grayscale)

    threshold = threshold_sauvola(
        grayscale,
        window_size=25,
        k=0.2,
    )

    return (
        grayscale > threshold
    ).astype(np.uint8) * 255


def niblack(image):
    grayscale = gray(image)

    if threshold_niblack is None:
        return adaptive_threshold(grayscale)

    threshold = threshold_niblack(
        grayscale,
        window_size=25,
        k=0.2,
    )

    return (
        grayscale > threshold
    ).astype(np.uint8) * 255


def morphology(image, operation, size=3):
    kernel = cv2.getStructuringElement(
        cv2.MORPH_RECT,
        (int(size), int(size)),
    )

    return cv2.morphologyEx(
        gray(image),
        operation,
        kernel,
    )


def safe_odd_kernel(image, requested):
    height, width = image.shape[:2]

    maximum = max(
        3,
        min(height, width) - 1,
    )

    value = min(
        int(requested),
        maximum,
    )

    if value % 2 == 0:
        value -= 1

    return max(3, value)


def background_normalized(image):
    grayscale = gray(image)

    kernel = safe_odd_kernel(
        grayscale,
        51,
    )

    background = cv2.medianBlur(
        grayscale,
        kernel,
    )

    background = np.maximum(
        background,
        1,
    )

    return cv2.divide(
        grayscale,
        background,
        scale=255,
    )


def shading_corrected(image):
    grayscale = gray(image)

    background = cv2.GaussianBlur(
        grayscale,
        (0, 0),
        35,
    )

    background = np.maximum(
        background,
        1,
    )

    return cv2.divide(
        grayscale,
        background,
        scale=255,
    )


def local_variance(image):
    grayscale = gray(image).astype(np.float32)

    mean = cv2.boxFilter(
        grayscale,
        cv2.CV_32F,
        (15, 15),
    )

    squared_mean = cv2.boxFilter(
        grayscale * grayscale,
        cv2.CV_32F,
        (15, 15),
    )

    variance = np.maximum(
        squared_mean - mean * mean,
        0,
    )

    return normalize_image(variance)


def local_standard_deviation(image):
    grayscale = gray(image).astype(np.float32)

    mean = cv2.blur(
        grayscale,
        (21, 21),
    )

    mean_squared = cv2.blur(
        grayscale * grayscale,
        (21, 21),
    )

    variance = np.maximum(
        mean_squared - mean * mean,
        0,
    )

    return normalize_image(
        np.sqrt(variance)
    )


def difference_of_gaussians(image):
    grayscale = gray(image)

    small = cv2.GaussianBlur(
        grayscale,
        (0, 0),
        1.0,
    )

    large = cv2.GaussianBlur(
        grayscale,
        (0, 0),
        4.0,
    )

    return normalize_image(
        cv2.subtract(small, large)
    )


def fft_spectrum(image):
    grayscale = gray(image).astype(np.float32)

    transformed = np.fft.fftshift(
        np.fft.fft2(grayscale)
    )

    magnitude = np.log1p(
        np.abs(transformed)
    )

    return normalize_image(magnitude)


def fft_highpass(image):
    grayscale = gray(image).astype(np.float32)

    transformed = np.fft.fftshift(
        np.fft.fft2(grayscale)
    )

    height, width = grayscale.shape
    center_y = height // 2
    center_x = width // 2

    radius = max(
        5,
        min(height, width) // 35,
    )

    y, x = np.ogrid[:height, :width]

    mask = (
        (x - center_x) ** 2
        + (y - center_y) ** 2
        > radius ** 2
    )

    filtered = transformed * mask

    restored = np.fft.ifft2(
        np.fft.ifftshift(filtered)
    )

    return normalize_image(
        np.abs(restored)
    )


def gabor(image, theta):
    grayscale = gray(image)

    kernel = cv2.getGaborKernel(
        (31, 31),
        4.0,
        float(theta),
        10.0,
        0.5,
        0,
        ktype=cv2.CV_32F,
    )

    result = cv2.filter2D(
        grayscale,
        cv2.CV_32F,
        kernel,
    )

    return normalize_image(result)


def color_space_channel(image, conversion, index):
    if image.ndim == 2:
        color = cv2.cvtColor(
            image,
            cv2.COLOR_GRAY2BGR,
        )
    else:
        color = image

    converted = cv2.cvtColor(
        color,
        conversion,
    )

    return cv2.split(converted)[index]


def excess_channel(image, channel_index):
    blue, green, red = [
        value.astype(np.int16)
        for value in cv2.split(image)
    ]

    channels = [blue, green, red]
    selected = channels[channel_index]

    others = [
        channels[index]
        for index in range(3)
        if index != channel_index
    ]

    excess = (
        2 * selected
        - others[0]
        - others[1]
    )

    return normalize_image(excess)


def extract_lines(image, horizontal=True):
    grayscale = gray(image)

    _, binary = cv2.threshold(
        grayscale,
        0,
        255,
        cv2.THRESH_BINARY_INV
        + cv2.THRESH_OTSU,
    )

    height, width = binary.shape

    if horizontal:
        kernel = cv2.getStructuringElement(
            cv2.MORPH_RECT,
            (max(10, width // 30), 1),
        )
    else:
        kernel = cv2.getStructuringElement(
            cv2.MORPH_RECT,
            (1, max(10, height // 30)),
        )

    return cv2.morphologyEx(
        binary,
        cv2.MORPH_OPEN,
        kernel,
    )


def text_blackhat_horizontal(image):
    width = max(
        15,
        gray(image).shape[1] // 60,
    )

    return blackhat(
        image,
        width=width,
        height=3,
    )


register(
    "00_original",
    "Original",
    "Basis",
    0,
    "Unveränderte Eingabe.",
    lambda image: image.copy(),
)

register(
    "01_gray",
    "Graustufen",
    "Basis",
    1,
    "Umwandlung in Graustufen.",
    gray,
)

register(
    "02_invert",
    "Invertiert",
    "Basis",
    1,
    "Invertierte Graustufen.",
    lambda image: cv2.bitwise_not(gray(image)),
)

register(
    "03_clahe",
    "CLAHE",
    "Kontrast",
    2,
    "Lokaler Kontrastausgleich.",
    lambda image: clahe(image, 2.5, 8),
)

register(
    "04_clahe_strong",
    "CLAHE stark",
    "Kontrast",
    2,
    "Starker lokaler Kontrastausgleich.",
    lambda image: clahe(image, 5.0, 4),
)

register(
    "05_highpass",
    "Hochpass",
    "Schärfung",
    2,
    "Betont schnelle Helligkeitsänderungen.",
    highpass,
)

register(
    "06_laplace",
    "Laplace",
    "Kanten",
    2,
    "Laplace-Kantendetektor.",
    laplace,
)

register(
    "07_sobel",
    "Sobel",
    "Kanten",
    2,
    "Sobel-Gradient.",
    sobel,
)

register(
    "08_scharr",
    "Scharr",
    "Kanten",
    2,
    "Scharr-Gradient.",
    scharr,
)

register(
    "09_canny",
    "Canny-Kanten",
    "Kanten",
    2,
    "Canny-Kantendetektor.",
    lambda image: cv2.Canny(
        clahe(image, 2.5, 8),
        30,
        120,
    ),
)

register(
    "10_threshold",
    "Adaptiver Schwellwert",
    "Binarisierung",
    2,
    "Adaptive Gauß-Binarisierung.",
    lambda image: adaptive_threshold(
        clahe(image, 2.5, 8)
    ),
)

register(
    "11_threshold_inv",
    "Adaptiver Schwellwert invertiert",
    "Binarisierung",
    2,
    "Adaptive invertierte Binarisierung.",
    lambda image: adaptive_threshold_inv(
        clahe(image, 2.5, 8)
    ),
)

register(
    "12_blackhat",
    "Black-Hat",
    "Morphologie",
    2,
    "Dunkle Strukturen auf hellem Untergrund.",
    blackhat,
)

register(
    "13_tophat",
    "Top-Hat",
    "Morphologie",
    2,
    "Helle Strukturen auf dunklem Untergrund.",
    tophat,
)

register(
    "14_red_channel",
    "Rotkanal",
    "Farbe",
    1,
    "Rotkanal.",
    lambda image: channel(image, 2),
)

register(
    "15_green_channel",
    "Grünkanal",
    "Farbe",
    1,
    "Grünkanal.",
    lambda image: channel(image, 1),
)

register(
    "16_blue_channel",
    "Blaukanal",
    "Farbe",
    1,
    "Blaukanal.",
    lambda image: channel(image, 0),
)

register(
    "17_red_green_diff",
    "Rot-Grün-Differenz",
    "Farbe",
    1,
    "Differenz zwischen Rot und Grün.",
    lambda image: channel_difference(image, 2, 1),
)

register(
    "18_red_blue_diff",
    "Rot-Blau-Differenz",
    "Farbe",
    1,
    "Differenz zwischen Rot und Blau.",
    lambda image: channel_difference(image, 2, 0),
)

register(
    "19_green_blue_diff",
    "Grün-Blau-Differenz",
    "Farbe",
    1,
    "Differenz zwischen Grün und Blau.",
    lambda image: channel_difference(image, 1, 0),
)

register(
    "20_dark_mask",
    "Dunkelmaske",
    "Regionen",
    1,
    "Maske dunkler Bereiche.",
    dark_mask,
)

register(
    "21_roi_overlay",
    "Dunkle Bereiche markieren",
    "Regionen",
    2,
    "Konturen erkannter dunkler Bereiche.",
    roi_overlay,
)

register(
    "22_equalize",
    "Histogrammausgleich",
    "Kontrast",
    1,
    "Globaler Histogrammausgleich.",
    equalize,
)

register(
    "23_contrast_stretch",
    "Tonwertspreizung",
    "Kontrast",
    1,
    "Kontrastspreizung anhand der Perzentile.",
    contrast_stretch,
)

register(
    "24_gamma_070",
    "Gamma 0,70",
    "Kontrast",
    1,
    "Gamma-Korrektur 0,70.",
    lambda image: gamma_correct(image, 0.70),
)

register(
    "25_gamma_140",
    "Gamma 1,40",
    "Kontrast",
    1,
    "Gamma-Korrektur 1,40.",
    lambda image: gamma_correct(image, 1.40),
)

register(
    "26_unsharp",
    "Unscharfmaskierung",
    "Schärfung",
    2,
    "Klassische Unscharfmaskierung.",
    unsharp,
)

register(
    "27_median",
    "Median-Rauschfilter",
    "Rauschminderung",
    2,
    "Medianfilter gegen Impulsrauschen.",
    median_denoise,
)

register(
    "28_bilateral",
    "Bilateraler Filter",
    "Rauschminderung",
    3,
    "Kantenerhaltende Glättung.",
    bilateral_denoise,
)

register(
    "29_nlm",
    "Non-Local-Means",
    "Rauschminderung",
    5,
    "Aufwendige Rauschminderung.",
    nlm_denoise,
)

register(
    "30_otsu",
    "Otsu",
    "Binarisierung",
    1,
    "Automatischer globaler Schwellwert.",
    otsu,
)

register(
    "31_triangle",
    "Triangle",
    "Binarisierung",
    1,
    "Triangle-Schwellwert.",
    triangle,
)

register(
    "32_sauvola",
    "Sauvola",
    "Binarisierung",
    4,
    "Lokale Sauvola-Binarisierung.",
    sauvola,
)

register(
    "33_niblack",
    "Niblack",
    "Binarisierung",
    4,
    "Lokale Niblack-Binarisierung.",
    niblack,
)

register(
    "34_opening",
    "Morphologisches Opening",
    "Morphologie",
    2,
    "Entfernt kleine helle Strukturen.",
    lambda image: morphology(
        image,
        cv2.MORPH_OPEN,
        3,
    ),
)

register(
    "35_closing",
    "Morphologisches Closing",
    "Morphologie",
    2,
    "Schließt kleine dunkle Unterbrechungen.",
    lambda image: morphology(
        image,
        cv2.MORPH_CLOSE,
        3,
    ),
)

register(
    "36_morph_gradient",
    "Morphologischer Gradient",
    "Morphologie",
    2,
    "Morphologische Randdarstellung.",
    lambda image: morphology(
        image,
        cv2.MORPH_GRADIENT,
        3,
    ),
)

register(
    "37_background_normalized",
    "Hintergrund normalisiert",
    "Dokument",
    4,
    "Normalisiert ungleichmäßigen Hintergrund.",
    background_normalized,
)

register(
    "38_shading_corrected",
    "Beleuchtung korrigiert",
    "Dokument",
    3,
    "Korrigiert großflächige Beleuchtung.",
    shading_corrected,
)

register(
    "39_local_variance",
    "Lokale Varianz",
    "Textur",
    3,
    "Lokale Textur- und Varianzkarte.",
    local_variance,
)

register(
    "40_difference_of_gaussians",
    "Difference of Gaussians",
    "Kanten",
    2,
    "Mehrskalige Strukturbetonung.",
    difference_of_gaussians,
)

register(
    "41_fft_spectrum",
    "FFT-Spektrum",
    "Frequenz",
    4,
    "Logarithmisches Frequenzspektrum.",
    fft_spectrum,
)

register(
    "42_fft_highpass",
    "FFT-Hochpass",
    "Frequenz",
    5,
    "Frequenzbasierter Hochpass.",
    fft_highpass,
)

register(
    "43_gabor_0",
    "Gabor 0°",
    "Textur",
    4,
    "Gaborfilter mit 0 Grad.",
    lambda image: gabor(image, 0.0),
)

register(
    "44_gabor_45",
    "Gabor 45°",
    "Textur",
    4,
    "Gaborfilter mit 45 Grad.",
    lambda image: gabor(image, np.pi / 4),
)

register(
    "45_gabor_90",
    "Gabor 90°",
    "Textur",
    4,
    "Gaborfilter mit 90 Grad.",
    lambda image: gabor(image, np.pi / 2),
)

register(
    "46_hsv_s",
    "HSV-Sättigung",
    "Farbe",
    1,
    "Sättigungskanal im HSV-Farbraum.",
    lambda image: color_space_channel(
        image,
        cv2.COLOR_BGR2HSV,
        1,
    ),
)

register(
    "47_hsv_v",
    "HSV-Helligkeit",
    "Farbe",
    1,
    "Helligkeitskanal im HSV-Farbraum.",
    lambda image: color_space_channel(
        image,
        cv2.COLOR_BGR2HSV,
        2,
    ),
)

register(
    "48_lab_l",
    "LAB-Helligkeit",
    "Farbe",
    1,
    "L-Kanal im LAB-Farbraum.",
    lambda image: color_space_channel(
        image,
        cv2.COLOR_BGR2LAB,
        0,
    ),
)

register(
    "49_lab_a",
    "LAB-A",
    "Farbe",
    1,
    "A-Kanal im LAB-Farbraum.",
    lambda image: color_space_channel(
        image,
        cv2.COLOR_BGR2LAB,
        1,
    ),
)

register(
    "50_lab_b",
    "LAB-B",
    "Farbe",
    1,
    "B-Kanal im LAB-Farbraum.",
    lambda image: color_space_channel(
        image,
        cv2.COLOR_BGR2LAB,
        2,
    ),
)

register(
    "51_ycrcb_y",
    "YCrCb-Helligkeit",
    "Farbe",
    1,
    "Y-Kanal im YCrCb-Farbraum.",
    lambda image: color_space_channel(
        image,
        cv2.COLOR_BGR2YCrCb,
        0,
    ),
)

register(
    "52_ycrcb_cr",
    "YCrCb-Cr",
    "Farbe",
    1,
    "Cr-Chromakanal.",
    lambda image: color_space_channel(
        image,
        cv2.COLOR_BGR2YCrCb,
        1,
    ),
)

register(
    "53_ycrcb_cb",
    "YCrCb-Cb",
    "Farbe",
    1,
    "Cb-Chromakanal.",
    lambda image: color_space_channel(
        image,
        cv2.COLOR_BGR2YCrCb,
        2,
    ),
)

register(
    "54_red_excess",
    "Rotüberschuss",
    "Farbe",
    2,
    "Betont relativ rote Strukturen.",
    lambda image: excess_channel(image, 2),
)

register(
    "55_green_excess",
    "Grünüberschuss",
    "Farbe",
    2,
    "Betont relativ grüne Strukturen.",
    lambda image: excess_channel(image, 1),
)

register(
    "56_blue_excess",
    "Blauüberschuss",
    "Farbe",
    2,
    "Betont relativ blaue Strukturen.",
    lambda image: excess_channel(image, 0),
)

register(
    "57_horizontal_lines",
    "Horizontale Linien",
    "Dokument",
    2,
    "Extrahiert horizontale Linien.",
    lambda image: extract_lines(image, True),
)

register(
    "58_vertical_lines",
    "Vertikale Linien",
    "Dokument",
    2,
    "Extrahiert vertikale Linien.",
    lambda image: extract_lines(image, False),
)

register(
    "59_text_blackhat_horizontal",
    "Horizontales Text-Black-Hat",
    "Dokument",
    3,
    "Betont dunkle horizontale Textstrukturen.",
    text_blackhat_horizontal,
)

register(
    "60_local_std",
    "Lokale Standardabweichung",
    "Textur",
    3,
    "Lokale Struktur- und Texturdichte.",
    local_standard_deviation,
)


def apply_filter(image, filter_name):
    if filter_name not in FILTER_SPECS:
        raise KeyError(
            f"Unbekannter Filter: {filter_name}"
        )

    result = FILTER_SPECS[
        filter_name
    ].function(image)

    return normalize_image(result)


def get_filter_labels(grouped=False):
    labels = OrderedDict()

    for name, spec in FILTER_SPECS.items():
        if grouped:
            labels[name] = (
                f"{spec.group} · {spec.label}"
            )
        else:
            labels[name] = spec.label

    return labels
