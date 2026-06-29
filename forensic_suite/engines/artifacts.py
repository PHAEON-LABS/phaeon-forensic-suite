import cv2
# FORENSIC OPENCV THREAD LIMIT
from forensic_suite.core.runtime_tuning import configure_opencv as _configure_opencv
_configure_opencv(cv2)
del _configure_opencv
import numpy as np

def detect(diff_img, min_area=300, threshold=35):
    gray = cv2.cvtColor(diff_img, cv2.COLOR_BGR2GRAY)

    _, mask = cv2.threshold(
        gray,
        threshold,
        255,
        cv2.THRESH_BINARY
    )

    kernel = np.ones((5, 5), np.uint8)

    mask = cv2.morphologyEx(mask, cv2.MORPH_CLOSE, kernel)
    mask = cv2.morphologyEx(mask, cv2.MORPH_OPEN, kernel)

    contours, _ = cv2.findContours(
        mask,
        cv2.RETR_EXTERNAL,
        cv2.CHAIN_APPROX_SIMPLE
    )

    regions = []

    for i, c in enumerate(contours):
        x, y, w, h = cv2.boundingRect(c)
        area = w * h

        if area < min_area:
            continue

        regions.append({
            "id": i,
            "x": x,
            "y": y,
            "w": w,
            "h": h,
            "area": area,
        })

    regions.sort(key=lambda r: r["area"], reverse=True)

    return regions, mask

def draw_boxes(img, regions):
    out = img.copy()

    for r in regions:
        x = r["x"]
        y = r["y"]
        w = r["w"]
        h = r["h"]

        cv2.rectangle(
            out,
            (x, y),
            (x + w, y + h),
            (0, 255, 255),
            3
        )

        cv2.putText(
            out,
            f"#{r['id']} A:{r['area']}",
            (x, max(20, y - 8)),
            cv2.FONT_HERSHEY_SIMPLEX,
            0.6,
            (0, 255, 255),
            2,
            cv2.LINE_AA
        )

    return out
