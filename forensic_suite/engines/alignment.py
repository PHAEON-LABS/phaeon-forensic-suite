import cv2
# FORENSIC OPENCV THREAD LIMIT
from forensic_suite.core.runtime_tuning import configure_opencv as _configure_opencv
_configure_opencv(cv2)
del _configure_opencv
import numpy as np

def resize_max(img, max_width=1600):
    h, w = img.shape[:2]

    if w <= max_width:
        return img

    scale = max_width / w
    return cv2.resize(
        img,
        (max_width, int(h * scale)),
        interpolation=cv2.INTER_AREA
    )

def align_to_reference(reference, moving):
    ref = resize_max(reference)
    mov = resize_max(moving)

    ref_gray = cv2.cvtColor(ref, cv2.COLOR_BGR2GRAY)
    mov_gray = cv2.cvtColor(mov, cv2.COLOR_BGR2GRAY)

    orb = cv2.ORB_create(5000)

    kp1, des1 = orb.detectAndCompute(ref_gray, None)
    kp2, des2 = orb.detectAndCompute(mov_gray, None)

    if des1 is None or des2 is None:
        return None, "Keine Features gefunden"

    matcher = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=True)
    matches = matcher.match(des1, des2)
    matches = sorted(matches, key=lambda x: x.distance)

    if len(matches) < 20:
        return None, f"Zu wenige Matches: {len(matches)}"

    good = matches[:max(20, int(len(matches) * 0.25))]

    src = np.float32([kp2[m.trainIdx].pt for m in good]).reshape(-1, 1, 2)
    dst = np.float32([kp1[m.queryIdx].pt for m in good]).reshape(-1, 1, 2)

    matrix, _ = cv2.findHomography(src, dst, cv2.RANSAC, 5.0)

    if matrix is None:
        return None, "Homographie fehlgeschlagen"

    h, w = ref.shape[:2]
    aligned = cv2.warpPerspective(mov, matrix, (w, h))

    return aligned, f"OK Matches: {len(good)}"

def difference(reference, aligned):
    ref = resize_max(reference)

    if aligned.shape[:2] != ref.shape[:2]:
        aligned = cv2.resize(aligned, (ref.shape[1], ref.shape[0]))

    diff = cv2.absdiff(ref, aligned)
    gray = cv2.cvtColor(diff, cv2.COLOR_BGR2GRAY)
    heat = cv2.applyColorMap(gray, cv2.COLORMAP_JET)

    return diff, heat

def median_stack(images):
    resized = [resize_max(img) for img in images]

    h, w = resized[0].shape[:2]

    normalized = []

    for img in resized:
        if img.shape[:2] != (h, w):
            img = cv2.resize(img, (w, h))
        normalized.append(img)

    stack = np.stack(normalized, axis=0)
    return np.median(stack, axis=0).astype("uint8")
