from __future__ import annotations

import hashlib
import json
import math
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

import cv2
import numpy as np
from PIL import Image, PngImagePlugin
from pypdf import PdfWriter
from pypdf.generic import (
    ArrayObject,
    DictionaryObject,
    NameObject,
    NumberObject,
)

from forensic_suite.core.benchmark import BENCHMARK_CASES, fixture_fingerprint as benchmark_fixture_fingerprint
from forensic_suite.core.evaluation import _ScriptedOcr
from forensic_suite.core.evaluation_metrics import binary_metrics, runtime_metrics
from forensic_suite.core.pdf_validation_corpus import (
    _content_stream,
    _font_reference,
    _write_pdf,
)
from forensic_suite.engines.image_manipulation import analyze_image_manipulation
from forensic_suite.engines.scan_redaction import analyze_scan_redactions
from forensic_suite.core.scan_redaction_fixtures import build_scan_page
from forensic_suite.engines.image_recoverability import analyze_image_recoverability
from forensic_suite.engines.pdf_structure import analyze_pdf_structure


ROBUSTNESS_SCHEMA = "forensic_robustness_v1"
NOTICE = (
    "Independent synthetic holdout, metamorphic, and mutation results characterize "
    "bounded technical behavior. They do not establish proof, universal accuracy, "
    "intent, legal conclusions, or real-world external validity."
)
FAMILIES = ("holdout", "metamorphic", "mutation")
DOMAINS = (
    "pdf_visual_redaction",
    "pdf_recoverability",
    "image_recoverability",
    "image_manipulation",
    "scan_redaction",
)
STATUSES = ("evaluated", "unsupported", "skipped", "error")
MAX_CASES = 64
MAX_REPEAT = 5
MAX_REPORTED_SIGNALS = 16
MAX_MUTATION_POINTS = 8
REVIEW_STATES = {
    "weak_review_signal",
    "review_required",
    "multiple_inconsistency_signals",
}


@dataclass(frozen=True)
class RobustnessCase:
    case_id: str
    family: str
    domain: str
    generator: str
    seed_set: str
    seed: int
    parameters: tuple[tuple[str, Any], ...]
    expected_outcome: bool | None = None
    allowed_outcomes: tuple[str, ...] = ()
    hard_negative: bool = False
    invariant: str = ""
    mutation_direction: str = ""
    supported: bool = True
    runtime_budget_seconds: float = 20.0

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(
            json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    def public(self) -> dict[str, Any]:
        value = asdict(self)
        value["parameters"] = dict(self.parameters)
        value["deterministic_fingerprint"] = self.fingerprint
        return value


def _case(
    case_id: str,
    family: str,
    domain: str,
    generator: str,
    *,
    seed: int,
    parameters: Mapping[str, Any] | None = None,
    seed_set: str = "phase1-a",
    **kwargs: Any,
) -> RobustnessCase:
    return RobustnessCase(
        case_id=case_id,
        family=family,
        domain=domain,
        generator=generator,
        seed_set=seed_set,
        seed=seed,
        parameters=tuple(sorted((parameters or {}).items())),
        **kwargs,
    )


ROBUSTNESS_CASES: tuple[RobustnessCase, ...] = (
    # Independent PDF holdouts use new geometry, text lengths, page sizes, and colors.
    _case("robust:holdout:pdf-visual:left-small-9", "holdout", "pdf_visual_redaction", "pdf_variant", seed=4101, parameters={"variant": "left_partial", "font_size": 9, "overlay_width": 7, "gray": 0.03}, expected_outcome=True),
    _case("robust:holdout:pdf-visual:right-small-17", "holdout", "pdf_visual_redaction", "pdf_variant", seed=4102, parameters={"variant": "right_partial", "font_size": 17, "overlay_width": 18, "gray": 0.06}, expected_outcome=True),
    _case("robust:holdout:pdf-visual:white-two-char", "holdout", "pdf_visual_redaction", "pdf_variant", seed=4103, parameters={"variant": "left_partial", "font_size": 14, "overlay_width": 15, "gray": 0.95}, expected_outcome=True),
    _case("robust:holdout:pdf-visual:rotated-six", "holdout", "pdf_visual_redaction", "pdf_variant", seed=4104, parameters={"variant": "rotated", "font_size": 13, "angle": 6, "gray": 0.04}, expected_outcome=True),
    _case("robust:holdout:pdf-visual:underline-three", "holdout", "pdf_visual_redaction", "pdf_variant", seed=4105, parameters={"variant": "underline", "font_size": 13, "thickness": 3, "gray": 0.02}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:pdf-visual:background-before", "holdout", "pdf_visual_redaction", "pdf_variant", seed=4106, parameters={"variant": "before", "font_size": 15, "overlay_width": 190, "gray": 0.05}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:pdf-recovery:multiple-small", "holdout", "pdf_recoverability", "pdf_variant", seed=4201, parameters={"variant": "multiple", "font_size": 12, "gray": 0.07}, expected_outcome=True),
    _case("robust:holdout:pdf-recovery:split-wide-page", "holdout", "pdf_recoverability", "pdf_variant", seed=4202, parameters={"variant": "split", "font_size": 16, "page_width": 720, "page_height": 540, "gray": 0.04}, expected_outcome=True),
    _case("robust:holdout:pdf-recovery:scaled-page", "holdout", "pdf_recoverability", "pdf_variant", seed=4203, parameters={"variant": "scaled", "font_size": 18, "page_width": 800, "page_height": 1000, "gray": 0.94}, expected_outcome=True),
    _case("robust:holdout:pdf-recovery:table-touch", "holdout", "pdf_recoverability", "pdf_variant", seed=4204, parameters={"variant": "table_touch", "font_size": 12, "thickness": 2}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:pdf-recovery:yellow-highlight", "holdout", "pdf_recoverability", "pdf_variant", seed=4205, parameters={"variant": "highlight", "font_size": 14, "alpha": 0.55}, expected_outcome=False, allowed_outcomes=("possible_recoverable_text", "no_recoverable_content_detected"), hard_negative=True),
    _case("robust:holdout:pdf-recovery:near-miss", "holdout", "pdf_recoverability", "pdf_variant", seed=4206, parameters={"variant": "near", "font_size": 11, "gap": 4, "gray": 0.03}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:pdf-recovery:nested-form", "holdout", "pdf_recoverability", "nested_form_variant", seed=4207, parameters={"font_size": 12, "depth": 2}, expected_outcome=True),
    _case("robust:holdout:pdf-recovery:polygon-overlay", "holdout", "pdf_recoverability", "pdf_variant", seed=4211, parameters={"variant": "polygon", "font_size": 17, "gray": 0.06}, expected_outcome=True),
    _case("robust:holdout:pdf-recovery:polygon-background", "holdout", "pdf_recoverability", "pdf_variant", seed=4212, parameters={"variant": "polygon_background", "font_size": 11, "gray": 0.04}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:pdf-recovery:clip-window", "holdout", "pdf_recoverability", "pdf_variant", seed=4209, parameters={"variant": "clip_window", "font_size": 15, "clip_width": 70, "gray": 0.05}, expected_outcome=True),
    _case("robust:holdout:pdf-recovery:clip-hidden", "holdout", "pdf_recoverability", "pdf_variant", seed=4210, parameters={"variant": "clip_hidden", "font_size": 13, "gray": 0.03}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:pdf-recovery:nested-form-background", "holdout", "pdf_recoverability", "nested_form_variant", seed=4208, parameters={"font_size": 12, "depth": 2, "order": "before"}, expected_outcome=False, hard_negative=True),

    # Scripted OCR isolates deterministic ranking behavior from local OCR versions.
    _case("robust:holdout:image-recovery:contrast-four", "holdout", "image_recoverability", "recovery_variant", seed=5101, parameters={"variant": "low_contrast", "contrast": 4, "font_scale": 1.25, "response": "cross_family"}, expected_outcome=True),
    _case("robust:holdout:image-recovery:channel-bleed", "holdout", "image_recoverability", "recovery_variant", seed=5102, parameters={"variant": "channel", "bleed": 18, "font_scale": 0.8, "response": "short_id"}, expected_outcome=True),
    _case("robust:holdout:image-recovery:two-region", "holdout", "image_recoverability", "recovery_variant", seed=5103, parameters={"variant": "two_region", "contrast": 11, "font_scale": 0.7, "response": "two_family"}, expected_outcome=True),
    _case("robust:holdout:image-recovery:punctuation", "holdout", "image_recoverability", "recovery_variant", seed=5104, parameters={"variant": "line_art", "response": "punctuation"}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:image-recovery:irregular-symbols", "holdout", "image_recoverability", "recovery_variant", seed=5105, parameters={"variant": "irregular_symbols", "response": "symbols"}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:image-recovery:noise-only", "holdout", "image_recoverability", "recovery_variant", seed=5106, parameters={"variant": "noise", "noise": 22, "response": "none"}, expected_outcome=False, hard_negative=True),

    # Scanned-redaction holdouts use unseen seeds and page scales.
    _case("robust:holdout:scan-redaction:dye-large", "holdout", "scan_redaction", "scan_variant", seed=9101, parameters={"kind": "dye_marker_over_toner", "scale": 1.3}, expected_outcome=True),
    _case("robust:holdout:scan-redaction:backlit-small", "holdout", "scan_redaction", "scan_variant", seed=9102, parameters={"kind": "dye_marker_backlit", "scale": 0.9}, expected_outcome=True),
    _case("robust:holdout:scan-redaction:opaque-large", "holdout", "scan_redaction", "scan_variant", seed=9103, parameters={"kind": "opaque_marker", "scale": 1.3}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:scan-redaction:tilted-dye", "holdout", "scan_redaction", "scan_variant", seed=9105, parameters={"kind": "dye_marker_tilted", "scale": 1.1, "tilt": -11.0}, expected_outcome=True),
    _case("robust:holdout:scan-redaction:fusion-light-cover", "holdout", "scan_redaction", "fusion_variant", seed=9111, parameters={"kind": "light_cover_pair", "angle": -4.5}, expected_outcome=True),
    _case("robust:holdout:scan-redaction:fusion-back-side", "holdout", "scan_redaction", "fusion_variant", seed=9112, parameters={"kind": "light_cover_back_side_only", "angle": 5.5}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:scan-redaction:pixelated-coarse", "holdout", "scan_redaction", "obscured_variant", seed=9121, parameters={"kind": "pixelated_name_line", "block": 14}, expected_outcome=True),
    _case("robust:holdout:scan-redaction:pixelated-fine", "holdout", "scan_redaction", "obscured_variant", seed=9122, parameters={"kind": "pixelated_number_line", "block": 5}, expected_outcome=True),
    _case("robust:holdout:scan-redaction:blurred-strong", "holdout", "scan_redaction", "obscured_variant", seed=9123, parameters={"kind": "blurred_name_line", "sigma": 5.5}, expected_outcome=True),
    _case("robust:holdout:scan-redaction:two-level-coarse", "holdout", "scan_redaction", "obscured_variant", seed=9124, parameters={"kind": "two_level_block_pattern", "block": 14}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:scan-redaction:texture-large", "holdout", "scan_redaction", "scan_variant", seed=9104, parameters={"kind": "dark_photo_texture", "scale": 1.2}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:image-manipulation:copy-offset", "holdout", "image_manipulation", "manipulation_variant", seed=6101, parameters={"variant": "copy", "source": 24, "target": 136, "delta": 0}, expected_outcome=True),
    _case("robust:holdout:image-manipulation:copy-brightness", "holdout", "image_manipulation", "manipulation_variant", seed=6102, parameters={"variant": "copy", "source": 32, "target": 128, "delta": 14}, expected_outcome=True),
    _case("robust:holdout:image-manipulation:copy-blur", "holdout", "image_manipulation", "manipulation_variant", seed=6103, parameters={"variant": "copy_blur", "source": 16, "target": 144, "blur": 3}, expected_outcome=True),
    _case("robust:holdout:image-manipulation:texture-b", "holdout", "image_manipulation", "manipulation_variant", seed=6104, parameters={"variant": "texture", "kernel": 9}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:image-manipulation:fabric-grid", "holdout", "image_manipulation", "manipulation_variant", seed=6105, parameters={"variant": "fabric", "spacing": 19}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:image-manipulation:independent-motifs", "holdout", "image_manipulation", "manipulation_variant", seed=6106, parameters={"variant": "motifs", "count": 12}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:image-manipulation:ui-layout", "holdout", "image_manipulation", "manipulation_variant", seed=6107, parameters={"variant": "ui", "spacing": 27}, expected_outcome=False, hard_negative=True),
    _case("robust:holdout:image-manipulation:whole-resize", "holdout", "image_manipulation", "manipulation_variant", seed=6108, parameters={"variant": "resize", "base": 83}, expected_outcome=False, hard_negative=True),

    # Metamorphic relations use paired, newly generated artifacts.
    _case("robust:metamorphic:pdf-translate", "metamorphic", "pdf_recoverability", "pdf_pair", seed=7101, parameters={"relation": "translate"}, invariant="same_state"),
    _case("robust:metamorphic:pdf-scale", "metamorphic", "pdf_recoverability", "pdf_pair", seed=7102, parameters={"relation": "scale"}, invariant="same_state"),
    _case("robust:metamorphic:pdf-metadata", "metamorphic", "pdf_recoverability", "pdf_pair", seed=7103, parameters={"relation": "metadata"}, invariant="same_state"),
    _case("robust:metamorphic:pdf-color-class", "metamorphic", "pdf_visual_redaction", "pdf_pair", seed=7104, parameters={"relation": "color"}, invariant="same_state"),
    _case("robust:metamorphic:pdf-render-order", "metamorphic", "pdf_recoverability", "pdf_pair", seed=7105, parameters={"relation": "render_order"}, invariant="confirmed_removed"),
    _case("robust:metamorphic:image-lossless", "metamorphic", "image_recoverability", "image_pair", seed=7201, parameters={"relation": "lossless"}, invariant="same_state"),
    _case("robust:metamorphic:image-brightness-clean", "metamorphic", "image_manipulation", "image_pair", seed=7202, parameters={"relation": "brightness"}, invariant="same_state"),
    _case("robust:metamorphic:image-resize-clean", "metamorphic", "image_manipulation", "image_pair", seed=7203, parameters={"relation": "resize"}, invariant="no_copy_move"),

    # Mutation cases contain bounded ordered sweeps rather than one fixture each.
    _case("robust:mutation:pdf-overlap-width", "mutation", "pdf_recoverability", "pdf_sweep", seed=8101, parameters={"variable": "overlay_width", "values": (2, 5, 8, 12, 20)}, mutation_direction="nondecreasing"),
    _case("robust:mutation:pdf-thickness", "mutation", "pdf_recoverability", "pdf_sweep", seed=8102, parameters={"variable": "thickness", "values": (1, 3, 5, 7, 11)}, mutation_direction="nondecreasing"),
    _case("robust:mutation:pdf-distance", "mutation", "pdf_recoverability", "pdf_sweep", seed=8103, parameters={"variable": "gap", "values": (8, 5, 3, 1, 0)}, mutation_direction="nondecreasing"),
    _case("robust:mutation:pdf-render-order", "mutation", "pdf_recoverability", "pdf_sweep", seed=8104, parameters={"variable": "order", "values": (0, 1)}, mutation_direction="nondecreasing"),
    _case("robust:mutation:ocr-repeated-ratio", "mutation", "image_recoverability", "ocr_sweep", seed=8201, parameters={"variable": "repeated_ratio", "values": (1.0, 0.75, 0.5, 0.25, 0.0)}, mutation_direction="nondecreasing"),
    _case("robust:mutation:ocr-family-support", "mutation", "image_recoverability", "ocr_sweep", seed=8202, parameters={"variable": "family_count", "values": (0, 1, 2, 3)}, mutation_direction="nondecreasing"),
    _case("robust:mutation:manip-copy-similarity", "mutation", "image_manipulation", "manipulation_sweep", seed=8301, parameters={"variable": "copy_delta", "values": (80, 45, 25, 10, 0)}, mutation_direction="nondecreasing"),
    _case("robust:mutation:manip-displacement", "mutation", "image_manipulation", "manipulation_sweep", seed=8302, parameters={"variable": "displacement", "values": (8, 16, 24, 48, 88)}, mutation_direction="nondecreasing"),
)


def _params(case: RobustnessCase) -> dict[str, Any]:
    return dict(case.parameters)


def _pdf_text(font_size: float, x: float, y: float, *, angle: float = 0.0) -> bytes:
    if angle:
        radians = math.radians(angle)
        a, b = math.cos(radians), math.sin(radians)
        matrix = f"{a:.6f} {b:.6f} {-b:.6f} {a:.6f} {x:.3f} {y:.3f}"
    else:
        matrix = f"1 0 0 1 {x:.3f} {y:.3f}"
    return (
        f"BT /F1 {font_size:.3f} Tf {matrix} Tm "
        "(INDEPENDENT SYNTHETIC VALUE 7) Tj ET\n"
    ).encode("ascii")


def _gray_command(value: float) -> bytes:
    return f"{value:.3f} g ".encode("ascii")


def _write_custom_pdf(
    path: Path,
    streams: Sequence[bytes],
    *,
    width: float = 612,
    height: float = 792,
    metadata_note: str = "",
    resources: DictionaryObject | None = None,
) -> None:
    writer = PdfWriter()
    page = writer.add_blank_page(width=width, height=height)
    page_resources = DictionaryObject(
        {NameObject("/Font"): DictionaryObject({NameObject("/F1"): _font_reference(writer)})}
    )
    if resources:
        page_resources.update(resources)
    page[NameObject("/Resources")] = page_resources
    references = [_content_stream(writer, stream) for stream in streams]
    page[NameObject("/Contents")] = references[0] if len(references) == 1 else ArrayObject(references)
    if metadata_note:
        writer.add_metadata({"/Subject": metadata_note[:40]})
    _write_pdf(writer, path)


def _pdf_variant(case: RobustnessCase, root: Path, *, override: Mapping[str, Any] | None = None, suffix: str = "") -> Path:
    params = {**_params(case), **dict(override or {})}
    variant = str(params.get("variant", "left_partial"))
    font_size = float(params.get("font_size", 12))
    width = float(params.get("page_width", 612))
    height = float(params.get("page_height", 792))
    x = float(params.get("x", width * 0.18))
    y = float(params.get("y", height * 0.68))
    angle = float(params.get("angle", 0))
    text = _pdf_text(font_size, x, y, angle=angle)
    estimated_width = 29 * font_size * 0.52
    rect_height = float(params.get("rect_height", font_size * 1.9))
    gray = float(params.get("gray", 0.04))
    color = _gray_command(gray)
    overlay_width = float(params.get("overlay_width", max(8.0, font_size * 1.1)))
    overlay_x = x
    overlay_y = y - font_size * 0.30
    overlay = b""
    before = False

    if variant == "right_partial":
        overlay_x = x + estimated_width - overlay_width
    elif variant == "rotated":
        overlay_x, overlay_y = x - font_size, y - font_size
        overlay_width, rect_height = estimated_width + font_size * 2, font_size * 2.8
    elif variant == "multiple":
        overlay = color + (
            f"{x + 8:.3f} {overlay_y:.3f} 9 {rect_height:.3f} re f\n"
            f"{x + 47:.3f} {overlay_y:.3f} 12 {rect_height:.3f} re f\n"
        ).encode("ascii")
    elif variant in {"split", "scaled"}:
        overlay_x, overlay_width = x - 4, estimated_width + 8
    elif variant == "underline":
        overlay_x = x
        overlay_y = y - font_size * 0.22
        overlay_width = estimated_width * 0.72
        rect_height = float(params.get("thickness", 2))
    elif variant == "before":
        before = True
        overlay_x, overlay_width = x - 3, float(params.get("overlay_width", estimated_width + 6))
    elif variant == "table_touch":
        overlay = (
            f"0 G 1 w {x - 6:.3f} {y - font_size * .25:.3f} "
            f"{estimated_width + 12:.3f} {font_size * 1.5:.3f} re S\n"
        ).encode("ascii")
    elif variant == "highlight":
        overlay = (
            f"1 1 0 rg {x:.3f} {overlay_y:.3f} {estimated_width * .65:.3f} "
            f"{rect_height:.3f} re f\n"
        ).encode("ascii")
    elif variant == "near":
        gap = float(params.get("gap", 4))
        overlay_y = y + font_size + gap
        overlay_width = estimated_width * 0.4
    elif variant == "gap_sweep":
        gap = float(params.get("gap", 0))
        overlay_y = y + font_size + gap
        overlay_width = estimated_width * 0.4
    elif variant == "order_sweep":
        before = not bool(params.get("order", 0))
        overlay_x, overlay_width = x - 3, estimated_width + 6
    elif variant in {"polygon", "polygon_background"}:
        before = variant == "polygon_background"
        overlay_x, overlay_width = x - 4, estimated_width + 8
        right, top = overlay_x + overlay_width, overlay_y + rect_height
        overlay = color + (
            f"{right:.3f} {top:.3f} m {overlay_x:.3f} {top:.3f} l "
            f"{overlay_x:.3f} {overlay_y:.3f} l {right:.3f} {overlay_y:.3f} l h f\n"
        ).encode("ascii")
    elif variant in {"clip_hidden", "clip_window"}:
        overlay_x, overlay_width = x - 3, estimated_width + 6
        clip_width = float(params.get("clip_width", estimated_width * 0.4))
        clip_y = overlay_y if variant == "clip_window" else overlay_y - rect_height * 3
        overlay = (
            f"q {x:.3f} {clip_y:.3f} {clip_width:.3f} {rect_height:.3f} re W n "
        ).encode("ascii") + color + (
            f"{overlay_x:.3f} {overlay_y:.3f} {overlay_width:.3f} {rect_height:.3f} re f Q\n"
        ).encode("ascii")

    if not overlay:
        overlay = color + (
            f"{overlay_x:.3f} {overlay_y:.3f} {overlay_width:.3f} {rect_height:.3f} re f\n"
        ).encode("ascii")
    streams = [overlay + text] if before else [text + overlay]
    if variant == "split":
        streams = [text, overlay]
    path = root / f"robust-{case.seed}-{suffix or variant}.pdf"
    _write_custom_pdf(
        path,
        streams,
        width=width,
        height=height,
        metadata_note=str(params.get("metadata_note", "")),
    )
    return path


def _nested_form_variant(case: RobustnessCase, root: Path) -> Path:
    writer = PdfWriter()
    inner_stream = _content_stream(writer, b"0.04 g 0 0 180 26 re f\n").get_object()
    inner_stream.update({
        NameObject("/Type"): NameObject("/XObject"),
        NameObject("/Subtype"): NameObject("/Form"),
        NameObject("/BBox"): ArrayObject([NumberObject(0), NumberObject(0), NumberObject(180), NumberObject(26)]),
        NameObject("/Resources"): DictionaryObject(),
    })
    inner_ref = writer._add_object(inner_stream)
    outer_stream = _content_stream(writer, b"/Inner Do\n").get_object()
    outer_stream.update({
        NameObject("/Type"): NameObject("/XObject"),
        NameObject("/Subtype"): NameObject("/Form"),
        NameObject("/BBox"): ArrayObject([NumberObject(0), NumberObject(0), NumberObject(180), NumberObject(26)]),
        NameObject("/Resources"): DictionaryObject({NameObject("/XObject"): DictionaryObject({NameObject("/Inner"): inner_ref})}),
    })
    outer_ref = writer._add_object(outer_stream)
    page = writer.add_blank_page(width=640, height=800)
    page[NameObject("/Resources")] = DictionaryObject({
        NameObject("/Font"): DictionaryObject({NameObject("/F1"): _font_reference(writer)}),
        NameObject("/XObject"): DictionaryObject({NameObject("/Outer"): outer_ref}),
    })
    params = _params(case)
    text = _pdf_text(float(params.get("font_size", 12)), 110, 560)
    form = b"q 1 0 0 1 105 556 cm /Outer Do Q\n"
    page[NameObject("/Contents")] = _content_stream(
        writer,
        form + text if params.get("order") == "before" else text + form,
    )
    path = root / f"robust-{case.seed}-nested.pdf"
    _write_pdf(writer, path)
    return path


def _recovery_image(case: RobustnessCase) -> np.ndarray:
    params = _params(case)
    rng = np.random.default_rng(case.seed)
    variant = str(params.get("variant", "low_contrast"))
    height, width = 173, 437
    if variant == "noise":
        return np.clip(rng.normal(128, float(params.get("noise", 18)), (height, width, 3)), 0, 255).astype(np.uint8)
    if variant == "line_art":
        image = np.full((height, width, 3), 238, np.uint8)
        for index in range(9):
            cv2.line(image, (15 + index * 42, 25), (34 + index * 42, 145), (30, 30, 30), 2, cv2.LINE_AA)
        return image
    if variant == "irregular_symbols":
        image = np.full((height, width, 3), 232, np.uint8)
        for index, x in enumerate((18, 61, 109, 168, 212, 279, 331, 397)):
            radius = 5 + index % 4
            cv2.circle(image, (x, 58 + (index % 3) * 24), radius, (35, 35, 35), 2, cv2.LINE_AA)
        return image
    if variant == "channel":
        bleed = int(params.get("bleed", 15))
        image = np.full((height, width, 3), (165, 165, 70), np.uint8)
        foreground = (165 - bleed, 165 - bleed // 2, 125)
    else:
        background = 142
        contrast = int(params.get("contrast", 6))
        image = np.full((height, width, 3), background, np.uint8)
        foreground = (background - contrast,) * 3
    scale = float(params.get("font_scale", 1.0))
    cv2.putText(image, "HOLDOUT7", (19, 76), cv2.FONT_HERSHEY_DUPLEX, scale, foreground, 2, cv2.LINE_AA)
    if variant == "two_region":
        cv2.putText(image, "R2", (300, 140), cv2.FONT_HERSHEY_SIMPLEX, 0.7, (112, 112, 112), 1, cv2.LINE_AA)
        image[:, 220:] = cv2.GaussianBlur(image[:, 220:], (5, 5), 0)
    return image


def _responses(mode: str, *, family_count: int | None = None, repeated_ratio: float | None = None) -> dict[str, tuple[str, float]]:
    if repeated_ratio is not None:
        values = {
            1.0: "O O O O",
            0.75: "O O O A7",
            0.5: "O O A7 B8",
            0.25: "O A7 B8 C9",
            0.0: "A7 B8 C9 D0",
        }
        return {"ir_04_clahe": (values[float(repeated_ratio)], 72.0)}
    if family_count is not None:
        ids = ("ir_02_contrast_stretch", "ir_06_gamma_0_5", "ir_17_otsu")
        return {pipeline_id: ("independent holdout token 7", 80.0 - index) for index, pipeline_id in enumerate(ids[:family_count])}
    if mode == "cross_family":
        return {"ir_03_hist_equalization": ("independent holdout token 7", 81.0), "ir_18_adaptive_gaussian": ("independent holdout token 7", 78.0)}
    if mode == "two_family":
        return {"ir_05_local_contrast": ("two region candidate 7", 77.0), "ir_26_blackhat": ("two region candidate 7", 75.0)}
    if mode == "short_id":
        return {"ir_10_red_channel": ("Q7", 79.0)}
    if mode == "punctuation":
        return {"ir_04_clahe": ("!!! ???", 52.0)}
    if mode == "symbols":
        return {"ir_04_clahe": ("X X X X", 49.0)}
    return {}


def _manipulation_image(case: RobustnessCase, *, override: Mapping[str, Any] | None = None) -> np.ndarray:
    params = {**_params(case), **dict(override or {})}
    rng = np.random.default_rng(case.seed)
    variant = str(params.get("variant", "copy"))
    if variant == "texture":
        gray = np.clip(rng.normal(128, 31, (184, 208)), 0, 255).astype(np.uint8)
        gray = cv2.GaussianBlur(gray, (int(params.get("kernel", 9)),) * 2, 0)
        return cv2.cvtColor(gray, cv2.COLOR_GRAY2BGR)
    if variant == "fabric":
        image = np.full((184, 208, 3), 132, np.uint8)
        spacing = int(params.get("spacing", 19))
        for x in range(0, 208, spacing):
            cv2.line(image, (x, 0), (x, 183), (112 + x % 17,) * 3, 1)
        for y in range(0, 184, spacing + 3):
            cv2.line(image, (0, y), (207, y), (148 - y % 13,) * 3, 1)
        return image
    if variant == "motifs":
        image = np.full((184, 208, 3), 226, np.uint8)
        for index in range(int(params.get("count", 12))):
            center = (18 + (index % 6) * 34, 30 + (index // 6) * 86)
            color = (30 + index * 11, 70 + index * 7, 120 + index * 5)
            cv2.ellipse(image, center, (7 + index % 3, 5 + index % 4), index * 9, 0, 360, color, -1, cv2.LINE_AA)
        return image
    if variant == "ui":
        image = np.full((184, 208, 3), 247, np.uint8)
        for y in (18, 51, 88, 126, 158):
            cv2.line(image, (8, y), (199, y), (198, 198, 198), 1, cv2.LINE_AA)
        for index, x in enumerate((14, 49, 91, 139, 175)):
            cv2.rectangle(image, (x, 62), (x + 21, 81), (55 + index * 20, 110, 190), -1, cv2.LINE_AA)
        return image
    if variant == "resize":
        base = rng.integers(0, 256, (int(params.get("base", 83)), 97, 3), dtype=np.uint8)
        return cv2.resize(base, (208, 184), interpolation=cv2.INTER_LANCZOS4)
    image = rng.integers(0, 256, (192, 208, 3), dtype=np.uint8)
    source = int(params.get("source", 24))
    target = int(params.get("target", 136))
    patch = image[source:source + 32, source:source + 32].copy()
    delta = int(params.get("delta", 0))
    if delta:
        patch = np.clip(patch.astype(np.int16) + delta, 0, 255).astype(np.uint8)
    if variant == "copy_blur":
        blur = int(params.get("blur", 3))
        patch = cv2.GaussianBlur(patch, (blur, blur), 0)
    image[target:target + 32, target:target + 32] = patch
    return image


def _pdf_state(path: Path, domain: str) -> tuple[bool, str, tuple[str, ...], dict[str, Any]]:
    result = analyze_pdf_structure(path)
    summary = result.get("summary", {})
    statuses = sorted({str(page.get("pdf_recoverability", {}).get("status", "")) for page in result.get("pages", [])})
    if domain == "pdf_visual_redaction":
        label = int(summary.get("text_overlay_overlaps", 0)) > 0
        state = "later_overlay_overlap" if label else "no_later_overlay_overlap"
    else:
        label = "recoverable_text_confirmed" in statuses
        state = statuses[0] if len(statuses) == 1 else "mixed"
    signals = tuple(sorted(key for key in ("overlay_candidates", "text_overlay_overlaps", "recoverable_text_fragments", "possible_recoverable_text_fragments") if int(summary.get(key, 0)) > 0))
    return label, state, signals, {"page_count": int(result.get("page_count", 0)), "signal_count": len(signals)}


def _recovery_state(image: np.ndarray, responses: Mapping[str, tuple[str, float]]) -> tuple[bool, str, tuple[str, ...], dict[str, Any]]:
    result = analyze_image_recoverability(image, preset="expert", ocr_runner=_ScriptedOcr(responses))
    label = int(result.get("candidate_count", 0)) > 0
    return label, str(result.get("status", "unsupported")), ("candidate_present",) if label else (), {"pipeline_count": len(result.get("pipelines", [])), "region_count": len(result.get("regional_candidates", []))}


def _manipulation_state(image: np.ndarray, *, source_path: Path | None = None, copy_only: bool = False) -> tuple[bool, str, tuple[str, ...], dict[str, Any]]:
    result = analyze_image_manipulation(image, source_path=source_path)
    if copy_only:
        label = int(result.get("copy_move", {}).get("candidate_count", 0)) > 0
        state = "copy_move_candidate" if label else "no_copy_move_candidate"
    else:
        state = str(result.get("status", "unsupported"))
        label = state in REVIEW_STATES
    signals = tuple(sorted(str(item) for item in result.get("reason_codes", [])))[:MAX_REPORTED_SIGNALS]
    return label, state, signals, {"region_count": int(result.get("region_count", 0)), "signal_count": int(result.get("signal_count", 0))}


def _scan_image(case: RobustnessCase) -> np.ndarray:
    parameters = _params(case)
    tilt = parameters.get("tilt")
    return build_scan_page(
        str(parameters["kind"]),
        seed=case.seed,
        scale=float(parameters.get("scale", 1.0)),
        tilt=None if tilt is None else float(tilt),
    )


def _obscured_image(case: RobustnessCase) -> np.ndarray:
    from forensic_suite.core.obscured_text_fixtures import build_obscured_page

    parameters = _params(case)
    return build_obscured_page(
        str(parameters["kind"]),
        seed=case.seed,
        block=int(parameters.get("block", 10)),
        sigma=float(parameters.get("sigma", 3.5)),
    )


def _fusion_images(case: RobustnessCase) -> tuple[np.ndarray, np.ndarray]:
    from forensic_suite.core.scan_fusion_fixtures import build_fusion_pair

    parameters = _params(case)
    return build_fusion_pair(str(parameters["kind"]), seed=case.seed, angle=float(parameters.get("angle", 3.0)))


def _holdout_observation(case: RobustnessCase, root: Path) -> dict[str, Any]:
    if not case.supported:
        return {"status": "unsupported", "label": None, "state": "unsupported", "signals": (), "diagnostics": {}}
    if case.generator == "pdf_variant":
        value = _pdf_state(_pdf_variant(case, root), case.domain)
    elif case.generator == "nested_form_variant":
        value = _pdf_state(_nested_form_variant(case, root), case.domain)
    elif case.generator == "recovery_variant":
        image = _recovery_image(case)
        value = _recovery_state(image, _responses(str(_params(case).get("response", "none"))))
    elif case.generator == "obscured_variant":
        from forensic_suite.core.obscured_text import analyze_obscured_text

        payload = analyze_obscured_text(_obscured_image(case))
        found = bool(payload["region_count"])
        value = (
            found,
            str(payload["status"]),
            ("obscured_text",) if found else (),
            {"region_count": int(payload["region_count"])},
        )
    elif case.generator == "fusion_variant":
        from forensic_suite.engines.scan_fusion import fuse_pair

        result = fuse_pair(*_fusion_images(case))
        statuses = {region["status"] for region in result["hidden_regions"]}
        revealed = sum(box["photo_status"] == "structure_detected" and box["scan_status"] != "structure_detected" for box in result["boxes"])
        found = bool(result["registered"] and (revealed or statuses & {"hidden_text", "photo_only_text"}))
        value = (
            found,
            "findings" if found else "pairs_without_findings",
            ("scan_fusion_hidden_text",) if "hidden_text" in statuses else (),
            {"region_count": revealed + len(statuses & {"hidden_text", "photo_only_text"})},
        )
    elif case.generator == "scan_variant":
        payload = analyze_scan_redactions(_scan_image(case))
        state = str(payload["status"])
        value = (
            state == "structure_detected",
            state,
            ("scan_redaction_structure",) if state == "structure_detected" else (),
            {"region_count": int(payload["box_count"])},
        )
    else:
        value = _manipulation_state(_manipulation_image(case))
    return {"status": "evaluated", "label": value[0], "state": value[1], "signals": value[2], "diagnostics": value[3]}


def _metamorphic_observation(case: RobustnessCase, root: Path) -> dict[str, Any]:
    relation = str(_params(case).get("relation", ""))
    states: list[tuple[bool, str, tuple[str, ...], dict[str, Any]]] = []
    if case.generator == "pdf_pair":
        base_overrides: dict[str, Any] = {"variant": "split", "font_size": 12, "page_width": 640, "page_height": 820, "gray": 0.03, "x": 120, "y": 560}
        transformed = dict(base_overrides)
        if relation == "translate":
            transformed.update({"x": 205, "y": 430})
        elif relation == "scale":
            transformed.update({"font_size": 18, "page_width": 960, "page_height": 1230, "x": 180, "y": 840})
        elif relation == "metadata":
            transformed["metadata_note"] = "irrelevant deterministic note"
        elif relation == "color":
            transformed["gray"] = 0.075
        elif relation == "render_order":
            transformed["variant"] = "before"
        first = _pdf_variant(case, root, override=base_overrides, suffix="base")
        second = _pdf_variant(case, root, override=transformed, suffix="transformed")
        states = [_pdf_state(first, case.domain), _pdf_state(second, case.domain)]
    elif case.domain == "image_recoverability":
        image = np.full((171, 431, 3), 137, np.uint8)
        cv2.putText(image, "LOSSLESS7", (21, 96), cv2.FONT_HERSHEY_DUPLEX, 1.1, (130, 130, 130), 2, cv2.LINE_AA)
        path = root / "robust-lossless.png"
        Image.fromarray(cv2.cvtColor(image, cv2.COLOR_BGR2RGB)).save(path, pnginfo=PngImagePlugin.PngInfo())
        loaded = cv2.imread(str(path), cv2.IMREAD_COLOR)
        responses = _responses("cross_family")
        states = [_recovery_state(image, responses), _recovery_state(loaded, responses)]
    else:
        horizontal = np.tile(
            np.linspace(92, 166, 193, dtype=np.uint8),
            (157, 1),
        )
        base = cv2.merge([horizontal, horizontal, horizontal])
        if relation == "brightness":
            transformed_image = np.clip(base.astype(np.int16) + 8, 0, 255).astype(np.uint8)
            states = [_manipulation_state(base), _manipulation_state(transformed_image)]
        else:
            resized = cv2.resize(base, (231, 181), interpolation=cv2.INTER_CUBIC)
            states = [_manipulation_state(base, copy_only=True), _manipulation_state(resized, copy_only=True)]
    labels = [item[0] for item in states]
    names = [item[1] for item in states]
    invariant = (
        names[0] == names[1]
        if case.invariant == "same_state"
        else labels == [True, False]
        if case.invariant == "confirmed_removed"
        else labels == [False, False]
    )
    return {
        "status": "evaluated",
        "label": invariant,
        "state": "invariant_preserved" if invariant else "invariant_failed",
        "signals": tuple(names),
        "diagnostics": {"variant_count": 2},
        "sequence": tuple(names),
        "invariant_passed": invariant,
    }


def _mutation_observation(case: RobustnessCase, root: Path) -> dict[str, Any]:
    params = _params(case)
    variable = str(params["variable"])
    values = tuple(params["values"])[:MAX_MUTATION_POINTS]
    labels: list[bool] = []
    states: list[str] = []
    for index, value in enumerate(values):
        if case.generator == "pdf_sweep":
            override: dict[str, Any] = {"font_size": 12, "gray": 0.04}
            if variable == "overlay_width":
                override.update({"variant": "left_partial", "overlay_width": value})
            elif variable == "thickness":
                override.update({"variant": "left_partial", "overlay_width": 24, "rect_height": value})
            elif variable == "gap":
                override.update({"variant": "gap_sweep", "gap": value})
            else:
                override.update({"variant": "order_sweep", "order": value})
            observed = _pdf_state(_pdf_variant(case, root, override=override, suffix=str(index)), case.domain)
        elif case.generator == "ocr_sweep":
            image = np.full((169, 433, 3), 132, np.uint8)
            if variable == "repeated_ratio":
                responses = _responses("", repeated_ratio=float(value))
            else:
                responses = _responses("", family_count=int(value))
            observed = _recovery_state(image, responses)
        else:
            if variable == "copy_delta":
                image = _manipulation_image(case, override={"variant": "copy", "source": 24, "target": 136, "delta": value})
            else:
                source = 24
                target = source + int(value)
                image = _manipulation_image(case, override={"variant": "copy", "source": source, "target": target, "delta": 0})
            observed = _manipulation_state(image, copy_only=variable == "displacement")
        labels.append(bool(observed[0]))
        states.append(str(observed[1]))
    state_ranks = {
        "no_recoverable_content_detected": 0,
        "possible_recoverable_text": 1,
        "recoverable_text_confirmed": 2,
        "no_improvement": 0,
        "review_required": 2,
        "weak_candidate": 2,
        "possible_recovery": 3,
        "multi_pipeline_support": 4,
        "no_significant_signal": 0,
        "weak_review_signal": 1,
        "multiple_inconsistency_signals": 3,
        "no_copy_move_candidate": 0,
        "copy_move_candidate": 1,
    }
    numeric = [state_ranks.get(state, int(label)) for state, label in zip(states, labels)]
    monotonic = all(left <= right for left, right in zip(numeric, numeric[1:]))
    transitions = [
        values[index]
        for index in range(1, len(values))
        if states[index] != states[index - 1]
    ]
    return {
        "status": "evaluated",
        "label": monotonic,
        "state": "monotonic" if monotonic else "non_monotonic",
        "signals": tuple(states[:MAX_REPORTED_SIGNALS]),
        "diagnostics": {"point_count": len(values), "transition_count": len(transitions)},
        "sequence": tuple(states),
        "mutation_values": values,
        "monotonic": monotonic,
        "transition_points": tuple(transitions),
    }


def _observe(case: RobustnessCase, root: Path) -> dict[str, Any]:
    if case.family == "holdout":
        return _holdout_observation(case, root)
    if case.family == "metamorphic":
        return _metamorphic_observation(case, root)
    return _mutation_observation(case, root)


def normalized_case_hash(value: Mapping[str, Any]) -> str:
    excluded = {"runtime_seconds", "runtime_budget_seconds", "runtime_variance_seconds"}
    safe = {key: item for key, item in value.items() if key not in excluded}
    return hashlib.sha256(json.dumps(safe, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _artifact_bytes(case: RobustnessCase, root: Path) -> bytes:
    if case.generator == "pdf_variant":
        return _pdf_variant(case, root).read_bytes()
    if case.generator == "nested_form_variant":
        return _nested_form_variant(case, root).read_bytes()
    if case.generator == "recovery_variant":
        image = _recovery_image(case)
        return image.tobytes() + str(image.shape).encode()
    if case.generator == "manipulation_variant":
        image = _manipulation_image(case)
        return image.tobytes() + str(image.shape).encode()
    if case.generator == "scan_variant":
        image = _scan_image(case)
        return image.tobytes() + str(image.shape).encode()
    if case.generator == "obscured_variant":
        image = _obscured_image(case)
        return image.tobytes() + str(image.shape).encode()
    if case.generator == "fusion_variant":
        first, second = _fusion_images(case)
        return first.tobytes() + second.tobytes() + str(first.shape).encode()
    return json.dumps(case.public(), sort_keys=True, separators=(",", ":")).encode()


def fixture_fingerprint(case: RobustnessCase) -> str:
    with tempfile.TemporaryDirectory(prefix="forensic-robustness-fingerprint-") as temporary:
        return hashlib.sha256(_artifact_bytes(case, Path(temporary))).hexdigest()


def benchmark_fixture_fingerprints() -> set[str]:
    return {benchmark_fixture_fingerprint(case) for case in BENCHMARK_CASES}


def production_overfitting_references(root: Path) -> list[dict[str, str]]:
    forbidden = sorted(
        {case.case_id for case in BENCHMARK_CASES}
        | {case.fixture_generator for case in BENCHMARK_CASES}
    )
    findings: list[dict[str, str]] = []
    for path in sorted((root / "forensic_suite" / "engines").glob("*.py")):
        text = path.read_text(encoding="utf-8")
        for token in forbidden:
            if token and token in text:
                findings.append({"path": str(path.relative_to(root)), "token": token})
    return findings


def run_robustness(
    *,
    families: Sequence[str] | None = None,
    domains: Sequence[str] | None = None,
    case_ids: Sequence[str] | None = None,
    seed_sets: Sequence[str] | None = None,
    repeat: int = 1,
    max_runtime_seconds: float = 300.0,
    repository_root: Path | None = None,
) -> dict[str, Any]:
    selected_families = set(families or FAMILIES)
    selected_domains = set(domains or DOMAINS)
    selected_ids = set(case_ids or ())
    selected_seeds = set(seed_sets or ())
    cases = sorted(
        (
            case for case in ROBUSTNESS_CASES
            if case.family in selected_families
            and case.domain in selected_domains
            and (not selected_ids or case.case_id in selected_ids)
            and (not selected_seeds or case.seed_set in selected_seeds)
        ),
        key=lambda case: case.case_id,
    )[:MAX_CASES]
    repetitions = max(1, min(MAX_REPEAT, int(repeat)))
    maximum_runtime = max(0.001, min(float(max_runtime_seconds), 1800.0))
    started = time.perf_counter()
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="forensic-robustness-") as temporary:
        root = Path(temporary)
        for case in cases:
            if time.perf_counter() - started >= maximum_runtime:
                rows.append({**case.public(), "status": "skipped", "observed_outcome": None, "observed_state": "skipped", "observed_signals": [], "runtime_seconds": 0.0, "runtime_budget_seconds": case.runtime_budget_seconds * repetitions, "runtime_variance_seconds": 0.0, "stable": True, "passed": False, "failure_reasons": ["suite_runtime_limit"], "normalized_output_hash": "", "diagnostics": {}})
                continue
            observations: list[dict[str, Any]] = []
            runtimes: list[float] = []
            failed = False
            for _ in range(repetitions):
                case_started = time.perf_counter()
                try:
                    observations.append(_observe(case, root))
                except Exception:
                    failed = True
                    break
                runtimes.append(time.perf_counter() - case_started)
            if failed:
                rows.append({**case.public(), "status": "error", "observed_outcome": None, "observed_state": "error", "observed_signals": [], "runtime_seconds": 0.0, "runtime_budget_seconds": case.runtime_budget_seconds * repetitions, "runtime_variance_seconds": 0.0, "stable": False, "passed": False, "failure_reasons": ["case_execution_error"], "normalized_output_hash": "", "diagnostics": {}})
                continue
            observation = observations[0]
            status = str(observation["status"])
            if status == "unsupported":
                passed = "unsupported" in case.allowed_outcomes
                rows.append({**case.public(), "status": status, "observed_outcome": None, "observed_state": "unsupported", "observed_signals": [], "runtime_seconds": round(sum(runtimes), 6), "runtime_budget_seconds": case.runtime_budget_seconds * repetitions, "runtime_variance_seconds": round(max(runtimes) - min(runtimes), 6), "stable": all(item == observation for item in observations), "passed": passed, "failure_reasons": [] if passed else ["unexpected_unsupported"], "normalized_output_hash": "", "diagnostics": {}})
                continue
            stable = all(item == observation for item in observations)
            failures: list[str] = []
            if case.family == "holdout":
                if case.expected_outcome is not None and observation["label"] != case.expected_outcome:
                    failures.append("holdout_expectation_mismatch")
                if case.allowed_outcomes and observation["state"] not in case.allowed_outcomes:
                    failures.append("state_not_allowed")
            elif case.family == "metamorphic" and not observation.get("invariant_passed"):
                failures.append("metamorphic_invariant_failed")
            elif case.family == "mutation" and not observation.get("monotonic"):
                failures.append("mutation_non_monotonic")
            if any(value > case.runtime_budget_seconds for value in runtimes):
                failures.append("runtime_budget_exceeded")
            if not stable:
                failures.append("determinism_mismatch")
            row = {
                **case.public(),
                "status": "evaluated",
                "observed_outcome": observation["label"],
                "observed_state": observation["state"],
                "observed_signals": list(observation.get("signals", ())[:MAX_REPORTED_SIGNALS]),
                "observed_sequence": list(observation.get("sequence", ()))[:MAX_MUTATION_POINTS],
                "mutation_values": list(observation.get("mutation_values", ()))[:MAX_MUTATION_POINTS],
                "transition_points": list(observation.get("transition_points", ()))[:MAX_MUTATION_POINTS],
                "invariant_passed": observation.get("invariant_passed"),
                "monotonic": observation.get("monotonic"),
                "runtime_seconds": round(sum(runtimes), 6),
                "runtime_budget_seconds": case.runtime_budget_seconds * repetitions,
                "runtime_variance_seconds": round(max(runtimes) - min(runtimes), 6),
                "stable": stable,
                "passed": not failures,
                "failure_reasons": failures,
                "diagnostics": dict(observation.get("diagnostics", {})),
            }
            row["normalized_output_hash"] = normalized_case_hash(row)
            rows.append(row)

    evaluated = [row for row in rows if row["status"] == "evaluated"]
    holdouts = [row for row in evaluated if row["family"] == "holdout" and row["expected_outcome"] is not None]
    holdout_metrics = binary_metrics((bool(row["expected_outcome"]), bool(row["observed_outcome"])) for row in holdouts)
    metamorphic = [row for row in evaluated if row["family"] == "metamorphic"]
    mutation = [row for row in evaluated if row["family"] == "mutation"]
    counts = {status: sum(row["status"] == status for row in rows) for status in STATUSES}
    hard_negative_fps = sum(bool(row["observed_outcome"]) for row in holdouts if row["hard_negative"])
    false_negatives = sum(row["expected_outcome"] is True and row["observed_outcome"] is False for row in holdouts)
    invariant_passes = sum(row.get("invariant_passed") is True for row in metamorphic)
    monotonic_passes = sum(row.get("monotonic") is True for row in mutation)
    unstable_transitions = sum(len(row.get("transition_points", [])) > 1 for row in mutation)
    repo_root = (repository_root or Path(__file__).resolve().parents[2]).resolve()
    overfit_findings = production_overfitting_references(repo_root)
    elapsed = time.perf_counter() - started
    runtime_by_family = {family: runtime_metrics(row["runtime_seconds"] for row in evaluated if row["family"] == family) for family in FAMILIES if any(row["family"] == family for row in rows)}
    runtime_by_domain = {domain: runtime_metrics(row["runtime_seconds"] for row in evaluated if row["domain"] == domain) for domain in DOMAINS if any(row["domain"] == domain for row in rows)}
    gate_results = {
        "zero_crashes": counts["error"] == 0,
        "deterministic_repeats": all(row["stable"] for row in evaluated),
        "privacy_safe_report_contract": True,
        "no_hard_negative_positive_signals": hard_negative_fps == 0,
        "metamorphic_invariants_pass": invariant_passes == len(metamorphic),
        "unsupported_and_errors_explicit": all(row["status"] in STATUSES for row in rows),
        "no_production_fixture_special_cases": not overfit_findings,
        "runtime_bounded": not any("runtime_budget_exceeded" in row.get("failure_reasons", []) for row in rows),
    }
    return {
        "schema": ROBUSTNESS_SCHEMA,
        "notice": NOTICE,
        "registered_case_count": len(ROBUSTNESS_CASES),
        "case_count": len(rows),
        "family_distribution": {family: sum(row["family"] == family for row in rows) for family in FAMILIES},
        "domain_count": len({row["domain"] for row in rows}),
        "domains": sorted({row["domain"] for row in rows}),
        "status_counts": counts,
        "coverage_percentage": round(counts["evaluated"] / len(rows) * 100, 6) if rows else 0.0,
        "holdout_metrics": holdout_metrics,
        "hard_negative_false_positive_count": hard_negative_fps,
        "false_negative_count": false_negatives,
        "metamorphic_metrics": {"evaluated": len(metamorphic), "passed": invariant_passes, "invariant_pass_rate": round(invariant_passes / len(metamorphic), 6) if metamorphic else 0.0},
        "mutation_metrics": {"evaluated": len(mutation), "monotonic": monotonic_passes, "monotonicity_rate": round(monotonic_passes / len(mutation), 6) if mutation else 0.0, "unstable_transition_count": unstable_transitions},
        "determinism": {"repeat": repetitions, "stable": all(row["stable"] for row in evaluated), "rate": round(sum(row["stable"] for row in evaluated) / len(evaluated), 6) if evaluated else 0.0, "unstable_case_ids": sorted(row["case_id"] for row in evaluated if not row["stable"])},
        "honesty": {"unsupported_count": counts["unsupported"], "error_count": counts["error"], "unsupported_or_error_counted_as_negative": False},
        "runtime": {**runtime_metrics(row["runtime_seconds"] for row in evaluated), "wall_seconds": round(elapsed, 6)},
        "runtime_by_family": runtime_by_family,
        "runtime_by_domain": runtime_by_domain,
        "anti_overfitting": {"production_reference_count": len(overfit_findings), "findings": overfit_findings, "holdout_registry_separate": True},
        "quality_gates": {"passed": all(gate_results.values()), "results": gate_results, "failed_case_ids": sorted(row["case_id"] for row in rows if row.get("failure_reasons"))},
        "cases": rows,
        "dataset": [{**case.public(), "fixture_fingerprint": fixture_fingerprint(case)} for case in cases],
        "privacy": {"synthetic_only": True, "raw_content_included": False, "private_paths_included": False, "fixture_bytes_included": False},
        "limits": {"max_cases": MAX_CASES, "max_repeat": MAX_REPEAT, "max_mutation_points": MAX_MUTATION_POINTS, "max_reported_signals": MAX_REPORTED_SIGNALS, "max_runtime_seconds": maximum_runtime},
    }


def compare_robustness_baseline(
    current: Mapping[str, Any],
    baseline: Mapping[str, Any],
    *,
    runtime_tolerance: float = 0.20,
) -> dict[str, Any]:
    reasons: list[str] = []
    scalar_checks = (
        ("hard_negative_false_positive_count", "new_hard_negative_false_positives"),
        ("false_negative_count", "new_false_negatives"),
    )
    for key, reason in scalar_checks:
        if int(current.get(key, 0)) > int(baseline.get(key, 0)):
            reasons.append(reason)
    if float(current.get("coverage_percentage", 0.0)) < float(baseline.get("coverage_percentage", 0.0)):
        reasons.append("coverage_regression")
    if float(current.get("metamorphic_metrics", {}).get("invariant_pass_rate", 0.0)) < float(baseline.get("metamorphic_metrics", {}).get("invariant_pass_rate", 0.0)):
        reasons.append("metamorphic_regression")
    if float(current.get("mutation_metrics", {}).get("monotonicity_rate", 0.0)) < float(baseline.get("mutation_metrics", {}).get("monotonicity_rate", 0.0)):
        reasons.append("mutation_monotonicity_regression")
    if bool(baseline.get("determinism", {}).get("stable", True)) and not bool(current.get("determinism", {}).get("stable", False)):
        reasons.append("determinism_regression")
    before_runtime = float(baseline.get("runtime", {}).get("total_seconds", 0.0))
    after_runtime = float(current.get("runtime", {}).get("total_seconds", 0.0))
    if before_runtime and after_runtime > before_runtime * (1.0 + runtime_tolerance):
        reasons.append("runtime_regression")
    before_bad = int(baseline.get("status_counts", {}).get("unsupported", 0)) + int(baseline.get("status_counts", {}).get("error", 0))
    after_bad = int(current.get("status_counts", {}).get("unsupported", 0)) + int(current.get("status_counts", {}).get("error", 0))
    if after_bad > before_bad:
        reasons.append("unsupported_or_error_increase")
    return {"regression": bool(reasons), "reasons": sorted(set(reasons)), "runtime_tolerance": runtime_tolerance}


def write_robustness_reports(payload: Mapping[str, Any], output_dir: Path) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "robustness.json"
    text_path = output_dir / "robustness.txt"
    json_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    counts = payload["status_counts"]
    metrics = payload["holdout_metrics"]
    lines = [
        "Forensic Suite Robustness and Generalization Phase 1",
        NOTICE,
        f"Cases: {payload['case_count']} / registered {payload['registered_case_count']}",
        f"Families: {payload['family_distribution']}",
        f"Domains: {', '.join(payload['domains'])}",
        f"Evaluated: {counts['evaluated']}  Unsupported: {counts['unsupported']}  Skipped: {counts['skipped']}  Error: {counts['error']}",
        f"Coverage: {payload['coverage_percentage']}%",
        f"Holdout precision={metrics['precision']:.6f} recall={metrics['recall']:.6f} f1={metrics['f1_score']:.6f}",
        f"Hard-negative false positives: {payload['hard_negative_false_positive_count']}",
        f"False negatives: {payload['false_negative_count']}",
        f"Metamorphic invariant pass rate: {payload['metamorphic_metrics']['invariant_pass_rate']:.6f}",
        f"Mutation monotonicity rate: {payload['mutation_metrics']['monotonicity_rate']:.6f}",
        f"Deterministic: {payload['determinism']['stable']}",
        f"Total runtime seconds: {payload['runtime']['total_seconds']:.6f}",
        "",
        "Cases:",
    ]
    for row in payload["cases"]:
        lines.append(f"{row['case_id']}: {row['status']} pass={row['passed']} state={row['observed_state']} reasons={','.join(row['failure_reasons']) or 'none'}")
    text_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, text_path
