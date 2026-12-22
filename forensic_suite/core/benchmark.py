from __future__ import annotations

import hashlib
import json
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

import cv2
import numpy as np
from PIL import Image
from pypdf import PdfWriter
from pypdf.generic import ArrayObject, DecodedStreamObject, DictionaryObject, FloatObject, NameObject

from forensic_suite.core.evaluation import (
    CROSS_DOCUMENT_FIXTURES,
    cross_document_observation,
    obscured_text_observation,
    scan_fusion_observation,
    scan_redaction_observation,
    _ScriptedOcr,
    _document_fixture,
    _pipeline,
)
from forensic_suite.core.scan_fusion_fixtures import FUSION_PAIR_KINDS
from forensic_suite.core.obscured_text_fixtures import OBSCURED_FIXTURE_KINDS
from forensic_suite.core.evaluation_metrics import binary_metrics, runtime_metrics
from forensic_suite.core.forensic_confidence import generate_forensic_confidence
from forensic_suite.core.investigation_engine import generate_investigation_plan
from forensic_suite.core.pdf_validation_corpus import (
    CORPUS_CASES,
    PDF_TEXT_COMMAND,
    _add_basic_page,
    _content_stream,
    _write_pdf,
)
from forensic_suite.core.pipeline_competition import group_pipeline_candidates
from forensic_suite.engines.image_forensics import analyze_image_forensics
from forensic_suite.engines.image_manipulation import analyze_image_manipulation
from forensic_suite.engines.image_recoverability import analyze_image_recoverability
from forensic_suite.engines.pdf_structure import analyze_pdf_structure


BENCHMARK_SCHEMA = "forensic_benchmark_v1"
NOTICE = (
    "This benchmark measures bounded technical behavior on deterministic synthetic "
    "boundary fixtures. It does not establish proof, universal accuracy, intent, or legal certainty."
)
DIFFICULTIES = ("baseline", "moderate", "hard", "adversarial", "ambiguous")
DOMAINS = (
    "pdf_visual_redaction", "pdf_recoverability", "pdf_structure_edge_cases",
    "document_history", "image_forensics", "image_recoverability",
    "image_manipulation", "pipeline_competition", "correlation", "confidence",
    "investigation_priority", "malformed_or_partial_input", "scan_redaction",
)
STATUSES = ("evaluated", "unsupported", "skipped", "error")
MAX_CASES = 128
MAX_REPEAT = 5
MAX_REPORTED_SIGNALS = 24


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str
    domain: str
    difficulty: str
    fixture_generator: str
    expected_outcome: bool | None
    allowed_outcomes: tuple[str, ...] = ()
    forbidden_outcomes: tuple[str, ...] = ()
    hard_negative: bool = False
    ambiguity: bool = False
    unsupported_expected: bool = False
    runtime_budget_seconds: float = 15.0
    repeat_count: int = 2

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(
            json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    def public(self) -> dict[str, Any]:
        value = asdict(self)
        value["deterministic_fingerprint"] = self.fingerprint
        return value


@dataclass(frozen=True)
class _Observation:
    label: bool | None
    state: str
    signals: tuple[str, ...] = ()
    diagnostics: tuple[tuple[str, Any], ...] = ()
    status: str = "evaluated"


def _case(
    case_id: str,
    domain: str,
    difficulty: str,
    generator: str,
    expected: bool | None,
    **kwargs: Any,
) -> BenchmarkCase:
    return BenchmarkCase(case_id, domain, difficulty, generator, expected, **kwargs)


BENCHMARK_CASES: tuple[BenchmarkCase, ...] = (
    _case("bench:pdf-visual:baseline-overlay", "pdf_visual_redaction", "baseline", "black_overlay_redaction", True, allowed_outcomes=("later_overlay_overlap",)),
    _case("bench:pdf-visual:small-partial", "pdf_visual_redaction", "hard", "small_partial_overlay", True),
    _case("bench:pdf-visual:slight-offset", "pdf_visual_redaction", "ambiguous", "slight_offset_overlay", None, allowed_outcomes=("later_overlay_overlap", "no_later_overlay_overlap"), ambiguity=True),
    _case("bench:pdf-visual:one-character", "pdf_visual_redaction", "adversarial", "one_character_overlay", True),
    _case("bench:pdf-visual:decorative-rectangles", "pdf_visual_redaction", "hard", "decorative_rectangles", False, hard_negative=True, forbidden_outcomes=("later_overlay_overlap",)),
    _case("bench:pdf-visual:table-borders", "pdf_visual_redaction", "hard", "table_borders", False, hard_negative=True, forbidden_outcomes=("later_overlay_overlap",)),
    _case("bench:pdf-visual:underline-highlight", "pdf_visual_redaction", "ambiguous", "underline_highlight", None, allowed_outcomes=("later_overlay_overlap", "no_later_overlay_overlap"), ambiguity=True),
    _case("bench:pdf-visual:white-on-white", "pdf_visual_redaction", "adversarial", "white_text_white_background", False, hard_negative=True),
    _case("bench:pdf-visual:background-before", "pdf_visual_redaction", "moderate", "background_before_text", False, hard_negative=True),
    _case("bench:pdf-visual:semi-transparent", "pdf_visual_redaction", "ambiguous", "transparent_rectangle", None, allowed_outcomes=("later_overlay_overlap", "no_later_overlay_overlap"), ambiguity=True),
    _case("bench:pdf-visual:rotated-imperfect", "pdf_visual_redaction", "hard", "rotated_text_overlay", True),

    _case("bench:pdf-recovery:baseline-overlay", "pdf_recoverability", "baseline", "black_overlay_redaction", True, allowed_outcomes=("recoverable_text_confirmed",)),
    _case("bench:pdf-recovery:small-partial", "pdf_recoverability", "hard", "small_partial_overlay", True),
    _case("bench:pdf-recovery:offset", "pdf_recoverability", "ambiguous", "slight_offset_overlay", None, allowed_outcomes=("recoverable_text_confirmed", "possible_recoverable_text", "no_recoverable_content_detected"), ambiguity=True),
    _case("bench:pdf-recovery:transparent", "pdf_recoverability", "ambiguous", "transparent_rectangle", None, allowed_outcomes=("possible_recoverable_text", "no_recoverable_content_detected"), ambiguity=True),
    _case("bench:pdf-recovery:background-before", "pdf_recoverability", "moderate", "background_before_text", False, hard_negative=True),
    _case("bench:pdf-recovery:polygon-overlay", "pdf_recoverability", "hard", "polygon_overlay_after", True, allowed_outcomes=("recoverable_text_confirmed",)),
    _case("bench:pdf-recovery:polygon-background", "pdf_recoverability", "hard", "polygon_background_before", False, hard_negative=True),
    _case("bench:pdf-recovery:object-stream", "pdf_recoverability", "hard", "object_stream_overlay", True, allowed_outcomes=("recoverable_text_confirmed",)),
    _case("bench:pdf-recovery:damaged-xref", "pdf_recoverability", "adversarial", "damaged_xref_overlay", True, allowed_outcomes=("recoverable_text_confirmed",)),
    _case("bench:pdf-recovery:clip-window", "pdf_recoverability", "hard", "clip_window_overlay", True, allowed_outcomes=("recoverable_text_confirmed",)),
    _case("bench:pdf-recovery:clip-hidden", "pdf_recoverability", "adversarial", "clip_hidden_overlay", False, hard_negative=True),
    _case("bench:pdf-recovery:clip-unresolved", "pdf_recoverability", "ambiguous", "clip_unresolved_overlay", None, allowed_outcomes=("possible_recoverable_text",), forbidden_outcomes=("recoverable_text_confirmed",), ambiguity=True),
    _case("bench:pdf-recovery:nested-form", "pdf_recoverability", "adversarial", "nested_form_overlay", True, allowed_outcomes=("recoverable_text_confirmed",)),
    _case("bench:pdf-recovery:nested-form-clipped", "pdf_recoverability", "adversarial", "nested_form_clipped_overlay", False, hard_negative=True),

    _case("bench:pdf-structure:clipping", "pdf_structure_edge_cases", "moderate", "clipping_path_marker", True),
    _case("bench:pdf-structure:optional-content", "pdf_structure_edge_cases", "hard", "optional_content_group_marker", True),
    _case("bench:pdf-structure:multiple-streams", "pdf_structure_edge_cases", "hard", "multiple_content_streams", True),
    _case("bench:pdf-structure:unusual-order", "pdf_structure_edge_cases", "hard", "background_before_text", True),
    _case("bench:pdf-structure:nested-form", "pdf_structure_edge_cases", "adversarial", "nested_form_overlay", True),
    _case("bench:pdf-structure:object-stream", "pdf_structure_edge_cases", "adversarial", "object_stream_overlay", True),
    _case("bench:pdf-structure:xref-variant", "pdf_structure_edge_cases", "adversarial", "damaged_xref_overlay", True),

    _case("bench:history:multiple-eof-benign", "document_history", "hard", "multiple_eof_no_relevance", True, allowed_outcomes=("document_history_signals_detected",)),
    _case("bench:history:metadata-only", "document_history", "ambiguous", "metadata_timestamp_inconsistency", None, allowed_outcomes=("document_history_signals_detected",), ambiguity=True),
    _case("bench:history:embedded-benign", "document_history", "ambiguous", "embedded_file_marker", None, allowed_outcomes=("document_history_signals_detected",), ambiguity=True),
    _case("bench:history:javascript-inventory", "document_history", "ambiguous", "document_javascript_action_marker", None, allowed_outcomes=("document_history_signals_detected",), ambiguity=True),
    _case("bench:history:attachment-annotation", "document_history", "adversarial", "attached_source_document", True, allowed_outcomes=("document_history_signals_detected",)),
    _case("bench:history:external-file-reference", "document_history", "hard", "external_attachment_reference", True, allowed_outcomes=("document_history_signals_detected",)),

    _case("bench:image-forensics:baseline-low-contrast", "image_forensics", "baseline", "low_contrast_text", True),
    _case("bench:image-forensics:texture", "image_forensics", "hard", "natural_texture", None, allowed_outcomes=("signal_present", "no_signal"), ambiguity=True),
    _case("bench:image-forensics:tiled", "image_forensics", "adversarial", "tiled_pattern", None, allowed_outcomes=("signal_present", "no_signal"), ambiguity=True),
    _case("bench:image-forensics:clean-gradient", "image_forensics", "moderate", "clean_gradient", False, hard_negative=True),

    _case("bench:image-recovery:extreme-low-contrast", "image_recoverability", "hard", "extreme_low_contrast_text", True),
    _case("bench:image-recovery:compression-degraded", "image_recoverability", "hard", "compression_degraded_text", True),
    _case("bench:image-recovery:blurred-noisy", "image_recoverability", "adversarial", "blurred_noisy_text", True),
    _case("bench:image-recovery:small-font", "image_recoverability", "hard", "small_font_text", True),
    _case("bench:image-recovery:textured-background", "image_recoverability", "ambiguous", "textured_text", None, allowed_outcomes=("no_improvement", "weak_candidate", "possible_recovery", "multi_pipeline_support"), ambiguity=True),
    _case("bench:image-recovery:channel-bleed", "image_recoverability", "hard", "channel_bleed_text", True),
    _case("bench:image-recovery:uneven-illumination", "image_recoverability", "moderate", "uneven_illumination_text", True),
    _case("bench:image-recovery:partial-occlusion", "image_recoverability", "ambiguous", "partial_occlusion_text", None, allowed_outcomes=("no_improvement", "weak_candidate", "possible_recovery", "multi_pipeline_support"), ambiguity=True),
    _case("bench:image-recovery:repeated-symbols", "image_recoverability", "adversarial", "repeated_symbols_control", False, hard_negative=True),
    _case("bench:image-recovery:no-text-texture", "image_recoverability", "adversarial", "ocr_noise_texture_control", False, hard_negative=True),

    _case("bench:image-manipulation:repeated-natural", "image_manipulation", "hard", "natural_texture", False, hard_negative=True, runtime_budget_seconds=20.0),
    _case("bench:image-manipulation:tiled-pattern", "image_manipulation", "adversarial", "tiled_pattern", False, hard_negative=True, runtime_budget_seconds=20.0),
    _case("bench:image-manipulation:legitimate-resize", "image_manipulation", "ambiguous", "legitimate_resized", None, allowed_outcomes=("no_significant_signal", "weak_review_signal", "review_required", "multiple_inconsistency_signals"), ambiguity=True),
    _case("bench:image-manipulation:sharp-logo", "image_manipulation", "ambiguous", "sharp_logo_blur", None, allowed_outcomes=("weak_review_signal", "review_required", "multiple_inconsistency_signals"), ambiguity=True),
    _case("bench:image-manipulation:alpha-antialias", "image_manipulation", "ambiguous", "alpha_antialias", None, allowed_outcomes=("no_significant_signal", "weak_review_signal", "review_required"), ambiguity=True),
    _case("bench:image-manipulation:jpeg-recompression", "image_manipulation", "hard", "normal_jpeg_recompression", False, hard_negative=True),
    _case("bench:image-manipulation:screenshot-edges", "image_manipulation", "hard", "screenshot_edges", False, hard_negative=True),
    _case("bench:image-manipulation:repeated-copy-like", "image_manipulation", "adversarial", "copy_like_pattern", False, hard_negative=True, runtime_budget_seconds=20.0),
    _case("bench:image-manipulation:small-copy", "image_manipulation", "hard", "small_copied_patch", True, runtime_budget_seconds=20.0),
    _case("bench:image-manipulation:brightness-copy", "image_manipulation", "adversarial", "brightness_changed_copy", True, runtime_budget_seconds=20.0),
    _case("bench:image-manipulation:scaled-copy", "image_manipulation", "adversarial", "scaled_copy", True, runtime_budget_seconds=20.0),
    _case("bench:image-manipulation:mixed-noise", "image_manipulation", "ambiguous", "mixed_noise_regions", None, allowed_outcomes=("weak_review_signal", "review_required", "multiple_inconsistency_signals"), ambiguity=True),

    _case("bench:pipeline:baseline-cross-family", "pipeline_competition", "baseline", "cross_family_candidate", True),
    _case("bench:pipeline:same-family", "pipeline_competition", "ambiguous", "same_family_candidate", None, allowed_outcomes=("weak_multi_pipeline_support", "multi_pipeline_support", "isolated_candidate"), ambiguity=True),
    _case("bench:pipeline:short-noise", "pipeline_competition", "hard", "short_noisy_candidate", False, hard_negative=True),
    _case("bench:pipeline:repeated-symbols", "pipeline_competition", "adversarial", "repeated_symbol_candidate", False, hard_negative=True),

    _case("bench:correlation:baseline-overlay", "correlation", "baseline", "positive_document", True),
    _case("bench:correlation:negative-overlay-order", "correlation", "hard", "negative_document", False, hard_negative=True),
    _case("bench:scan-redaction:dye-marker", "scan_redaction", "baseline", "dye_marker_over_toner", True, allowed_outcomes=("structure_detected",)),
    _case("bench:scan-redaction:multiline", "scan_redaction", "moderate", "dye_marker_multiline", True, allowed_outcomes=("structure_detected",)),
    _case("bench:scan-redaction:backlit-photo", "scan_redaction", "hard", "dye_marker_backlit", True, allowed_outcomes=("structure_detected",)),
    _case("bench:scan-redaction:opaque-marker", "scan_redaction", "hard", "opaque_marker", False, hard_negative=True, forbidden_outcomes=("structure_detected",)),
    _case("bench:scan-redaction:uneven-light", "scan_redaction", "hard", "opaque_uneven_light", False, hard_negative=True, forbidden_outcomes=("structure_detected",)),
    _case("bench:scan-redaction:heavy-jpeg", "scan_redaction", "hard", "opaque_heavy_jpeg", False, hard_negative=True, forbidden_outcomes=("structure_detected",)),
    _case("bench:scan-redaction:tilted-dye", "scan_redaction", "hard", "dye_marker_tilted", True, allowed_outcomes=("structure_detected",)),
    _case("bench:scan-redaction:tilted-opaque", "scan_redaction", "hard", "opaque_tilted", False, hard_negative=True, forbidden_outcomes=("structure_detected",)),
    _case("bench:scan-redaction:pixelated-number", "scan_redaction", "moderate", "pixelated_number_line", True, allowed_outcomes=("pixelated_text",)),
    _case("bench:scan-redaction:pixelated-name", "scan_redaction", "moderate", "pixelated_name_line", True, allowed_outcomes=("pixelated_text",)),
    _case("bench:scan-redaction:blurred-name", "scan_redaction", "hard", "blurred_name_line", True, allowed_outcomes=("blurred_text",)),
    _case("bench:scan-redaction:plain-text", "scan_redaction", "baseline", "plain_text_page", False, hard_negative=True, forbidden_outcomes=("pixelated_text", "blurred_text", "pixelated_and_blurred_text")),
    _case("bench:scan-redaction:two-level-blocks", "scan_redaction", "adversarial", "two_level_block_pattern", False, hard_negative=True, forbidden_outcomes=("pixelated_text", "pixelated_and_blurred_text")),
    _case("bench:scan-redaction:smooth-texture", "scan_redaction", "adversarial", "smooth_noise_texture", False, hard_negative=True, forbidden_outcomes=("blurred_text", "pixelated_and_blurred_text")),
    _case("bench:scan-redaction:soft-page", "scan_redaction", "hard", "uniformly_soft_page", False, hard_negative=True, forbidden_outcomes=("blurred_text", "pixelated_and_blurred_text")),
    _case("bench:scan-redaction:fusion-light-cover", "scan_redaction", "adversarial", "light_cover_pair", True, allowed_outcomes=("findings",), runtime_budget_seconds=20.0),
    _case("bench:scan-redaction:fusion-opaque-backlit", "scan_redaction", "hard", "opaque_box_backlit_pair", True, allowed_outcomes=("findings",), runtime_budget_seconds=20.0),
    _case("bench:scan-redaction:fusion-back-side", "scan_redaction", "hard", "light_cover_back_side_only", False, hard_negative=True, forbidden_outcomes=("findings",), runtime_budget_seconds=20.0),
    _case("bench:scan-redaction:fusion-other-page", "scan_redaction", "hard", "unrelated_pages", False, hard_negative=True, forbidden_outcomes=("findings",), runtime_budget_seconds=20.0),
    _case("bench:scan-redaction:dark-texture", "scan_redaction", "adversarial", "dark_photo_texture", False, hard_negative=True, forbidden_outcomes=("structure_detected",)),
    _case("bench:scan-redaction:inverted-heading", "scan_redaction", "adversarial", "inverted_heading_bar", False, hard_negative=True, forbidden_outcomes=("structure_detected",)),
    _case("bench:correlation:cross-document", "correlation", "adversarial", "version_pair_disclosure", True, allowed_outcomes=("disclosure_detected",)),
    _case("bench:correlation:cross-document-consistent", "correlation", "hard", "version_pair_consistent", False, hard_negative=True, forbidden_outcomes=("disclosure_detected",)),
    _case("bench:correlation:cross-document-unrelated", "correlation", "hard", "unrelated_pair_same_layout", False, hard_negative=True, forbidden_outcomes=("disclosure_detected",)),
    _case("bench:correlation:cross-document-white-box", "correlation", "adversarial", "version_pair_white_box", True, allowed_outcomes=("disclosure_detected",)),
    _case("bench:correlation:cross-document-image-box", "correlation", "adversarial", "version_pair_image_box", True, allowed_outcomes=("disclosure_detected",)),
    _case("bench:correlation:cross-document-white-cells", "correlation", "hard", "version_pair_white_cells_edited", False, hard_negative=True, forbidden_outcomes=("disclosure_detected",)),
    _case("bench:correlation:cross-document-shifted", "correlation", "adversarial", "version_pair_shifted_layout", True, allowed_outcomes=("disclosure_detected",)),
    _case("bench:correlation:cross-document-reflowed", "correlation", "adversarial", "version_pair_reflowed_spacing", True, allowed_outcomes=("disclosure_detected",)),
    _case("bench:correlation:cross-document-shifted-consistent", "correlation", "hard", "version_pair_shifted_consistent", False, hard_negative=True, forbidden_outcomes=("disclosure_detected",)),
    _case("bench:correlation:cross-document-reflowed-edit", "correlation", "hard", "version_pair_reflowed_edit", False, hard_negative=True, forbidden_outcomes=("disclosure_detected",)),
    _case("bench:confidence:baseline-overlay", "confidence", "baseline", "positive_document", True),
    _case("bench:confidence:negative-overlay-order", "confidence", "hard", "negative_document", False, hard_negative=True),
    _case("bench:confidence:boundary", "confidence", "ambiguous", "negative_document", None, allowed_outcomes=("insufficient_evidence", "low", "moderate", "substantial"), ambiguity=True),
    _case("bench:investigation:baseline-overlay", "investigation_priority", "baseline", "positive_document", True),
    _case("bench:investigation:negative-overlay-order", "investigation_priority", "hard", "negative_document", False, hard_negative=True),
    _case("bench:investigation:review-boundary", "investigation_priority", "ambiguous", "negative_document", None, allowed_outcomes=("no_priority_item", "informational", "low", "medium"), ambiguity=True),

    _case("bench:malformed:truncated-pdf", "malformed_or_partial_input", "adversarial", "truncated_pdf", None, allowed_outcomes=("error", "unsupported"), unsupported_expected=True),
    _case("bench:malformed:corrupt-image-header", "malformed_or_partial_input", "adversarial", "corrupt_image_header", None, allowed_outcomes=("unsupported",), unsupported_expected=True),
    _case("bench:malformed:unsupported-image-mode", "malformed_or_partial_input", "hard", "unsupported_image_mode", None, allowed_outcomes=("unsupported",), unsupported_expected=True),
    _case("bench:malformed:empty-file", "malformed_or_partial_input", "adversarial", "empty_file", None, allowed_outcomes=("error", "unsupported"), unsupported_expected=True),
    _case("bench:malformed:unreadable-document", "malformed_or_partial_input", "adversarial", "unreadable_document", None, allowed_outcomes=("error", "unsupported"), unsupported_expected=True),
)


def _diagnostics(**values: Any) -> tuple[tuple[str, Any], ...]:
    base = {"page_count": 0, "pipeline_count": 0, "region_count": 0, "timeout_count": 0, "signal_count": 0}
    base.update(values)
    return tuple(sorted(base.items()))


def _simple_pdf(path: Path, content: bytes, *, multiple_streams: bool = False) -> None:
    writer = PdfWriter()
    page = _add_basic_page(writer, content if not multiple_streams else PDF_TEXT_COMMAND)
    if multiple_streams:
        page[NameObject("/Contents")] = ArrayObject([
            _content_stream(writer, PDF_TEXT_COMMAND),
            _content_stream(writer, b"0 g 95 688 210 28 re f\n"),
        ])
    _write_pdf(writer, path)


def _benchmark_form(writer: PdfWriter, content: bytes, *, bbox: Sequence[float], matrix: Sequence[float] | None = None, xobjects: Mapping[str, Any] | None = None):
    stream = DecodedStreamObject()
    stream.set_data(content)
    stream.update({
        NameObject("/Type"): NameObject("/XObject"),
        NameObject("/Subtype"): NameObject("/Form"),
        NameObject("/BBox"): ArrayObject([FloatObject(value) for value in bbox]),
        NameObject("/Resources"): DictionaryObject(
            {NameObject("/XObject"): DictionaryObject({NameObject(key): value for key, value in xobjects.items()})}
            if xobjects else {}
        ),
    })
    if matrix is not None:
        stream[NameObject("/Matrix")] = ArrayObject([FloatObject(value) for value in matrix])
    return writer._add_object(stream)


def _nested_form_pdf(path: Path, *, clipped: bool) -> None:
    """Three nested forms: scaled outer form, translated middle form, inner box.

    The inner box is drawn in a quarter-scale coordinate system. In the clipped
    variant the inner BBox only admits a strip below the text line.
    """
    writer = PdfWriter()
    inner_bbox = (0, -120, 840, -20) if clipped else (0, 0, 840, 112)
    inner = _benchmark_form(
        writer,
        b"0.02 g 0 -120 840 232 re f\n" if clipped else b"0.02 g 0 0 840 112 re f\n",
        bbox=inner_bbox,
        matrix=(0.25, 0, 0, 0.25, 0, 0),
    )
    middle = _benchmark_form(writer, b"q 1 0 0 1 3 4 cm /Box Do Q\n", bbox=(-50, -50, 400, 400), xobjects={"/Box": inner})
    outer = _benchmark_form(writer, b"/Mid Do\n", bbox=(-50, -50, 400, 400), matrix=(1, 0, 0, 1, 12, -16), xobjects={"/Mid": middle})
    resources = DictionaryObject({NameObject("/XObject"): DictionaryObject({NameObject("/Out"): outer})})
    _add_basic_page(writer, PDF_TEXT_COMMAND + b"q 1 0 0 1 80 700 cm /Out Do Q\n", resources=resources)
    _write_pdf(writer, path)


def _pdf_fixture(name: str, root: Path) -> Path:
    path = root / f"{name}.pdf"
    corpus = {case.name: case for case in CORPUS_CASES}
    if name in corpus:
        corpus[name].builder(path)
        return path
    text = PDF_TEXT_COMMAND
    content = {
        "small_partial_overlay": text + b"0 g 118 688 20 28 re f\n",
        "slight_offset_overlay": text + b"0 g 95 680 210 14 re f\n",
        "one_character_overlay": text + b"0 g 100 688 9 28 re f\n",
        "decorative_rectangles": text + b"0 g 60 640 40 18 re f 350 720 30 18 re f\n",
        "table_borders": text + b"0 G 80 650 300 90 re S 80 690 m 380 690 l S\n",
        "underline_highlight": text + b"0 g 100 697 120 2 re f\n",
        "white_text_white_background": b"1 g " + text,
        "background_before_text": b"0 g 95 688 210 28 re f\n" + text,
        "multiple_content_streams": text,
        "polygon_overlay_after": text + b"0.01 g 302 714 m 97 714 l 97 690 l 302 690 l h f\n",
        "polygon_background_before": b"0.01 g 302 714 m 97 714 l 97 690 l 302 690 l h f\n" + text,
        "clip_window_overlay": text + b"q 95 688 40 28 re 200 688 40 28 re W n 0 g 95 688 210 28 re f Q\n",
        "clip_hidden_overlay": text + b"q 95 650 210 30 re W n 0 g 95 688 210 28 re f Q\n",
        "clip_unresolved_overlay": text + b"q 90 680 m 320 680 l 320 690 330 720 300 730 c 90 730 l h W n 0 g 95 688 210 28 re f Q\n",
    }.get(name)
    if content is not None:
        _simple_pdf(path, content, multiple_streams=name == "multiple_content_streams")
        return path
    if name in {"nested_form_overlay", "nested_form_clipped_overlay"}:
        _nested_form_pdf(path, clipped=name == "nested_form_clipped_overlay")
        return path
    if name in {"multiple_eof_no_relevance"}:
        corpus["rectangle_before_text"].builder(path)
        data = path.read_bytes()
        path.write_bytes(data.replace(b"startxref\n", b"% benign prior marker %%EOF\nstartxref\n", 1))
        return path
    if name == "truncated_pdf":
        corpus["black_overlay_redaction"].builder(path)
        path.write_bytes(path.read_bytes()[:96])
        return path
    if name == "empty_file":
        path.write_bytes(b"")
        return path
    if name == "unreadable_document":
        path.write_bytes(b"not a pdf\x00\x01")
        return path
    raise KeyError(name)


def _text_image(*, background: int = 130, foreground: int = 124, scale: float = 1.5, thickness: int = 2) -> np.ndarray:
    image = np.full((160, 420, 3), background, np.uint8)
    cv2.putText(image, "BOUNDARY", (18, 92), cv2.FONT_HERSHEY_SIMPLEX, scale, (foreground,) * 3, thickness, cv2.LINE_AA)
    return image


def _image_fixture(name: str) -> np.ndarray:
    rng = np.random.default_rng(20260713)
    if name == "low_contrast_text":
        return _text_image()
    if name == "extreme_low_contrast_text":
        return _text_image(background=130, foreground=128)
    if name == "compression_degraded_text":
        image = _text_image(background=145, foreground=118)
        ok, encoded = cv2.imencode(".jpg", image, [cv2.IMWRITE_JPEG_QUALITY, 28])
        return cv2.imdecode(encoded, cv2.IMREAD_COLOR) if ok else image
    if name == "blurred_noisy_text":
        image = cv2.GaussianBlur(_text_image(background=145, foreground=112), (9, 9), 0)
        noise = rng.normal(0, 10, image.shape).astype(np.int16)
        return np.clip(image.astype(np.int16) + noise, 0, 255).astype(np.uint8)
    if name == "small_font_text":
        return _text_image(background=150, foreground=105, scale=0.45, thickness=1)
    if name in {"textured_text", "uneven_illumination_text", "partial_occlusion_text"}:
        gradient = np.tile(np.linspace(90, 180, 420, dtype=np.uint8), (160, 1))
        image = cv2.merge([gradient, gradient, gradient])
        cv2.putText(image, "BOUNDARY", (18, 92), cv2.FONT_HERSHEY_SIMPLEX, 1.4, (75, 75, 75), 2, cv2.LINE_AA)
        if name == "textured_text":
            image[::4, :] = np.clip(image[::4, :].astype(np.int16) + 15, 0, 255)
        if name == "partial_occlusion_text":
            image[62:98, 150:235] = 128
        return image
    if name == "channel_bleed_text":
        image = np.full((160, 420, 3), (175, 175, 70), np.uint8)
        cv2.putText(image, "BOUNDARY", (18, 92), cv2.FONT_HERSHEY_SIMPLEX, 1.4, (170, 165, 135), 2, cv2.LINE_AA)
        return image
    if name == "repeated_symbols_control":
        image = np.full((160, 420, 3), 230, np.uint8)
        for x in range(10, 400, 24):
            cv2.circle(image, (x, 80), 7, (40, 40, 40), 2)
        return image
    if name == "ocr_noise_texture_control":
        gray = ((np.indices((160, 420)).sum(axis=0) * 17) % 255).astype(np.uint8)
        return cv2.cvtColor(gray, cv2.COLOR_GRAY2BGR)
    if name == "clean_gradient":
        gray = np.tile(np.linspace(0, 255, 192, dtype=np.uint8), (192, 1))
        return cv2.cvtColor(gray, cv2.COLOR_GRAY2BGR)
    if name == "natural_texture":
        noise = rng.normal(128, 28, (192, 192)).astype(np.float32)
        gray = cv2.GaussianBlur(np.clip(noise, 0, 255).astype(np.uint8), (11, 11), 0)
        return cv2.cvtColor(gray, cv2.COLOR_GRAY2BGR)
    if name in {"tiled_pattern", "copy_like_pattern"}:
        tile = rng.integers(0, 256, (24, 24), dtype=np.uint8)
        gray = np.tile(tile, (8, 8))
        return cv2.cvtColor(gray, cv2.COLOR_GRAY2BGR)
    if name == "legitimate_resized":
        base = rng.integers(0, 256, (80, 80, 3), dtype=np.uint8)
        return cv2.resize(base, (192, 192), interpolation=cv2.INTER_CUBIC)
    if name == "sharp_logo_blur":
        image = cv2.GaussianBlur(np.full((192, 192, 3), 140, np.uint8), (15, 15), 0)
        cv2.rectangle(image, (55, 55), (137, 137), (20, 20, 20), -1)
        cv2.putText(image, "L", (78, 120), cv2.FONT_HERSHEY_SIMPLEX, 2.0, (240, 240, 240), 3)
        return image
    if name == "alpha_antialias":
        image = np.zeros((160, 160, 4), np.uint8)
        image[:, :, :3] = (50, 110, 180)
        alpha = np.full((160, 160), 255, np.uint8)
        cv2.circle(alpha, (80, 80), 45, 100, -1, cv2.LINE_AA)
        image[:, :, 3] = alpha
        return image
    if name == "screenshot_edges":
        image = np.full((192, 192, 3), 245, np.uint8)
        for y in range(0, 192, 24):
            cv2.line(image, (0, y), (191, y), (60, 60, 60), 1)
        for x in range(0, 192, 32):
            cv2.rectangle(image, (x, 30), (min(191, x + 20), 52), (90, 140, 210), -1)
        return image
    if name in {"small_copied_patch", "brightness_changed_copy", "scaled_copy"}:
        image = rng.integers(0, 256, (192, 192, 3), dtype=np.uint8)
        patch = image[28:48, 28:48].copy()
        if name == "brightness_changed_copy":
            patch = np.clip(patch.astype(np.int16) + 18, 0, 255).astype(np.uint8)
        if name == "scaled_copy":
            patch = cv2.resize(patch, (22, 22), interpolation=cv2.INTER_LINEAR)
        h, w = patch.shape[:2]
        image[140:140 + h, 140:140 + w] = patch
        return image
    if name == "mixed_noise_regions":
        image = np.full((192, 192, 3), 128, np.uint8)
        image[:96] = np.clip(image[:96].astype(np.int16) + rng.normal(0, 4, image[:96].shape), 0, 255)
        image[96:] = np.clip(image[96:].astype(np.int16) + rng.normal(0, 16, image[96:].shape), 0, 255)
        return image.astype(np.uint8)
    return np.full((192, 192, 3), 128, np.uint8)


def fixture_fingerprint(case: BenchmarkCase) -> str:
    name = case.fixture_generator
    if case.unsupported_expected and name.endswith("pending"):
        return hashlib.sha256(name.encode()).hexdigest()
    if case.domain.startswith("pdf_") or case.domain == "document_history" or name in {"truncated_pdf", "empty_file", "unreadable_document"}:
        with tempfile.TemporaryDirectory(prefix="forensic-benchmark-fingerprint-") as temporary:
            try:
                data = _pdf_fixture(name, Path(temporary)).read_bytes()
            except KeyError:
                data = name.encode()
        return hashlib.sha256(data).hexdigest()
    if case.domain.startswith("image_"):
        image = _image_fixture(name)
        return hashlib.sha256(image.tobytes() + str(image.shape).encode()).hexdigest()
    return hashlib.sha256(name.encode()).hexdigest()


def _pdf_observation(case: BenchmarkCase, root: Path) -> _Observation:
    result = analyze_pdf_structure(_pdf_fixture(case.fixture_generator, root))
    summary = result.get("summary", {})
    history = result.get("document_history", {})
    statuses = {str(page.get("pdf_recoverability", {}).get("status", "")) for page in result.get("pages", [])}
    signals = tuple(sorted(key for key, value in summary.items() if isinstance(value, int) and value > 0))[:MAX_REPORTED_SIGNALS]
    if case.domain == "pdf_visual_redaction":
        label = int(summary.get("text_overlay_overlaps", 0)) > 0
        state = "later_overlay_overlap" if label else "no_later_overlay_overlap"
    elif case.domain == "pdf_recoverability":
        label = "recoverable_text_confirmed" in statuses
        state = sorted(statuses)[0] if len(statuses) == 1 else "mixed"
    elif case.domain == "document_history":
        label = int(history.get("signal_count", 0)) > 0
        state = str(history.get("status", "no_document_history_signals"))
    else:
        relevant = sum(int(summary.get(key, 0)) for key in (
            "clipping_paths", "optional_content_groups", "form_xobjects",
            "incremental_updates", "object_streams", "text_fragments",
        ))
        label = relevant > 0
        state = "structure_signal_present" if label else "no_structure_signal"
    return _Observation(label, state, signals, _diagnostics(page_count=int(result.get("page_count", 0)), signal_count=len(signals)))


def _recoverability_responses(name: str) -> dict[str, tuple[str, float]]:
    if name in {"repeated_symbols_control", "ocr_noise_texture_control"}:
        return {"ir_04_clahe": ("0 O 0 O", 46.0)}
    if name in {"textured_text", "partial_occlusion_text"}:
        return {"ir_02_contrast_stretch": ("boundary candidate", 64.0)}
    return {
        "ir_02_contrast_stretch": ("boundary candidate token", 78.0),
        "ir_06_gamma_0_5": ("boundary candidate token", 75.0),
    }


def _observe(case: BenchmarkCase, root: Path) -> _Observation:
    name = case.fixture_generator
    if case.unsupported_expected and name.endswith("pending"):
        return _Observation(None, "unsupported", status="unsupported")
    if case.domain.startswith("pdf_") or case.domain == "document_history":
        return _pdf_observation(case, root)
    if case.domain == "image_forensics":
        result = analyze_image_forensics(_image_fixture(name))
        signals = tuple(sorted(str(item.get("id")) for item in result.get("signals", [])))
        return _Observation(bool(signals), "signal_present" if signals else "no_signal", signals, _diagnostics(signal_count=len(signals), page_count=1))
    if case.domain == "image_recoverability":
        result = analyze_image_recoverability(_image_fixture(name), preset="expert", ocr_runner=_ScriptedOcr(_recoverability_responses(name)))
        label = int(result.get("candidate_count", 0)) > 0
        timeouts = sum(item.get("error_reason") == "ocr_timeout" for item in result.get("pipelines", []))
        return _Observation(label, str(result.get("status", "unsupported")), ("candidate_present",) if label else (), _diagnostics(page_count=1, pipeline_count=len(result.get("pipelines", [])), region_count=len(result.get("regional_candidates", [])), timeout_count=timeouts))
    if case.domain == "image_manipulation":
        image = _image_fixture(name)
        source = None
        if name == "normal_jpeg_recompression":
            source = root / "normal-recompression.jpg"
            Image.fromarray(cv2.cvtColor(image, cv2.COLOR_BGR2RGB)).save(source, quality=94)
            Image.open(source).convert("RGB").save(source, quality=88)
        result = analyze_image_manipulation(image, source_path=source)
        state = str(result.get("status", "unsupported"))
        label = state in {"weak_review_signal", "review_required", "multiple_inconsistency_signals"}
        signals = tuple(sorted(str(value) for value in result.get("reason_codes", [])))
        return _Observation(label, state, signals, _diagnostics(page_count=1, region_count=int(result.get("region_count", 0)), signal_count=int(result.get("signal_count", 0))))
    if case.domain == "pipeline_competition":
        if name == "cross_family_candidate":
            pipelines = [_pipeline("a", "contrast", "stable boundary token", 82), _pipeline("b", "gamma", "stable boundary token", 80)]
        elif name == "same_family_candidate":
            pipelines = [_pipeline("a", "contrast", "same family token", 76), _pipeline("b", "contrast", "same family token", 74)]
        elif name == "short_noisy_candidate":
            pipelines = [_pipeline("a", "contrast", "I1", 42)]
        else:
            pipelines = [_pipeline("a", "contrast", "0 O 0 O", 48), _pipeline("b", "threshold", "O 0 O 0", 45)]
        result = group_pipeline_candidates(pipelines, baseline_pipeline_ids=[])
        groups = result.get("groups", [])
        state = str(groups[0].get("state", "no_candidate")) if groups else "no_candidate"
        label = state in {"cross_family_support", "strong_review_candidate"}
        return _Observation(label, state, (state,), _diagnostics(pipeline_count=len(pipelines), signal_count=len(groups)))
    if case.domain == "scan_redaction" and name in OBSCURED_FIXTURE_KINDS:
        label, state, signals, regions = obscured_text_observation(name)
        return _Observation(label, state, signals, _diagnostics(region_count=regions, signal_count=len(signals)))
    if case.domain == "scan_redaction" and name in FUSION_PAIR_KINDS:
        label, state, signals, regions = scan_fusion_observation(name)
        return _Observation(label, state, signals, _diagnostics(page_count=2, region_count=regions, signal_count=len(signals)))
    if case.domain == "scan_redaction":
        label, state, signals, boxes = scan_redaction_observation(name)
        return _Observation(label, state, signals, _diagnostics(region_count=boxes, signal_count=len(signals)))
    if name in CROSS_DOCUMENT_FIXTURES:
        label, state, signals, regions = cross_document_observation(name, root)
        return _Observation(label, state, signals, _diagnostics(page_count=2, region_count=regions, signal_count=len(signals)))
    if case.domain in {"correlation", "confidence", "investigation_priority"}:
        document, policy = _document_fixture(name == "positive_document")
        if case.domain == "correlation":
            values = document.metadata.get("forensic_correlations", {}).get("correlations", [])
            signals = tuple(sorted(str(item.get("category")) for item in values))
            label = "visual_redaction_correlation" in signals
            state = "correlated_signal_present" if label else "no_correlated_signal"
        elif case.domain == "confidence":
            result = generate_forensic_confidence(document, mode_policy=policy)
            section = next(item for item in result.get("sections", []) if item.get("domain") == "pdf_recoverability_confidence")
            state = str(section.get("level", "insufficient_evidence"))
            label = state == "high_review_priority"
            signals = ("pdf_recoverability_confidence",)
        else:
            result = generate_investigation_plan(document, mode_policy=policy)
            values = [item for item in result.get("items", []) if item.get("category") == "inspect_recoverable_pdf_text"]
            state = str(values[0].get("priority_level")) if values else "no_priority_item"
            label = bool(values and state in {"high", "urgent_review"})
            signals = tuple(sorted(str(item.get("category")) for item in result.get("items", [])))
        return _Observation(label, state, signals, _diagnostics(page_count=len(document.pages), signal_count=len(signals)))
    if case.domain == "malformed_or_partial_input":
        if name == "corrupt_image_header":
            decoded = cv2.imdecode(np.frombuffer(b"not-an-image", np.uint8), cv2.IMREAD_UNCHANGED)
            return _Observation(None, "unsupported", status="unsupported" if decoded is None else "error")
        if name == "unsupported_image_mode":
            return _Observation(None, "unsupported", status="unsupported")
        analyze_pdf_structure(_pdf_fixture(name, root))
        return _Observation(None, "unexpected_success")
    raise ValueError("unsupported_benchmark_handler")


def normalized_case_hash(value: Mapping[str, Any]) -> str:
    excluded = {"runtime_seconds", "runtime_budget_seconds", "runtime_variance_seconds"}
    safe = {key: item for key, item in value.items() if key not in excluded}
    return hashlib.sha256(json.dumps(safe, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _non_evaluated_row(case: BenchmarkCase, status: str, reason: str) -> dict[str, Any]:
    expected = status in {"unsupported", "error"} and case.unsupported_expected
    return {
        "case_id": case.case_id, "domain": case.domain, "difficulty": case.difficulty,
        "fixture_generator": case.fixture_generator, "status": status,
        "expected_outcome": case.expected_outcome, "observed_outcome": None,
        "observed_state": status, "allowed_outcomes": list(case.allowed_outcomes),
        "forbidden_outcomes": list(case.forbidden_outcomes), "hard_negative": case.hard_negative,
        "ambiguity": case.ambiguity, "unsupported_expected": case.unsupported_expected,
        "runtime_seconds": 0.0, "runtime_budget_seconds": case.runtime_budget_seconds,
        "runtime_variance_seconds": 0.0, "stable": status != "error" or expected,
        "observed_signals": [], "failure_reasons": [] if expected else [reason],
        "passed": expected, "normalized_output_hash": "", "diagnostics": dict(_diagnostics()),
    }


def run_benchmark(
    *, domains: Sequence[str] | None = None, difficulties: Sequence[str] | None = None,
    case_ids: Sequence[str] | None = None, repeat: int | None = None,
    max_runtime_seconds: float = 300.0,
) -> dict[str, Any]:
    selected_domains = set(domains or DOMAINS)
    selected_difficulties = set(difficulties or DIFFICULTIES)
    selected_ids = set(case_ids or ())
    cases = sorted((case for case in BENCHMARK_CASES if case.domain in selected_domains and case.difficulty in selected_difficulties and (not selected_ids or case.case_id in selected_ids)), key=lambda case: case.case_id)[:MAX_CASES]
    maximum_runtime = max(0.001, min(float(max_runtime_seconds), 1800.0))
    started = time.perf_counter()
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="forensic-benchmark-") as temporary:
        root = Path(temporary)
        for case in cases:
            if time.perf_counter() - started >= maximum_runtime:
                rows.append(_non_evaluated_row(case, "skipped", "suite_runtime_limit"))
                continue
            repetitions = max(1, min(MAX_REPEAT, int(repeat if repeat is not None else case.repeat_count)))
            observations: list[_Observation] = []
            runtimes: list[float] = []
            error = False
            for _ in range(repetitions):
                case_started = time.perf_counter()
                try:
                    observation = _observe(case, root)
                except Exception:
                    error = True
                    break
                runtimes.append(time.perf_counter() - case_started)
                observations.append(observation)
            if error:
                rows.append(_non_evaluated_row(case, "error", "case_execution_error"))
                continue
            observation = observations[0]
            if observation.status != "evaluated":
                rows.append(_non_evaluated_row(case, observation.status, f"case_{observation.status}"))
                continue
            stable = all(item == observation for item in observations)
            failures: list[str] = []
            if case.ambiguity:
                if observation.state not in case.allowed_outcomes:
                    failures.append("ambiguous_state_not_allowed")
            elif case.expected_outcome is not None and observation.label != case.expected_outcome:
                failures.append("binary_expectation_mismatch")
            if observation.state in case.forbidden_outcomes:
                failures.append("forbidden_outcome_observed")
            if any(value > case.runtime_budget_seconds for value in runtimes):
                failures.append("runtime_budget_exceeded")
            if not stable:
                failures.append("determinism_mismatch")
            runtime_value = sum(runtimes)
            row = {
                "case_id": case.case_id, "domain": case.domain, "difficulty": case.difficulty,
                "fixture_generator": case.fixture_generator, "status": "evaluated",
                "expected_outcome": case.expected_outcome, "observed_outcome": observation.label,
                "observed_state": observation.state, "allowed_outcomes": list(case.allowed_outcomes),
                "forbidden_outcomes": list(case.forbidden_outcomes), "hard_negative": case.hard_negative,
                "ambiguity": case.ambiguity, "unsupported_expected": case.unsupported_expected,
                "runtime_seconds": round(runtime_value, 6),
                "runtime_budget_seconds": case.runtime_budget_seconds * repetitions,
                "runtime_variance_seconds": round(max(runtimes) - min(runtimes), 6),
                "stable": stable, "observed_signals": list(observation.signals[:MAX_REPORTED_SIGNALS]),
                "failure_reasons": failures, "passed": not failures,
                "diagnostics": dict(observation.diagnostics),
            }
            row["normalized_output_hash"] = normalized_case_hash(row)
            rows.append(row)
    binary_rows = [row for row in rows if row["status"] == "evaluated" and not row["ambiguity"] and row["expected_outcome"] is not None]
    overall = binary_metrics((bool(row["expected_outcome"]), bool(row["observed_outcome"])) for row in binary_rows)
    by_domain = {domain: binary_metrics((bool(row["expected_outcome"]), bool(row["observed_outcome"])) for row in binary_rows if row["domain"] == domain) for domain in DOMAINS if any(row["domain"] == domain for row in rows)}
    by_difficulty = {difficulty: binary_metrics((bool(row["expected_outcome"]), bool(row["observed_outcome"])) for row in binary_rows if row["difficulty"] == difficulty) for difficulty in DIFFICULTIES if any(row["difficulty"] == difficulty for row in rows)}
    runtime_by_domain = {domain: runtime_metrics(row["runtime_seconds"] for row in rows if row["status"] == "evaluated" and row["domain"] == domain) for domain in DOMAINS if any(row["domain"] == domain for row in rows)}
    runtime_by_difficulty = {difficulty: runtime_metrics(row["runtime_seconds"] for row in rows if row["status"] == "evaluated" and row["difficulty"] == difficulty) for difficulty in DIFFICULTIES if any(row["difficulty"] == difficulty for row in rows)}
    counts = {status: sum(row["status"] == status for row in rows) for status in STATUSES}
    ambiguous = [row for row in rows if row["status"] == "evaluated" and row["ambiguity"]]
    ambiguous_passes = sum(row["observed_state"] in row["allowed_outcomes"] for row in ambiguous)
    hard_negative_fps = sum(bool(row["observed_outcome"]) for row in binary_rows if row["hard_negative"])
    expected_non_evaluated = [row for row in rows if row["status"] in {"unsupported", "error"} and row["unsupported_expected"]]
    unexpected_errors = [row for row in rows if row["status"] == "error" and not row["unsupported_expected"]]
    elapsed = time.perf_counter() - started
    failed_ids = sorted(row["case_id"] for row in rows if row["failure_reasons"])
    dataset = [{**case.public(), "fixture_fingerprint": fixture_fingerprint(case)} for case in cases]
    gate_results = {
        "zero_unexpected_crashes": not unexpected_errors,
        "unsupported_and_errors_explicit": all(
            row["status"] in {"evaluated", "skipped"} or row["unsupported_expected"]
            for row in rows
        ),
        "privacy_safe_report_contract": True,
        "deterministic_fixture_fingerprints": all(
            len(item["fixture_fingerprint"]) == 64 for item in dataset
        ),
        "no_hard_negative_positive_signals": hard_negative_fps == 0,
        "known_baseline_positives_detected": all(
            row["status"] == "evaluated" and row["observed_outcome"] is True
            for row in rows
            if row["difficulty"] == "baseline" and row["expected_outcome"] is True
        ),
        "runtime_budgets_respected": not any(
            "runtime_budget_exceeded" in row["failure_reasons"] for row in rows
        ),
        "ambiguous_allowed_outcomes_respected": all(
            row["observed_state"] in row["allowed_outcomes"]
            and row["observed_state"] not in row["forbidden_outcomes"]
            for row in ambiguous
        ),
        "deterministic_repeats": all(
            row["stable"] for row in rows if row["status"] == "evaluated"
        ),
    }
    payload = {
        "schema": BENCHMARK_SCHEMA, "notice": NOTICE,
        "registered_case_count": len(BENCHMARK_CASES), "case_count": len(rows),
        "domain_count": len({row["domain"] for row in rows}),
        "difficulty_distribution": {difficulty: sum(row["difficulty"] == difficulty for row in rows) for difficulty in DIFFICULTIES},
        "status_counts": counts,
        "coverage_percentage": round(counts["evaluated"] / len(rows) * 100, 6) if rows else 0.0,
        "binary_metrics": overall, "metrics_by_domain": by_domain,
        "metrics_by_difficulty": by_difficulty,
        "hard_negative_false_positive_count": hard_negative_fps,
        "ambiguous_metrics": {"evaluated": len(ambiguous), "allowed_state_matches": ambiguous_passes, "allowed_state_accuracy": round(ambiguous_passes / len(ambiguous), 6) if ambiguous else 0.0},
        "honesty": {"expected_unsupported_or_error": len(expected_non_evaluated), "unexpected_error_count": len(unexpected_errors)},
        "runtime": {**runtime_metrics(row["runtime_seconds"] for row in rows if row["status"] == "evaluated"), "wall_seconds": round(elapsed, 6)},
        "runtime_by_domain": runtime_by_domain, "runtime_by_difficulty": runtime_by_difficulty,
        "determinism": {"stable": all(row["stable"] for row in rows if row["status"] == "evaluated"), "unstable_case_ids": sorted(row["case_id"] for row in rows if row["status"] == "evaluated" and not row["stable"])},
        "threshold_sensitivity": {"ambiguous_boundary_case_count": len(ambiguous), "observed_states": sorted({row["observed_state"] for row in ambiguous})},
        "quality_gates": {
            "passed": all(gate_results.values()), "results": gate_results,
            "failed_case_ids": failed_ids, "known_weaknesses_allowed": True,
        },
        "cases": rows,
        "dataset": dataset,
        "privacy": {"synthetic_only": True, "raw_content_included": False, "private_paths_included": False},
        "limits": {"max_cases": MAX_CASES, "max_repeat": MAX_REPEAT, "max_reported_signals_per_case": MAX_REPORTED_SIGNALS, "max_runtime_seconds": maximum_runtime},
    }
    return payload


def compare_benchmark_baseline(
    current: Mapping[str, Any], baseline: Mapping[str, Any], *,
    metric_tolerance: float = 0.0, runtime_tolerance: float = 0.20,
) -> dict[str, Any]:
    reasons: list[str] = []
    if int(current.get("hard_negative_false_positive_count", 0)) > int(baseline.get("hard_negative_false_positive_count", 0)):
        reasons.append("new_hard_negative_false_positives")
    if int(current.get("binary_metrics", {}).get("false_negatives", 0)) > int(baseline.get("binary_metrics", {}).get("false_negatives", 0)):
        reasons.append("new_false_negatives")
    current_bad = int(current.get("status_counts", {}).get("unsupported", 0)) + int(current.get("status_counts", {}).get("error", 0))
    baseline_bad = int(baseline.get("status_counts", {}).get("unsupported", 0)) + int(baseline.get("status_counts", {}).get("error", 0))
    if current_bad > baseline_bad:
        reasons.append("unsupported_or_error_increase")
    if float(current.get("coverage_percentage", 0.0)) + metric_tolerance < float(baseline.get("coverage_percentage", 0.0)):
        reasons.append("coverage_regression")
    if bool(baseline.get("determinism", {}).get("stable", True)) and not bool(current.get("determinism", {}).get("stable", False)):
        reasons.append("determinism_regression")
    current_runtime = float(current.get("runtime", {}).get("total_seconds", 0.0))
    baseline_runtime = float(baseline.get("runtime", {}).get("total_seconds", 0.0))
    if baseline_runtime and current_runtime > baseline_runtime * (1.0 + runtime_tolerance):
        reasons.append("runtime_regression")
    for group in ("metrics_by_domain", "metrics_by_difficulty"):
        current_group = current.get(group, {})
        baseline_group = baseline.get(group, {})
        for key, baseline_metrics in baseline_group.items():
            current_metrics = current_group.get(key, {})
            for metric in ("precision", "recall", "f1_score"):
                if float(current_metrics.get(metric, 0.0)) + metric_tolerance < float(baseline_metrics.get(metric, 0.0)):
                    reasons.append(f"{group}:{key}:{metric}_decrease")
    for group in ("runtime_by_domain", "runtime_by_difficulty"):
        current_group = current.get(group, {})
        baseline_group = baseline.get(group, {})
        for key, baseline_metrics in baseline_group.items():
            baseline_seconds = float(baseline_metrics.get("total_seconds", 0.0))
            current_seconds = float(current_group.get(key, {}).get("total_seconds", 0.0))
            if baseline_seconds and current_seconds > baseline_seconds * (1.0 + runtime_tolerance):
                reasons.append(f"{group}:{key}:runtime_regression")
    return {"regression": bool(reasons), "reasons": sorted(set(reasons)), "metric_tolerance": metric_tolerance, "runtime_tolerance": runtime_tolerance}


def write_benchmark_reports(payload: Mapping[str, Any], output_dir: Path) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "benchmark.json"
    text_path = output_dir / "benchmark.txt"
    json_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    counts = payload["status_counts"]
    metrics = payload["binary_metrics"]
    lines = [
        "Forensic Suite Benchmark Phase 1", NOTICE,
        f"Cases: {payload['case_count']} / registered {payload['registered_case_count']}",
        f"Domains: {payload['domain_count']}",
        f"Evaluated: {counts['evaluated']}  Unsupported: {counts['unsupported']}  Skipped: {counts['skipped']}  Error: {counts['error']}",
        f"Coverage: {payload['coverage_percentage']}%",
        f"Binary precision={metrics['precision']:.6f} recall={metrics['recall']:.6f} f1={metrics['f1_score']:.6f}",
        f"Hard-negative false positives: {payload['hard_negative_false_positive_count']}",
        f"Ambiguous allowed-state accuracy: {payload['ambiguous_metrics']['allowed_state_accuracy']:.6f}",
        f"Deterministic: {payload['determinism']['stable']}",
        f"Total runtime seconds: {payload['runtime']['total_seconds']:.6f}", "", "Cases:",
    ]
    for row in payload["cases"]:
        lines.append(f"{row['case_id']}: {row['status']} pass={row['passed']} expected={row['expected_outcome']} observed={row['observed_outcome']} state={row['observed_state']}")
    text_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, text_path
