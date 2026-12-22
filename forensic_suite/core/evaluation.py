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

from forensic_suite.core.cross_document import analyze_cross_document_set
from forensic_suite.core.scan_redaction_fixtures import SCAN_FIXTURE_KINDS, build_scan_page
from forensic_suite.core.scan_fusion_fixtures import FUSION_PAIR_KINDS, build_fusion_pair
from forensic_suite.core.obscured_text_fixtures import OBSCURED_FIXTURE_KINDS, build_obscured_page
from forensic_suite.engines.scan_redaction import analyze_scan_redactions
from forensic_suite.core.document_results import DocumentAnalysisResult, PageAnalysisResult
from forensic_suite.core.evaluation_metrics import binary_metrics, multiclass_metrics, runtime_metrics
from forensic_suite.core.forensic_confidence import generate_forensic_confidence
from forensic_suite.core.forensic_correlation import generate_forensic_correlations
from forensic_suite.core.forensic_explanations import generate_forensic_explanations
from forensic_suite.core.forensic_mode import forensic_mode_policy
from forensic_suite.core.investigation_engine import generate_investigation_plan
from forensic_suite.core.pdf_validation_corpus import CORPUS_CASES, build_document_version_pdf
from forensic_suite.core.pipeline_competition import group_pipeline_candidates
from forensic_suite.engines.image_forensics import analyze_image_forensics
from forensic_suite.engines.image_manipulation import analyze_image_manipulation
from forensic_suite.engines.image_recoverability import analyze_image_recoverability, pipeline_ids
from forensic_suite.engines.pdf_structure import analyze_pdf_structure


EVALUATION_SCHEMA = "forensic_evaluation_v1"
DOMAINS = (
    "pdf_visual_redaction", "pdf_recoverability", "pdf_document_history",
    "image_forensics", "image_recoverability", "image_manipulation",
    "pipeline_competition", "correlation", "confidence", "investigation_priority",
    "scan_redaction",
)
STATUSES = ("evaluated", "unsupported", "skipped", "error")
NOTICE = (
    "Evaluation measures deterministic technical signals against synthetic fixture "
    "expectations. It does not establish proof, intent, legal conclusions, or forensic certainty."
)
MAX_CASES = 128
MAX_REPEAT = 5
MAX_REPORTED_SIGNALS = 24
DEFAULT_RUNTIME_BUDGET = 10.0


@dataclass(frozen=True)
class EvaluationCase:
    case_id: str
    domain: str
    fixture_name: str
    outcome_type: str
    expected_label: bool | None
    expected_signal_types: tuple[str, ...] = ()
    forbidden_signal_types: tuple[str, ...] = ()
    expected_page_or_region_count: int | None = None
    expected_review_state: str | None = None
    allowed_review_states: tuple[str, ...] = ()
    negative_control: bool = False
    runtime_budget_seconds: float = DEFAULT_RUNTIME_BUDGET
    supported: bool = True

    @property
    def fingerprint(self) -> str:
        payload = asdict(self)
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    def public(self) -> dict[str, Any]:
        value = asdict(self)
        value["deterministic_fingerprint"] = self.fingerprint
        return value


@dataclass(frozen=True)
class _Observation:
    label: bool
    state: str
    signal_types: tuple[str, ...]
    diagnostics: tuple[tuple[str, Any], ...]

    def public_diagnostics(self) -> dict[str, Any]:
        return dict(self.diagnostics)


def _case(
    case_id: str,
    domain: str,
    fixture: str,
    outcome_type: str,
    expected: bool | None,
    **kwargs: Any,
) -> EvaluationCase:
    return EvaluationCase(case_id, domain, fixture, outcome_type, expected, **kwargs)


EVALUATION_CASES: tuple[EvaluationCase, ...] = (
    _case("eval:pdf-visual:black-overlay", "pdf_visual_redaction", "black_overlay_redaction", "visual_redaction_signal", True, expected_signal_types=("later_overlay_overlap",), expected_page_or_region_count=1),
    _case("eval:pdf-visual:polygon-overlay", "pdf_visual_redaction", "polygon_overlay_redaction", "visual_redaction_signal", True, expected_signal_types=("later_overlay_overlap",), expected_page_or_region_count=1),
    _case("eval:pdf-visual:white-overlay", "pdf_visual_redaction", "white_overlay_redaction", "visual_redaction_signal", True, expected_signal_types=("later_overlay_overlap",), expected_page_or_region_count=1),
    _case("eval:pdf-visual:rectangle-after", "pdf_visual_redaction", "rectangle_after_text", "visual_redaction_signal", True, expected_signal_types=("later_overlay_overlap",), expected_page_or_region_count=1),
    _case("eval:pdf-visual:rectangle-before", "pdf_visual_redaction", "rectangle_before_text", "visual_redaction_signal", False, forbidden_signal_types=("later_overlay_overlap",), negative_control=True),
    _case("eval:pdf-visual:transparent", "pdf_visual_redaction", "transparent_rectangle", "visual_redaction_signal", False, expected_signal_types=("transparency_state",), forbidden_signal_types=("later_overlay_overlap",), negative_control=True),
    _case("eval:pdf-visual:form-xobject", "pdf_visual_redaction", "form_xobject_overlay", "visual_redaction_signal", True, expected_signal_types=("form_xobject", "later_overlay_overlap"), expected_page_or_region_count=1),
    _case("eval:pdf-visual:clip-hidden-overlay", "pdf_visual_redaction", "clipping_hidden_overlay", "visual_redaction_signal", False, forbidden_signal_types=("later_overlay_overlap",), negative_control=True),
    _case("eval:pdf-visual:form-xobject-background", "pdf_visual_redaction", "form_xobject_background", "visual_redaction_signal", False, expected_signal_types=("form_xobject",), forbidden_signal_types=("later_overlay_overlap",), negative_control=True),
    _case("eval:pdf-visual:layers-ocg", "pdf_visual_redaction", "optional_content_group_marker", "visual_redaction_signal", True, expected_signal_types=("later_overlay_overlap", "optional_content_group"), expected_page_or_region_count=1),

    _case("eval:pdf-recovery:black-overlay", "pdf_recoverability", "black_overlay_redaction", "recoverable_text_present", True, expected_signal_types=("recoverable_text_confirmed",), expected_review_state="recoverable_text_confirmed"),
    _case("eval:pdf-recovery:polygon-overlay", "pdf_recoverability", "polygon_overlay_redaction", "recoverable_text_present", True, expected_signal_types=("recoverable_text_confirmed",), expected_review_state="recoverable_text_confirmed"),
    _case("eval:pdf-recovery:white-overlay", "pdf_recoverability", "white_overlay_redaction", "recoverable_text_present", True, expected_signal_types=("recoverable_text_confirmed",), expected_review_state="recoverable_text_confirmed"),
    _case("eval:pdf-recovery:rectangle-after", "pdf_recoverability", "rectangle_after_text", "recoverable_text_present", True, expected_signal_types=("recoverable_text_confirmed",), expected_review_state="recoverable_text_confirmed"),
    _case("eval:pdf-recovery:rectangle-before", "pdf_recoverability", "rectangle_before_text", "recoverable_text_present", False, expected_review_state="no_recoverable_content_detected", negative_control=True),
    _case("eval:pdf-recovery:transparent", "pdf_recoverability", "transparent_rectangle", "recoverable_text_present", False, expected_signal_types=("possible_recoverable_text",), expected_review_state="possible_recoverable_text", negative_control=True),
    _case("eval:pdf-recovery:form-xobject", "pdf_recoverability", "form_xobject_overlay", "recoverable_text_present", True, expected_signal_types=("recoverable_text_confirmed",), expected_review_state="recoverable_text_confirmed"),
    _case("eval:pdf-recovery:clip-hidden-overlay", "pdf_recoverability", "clipping_hidden_overlay", "recoverable_text_present", False, expected_review_state="no_recoverable_content_detected", negative_control=True),
    _case("eval:pdf-recovery:form-xobject-background", "pdf_recoverability", "form_xobject_background", "recoverable_text_present", False, expected_review_state="no_recoverable_content_detected", negative_control=True),
    _case("eval:pdf-recovery:layers-ocg", "pdf_recoverability", "optional_content_group_marker", "recoverable_text_present", True, expected_signal_types=("recoverable_text_confirmed",), expected_review_state="recoverable_text_confirmed"),

    _case("eval:pdf-history:incremental-update", "pdf_document_history", "synthetic_incremental_update", "document_history_signal", True, expected_signal_types=("incremental_update",)),
    _case("eval:pdf-history:embedded-file", "pdf_document_history", "embedded_file_marker", "document_history_signal", True, expected_signal_types=("embedded_file",), forbidden_signal_types=("embedded_document_attachment",)),
    _case("eval:pdf-history:document-attachment", "pdf_document_history", "attached_source_document", "document_history_signal", True, expected_signal_types=("embedded_file", "embedded_document_attachment")),
    _case("eval:pdf-history:external-file-reference", "pdf_document_history", "external_attachment_reference", "document_history_signal", True, expected_signal_types=("external_file_reference",), forbidden_signal_types=("embedded_document_attachment",)),
    _case("eval:pdf-history:javascript-action", "pdf_document_history", "document_javascript_action_marker", "document_history_signal", True, expected_signal_types=("active_content",)),
    _case("eval:pdf-history:metadata-inconsistency", "pdf_document_history", "metadata_timestamp_inconsistency", "document_history_signal", True, expected_signal_types=("timestamp_inconsistency",)),
    _case("eval:pdf-history:plain-control", "pdf_document_history", "rectangle_before_text", "document_history_signal", False, negative_control=True),

    _case("eval:image-forensics:solid-control", "image_forensics", "solid_no_text_control", "image_forensics_signal", True, expected_signal_types=("very_low_entropy",)),
    _case("eval:image-forensics:low-contrast", "image_forensics", "low_contrast_text", "image_forensics_signal", True, expected_signal_types=("low_contrast",)),
    _case("eval:image-forensics:channel-specific", "image_forensics", "channel_specific_text", "image_forensics_signal", True, expected_signal_types=("channel_imbalance",)),
    _case("eval:image-forensics:noisy-control", "image_forensics", "noisy_false_positive_control", "image_forensics_signal", True, expected_signal_types=("high_edge_density",), forbidden_signal_types=("very_low_entropy",)),

    _case("eval:image-recovery:low-contrast", "image_recoverability", "low_contrast_text", "image_recoverability_candidate", True, expected_signal_types=("candidate_present",), allowed_review_states=("possible_recovery", "weak_candidate", "multi_pipeline_support")),
    _case("eval:image-recovery:channel-specific", "image_recoverability", "channel_specific_text", "image_recoverability_candidate", True, expected_signal_types=("candidate_present",), allowed_review_states=("possible_recovery", "weak_candidate", "multi_pipeline_support")),
    _case("eval:image-recovery:solid-control", "image_recoverability", "solid_no_text_control", "image_recoverability_candidate", False, expected_review_state="no_improvement", negative_control=True),
    _case("eval:image-recovery:noisy-control", "image_recoverability", "noisy_false_positive_control", "image_recoverability_candidate", False, expected_review_state="no_improvement", negative_control=True),

    _case("eval:image-manipulation:copied-patch", "image_manipulation", "copied_patch", "image_manipulation_review_signal", True, expected_signal_types=("copy_move_candidate",), allowed_review_states=("weak_review_signal", "review_required", "multiple_inconsistency_signals"), runtime_budget_seconds=15.0),
    _case("eval:image-manipulation:repeated-texture", "image_manipulation", "repeated_texture_control", "image_manipulation_review_signal", False, forbidden_signal_types=("copy_move_candidate",), negative_control=True, runtime_budget_seconds=15.0),
    _case("eval:image-manipulation:alpha-boundary", "image_manipulation", "alpha_boundary", "image_manipulation_review_signal", True, expected_signal_types=("alpha_channel_present",), allowed_review_states=("weak_review_signal", "review_required", "multiple_inconsistency_signals")),
    _case("eval:image-manipulation:resampling", "image_manipulation", "resampling_fixture", "image_manipulation_review_signal", True, expected_signal_types=("resampling_signal",), allowed_review_states=("weak_review_signal", "review_required", "multiple_inconsistency_signals")),
    _case("eval:image-manipulation:jpeg-control", "image_manipulation", "jpeg_clean_control", "image_manipulation_review_signal", False, negative_control=True),
    _case("eval:image-manipulation:jpeg-recompression", "image_manipulation", "jpeg_recompression_control", "image_manipulation_review_signal", False, negative_control=True),

    _case("eval:pipeline:cross-family", "pipeline_competition", "cross_family_candidate", "image_recoverability_candidate", True, expected_signal_types=("cross_family_support",), allowed_review_states=("cross_family_support", "strong_review_candidate")),
    _case("eval:pipeline:isolated", "pipeline_competition", "isolated_candidate", "image_recoverability_candidate", False, expected_signal_types=("isolated_candidate",), expected_review_state="isolated_candidate", negative_control=True),

    _case("eval:correlation:pdf-overlay", "correlation", "pdf_overlay_document", "correlated_signal_present", True, expected_signal_types=("visual_redaction_correlation",)),
    _case("eval:correlation:rectangle-before", "correlation", "rectangle_before_document", "correlated_signal_present", False, forbidden_signal_types=("visual_redaction_correlation",), negative_control=True),
    _case("eval:scan-redaction:dye-marker", "scan_redaction", "dye_marker_over_toner", "scan_redaction_structure", True, expected_signal_types=("scan_redaction_structure",), expected_review_state="structure_detected"),
    _case("eval:scan-redaction:backlit-photo", "scan_redaction", "dye_marker_backlit", "scan_redaction_structure", True, expected_signal_types=("scan_redaction_structure",)),
    _case("eval:scan-redaction:opaque-marker", "scan_redaction", "opaque_marker", "scan_redaction_structure", False, forbidden_signal_types=("scan_redaction_structure",), negative_control=True),
    _case("eval:scan-redaction:inverted-heading", "scan_redaction", "inverted_heading_bar", "scan_redaction_structure", False, forbidden_signal_types=("scan_redaction_structure",), negative_control=True),
    _case("eval:scan-redaction:pixelated-number", "scan_redaction", "pixelated_number_line", "scan_redaction_structure", True, expected_signal_types=("obscured_text_pixelated",), expected_review_state="pixelated_text"),
    _case("eval:scan-redaction:blurred-name", "scan_redaction", "blurred_name_line", "scan_redaction_structure", True, expected_signal_types=("obscured_text_blurred",), expected_review_state="blurred_text"),
    _case("eval:scan-redaction:plain-text", "scan_redaction", "plain_text_page", "scan_redaction_structure", False, forbidden_signal_types=("obscured_text_pixelated", "obscured_text_blurred"), negative_control=True),
    _case("eval:scan-redaction:fusion-light-cover", "scan_redaction", "light_cover_pair", "scan_redaction_structure", True, expected_signal_types=("scan_fusion_hidden_text",), expected_review_state="findings", runtime_budget_seconds=15.0),
    _case("eval:scan-redaction:fusion-opaque-backlit", "scan_redaction", "opaque_box_backlit_pair", "scan_redaction_structure", True, expected_signal_types=("scan_fusion_revealed_box",), runtime_budget_seconds=15.0),
    _case("eval:scan-redaction:fusion-back-side", "scan_redaction", "light_cover_back_side_only", "scan_redaction_structure", False, forbidden_signal_types=("scan_fusion_hidden_text", "scan_fusion_photo_only_text"), negative_control=True, runtime_budget_seconds=15.0),
    _case("eval:correlation:cross-document-disclosure", "correlation", "version_pair_disclosure", "correlated_signal_present", True, expected_signal_types=("version_disclosure",), expected_review_state="disclosure_detected"),
    _case("eval:correlation:cross-document-consistent", "correlation", "version_pair_consistent", "correlated_signal_present", False, forbidden_signal_types=("version_disclosure",), negative_control=True),
    _case("eval:correlation:cross-document-unrelated", "correlation", "unrelated_pair_same_layout", "correlated_signal_present", False, forbidden_signal_types=("version_disclosure",), negative_control=True),
    _case("eval:correlation:cross-document-white-box", "correlation", "version_pair_white_box", "correlated_signal_present", True, expected_signal_types=("version_disclosure",), expected_review_state="disclosure_detected"),
    _case("eval:correlation:cross-document-image-box", "correlation", "version_pair_image_box", "correlated_signal_present", True, expected_signal_types=("version_disclosure",), expected_review_state="disclosure_detected"),
    _case("eval:correlation:cross-document-shifted-layout", "correlation", "version_pair_shifted_layout", "correlated_signal_present", True, expected_signal_types=("version_disclosure",), expected_review_state="disclosure_detected"),
    _case("eval:correlation:cross-document-shifted-consistent", "correlation", "version_pair_shifted_consistent", "correlated_signal_present", False, forbidden_signal_types=("version_disclosure",), negative_control=True),
    _case("eval:confidence:pdf-overlay", "confidence", "pdf_overlay_document", "strong_review_priority", True, expected_review_state="high_review_priority"),
    _case("eval:confidence:rectangle-before", "confidence", "rectangle_before_document", "strong_review_priority", False, allowed_review_states=("insufficient_evidence", "low", "moderate"), negative_control=True),
    _case("eval:investigation:pdf-overlay", "investigation_priority", "pdf_overlay_document", "strong_review_priority", True, expected_signal_types=("inspect_recoverable_pdf_text",), allowed_review_states=("high", "urgent_review")),
    _case("eval:investigation:rectangle-before", "investigation_priority", "rectangle_before_document", "strong_review_priority", False, forbidden_signal_types=("inspect_recoverable_pdf_text",), negative_control=True),
)


def _pipeline(pipeline_id: str, family: str, token: str, confidence: float) -> dict[str, Any]:
    return {
        "pipeline_id": pipeline_id, "transformation_family": family, "status": "success",
        "text": token, "text_length": len(token), "word_count": 3,
        "mean_confidence": confidence, "high_confidence_token_count": 3,
        "text_sha256": hashlib.sha256(token.encode()).hexdigest(), "masked_preview": "ev********",
    }


def _image_fixture(name: str) -> np.ndarray:
    if name == "solid_no_text_control":
        return np.full((140, 420, 3), 128, np.uint8)
    if name == "low_contrast_text":
        image = np.full((140, 420, 3), 130, np.uint8)
        cv2.putText(image, "EVALUATE", (22, 84), cv2.FONT_HERSHEY_SIMPLEX, 1.7, (124, 124, 124), 3, cv2.LINE_AA)
        return image
    if name == "channel_specific_text":
        image = np.empty((140, 420, 3), np.uint8)
        image[:] = (180, 180, 20)
        cv2.putText(image, "CHANNEL", (22, 84), cv2.FONT_HERSHEY_SIMPLEX, 1.7, (180, 180, 180), 3, cv2.LINE_AA)
        return image
    if name == "noisy_false_positive_control":
        return np.random.default_rng(12345).integers(0, 256, (140, 420, 3), dtype=np.uint8)
    if name == "copied_patch":
        image = np.random.default_rng(20260710).integers(0, 256, (192, 192, 3), dtype=np.uint8)
        image[128:160, 128:160] = image[32:64, 32:64]
        return image
    if name == "repeated_texture_control":
        gray = np.tile(np.arange(192, dtype=np.uint8), (192, 1))
        return cv2.cvtColor(gray, cv2.COLOR_GRAY2BGR)
    if name == "alpha_boundary":
        image = np.zeros((120, 120, 4), dtype=np.uint8)
        image[:, :, :3], image[:, :, 3] = [40, 100, 180], 255
        image[30:90, 30:90, 3] = 80
        return image
    if name == "resampling_fixture":
        image = np.full((192, 192, 3), 128, np.uint8)
        base = np.indices((27, 27)).sum(axis=0) % 2 * 255
        resized = cv2.resize(
            base.astype(np.uint8),
            (72, 72),
            interpolation=cv2.INTER_CUBIC,
        )
        image[60:132, 60:132] = cv2.cvtColor(
            resized,
            cv2.COLOR_GRAY2BGR,
        )
        return image
    return np.full((180, 180, 3), 128, np.uint8)


class _ScriptedOcr:
    def __init__(self, responses: Mapping[str, tuple[str, float]]) -> None:
        self.responses = responses
        self.index = 0

    def __call__(self, _image: np.ndarray, *, max_width: int, timeout: float) -> dict[str, Any]:
        del max_width, timeout
        pipeline_id = pipeline_ids()[self.index]
        self.index += 1
        token, confidence = self.responses.get(pipeline_id, ("", 0.0))
        words = token.split()
        return {
            "text": token, "text_length": len(token), "word_count": len(words),
            "mean_confidence": confidence,
            "high_confidence_token_count": len(words) if confidence >= 70 else 0,
            "text_sha256": hashlib.sha256(token.encode()).hexdigest(),
            "masked_preview": "ev********" if token else "",
            "normalized_text": token.lower(), "tokens": words,
        }


def _diagnostics(*, page_count: int = 1, pipeline_count: int = 0, region_count: int = 0, timeout_count: int = 0, preset: str = "synthetic") -> tuple[tuple[str, Any], ...]:
    return tuple(sorted({
        "page_count": max(0, page_count), "pipeline_count": max(0, pipeline_count),
        "region_count": max(0, region_count), "timeout_count": max(0, timeout_count),
        "preset": preset,
    }.items()))


def _pdf_path(fixture_name: str, root: Path) -> Path:
    if fixture_name == "synthetic_incremental_update":
        base = next(value for value in CORPUS_CASES if value.name == "rectangle_before_text")
        path = root / "synthetic_incremental_update.pdf"
        base.builder(path)
        data = path.read_bytes()
        path.write_bytes(data.replace(b"startxref\n", b"% deterministic prior revision %%EOF\nstartxref\n", 1))
        return path
    corpus_case = next(value for value in CORPUS_CASES if value.name == fixture_name)
    path = root / f"{corpus_case.name}.pdf"
    corpus_case.builder(path)
    return path


def _pdf_observation(case: EvaluationCase, root: Path) -> _Observation:
    result = analyze_pdf_structure(_pdf_path(case.fixture_name, root))
    summary = result.get("summary", {})
    page_count = int(result.get("page_count", 0))
    signals: set[str] = set()
    if int(summary.get("text_overlay_overlaps", 0)):
        signals.add("later_overlay_overlap")
    if int(summary.get("transparency_states", 0)):
        signals.add("transparency_state")
    if int(summary.get("form_xobjects", 0)):
        signals.add("form_xobject")
    if int(summary.get("optional_content_groups", 0)):
        signals.add("optional_content_group")

    if case.domain == "pdf_visual_redaction":
        observed = "later_overlay_overlap" in signals
        state = "later_overlay_overlap" if observed else "no_later_overlay_overlap"
    elif case.domain == "pdf_recoverability":
        statuses = {str(page.get("pdf_recoverability", {}).get("status", "")) for page in result.get("pages", [])}
        signals.update(value for value in statuses if value)
        observed = "recoverable_text_confirmed" in statuses
        state = sorted(statuses)[0] if len(statuses) == 1 else "mixed"
    else:
        history = result.get("document_history", {})
        if int(history.get("incremental_revision_count", 0)):
            signals.add("incremental_update")
        if int(history.get("embedded_file_count", 0)):
            signals.add("embedded_file")
        if int(history.get("embedded_document_attachment_count", 0)):
            signals.add("embedded_document_attachment")
        if int(history.get("external_file_reference_count", 0)):
            signals.add("external_file_reference")
        if int(history.get("document_javascript_action_count", 0)):
            signals.add("active_content")
        if int(history.get("timestamp_inconsistency_count", 0)):
            signals.add("timestamp_inconsistency")
        observed = bool(signals)
        state = str(history.get("status", "no_document_history_signals"))
    return _Observation(observed, state, tuple(sorted(signals)), _diagnostics(page_count=page_count, preset="pdf_structure"))


def _document_fixture(positive: bool) -> tuple[DocumentAnalysisResult, Any]:
    if positive:
        pages = tuple(PageAnalysisResult(page_number=number, metadata={
            "pdf_structure": {"text_overlay_overlap_count": 1, "overlay_candidate_count": 1},
            "pdf_recoverability": {"status": "recoverable_text_confirmed", "fragment_count": 1, "trace_count": 2},
            "pdf_structure_risk": {"level": "suspicious", "score": 60},
        }) for number in range(1, 4))
        metadata = {
            "pdf_recoverability": {"status": "recoverable_text_confirmed", "recoverable_pages": [1, 2, 3], "fragment_count": 3, "trace_count": 6},
            "pdf_structure_risk": {"level": "suspicious", "score": 60},
        }
    else:
        pages = (PageAnalysisResult(page_number=1, metadata={
            "pdf_structure": {"overlay_candidate_count": 1},
            "pdf_recoverability": {"status": "no_recoverable_content_detected", "fragment_count": 0, "trace_count": 0},
        }),)
        metadata = {"pdf_recoverability": {"status": "no_recoverable_content_detected", "recoverable_pages": [], "fragment_count": 0, "trace_count": 0}}
    document = DocumentAnalysisResult.build(source_name="synthetic.pdf", pages=pages, expected_pages=len(pages), metadata=metadata)
    policy = forensic_mode_policy(forensic_mode=True)
    document.metadata["forensic_explanations"] = generate_forensic_explanations(document, mode_policy=policy)
    document.metadata["forensic_correlations"] = generate_forensic_correlations(document, mode_policy=policy)
    document.metadata["forensic_confidence"] = generate_forensic_confidence(document, mode_policy=policy)
    return document, policy


VERSION_FIXTURE_LINES = (
    "Vereinbarung zwischen Auftraggeber und Auftragnehmer",
    "Ansprechpartner Erika Beispiel",
    "Durchwahl 0301 555 0199",
    "Vergütung pauschal nach Anlage",
)
UNRELATED_FIXTURE_LINES = (
    "Protokoll der Sitzung des Gartenvereins",
    "Tagesordnung Wahl des Kassenwarts",
    "Termin naechste Sitzung im Herbst",
    "Anwesend sieben Mitglieder des Vorstands",
)
CROSS_DOCUMENT_FIXTURES = (
    "version_pair_disclosure",
    "version_pair_consistent",
    "unrelated_pair_same_layout",
    "version_pair_white_box",
    "version_pair_image_box",
    "version_pair_white_cells_edited",
    "version_pair_shifted_layout",
    "version_pair_reflowed_spacing",
    "version_pair_shifted_consistent",
    "version_pair_reflowed_edit",
)
_LINEAGE_ID = b"fixture-lineage!"


def cross_document_fixture_paths(name: str, root: Path) -> list[Path]:
    first = root / f"{name}-first.pdf"
    second = root / f"{name}-second.pdf"

    if name == "version_pair_disclosure":
        build_document_version_pdf(first, VERSION_FIXTURE_LINES, removed=(1, 2))
        build_document_version_pdf(second, VERSION_FIXTURE_LINES)
    elif name == "version_pair_consistent":
        build_document_version_pdf(first, VERSION_FIXTURE_LINES, removed=(1, 2))
        build_document_version_pdf(second, VERSION_FIXTURE_LINES, removed=(1,), covered=(2,))
    elif name == "unrelated_pair_same_layout":
        build_document_version_pdf(first, VERSION_FIXTURE_LINES, removed=(1, 2))
        build_document_version_pdf(second, UNRELATED_FIXTURE_LINES)
    elif name in {"version_pair_white_box", "version_pair_image_box"}:
        kind = "white" if name == "version_pair_white_box" else "image"
        build_document_version_pdf(first, VERSION_FIXTURE_LINES, removed=(1,), box_kind=kind, document_id=_LINEAGE_ID)
        build_document_version_pdf(second, VERSION_FIXTURE_LINES, document_id=_LINEAGE_ID)
    elif name == "version_pair_white_cells_edited":
        edited = (VERSION_FIXTURE_LINES[0], "Abschnitt vollstaendig neu formuliert", *VERSION_FIXTURE_LINES[2:])
        build_document_version_pdf(first, edited, background=(1, 2), document_id=_LINEAGE_ID)
        build_document_version_pdf(second, VERSION_FIXTURE_LINES, background=(1, 2), document_id=_LINEAGE_ID)
    elif name == "version_pair_shifted_layout":
        build_document_version_pdf(first, VERSION_FIXTURE_LINES, removed=(1,), document_id=_LINEAGE_ID)
        build_document_version_pdf(second, VERSION_FIXTURE_LINES, header_lines=("Entwurfsfassung",), x_offset=12, document_id=_LINEAGE_ID)
    elif name == "version_pair_reflowed_spacing":
        build_document_version_pdf(first, VERSION_FIXTURE_LINES, removed=(1, 2), document_id=_LINEAGE_ID)
        build_document_version_pdf(second, VERSION_FIXTURE_LINES, line_spacing=29, document_id=_LINEAGE_ID)
    elif name == "version_pair_shifted_consistent":
        build_document_version_pdf(first, VERSION_FIXTURE_LINES, removed=(1,), document_id=_LINEAGE_ID)
        build_document_version_pdf(second, VERSION_FIXTURE_LINES, removed=(1,), header_lines=("Entwurfsfassung",), line_spacing=27, document_id=_LINEAGE_ID)
    elif name == "version_pair_reflowed_edit":
        edited = (VERSION_FIXTURE_LINES[0], "Abschnitt vollstaendig neu formuliert", *VERSION_FIXTURE_LINES[2:])
        build_document_version_pdf(first, edited, document_id=_LINEAGE_ID)
        build_document_version_pdf(second, VERSION_FIXTURE_LINES, line_spacing=29, document_id=_LINEAGE_ID)
    else:
        raise KeyError(name)

    return [first, second]


def cross_document_observation(name: str, root: Path) -> tuple[bool, str, tuple[str, ...], int]:
    payload = analyze_cross_document_set(cross_document_fixture_paths(name, root))
    disclosed = payload["status"] == "disclosure_detected"
    signals = {
        code
        for pair in payload["pairs"]
        for code in pair["origin_evidence"]
    }

    if disclosed:
        signals.add("version_disclosure")

    return disclosed, str(payload["status"]), tuple(sorted(signals)), int(payload["disclosed_region_count"])


def scan_redaction_observation(name: str) -> tuple[bool, str, tuple[str, ...], int]:
    payload = analyze_scan_redactions(build_scan_page(name))
    status = str(payload["status"])
    signals = set()

    if status == "structure_detected":
        signals.add("scan_redaction_structure")
    elif status == "weak_structure":
        signals.add("scan_redaction_weak_structure")

    return status == "structure_detected", status, tuple(sorted(signals)), int(payload["box_count"])


def scan_fusion_observation(name: str) -> tuple[bool, str, tuple[str, ...], int]:
    """Second capture of the same page: does it reveal anything the scan hides?"""

    from forensic_suite.engines.scan_fusion import fuse_pair

    result = fuse_pair(*build_fusion_pair(name))
    signals = set()

    if not result["registered"]:
        return False, "not_registered", (), 0

    revealed = sum(box["photo_status"] == "structure_detected" and box["scan_status"] != "structure_detected" for box in result["boxes"])
    statuses = [region["status"] for region in result["hidden_regions"]]

    if revealed:
        signals.add("scan_fusion_revealed_box")
    if "hidden_text" in statuses:
        signals.add("scan_fusion_hidden_text")
    if "photo_only_text" in statuses:
        signals.add("scan_fusion_photo_only_text")
    if "back_side" in statuses:
        signals.add("scan_fusion_back_side")

    found = bool(signals - {"scan_fusion_back_side"})
    return found, "findings" if found else "pairs_without_findings", tuple(sorted(signals)), revealed + statuses.count("hidden_text")


def obscured_text_observation(name: str, **parameters: Any) -> tuple[bool, str, tuple[str, ...], int]:
    """Is a pixelated or blurred text region detected on the page?"""

    from forensic_suite.core.obscured_text import analyze_obscured_text

    payload = analyze_obscured_text(build_obscured_page(name, **parameters))
    signals = set()

    if payload["pixelated_count"]:
        signals.add("obscured_text_pixelated")
    if payload["blurred_count"]:
        signals.add("obscured_text_blurred")

    return bool(signals), str(payload["status"]), tuple(sorted(signals)), int(payload["region_count"])


def _observe(case: EvaluationCase, root: Path) -> _Observation:
    if case.fixture_name in OBSCURED_FIXTURE_KINDS:
        observed, state, signals, regions = obscured_text_observation(case.fixture_name)
        return _Observation(observed, state, signals, _diagnostics(region_count=regions, preset="obscured_text"))
    if case.fixture_name in FUSION_PAIR_KINDS:
        observed, state, signals, regions = scan_fusion_observation(case.fixture_name)
        return _Observation(observed, state, signals, _diagnostics(page_count=2, region_count=regions, preset="scan_fusion"))
    if case.fixture_name in SCAN_FIXTURE_KINDS:
        observed, state, signals, boxes = scan_redaction_observation(case.fixture_name)
        return _Observation(observed, state, signals, _diagnostics(region_count=boxes, preset="scan_redaction"))
    if case.fixture_name in CROSS_DOCUMENT_FIXTURES:
        observed, state, signals, regions = cross_document_observation(case.fixture_name, root)
        return _Observation(observed, state, signals, _diagnostics(page_count=2, region_count=regions, preset="cross_document"))
    if case.domain.startswith("pdf_"):
        return _pdf_observation(case, root)
    if case.domain == "image_forensics":
        result = analyze_image_forensics(_image_fixture(case.fixture_name))
        signals = tuple(sorted(str(item.get("id")) for item in result.get("signals", [])))
        expected = set(case.expected_signal_types)
        observed = bool(expected.intersection(signals)) if expected else bool(signals)
        return _Observation(observed, signals[0] if signals else "no_signal", signals, _diagnostics(preset="image_statistics"))
    if case.domain == "image_recoverability":
        responses: dict[str, tuple[str, float]] = {}
        if case.fixture_name == "low_contrast_text":
            responses["ir_02_contrast_stretch"] = ("evaluation candidate token", 88.0)
        elif case.fixture_name == "channel_specific_text":
            responses["ir_10_red_channel"] = ("evaluation channel token", 91.0)
        result = analyze_image_recoverability(_image_fixture(case.fixture_name), preset="expert", ocr_runner=_ScriptedOcr(responses))
        observed = int(result.get("candidate_count", 0)) > 0
        signals = ("candidate_present",) if observed else ()
        timeouts = sum(item.get("error_reason") == "ocr_timeout" for item in result.get("pipelines", []))
        return _Observation(observed, str(result.get("status", "unsupported")), signals, _diagnostics(pipeline_count=len(result.get("pipelines", [])), region_count=len(result.get("regional_candidates", [])), timeout_count=timeouts, preset="expert_scripted_ocr"))
    if case.domain == "pipeline_competition":
        if case.negative_control:
            pipelines = [_pipeline("ir_02_contrast", "contrast", "isolated evaluation token", 80.0)]
        else:
            pipelines = [_pipeline("ir_02_contrast", "contrast", "stable evaluation token", 86.0), _pipeline("ir_06_gamma", "gamma", "stable evaluation token", 84.0)]
        result = group_pipeline_candidates(pipelines, baseline_pipeline_ids=[])
        state = str(result.get("groups", [{}])[0].get("state", "no_candidate")) if result.get("groups") else "no_candidate"
        observed = state in {"cross_family_support", "strong_review_candidate"}
        return _Observation(observed, state, (state,), _diagnostics(pipeline_count=len(pipelines), preset="scripted_competition"))
    if case.domain == "image_manipulation":
        image = _image_fixture(case.fixture_name)
        source_path = None
        if case.fixture_name in {"jpeg_clean_control", "jpeg_recompression_control"}:
            source_path = root / f"{case.fixture_name}.jpg"
            rgb = cv2.cvtColor(image, cv2.COLOR_BGR2RGB)
            Image.fromarray(rgb).save(source_path, quality=92)
            if case.fixture_name == "jpeg_recompression_control":
                decoded = Image.open(source_path).convert("RGB")
                decoded.save(source_path, quality=88)
        result = analyze_image_manipulation(image, source_path=source_path)
        signals: set[str] = set()
        if result.get("copy_move", {}).get("candidates"):
            signals.add("copy_move_candidate")
        if result.get("alpha", {}).get("alpha_channel_present"):
            signals.add("alpha_channel_present")
        if result.get("resampling", {}).get("state") in {"weak_review_signal", "review_required"}:
            signals.add("resampling_signal")
        if result.get("jpeg", {}).get("possible_double_compression_signal"):
            signals.add("jpeg_recompression_signal")
        observed = str(result.get("status")) in {"weak_review_signal", "review_required", "multiple_inconsistency_signals"}
        return _Observation(observed, str(result.get("status", "unsupported")), tuple(sorted(signals)), _diagnostics(region_count=int(result.get("region_count", 0)), preset="image_manipulation"))
    positive = case.fixture_name == "pdf_overlay_document"
    document, policy = _document_fixture(positive)
    if case.domain == "correlation":
        result = document.metadata["forensic_correlations"]
        signals = tuple(sorted(str(item.get("category")) for item in result.get("correlations", [])))
        observed = "visual_redaction_correlation" in signals
        state = "correlated_signal_present" if observed else "no_correlated_signal"
    elif case.domain == "confidence":
        result = document.metadata["forensic_confidence"]
        section = next(item for item in result.get("sections", []) if item.get("domain") == "pdf_recoverability_confidence")
        state = str(section.get("level", "insufficient_evidence"))
        observed = state == "high_review_priority"
        signals = ("pdf_recoverability_confidence",)
    elif case.domain == "investigation_priority":
        result = generate_investigation_plan(document, mode_policy=policy)
        signals = tuple(sorted(str(item.get("category")) for item in result.get("items", [])))
        matching = [item for item in result.get("items", []) if item.get("category") == "inspect_recoverable_pdf_text"]
        state = str(matching[0].get("priority_level")) if matching else "no_priority_item"
        observed = bool(matching and state in {"high", "urgent_review"})
    else:
        raise ValueError("unsupported_case_handler")
    return _Observation(observed, state, signals, _diagnostics(preset="synthetic_document"))


def normalized_case_hash(value: Mapping[str, Any]) -> str:
    excluded = {"runtime_seconds", "runtime_budget_seconds", "runtime_variance_seconds"}
    safe = {key: item for key, item in value.items() if key not in excluded}
    return hashlib.sha256(json.dumps(safe, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _empty_row(case: EvaluationCase, status: str, reason: str) -> dict[str, Any]:
    return {
        "case_id": case.case_id, "domain": case.domain, "fixture_name": case.fixture_name,
        "outcome_type": case.outcome_type, "status": status, "expected_label": case.expected_label,
        "observed_label": None, "expected_review_state": case.expected_review_state,
        "allowed_review_states": list(case.allowed_review_states), "observed_state": status,
        "expected_signal_types": list(case.expected_signal_types), "forbidden_signal_types": list(case.forbidden_signal_types),
        "observed_signal_types": [], "negative_control": case.negative_control, "runtime_seconds": 0.0,
        "runtime_budget_seconds": case.runtime_budget_seconds, "runtime_variance_seconds": 0.0,
        "stable": status != "error", "normalized_output_hash": "", "failure_reasons": [reason],
        "diagnostics": dict(_diagnostics(preset="not_executed")), "passed": False,
    }


def run_evaluation(
    *, domains: Sequence[str] | None = None, case_ids: Sequence[str] | None = None,
    repeat: int = 1, max_runtime_seconds: float = 180.0,
) -> dict[str, Any]:
    selected_domains = set(domains or DOMAINS)
    selected_ids = set(case_ids or ())
    cases = sorted(
        (case for case in EVALUATION_CASES if case.domain in selected_domains and (not selected_ids or case.case_id in selected_ids)),
        key=lambda case: case.case_id,
    )[:MAX_CASES]
    repeat = max(1, min(MAX_REPEAT, int(repeat)))
    maximum_runtime = max(0.001, min(float(max_runtime_seconds), 900.0))
    started = time.perf_counter()
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="forensic-evaluation-") as temporary:
        root = Path(temporary)
        for case in cases:
            if not case.supported:
                results.append(_empty_row(case, "unsupported", "fixture_contract_unsupported"))
                continue
            if time.perf_counter() - started >= maximum_runtime:
                results.append(_empty_row(case, "skipped", "suite_runtime_limit"))
                continue
            observations: list[_Observation] = []
            runtimes: list[float] = []
            for _ in range(repeat):
                case_started = time.perf_counter()
                try:
                    observations.append(_observe(case, root))
                except Exception:
                    results.append(_empty_row(case, "error", "case_execution_error"))
                    break
                runtimes.append(time.perf_counter() - case_started)
            if len(observations) != repeat:
                continue
            observation = observations[0]
            stable = all(item == observation for item in observations)
            signals = set(observation.signal_types)
            failures: list[str] = []
            if observation.label != case.expected_label:
                failures.append("binary_expectation_mismatch")
            missing = sorted(set(case.expected_signal_types) - signals)
            forbidden = sorted(set(case.forbidden_signal_types).intersection(signals))
            if missing:
                failures.append("expected_signal_missing")
            if forbidden:
                failures.append("forbidden_signal_observed")
            if case.expected_review_state and observation.state != case.expected_review_state:
                failures.append("review_state_mismatch")
            if case.allowed_review_states and observation.state not in case.allowed_review_states:
                failures.append("review_state_not_allowed")
            count = observation.public_diagnostics().get("region_count" if case.domain.startswith("image_") else "page_count", 0)
            if case.expected_page_or_region_count is not None and count != case.expected_page_or_region_count:
                failures.append("page_or_region_count_mismatch")
            runtime_value = sum(runtimes)
            if any(value > case.runtime_budget_seconds for value in runtimes):
                failures.append("runtime_budget_exceeded")
            if not stable:
                failures.append("determinism_mismatch")
            row = {
                "case_id": case.case_id, "domain": case.domain, "fixture_name": case.fixture_name,
                "outcome_type": case.outcome_type, "status": "evaluated", "expected_label": case.expected_label,
                "observed_label": observation.label, "expected_review_state": case.expected_review_state,
                "allowed_review_states": list(case.allowed_review_states), "observed_state": observation.state,
                "expected_signal_types": list(case.expected_signal_types), "forbidden_signal_types": list(case.forbidden_signal_types),
                "observed_signal_types": list(observation.signal_types[:MAX_REPORTED_SIGNALS]),
                "negative_control": case.negative_control, "runtime_seconds": round(runtime_value, 6),
                "runtime_budget_seconds": case.runtime_budget_seconds * repeat,
                "runtime_variance_seconds": round(max(runtimes) - min(runtimes), 6),
                "stable": stable, "failure_reasons": failures, "diagnostics": observation.public_diagnostics(),
                "passed": not failures,
            }
            row["normalized_output_hash"] = normalized_case_hash(row)
            results.append(row)
    evaluated = [row for row in results if row["status"] == "evaluated"]
    overall = binary_metrics((bool(row["expected_label"]), bool(row["observed_label"])) for row in evaluated)
    by_domain = {
        domain: binary_metrics((bool(row["expected_label"]), bool(row["observed_label"])) for row in evaluated if row["domain"] == domain)
        for domain in DOMAINS if any(row["domain"] == domain for row in results)
    }
    runtime_by_domain = {
        domain: runtime_metrics(row["runtime_seconds"] for row in evaluated if row["domain"] == domain)
        for domain in DOMAINS if any(row["domain"] == domain for row in results)
    }
    state_rows = [row for row in evaluated if row["expected_review_state"] or row["allowed_review_states"]]
    states = multiclass_metrics((
        str(row["expected_review_state"] or row["allowed_review_states"][0]),
        str(row["observed_state"]),
        frozenset(row["allowed_review_states"] or [row["expected_review_state"]]),
    ) for row in state_rows)
    counts = {status: sum(row["status"] == status for row in results) for status in STATUSES}
    hard_negative_fps = sum(bool(row["observed_label"]) for row in evaluated if row["negative_control"])
    elapsed = time.perf_counter() - started
    payload = {
        "schema": EVALUATION_SCHEMA, "notice": NOTICE, "case_count": len(results),
        "domain_count": len({row["domain"] for row in results}), "status_counts": counts,
        "coverage_percentage": round(counts["evaluated"] / len(results) * 100, 6) if results else 0.0,
        "overall_metrics": overall, "metrics_by_domain": by_domain, "review_state_metrics": states,
        "runtime_by_domain": runtime_by_domain,
        "hard_negative_false_positive_count": hard_negative_fps,
        "runtime": {**runtime_metrics(row["runtime_seconds"] for row in evaluated), "wall_seconds": round(elapsed, 6), "memory_estimate": "not_collected"},
        "performance": {
            "pipeline_count": sum(int(row["diagnostics"].get("pipeline_count", 0)) for row in evaluated),
            "region_count": sum(int(row["diagnostics"].get("region_count", 0)) for row in evaluated),
            "timeout_count": sum(int(row["diagnostics"].get("timeout_count", 0)) for row in evaluated),
        },
        "determinism": {"repeat": repeat, "stable": all(row["stable"] for row in evaluated), "unstable_case_ids": sorted(row["case_id"] for row in evaluated if not row["stable"])},
        "quality_gates": {
            "passed": hard_negative_fps == 0 and not any(row["failure_reasons"] for row in evaluated) and not any(row["status"] == "error" for row in results),
            "failed_case_ids": sorted(row["case_id"] for row in evaluated if row["failure_reasons"]),
            "unsupported_reported": counts["unsupported"],
        },
        "cases": results, "dataset": [case.public() for case in cases],
        "privacy": {"synthetic_only": True, "raw_content_included": False, "private_paths_included": False},
        "limits": {"max_cases": MAX_CASES, "max_repeat": MAX_REPEAT, "max_reported_signals_per_case": MAX_REPORTED_SIGNALS, "max_runtime_seconds": maximum_runtime},
    }
    return payload


def write_evaluation_reports(payload: Mapping[str, Any], output_dir: Path) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path, text_path = output_dir / "evaluation.json", output_dir / "evaluation.txt"
    json_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    counts = payload["status_counts"]
    overall = payload["overall_metrics"]
    lines = [
        "Forensic Suite Evaluation Phase 1", NOTICE,
        f"Cases: {payload['case_count']}", f"Domains: {payload['domain_count']}",
        f"Evaluated: {counts['evaluated']}  Unsupported: {counts['unsupported']}  Skipped: {counts['skipped']}  Error: {counts['error']}",
        f"Coverage: {payload['coverage_percentage']}%",
        f"Overall: precision={overall['precision']:.6f} recall={overall['recall']:.6f} f1={overall['f1_score']:.6f}",
        f"Deterministic: {payload['determinism']['stable']}",
        f"Hard-negative false positives: {payload['hard_negative_false_positive_count']}",
        f"Total runtime seconds: {payload['runtime']['total_seconds']:.6f}", "", "Cases:",
    ]
    for row in payload["cases"]:
        lines.append(f"{row['case_id']}: {row['status']} pass={row['passed']} expected={row['expected_label']} observed={row['observed_label']} state={row['observed_state']}")
    text_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, text_path
