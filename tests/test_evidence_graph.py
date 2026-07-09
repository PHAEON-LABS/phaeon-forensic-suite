from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from forensic_suite.core.document_aggregation import (
    build_document_results,
)
from forensic_suite.core.forensic_mode import (
    forensic_mode_policy,
)
from forensic_suite.core.pdf_validation_corpus import (
    PDF_TEXT_MARKER,
    generate_corpus,
)
from forensic_suite.core.result_presentation import (
    document_presentation,
)
from forensic_suite.engines.pdf_structure import (
    analyze_pdf_structure,
)


def _job_records(source: Path, page_count: int) -> list[dict]:
    return [
        {
            "ordinal": page_number,
            "item_key": f"{source.name}:{page_number}",
            "item_name": f"{source.name}-page-{page_number}",
            "source_path": str(source),
            "page_number": page_number,
            "status": "done",
            "attempts": 1,
            "error_text": None,
            "result_decode_error": None,
            "result": {
                "name": f"{source.name}-page-{page_number}",
                "shape": [100, 100, 3],
                "filters": ["00_original"],
                "ocr": [
                    {
                        "filter": "00_original",
                        "psm": 6,
                        "score": 10,
                        "text": "RAW OCR SHOULD NOT LEAK",
                    }
                ],
                "best": {
                    "filter": "00_original",
                    "psm": 6,
                    "score": 10,
                    "text": "RAW OCR SHOULD NOT LEAK",
                },
                "regions": [],
            },
        }
        for page_number in range(1, page_count + 1)
    ]


def _document_for_case(
    corpus_dir: Path,
    name: str,
    *,
    forensic_mode: bool = False,
):
    source = corpus_dir / f"{name}.pdf"
    analysis = analyze_pdf_structure(source)
    records = _job_records(source, int(analysis["page_count"]))
    documents = build_document_results(
        job_records=records,
        manifest_records=records,
        pdf_structure_results={
            str(source): analysis,
        },
        mode_policy=forensic_mode_policy(
            forensic_mode=forensic_mode
        ),
    )
    return documents[0]


class EvidenceGraphTests(unittest.TestCase):
    def test_overlay_case_links_structure_recoverability_risk(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-evidence-graph-"
        ) as temporary:
            corpus_dir = (
                Path(temporary)
                / "fixtures"
                / "generated"
                / "pdf_validation_corpus"
            )
            generate_corpus(corpus_dir)
            document = _document_for_case(
                corpus_dir,
                "black_overlay_redaction",
            )

        graph = document.metadata["evidence_graph"]
        node_ids = {
            node["id"]
            for node in graph["nodes"]
        }
        edges = {
            (
                edge["source"],
                edge["target"],
                edge["relation"],
            )
            for edge in graph["edges"]
        }

        self.assertIn("page:1", node_ids)
        self.assertIn(
            "page:1:pdf_structure:text_overlay",
            node_ids,
        )
        self.assertIn(
            "page:1:recoverability:recoverable_text_confirmed",
            node_ids,
        )
        self.assertIn("page:1:risk:pdf_structure", node_ids)
        self.assertIn(
            (
                "page:1",
                "page:1:pdf_structure:text_overlay",
                "has_signal",
            ),
            edges,
        )
        self.assertIn(
            (
                "page:1:pdf_structure:text_overlay",
                "page:1:recoverability:recoverable_text_confirmed",
                "supports",
            ),
            edges,
        )
        self.assertIn(
            (
                "page:1:recoverability:recoverable_text_confirmed",
                "page:1:risk:pdf_structure",
                "supports",
            ),
            edges,
        )

    def test_document_history_case_links_history_to_risk(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-evidence-graph-"
        ) as temporary:
            corpus_dir = (
                Path(temporary)
                / "fixtures"
                / "generated"
                / "pdf_validation_corpus"
            )
            generate_corpus(corpus_dir)
            document = _document_for_case(
                corpus_dir,
                "document_javascript_action_marker",
            )

        graph = document.metadata["evidence_graph"]
        node_ids = {
            node["id"]
            for node in graph["nodes"]
        }
        edges = {
            (
                edge["source"],
                edge["target"],
                edge["relation"],
            )
            for edge in graph["edges"]
        }

        self.assertIn(
            "document:history:document_javascript_action",
            node_ids,
        )
        self.assertIn("document:risk:pdf_structure", node_ids)
        self.assertIn(
            (
                "document:history:document_javascript_action",
                "document:risk:pdf_structure",
                "supports",
            ),
            edges,
        )

    def test_cross_page_overlay_links_related_pages(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-evidence-graph-"
        ) as temporary:
            corpus_dir = (
                Path(temporary)
                / "fixtures"
                / "generated"
                / "pdf_validation_corpus"
            )
            generate_corpus(corpus_dir)
            document = _document_for_case(
                corpus_dir,
                "multi_page_repeated_overlay",
            )

        graph = document.metadata["evidence_graph"]
        cross_nodes = [
            node
            for node in graph["nodes"]
            if node["category"] == "cross_page_signal"
        ]

        self.assertTrue(cross_nodes)
        self.assertTrue(
            any(
                set(node["pages"]) == {1, 2, 3}
                for node in cross_nodes
            )
        )

    def test_graph_is_deterministic_bounded_and_privacy_safe(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-evidence-graph-a-"
        ) as first, tempfile.TemporaryDirectory(
            prefix="forensic-evidence-graph-b-"
        ) as second:
            first_dir = (
                Path(first)
                / "fixtures"
                / "generated"
                / "pdf_validation_corpus"
            )
            second_dir = (
                Path(second)
                / "fixtures"
                / "generated"
                / "pdf_validation_corpus"
            )
            generate_corpus(first_dir)
            generate_corpus(second_dir)
            first_document = _document_for_case(
                first_dir,
                "white_overlay_redaction",
            )
            second_document = _document_for_case(
                second_dir,
                "white_overlay_redaction",
            )

        first_graph = first_document.metadata["evidence_graph"]
        second_graph = second_document.metadata["evidence_graph"]
        self.assertEqual(first_graph, second_graph)
        self.assertLessEqual(
            first_graph["node_count"],
            first_graph["limits"]["max_nodes"],
        )
        self.assertLessEqual(
            first_graph["edge_count"],
            first_graph["limits"]["max_edges"],
        )
        for category in (
            "page",
            "pdf_structure_signal",
            "recoverability_signal",
            "risk_signal",
            "ocr_signal",
            "page_finding",
        ):
            self.assertIn(category, first_graph["category_counts"])

        serialized = json.dumps(
            document_presentation(first_document),
            ensure_ascii=False,
            sort_keys=True,
        )
        self.assertNotIn(PDF_TEXT_MARKER, serialized)
        self.assertNotIn("RAW OCR SHOULD NOT LEAK", serialized)
        self.assertNotIn(str(Path(first)), serialized)
        self.assertNotIn("raw_text", serialized)

    def test_forensic_mode_adds_only_safe_references(self):
        with tempfile.TemporaryDirectory(
            prefix="forensic-evidence-graph-"
        ) as temporary:
            corpus_dir = (
                Path(temporary)
                / "fixtures"
                / "generated"
                / "pdf_validation_corpus"
            )
            generate_corpus(corpus_dir)
            standard = _document_for_case(
                corpus_dir,
                "black_overlay_redaction",
            )
            forensic = _document_for_case(
                corpus_dir,
                "black_overlay_redaction",
                forensic_mode=True,
            )

        forensic_serialized = json.dumps(
            forensic.metadata["evidence_graph"],
            sort_keys=True,
        )
        self.assertFalse(
            any(
                "safe_references" in node
                for node in standard.metadata["evidence_graph"][
                    "nodes"
                ]
            )
        )
        self.assertIn("safe_references", forensic_serialized)
        self.assertNotIn(PDF_TEXT_MARKER, forensic_serialized)
        self.assertNotIn("raw_text", forensic_serialized)


if __name__ == "__main__":
    unittest.main()
