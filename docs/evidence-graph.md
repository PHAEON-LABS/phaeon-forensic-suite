# Unified Evidence Graph Phase 1

The 2.13 development line uses the bounded graph as shared traceability context
for explanations, correlations, confidence sections, and investigation items.
Evaluation references stable categories and IDs but never copies raw fixture
content or private paths into reports.

Explainable Forensics Phase 1 adds bounded `explanation` nodes. Existing evidence nodes connect to an explanation with deterministic `supports` edges, while the document contains each explanation node. Explanations reference only safe node IDs; raw content is never copied into the graph. See [explainable-forensics.md](explainable-forensics.md).

Correlation Engine Phase 1 adds bounded `correlation` nodes. Correlation nodes link to supporting evidence and explanation nodes, while risk nodes support correlation review priority. Node and edge IDs remain stable and graph-wide node/edge caps still apply. See [correlation-engine.md](correlation-engine.md).

Confidence Engine Phase 1 adds six stable `confidence` nodes. Each links to bounded supporting correlation, explanation, and evidence nodes. Document review-priority context links to confidence nodes without changing the existing graph caps. See [confidence-engine.md](confidence-engine.md).

Investigation Engine Phase 1 adds bounded `investigation_item` nodes. Each item links to supporting confidence, correlation, explanation, evidence, page, and existing safe region/object nodes. Stable graph-wide node and edge caps remain controlling. See [investigation-engine.md](investigation-engine.md).

The Unified Evidence Graph correlates existing Forensic-Suite findings
into a bounded, privacy-safe workspace model. It is intended as a
navigation and correlation aid, not as proof of manipulation or proof
that every redaction is reversible.

## Model

Phase 1 creates:

- evidence nodes
- evidence edges
- category counts
- page-centered correlated groups
- presentation policy metadata

Node categories include:

- `page`
- `pdf_structure_signal`
- `recoverability_signal`
- `document_history_signal`
- `image_forensics_signal`
- `image_manipulation_signal`
- `pipeline_competition_group`
- `risk_signal`
- `cross_page_signal`
- `ocr_signal`
- `page_finding`

Edges link related evidence, for example:

- document to selected pages
- page to PDF structure signals
- PDF overlay/text-overlay signals to recoverability signals
- page/document history signals to risk signals
- page to image-forensics review signals
- page to image-recoverability candidate signals
- page to image-manipulation review signals
- image-manipulation region nodes to page-level manipulation signals
- image recoverability candidate-group nodes to page-level image
  recoverability signals
- image-forensics context signals to image-recoverability candidates
- recoverability signals to risk signals
- cross-page findings to affected pages

## Privacy

The graph uses stable IDs, counts, reason codes, confidence values, and
page numbers. It does not include raw recovered text, raw OCR text, raw
PDF streams or operators, embedded file contents, raw JavaScript, raw
metadata values, raw pixels, embedded source images, or private paths.

Standard mode is privacy-safe by default. Forensic mode may include
extra safe references such as fragment/overlay IDs, image recoverability
pipeline IDs, candidate hashes, ELA/noise/sharpness numeric values,
bounded manipulation bboxes, or region scores where already available,
but it still does not expose raw content unless a separate explicit
export or debug option exists.

Phase 2 represents bounded copy-move candidates as low-confidence
manipulation candidate nodes. `supports` edges connect them to the page
inconsistency node; references contain only geometry and similarity,
never pixels, crops, source paths, or a claim of confirmed cloning.

## Limits

The graph is capped to keep reports and API payloads predictable:

- 200 nodes
- 400 edges
- 120 page groups
- small bounded lists of node references

When a document contains more evidence than the graph limit, the graph
remains a compact correlation summary rather than a full forensic
database.

Regional recoverability nodes link bounded geometry to adaptively selected
pipeline nodes and candidate groups. Spatial correlation with image signals is
supporting context only; references never contain raw OCR text or pixels.

The explicit image-recoverability export may contain safe relative artifact
IDs associated with pipeline or region IDs in its separate manifest. Export
destinations and absolute paths are not copied into the default evidence graph.
