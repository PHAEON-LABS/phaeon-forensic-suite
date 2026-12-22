DASHBOARD_HTML = r"""<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport"
      content="width=device-width, initial-scale=1">
<title>Forensic Suite Server</title>
<style>
:root {
    color-scheme: dark;
    font-family: Arial, sans-serif;
}
body {
    margin: 0;
    background: #101214;
    color: #e8e8e8;
}
header {
    padding: 18px 24px;
    background: #191d21;
    border-bottom: 1px solid #343a40;
}
main {
    max-width: 1300px;
    margin: auto;
    padding: 20px;
}
.grid {
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(310px, 1fr));
    gap: 16px;
}
.card {
    background: #191d21;
    border: 1px solid #343a40;
    border-radius: 10px;
    padding: 16px;
}
button, select, input {
    background: #282e33;
    color: #fff;
    border: 1px solid #59636d;
    border-radius: 6px;
    padding: 9px;
    margin: 4px;
}
button:hover {
    background: #394149;
}
button.danger {
    background: #652d32;
}
progress {
    width: 100%;
    height: 24px;
}
pre {
    background: #080a0b;
    border: 1px solid #343a40;
    border-radius: 6px;
    padding: 12px;
    max-height: 330px;
    overflow: auto;
    white-space: pre-wrap;
}
table {
    width: 100%;
    border-collapse: collapse;
}
th, td {
    padding: 7px;
    border-bottom: 1px solid #343a40;
    text-align: left;
    font-size: 0.9rem;
}
.good { color: #54db87; }
.warn { color: #ffce62; }
.bad { color: #ff7777; }
.small {
    color: #9ca5ad;
    font-size: 0.9rem;
}
.trace-grid {
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(260px, 1fr));
    gap: 12px;
}
.trace-panel {
    background: #11161a;
    border: 1px solid #343a40;
    padding: 10px;
}
.trace-svg {
    width: 100%;
    max-height: 340px;
    background: #07090b;
}
.trace-page {
    fill: #161b20;
    stroke: #8a949e;
    stroke-width: 2;
}
.trace-text {
    fill: rgba(76, 175, 255, 0.20);
    stroke: #4cafef;
    stroke-width: 3;
}
.trace-overlay {
    fill: rgba(255, 193, 7, 0.20);
    stroke: #ffc107;
    stroke-width: 3;
}

pre.plaintext {
    white-space: pre-wrap;
    background: rgba(255, 200, 0, 0.08);
    border-left: 3px solid #c90;
    padding: 6px;
}

.plaintext-images {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
}

.plaintext-images img {
    max-width: 480px;
    image-rendering: pixelated;
}
</style>
</head>
<body>
<header>
<h1>Forensic Suite Server</h1>
<div class="small">
Lokaler Analyse- und NAS-Modus.
Keine öffentliche Freigabe ohne Zugriffsschutz.
</div>
</header>

<main>
<div class="card">
<label>
API-Token:
<input id="token"
       type="password"
       placeholder="Nur bei LAN-/NAS-Betrieb erforderlich">
</label>
<button onclick="saveToken()">Token speichern</button>
<span id="authState" class="small"></span>
</div>

<div class="grid">
<section class="card">
<h2>Analyse</h2>

<label>Hardwareprofil:
<select id="profile">
<option value="auto">Automatisch</option>
<option value="eco">Eco</option>
<option value="balanced">Ausgewogen</option>
<option value="performance">Leistung</option>
</select>
</label>

<label title="Zeigt freigelegten Text und verstärkte Scan-Ausschnitte direkt bei den Dokumentergebnissen.">
<input id="plaintextMode" type="checkbox" onchange="setPlaintextMode(this.checked)">
Klartext-Modus
</label>

<label>Analysemodus:
<select id="preset">
<option value="quick">Schnell</option>
<option value="standard" selected>Standard</option>
<option value="deep">Tiefenanalyse</option>
<option value="expert">Experte</option>
</select>
</label>

<div>
<button onclick="startAnalysis()">Analyse starten</button>
<button class="danger"
        onclick="cancelAnalysis()">Abbrechen</button>
<button onclick="openReport()">Report öffnen</button>
</div>

<p id="statusText">Status wird geladen …</p>
<progress id="progress"
          min="0"
          max="100"
          value="0"></progress>
</section>

<section class="card">
<h2>Hardware</h2>
<pre id="hardware">Wird geladen …</pre>
</section>
</div>

<div class="grid">
<section class="card">
<h2>Eingaben</h2>
<div id="inputs"></div>
</section>

<section class="card">
<h2>Jobverlauf</h2>
<div id="jobs"></div>
</section>
</div>

<section class="card">
<h2>Dokumentübergreifender Abgleich</h2>
<div id="crossDocumentResults"></div>
</section>

<section class="card">
<h2>Dokumentergebnisse</h2>
<div id="documentResults"></div>
</section>

<section class="card">
<h2>Protokoll</h2>
<pre id="log">Noch keine Meldungen.</pre>
</section>
</main>

<script>
const tokenInput = document.getElementById("token");
tokenInput.value = sessionStorage.getItem(
    "forensic_token"
) || "";

function saveToken() {
    sessionStorage.setItem(
        "forensic_token",
        tokenInput.value.trim()
    );
    document.getElementById("authState").textContent =
        "Token für diese Browser-Sitzung gespeichert.";
    refreshAll();
}

function authHeaders(extra = {}) {
    const headers = {
        "Content-Type": "application/json",
        ...extra
    };

    const token = tokenInput.value.trim();

    if (token) {
        headers["Authorization"] =
            "Bearer " + token;
    }

    return headers;
}

async function api(path, options = {}) {
    options.headers = authHeaders(
        options.headers || {}
    );

    const response = await fetch(
        path,
        options
    );

    if (!response.ok) {
        let detail = response.statusText;

        try {
            const payload = await response.json();
            detail = payload.detail || detail;
        } catch (_) {}

        throw new Error(
            response.status + ": " + detail
        );
    }

    return response;
}

function escapeHtml(value) {
    return String(value)
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#039;");
}

async function refreshStatus() {
    try {
        const response = await api(
            "/api/status"
        );
        const status = await response.json();

        document.getElementById(
            "statusText"
        ).textContent =
            status.status + " – "
            + (status.message || "");

        document.getElementById(
            "progress"
        ).value = status.percent || 0;

        const lines = (
            status.messages || []
        ).map(entry =>
            entry.time + " | " + entry.message
        );

        document.getElementById(
            "log"
        ).textContent =
            lines.join("\n")
            || "Noch keine Meldungen.";

    } catch (error) {
        document.getElementById(
            "statusText"
        ).textContent = error.message;
    }
}

async function refreshHardware() {
    try {
        const response = await api(
            "/api/hardware"
        );
        const data = await response.json();

        document.getElementById(
            "hardware"
        ).textContent =
            data.description
            + "\n\n"
            + JSON.stringify(
                data.snapshot,
                null,
                2
            );

    } catch (error) {
        document.getElementById(
            "hardware"
        ).textContent = error.message;
    }
}

async function refreshInputs() {
    try {
        const response = await api(
            "/api/inputs"
        );
        const data = await response.json();

        let html =
            "<p>" + data.count
            + " Dateien beziehungsweise Seiten</p>";

        html += "<table>"
            + "<tr><th>#</th><th>Name</th>"
            + "<th>Typ</th></tr>";

        for (const item of data.items) {
            html += "<tr>"
                + "<td>" + item.ordinal + "</td>"
                + "<td>" + escapeHtml(item.name) + "</td>"
                + "<td>" + escapeHtml(item.description) + "</td>"
                + "</tr>";
        }

        html += "</table>";

        document.getElementById(
            "inputs"
        ).innerHTML = html;

    } catch (error) {
        document.getElementById(
            "inputs"
        ).textContent = error.message;
    }
}

async function refreshJobs() {
    try {
        const response = await api(
            "/api/jobs"
        );
        const data = await response.json();

        let html = "<table>"
            + "<tr><th>Job</th><th>Status</th>"
            + "<th>Fertig</th><th>Fehler</th></tr>";

        for (const job of data.jobs) {
            html += "<tr>"
                + "<td>#" + job.id + "</td>"
                + "<td>" + escapeHtml(job.status) + "</td>"
                + "<td>"
                + (job.done_items || 0)
                + "/" + (job.total_items || 0)
                + "</td>"
                + "<td>" + (job.failed_items || 0) + "</td>"
                + "</tr>";
        }

        html += "</table>";

        document.getElementById(
            "jobs"
        ).innerHTML = html;

    } catch (error) {
        document.getElementById(
            "jobs"
        ).textContent = error.message;
    }
}

function pageList(values) {
    if (!Array.isArray(values) || values.length === 0) {
        return "keine";
    }

    return values.join(", ");
}

function renderPdfStructure(summary) {
    if (!summary) {
        return "";
    }

    const coverage = summary.coverage_complete
        ? "vollständig"
        : "unvollständig";
    const truncated = summary.page_references_truncated
        ? "<p class='small'>Seitenreferenzen wurden gekürzt.</p>"
        : "";

    return "<h4>PDF-Strukturabdeckung</h4>"
        + "<p>Status: <b>" + escapeHtml(coverage) + "</b></p>"
        + "<ul>"
        + "<li>Overlay-Kandidaten: "
        + escapeHtml(pageList(summary.overlay_candidate_pages))
        + "</li>"
        + "<li>Text-/Overlay-Kandidaten: "
        + escapeHtml(pageList(summary.text_overlay_candidate_pages))
        + "</li>"
        + "<li>Annotationen: "
        + escapeHtml(pageList(summary.annotation_pages))
        + "</li>"
        + "<li>Transparenzzustände: "
        + escapeHtml(pageList(summary.transparency_state_pages))
        + "</li>"
        + "<li>Form-XObjects: "
        + escapeHtml(pageList(summary.form_xobject_pages))
        + "</li>"
        + "<li>Clipping-Pfade: "
        + escapeHtml(pageList(summary.clipping_path_pages))
        + "</li>"
        + "<li>Soft-Masken: "
        + escapeHtml(pageList(summary.soft_mask_pages))
        + "</li>"
        + "<li>Image-Masken: "
        + escapeHtml(pageList(summary.image_mask_pages))
        + "</li>"
        + "<li>Layer/OCG: "
        + escapeHtml(pageList(summary.optional_content_pages))
        + "</li>"
        + "<li>Inkrementelle Updates: "
        + escapeHtml(pageList(summary.incremental_update_pages))
        + "</li>"
        + "<li>Objekt-Streams: "
        + escapeHtml(pageList(summary.object_stream_pages))
        + "</li>"
        + "<li>Xref-Anomalien: "
        + escapeHtml(pageList(summary.xref_anomaly_pages))
        + "</li>"
        + "</ul>"
        + truncated;
}

function renderPdfRisk(risk) {
    if (!risk) {
        return "";
    }

    let html = "<h4>PDF-Strukturrisiko</h4>"
        + "<p><b>"
        + escapeHtml(risk.level_label_de || risk.level)
        + "</b> | Score "
        + escapeHtml(risk.score)
        + "</p>";

    if (Array.isArray(risk.reasons) && risk.reasons.length) {
        html += "<ul>";

        for (const reason of risk.reasons) {
            html += "<li>" + escapeHtml(reason) + "</li>";
        }

        html += "</ul>";
    }

    if (risk.certainty_notice) {
        html += "<p class='small'>"
            + escapeHtml(risk.certainty_notice)
            + "</p>";
    }

    return html;
}

function renderPdfRecoverability(recoverability) {
    if (!recoverability) {
        return "";
    }

    let html = "<h4>PDF-Recoverability</h4>"
        + "<p><b>"
        + escapeHtml(recoverability.status)
        + "</b> | Fragmente "
        + escapeHtml(recoverability.fragment_count || 0)
        + " | Zeichen "
        + escapeHtml(recoverability.character_count || 0)
        + "</p>";

    if (Array.isArray(recoverability.recoverable_pages)
            && recoverability.recoverable_pages.length) {
        html += "<p>Bestätigte Seiten: "
            + escapeHtml(pageList(recoverability.recoverable_pages))
            + "</p>";
    }

    if (Array.isArray(recoverability.possible_pages)
            && recoverability.possible_pages.length) {
        html += "<p>Mögliche Seiten: "
            + escapeHtml(pageList(recoverability.possible_pages))
            + "</p>";
    }

    if (Array.isArray(recoverability.samples)
            && recoverability.samples.length) {
        html += "<ul>";

        for (const sample of recoverability.samples) {
            html += "<li>"
                + escapeHtml(sample.masked_preview)
                + " | "
                + escapeHtml(sample.character_count)
                + " Zeichen | "
                + escapeHtml(sample.confidence)
                + " | Hash "
                + escapeHtml(sample.text_sha256)
                + " | "
                + escapeHtml(sample.reason)
                + "</li>";
        }

        html += "</ul>";
    }

    const context = recoverability.structure_context || {};
    const signals = Array.isArray(context.signals)
        ? context.signals
        : [];

    if (signals.length) {
        html += "<table><tr><th>Struktursignal</th>"
            + "<th>Anzahl</th><th>Status</th>"
            + "<th>Reason-Code</th></tr>";

        for (const signal of signals) {
            html += "<tr>"
                + "<td>" + escapeHtml(signal.id) + "</td>"
                + "<td>" + escapeHtml(signal.count) + "</td>"
                + "<td>" + escapeHtml(signal.status) + "</td>"
                + "<td>" + escapeHtml(signal.reason_code) + "</td>"
                + "</tr>";
        }

        html += "</table>";
    }

    if (Array.isArray(recoverability.pages)
            && recoverability.pages.length) {
        const tracesByPage = new Map();

        if (Array.isArray(recoverability.traces)) {
            for (const trace of recoverability.traces) {
                if (!tracesByPage.has(trace.page_number)) {
                    tracesByPage.set(trace.page_number, trace);
                }
            }
        }

        html += "<table><tr><th>Seite</th><th>Status</th>"
            + "<th>Fragmente</th><th>Zeichen</th>"
            + "<th>Traces</th><th>Grund</th>"
            + "<th>Konfidenz</th></tr>";

        for (const page of recoverability.pages) {
            const trace = tracesByPage.get(page.page_number) || {};

            html += "<tr>"
                + "<td>" + escapeHtml(page.page_number) + "</td>"
                + "<td>" + escapeHtml(page.status) + "</td>"
                + "<td>" + escapeHtml(page.fragment_count) + "</td>"
                + "<td>" + escapeHtml(page.character_count) + "</td>"
                + "<td>" + escapeHtml(page.trace_count || 0) + "</td>"
                + "<td>" + escapeHtml(trace.reason_code || "") + "</td>"
                + "<td>" + escapeHtml(trace.confidence || "") + "</td>"
                + "</tr>";
        }

        html += "</table>";
    }

    if (Array.isArray(recoverability.traces)
            && recoverability.traces.length) {
        html += "<table><tr><th>Seite</th><th>Fragment</th>"
            + "<th>Overlay</th><th>Text-BBox</th>"
            + "<th>Overlay-BBox</th><th>Overlap</th></tr>";

        for (const trace of recoverability.traces) {
            html += "<tr>"
                + "<td>" + escapeHtml(trace.page_number) + "</td>"
                + "<td>" + escapeHtml(trace.fragment_id) + "</td>"
                + "<td>" + escapeHtml(trace.overlay_id) + "</td>"
                + "<td>" + escapeHtml(pageList(trace.text_bbox || [])) + "</td>"
                + "<td>" + escapeHtml(pageList(trace.overlay_bbox || [])) + "</td>"
                + "<td>" + escapeHtml(trace.overlap_ratio) + "</td>"
                + "</tr>";
        }

        html += "</table>";
    }

    if (Array.isArray(recoverability.visual_traces)
            && recoverability.visual_traces.length) {
        html += "<div class='trace-grid'>";

        for (const trace of recoverability.visual_traces) {
            const pageBox = trace.page_box || {};
            const textRect = trace.text_rect || {};
            const overlayRect = trace.overlay_rect || {};
            const width = pageBox.width || 1000;
            const height = pageBox.height || 1000;

            html += "<div class='trace-panel'>"
                + "<p>Trace "
                + escapeHtml(trace.trace_number)
                + " Seite "
                + escapeHtml(trace.page_number)
                + " | "
                + escapeHtml(trace.reason_code)
                + " | "
                + escapeHtml(trace.confidence)
                + "</p>"
                + "<svg class='trace-svg' viewBox='0 0 "
                + escapeHtml(width)
                + " "
                + escapeHtml(height)
                + "' role='img' aria-label='Recoverability trace schematic'>"
                + "<rect class='trace-page' x='0' y='0' width='"
                + escapeHtml(width)
                + "' height='"
                + escapeHtml(height)
                + "'></rect>"
                + "<rect class='trace-text' x='"
                + escapeHtml(textRect.x || 0)
                + "' y='"
                + escapeHtml(textRect.y || 0)
                + "' width='"
                + escapeHtml(textRect.width || 0)
                + "' height='"
                + escapeHtml(textRect.height || 0)
                + "'></rect>"
                + "<rect class='trace-overlay' x='"
                + escapeHtml(overlayRect.x || 0)
                + "' y='"
                + escapeHtml(overlayRect.y || 0)
                + "' width='"
                + escapeHtml(overlayRect.width || 0)
                + "' height='"
                + escapeHtml(overlayRect.height || 0)
                + "'></rect>"
                + "</svg>"
                + "</div>";
        }

        html += "</div>";
    }

    if (recoverability.reason) {
        html += "<p class='small'>"
            + escapeHtml(recoverability.reason)
            + "</p>";
    }

    if (recoverability.notice) {
        html += "<p class='small'>"
            + escapeHtml(recoverability.notice)
            + "</p>";
    }

    return html;
}

function renderDocumentHistory(history) {
    if (!history) {
        return "";
    }

    let html = "<h4>PDF-Dokumenthistorie</h4>"
        + "<p><b>"
        + escapeHtml(history.status)
        + "</b> | Signale "
        + escapeHtml(history.signal_count || 0)
        + " | Embedded files "
        + escapeHtml(history.embedded_file_count || 0)
        + " | Actions "
        + escapeHtml(history.document_action_count || 0)
        + "/"
        + escapeHtml(history.page_action_count || 0)
        + "</p>";

    const signals = Array.isArray(history.signals)
        ? history.signals
        : [];

    if (signals.length) {
        html += "<table><tr><th>Signal</th>"
            + "<th>Anzahl</th><th>Status</th>"
            + "<th>Reason-Code</th></tr>";

        for (const signal of signals) {
            html += "<tr>"
                + "<td>" + escapeHtml(signal.id) + "</td>"
                + "<td>" + escapeHtml(signal.count) + "</td>"
                + "<td>" + escapeHtml(signal.status) + "</td>"
                + "<td>" + escapeHtml(signal.reason_code) + "</td>"
                + "</tr>";
        }

        html += "</table>";
    }

    if (history.notice) {
        html += "<p class='small'>"
            + escapeHtml(history.notice)
            + "</p>";
    }

    return html;
}

const ATTACHMENT_KIND_LABELS = {
    pdf: "PDF",
    office_document: "Office-Dokument",
    image: "Bild",
    text: "Text",
    archive: "Archiv",
    executable_or_script: "Ausführbar/Skript",
    other: "Sonstiges",
    unknown: "Unbekannt",
};

function attachmentKindLabel(kind) {
    return Object.prototype.hasOwnProperty.call(ATTACHMENT_KIND_LABELS, kind)
        ? ATTACHMENT_KIND_LABELS[kind]
        : String(kind);
}

function renderAttachmentInventory(inventory) {
    if (!inventory || !inventory.attachment_count) {
        return "";
    }

    let html = "<h4>PDF-Anhänge</h4>"
        + "<p><b>Anhänge "
        + escapeHtml(inventory.attachment_count)
        + "</b> | eingebettet "
        + escapeHtml(inventory.embedded_count || 0)
        + " | externe Verweise "
        + escapeHtml(inventory.external_reference_count || 0)
        + " | eingebettete Dokumente "
        + escapeHtml(inventory.embedded_document_count || 0)
        + "</p>";

    const kinds = inventory.kinds && typeof inventory.kinds === "object"
        ? Object.entries(inventory.kinds)
        : [];

    if (kinds.length) {
        html += "<p class='small'>Arten: "
            + kinds.map(([kind, count]) =>
                escapeHtml(attachmentKindLabel(kind)) + " " + escapeHtml(count)
            ).join(", ")
            + "</p>";
    }

    const items = Array.isArray(inventory.items) ? inventory.items : [];

    if (items.length) {
        html += "<table><tr><th>Quelle</th><th>Seite</th>"
            + "<th>Eingebettet</th><th>Art</th>"
            + "<th>Größe (Bytes)</th></tr>";

        for (const item of items) {
            html += "<tr>"
                + "<td>" + escapeHtml(item.source === "annotation" ? "Annotation" : "Dokumentliste") + "</td>"
                + "<td>" + escapeHtml(item.page_number || "-") + "</td>"
                + "<td>" + escapeHtml(item.embedded ? "ja" : "nein") + "</td>"
                + "<td>" + escapeHtml(attachmentKindLabel(item.kind)) + "</td>"
                + "<td>" + escapeHtml(item.size_bytes ?? "-") + "</td>"
                + "</tr>";
        }

        html += "</table>";
    }

    if (inventory.items_truncated) {
        html += "<p class='small'>Liste gekürzt; Summen umfassen alle Anhänge.</p>";
    }

    if (inventory.notice) {
        html += "<p class='small'>"
            + escapeHtml(inventory.notice)
            + "</p>";
    }

    return html;
}

const SCAN_REDACTION_STATUS_LABELS = {
    no_redaction_boxes: "keine Schwärzungsbalken im Bild",
    boxes_uniform: "Balken gleichmäßig, keine Struktur",
    weak_structure: "schwache Struktur in Balken",
    structure_detected: "textartige Struktur in Balken",
    unsupported: "nicht auswertbar",
};

function renderScanRedaction(summary, pages) {
    if (!summary || !summary.box_count) {
        return "";
    }

    let html = "<h4>Scan-Schwärzungen</h4><p><b>"
        + escapeHtml(lookupLabel(SCAN_REDACTION_STATUS_LABELS, summary.status))
        + "</b> | Balken "
        + escapeHtml(summary.box_count)
        + " | mit Struktur "
        + escapeHtml(summary.structure_box_count || 0)
        + " | schwach "
        + escapeHtml(summary.weak_box_count || 0)
        + "</p>";
    const rows = [];

    for (const page of Array.isArray(pages) ? pages : []) {
        const payload = page && page.scan_redaction;
        const boxes = payload && Array.isArray(payload.boxes) ? payload.boxes : [];

        for (const box of boxes) {
            rows.push("<tr>"
                + "<td>" + escapeHtml(page.page_number) + "</td>"
                + "<td>" + escapeHtml(box.box_id) + "</td>"
                + "<td>" + escapeHtml(box.status) + "</td>"
                + "<td>" + escapeHtml(box.best_channel || "-") + "</td>"
                + "<td>" + escapeHtml(box.aligned_component_count || 0) + "</td>"
                + "<td>" + escapeHtml(box.contrast_ratio || 0) + "</td>"
                + "</tr>");
        }
    }

    if (rows.length) {
        html += "<table><tr><th>Seite</th><th>Balken</th><th>Status</th>"
            + "<th>Bester Kanal</th><th>Textartige Elemente</th>"
            + "<th>Kontrastverhältnis</th></tr>"
            + rows.join("")
            + "</table>";
    }

    if (summary.notice) {
        html += "<p class='small'>" + escapeHtml(summary.notice) + "</p>";
    }

    return html;
}

function renderImageRecoverability(recoverability) {
    if (!recoverability) {
        return "";
    }

    let html = "<h4>Image-Recoverability</h4>"
        + "<p><b>"
        + escapeHtml(recoverability.status)
        + "</b> | Kandidatenseiten "
        + escapeHtml(recoverability.candidate_page_count || 0)
        + " | Max-Score "
        + escapeHtml(recoverability.max_score || 0)
        + "</p>";

    if (Array.isArray(recoverability.candidate_pages)
            && recoverability.candidate_pages.length) {
        html += "<p>Seiten: "
            + escapeHtml(pageList(recoverability.candidate_pages))
            + "</p>";
    }

    if (Array.isArray(recoverability.pages)
            && recoverability.pages.length) {
        html += "<table><tr><th>Seite</th><th>Status</th>"
            + "<th>Kandidaten</th><th>Gruppen</th>"
            + "<th>Score</th><th>Beste Pipeline</th>"
            + "<th>Beste Gruppe</th></tr>";

        for (const page of recoverability.pages) {
            html += "<tr>"
                + "<td>" + escapeHtml(page.page_number) + "</td>"
                + "<td>" + escapeHtml(page.status) + "</td>"
                + "<td>" + escapeHtml(page.candidate_count) + "</td>"
                + "<td>" + escapeHtml(page.candidate_group_count || 0) + "</td>"
                + "<td>" + escapeHtml(page.best_score) + "</td>"
                + "<td>" + escapeHtml(page.best_pipeline_id) + "</td>"
                + "<td>" + escapeHtml(page.best_group_state || "") + "</td>"
                + "</tr>";
        }

        html += "</table>";
    }

    if (recoverability.notice) {
        html += "<p class='small'>"
            + escapeHtml(recoverability.notice)
            + "</p>";
    }

    return html;
}

function renderImageRecoverabilityGroups(recoverability) {
    if (!recoverability || !recoverability.candidate_groups) {
        return "";
    }

    const groups = Array.isArray(recoverability.candidate_groups.groups)
        ? recoverability.candidate_groups.groups
        : [];

    if (!groups.length) {
        return "";
    }

    let html = "<table><tr><th>Rang</th><th>Status</th>"
        + "<th>Pipelines</th><th>Familien</th>"
        + "<th>Konfidenz</th><th>Konsistenz</th>"
        + "<th>Preview/Hash</th></tr>";

    let rank = 1;

    for (const group of groups) {
        html += "<tr>"
            + "<td>" + escapeHtml(rank) + "</td>"
            + "<td>" + escapeHtml(group.state) + "</td>"
            + "<td>" + escapeHtml(group.pipeline_count) + "</td>"
            + "<td>" + escapeHtml(group.transformation_family_count) + "</td>"
            + "<td>" + escapeHtml(group.mean_confidence) + "</td>"
            + "<td>" + escapeHtml(group.consistency_score) + "</td>"
            + "<td>"
            + escapeHtml(group.representative_masked_preview || "")
            + " "
            + escapeHtml(group.candidate_hash || "")
            + "</td>"
            + "</tr>";
        rank += 1;
    }

    html += "</table>";
    const selection = recoverability.adaptive_selection || {};
    html += "<p>Adaptive Auswahl: " + escapeHtml(selection.preset || "")
        + "; " + escapeHtml(selection.selected_count || 0) + "/"
        + escapeHtml(selection.limit || 0) + "; Gründe "
        + escapeHtml(pageList(selection.reason_codes || [])) + "</p>";
    const regional = Array.isArray(recoverability.regional_candidates) ? recoverability.regional_candidates : [];
    if (regional.length) {
        html += "<table><tr><th>Region</th><th>BBox</th><th>Status</th><th>Pipelines</th><th>Konfidenz</th><th>Stabilität</th><th>Preview/Hash</th><th>Gründe</th></tr>";
        for (const item of regional) {
            html += "<tr><td>" + escapeHtml(item.region_id) + "</td><td>" + escapeHtml(pageList(item.bbox || []))
                + "</td><td>" + escapeHtml(item.state) + "</td><td>" + escapeHtml(pageList(item.supporting_pipeline_ids || []))
                + "</td><td>" + escapeHtml(item.mean_confidence) + "</td><td>" + escapeHtml(item.stability_score)
                + "</td><td>" + escapeHtml(item.masked_preview || "") + " " + escapeHtml(item.candidate_hash || "")
                + "</td><td>" + escapeHtml(pageList(item.selection_reasons || [])) + "</td></tr>";
        }
        html += "</table>";
    }
    return html;
}

function renderImageManipulation(manipulation) {
    if (!manipulation) {
        return "";
    }

    let html = "<h4>Image-Manipulation</h4>"
        + "<p><b>"
        + escapeHtml(manipulation.status)
        + "</b> | Review-Seiten "
        + escapeHtml(manipulation.review_page_count || 0)
        + " | Max-Signale "
        + escapeHtml(manipulation.max_review_signal_count || 0)
        + " | Max-Regionen "
        + escapeHtml(manipulation.max_region_count || 0)
        + "</p>";

    if (Array.isArray(manipulation.review_pages)
            && manipulation.review_pages.length) {
        html += "<p>Seiten: "
            + escapeHtml(pageList(manipulation.review_pages))
            + "</p>";
    }

    if (Array.isArray(manipulation.pages)
            && manipulation.pages.length) {
        html += "<table><tr><th>Seite</th><th>Status</th>"
            + "<th>Signale</th><th>Regionen</th>"
            + "<th>ELA Mean</th><th>Noise</th>"
            + "<th>Sharpness</th></tr>";

        for (const page of manipulation.pages) {
            html += "<tr>"
                + "<td>" + escapeHtml(page.page_number) + "</td>"
                + "<td>" + escapeHtml(page.status) + "</td>"
                + "<td>" + escapeHtml(page.review_signal_count) + "</td>"
                + "<td>" + escapeHtml(page.region_count) + "</td>"
                + "<td>" + escapeHtml(page.ela_mean_difference) + "</td>"
                + "<td>" + escapeHtml(page.noise_inconsistency_score) + "</td>"
                + "<td>" + escapeHtml(page.sharpness_inconsistency_score) + "</td>"
                + "</tr>";
        }

        html += "</table>";
    }

    if (manipulation.notice) {
        html += "<p class='small'>"
            + escapeHtml(manipulation.notice)
            + "</p>";
    }

    return html;
}

function renderImageManipulationPage(manipulation) {
    if (!manipulation) {
        return "";
    }

    const ela = manipulation.ela || {};
    const jpeg = manipulation.jpeg || {};
    const noise = manipulation.noise || {};
    const sharpness = manipulation.sharpness || {};
    const alpha = manipulation.alpha || {};
    const resampling = manipulation.resampling || {};
    const copyMove = manipulation.copy_move || {};
    let html = "<table><tr><th>Signal</th><th>Status</th>"
        + "<th>Wert</th><th>Grund</th></tr>";
    html += "<tr><td>ELA</td><td>"
        + escapeHtml(ela.state)
        + "</td><td>mean "
        + escapeHtml(ela.mean_difference || 0)
        + "; p95 "
        + escapeHtml(ela.p95_difference || 0)
        + "; max "
        + escapeHtml(ela.max_difference || 0)
        + "</td><td>"
        + escapeHtml(ela.reason_code || "")
        + "</td></tr>";
    html += "<tr><td>JPEG</td><td>"
        + escapeHtml(jpeg.state)
        + "</td><td>grid "
        + escapeHtml(jpeg.block_grid_score || 0)
        + "; recompression "
        + escapeHtml(jpeg.recompression_score || 0)
        + "; double "
        + escapeHtml(jpeg.possible_double_compression_signal || false)
        + "</td><td>"
        + escapeHtml(jpeg.reason_code || "")
        + "</td></tr>";
    html += "<tr><td>Noise</td><td>"
        + escapeHtml(noise.state)
        + "</td><td>"
        + escapeHtml(noise.inconsistency_score || 0)
        + "</td><td>"
        + escapeHtml(noise.reason_code || "")
        + "</td></tr>";
    html += "<tr><td>Sharpness</td><td>"
        + escapeHtml(sharpness.state)
        + "</td><td>"
        + escapeHtml(sharpness.inconsistency_score || 0)
        + "</td><td>"
        + escapeHtml(sharpness.reason_code || "")
        + "</td></tr>";
    html += "<tr><td>Alpha</td><td>"
        + escapeHtml(alpha.state)
        + "</td><td>ratio "
        + escapeHtml(alpha.non_opaque_pixel_ratio || 0)
        + "; boundary "
        + escapeHtml(alpha.abrupt_boundary_score || 0)
        + "</td><td>"
        + escapeHtml(alpha.reason_code || "")
        + "</td></tr>";
    html += "<tr><td>Resampling</td><td>"
        + escapeHtml(resampling.state)
        + "</td><td>"
        + escapeHtml(resampling.score || 0)
        + "</td><td>"
        + escapeHtml(resampling.reason_code || "")
        + "</td></tr>";
    html += "<tr><td>Copy-Move</td><td>"
        + escapeHtml(copyMove.state)
        + "</td><td>"
        + escapeHtml(copyMove.candidate_count || 0)
        + "</td><td>"
        + escapeHtml(copyMove.reason_code || "")
        + "</td></tr>";
    html += "</table>";

    const candidates = Array.isArray(copyMove.candidates) ? copyMove.candidates : [];
    if (candidates.length) {
        html += "<table><tr><th>Candidate</th><th>Source bbox</th><th>Target bbox</th><th>Similarity</th><th>Displacement</th></tr>";
        for (const candidate of candidates) {
            html += "<tr><td>" + escapeHtml(candidate.candidate_id) + "</td><td>"
                + escapeHtml(pageList(candidate.source_bbox || [])) + "</td><td>"
                + escapeHtml(pageList(candidate.target_bbox || [])) + "</td><td>"
                + escapeHtml(candidate.similarity_score) + "</td><td>"
                + escapeHtml(pageList(candidate.displacement || [])) + "</td></tr>";
        }
        html += "</table>";
    }

    const regions = Array.isArray(manipulation.regions)
        ? manipulation.regions
        : [];

    if (regions.length) {
        html += "<table><tr><th>Region</th><th>BBox</th>"
            + "<th>Signal</th><th>Score</th>"
            + "<th>Reason</th></tr>";

        for (const region of regions) {
            html += "<tr>"
                + "<td>" + escapeHtml(region.region_id) + "</td>"
                + "<td>" + escapeHtml(pageList(region.bbox)) + "</td>"
                + "<td>" + escapeHtml(region.signal_type) + "</td>"
                + "<td>" + escapeHtml(region.score) + "</td>"
                + "<td>" + escapeHtml(region.reason_code) + "</td>"
                + "</tr>";
        }

        html += "</table>";
    }

    return html;
}

function renderEvidenceGraph(graph) {
    if (!graph) {
        return "";
    }

    let html = "<h4>Evidence Graph</h4>"
        + "<p><b>Nodes:</b> "
        + escapeHtml(graph.node_count || 0)
        + " | <b>Edges:</b> "
        + escapeHtml(graph.edge_count || 0)
        + " | <b>Modus:</b> "
        + escapeHtml(graph.mode || "standard")
        + "</p>";

    const categories = graph.category_counts || {};
    const keys = Object.keys(categories).sort();

    if (keys.length) {
        html += "<ul>";

        for (const key of keys) {
            html += "<li>"
                + escapeHtml(key)
                + ": "
                + escapeHtml(categories[key])
                + "</li>";
        }

        html += "</ul>";
    }

    const groups = Array.isArray(graph.page_groups)
        ? graph.page_groups
        : [];

    if (groups.length) {
        html += "<table><tr><th>Seite</th>"
            + "<th>Signale</th><th>Recoverability</th>"
            + "<th>Historie</th><th>Risiko</th>"
            + "<th>Dokumentweit</th></tr>";

        for (const group of groups) {
            html += "<tr>"
                + "<td>" + escapeHtml(group.page_number) + "</td>"
                + "<td>" + escapeHtml(pageList(group.signal_ids)) + "</td>"
                + "<td>" + escapeHtml(pageList(group.recoverability_ids)) + "</td>"
                + "<td>" + escapeHtml(pageList(group.history_ids)) + "</td>"
                + "<td>" + escapeHtml(pageList(group.risk_ids)) + "</td>"
                + "<td>" + escapeHtml(pageList(group.cross_page_ids)) + "</td>"
                + "</tr>";
        }

        html += "</table>";
    }

    if (graph.notice) {
        html += "<p class='small'>"
            + escapeHtml(graph.notice)
            + "</p>";
    }

    return html;
}

function renderForensicWorkspace(workspace) {
    if (!workspace) {
        return "";
    }

    const areas = Array.isArray(workspace.evidence_areas)
        ? workspace.evidence_areas
        : [];
    let html = "<h4>Forensic Workspace</h4>"
        + "<p><b>Modus:</b> "
        + escapeHtml(workspace.mode || "standard")
        + " | Bereiche "
        + escapeHtml(areas.length)
        + "</p>";

    if (workspace.notice) {
        html += "<p class='small'>"
            + escapeHtml(workspace.notice)
            + "</p>";
    }

    if (areas.length) {
        html += "<table><tr><th>Bereich</th>"
            + "<th>Status</th><th>Erweiterungen</th></tr>";

        for (const area of areas) {
            const extensions = Array.isArray(area.extension_points)
                ? area.extension_points
                : [];
            html += "<tr>"
                + "<td>" + escapeHtml(area.area) + "</td>"
                + "<td>" + escapeHtml(area.status) + "</td>"
                + "<td>" + escapeHtml(extensions.length) + "</td>"
                + "</tr>";
        }

        html += "</table>";
    }

    return html;
}

function renderForensicExplanations(payload) {
    if (!payload || !Array.isArray(payload.explanations)
            || payload.explanations.length === 0) {
        return "";
    }
    let html = "<h4>Technical explanations</h4><div class='grid'>";
    for (const item of payload.explanations) {
        const observed = Array.isArray(item.observed_facts) ? item.observed_facts : [];
        const alternatives = Array.isArray(item.alternative_explanations) ? item.alternative_explanations : [];
        const limitations = Array.isArray(item.limitations) ? item.limitations : [];
        const pages = Array.isArray(item.related_pages) ? item.related_pages : [];
        const evidence = Array.isArray(item.supporting_evidence_node_ids) ? item.supporting_evidence_node_ids : [];
        html += "<article class='card'>"
            + "<h4>" + escapeHtml(item.title || "") + "</h4>"
            + "<p><span class='badge'>" + escapeHtml(item.category || "") + "</span> "
            + "<span class='badge'>confidence: " + escapeHtml(item.confidence || "") + "</span></p>"
            + "<p>" + escapeHtml(item.summary || "") + "</p>"
            + "<p><b>Observed evidence:</b> " + escapeHtml(pageList(observed)) + "</p>"
            + "<p><b>Interpretation:</b> " + escapeHtml(item.inferred_interpretation || "") + "</p>"
            + "<p><b>Alternatives:</b> " + escapeHtml(pageList(alternatives)) + "</p>"
            + "<p><b>Limitations:</b> " + escapeHtml(pageList(limitations)) + "</p>"
            + "<p><b>Recommended action:</b> " + escapeHtml(item.recommended_review_action || "") + "</p>"
            + "<p><b>Pages:</b> " + escapeHtml(pageList(pages))
            + " <b>Evidence:</b> " + escapeHtml(pageList(evidence)) + "</p>"
            + "</article>";
    }
    return html + "</div>";
}

function renderForensicCorrelations(payload) {
    if (!payload || !Array.isArray(payload.correlations)
            || payload.correlations.length === 0) {
        return "";
    }
    let html = "<h4>Correlations</h4><div class='grid'>";
    for (const item of payload.correlations) {
        const pages = Array.isArray(item.related_pages) ? item.related_pages : [];
        const observed = Array.isArray(item.observed_facts) ? item.observed_facts : [];
        const alternatives = Array.isArray(item.alternative_explanations) ? item.alternative_explanations : [];
        const limitations = Array.isArray(item.limitations) ? item.limitations : [];
        html += "<article class='card'>"
            + "<h4>" + escapeHtml(item.category || "") + "</h4>"
            + "<p><span class='badge'>" + escapeHtml(item.state || "") + "</span> "
            + "<span class='badge'>score: " + escapeHtml(item.score || 0) + "</span> "
            + "<span class='badge'>confidence: " + escapeHtml(item.confidence || "") + "</span></p>"
            + "<p><b>Independent families/modules:</b> " + escapeHtml(item.independent_family_count || 0)
            + " / " + escapeHtml(item.independent_module_count || 0) + "</p>"
            + "<p><b>Pages:</b> " + escapeHtml(pageList(pages)) + "</p>"
            + "<p><b>Observed facts:</b> " + escapeHtml(pageList(observed)) + "</p>"
            + "<p><b>Interpretation:</b> " + escapeHtml(item.interpretation || "") + "</p>"
            + "<p><b>Alternatives:</b> " + escapeHtml(pageList(alternatives)) + "</p>"
            + "<p><b>Limitations:</b> " + escapeHtml(pageList(limitations)) + "</p>"
            + "<p><b>Recommended action:</b> " + escapeHtml(item.recommended_review_action || "") + "</p>"
            + "</article>";
    }
    return html + "</div>";
}

function renderForensicConfidence(payload) {
    if (!payload || !Array.isArray(payload.sections)
            || payload.sections.length === 0) {
        return "";
    }
    let html = "<h4>Confidence</h4><div class='grid'>";
    for (const item of payload.sections) {
        const positive = Array.isArray(item.positive_factors) ? item.positive_factors : [];
        const negative = Array.isArray(item.negative_factors) ? item.negative_factors : [];
        const limitations = Array.isArray(item.limitations) ? item.limitations : [];
        const correlations = Array.isArray(item.supporting_correlation_ids) ? item.supporting_correlation_ids : [];
        const explanations = Array.isArray(item.supporting_explanation_ids) ? item.supporting_explanation_ids : [];
        html += "<article class='card'>"
            + "<h4>" + escapeHtml(item.domain || "") + "</h4>"
            + "<p><span class='badge'>score: " + escapeHtml(item.score || 0) + "</span> "
            + "<span class='badge'>level: " + escapeHtml(item.level || "") + "</span></p>"
            + "<p><b>Dimensions:</b> strength " + escapeHtml(item.evidence_strength || 0)
            + ", independence " + escapeHtml(item.evidence_independence || 0)
            + ", traceability " + escapeHtml(item.traceability || 0)
            + ", reproducibility " + escapeHtml(item.reproducibility || 0)
            + ", coverage " + escapeHtml(item.analysis_coverage || 0)
            + ", quality " + escapeHtml(item.data_quality || 0)
            + ", uncertainty " + escapeHtml(item.uncertainty || 0) + "</p>"
            + "<p><b>Positive factors:</b> " + escapeHtml(pageList(positive)) + "</p>"
            + "<p><b>Negative factors:</b> " + escapeHtml(pageList(negative)) + "</p>"
            + "<p><b>Limitations:</b> " + escapeHtml(pageList(limitations)) + "</p>"
            + "<p><b>Coverage:</b> " + escapeHtml(JSON.stringify(item.coverage_summary || {})) + "</p>"
            + "<p><b>Correlations:</b> " + escapeHtml(pageList(correlations))
            + " <b>Explanations:</b> " + escapeHtml(pageList(explanations)) + "</p>"
            + "</article>";
    }
    return html + "</div>";
}

function renderInvestigationPlan(payload) {
    if (!payload || !Array.isArray(payload.items) || payload.items.length === 0) {
        return "";
    }
    const summary = payload.summary || {};
    let html = "<h4>Investigation Plan</h4>"
        + "<p>Items: " + escapeHtml(summary.total_items || 0)
        + " | Priorities: " + escapeHtml(JSON.stringify(summary.counts_by_priority || {}))
        + " | Top pages: " + escapeHtml(pageList(summary.top_pages || []))
        + " | Workload: " + escapeHtml(summary.estimated_review_workload_minutes || 0) + " minutes</p>"
        + "<div class='grid'>";
    for (const item of payload.items) {
        const pages = Array.isArray(item.related_pages) ? item.related_pages : [];
        const confidence = Array.isArray(item.supporting_confidence_ids) ? item.supporting_confidence_ids : [];
        const correlations = Array.isArray(item.supporting_correlation_ids) ? item.supporting_correlation_ids : [];
        const limitations = Array.isArray(item.limitations) ? item.limitations : [];
        const completion = Array.isArray(item.completion_criteria) ? item.completion_criteria : [];
        html += "<article class='card'>"
            + "<h4>#" + escapeHtml(item.rank || "") + " " + escapeHtml(item.title || "") + "</h4>"
            + "<p><span class='badge'>" + escapeHtml(item.priority_level || "") + "</span> "
            + "<span class='badge'>score: " + escapeHtml(item.priority_score || 0) + "</span> "
            + "<span class='badge'>" + escapeHtml(item.category || "") + "</span></p>"
            + "<p><b>Target:</b> " + escapeHtml(item.review_target_type || "")
            + " pages " + escapeHtml(pageList(pages)) + "</p>"
            + "<p><b>Reason:</b> " + escapeHtml(item.reason_for_priority || "") + "</p>"
            + "<p><b>Confidence/correlations:</b> " + escapeHtml(pageList(confidence))
            + " / " + escapeHtml(pageList(correlations)) + "</p>"
            + "<p><b>Action:</b> " + escapeHtml(item.recommended_review_action || "") + "</p>"
            + "<p><b>Limitations:</b> " + escapeHtml(pageList(limitations)) + "</p>"
            + "<p><b>Completion:</b> " + escapeHtml(pageList(completion)) + "</p>"
            + "</article>";
    }
    return html + "</div>";
}

function renderFindings(findings) {
    if (!Array.isArray(findings) || findings.length === 0) {
        return "<p class='small'>Keine dokumentweiten Befunde.</p>";
    }

    let html = "<h4>Dokumentweite Befunde</h4><ul>";

    for (const finding of findings) {
        const suffix = finding.pages_truncated
            ? " (gekürzt)"
            : "";

        html += "<li>"
            + escapeHtml(finding.code)
            + ": "
            + escapeHtml(finding.title)
            + " | Seiten: "
            + escapeHtml(pageList(finding.pages))
            + suffix
            + " | "
            + escapeHtml(finding.severity)
            + "/"
            + escapeHtml(finding.evidence)
            + "</li>";
    }

    html += "</ul>";
    return html;
}

function renderPages(pages) {
    if (!Array.isArray(pages) || pages.length === 0) {
        return "<p class='small'>Keine Seitenergebnisse.</p>";
    }

    let html = "<h4>Seiten</h4><table>"
        + "<tr><th>Seite</th><th>Urteil</th>"
        + "<th>Status</th><th>PDF-Risiko</th>"
        + "<th>Recoverability</th><th>Image-Forensics</th>"
        + "<th>Image-Recoverability</th>"
        + "<th>Image-Manipulation</th>"
        + "<th>Befunde</th>"
        + "<th>Warnungen</th><th>Fehler</th></tr>";

    for (const page of pages) {
        const risk = page.pdf_structure_risk;
        const riskText = risk
            ? String(risk.level || "safe")
                + " "
                + String(risk.score || 0)
            : "keine";
        const recovery = page.pdf_recoverability;
        const recoveryText = recovery
            ? String(recovery.status || "recovery_unsupported")
                + " "
                + String(recovery.fragment_count || 0)
            : "keine";
        const imageForensics = page.image_forensics;
        const imageForensicsText = imageForensics
            ? String(imageForensics.status || "unknown")
                + " Signale "
                + String(imageForensics.signal_count || 0)
                + " Entropy "
                + String(imageForensics.entropy || 0)
            : "keine";
        const imageRecovery = page.image_recoverability;
        const imageRecoveryText = imageRecovery
            ? String(imageRecovery.status || "unsupported")
                + " Kandidaten "
                + String(imageRecovery.candidate_count || 0)
                + " Gruppen "
                + String(
                    (
                        imageRecovery.candidate_groups
                        && imageRecovery.candidate_groups.group_count
                    ) || 0
                )
                + " Score "
                + String(imageRecovery.best_score || 0)
            : "keine";
        const imageManipulation = page.image_manipulation;
        const imageManipulationText = imageManipulation
            ? String(imageManipulation.status || "unsupported")
                + " Signale "
                + String(imageManipulation.review_signal_count || 0)
                + " Regionen "
                + String(imageManipulation.region_count || 0)
            : "keine";

        html += "<tr>"
            + "<td>" + escapeHtml(page.page_number) + "</td>"
            + "<td>" + escapeHtml(page.verdict_label_de) + "</td>"
            + "<td>" + escapeHtml(page.status) + "</td>"
            + "<td>" + escapeHtml(riskText) + "</td>"
            + "<td>" + escapeHtml(recoveryText) + "</td>"
            + "<td>" + escapeHtml(imageForensicsText) + "</td>"
            + "<td>" + escapeHtml(imageRecoveryText) + "</td>"
            + "<td>" + escapeHtml(imageManipulationText) + "</td>"
            + "<td>" + escapeHtml(pageList(page.finding_codes)) + "</td>"
            + "<td>" + escapeHtml(page.warning_count) + "</td>"
            + "<td>" + escapeHtml(page.error_count) + "</td>"
            + "</tr>";
    }

    html += "</table>";

    for (const page of pages) {
        html += renderImageRecoverabilityGroups(
            page.image_recoverability
        );
        html += renderImageManipulationPage(
            page.image_manipulation
        );
    }

    return html;
}

let PLAINTEXT_STATE = {enabled: false, error: "", documents: {}};
const PLAINTEXT_IMAGE_URLS = new Map();

async function refreshPlaintext() {
    try {
        const response = await api("/api/klartext");
        const data = await response.json();
        const documents = {};

        for (const item of Array.isArray(data.documents) ? data.documents : []) {
            documents[item.document_name] = item;
        }

        PLAINTEXT_STATE = {enabled: Boolean(data.enabled), error: "", documents};
    } catch (error) {
        PLAINTEXT_STATE = {enabled: false, error: error.message, documents: {}};
    }

    const checkbox = document.getElementById("plaintextMode");

    if (checkbox) {
        checkbox.checked = PLAINTEXT_STATE.enabled;
    }
}

async function setPlaintextMode(enabled) {
    try {
        await api("/api/klartext/mode", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({enabled: Boolean(enabled)}),
        });
    } catch (error) {
        alert(error.message);
    }

    await refreshDocumentResults();
}

function renderPlaintextLines(lines) {
    return "<pre class='plaintext'>"
        + (Array.isArray(lines) ? lines : []).map((line) => escapeHtml(line)).join("\n")
        + "</pre>";
}

function renderPlaintext(documentName) {
    if (!PLAINTEXT_STATE.enabled) {
        return "";
    }

    const data = Object.prototype.hasOwnProperty.call(PLAINTEXT_STATE.documents, documentName)
        ? PLAINTEXT_STATE.documents[documentName]
        : null;

    if (!data) {
        return "<h4>Klartext</h4><p class='small'>Für dieses Dokument liegt noch kein Klartext vor. "
            + "Er entsteht bei der nächsten Analyse mit eingeschaltetem Klartext-Modus.</p>";
    }

    let html = "<h4>Klartext</h4>";

    for (const page of Array.isArray(data.recovered_text) ? data.recovered_text : []) {
        html += "<p><b>Seite " + escapeHtml(page.page_number)
            + ":</b> Text unter Abdeckung</p>"
            + renderPlaintextLines(page.lines);
    }

    for (const item of Array.isArray(data.cross_document) ? data.cross_document : []) {
        const kindLabel = {white: "weißer Balken", image: "Bild-Schwärzung"}[item.overlay_kind] || "schwarzer Balken";
        html += "<p><b>Seite " + escapeHtml(item.page_number)
            + " (" + escapeHtml(kindLabel) + "):</b> lesbar in " + escapeHtml(item.other_document_name)
            + " (Seite " + escapeHtml(item.other_page_number) + ")</p>"
            + renderPlaintextLines(item.lines);
    }

    for (const box of Array.isArray(data.scan_boxes) ? data.scan_boxes : []) {
        html += "<p><b>Seite " + escapeHtml(box.page_number) + ", "
            + escapeHtml(box.box_id) + ":</b> " + escapeHtml(box.status)
            + " (Kanal " + escapeHtml(box.best_channel || "-") + ")</p>";

        if (box.ocr && Array.isArray(box.ocr.lines) && box.ocr.lines.length) {
            html += "<p class='small'>Texterkennung (Vorschlag, "
                + (box.ocr.certain ? "sicher" : "unsicher") + ", "
                + escapeHtml(Math.round(Number(box.ocr.confidence) || 0)) + " %, Ansicht "
                + escapeHtml(box.ocr.view) + (box.ocr.mirrored ? ", gespiegelt" : "") + ")</p>"
                + renderPlaintextLines(box.ocr.lines);
        }

        html += "<div class='plaintext-images'>";

        for (const image of Array.isArray(box.images) ? box.images : []) {
            html += "<figure><img alt='' data-plaintext-image='" + escapeHtml(image.file)
                + "'><figcaption>" + escapeHtml(image.label) + "</figcaption></figure>";
        }

        html += "</div>";
    }

    const fusionLabels = {
        box: "Balken im Gegenlicht lesbar",
        hidden_text: "Text unter heller Abdeckung",
        photo_only_text: "Text nur in der zweiten Aufnahme (unbestätigt)",
    };

    for (const item of Array.isArray(data.scan_fusion) ? data.scan_fusion : []) {
        html += "<p><b>Seite " + escapeHtml(item.page_number) + ":</b> "
            + escapeHtml(fusionLabels[item.kind] || "") + " (zweite Aufnahme "
            + escapeHtml(item.other_document_name) + ", Seite " + escapeHtml(item.other_page_number) + ")</p>";

        if (item.ocr && Array.isArray(item.ocr.lines) && item.ocr.lines.length) {
            html += "<p class='small'>Texterkennung (Vorschlag, "
                + (item.ocr.certain ? "sicher" : "unsicher") + ", "
                + escapeHtml(Math.round(Number(item.ocr.confidence) || 0)) + " %)</p>"
                + renderPlaintextLines(item.ocr.lines);
        }

        html += "<div class='plaintext-images'>";

        for (const image of Array.isArray(item.images) ? item.images : []) {
            html += "<figure><img alt='' data-plaintext-image='" + escapeHtml(image.file)
                + "'><figcaption>" + escapeHtml(image.label) + "</figcaption></figure>";
        }

        html += "</div>";
    }

    for (const item of Array.isArray(data.obscured_text) ? data.obscured_text : []) {
        html += "<p><b>Seite " + escapeHtml(item.page_number) + ", " + escapeHtml(item.region_id) + ":</b> "
            + (item.kind === "pixelated" ? "verpixelt, Blockgröße " + escapeHtml(item.block_size) + " px" : "unscharf") + "</p>";

        for (const [title, matches] of [["Kandidaten", item.candidates], ["Zeichensuche", item.search]]) {
            const rows = (Array.isArray(matches) ? matches : []).map((match, index) =>
                (index + 1) + ". " + match.text + "  [Abweichung " + Number(match.score).toFixed(4)
                + (Number(match.score) <= (match.sigma ? 0.03 : 0.02) ? " (gut)" : " (schwach)") + ", " + match.font + " " + match.size + " px]");

            if (rows.length) {
                html += "<p class='small'>" + title + "</p>" + renderPlaintextLines(rows);
            }
        }

        html += "<div class='plaintext-images'>";

        for (const image of Array.isArray(item.images) ? item.images : []) {
            html += "<figure><img alt='' data-plaintext-image='" + escapeHtml(image.file)
                + "'><figcaption>" + escapeHtml(image.label) + "</figcaption></figure>";
        }

        html += "</div>";
    }

    if (!data.has_content) {
        html += "<p class='small'>Kein freigelegter Inhalt.</p>";
    }

    return html;
}

async function loadPlaintextImages(root) {
    for (const image of root.querySelectorAll("img[data-plaintext-image]")) {
        const file = image.getAttribute("data-plaintext-image");

        if (!/^[0-9a-f]{16}[A-Za-z0-9_-]*\.png$/.test(file)) {
            continue;
        }

        try {
            if (!PLAINTEXT_IMAGE_URLS.has(file)) {
                const response = await api("/api/klartext/image/" + encodeURIComponent(file));
                PLAINTEXT_IMAGE_URLS.set(file, URL.createObjectURL(await response.blob()));
            }

            image.src = PLAINTEXT_IMAGE_URLS.get(file);
        } catch (error) {
            image.alt = error.message;
        }
    }
}

async function refreshDocumentResults() {
    try {
        await refreshPlaintext();
        const response = await api(
            "/api/document-results"
        );
        const data = await response.json();

        if (!data.documents || data.documents.length === 0) {
            document.getElementById(
                "documentResults"
            ).textContent =
                "Noch keine Dokumentergebnisse vorhanden.";
            return;
        }

        let html = "";

        for (const documentResult of data.documents) {
            html += "<section>"
                + "<h3>"
                + escapeHtml(documentResult.document_name)
                + "</h3>"
                + "<p><b>Dokumenturteil:</b> "
                + escapeHtml(documentResult.verdict_label_de)
                + " | ausgewählte Seiten: "
                + escapeHtml(documentResult.selected_page_count)
                + " / erwartet: "
                + escapeHtml(documentResult.expected_page_count)
                + "</p>"
                + renderPdfStructure(documentResult.pdf_structure)
                + renderPdfRisk(documentResult.pdf_structure_risk)
                + renderDocumentHistory(
                    documentResult.document_history
                )
                + renderAttachmentInventory(
                    documentResult.attachment_inventory
                )
                + renderScanRedaction(
                    documentResult.scan_redaction,
                    documentResult.pages
                )
                + renderEvidenceGraph(
                    documentResult.evidence_graph
                )
                + renderForensicWorkspace(
                    documentResult.forensic_workspace
                )
                + renderForensicExplanations(
                    documentResult.forensic_explanations
                )
                + renderForensicCorrelations(
                    documentResult.forensic_correlations
                )
                + renderForensicConfidence(
                    documentResult.forensic_confidence
                )
                + renderInvestigationPlan(
                    documentResult.investigation_plan
                )
                + renderPdfRecoverability(
                    documentResult.pdf_recoverability
                )
                + renderImageRecoverability(
                    documentResult.image_recoverability
                )
                + renderImageManipulation(
                    documentResult.image_manipulation
                )
                + "<p class='small'>"
                + escapeHtml(documentResult.pdf_candidate_notice || "")
                + "</p>"
                + renderPlaintext(documentResult.document_name)
                + renderFindings(documentResult.cross_page_findings)
                + renderPages(documentResult.pages)
                + "</section>";
        }

        const target = document.getElementById("documentResults");
        target.innerHTML = html;
        await loadPlaintextImages(target);

    } catch (error) {
        document.getElementById(
            "documentResults"
        ).textContent = error.message;
    }
}

const CROSS_DOCUMENT_STATUS_LABELS = {
    single_document: "weniger als zwei auswertbare PDFs",
    no_related_documents: "keine zusammengehörigen Dokumente",
    related_no_disclosure: "zusammengehörige Dokumente, keine Offenlegung",
    disclosure_detected: "Offenlegung durch andere Fassung",
    analysis_failed: "Abgleich fehlgeschlagen",
};

const CROSS_DOCUMENT_ORIGIN_LABELS = {
    same_lineage: "gleiche Herkunft",
    likely_related: "wahrscheinlich verwandt",
    unrelated: "nicht verwandt",
};

function lookupLabel(labels, key) {
    return Object.prototype.hasOwnProperty.call(labels, key)
        ? labels[key]
        : String(key);
}

function renderCrossDocument(result) {
    if (!result || !result.analyzed_document_count || result.analyzed_document_count < 2) {
        return "Noch kein Abgleich mit mindestens zwei PDFs vorhanden.";
    }

    const names = {};

    for (const item of Array.isArray(result.documents) ? result.documents : []) {
        names[item.id] = item.document_name;
    }

    const nameOf = (id) => Object.prototype.hasOwnProperty.call(names, id) ? names[id] : id;
    let html = "<p><b>"
        + escapeHtml(lookupLabel(CROSS_DOCUMENT_STATUS_LABELS, result.status))
        + "</b> | PDFs "
        + escapeHtml(result.analyzed_document_count)
        + "/"
        + escapeHtml(result.document_count)
        + " | verwandte Paare "
        + escapeHtml(result.related_pair_count || 0)
        + " | offengelegte Bereiche "
        + escapeHtml(result.disclosed_region_count || 0)
        + "</p>";
    const pairs = Array.isArray(result.pairs) ? result.pairs : [];

    if (pairs.length) {
        html += "<table><tr><th>Geschwärzt in</th><th>Verglichen mit</th>"
            + "<th>Herkunft</th><th>Belege</th><th>Offengelegte Bereiche</th>"
            + "<th>Seiten</th></tr>";

        for (const pair of pairs) {
            const evidence = Array.isArray(pair.origin_evidence) ? pair.origin_evidence : [];
            html += "<tr>"
                + "<td>" + escapeHtml(nameOf(pair.source_id)) + "</td>"
                + "<td>" + escapeHtml(nameOf(pair.other_id)) + "</td>"
                + "<td>" + escapeHtml(lookupLabel(CROSS_DOCUMENT_ORIGIN_LABELS, pair.origin_state)) + "</td>"
                + "<td>" + escapeHtml(evidence.join(", ")) + "</td>"
                + "<td>" + escapeHtml(pair.disclosed_region_count || 0) + "</td>"
                + "<td>" + escapeHtml(pageList(pair.disclosed_pages || []) || "-") + "</td>"
                + "</tr>";
        }

        html += "</table>";
    }

    if (result.notice) {
        html += "<p class='small'>" + escapeHtml(result.notice) + "</p>";
    }

    return html;
}

async function refreshCrossDocument() {
    const target = document.getElementById("crossDocumentResults");

    try {
        const response = await api("/api/cross-document");
        const data = await response.json();
        const html = renderCrossDocument(data.available ? data.result : null);

        if (html.startsWith("<")) {
            target.innerHTML = html;
        } else {
            target.textContent = html;
        }
    } catch (error) {
        target.textContent = error.message;
    }
}

async function startAnalysis() {
    try {
        const profile =
            document.getElementById(
                "profile"
            ).value;

        const preset =
            document.getElementById(
                "preset"
            ).value;

        await api(
            "/api/analysis/start",
            {
                method: "POST",
                body: JSON.stringify({
                    profile,
                    preset
                })
            }
        );

        await refreshStatus();

    } catch (error) {
        alert(error.message);
    }
}

async function cancelAnalysis() {
    try {
        await api(
            "/api/analysis/cancel",
            {method: "POST"}
        );

        await refreshStatus();

    } catch (error) {
        alert(error.message);
    }
}

async function openReport() {
    try {
        const response = await api(
            "/api/report"
        );

        const blob = await response.blob();
        const target = URL.createObjectURL(blob);

        window.open(
            target,
            "_blank"
        );

    } catch (error) {
        alert(error.message);
    }
}

async function refreshAll() {
    await Promise.allSettled([
        refreshStatus(),
        refreshHardware(),
        refreshInputs(),
        refreshJobs(),
        refreshDocumentResults(),
        refreshCrossDocument()
    ]);
}

refreshAll();
setInterval(refreshStatus, 2000);
setInterval(refreshJobs, 8000);
setInterval(refreshDocumentResults, 10000);
setInterval(refreshCrossDocument, 10000);
setInterval(refreshHardware, 12000);
</script>
</body>
</html>
"""
