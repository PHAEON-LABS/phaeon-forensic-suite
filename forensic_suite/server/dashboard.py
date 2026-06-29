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
        refreshJobs()
    ]);
}

refreshAll();
setInterval(refreshStatus, 2000);
setInterval(refreshJobs, 8000);
setInterval(refreshHardware, 12000);
</script>
</body>
</html>
"""
