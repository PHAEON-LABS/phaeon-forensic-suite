from __future__ import annotations

import json
import hmac
import os
from pathlib import Path
from typing import Literal

from fastapi import (
    Depends,
    FastAPI,
    HTTPException,
    Request,
)
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
)
from pydantic import BaseModel

from forensic_suite.config import (
    APP_NAME,
    REPORT_DIR,
    VERSION,
)
from forensic_suite.core.analysis_settings import (
    PRESET_LABELS,
)
from forensic_suite.core.plaintext_results import (
    PLAINTEXT_DIR_NAME,
    load_all_plaintext,
    plaintext_image_path,
    plaintext_mode_enabled,
    set_plaintext_mode,
)
from forensic_suite.core.cross_document import (
    CROSS_DOCUMENT_RESULT_NAME,
    load_cross_document_result,
)
from forensic_suite.core.document_results import (
    DocumentAnalysisResult,
)
from forensic_suite.core.pdf_recoverability import (
    recoverability_json_is_privacy_safe,
)
from forensic_suite.core.result_presentation import (
    document_presentation,
)
from forensic_suite.core.resources import (
    HardwareGovernor,
)
from forensic_suite.engines.loader import (
    scan_inputs,
)
from forensic_suite.server.dashboard import (
    DASHBOARD_HTML,
)
from forensic_suite.server.jobs import (
    get_job,
    list_jobs,
)
from forensic_suite.server.state import (
    SERVER_STATE,
)


app = FastAPI(
    title=f"{APP_NAME} Server",
    version=VERSION,
    description=(
        "Lokale Schnittstelle für Dokumentanalyse, "
        "Jobsteuerung und Reports."
    ),
)


class PlaintextModeRequest(BaseModel):
    enabled: bool


class StartRequest(BaseModel):
    profile: Literal[
        "auto",
        "eco",
        "balanced",
        "performance",
    ] = "auto"

    preset: Literal[
        "quick",
        "standard",
        "deep",
        "expert",
    ] = "standard"

    forensic_mode: bool = False


def require_auth(request: Request):
    configured_token = os.getenv(
        "FORENSIC_API_TOKEN",
        "",
    ).strip()

    if not configured_token:
        return True

    provided = request.headers.get(
        "Authorization",
        "",
    )

    expected = (
        f"Bearer {configured_token}"
    )

    if not hmac.compare_digest(
        provided,
        expected,
    ):
        raise HTTPException(
            status_code=401,
            detail="Ungültiges oder fehlendes API-Token.",
            headers={
                "WWW-Authenticate": "Bearer"
            },
        )

    return True


@app.get(
    "/",
    response_class=HTMLResponse,
)
def dashboard():
    return DASHBOARD_HTML


@app.get("/api/health")
def health():
    """
    Minimaler öffentlicher Container-Healthcheck.
    Gibt keine Dokument- oder Jobdaten aus.
    """
    return {
        "status": "ok",
        "application": APP_NAME,
        "version": VERSION,
    }


@app.get("/api/status")
def status(
    _=Depends(require_auth),
):
    return SERVER_STATE.status()


@app.get("/api/hardware")
def hardware(
    _=Depends(require_auth),
):
    governor = HardwareGovernor()

    return {
        "description": governor.describe(),
        "settings": (
            governor.settings.to_dict()
        ),
        "snapshot": governor.snapshot(),
    }


@app.get("/api/inputs")
def inputs(
    _=Depends(require_auth),
):
    items = scan_inputs()

    return {
        "count": len(items),
        "items": [
            {
                "ordinal": index,
                "name": item.name,
                "kind": item.kind,
                "page": item.page,
                "description": (
                    item.description
                ),
                "source": item.path.name,
            }
            for index, item in enumerate(
                items,
                start=1,
            )
        ],
    }


@app.get("/api/jobs")
def jobs(
    limit: int = 25,
    _=Depends(require_auth),
):
    safe_limit = max(
        1,
        min(int(limit), 100),
    )

    return {
        "jobs": list_jobs(
            limit=safe_limit
        )
    }


@app.get("/api/jobs/{job_id}")
def job_detail(
    job_id: int,
    _=Depends(require_auth),
):
    result = get_job(job_id)

    if result is None:
        raise HTTPException(
            status_code=404,
            detail="Job nicht gefunden.",
        )

    return result


@app.post("/api/analysis/start")
def start_analysis(
    request: StartRequest,
    _=Depends(require_auth),
):
    try:
        return SERVER_STATE.start(
            profile=request.profile,
            preset=request.preset,
            forensic_mode=request.forensic_mode,
        )

    except RuntimeError as exc:
        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc


@app.post("/api/analysis/cancel")
def cancel_analysis(
    _=Depends(require_auth),
):
    cancelled = SERVER_STATE.cancel()

    if not cancelled:
        raise HTTPException(
            status_code=409,
            detail="Es läuft keine Serveranalyse.",
        )

    return SERVER_STATE.status()


@app.get("/api/report")
def report(
    _=Depends(require_auth),
):
    report_path = (
        REPORT_DIR / "report.html"
    )

    if not report_path.exists():
        raise HTTPException(
            status_code=404,
            detail="Noch kein Report vorhanden.",
        )

    return FileResponse(
        report_path,
        media_type="text/html",
        filename="forensic-suite-report.html",
    )


@app.get("/api/document-results")
def document_results(
    _=Depends(require_auth),
):
    result_dir = (
        REPORT_DIR / "document_results"
    )

    if not result_dir.exists():
        return {
            "count": 0,
            "documents": [],
        }

    documents = []

    for path in sorted(result_dir.glob("*.json")):
        try:
            payload = json.loads(
                path.read_text(encoding="utf-8")
            )
            document = DocumentAnalysisResult.from_dict(
                payload
            )
        except Exception:
            continue

        presentation = document_presentation(document)

        if not recoverability_json_is_privacy_safe(
            presentation
        ):
            continue

        documents.append(presentation)

    return {
        "count": len(documents),
        "documents": documents,
    }


@app.get("/api/cross-document")
def cross_document(
    _=Depends(require_auth),
):
    payload = load_cross_document_result(
        REPORT_DIR / CROSS_DOCUMENT_RESULT_NAME
    )

    if payload is None or not recoverability_json_is_privacy_safe(payload):
        return {"available": False}

    return {"available": True, "result": payload}


LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost", "testclient"}


def require_plaintext_access(
    request: Request,
    _=Depends(require_auth),
):
    """Klartext only for local clients unless an API token protects it."""

    token = os.getenv("FORENSIC_API_TOKEN", "").strip()
    host = request.client.host if request.client else ""

    if not token and host not in LOOPBACK_HOSTS:
        raise HTTPException(
            status_code=403,
            detail=(
                "Klartext wird im Netzwerk nur mit gesetztem "
                "FORENSIC_API_TOKEN ausgeliefert."
            ),
        )

    return True


@app.get("/api/klartext")
def plaintext_results(
    _=Depends(require_plaintext_access),
):
    enabled = plaintext_mode_enabled()

    if not enabled:
        return {"enabled": False, "documents": []}

    return {
        "enabled": True,
        "documents": load_all_plaintext(REPORT_DIR / PLAINTEXT_DIR_NAME),
    }


@app.get("/api/klartext/image/{file_name}")
def plaintext_image(
    file_name: str,
    _=Depends(require_plaintext_access),
):
    path = (
        plaintext_image_path(REPORT_DIR / PLAINTEXT_DIR_NAME, file_name)
        if plaintext_mode_enabled()
        else None
    )

    if path is None:
        raise HTTPException(status_code=404, detail="Bild nicht vorhanden.")

    return FileResponse(path, media_type="image/png")


@app.post("/api/klartext/mode")
def plaintext_mode(
    request: PlaintextModeRequest,
    _=Depends(require_plaintext_access),
):
    set_plaintext_mode(request.enabled)
    return {"enabled": plaintext_mode_enabled()}


@app.get("/api/configuration")
def configuration(
    _=Depends(require_auth),
):
    return {
        "profiles": [
            "auto",
            "eco",
            "balanced",
            "performance",
        ],
        "presets": PRESET_LABELS,
        "plaintext_mode": plaintext_mode_enabled(),
        "token_required": bool(
            os.getenv(
                "FORENSIC_API_TOKEN",
                "",
            ).strip()
        ),
    }
