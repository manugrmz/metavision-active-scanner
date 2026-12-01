"""API REST de METAVISION: lanza escaneos y sirve el dashboard."""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections import defaultdict
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ..diff import diff_dicts
from ..engine import PROFILES, AuthorizationRequired, ScanError, ScanOptions, Scanner
from ..models import ScanResult
from ..modules import catalog
from ..report import to_html, to_markdown
from .store import TRIAGE_STATUSES, ScanStore

STATIC_DIR = Path(__file__).parent / "static"


class ScanRequest(BaseModel):
    target: str
    profile: str = "normal"
    modules: list[str] | None = None
    authorized: bool = False
    allow_private: bool = False
    time_based: bool | None = None
    oob: bool | None = None
    max_pages: int | None = None
    max_depth: int | None = None
    rps: float | None = None
    concurrency: int | None = None
    timeout: float | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    cookie: str | None = None
    proxy: str | None = None
    verify_tls: bool | None = None
    oob_public_host: str | None = None
    include_hosts: list[str] = Field(default_factory=list)
    exclude_patterns: list[str] = Field(default_factory=list)
    browser: bool = False
    browser_pages: int = 5
    screenshots: bool = False
    login_url: str | None = None
    login_data: dict[str, str] = Field(default_factory=dict)
    login_json: dict[str, str] | None = None
    login_check: str | None = None
    basic_auth: str | None = None
    wordlist: str | None = None
    wordlist_limit: int = 200
    openapi: str | None = None


class FindingStateUpdate(BaseModel):
    status: str = "open"
    note: str | None = None


class ScanManager:
    """Coordina escaneos en segundo plano y sus canales de eventos SSE."""

    def __init__(self, store: ScanStore, max_concurrent: int = 2) -> None:
        self.store = store
        self._sem = asyncio.Semaphore(max_concurrent)
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._queues: dict[str, list[asyncio.Queue[dict[str, Any]]]] = defaultdict(list)

    # --------------------------------------------------------------- events
    def subscribe(self, scan_id: str) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._queues[scan_id].append(queue)
        return queue

    def unsubscribe(self, scan_id: str, queue: asyncio.Queue[dict[str, Any]]) -> None:
        listeners = self._queues.get(scan_id)
        if not listeners:
            return
        if queue in listeners:
            listeners.remove(queue)
        if not listeners:
            self._queues.pop(scan_id, None)

    def publish(self, scan_id: str, event: dict[str, Any]) -> None:
        for queue in list(self._queues.get(scan_id, [])):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:  # pragma: no cover - defensivo
                pass

    # ------------------------------------------------------------- lifecycle
    def submit(self, scan_id: str, options: ScanOptions) -> None:
        task = asyncio.create_task(self._run(scan_id, options))
        self._tasks[scan_id] = task
        task.add_done_callback(lambda _t: self._tasks.pop(scan_id, None))

    def cancel(self, scan_id: str) -> bool:
        task = self._tasks.get(scan_id)
        if task is None or task.done():
            return False
        task.cancel()
        self.store.set_cancelled(scan_id)
        self.publish(scan_id, {"type": "done", "status": "cancelled"})
        return True

    async def _run(self, scan_id: str, options: ScanOptions) -> None:
        self.publish(
            scan_id,
            {
                "type": "progress",
                "phase": "queue",
                "message": "En cola de ejecucion",
                "percent": 0,
            },
        )
        async with self._sem:
            self.store.set_running(scan_id)
            self.publish(
                scan_id,
                {
                    "type": "progress",
                    "phase": "start",
                    "message": "Escaneo iniciado",
                    "percent": 1,
                },
            )

            def on_event(event: dict[str, Any]) -> None:
                self.publish(scan_id, event)

            scanner = Scanner(options, on_event=on_event)
            try:
                result = await scanner.run()
                result.scan_id = scan_id
                self.store.set_result(result)
                self.publish(
                    scan_id,
                    {
                        "type": "done",
                        "status": "finished",
                        "summary": result.summary(),
                    },
                )
            except asyncio.CancelledError:
                self.store.set_cancelled(scan_id)
                self.publish(scan_id, {"type": "done", "status": "cancelled"})
                raise
            except (AuthorizationRequired, ScanError) as exc:
                self.store.set_error(scan_id, str(exc))
                self.publish(scan_id, {"type": "done", "status": "failed", "error": str(exc)})
            except Exception as exc:  # noqa: BLE001 - la API no debe caerse
                self.store.set_error(scan_id, f"{type(exc).__name__}: {exc}")
                self.publish(
                    scan_id,
                    {"type": "done", "status": "failed", "error": str(exc)},
                )


def create_app(db_path: str | None = None, token: str | None = None) -> FastAPI:
    db_path = db_path or os.environ.get("METAVISION_DB", "metavision.db")
    token = token if token is not None else os.environ.get("METAVISION_API_TOKEN")
    store = ScanStore(db_path)
    manager = ScanManager(store)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        for scan_id in list(manager._tasks):
            manager.cancel(scan_id)
        store.close()

    app = FastAPI(
        title="METAVISION API",
        version="1.0.0",
        description="Escaner de vulnerabilidades web ofensivo. Solo objetivos autorizados.",
        lifespan=lifespan,
    )
    app.state.store = store
    app.state.manager = manager
    app.state.token = token

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.middleware("http")
    async def api_token_guard(request: Request, call_next):
        if token and request.url.path.startswith("/api/"):
            provided = request.headers.get("x-api-token") or request.query_params.get("token")
            if provided != token:
                return JSONResponse({"detail": "Token de API invalido"}, status_code=401)
        return await call_next(request)

    @app.get("/", include_in_schema=False)
    async def dashboard() -> FileResponse:
        index = STATIC_DIR / "index.html"
        if not index.is_file():
            raise HTTPException(status_code=500, detail="Dashboard no instalado")
        return FileResponse(index)

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": app.version,
            "scans": store.summary_counts(),
            "time": time.time(),
        }

    @app.get("/api/modules")
    async def modules() -> list[dict[str, str]]:
        return catalog()

    @app.get("/api/profiles")
    async def profiles() -> dict[str, Any]:
        return {
            "profiles": [
                {
                    "name": name,
                    "max_pages": values["max_pages"],
                    "max_depth": values["max_depth"],
                    "rps": values["rps"],
                    "time_based": values["time_based"],
                }
                for name, values in PROFILES.items()
            ]
        }

    @app.post("/api/scans", status_code=202)
    async def create_scan(payload: ScanRequest) -> dict[str, Any]:
        if not payload.authorized:
            raise HTTPException(
                status_code=403,
                detail=(
                    "Debes confirmar autorizacion explicita sobre el objetivo "
                    "(authorized=true)."
                ),
            )
        parts = urlsplit(payload.target)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise HTTPException(status_code=400, detail="URL de objetivo invalida")
        if payload.profile not in PROFILES:
            raise HTTPException(status_code=400, detail="Perfil desconocido")

        data = payload.model_dump(exclude_none=True)
        try:
            options = ScanOptions.from_dict(data)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        scan_id = store.create(payload.target, options.profile, options.to_dict())
        manager.submit(scan_id, options)
        return {"id": scan_id, "status": "queued"}

    @app.get("/api/scans")
    async def list_scans(limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        return store.list(limit=max(1, min(200, limit)), offset=max(0, offset))

    @app.get("/api/scans/{scan_id}")
    async def get_scan(scan_id: str) -> dict[str, Any]:
        record = store.get(scan_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Escaneo no encontrado")
        return _with_states(record, store)

    @app.get("/api/scans/{scan_id}/findings")
    async def get_findings(scan_id: str, severity: str | None = None) -> list[dict[str, Any]]:
        record = store.get(scan_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Escaneo no encontrado")
        record = _with_states(record, store)
        result = record.get("result") or {}
        findings = result.get("findings", [])
        if severity:
            findings = [f for f in findings if f.get("severity") == severity]
        return findings

    @app.patch("/api/scans/{scan_id}/findings/{fingerprint}")
    async def set_finding_state(
        scan_id: str, fingerprint: str, payload: FindingStateUpdate
    ) -> dict[str, Any]:
        record = store.get(scan_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Escaneo no encontrado")
        known = {
            item.get("id")
            for item in ((record.get("result") or {}).get("findings") or [])
        }
        if fingerprint not in known:
            raise HTTPException(status_code=404, detail="Hallazgo no encontrado")
        if payload.status not in TRIAGE_STATUSES:
            raise HTTPException(
                status_code=400,
                detail=f"Estado invalido. Valores: {', '.join(TRIAGE_STATUSES)}",
            )
        store.set_finding_state(scan_id, fingerprint, payload.status, payload.note)
        return {"id": fingerprint, "status": payload.status, "note": payload.note}

    @app.get("/api/scans/{scan_id}/diff")
    async def scan_diff(scan_id: str, against: str) -> dict[str, Any]:
        current = store.get(scan_id)
        previous = store.get(against)
        if current is None or previous is None:
            raise HTTPException(status_code=404, detail="Escaneo no encontrado")
        current_result = current.get("result")
        previous_result = previous.get("result")
        if not current_result or not previous_result:
            raise HTTPException(
                status_code=409, detail="Ambos escaneos deben haber terminado"
            )
        return diff_dicts(current_result, previous_result)

    @app.delete("/api/scans/{scan_id}")
    async def delete_scan(scan_id: str) -> dict[str, Any]:
        if store.get(scan_id) is None:
            raise HTTPException(status_code=404, detail="Escaneo no encontrado")
        manager.cancel(scan_id)
        store.delete(scan_id)
        return {"deleted": scan_id}

    @app.get("/api/scans/{scan_id}/events")
    async def scan_events(scan_id: str, request: Request) -> StreamingResponse:
        if store.get(scan_id) is None:
            raise HTTPException(status_code=404, detail="Escaneo no encontrado")

        async def stream():
            queue = manager.subscribe(scan_id)
            try:
                yield _sse({"type": "hello", "id": scan_id})
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        event = await asyncio.wait_for(queue.get(), timeout=15.0)
                    except asyncio.TimeoutError:
                        yield ": keep-alive\n\n"
                        continue
                    yield _sse(event)
                    if event.get("type") == "done":
                        break
            finally:
                manager.unsubscribe(scan_id, queue)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/scans/{scan_id}/report.json")
    async def report_json(scan_id: str) -> JSONResponse:
        result = _require_result(store, scan_id)
        return JSONResponse(
            result.to_dict(),
            headers={
                "Content-Disposition": f'attachment; filename="metavision-{scan_id}.json"'
            },
        )

    @app.get("/api/scans/{scan_id}/report.html")
    async def report_html(scan_id: str) -> HTMLResponse:
        result = _require_result(store, scan_id)
        return HTMLResponse(
            to_html(result),
            headers={
                "Content-Disposition": f'attachment; filename="metavision-{scan_id}.html"'
            },
        )

    @app.get("/api/scans/{scan_id}/report.md")
    async def report_md(scan_id: str) -> PlainTextResponse:
        result = _require_result(store, scan_id)
        return PlainTextResponse(
            to_markdown(result),
            headers={
                "Content-Disposition": f'attachment; filename="metavision-{scan_id}.md"'
            },
        )

    return app


def _with_states(record: dict[str, Any], store: ScanStore) -> dict[str, Any]:
    """Adjunta el estado de triaje (abierto/confirmado/FP/...) a cada hallazgo."""
    states = store.get_finding_states(record["id"])
    result = record.get("result")
    if isinstance(result, dict):
        for finding in result.get("findings", []):
            finding["state"] = states.get(
                finding.get("id"), {"status": "open", "note": None}
            )
    return record


def _require_result(store: ScanStore, scan_id: str) -> ScanResult:
    record = store.get(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Escaneo no encontrado")
    raw = record.get("result")
    if not raw:
        raise HTTPException(status_code=409, detail="El escaneo aun no ha terminado")
    return _result_from_dict(raw)


def _result_from_dict(raw: dict[str, Any]) -> ScanResult:
    """Reconstruye un ScanResult desde el JSON persistido."""
    from ..models import Confidence, Finding, HttpExchange, ScanStats, Severity

    findings: list[Finding] = []
    for item in raw.get("findings", []):
        evidence = [
            HttpExchange(
                method=e.get("method", "GET"),
                url=e.get("url", ""),
                status=int(e.get("status") or 0),
                elapsed_ms=float(e.get("elapsed_ms") or 0),
                request_headers=dict(e.get("request_headers") or {}),
                request_body=e.get("request_body"),
                response_headers=dict(e.get("response_headers") or {}),
                response_excerpt=e.get("response_excerpt") or "",
                error=e.get("error"),
            )
            for e in (item.get("evidence") or [])
        ]
        findings.append(
            Finding(
                title=item.get("title", ""),
                severity=Severity(item.get("severity", "info")),
                module=item.get("module", ""),
                url=item.get("url", ""),
                description=item.get("description", ""),
                confidence=Confidence(item.get("confidence", "firm")),
                method=item.get("method", "GET"),
                parameter=item.get("parameter"),
                payload=item.get("payload"),
                impact=item.get("impact", ""),
                remediation=item.get("remediation", ""),
                poc=item.get("poc", ""),
                evidence=evidence,
                cwe=item.get("cwe", ""),
                owasp=item.get("owasp", ""),
                cvss=float(item.get("cvss") or 0),
                tags=list(item.get("tags") or []),
                references=list(item.get("references") or []),
                screenshots=list(item.get("screenshots") or []),
            )
        )
    stats = raw.get("stats") or {}
    result = ScanResult(
        target=raw.get("target", ""),
        profile=raw.get("profile", "normal"),
        scan_id=raw.get("scan_id", ""),
        started_at=raw.get("started_at") or time.time(),
        finished_at=raw.get("finished_at"),
        findings=findings,
        stats=ScanStats(
            requests=int(stats.get("requests", 0)),
            pages=int(stats.get("pages", 0)),
            endpoints=int(stats.get("endpoints", 0)),
            attack_points=int(stats.get("attack_points", 0)),
            modules=int(stats.get("modules", 0)),
            duration_s=float(stats.get("duration_s", 0)),
        ),
        errors=list(raw.get("errors") or []),
        technologies=list(raw.get("technologies") or []),
    )
    return result


def _sse(event: dict[str, Any]) -> str:
    return f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
