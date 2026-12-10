"""HTTP API for the web app: ``python -m triage serve`` (localhost only).

Endpoints (all under ``/api``; interactive docs at ``/api/docs``):

* ``GET  /health``                       settings the UI needs (model, mock mode, keys)
* ``GET  /models``                       tool-capable Ollama models
* ``GET  /alerts``                       the inbox: every alert with its triage status
* ``POST /alerts``                       paste a new alert into the inbox
* ``GET  /alerts/{alert_id}``            one alert, its raw JSON and its runs
* ``POST /runs``                         start triage for an alert (background worker)
* ``GET  /runs/{run_id}``                run status, or the finished report
* ``GET  /runs/{run_id}/events``         live progress as Server-Sent Events
* ``GET/POST /runs/{run_id}/decisions``  read / record approve-reject decisions
* ``GET  /runs/{run_id}/ticket.md``      export the ticket
* ``GET  /runs/{run_id}/report.json``    export the full report
* ``GET  /audit``                        the append-only decision log

Security for a local tool reachable from the user's browser:

* Requests must be addressed to ``localhost`` / ``127.0.0.1``: blocks DNS rebinding.
* Every state-changing request needs the ``X-Triage-Client`` header. Browsers only send
  custom headers cross-origin after a CORS preflight, and CORS allows only the app's
  own dev origin, so other websites cannot approve actions or start runs (CSRF).
* Nothing here executes an action: decisions are only recorded.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StringConstraints, ValidationError

from triage.agent import TriageAgent
from triage.config import Settings, load_settings
from triage.enrichment import EnrichmentService
from triage.ollama_models import list_tool_models
from triage.render import default_model_index
from triage.schemas import Alert, ApprovalDecision, TriageReport
from triage.store import Store

CLIENT_HEADER = "X-Triage-Client"
DEV_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173"]
LOCAL_HOSTS = ["localhost", "127.0.0.1", "[::1]"]
MAX_ALERT_BYTES = 256_000
MODELS_CACHE_SECONDS = 300
WEB_DIR = Path(__file__).resolve().parent / "web"

# The web app is built to need nothing but its own origin: no CDNs, no inline scripts.
# Inline *styles* are allowed for React style attributes (e.g. the confidence bar width).
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}

NOT_BUILT_PAGE = """<!doctype html><meta charset="utf-8"><title>AI Alert Triage</title>
<body style="font:15px system-ui;background:#07090d;color:#cbd5e1;padding:3rem">
<h1 style="font-size:20px">The web app has not been built yet</h1>
<p>Build it once (needs Node 18+), then reload:</p>
<pre style="background:#151a24;padding:1rem;border-radius:6px">npm --prefix web ci
npm --prefix web run build</pre>
<p>The API is running: <a style="color:#38bdf8" href="/api/docs">/api/docs</a></p></body>"""

AgentFactory = Callable[[Settings, Store, EnrichmentService], TriageAgent]
AlertStatus = Literal["new", "queued", "running", "needs_review", "closed"]


# ------------------------------------------------------------------- request bodies


class NewAlert(BaseModel):
    alert: dict[str, Any]
    replace: bool = False


class StartRun(BaseModel):
    alert_id: str
    model: str | None = None
    mock: bool | None = None


# Whitespace is stripped before the length check, so "   " is not a valid analyst name.
AnalystName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
Note = Annotated[str, StringConstraints(strip_whitespace=True, max_length=1000)]


class ReviewIn(BaseModel):
    analyst: AnalystName
    note: Note = ""


class DecisionIn(BaseModel):
    action_index: int = Field(ge=0)
    decision: Literal["approved", "rejected"]
    note: Note = ""
    analyst: AnalystName


# ------------------------------------------------------------------------ responses


class RunInfo(BaseModel):
    run_id: str
    created_at: str
    model: str
    mock_mode: bool
    verdict: str
    severity: str
    needs_review: bool


class ReviewInfo(BaseModel):
    run_id: str
    analyst: str
    note: str
    reviewed_at: str


class AlertSummary(BaseModel):
    alert_id: str
    rule_name: str
    timestamp: str
    source: str
    severity_hint: str | None
    origin: Literal["sample", "pasted"]
    status: AlertStatus
    active_run_id: str | None
    latest_run: RunInfo | None
    pending_actions: int
    review: ReviewInfo | None = None


class AlertDetail(BaseModel):
    summary: AlertSummary
    alert: dict[str, Any]
    runs: list[RunInfo]


class RunStatus(BaseModel):
    run_id: str
    alert_id: str
    status: Literal["queued", "running", "done", "error"]
    error: str | None = None
    report: TriageReport | None = None


# ----------------------------------------------------------------------------- jobs


@dataclass
class Job:
    run_id: str
    alert_id: str
    status: Literal["queued", "running", "done", "error"] = "queued"
    error: str | None = None
    events: list[dict[str, Any]] = field(default_factory=list)
    created: float = field(default_factory=time.time)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def emit(self, event: dict[str, Any]) -> None:
        with self._lock:
            self.events.append({"seq": len(self.events), **event})

    @property
    def finished(self) -> bool:
        return self.status in ("done", "error")


class JobManager:
    """One worker thread: Ollama serves one model call at a time anyway."""

    def __init__(self, keep: int = 50) -> None:
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="triage")
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()
        self._keep = keep

    def submit(self, alert_id: str, work: Callable[[Job], None]) -> Job:
        job = Job(run_id=uuid.uuid4().hex, alert_id=alert_id)
        job.emit({"type": "status", "status": "queued"})
        with self._lock:
            self._jobs[job.run_id] = job
            self._prune()
        self._executor.submit(work, job)
        return job

    def get(self, run_id: str) -> Job | None:
        return self._jobs.get(run_id)

    def active_for(self, alert_id: str) -> Job | None:
        return next(
            (j for j in self._jobs.values() if j.alert_id == alert_id and not j.finished), None
        )

    def wait_all(self, timeout: float = 30.0) -> None:
        """Test helper: block until every submitted job has finished."""
        deadline = time.time() + timeout
        while any(not j.finished for j in list(self._jobs.values())):
            if time.time() > deadline:
                raise TimeoutError("jobs did not finish")
            time.sleep(0.02)

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)

    def _prune(self) -> None:
        finished = sorted((j for j in self._jobs.values() if j.finished), key=lambda j: j.created)
        for job in finished[: max(0, len(self._jobs) - self._keep)]:
            self._jobs.pop(job.run_id, None)


# ------------------------------------------------------------------------------ app


def require_client_header(x_triage_client: str | None = Header(default=None)) -> None:
    if x_triage_client != "web":
        raise HTTPException(403, f"Missing {CLIENT_HEADER} header.")


def default_agent_factory(
    settings: Settings, store: Store, service: EnrichmentService
) -> TriageAgent:
    return TriageAgent(settings, store, service=service)


def create_app(
    settings: Settings | None = None,
    store: Store | None = None,
    agent_factory: AgentFactory = default_agent_factory,
    allowed_hosts: list[str] | None = None,
    model_lister: Callable[[str], list[str]] = list_tool_models,
    web_dir: Path | None = WEB_DIR,
) -> FastAPI:
    settings = settings or load_settings()
    store = store or Store(settings.db_path, settings.audit_path)
    jobs = JobManager()
    services: dict[bool, EnrichmentService] = {}
    models_cache: dict[str, Any] = {"at": 0.0, "models": []}

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        jobs.shutdown()

    app = FastAPI(
        lifespan=lifespan,
        title="AI Alert Triage API",
        version="0.2.0",
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts or LOCAL_HOSTS)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=DEV_ORIGINS,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", CLIENT_HEADER],
    )
    app.state.settings, app.state.store, app.state.jobs = settings, store, jobs

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        # Swagger UI at /api/docs loads its own scripts from a CDN; everything else is strict.
        path = request.url.path
        if not path.startswith("/api/docs"):
            response.headers.setdefault("Content-Security-Policy", CSP)
        # index.html must always be revalidated, or browsers keep running an old build
        # after an upgrade; the hashed files under /assets/ never change, so cache them hard.
        if path.startswith("/assets/"):
            response.headers.setdefault("Cache-Control", "public, max-age=31536000, immutable")
        elif not path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-cache")
        return response

    # Seed the inbox with the bundled samples (idempotent).
    for path in sorted(settings.samples_dir.glob("*.json")):
        if path.name == "labels.json":
            continue
        try:
            alert = Alert.model_validate_json(path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        store.add_alert(alert.raw(), source="sample")

    # ------------------------------------------------------------------ helpers

    def keys_configured() -> bool:
        return bool(settings.abuseipdb_api_key and settings.virustotal_api_key)

    def service_for(mock: bool) -> EnrichmentService:
        if mock not in services:
            services[mock] = EnrichmentService(settings.with_mock(mock), store)
        return services[mock]

    def tool_models() -> list[str]:
        if time.time() - models_cache["at"] > MODELS_CACHE_SECONDS or not models_cache["models"]:
            models_cache["models"] = model_lister(settings.ollama_host)
            models_cache["at"] = time.time()
        return models_cache["models"]

    def run_info(row: dict[str, Any]) -> RunInfo:
        return RunInfo(
            run_id=row["run_id"],
            created_at=row["created_at"],
            model=row["model"],
            mock_mode=bool(row["mock_mode"]),
            verdict=row["verdict"],
            severity=row["severity"],
            needs_review=bool(row["needs_review"]),
        )

    def summarise(alert_id: str, alert: dict[str, Any], origin: str) -> AlertSummary:
        runs = store.list_runs(limit=1, alert_id=alert_id)
        latest = run_info(runs[0]) if runs else None
        active = jobs.active_for(alert_id)
        pending = 0
        review = None
        status: AlertStatus = "new"
        if latest is not None:
            pending = pending_actions(latest.run_id)
            review = store.get_review(latest.run_id)
            # Only an analyst closes an alert: nothing closes automatically, not even a
            # report with no proposed actions (a fooled model may propose nothing).
            status = "closed" if review else "needs_review"
        if active is not None:
            status = active.status  # queued / running
        return AlertSummary(
            alert_id=alert_id,
            rule_name=str(alert.get("rule_name", "")),
            timestamp=str(alert.get("timestamp", "")),
            source=str(alert.get("source", "")),
            severity_hint=alert.get("severity_hint"),
            origin=origin,  # type: ignore[arg-type]
            status=status,
            active_run_id=active.run_id if active else None,
            latest_run=latest,
            pending_actions=pending,
            review=ReviewInfo(**{k: review[k] for k in ReviewInfo.model_fields})
            if review
            else None,
        )

    def pending_actions(run_id: str) -> int:
        report = store.get_run(run_id)["report"]
        decided = store.current_decisions(run_id)
        return sum(1 for i in range(len(report.recommended_actions)) if i not in decided)

    def load_report(run_id: str) -> TriageReport:
        data = store.get_run(run_id)
        if data is None or data["report"].run_id != run_id:
            raise HTTPException(404, "Run not found.")
        return data["report"]

    # ------------------------------------------------------------------- routes

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "default_model": settings.model,
            "fallback_model": settings.fallback_model,
            "keys_configured": keys_configured(),
            "mock_forced": not keys_configured(),
            "max_tool_calls": settings.max_tool_calls,
            "timeout_seconds": settings.agent_timeout_seconds,
        }

    @app.get("/api/models")
    def models() -> dict[str, Any]:
        available = tool_models()
        default = (
            available[default_model_index(available, (settings.model, settings.fallback_model))]
            if available
            else None
        )
        return {"models": available, "default": default}

    @app.get("/api/alerts", response_model=list[AlertSummary])
    def list_alerts() -> list[AlertSummary]:
        rows = [summarise(r["alert_id"], r["alert"], r["source"]) for r in store.list_alerts()]
        return sorted(rows, key=lambda a: a.timestamp, reverse=True)

    @app.post(
        "/api/alerts",
        response_model=AlertSummary,
        status_code=201,
        dependencies=[Depends(require_client_header)],
    )
    async def add_alert(request: Request) -> AlertSummary:
        body = await request.body()
        if len(body) > MAX_ALERT_BYTES:
            raise HTTPException(413, f"Alert is larger than {MAX_ALERT_BYTES // 1000} KB.")
        try:
            payload = NewAlert.model_validate_json(body)
            alert = Alert.model_validate(payload.alert).raw()
        except ValidationError as exc:
            first = exc.errors()[0]
            where = ".".join(str(p) for p in first["loc"])
            raise HTTPException(422, f"Not a valid alert: {where}: {first['msg']}") from exc
        existing = store.get_alert(alert["alert_id"])
        if existing and existing["source"] == "sample":
            raise HTTPException(409, "That alert ID belongs to a bundled sample.")
        if existing and not payload.replace:
            raise HTTPException(409, "An alert with this ID already exists.")
        store.add_alert(alert, source="pasted", replace=True)
        return summarise(alert["alert_id"], alert, "pasted")

    @app.get("/api/alerts/{alert_id}", response_model=AlertDetail)
    def get_alert(alert_id: str) -> AlertDetail:
        row = store.get_alert(alert_id)
        if row is None:
            raise HTTPException(404, "Alert not found.")
        return AlertDetail(
            summary=summarise(alert_id, row["alert"], row["source"]),
            alert=row["alert"],
            runs=[run_info(r) for r in store.list_runs(limit=50, alert_id=alert_id)],
        )

    @app.post(
        "/api/runs",
        response_model=RunStatus,
        status_code=202,
        dependencies=[Depends(require_client_header)],
    )
    def start_run(req: StartRun) -> RunStatus:
        row = store.get_alert(req.alert_id)
        if row is None:
            raise HTTPException(404, "Alert not found.")
        if (active := jobs.active_for(req.alert_id)) is not None:
            raise HTTPException(409, f"Alert is already being triaged (run {active.run_id}).")
        mock = True if not keys_configured() else (req.mock if req.mock is not None else True)
        model = req.model or models()["default"] or settings.model
        run_settings = settings.with_mock(mock).with_model(model)
        alert = row["alert"]

        def work(job: Job) -> None:
            job.status = "running"
            job.emit({"type": "status", "status": "running", "model": model, "mock": mock})
            try:
                agent = agent_factory(run_settings, store, service_for(mock))
                report = agent.run(alert, run_id=job.run_id, on_event=job.emit)
            except Exception as exc:  # noqa: BLE001 - surface to the UI, never crash the worker
                job.error = f"{type(exc).__name__}: {str(exc)[:300]}"
                job.status = "error"
                job.emit({"type": "error", "message": job.error})
                return
            job.status = "done"
            job.emit({"type": "done", "report": report.model_dump(mode="json")})

        job = jobs.submit(req.alert_id, work)
        return RunStatus(run_id=job.run_id, alert_id=req.alert_id, status=job.status)

    @app.get("/api/runs/{run_id}", response_model=RunStatus)
    def get_run(run_id: str) -> RunStatus:
        job = jobs.get(run_id)
        if job is not None and not job.finished:
            return RunStatus(run_id=run_id, alert_id=job.alert_id, status=job.status)
        if job is not None and job.status == "error":
            return RunStatus(run_id=run_id, alert_id=job.alert_id, status="error", error=job.error)
        report = load_report(run_id)
        return RunStatus(run_id=run_id, alert_id=report.alert_id, status="done", report=report)

    @app.get("/api/runs/{run_id}/events")
    async def run_events(run_id: str, request: Request) -> StreamingResponse:
        job = jobs.get(run_id)
        if job is None:
            # Finished long ago (or from the CLI): replay it as a single "done" event.
            report = load_report(run_id)
            job = Job(run_id=run_id, alert_id=report.alert_id, status="done")
            job.emit({"type": "done", "report": report.model_dump(mode="json")})

        # EventSource reconnects with Last-Event-ID: resume after it, never repeat steps.
        last_id = request.headers.get("last-event-id", "")
        start_at = int(last_id) + 1 if last_id.isdigit() else 0

        async def stream() -> AsyncIterator[str]:
            sent, idle = start_at, 0.0
            while True:
                if await request.is_disconnected():
                    return
                new = job.events[sent:]
                for event in new:
                    payload = json.dumps(event, ensure_ascii=False)
                    yield f"id: {event['seq']}\nevent: {event['type']}\ndata: {payload}\n\n"
                sent += len(new)
                if job.finished and sent >= len(job.events):
                    return
                idle = 0.0 if new else idle + 0.2
                if idle >= 15:  # keep proxies and the browser from closing an idle stream
                    yield ": keep-alive\n\n"
                    idle = 0.0
                await asyncio.sleep(0.2)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/runs/{run_id}/decisions")
    def get_decisions(run_id: str) -> dict[str, ApprovalDecision]:
        load_report(run_id)
        return {str(i): d for i, d in store.current_decisions(run_id).items()}

    @app.post("/api/runs/{run_id}/decisions", dependencies=[Depends(require_client_header)])
    def record_decision(run_id: str, body: DecisionIn) -> dict[str, ApprovalDecision]:
        report = load_report(run_id)
        if body.action_index >= len(report.recommended_actions):
            raise HTTPException(400, "No such proposed action in this run.")
        if store.get_review(run_id) is not None:
            raise HTTPException(409, "This run was reviewed and closed; its decisions are final.")
        store.record_decision(
            ApprovalDecision(
                run_id=run_id,
                alert_id=report.alert_id,
                action_index=body.action_index,
                action=report.recommended_actions[body.action_index],
                decision=body.decision,
                note=body.note.strip(),
                analyst=body.analyst.strip(),
            )
        )
        return {str(i): d for i, d in store.current_decisions(run_id).items()}

    @app.post(
        "/api/runs/{run_id}/review",
        response_model=AlertSummary,
        dependencies=[Depends(require_client_header)],
    )
    def mark_reviewed(run_id: str, body: ReviewIn) -> AlertSummary:
        report = load_report(run_id)
        if jobs.active_for(report.alert_id) is not None:
            raise HTTPException(409, "This alert is being re-triaged; wait for the new report.")
        latest = store.list_runs(limit=1, alert_id=report.alert_id)
        if not latest or latest[0]["run_id"] != run_id:
            raise HTTPException(409, "Only the latest run of an alert can be marked reviewed.")
        if (pending := pending_actions(run_id)) > 0:
            raise HTTPException(400, f"Decide every proposed action first ({pending} pending).")
        store.record_review(run_id, report.alert_id, body.analyst.strip(), body.note.strip())
        row = store.get_alert(report.alert_id)
        alert = row["alert"] if row else {"alert_id": report.alert_id}
        return summarise(report.alert_id, alert, row["source"] if row else "sample")

    @app.get("/api/audit", response_model=list[ApprovalDecision])
    def audit(
        run_id: str | None = None, limit: int = Query(default=200, ge=1, le=1000)
    ) -> list[ApprovalDecision]:
        return store.audit_log(run_id=run_id, limit=limit)

    @app.get("/api/runs/{run_id}/ticket.md", response_class=PlainTextResponse)
    def export_ticket(run_id: str) -> PlainTextResponse:
        report = load_report(run_id)
        return PlainTextResponse(
            report.ticket_markdown,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{report.alert_id}_ticket.md"'},
        )

    @app.get("/api/runs/{run_id}/report.json")
    def export_report(run_id: str) -> JSONResponse:
        report = load_report(run_id)
        return JSONResponse(
            report.model_dump(mode="json"),
            headers={
                "Content-Disposition": f'attachment; filename="{report.alert_id}_report.json"'
            },
        )

    # The built React app (python -m triage serve). Mounted last, so /api/* always wins.
    if web_dir is not None and (web_dir / "index.html").is_file():
        app.mount("/", StaticFiles(directory=web_dir, html=True), name="web")
    else:

        @app.get("/", include_in_schema=False)
        def not_built() -> HTMLResponse:
            return HTMLResponse(NOT_BUILT_PAGE)

    return app
