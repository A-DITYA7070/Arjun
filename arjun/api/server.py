"""FastAPI server -- REST API for the scanner."""

from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from arjun.core.config import load_config
from arjun.db.store import ScanStore

app = FastAPI(
    title="Zero - Dimension API",
    description="Automated Security Assessment Scanner",
    version="0.1.0",

)

# Serve web dashboard static files
_static_dir = Path(__file__).parent.parent / "web" / "static"
if _static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(_static_dir)), name="static")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

store = ScanStore()

# ── In-memory scan state for live status tracking ──
_active_scans: dict[int, dict[str, Any]] = {}
_scan_counter: int = 0


class AuthCredentialsRequest(BaseModel):
    username: str = ""
    password: str = ""
    session_cookie: str = ""
    access_token: str = ""
    token_type: str = "Bearer"
    login_url: str = ""
    logout_url: str = ""
    password_reset_url: str = ""
    password_change_url: str = ""
    mfa_url: str = ""


class ScanRequest(BaseModel):
    target: str
    proxy_enabled: bool = True
    proxy_port: int = 8080
    llm_provider: str = "ollama"
    llm_model: str | None = None
    checks: list[str] | None = None
    no_llm: bool = False
    no_nuclei: bool = False
    no_auth: bool = False
    credentials: AuthCredentialsRequest | None = None


class ScanResponse(BaseModel):
    scan_id: int
    status: str
    message: str


class BurpFinding(BaseModel):
    id: int
    title: str
    severity: str
    confidence: int
    url: str
    check_id: str
    category: str = "general"
    description: str = ""
    evidence: str = ""
    remediation: str = ""
    nuclei_validated: bool = False


class BurpDashboard(BaseModel):
    scan_id: int
    target: str
    status: str  # queued, running, completed, failed
    progress: str = ""
    start_time: str = ""
    end_time: str = ""
    duration: float = 0.0
    total_findings: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    endpoints_count: int = 0
    findings: list[BurpFinding] = Field(default_factory=list)
    suppressed: int = 0
    errors: list[str] = Field(default_factory=list)


# ── Standard endpoints ──

@app.get("/")
async def dashboard():
    """Serve the web dashboard."""
    index_path = _static_dir / "index.html"
    if index_path.exists():
        return FileResponse(str(index_path))
    return {"message": "ARJUN Scanner API", "docs": "/docs"}


@app.get("/health")
async def health():
    return {"status": "ok", "service": "arjun-scanner"}


@app.post("/scan", response_model=ScanResponse)
async def start_scan(req: ScanRequest, background_tasks: BackgroundTasks):
    """Launch a new scan (runs in background, returns immediately)."""
    global _scan_counter
    _scan_counter += 1
    live_id = _scan_counter

    _active_scans[live_id] = {
        "target": req.target,
        "status": "queued",
        "progress": "Initializing...",
        "start_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "end_time": "",
        "findings_count": 0,
        "severity_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "endpoints_count": 0,
        "db_scan_id": None,
        "errors": [],
    }

    background_tasks.add_task(_run_scan_background, live_id, req)

    return ScanResponse(
        scan_id=live_id,
        status="queued",
        message=f"Scan queued for {req.target}",
    )


async def _run_scan_background(live_id: int, req: ScanRequest):
    """Execute scan in background, updating live state."""
    from arjun.core.engine import ScanEngine
    from arjun.checks.headers.checker import HeaderChecker
    from arjun.checks.auth.checker import AuthChecker
    from arjun.checks.wordpress.checker import WordPressChecker
    from arjun.analysis.brain import AnalysisBrain
    from arjun.llm.router import LLMRouter
    from arjun.tools.executor import ToolExecutor
    from arjun.tools.nuclei_validator import NucleiValidator
    from arjun.recon.fuzzer import Recon

    state = _active_scans[live_id]
    state["status"] = "running"
    state["progress"] = "Loading configuration..."

    try:
        config = load_config()
        config.target.url = req.target
        config.proxy.enabled = req.proxy_enabled
        config.proxy.port = req.proxy_port
        config.llm.active_provider = req.llm_provider

        if req.llm_model:
            provider_cfg = config.llm.providers.get(req.llm_provider)
            if provider_cfg:
                provider_cfg.model = req.llm_model

        if req.no_llm:
            config.llm.tasks.recon_advisor = False
            config.llm.tasks.request_planner = False
            config.llm.tasks.confidence_scorer = False
            config.llm.tasks.manual_advisor = False
            config.llm.tasks.report_narrator = False

        if req.no_nuclei:
            config.tools.nuclei.mandatory = False

        if req.no_auth:
            config.checks.auth.enabled = False

        # Set auth credentials from request
        if req.credentials:
            creds = config.checks.credentials
            if req.credentials.username:
                creds.username = req.credentials.username
            if req.credentials.password:
                creds.password = req.credentials.password
            if req.credentials.session_cookie:
                creds.session_cookie = req.credentials.session_cookie
            if req.credentials.access_token:
                creds.access_token = req.credentials.access_token
            if req.credentials.token_type:
                creds.token_type = req.credentials.token_type
            if req.credentials.login_url:
                creds.login_url = req.credentials.login_url
            if req.credentials.logout_url:
                creds.logout_url = req.credentials.logout_url
            if req.credentials.password_reset_url:
                creds.password_reset_url = req.credentials.password_reset_url
            if req.credentials.password_change_url:
                creds.password_change_url = req.credentials.password_change_url
            if req.credentials.mfa_url:
                creds.mfa_url = req.credentials.mfa_url

        state["progress"] = "Initializing scan engine..."

        engine = ScanEngine(config)
        engine.set_header_checker(HeaderChecker(config))
        engine.set_auth_checker(AuthChecker(config))
        engine.set_wp_checker(WordPressChecker(config))
        engine.set_recon(Recon())

        llm_router = LLMRouter(config)
        brain = AnalysisBrain(config, llm_router)
        engine.set_llm_brain(brain)

        tool_executor = ToolExecutor(config)
        engine.set_tool_executor(tool_executor)
        engine.set_nuclei_validator(NucleiValidator(config, tool_executor))

        # Hook into engine phases to update live state
        original_phase_recon = engine._phase_recon

        async def tracked_recon(target):
            state["progress"] = "Phase 1: Recon & Discovery..."
            await original_phase_recon(target)
            state["endpoints_count"] = len(engine.result.endpoints_discovered)
            state["progress"] = f"Recon done - {state['endpoints_count']} endpoints"

        engine._phase_recon = tracked_recon

        original_phase_headers = engine._phase_header_checks

        async def tracked_headers():
            state["progress"] = "Phase 3: Header Security Checks..."
            await original_phase_headers()
            _update_finding_counts(state, engine)

        engine._phase_header_checks = tracked_headers

        original_phase_auth = engine._phase_auth_checks

        async def tracked_auth():
            state["progress"] = "Phase 3.5: Authentication Security Checks..."
            await original_phase_auth()
            _update_finding_counts(state, engine)

        engine._phase_auth_checks = tracked_auth

        original_phase_wp = engine._phase_wordpress_scan

        async def tracked_wp():
            state["progress"] = "Phase 3.6: WordPress Security Scan..."
            await original_phase_wp()
            _update_finding_counts(state, engine)

        engine._phase_wordpress_scan = tracked_wp

        original_phase_tools = engine._phase_tool_execution

        async def tracked_tools():
            state["progress"] = "Phase 4: External Tool Execution..."
            await original_phase_tools()
            _update_finding_counts(state, engine)

        engine._phase_tool_execution = tracked_tools

        original_phase_nuclei = engine._phase_nuclei_validation

        async def tracked_nuclei():
            state["progress"] = "Phase 5: Nuclei Cross-Validation..."
            await original_phase_nuclei()
            _update_finding_counts(state, engine)

        engine._phase_nuclei_validation = tracked_nuclei

        original_phase_scoring = engine._phase_confidence_scoring

        async def tracked_scoring():
            state["progress"] = "Phase 6: LLM Confidence Scoring..."
            await original_phase_scoring()

        engine._phase_confidence_scoring = tracked_scoring

        # Run
        result = await engine.run()

        # Persist to DB
        db_id = store.save_scan(result)

        state["status"] = "completed"
        state["progress"] = "Scan completed"
        state["end_time"] = time.strftime("%Y-%m-%d %H:%M:%S")
        state["db_scan_id"] = db_id
        state["endpoints_count"] = len(result.endpoints_discovered)
        state["errors"] = result.errors
        _update_finding_counts(state, engine)

        await llm_router.close()

    except Exception as e:
        state["status"] = "failed"
        state["progress"] = f"Failed: {str(e)}"
        state["errors"].append(str(e))


def _update_finding_counts(state: dict, engine):
    """Sync finding counts from engine to live state."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in engine.result.findings:
        sev = f.severity.value
        if sev in counts:
            counts[sev] += 1
    state["severity_counts"] = counts
    state["findings_count"] = len(engine.result.findings)
    state["suppressed"] = sum(engine.result.suppressed_counts.values())


# ── Burp Suite dashboard endpoints ──

@app.get("/burp/scans")
async def burp_list_scans():
    """List all scans (live + completed) for Burp dashboard."""
    scans = []

    # Live/active scans
    for lid, state in _active_scans.items():
        scans.append({
            "scan_id": lid,
            "target": state["target"],
            "status": state["status"],
            "progress": state["progress"],
            "findings_count": state["findings_count"],
            "severity_counts": state["severity_counts"],
            "start_time": state["start_time"],
        })

    return {"scans": scans}


@app.get("/burp/scan/{scan_id}", response_model=BurpDashboard)
async def burp_scan_dashboard(scan_id: int):
    """Full dashboard data for a specific scan — Burp polls this."""
    state = _active_scans.get(scan_id)
    if not state:
        raise HTTPException(status_code=404, detail="Scan not found")

    # Build findings list from DB if completed
    findings: list[BurpFinding] = []
    db_id = state.get("db_scan_id")
    if db_id and state["status"] == "completed":
        db_scan = store.get_scan(db_id)
        if db_scan:
            for i, f in enumerate(db_scan.get("findings", []), 1):
                findings.append(BurpFinding(
                    id=i,
                    title=f["title"],
                    severity=f["severity"],
                    confidence=f["confidence"],
                    url=f["url"],
                    check_id=f["check_id"],
                    category=f.get("category", "general"),
                    description=f.get("description", ""),
                    evidence=f.get("evidence", ""),
                    remediation=f.get("remediation", ""),
                    nuclei_validated=f.get("nuclei_validated", False),
                ))

    sev = state.get("severity_counts", {})

    return BurpDashboard(
        scan_id=scan_id,
        target=state["target"],
        status=state["status"],
        progress=state["progress"],
        start_time=state.get("start_time", ""),
        end_time=state.get("end_time", ""),
        total_findings=state["findings_count"],
        critical=sev.get("critical", 0),
        high=sev.get("high", 0),
        medium=sev.get("medium", 0),
        low=sev.get("low", 0),
        info=sev.get("info", 0),
        endpoints_count=state.get("endpoints_count", 0),
        findings=findings,
        suppressed=state.get("suppressed", 0),
        errors=state.get("errors", []),
    )


@app.get("/burp/scan/{scan_id}/findings")
async def burp_scan_findings(scan_id: int, severity: str | None = None):
    """Get findings for a scan, optionally filtered by severity."""
    state = _active_scans.get(scan_id)
    if not state:
        raise HTTPException(status_code=404, detail="Scan not found")

    db_id = state.get("db_scan_id")
    if not db_id:
        return {"findings": [], "message": "Scan still in progress"}

    db_scan = store.get_scan(db_id)
    if not db_scan:
        return {"findings": []}

    findings = db_scan.get("findings", [])
    if severity:
        findings = [f for f in findings if f["severity"] == severity.lower()]

    return {"findings": findings, "total": len(findings)}


@app.get("/burp/scan/{scan_id}/findings_by_category")
async def burp_scan_findings_by_category(scan_id: int):
    """Get findings grouped by category (headers, auth, jwt, general)."""
    state = _active_scans.get(scan_id)
    if not state:
        raise HTTPException(status_code=404, detail="Scan not found")

    db_id = state.get("db_scan_id")
    if not db_id:
        return {"categories": {}, "message": "Scan still in progress"}

    db_scan = store.get_scan(db_id)
    if not db_scan:
        return {"categories": {}}

    categories: dict[str, list[dict]] = {}
    for f in db_scan.get("findings", []):
        cat = f.get("category", "general")
        if cat not in categories:
            categories[cat] = []
        categories[cat].append(f)

    return {"categories": categories, "category_counts": {k: len(v) for k, v in categories.items()}}


@app.get("/burp/scan/{scan_id}/status")
async def burp_scan_status(scan_id: int):
    """Lightweight status poll — Burp polls this frequently."""
    state = _active_scans.get(scan_id)
    if not state:
        raise HTTPException(status_code=404, detail="Scan not found")

    return {
        "scan_id": scan_id,
        "status": state["status"],
        "progress": state["progress"],
        "findings_count": state["findings_count"],
        "severity_counts": state["severity_counts"],
    }


# ── Standard endpoints ──

@app.get("/scans")
async def list_scans(limit: int = 50):
    """List recent scans from DB."""
    return store.list_scans(limit)


@app.get("/scans/{scan_id}")
async def get_scan(scan_id: int):
    """Get scan details from DB."""
    result = store.get_scan(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result


@app.get("/tools")
async def list_tools():
    """List available external tools."""
    config = load_config()
    from arjun.tools.executor import ToolExecutor
    executor = ToolExecutor(config)
    return executor.list_available()
