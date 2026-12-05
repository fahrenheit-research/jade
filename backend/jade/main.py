"""Jade Console API (FastAPI). Serves the React front end from the same origin."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, cbom, db, hosted, hosted_v5, model, netguard, plan, reports, risk, scanner
from .rules.certs import is_private_key_path, redact_private_keys

app = FastAPI(title="Jade Console", version=__version__, docs_url=None if db.HOSTED else "/docs",
              redoc_url=None, openapi_url=None if db.HOSTED else "/openapi.json")
app.middleware("http")(hosted.gate_middleware)
app.include_router(hosted.router)
app.include_router(hosted_v5.router)
from . import betaweb  # noqa: E402  BETA: dummy checkout and Jade Pro entitlement
app.include_router(betaweb.router)
from . import apikeys  # noqa: E402  BETA: self-serve API keys for /api/v1
app.include_router(apikeys.router)
STATIC = Path(os.environ.get("JADE_STATIC", Path(__file__).resolve().parents[2] / "frontend" / "dist"))
BROWSE_ROOTS = [Path(p) for p in os.environ.get("JADE_BROWSE_ROOTS", "").split(os.pathsep) if p] or [
    Path.home(), Path(__file__).resolve().parents[2] / "sample-repo"]
SAMPLE_REPO = Path(os.environ.get("JADE_SAMPLE_REPO", Path(__file__).resolve().parents[2] / "sample-repo"))


@app.on_event("startup")
def _startup():
    if db.HOSTED:  # serverless: no disk; every hosted request brings its own in-memory database
        hosted.ensure_guard(hosted.hosted_settings())
        return
    db.init()
    if os.environ.get("JADE_OFFLINE_GUARD", "1") == "1":
        netguard.install()
    netguard.set_model_endpoint(db.get_settings()["model_endpoint"])


# ------------------------------------------------------------------ helpers

def _project(pid: str) -> dict:
    p = db.row(db.conn().execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone())
    if not p:
        raise HTTPException(404, "Project not found")
    return p


def _finding(pid: str, fid: str) -> dict:
    s = risk.latest_scan(pid)
    if not s:
        raise HTTPException(404, "No completed scan")
    f = db.row(db.conn().execute("SELECT * FROM findings WHERE project_id=? AND scan_id=? AND id=?", (pid, s["id"], fid)).fetchone())
    if not f:
        raise HTTPException(404, "Finding not found")
    return f


def _public_finding(f: dict) -> dict:
    return {"id": f["id"], "scan_id": f["scan_id"], "status": f["status"], "status_reason": f["status_reason"], "system": f["system"],
            "rule_id": f["rule_id"], "title": f["title"], "reviewed_by": f["source"], "snippet": f["snippet"], "model_note": f["model_note"],
            "extra": f.get("extra") or {}, "data": f["data"]}


def _set_status(pid: str, fid: str, status: str, reason: str | None):
    f = _finding(pid, fid)
    with db.tx() as c:
        c.execute("UPDATE findings SET status=?, status_reason=? WHERE scan_id=? AND id=?", (status, reason, f["scan_id"], fid))
    return _public_finding(_finding(pid, fid))


# ------------------------------------------------------------------ system

@app.get("/api/health")
def health():
    return {"ok": True, "version": __version__, "product": "Jade by Fahrenheit Research", "hosted": db.HOSTED}


class SettingsIn(BaseModel):
    model_endpoint: str | None = None
    model_name: str | None = None
    max_tokens: int | None = Field(None, ge=64, le=8192)
    model_concurrency: int | None = Field(None, ge=1, le=16)
    model_enabled: bool | None = None
    years_to_crqc: int | None = Field(None, ge=1, le=40)
    allow_git_clone: bool | None = None


@app.get("/api/settings")
def get_settings():
    return {"settings": db.get_settings(), "network": netguard.status()}


@app.put("/api/settings")
def put_settings(body: SettingsIn):
    values = {k: v for k, v in body.model_dump().items() if v is not None}
    s = db.put_settings(values)
    netguard.set_model_endpoint(s["model_endpoint"])
    return {"settings": s, "network": netguard.status()}


@app.post("/api/settings/test-model")
def test_model():
    s = db.get_settings()
    netguard.set_model_endpoint(s["model_endpoint"])
    client = model.ModelClient({**s, "request_timeout": 30})
    try:
        info = client.ping()
        if info.get("ok"):
            try:
                reply = client.chat([{"role": "user", "content": "Reply with the JSON object {\"ok\": true}."}],
                                    {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"],
                                     "additionalProperties": False}, "ping")
                info["sample_reply"] = reply[:200]
            except Exception as e:
                info["chat_error"] = str(e)[:300]
        return info
    finally:
        client.close()


@app.get("/api/network")
def network():
    return netguard.status()


@app.get("/api/fs")
def browse(path: str | None = None):
    roots = [r for r in BROWSE_ROOTS if r.exists()]
    if not path:
        return {"path": None, "parent": None, "roots": [str(r) for r in roots], "entries": [
            {"name": str(r), "path": str(r), "is_git": (r / ".git").exists()} for r in roots]}
    p = Path(path).resolve()
    if not any(p == r.resolve() or r.resolve() in p.parents for r in roots):
        raise HTTPException(403, "Outside the folders Jade is allowed to browse")
    if not p.is_dir():
        raise HTTPException(404, "Not a folder")
    entries = []
    try:
        for child in sorted(p.iterdir(), key=lambda c: c.name.lower()):
            if child.is_dir() and not child.name.startswith(".") and not child.is_symlink():
                entries.append({"name": child.name, "path": str(child), "is_git": (child / ".git").exists()})
    except PermissionError:
        pass
    parent = str(p.parent) if any(p.parent == r.resolve() or r.resolve() in p.parent.parents for r in roots) else None
    return {"path": str(p), "parent": parent, "is_git": (p / ".git").exists(), "entries": entries[:500]}


# ------------------------------------------------------------------ projects

class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    source_type: str = Field(pattern="^(folder|git)$")
    source_path: str | None = None
    git_url: str | None = None
    config_paths: list[str] = []
    cert_paths: list[str] = []


@app.get("/api/projects")
def list_projects():
    out = []
    for r in db.conn().execute("SELECT * FROM projects ORDER BY created_at DESC"):
        p = db.row(r)
        s = db.row(db.conn().execute("SELECT * FROM scans WHERE project_id=? ORDER BY started_at DESC LIMIT 1", (p["id"],)).fetchone())
        p["last_scan"] = s
        p["readiness"] = risk.readiness(risk.findings(p["id"])) if s and risk.latest_scan(p["id"]) else None
        out.append(p)
    return out


@app.post("/api/projects")
def create_project(body: ProjectIn):
    pid = db.new_id("prj")
    source = body.source_path
    if body.source_type == "git" and body.git_url:
        if not db.get_settings().get("allow_git_clone"):
            raise HTTPException(400, "Cloning from a remote URL is off because Jade runs offline. Clone the repository yourself and "
                                     "pick the local folder, or allow cloning in Settings.")
        dest = db.DB_PATH.parent / "repos" / pid
        r = subprocess.run(["git", "clone", "--depth", "1", body.git_url, str(dest)], capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            raise HTTPException(400, f"git clone failed: {r.stderr[-300:]}")
        source = str(dest)
    if not source or not Path(source).is_dir():
        raise HTTPException(400, "Pick a folder that exists on this machine")
    if body.source_type == "git" and not (Path(source) / ".git").exists():
        raise HTTPException(400, "That folder is not a Git repository")
    for extra in body.config_paths + body.cert_paths:
        if not Path(extra).is_dir():
            raise HTTPException(400, f"Folder not found: {extra}")
    branch, commit = scanner.git_info(Path(source)) if body.source_type == "git" else (None, None)
    with db.tx() as c:
        c.execute("INSERT INTO projects(id, name, source_type, source_path, config_paths, cert_paths, git_branch, git_commit, created_at) "
                  "VALUES(?,?,?,?,?,?,?,?,?)", (pid, body.name.strip(), body.source_type, str(Path(source).resolve()),
                                                  json.dumps(body.config_paths), json.dumps(body.cert_paths), branch, commit, db.now()))
    return _project(pid)


@app.post("/api/projects/sample")
def create_sample():
    if not SAMPLE_REPO.is_dir():
        raise HTTPException(404, "Sample repository not found")
    return create_project(ProjectIn(name="Northwind Ledger (sample)", source_type="git" if (SAMPLE_REPO / ".git").exists() else "folder",
                                    source_path=str(SAMPLE_REPO)))


@app.get("/api/projects/{pid}")
def get_project(pid: str):
    p = _project(pid)
    p["last_scan"] = db.row(db.conn().execute("SELECT * FROM scans WHERE project_id=? ORDER BY started_at DESC LIMIT 1", (pid,)).fetchone())
    p["latest_completed"] = risk.latest_scan(pid)
    return p


@app.delete("/api/projects/{pid}")
def delete_project(pid: str):
    _project(pid)
    with db.tx() as c:
        for t in ("findings", "scans", "systems", "plans"):
            c.execute(f"DELETE FROM {t} WHERE project_id=?", (pid,))
        c.execute("DELETE FROM projects WHERE id=?", (pid,))
    return {"ok": True}


# ------------------------------------------------------------------ scans

@app.post("/api/projects/{pid}/scans")
def start_scan(pid: str):
    p = _project(pid)
    running = db.conn().execute("SELECT id FROM scans WHERE project_id=? AND status='running'", (pid,)).fetchone()
    if running and running["id"] in scanner._running:
        raise HTTPException(409, "A scan is already running for this project")
    if running:
        with db.tx() as c:
            c.execute("UPDATE scans SET status='failed', phase='failed', error='Interrupted' WHERE id=?", (running["id"],))
    return {"scan_id": scanner.start(p)}


@app.get("/api/scans/{sid}")
def get_scan(sid: str):
    s = db.row(db.conn().execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone())
    if not s:
        raise HTTPException(404, "Scan not found")
    end = s["finished_at"] or db.now()
    s["elapsed"] = round(end - (s["started_at"] or end), 1)
    return s


@app.post("/api/scans/{sid}/cancel")
def cancel_scan(sid: str):
    scanner.cancel(sid)
    return {"ok": True}


# ------------------------------------------------------------------ findings

@app.get("/api/projects/{pid}/findings")
def list_findings(pid: str, include_rejected: bool = True):
    _project(pid)
    items = risk.findings(pid, include_rejected=include_rejected)
    return [_public_finding(f) for f in items]


@app.get("/api/projects/{pid}/findings/{fid}")
def finding_detail(pid: str, fid: str):
    p = _project(pid)
    f = _finding(pid, fid)
    out = _public_finding(f)
    d = f["data"]
    out["source"] = None
    if d["category"] != "certificate" and not is_private_key_path(d["file"]):
        path = scanner.resolve_file(p, d["file"])
        if path:
            text = redact_private_keys(path.read_text(errors="replace"))
            lines = text.splitlines()
            out["source"] = {"lines": lines[:3000], "truncated": len(lines) > 3000}
    return out


class Reason(BaseModel):
    reason: str = Field(min_length=1, max_length=1000)


@app.post("/api/projects/{pid}/findings/{fid}/accept")
def accept_fix(pid: str, fid: str):
    """Accepting a fix exports a patch file. Jade never edits the repository."""
    f = _finding(pid, fid)
    patch = f["data"].get("patch")
    if not patch:
        raise HTTPException(400, "This finding has no patch to export")
    _set_status(pid, fid, "accepted", "Fix accepted; patch exported")
    header = (f"# Jade by Fahrenheit Research: suggested fix for {fid}\n# {f['data']['file']}:{f['data']['line_start']} "
              f"{f['data']['algorithm']}\n# Apply with: git apply {fid}.patch\n# Review before applying. Readiness guidance only.\n")
    return Response(header + patch, media_type="text/x-diff",
                    headers={"Content-Disposition": f'attachment; filename="{fid}.patch"'})


@app.post("/api/projects/{pid}/findings/{fid}/dismiss")
def dismiss(pid: str, fid: str, body: Reason):
    return _set_status(pid, fid, "dismissed", body.reason)


@app.post("/api/projects/{pid}/findings/{fid}/false-positive")
def false_positive(pid: str, fid: str, body: Reason):
    return _set_status(pid, fid, "false_positive", body.reason)


@app.post("/api/projects/{pid}/findings/{fid}/reopen")
def reopen(pid: str, fid: str):
    return _set_status(pid, fid, "open", None)


@app.get("/api/projects/{pid}/patches")
def all_patches(pid: str):
    items = [f for f in risk.findings(pid) if f["status"] == "accepted" and f["data"].get("patch")]
    if not items:
        raise HTTPException(404, "No accepted fixes yet")
    body = "".join(f"# {f['id']}: {f['data']['file']}:{f['data']['line_start']}\n{f['data']['patch']}\n" for f in items)
    return Response(body, media_type="text/x-diff", headers={"Content-Disposition": 'attachment; filename="jade-accepted-fixes.patch"'})


# ------------------------------------------------------------------ inventory, risk, plan, reports

@app.get("/api/projects/{pid}/inventory")
def inventory(pid: str):
    _project(pid)
    return cbom.inventory(pid)


@app.get("/api/projects/{pid}/cbom.cdx.json")
def cbom_export(pid: str):
    p = _project(pid)
    name = "".join(ch if ch.isalnum() else "-" for ch in p["name"]).strip("-").lower() or "project"
    return JSONResponse(cbom.cyclonedx(p), headers={"Content-Disposition": f'attachment; filename="{name}.cbom.cdx.json"'})


@app.get("/api/projects/{pid}/risk")
def get_risk(pid: str):
    _project(pid)
    return risk.compute(pid)


class SystemIn(BaseModel):
    data_lifetime_years: float | None = Field(None, ge=0, le=100)
    internet_exposure: int | None = Field(None, ge=0, le=100)


@app.put("/api/projects/{pid}/systems/{name:path}")
def put_system(pid: str, name: str, body: SystemIn):
    _project(pid)
    risk.update_system(pid, name, body.data_lifetime_years, body.internet_exposure)
    return risk.compute(pid)


@app.get("/api/projects/{pid}/plan")
def get_plan(pid: str):
    _project(pid)
    return plan.get(pid)


@app.post("/api/projects/{pid}/plan")
def regenerate_plan(pid: str):
    _project(pid)
    s = risk.latest_scan(pid)
    if not s:
        raise HTTPException(400, "Run a scan first")
    return plan.generate(pid, s["id"])


@app.get("/api/projects/{pid}/reports/{kind}.pdf")
def report(pid: str, kind: str):
    p = _project(pid)
    if not risk.latest_scan(pid):
        raise HTTPException(400, "Run a scan first")
    if kind == "board":
        data = reports.board_report(p)
    elif kind == "engineering":
        data = reports.engineering_report(p)
    else:
        raise HTTPException(404, "Unknown report")
    return Response(data, media_type="application/pdf", headers={"Content-Disposition": f'inline; filename="jade-{kind}-report.pdf"'})


# ------------------------------------------------------------------ front end

if STATIC.is_dir():
    app.mount("/assets", StaticFiles(directory=STATIC / "assets"), name="assets")

    @app.get("/{full:path}", include_in_schema=False)
    def spa(full: str):
        target = (STATIC / full).resolve()
        if full and target.is_file() and STATIC.resolve() in target.parents:
            return FileResponse(target)
        return FileResponse(STATIC / "index.html")
