"""Hosted (serverless) mode for Jade Console.

On Vercel there is no persistent disk and requests may land on different
instances, so nothing is kept on the server between requests:

- a scan runs inside one request, in a private in-memory database, and the
  response is a self-contained *bundle* (project, scan, findings, systems,
  plan and the source lines needed to show each finding);
- the browser keeps the bundle and sends it back (without the source lines)
  whenever it needs the server to recompute risk, rebuild the plan, export the
  CBOM or render a PDF report. The server rehydrates it into a fresh in-memory
  database, runs the normal code and forgets it again.

The repository to scan is either the bundled sample repository or a .zip the
user uploads. Folder browsing and git cloning are switched off.
"""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import queue
import re
import shutil
import tempfile
import threading
import time
import uuid
import zipfile
from pathlib import Path, PurePosixPath

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from . import __version__, jadepass, cbom, ctlogs, db, entitlement, gitrepo, model, netguard, plan, reports, risk, scanner, siteprobe, sitescan, timelines
from .rules import SKIP_DIRS
from .rules.certs import is_private_key_path, redact_private_keys

router = APIRouter()

SAMPLE_REPO = Path(os.environ.get("JADE_SAMPLE_REPO", Path(__file__).resolve().parents[2] / "sample-repo"))
SAMPLES_DIR = Path(os.environ.get("JADE_SAMPLES_DIR", SAMPLE_REPO.parent / "samples"))
SAMPLES = {
    "northwind": {"id": "northwind", "name": "Northwind Ledger (sample)", "path": SAMPLE_REPO, "download": None,
                  "blurb": "A small, deliberately vulnerable estate with Python, Java, Go, C#, TypeScript and C services, nginx, SSH, VPN "
                           "and Kubernetes configuration, and a folder of certificates and key stores."},
    "meridian": {"id": "meridian", "name": "Meridian Payments (sample)", "path": SAMPLES_DIR / "meridian-payments",
                 "download": "/samples/meridian-payments.zip",
                 "blurb": "A fintech payments API in Python and Node: RSA-2048 JWT signing, ECDH session keys, SHA-1 webhook HMACs, "
                          "nginx still on TLS 1.0 and 1.1, and old OpenSSL pins."},
    "kestrel": {"id": "kestrel", "name": "Kestrel Health (sample)", "path": SAMPLES_DIR / "kestrel-health",
                "download": "/samples/kestrel-health.zip",
                "blurb": "Patient records on Java Spring and C#: RSA key wrapping, DSA signatures, 3DES archives, a Java keystore, a "
                         "Kubernetes ingress and certificates close to expiry."},
    "atlas": {"id": "atlas", "name": "Atlas Grid (sample)", "path": SAMPLES_DIR / "atlas-grid", "download": "/samples/atlas-grid.zip",
              "blurb": "An energy IoT edge: C and C++ firmware on mbedTLS with ECDSA P-256, a Go gateway, OpenVPN, IPsec, WireGuard and "
                       "SSH configuration, and Terraform."},
}
MAX_UPLOAD_BYTES = int(os.environ.get("JADE_MAX_UPLOAD_MB", "20")) * 1024 * 1024
MAX_UNPACKED_BYTES = 200 * 1024 * 1024
MAX_ENTRIES = 20000
MAX_SOURCE_CHARS = 2_500_000
REQUEST_BUDGET = float(os.environ.get("JADE_REQUEST_BUDGET", "285"))  # seconds; Vercel maxDuration is 300
MODEL_REVIEW_CAP = int(os.environ.get("JADE_MODEL_REVIEW_CAP", "1500"))
COOKIE = "jade_session"
SESSION_HOURS = 12


# ------------------------------------------------------------------ access gate and rate limits

def access_pin() -> str | None:
    return os.environ.get("JADE_ACCESS_PIN") or None


def gate_enabled() -> bool:
    return db.HOSTED or bool(access_pin())


def _secret() -> bytes:
    base = (os.environ.get("JADE_SESSION_SECRET") or "") + "|" + (access_pin() or "") + "|jade-session-v1"
    return hashlib.sha256(base.encode()).digest()


def make_session() -> str:
    exp = str(int(time.time()) + SESSION_HOURS * 3600)
    sig = hmac.new(_secret(), exp.encode(), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def session_ok(value: str | None) -> bool:
    if not value or "." not in value or not access_pin():
        return False
    exp, sig = value.split(".", 1)
    good = hmac.new(_secret(), exp.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, good) and exp.isdigit() and int(exp) > time.time()


class RateLimiter:
    """Sliding-window limits held in memory per function instance."""

    def __init__(self):
        self._hits: dict[tuple[str, str], list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, bucket: str, key: str, limit: int, window: float) -> tuple[bool, int]:
        now = time.time()
        with self._lock:
            hits = [t for t in self._hits.get((bucket, key), []) if t > now - window]
            if len(hits) >= limit:
                self._hits[(bucket, key)] = hits
                return False, int(hits[0] + window - now) + 1
            hits.append(now)
            self._hits[(bucket, key)] = hits
            if len(self._hits) > 5000:  # keep memory bounded
                for k in list(self._hits)[:1000]:
                    self._hits.pop(k, None)
            return True, 0


limiter = RateLimiter()
LIMITS = {
    "pin": (int(os.environ.get("JADE_PIN_LIMIT", "8")), 600),
    "scan": (int(os.environ.get("JADE_SCAN_LIMIT_PER_HOUR", "12")), 3600),
    "api": (int(os.environ.get("JADE_API_LIMIT_PER_MIN", "240")), 60),
    "site": (int(os.environ.get("JADE_SITE_LIMIT_PER_HOUR", "20")), 3600),
    "repo": (int(os.environ.get("JADE_REPO_LIMIT_PER_HOUR", "10")), 3600),
    "access": (int(os.environ.get("JADE_ACCESS_LIMIT_PER_HOUR", "5")), 3600),
    "checkout": (int(os.environ.get("JADE_CHECKOUT_LIMIT_PER_HOUR", "20")), 3600),
}


def client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "unknown")


def check_limit(request: Request, bucket: str):
    limit, window = LIMITS[bucket]
    ok, retry = limiter.allow(bucket, client_ip(request), limit, window)
    if not ok:
        raise HTTPException(429, f"Too many requests. Try again in {retry} seconds.", headers={"Retry-After": str(retry)})


OPEN_PATHS = {"/api/health", "/api/auth", "/api/auth/logout", "/api/early-access"}
HOSTED_ALLOWED_PREFIXES = ("/api/hosted/", "/api/auth", "/api/health", "/api/session", "/api/early-access")


async def gate_middleware(request: Request, call_next):
    path = request.url.path
    if not path.startswith("/api/"):
        return await call_next(request)
    if db.HOSTED and not path.startswith(HOSTED_ALLOWED_PREFIXES):
        return JSONResponse({"detail": "Not available in the hosted test deployment."}, status_code=404)
    try:
        if path not in OPEN_PATHS:
            check_limit(request, "api")
            if gate_enabled() and not session_ok(request.cookies.get(COOKIE)):
                return JSONResponse({"detail": "Enter the access PIN to continue.", "code": "locked"}, status_code=401)
    except HTTPException as e:
        return JSONResponse({"detail": e.detail}, status_code=e.status_code, headers=e.headers)
    return await call_next(request)


class PinIn(BaseModel):
    pin: str = Field(min_length=1, max_length=32)


@router.get("/api/auth")
def auth_status(request: Request):
    return {"locked": gate_enabled() and not session_ok(request.cookies.get(COOKIE)), "configured": bool(access_pin()) or not gate_enabled()}


@router.post("/api/auth")
def auth(body: PinIn, request: Request):
    check_limit(request, "pin")
    pin = access_pin()
    if not pin:
        raise HTTPException(503, "The access PIN has not been configured for this deployment.")
    if not hmac.compare_digest(body.pin.strip().encode(), pin.encode()):
        raise HTTPException(401, "That PIN is not right.")
    resp = JSONResponse({"ok": True})
    secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    resp.set_cookie(COOKIE, make_session(), max_age=SESSION_HOURS * 3600, httponly=True, secure=secure, samesite="lax", path="/")
    return resp


@router.post("/api/auth/logout")
def logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(COOKIE, path="/")
    return resp


# ------------------------------------------------------------------ settings and model status

def hosted_settings(use_model: bool = True) -> dict:
    s = dict(db.DEFAULT_SETTINGS)
    s["model_endpoint"] = os.environ.get("JADE_MODEL_URL", s["model_endpoint"])
    s["model_name"] = os.environ.get("JADE_MODEL_NAME", s["model_name"])
    s["model_enabled"] = False  # BETA: the console's own review model is off; Jade v1 runs in jadepass.py
    s["model_endpoint"] = (os.environ.get("JADE_UPSTREAM_URL") or os.environ.get("JADE_API_BASE") or "https://model.invalid").rstrip("/")
    s["model_name"] = "jade-v1"
    s["allow_git_clone"] = False
    return s


def _host(url: str) -> str:
    from urllib.parse import urlparse
    return urlparse(url).hostname or url


def ensure_guard(settings: dict):
    if os.environ.get("JADE_OFFLINE_GUARD", "1") == "1":
        netguard.install()
    netguard.set_model_endpoint(settings["model_endpoint"])


@router.get("/api/hosted/info")
def info():
    s = hosted_settings()
    return {
        "hosted": db.HOSTED, "version": __version__,
        "model": {"endpoint_host": "Jade gateway (private)", "name": "Jade v1", "key_configured": False,
                  "enabled": False, "concurrency": 8, "max_tokens": 8192},
        "jade": jadepass.status(),
        "limits": {"upload_mb": MAX_UPLOAD_BYTES // (1024 * 1024), "request_body_mb": 4.4, "scans_per_hour": LIMITS["scan"][0],
                   "time_budget_s": REQUEST_BUDGET,
                   "site_scans_per_hour": LIMITS["site"][0], "repo_scans_per_hour": LIMITS["repo"][0],
                   "repo_archive_mb": gitrepo.STREAM_MAX_PACKED // (1024 * 1024), "repo_max_files": gitrepo.STREAM_MAX_FILES,
                   "repo_kept_mb": gitrepo.STREAM_MAX_KEPT_BYTES // (1024 * 1024), "model_review_cap": MODEL_REVIEW_CAP},
        "entitlement": {"mode": entitlement.mode(), "locked_sections": entitlement.LOCKED_SECTIONS},
        "samples": [{k: v for k, v in s_.items() if k != "path"} | {"available": s_["path"].is_dir()} for s_ in SAMPLES.values()],
        "network": netguard.status() | {"allowed_ips": [], "allowed_host": "Jade gateway (private)"},
    }


@router.post("/api/hosted/test-model")
def test_model():
    st = jadepass.status()
    return {"ok": st["online"], "model": "Jade v1", "detail": "Jade v1 answered." if st["online"] else "Jade v1 is offline; scans use the rule checks."}


def _old_test_model():
    s = hosted_settings()
    if not db.model_api_key():
        return {"ok": False, "error": "No API key is configured for the model endpoint, so Jade runs on its rule engine only."}
    ensure_guard(s)
    client = model.ModelClient({**s, "request_timeout": 30})
    try:
        t = time.time()
        try:
            reply = client.chat([{"role": "user", "content": "Reply with the JSON object {\"ok\": true}."}],
                                {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"],
                                 "additionalProperties": False}, "ping", max_tokens=200)
            return {"ok": True, "model": s["model_name"], "latency_ms": int((time.time() - t) * 1000), "sample_reply": reply[:120]}
        except Exception as e:
            return {"ok": False, "model": s["model_name"], "error": str(e)[:300]}
    finally:
        client.close()


# ------------------------------------------------------------------ bundles

def _rows(sql: str, args=()) -> list[dict]:
    return [db.row(r) for r in db.conn().execute(sql, args)]


def _strip_private(text: str) -> str:
    """Remove private key blocks, including ones inside a diff (lines prefixed with ' ', '+' or '-')."""
    import re as _re
    out, skip = [], False
    for line in text.split("\n"):
        body = line[1:] if line[:1] in (" ", "+", "-") and "-----" in line[1:6] else line
        if _re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----", line) or "PuTTY-User-Key-File" in line:
            skip = True
            out.append(line[:1] + "[private key removed]" if line[:1] in (" ", "+", "-") else "[private key removed]")
            if _re.search(r"-----END [A-Z0-9 ]*PRIVATE KEY", line):
                skip = False
            continue
        if skip:
            if _re.search(r"-----END [A-Z0-9 ]*PRIVATE KEY", line) or line.strip().startswith("Private-MAC:") or body.strip().startswith("Private-MAC:"):
                skip = False
            continue
        out.append(line)
    return "\n".join(out)


def export_bundle(project: dict, scan_id: str, source_root: Path | None) -> dict:
    scan = db.row(db.conn().execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone())
    findings = _rows("SELECT * FROM findings WHERE scan_id=? ORDER BY rowid", (scan_id,))
    systems = _rows("SELECT * FROM systems WHERE project_id=?", (project["id"],))
    pl = plan.get(project["id"])
    sources: dict[str, list[str]] = {}
    total = 0
    if source_root:
        for f in findings:
            d = f["data"]
            rel = d["file"]
            if rel in sources or d["category"] == "certificate" or is_private_key_path(rel) or f["status"] == "rejected":
                continue
            path = scanner.resolve_file({**project, "source_path": str(source_root)}, rel)
            if not path:
                continue
            text = redact_private_keys(path.read_text(errors="replace"))
            lines = text.splitlines()[:3000]
            size = sum(len(x) for x in lines)
            if total + size > MAX_SOURCE_CHARS:
                continue
            total += size
            sources[rel] = lines
    # BETA: patches and snippets carry context lines; never let private key material through them.
    for f in findings:
        d = f.get("data") or {}
        for k in ("patch", "snippet", "rationale", "fix"):
            if isinstance(d.get(k), str) and ("PRIVATE KEY" in d[k] or "PuTTY-User-Key-File" in d[k]):
                d[k] = _strip_private(d[k])
        if isinstance(f.get("snippet"), str) and ("PRIVATE KEY" in f["snippet"] or "PuTTY-User-Key-File" in f["snippet"]):
            f["snippet"] = _strip_private(f["snippet"])
    proj = {k: project[k] for k in ("id", "name", "source_type", "git_branch", "git_commit", "created_at")}
    proj["source_path"] = "(hosted)"
    return {"v": 1, "project": proj, "scan": scan, "findings": findings, "systems": systems, "plan": pl, "sources": sources,
            "years_to_crqc": 10, "created_at": time.time()}


class BundleIn(BaseModel):
    v: int = 1
    project: dict
    scan: dict
    findings: list[dict] = Field(max_length=20000)
    systems: list[dict] = []
    plan: dict | None = None
    years_to_crqc: float | None = Field(None, ge=1, le=40)
    site: dict | None = None
    repo: dict | None = None


ALLOWED_STATUS = {"open", "needs_review", "accepted", "dismissed", "false_positive", "rejected"}


def rehydrate(b: BundleIn) -> dict:
    """Load a bundle into the current (ephemeral) database. Returns the project row."""
    pid = str(b.project.get("id") or "prj_hosted")[:64]
    sid = str(b.scan.get("id") or "scan_hosted")[:64]
    c = db.conn()
    with db.tx() as t:
        t.execute("INSERT INTO projects(id, name, source_type, source_path, git_branch, git_commit, created_at) VALUES(?,?,?,?,?,?,?)",
                  (pid, str(b.project.get("name") or "Project")[:120], "folder", "(hosted)", b.project.get("git_branch"),
                   b.project.get("git_commit"), float(b.project.get("created_at") or time.time())))
        sc = b.scan
        t.execute("INSERT INTO scans(id, project_id, status, phase, files_found, files_scanned, candidates, reviewed, findings, model_calls, "
                  "needs_review, rejected, model_name, model_used, started_at, finished_at, error, log) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (sid, pid, "completed", "done", int(sc.get("files_found") or 0), int(sc.get("files_scanned") or 0),
                   int(sc.get("candidates") or 0), int(sc.get("reviewed") or 0), int(sc.get("findings") or 0), int(sc.get("model_calls") or 0),
                   int(sc.get("needs_review") or 0), int(sc.get("rejected") or 0), sc.get("model_name"), int(sc.get("model_used") or 0),
                   float(sc.get("started_at") or time.time()), float(sc.get("finished_at") or time.time()), None, "[]"))
        for f in b.findings:
            status = f.get("status") if f.get("status") in ALLOWED_STATUS else "open"
            data = f.get("data") or {}
            t.execute("INSERT OR REPLACE INTO findings(id, scan_id, project_id, fingerprint, data, status, status_reason, system, rule_id, title, "
                      "source, snippet, extra, model_note) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (str(f.get("id"))[:64], sid, pid, str(f.get("fingerprint") or f.get("id"))[:128], json.dumps(data), status,
                       (f.get("status_reason") or None), str(f.get("system") or "(root)")[:200], str(f.get("rule_id") or "")[:200],
                       str(f.get("title") or "")[:300], f.get("source") if f.get("source") in ("model", "rules") else "rules",
                       str(f.get("snippet") or "")[:4000], json.dumps(f.get("extra") or {}), f.get("model_note")))
        for s in b.systems:
            t.execute("INSERT OR REPLACE INTO systems(project_id, name, data_lifetime_years, internet_exposure, edited) VALUES(?,?,?,?,?)",
                      (pid, str(s.get("name"))[:200], max(0.0, min(100.0, float(s.get("data_lifetime_years") or 0))),
                       max(0, min(100, int(s.get("internet_exposure") or 0))), int(bool(s.get("edited")))))
        if b.plan:
            t.execute("INSERT OR REPLACE INTO plans(project_id, scan_id, data, generated_by, created_at) VALUES(?,?,?,?,?)",
                      (pid, sid, json.dumps(b.plan), str(b.plan.get("generated_by") or ""), time.time()))
        if b.years_to_crqc:
            t.execute("INSERT OR REPLACE INTO settings(key, value) VALUES('years_to_crqc', ?)", (json.dumps(b.years_to_crqc),))
    risk.ensure_systems(pid, sid)
    return db.row(c.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone())


def derived(pid: str) -> dict:
    return {"risk": risk.compute(pid), "inventory": cbom.inventory(pid),
            "systems": _rows("SELECT * FROM systems WHERE project_id=?", (pid,))}


@router.post("/api/hosted/derive")
def derive(b: BundleIn, request: Request):
    require_unlock(request, b)
    with db.ephemeral():
        p = rehydrate(b)
        return derived(p["id"])


@router.get("/api/hosted/timelines")
def get_timelines():
    return timelines.TIMELINES


@router.post("/api/hosted/plan")
def regenerate_plan(b: BundleIn, request: Request, use_model: bool = True):
    require_unlock(request, b)
    check_limit(request, "scan")
    s = hosted_settings(use_model)
    s["plan_deadline"] = time.time() + REQUEST_BUDGET - 60
    ensure_guard(s)
    with db.ephemeral():
        p = rehydrate(b)
        sid = risk.latest_scan(p["id"])["id"]
        return plan.generate(p["id"], sid, s)


@router.post("/api/hosted/cbom")
def cbom_export(b: BundleIn, request: Request):
    require_unlock(request, b)
    with db.ephemeral():
        p = rehydrate(b)
        name = "".join(ch if ch.isalnum() else "-" for ch in p["name"]).strip("-").lower() or "project"
        return JSONResponse(cbom.cyclonedx(p, site=b.site, repo=b.repo), headers={"Content-Disposition": f'attachment; filename="{name}.cbom.cdx.json"'})


@router.post("/api/hosted/report/{kind}")
def report(kind: str, b: BundleIn, request: Request):
    if kind not in ("board", "engineering"):
        raise HTTPException(404, "Unknown report")
    require_unlock(request, b)
    with db.ephemeral():
        p = rehydrate(b)
        data = (reports.board_report(p, site=b.site, repo=b.repo) if kind == "board"
                else reports.engineering_report(p, site=b.site, repo=b.repo))
    return Response(data, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="jade-{kind}-report.pdf"'})


# ------------------------------------------------------------------ scanning

def _safe_extract(blob: bytes, dest: Path) -> int:
    """Unpack a zip with limits on size and entry count, refusing absolute paths, '..' and links."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile:
        raise HTTPException(400, "That file is not a valid .zip archive.")
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        raise HTTPException(400, f"The archive has more than {MAX_ENTRIES} entries.")
    names = [PurePosixPath(i.filename) for i in infos if not i.is_dir()]
    tops = {n.parts[0] for n in names if n.parts}
    strip = len(tops) == 1 and all(len(n.parts) > 1 for n in names)
    total = 0
    count = 0
    for i in infos:
        if i.is_dir():
            continue
        p = PurePosixPath(i.filename.replace("\\", "/"))
        parts = p.parts[1:] if strip else p.parts
        if not parts or p.is_absolute() or ".." in parts or any(part in SKIP_DIRS for part in parts[:-1]) or parts[0].startswith("__MACOSX"):
            continue
        if (i.external_attr >> 16) & 0o170000 == 0o120000:  # symlink
            continue
        if i.file_size > 1_500_000:
            continue
        total += i.file_size
        if total > MAX_UNPACKED_BYTES:
            raise HTTPException(400, "The archive unpacks to more than 200 MB.")
        target = dest.joinpath(*parts)
        if dest.resolve() not in target.resolve().parents:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(i) as src, open(target, "wb") as out:
            shutil.copyfileobj(src, out)
        count += 1
    if count == 0:
        raise HTTPException(400, "The archive has no files Jade can read.")
    return count


BUNDLE_KEYS = ("v", "project", "scan", "findings", "systems", "plan", "years_to_crqc", "site", "repo")


def result_event(bundle: dict) -> dict:
    """The `result` event: free view and sealed full result always; the full bundle in clear only in dev mode.

    Enforced mode (JADE_UNLOCK_SECRET set) never sends the full bundle here; the client unlocks it with
    POST /api/hosted/full {sealed, unlock_token}."""
    ev: dict = {"type": "result"}
    try:
        with db.ephemeral():
            p = rehydrate(BundleIn(**{k: bundle[k] for k in BUNDLE_KEYS if k in bundle}))
            rk = risk.compute(p["id"])
        ev["free"] = entitlement.free_view(bundle, rk["readiness"], rk["ranked"])
        ev["free"]["jade"] = jadepass.free_part(bundle.get("jade"), [t["id"] for t in ev["free"].get("top_findings", [])])
        ev["free"]["scope"]["model_used"] = bool((bundle.get("jade") or {}).get("online"))
        ev["sealed"] = entitlement.seal(bundle)
        ev["entitlement"] = entitlement.entitlement_info(bundle["scan"]["id"])
    except Exception as e:  # the free view must never cost the user their result in dev mode
        if entitlement.enforced():
            return {"type": "error", "detail": f"Could not prepare the result: {str(e)[:200]}"}
        ev["entitlement"] = {"mode": "dev", "unlocked": True, "error": str(e)[:200]}
    if entitlement.enforced():
        ev["locked"] = True
    else:
        ev["bundle"] = bundle
        ev["locked"] = False
    return ev


def require_unlock(request: Request, b: "BundleIn"):
    """Routes that take a bundle back from the browser need an unlock token for its scan id in enforced mode."""
    if not entitlement.enforced():
        return
    tok = request.headers.get("x-jade-unlock")
    if not entitlement.token_ok(tok, str((b.scan or {}).get("id") or "")):
        raise HTTPException(402, "This part of the report is in the full view. Unlock the scan to continue.",
                            headers={"X-Jade-Locked": "1"})


def _event(obj: dict) -> bytes:
    return (json.dumps(obj) + "\n").encode()


def _run_hosted_scan(name: str, root: Path, settings: dict, q: "queue.Queue[dict | None]", cleanup: Path | None,
                     prepare=None, meta: dict | None = None):
    try:
        if prepare:
            prepare()
        git = (meta or {}).get("repo") or {}
        with db.ephemeral():
            pid = db.new_id("prj")
            with db.tx() as c:
                c.execute("INSERT INTO projects(id, name, source_type, source_path, git_branch, git_commit, created_at) VALUES(?,?,?,?,?,?,?)",
                          (pid, name, "folder", str(root), git.get("ref"), git.get("commit"), db.now()))
            project = db.row(db.conn().execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone())
            scan_id = db.new_id("scan")
            with db.tx() as c:
                c.execute("INSERT INTO scans(id, project_id, status, phase, started_at, model_name, model_used) VALUES(?,?,?,?,?,?,?)",
                          (scan_id, pid, "running", "walking", db.now(), settings["model_name"], int(bool(settings["model_enabled"]))))
            scanner.progress_hooks[scan_id] = lambda fields: q.put({"type": "progress", **fields})
            try:
                scanner._execute(scan_id, project, settings)
            finally:
                scanner.progress_hooks.pop(scan_id, None)
            s = db.row(db.conn().execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone())
            if s["status"] != "completed":
                q.put({"type": "error", "detail": s.get("error") or "The scan did not complete."})
                return
            bundle = export_bundle(project, scan_id, root)
            try:
                bundle["jade"] = jadepass.for_tree(root, q.put)
            except Exception:
                bundle["jade"] = {"online": False, "calls": [], "notice": jadepass.OFFLINE_NOTE}
            if git:
                bundle["repo"] = git
                bundle["project"]["source_path"] = git.get("web_url", "(hosted)")
            q.put(result_event(bundle))
    except gitrepo.RepoError as e:
        q.put({"type": "error", "detail": str(e), "status": e.status})
    except Exception as e:  # report, never hang the stream
        q.put({"type": "error", "detail": f"Scan failed: {str(e)[:300]}"})
    finally:
        if cleanup:
            shutil.rmtree(cleanup, ignore_errors=True)
        q.put(None)


_active = {"n": 0}
_active_lock = threading.Lock()
MAX_ACTIVE = int(os.environ.get("JADE_MAX_ACTIVE_SCANS", "3"))


@router.post("/api/hosted/scan")
async def hosted_scan(request: Request, source: str = Form("sample"), use_model: bool = Form(True), name: str = Form(""),
                      sample: str = Form("northwind"), file: UploadFile | None = File(None)):
    check_limit(request, "scan")
    settings = hosted_settings(use_model)
    started = time.time()
    settings["model_deadline"] = started + REQUEST_BUDGET - 75
    settings["plan_deadline"] = started + REQUEST_BUDGET - 45
    ensure_guard(settings)

    cleanup = None
    if source == "sample":
        spec = SAMPLES.get(sample)
        if not spec or not spec["path"].is_dir():
            raise HTTPException(404, "Sample repository not found in this deployment.")
        root, label = spec["path"], spec["name"]
    elif source == "upload":
        if file is None:
            raise HTTPException(400, "Choose a .zip file to upload.")
        blob = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(blob) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, f"The archive is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.")
        cleanup = Path(tempfile.mkdtemp(prefix="jade-up-"))
        root = cleanup / "repo"
        root.mkdir()
        try:
            _safe_extract(blob, root)
        except Exception:
            shutil.rmtree(cleanup, ignore_errors=True)
            raise
        base = (file.filename or "upload.zip").rsplit("/", 1)[-1]
        label = (name.strip() or base.removesuffix(".zip"))[:120] or "Uploaded repository"
    else:
        raise HTTPException(400, "Unknown source")

    with _active_lock:
        if _active["n"] >= MAX_ACTIVE:
            if cleanup:
                shutil.rmtree(cleanup, ignore_errors=True)
            raise HTTPException(429, "Jade is busy with other scans. Try again in a minute.")
        _active["n"] += 1

    q: "queue.Queue[dict | None]" = queue.Queue()
    t = threading.Thread(target=_run_hosted_scan, args=(label, root, settings, q, cleanup), daemon=True, name=f"hosted-{uuid.uuid4().hex[:6]}")
    t.start()

    def stream():
        try:
            yield _event({"type": "start", "name": label, "model": settings["model_name"] if settings["model_enabled"] else None,
                          "model_requested": use_model, "key_configured": bool(db.model_api_key())})
            last_beat = time.time()
            while True:
                try:
                    item = q.get(timeout=5)
                except queue.Empty:
                    if time.time() - last_beat > 4:
                        last_beat = time.time()
                        yield _event({"type": "beat", "elapsed": round(time.time() - started, 1)})
                    continue
                if item is None:
                    break
                item["elapsed"] = round(time.time() - started, 1)
                yield _event(item)
        finally:
            with _active_lock:
                _active["n"] -= 1

    return StreamingResponse(stream(), media_type="application/x-ndjson", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


# ------------------------------------------------------------------ website scan

class SiteIn(BaseModel):
    target: str = Field(min_length=1, max_length=300)
    use_model: bool = True
    ct: bool = True  # Certificate Transparency inventory from crt.sh


@router.post("/api/hosted/site-scan")
def site_scan(body: SiteIn, request: Request):
    try:
        domain = siteprobe.normalise_target(body.target)
    except siteprobe.SiteError as e:
        raise HTTPException(400, str(e))
    check_limit(request, "site")
    settings = hosted_settings(body.use_model)
    started = time.time()
    settings["model_deadline"] = started + REQUEST_BUDGET - 75
    settings["plan_deadline"] = started + REQUEST_BUDGET - 45
    ensure_guard(settings)
    try:
        ip = siteprobe.resolve_public(domain)
    except siteprobe.SiteError as e:
        raise HTTPException(400, str(e))
    with _active_lock:
        if _active["n"] >= MAX_ACTIVE:
            raise HTTPException(429, "Jade is busy with other scans. Try again in a minute.")
        _active["n"] += 1
    q: "queue.Queue[dict | None]" = queue.Queue()

    def run():
        try:
            q.put({"type": "progress", "phase": "walking", "log": f"Resolved {domain} to {ip}; probing port 443"})
            ct_box: dict = {}
            ct_thread = None
            if body.ct:
                q.put({"type": "progress", "log": f"Asking Certificate Transparency logs (crt.sh, Cert Spotter as fallback) for certificates issued for {domain}"})
                ct_thread = threading.Thread(target=lambda: ct_box.update(ct=ctlogs.lookup(domain)), daemon=True)
                ct_thread.start()
            site = siteprobe.run(domain, ip)
            q.put({"type": "progress", "phase": "prepass", "log": f"TLS checks done in {site['duration_ms']} ms: grade {site['grade']}"})
            if ct_thread:
                ct_thread.join(timeout=ctlogs.TOTAL_BUDGET + 3)
                ct = ct_box.get("ct") or {"status": "unavailable", "source": "crt.sh", "domain": domain,
                                          "reason": "Certificate logs did not answer in time, so the certificate inventory was skipped."}
                site["ct"] = ct
                q.put({"type": "progress", "log": (f"Certificate Transparency ({'Cert Spotter' if ct.get('source') == 'certspotter' else 'crt.sh'}): {ct['total']} unexpired certificates, {ct['sampled']} with key details"
                                                   if ct["status"] == "ok" else "Certificate Transparency inventory skipped: certificate logs unavailable")})
            b = sitescan.build_bundle(site, settings, q.put)
            try:
                b["jade"] = jadepass.for_site(site, q.put)
            except Exception:
                b["jade"] = {"online": False, "calls": [], "notice": jadepass.OFFLINE_NOTE}
            q.put(result_event(b))
        except siteprobe.SiteError as e:
            q.put({"type": "error", "detail": str(e)})
        except Exception as e:
            q.put({"type": "error", "detail": f"Website scan failed: {str(e)[:300]}"})
        finally:
            q.put(None)

    threading.Thread(target=run, daemon=True, name=f"site-{uuid.uuid4().hex[:6]}").start()

    def stream():
        try:
            yield _event({"type": "start", "name": f"{domain} (website)", "model": settings["model_name"] if settings["model_enabled"] else None,
                          "model_requested": body.use_model, "key_configured": bool(db.model_api_key()), "kind": "website"})
            last = time.time()
            while True:
                try:
                    item = q.get(timeout=5)
                except queue.Empty:
                    if time.time() - last > 4:
                        last = time.time()
                        yield _event({"type": "beat", "elapsed": round(time.time() - started, 1)})
                    continue
                if item is None:
                    break
                item["elapsed"] = round(time.time() - started, 1)
                yield _event(item)
        finally:
            with _active_lock:
                _active["n"] -= 1

    return StreamingResponse(stream(), media_type="application/x-ndjson", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


# ------------------------------------------------------------------ public Git repository scan

class RepoIn(BaseModel):
    url: str = Field(min_length=1, max_length=400)
    ref: str | None = Field(None, max_length=120)
    use_model: bool = True
    # Private repositories: a read-only token used for this one archive download only. Never logged, stored or returned.
    # No length constraint here, so a validation error can never echo it; it is checked in code.
    token: str | None = Field(None, repr=False)
    username: str | None = Field(None, repr=False)  # Bitbucket app passwords need the account user name


def _stream(q: "queue.Queue[dict | None]", started: float, first: dict):
    def gen():
        try:
            yield _event(first)
            last = time.time()
            while True:
                try:
                    item = q.get(timeout=5)
                except queue.Empty:
                    if time.time() - last > 4:
                        last = time.time()
                        yield _event({"type": "beat", "elapsed": round(time.time() - started, 1)})
                    continue
                if item is None:
                    break
                item["elapsed"] = round(time.time() - started, 1)
                yield _event(item)
        finally:
            with _active_lock:
                _active["n"] -= 1
    return StreamingResponse(gen(), media_type="application/x-ndjson", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


@router.post("/api/hosted/repo-scan")
def repo_scan(body: RepoIn, request: Request):
    try:
        spec = gitrepo.parse_repo_url(body.url, body.ref)
    except gitrepo.RepoError as e:
        raise HTTPException(e.status, str(e))
    token = (body.token or "").strip() or None
    username = (body.username or "").strip() or None
    if token and (len(token) > 512 or not all(32 < ord(ch) < 127 for ch in token)):
        raise HTTPException(400, "That access token does not look valid.")
    if username and (len(username) > 100 or not re.fullmatch(r"[A-Za-z0-9._@+-]+", username)):
        raise HTTPException(400, "That user name does not look valid.")
    check_limit(request, "repo")
    settings = hosted_settings(body.use_model)
    started = time.time()
    settings["model_deadline"] = started + REQUEST_BUDGET - 75
    settings["plan_deadline"] = started + REQUEST_BUDGET - 45
    ensure_guard(settings)
    with _active_lock:
        if _active["n"] >= MAX_ACTIVE:
            raise HTTPException(429, "Jade is busy with other scans. Try again in a minute.")
        _active["n"] += 1
    cleanup = Path(tempfile.mkdtemp(prefix="jade-git-"))
    root = cleanup / "repo"
    root.mkdir()
    settings["model_review_cap"] = MODEL_REVIEW_CAP
    meta = {"repo": {"provider": spec["provider"], "host": spec["host"], "name": spec["display"], "url": spec["web_url"],
                     "web_url": spec["web_url"], "ref": spec["ref"] or "default branch", "requested_ref": spec["ref"], "commit": None,
                     "private": bool(token)}}
    q: "queue.Queue[dict | None]" = queue.Queue()
    label = f"{spec['display']}" + (f" @ {spec['ref']}" if spec["ref"] else "")

    def prepare():
        q.put({"type": "progress", "phase": "fetching", "log": f"Streaming the {spec['provider'].capitalize()} archive for {label}"
               + (" with the access token supplied" if token else "")})
        # Leave at least half the request budget for the rule engine, the model and the plan.
        fetch_deadline = started + max(60.0, (REQUEST_BUDGET - 75) * 0.5)
        stats = gitrepo.stream_fetch(spec, root, token=token, username=username, deadline=fetch_deadline,
                                     progress=lambda p: q.put({"type": "progress", "phase": "fetching",
                                                               "log": f"Streamed {p['packed_kb']} KB, {p['kept']} files kept of {p['entries']} read"}))
        meta["repo"]["commit"] = stats["commit"]
        meta["repo"]["archive_kb"] = stats["packed_bytes"] // 1024
        meta["repo"]["files"] = stats["files"]
        meta["repo"]["entries"] = stats["entries"]
        meta["repo"]["by_kind"] = stats["by_kind"]
        meta["repo"]["truncated"] = stats["truncated"]
        meta["repo"]["skipped"] = {k: stats[k] for k in ("skipped_binary", "skipped_vendor", "skipped_large", "skipped_limit",
                                                         "skipped_lfs", "skipped_type", "skipped_links")}
        meta["repo"]["fetch_ms"] = stats["fetch_ms"]
        skipped = sum(meta["repo"]["skipped"].values())
        trunc = {"size": "stopped at the archive size cap", "files": "stopped at the kept-file cap", "time": "stopped at the download time budget",
                 "stream": "the stream ended early"}.get(stats["truncated"] or "", "")
        q.put({"type": "progress", "phase": "walking", "log": f"Archive {stats['packed_bytes'] // 1024} KB streamed, {stats['files']} files kept, "
               f"{skipped} skipped" + (f", commit {stats['commit'][:12]}" if stats["commit"] else "") + (f" ({trunc}; partial scan)" if trunc else "")})

    threading.Thread(target=_run_hosted_scan, args=(label, root, settings, q, cleanup, prepare, meta), daemon=True,
                     name=f"repo-{uuid.uuid4().hex[:6]}").start()
    return _stream(q, started, {"type": "start", "name": label, "model": settings["model_name"] if settings["model_enabled"] else None,
                                "model_requested": body.use_model, "key_configured": bool(db.model_api_key()), "kind": "repo",
                                "repo": meta["repo"]})
