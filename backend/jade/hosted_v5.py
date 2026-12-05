"""Hosted routes added in v5: unlocking the full view, SBOM and CBOM import, and the jade-cli download.

All routes sit under /api/hosted/ and therefore behind the access PIN gate in hosted.gate_middleware.
"""
from __future__ import annotations

import hmac
import json
import shutil
import tempfile
import time
from pathlib import Path

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from . import cbom, db, entitlement, hosted, payments, plan, reports, risk, sbom
from .rules.base import Candidate

router = APIRouter()
STATIC = Path(__file__).resolve().parent / "static"


def _ent_error(e: entitlement.EntitlementError):
    raise HTTPException(e.status, str(e))


# ------------------------------------------------------------------ entitlement

class MintIn(BaseModel):
    scan_id: str = Field(min_length=1, max_length=64)
    pin: str = Field(min_length=1, max_length=32)
    days: int | None = Field(None, ge=1, le=3650)


@router.get("/api/hosted/entitlement")
def entitlement_status():
    return {"mode": entitlement.mode(), "locked_sections": entitlement.LOCKED_SECTIONS,
            "free_view": ["grade", "score", "verdict", "scope", "top_findings"],
            "payments": payments.configured(), "team_unlock": bool(entitlement.team_unlock_pin()),
            "unlock": {"mint": "/api/hosted/unlock/mint", "full": "/api/hosted/full", "actions": "/api/hosted/full/{action}",
                       "checkout": "/api/hosted/checkout/start", "confirm": "/api/hosted/checkout/confirm",
                       "price": "/api/hosted/checkout/price"}}


@router.post("/api/hosted/unlock/mint")
def mint_unlock(body: MintIn, request: Request):
    """Mint an unlock token for one scan by hand, for a demonstration or a directly invoiced customer.

    Needs JADE_TEAM_UNLOCK_PIN in the body as well as the session cookie. That is a different secret from the
    console's access PIN on purpose: the access PIN is shared with everyone who uses the console, so accepting it
    here would let anyone who can run a scan unlock its report for nothing. A paid checkout reaches the same
    entitlement.mint() through payments.py.
    """
    hosted.check_limit(request, "pin")
    pin = entitlement.team_unlock_pin()
    if not pin:
        raise HTTPException(503, "Courtesy unlock is not switched on for this deployment.")
    if not hmac.compare_digest(body.pin.strip().encode(), pin.encode()):
        raise HTTPException(401, "That PIN is not right.")
    try:
        return {**entitlement.mint(body.scan_id, body.days), "mode": entitlement.mode()}
    except entitlement.EntitlementError as e:
        _ent_error(e)


class SealedIn(BaseModel):
    sealed: str = Field(min_length=10, max_length=entitlement.MAX_SEALED_CHARS)
    unlock_token: str | None = Field(None, max_length=300)
    edits: dict | None = None  # {"findings": {id: {status, status_reason}}, "systems": [...], "years_to_crqc": n}


def _open(body: SealedIn, request: Request) -> dict:
    try:
        scan_id = entitlement.sealed_scan_id(body.sealed)
    except entitlement.EntitlementError as e:
        _ent_error(e)
    token = body.unlock_token or request.headers.get("x-jade-unlock")
    if not entitlement.unlocked(token, scan_id):
        raise HTTPException(402, "This part of the report is in the full view. Unlock the scan to continue.", headers={"X-Jade-Locked": "1"})
    try:
        bundle = entitlement.unseal(body.sealed)
    except entitlement.EntitlementError as e:
        _ent_error(e)
    if (bundle.get("scan") or {}).get("id") != scan_id:
        raise HTTPException(400, "That sealed result is not valid.")
    return _apply_edits(bundle, body.edits or {})


def _apply_edits(bundle: dict, edits: dict) -> dict:
    """User changes made in the full view (finding status, system lifetime and exposure, years to CRQC)."""
    fe = edits.get("findings") or {}
    if isinstance(fe, dict):
        for f in bundle.get("findings") or []:
            e = fe.get(f.get("id"))
            if isinstance(e, dict) and e.get("status") in hosted.ALLOWED_STATUS:
                f["status"] = e["status"]
                f["status_reason"] = str(e.get("status_reason") or "")[:500] or None
    se = edits.get("systems")
    if isinstance(se, list):
        by = {s.get("name"): s for s in bundle.get("systems") or []}
        for s in se:
            if isinstance(s, dict) and s.get("name") in by:
                t = by[s["name"]]
                if s.get("data_lifetime_years") is not None:
                    t["data_lifetime_years"] = s["data_lifetime_years"]
                    t["edited"] = 1
                if s.get("internet_exposure") is not None:
                    t["internet_exposure"] = s["internet_exposure"]
                    t["edited"] = 1
    if edits.get("years_to_crqc"):
        bundle["years_to_crqc"] = edits["years_to_crqc"]
    return bundle


def _bundle_in(bundle: dict) -> hosted.BundleIn:
    return hosted.BundleIn(**{k: bundle[k] for k in hosted.BUNDLE_KEYS if k in bundle})


@router.post("/api/hosted/full")
def full_view(body: SealedIn, request: Request):
    """Return the full bundle for an unlocked scan (or any scan in dev mode)."""
    bundle = _open(body, request)
    data = json.dumps({"view": "full", "bundle": bundle,
                       "entitlement": entitlement.entitlement_info(bundle["scan"]["id"], body.unlock_token or request.headers.get("x-jade-unlock"))},
                      separators=(",", ":")).encode()

    def chunks():  # streamed, so Vercel's 4.5 MB limit on buffered responses does not apply to large repositories
        for i in range(0, len(data), 256 * 1024):
            yield data[i:i + 256 * 1024]
    return StreamingResponse(chunks(), media_type="application/json", headers={"Cache-Control": "no-store"})


@router.post("/api/hosted/full/{action}")
def full_action(action: str, body: SealedIn, request: Request, kind: str | None = None, use_model: bool = False):
    """derive | plan | cbom | report (kind=board|engineering) on the sealed result, with any edits applied."""
    if action not in ("derive", "plan", "cbom", "report"):
        raise HTTPException(404, "Unknown action")
    bundle = _open(body, request)
    b = _bundle_in(bundle)
    with db.ephemeral():
        p = hosted.rehydrate(b)
        if action == "derive":
            return hosted.derived(p["id"])
        if action == "plan":
            hosted.check_limit(request, "scan")
            s = hosted.hosted_settings(use_model)
            s["plan_deadline"] = time.time() + hosted.REQUEST_BUDGET - 60
            hosted.ensure_guard(s)
            return plan.generate(p["id"], risk.latest_scan(p["id"])["id"], s)
        if action == "cbom":
            name = "".join(ch if ch.isalnum() else "-" for ch in p["name"]).strip("-").lower() or "project"
            return JSONResponse(cbom.cyclonedx(p, site=b.site, repo=b.repo),
                                headers={"Content-Disposition": f'attachment; filename="{name}.cbom.cdx.json"'})
        if kind not in ("board", "engineering"):
            raise HTTPException(400, "Choose kind=board or kind=engineering.")
        data = (reports.board_report(p, site=b.site, repo=b.repo) if kind == "board"
                else reports.engineering_report(p, site=b.site, repo=b.repo))
    return Response(data, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="jade-{kind}-report.pdf"'})


# ------------------------------------------------------------------ SBOM and CBOM import

def import_bundle(name: str, cands: list[Candidate], files: dict[str, list[str]], meta: dict) -> dict:
    """Rule-engine findings, risk systems and plan for candidates that did not come from a file walk."""
    from .scanner import system_for
    tmp = Path(tempfile.mkdtemp(prefix="jade-import-"))
    try:
        for rel, lines in files.items():
            p = tmp / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("\n".join(lines) + "\n")
        settings = hosted.hosted_settings(False)
        with db.ephemeral():
            pid = db.new_id("prj")
            with db.tx() as c:
                c.execute("INSERT INTO projects(id, name, source_type, source_path, created_at) VALUES(?,?,?,?,?)",
                          (pid, name[:120], "folder", str(tmp), db.now()))
            project = db.row(db.conn().execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone())
            sid = db.new_id("scan")
            with db.tx() as c:
                c.execute("INSERT INTO scans(id, project_id, status, phase, started_at, model_name, model_used, files_found, files_scanned, "
                          "candidates, reviewed, findings, finished_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (sid, pid, "completed", "planning", db.now(), None, 0, meta.get("files") or len(files),
                           meta.get("files") or len(files), len(cands), len(cands), len(cands), db.now()))
                for cand in cands:
                    f = cand.to_finding()
                    c.execute("INSERT OR REPLACE INTO findings(id, scan_id, project_id, fingerprint, data, status, status_reason, system, "
                              "rule_id, title, source, snippet, extra, model_note) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (cand.id, sid, pid, cand.fingerprint, json.dumps(f), "open", None, system_for(cand.file), cand.rule_id,
                               cand.title, "rules", cand.snippet, json.dumps(cand.extra), "Imported: rule engine assessment of the bill of materials."))
            risk.ensure_systems(pid, sid)
            plan.generate(pid, sid, settings)
            with db.tx() as c:
                c.execute("UPDATE scans SET phase='done' WHERE id=?", (sid,))
            b = hosted.export_bundle(project, sid, tmp)
            b["project"]["source_type"] = meta.get("kind", "import")
            b["import"] = meta
            return b
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


async def _read_upload(request: Request, file: UploadFile | None) -> tuple[str, str]:
    if file is not None:
        raw = await file.read(sbom.MAX_BYTES + 1)
        name = (file.filename or "upload").rsplit("/", 1)[-1][:120]
    else:
        raw = await request.body()
        name = "upload.json"
    if len(raw) > sbom.MAX_BYTES:
        raise HTTPException(413, f"The file is larger than {sbom.MAX_BYTES // (1024 * 1024)} MB.")
    if not raw.strip():
        raise HTTPException(400, "The file is empty.")
    return raw.decode("utf-8", "replace"), name


def _run_import(text: str, filename: str, kind: str, label: str | None) -> dict:
    try:
        doc = sbom.parse(text)
    except sbom.ImportError_ as e:
        raise HTTPException(e.status, str(e))
    except (ValueError, KeyError, TypeError) as e:
        raise HTTPException(400, f"The file could not be read ({type(e).__name__}).")
    if kind == "cbom" and not doc["is_cbom"]:
        raise HTTPException(422, "This CycloneDX file has no cryptographic assets. Use /api/hosted/sbom-import for a plain SBOM.")
    t = time.time()
    cands, files, stats = sbom.build_candidates(doc, filename)
    if not cands:
        raise HTTPException(422, "Jade found no cryptographic libraries or assets it can assess in this file "
                                 f"({stats['components']} components read).")
    name = (label or doc.get("name") or filename.rsplit(".", 1)[0] or "Imported bill of materials").strip()[:100]
    meta = {"kind": "cbom" if kind == "cbom" else "sbom", "format": doc["format"], "detected": doc["detected"], "filename": filename,
            "components": stats["components"], "crypto_libraries": stats["crypto_libraries"], "crypto_assets": stats["crypto_assets"],
            "unmapped_assets": stats["unmapped_assets"], "skipped": stats["skipped"], "truncated": bool(stats.get("truncated")),
            "from_jade_cli": doc.get("jade_cbom", False), "files": len({c.file for c in cands})}
    bundle = import_bundle(f"{name} ({'CBOM' if kind == 'cbom' else 'SBOM'} import)", cands, files, meta)
    ev = hosted.result_event(bundle)
    ev["elapsed"] = round(time.time() - t, 2)
    return ev


@router.post("/api/hosted/sbom-import")
async def sbom_import(request: Request, file: UploadFile | None = File(None), name: str = Form("")):
    """Upload CycloneDX (JSON or XML) or SPDX (JSON or tag-value) as multipart `file`, or post the document as the body."""
    hosted.check_limit(request, "scan")
    text, filename = await _read_upload(request, file)
    return await run_in_threadpool(_run_import, text, filename, "sbom", name or None)


@router.post("/api/hosted/cbom-import")
async def cbom_import(request: Request, file: UploadFile | None = File(None), name: str = Form("")):
    """CycloneDX CBOM (for example from jade-cli) as multipart `file` or as the JSON body. No source code is uploaded."""
    hosted.check_limit(request, "scan")
    text, filename = await _read_upload(request, file)
    return await run_in_threadpool(_run_import, text, filename if file is not None else "jade-cli.cbom.json", "cbom", name or None)


# ------------------------------------------------------------------ jade-cli download

@router.get("/api/hosted/cli/{fname}")
def cli_download(fname: str):
    allowed = {"jade-cli.pyz", "README.md"}
    allowed |= {p.name for p in STATIC.glob("jade_cli-*.whl")}
    if fname not in allowed or not (STATIC / fname).is_file():
        raise HTTPException(404, "Not found")
    media = "text/markdown" if fname.endswith(".md") else "application/octet-stream"
    return FileResponse(STATIC / fname, media_type=media, filename=fname)
