"""Scan orchestration: pre-pass, model pass, aggregation. Runs in a background thread."""
from __future__ import annotations

import json
import subprocess
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path, PurePosixPath

from . import db, model, plan, risk
from .rules import run_prepass
from .rules.base import Candidate

_running: dict[str, threading.Thread] = {}
_cancel: set[str] = set()
progress_hooks: dict[str, object] = {}  # scan_id -> callable(fields: dict), used by hosted mode to stream progress

SYSTEM_CONTAINERS = {"services", "apps", "packages", "infra", "src", "cmd", "libs", "modules", "deploy", "charts", "terraform"}


def system_for(path: str) -> str:
    parts = PurePosixPath(path).parts
    if len(parts) <= 1:
        return "(root)"
    if parts[0].startswith("@"):  # extra roots: @config/..., @certs/...
        return parts[0]
    if parts[0] in SYSTEM_CONTAINERS and len(parts) > 2:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


def _update(scan_id: str, **fields):
    if not fields:
        return
    cols = ", ".join(f"{k}=?" for k in fields)
    with db.tx() as c:
        c.execute(f"UPDATE scans SET {cols} WHERE id=?", (*fields.values(), scan_id))
    hook = progress_hooks.get(scan_id)
    if hook:
        hook(dict(fields))


def _log(scan_id: str, msg: str):
    with db.tx() as c:
        r = c.execute("SELECT log FROM scans WHERE id=?", (scan_id,)).fetchone()
        log = json.loads(r["log"]) if r else []
        log.append({"t": time.time(), "msg": msg})
        c.execute("UPDATE scans SET log=? WHERE id=?", (json.dumps(log[-200:]), scan_id))
    hook = progress_hooks.get(scan_id)
    if hook:
        hook({"log": msg})


def git_info(path: Path) -> tuple[str | None, str | None]:
    try:
        b = subprocess.run(["git", "-C", str(path), "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True, timeout=10)
        h = subprocess.run(["git", "-C", str(path), "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=10)
        if b.returncode == 0:
            return b.stdout.strip(), h.stdout.strip()
    except Exception:
        pass
    return None, None


def roots_for(project: dict) -> list[tuple[Path, str]]:
    roots = [(Path(project["source_path"]), "")]
    for p in project.get("config_paths") or []:
        roots.append((Path(p), f"@config/{Path(p).name}/"))
    for p in project.get("cert_paths") or []:
        roots.append((Path(p), f"@certs/{Path(p).name}/"))
    return roots


def resolve_file(project: dict, rel: str) -> Path | None:
    """Map a finding path back to a file on disk, refusing anything outside the project roots."""
    for root, prefix in roots_for(project):
        if prefix and not rel.startswith(prefix):
            continue
        if not prefix and rel.startswith("@"):
            continue
        candidate = (root / rel[len(prefix):]).resolve()
        try:
            candidate.relative_to(root.resolve())
        except ValueError:
            continue
        if candidate.is_file():
            return candidate
    return None


def start(project: dict) -> str:
    settings = db.get_settings()
    scan_id = db.new_id("scan")
    with db.tx() as c:
        c.execute("INSERT INTO scans(id, project_id, status, phase, started_at, model_name, model_used) VALUES(?,?,?,?,?,?,?)",
                  (scan_id, project["id"], "running", "walking", db.now(), settings["model_name"], int(bool(settings["model_enabled"]))))
    t = threading.Thread(target=_run, args=(scan_id, project, settings), daemon=True, name=f"scan-{scan_id}")
    _running[scan_id] = t
    t.start()
    return scan_id


def cancel(scan_id: str):
    _cancel.add(scan_id)


def _run(scan_id: str, project: dict, settings: dict):
    try:
        _execute(scan_id, project, settings)
    except Exception as e:
        _update(scan_id, status="failed", phase="failed", error=str(e)[:500], finished_at=db.now())
        _log(scan_id, "Scan failed: " + traceback.format_exc()[-800:])
    finally:
        _running.pop(scan_id, None)
        _cancel.discard(scan_id)


RULE_REVIEWED_NOTE = ("Rule-reviewed: the model reviewed this scan's highest-severity and most distinct findings first, within the "
                      "scan's time budget; this one carries the rule engine's assessment.")


def prioritise(cands: list[Candidate]) -> list[Candidate]:
    """Order for the model pass: the first occurrence of each distinct (rule, algorithm, key size) by severity, then the
    second occurrences by severity, and so on. Small scans review everything, so the order only matters when time or the
    review cap runs out."""
    from .rules import catalogue
    seen: dict[tuple, int] = {}
    keyed = []
    for i, c in enumerate(cands):
        k = (c.rule_id, c.algorithm, c.key_size)
        n = seen.get(k, 0)
        seen[k] = n + 1
        keyed.append(((n, -catalogue.severity_rank(c.severity), -c.hndl_risk, i), c))
    keyed.sort(key=lambda kv: kv[0])
    return [c for _, c in keyed]


def _execute(scan_id: str, project: dict, settings: dict):
    if project["source_type"] == "git":
        branch, commit = git_info(Path(project["source_path"]))
        if branch:
            with db.tx() as c:
                c.execute("UPDATE projects SET git_branch=?, git_commit=? WHERE id=?", (branch, commit, project["id"]))
            _log(scan_id, f"Git repository on {branch} at {commit}")

    _log(scan_id, "Walking files")
    counters = {"found": 0, "scanned": 0, "cands": 0, "last": 0.0}

    def on_found(n):
        counters["found"] = n
        if time.time() - counters["last"] > 0.3:
            counters["last"] = time.time()
            _update(scan_id, files_found=n)

    def on_scanned(i, nc):
        counters["scanned"], counters["cands"] = i, nc
        if time.time() - counters["last"] > 0.3:
            counters["last"] = time.time()
            _update(scan_id, phase="prepass", files_scanned=i, candidates=nc)

    res = run_prepass(roots_for(project), on_found, on_scanned)
    _update(scan_id, phase="prepass", files_found=len(res.files), files_scanned=len(res.files), candidates=len(res.candidates))
    _log(scan_id, f"Pre-pass found {len(res.candidates)} candidates in {len(res.files)} files")
    for e in res.errors[:20]:
        _log(scan_id, "Skipped " + e)

    # Model pass
    texts: dict[str, str | None] = {}

    def file_text(c: Candidate) -> str | None:
        if c.category == "certificate":
            return None
        if c.file not in texts:
            p = resolve_file(project, c.file)
            texts[c.file] = p.read_text(errors="replace") if p else None
        return texts[c.file]

    results: list[tuple[Candidate, dict]] = []
    stats = {"calls": 0, "reviewed": 0, "needs_review": 0, "rejected": 0, "findings": 0}
    use_model = bool(settings.get("model_enabled"))
    client = None
    if use_model:
        client = model.ModelClient(settings)
        ping = client.ping()
        if not ping.get("ok"):
            _log(scan_id, f"Model endpoint not reachable at {settings['model_endpoint']} ({ping.get('error', ping.get('status'))}). "
                          "Continuing with the rule engine's assessment only.")
            client.close()
            client = None
            use_model = False
            settings = {**settings, "model_enabled": False}
            _update(scan_id, model_used=0)
        else:
            _log(scan_id, f"Model pass with {settings['model_name']} at {settings['model_endpoint']}")
    _update(scan_id, phase="model" if use_model else "aggregating")

    deadline = settings.get("model_deadline")  # hosted mode: stop asking the model when the request clock runs low
    review_cap = settings.get("model_review_cap")  # large scans: the model reviews the most important findings first
    queue_order = prioritise(res.candidates)
    to_model = {c.id for c in (queue_order[:int(review_cap)] if review_cap else queue_order)}
    if use_model and len(to_model) < len(res.candidates):
        _log(scan_id, f"Model review covers the {len(to_model)} highest-severity and most distinct of {len(res.candidates)} findings; "
                      "the rest carry the rule engine's assessment, labelled as rule-reviewed")

    def work(c: Candidate):
        if scan_id in _cancel:
            raise RuntimeError("cancelled")
        if not use_model:
            return c, model.rules_only(c)
        if c.id not in to_model or (deadline and time.time() > deadline):
            out = model.rules_only(c)
            out["note"] = RULE_REVIEWED_NOTE
            c.extra["review"] = "rules"
            return c, out
        text = file_text(c)
        out = model.review(client, c, text.splitlines() if text else [], text)
        c.extra["review"] = "model" if out["source"] == "model" else "rules"
        return c, out

    lock = threading.Lock()
    with ThreadPoolExecutor(max_workers=max(1, int(settings.get("model_concurrency", 3)))) as ex:
        futures = [ex.submit(work, c) for c in queue_order]
        for fut in as_completed(futures):
            try:
                c, out = fut.result()
            except RuntimeError:
                continue
            with lock:
                results.append((c, out))
                stats["calls"] += out["calls"]
                stats["reviewed"] += 1
                if out["status"] == "needs_review":
                    stats["needs_review"] += 1
                if out["status"] == "rejected":
                    stats["rejected"] += 1
                else:
                    stats["findings"] += 1
                _update(scan_id, reviewed=stats["reviewed"], model_calls=stats["calls"], needs_review=stats["needs_review"],
                        rejected=stats["rejected"], findings=stats["findings"])
    if client:
        client.close()
    if scan_id in _cancel:
        _update(scan_id, status="cancelled", phase="cancelled", finished_at=db.now())
        return

    # Aggregate
    _update(scan_id, phase="aggregating")
    prev = db.conn().execute(
        "SELECT fingerprint, status, status_reason FROM findings WHERE project_id=? AND scan_id=("
        "SELECT id FROM scans WHERE project_id=? AND status='completed' ORDER BY finished_at DESC LIMIT 1)",
        (project["id"], project["id"])).fetchall()
    carried = {r["fingerprint"]: (r["status"], r["status_reason"]) for r in prev if r["status"] in ("dismissed", "false_positive", "accepted")}
    order = {c.id: i for i, c in enumerate(res.candidates)}
    results.sort(key=lambda r: order.get(r[0].id, 0))
    with db.tx() as conn:
        for c, out in results:
            status, reason = out["status"], out["note"]
            if c.fingerprint in carried and status != "rejected":
                status, reason = carried[c.fingerprint]
            conn.execute(
                "INSERT OR REPLACE INTO findings(id, scan_id, project_id, fingerprint, data, status, status_reason, system, rule_id, title, "
                "source, snippet, extra, model_note) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (c.id, scan_id, project["id"], c.fingerprint, json.dumps(out["finding"]), status, reason if status != out["status"] else None,
                 system_for(c.file), c.rule_id, c.title, out["source"], c.snippet, json.dumps(c.extra), out["note"]))
    risk.ensure_systems(project["id"], scan_id)
    _update(scan_id, status="completed", phase="planning", finished_at=db.now())
    _log(scan_id, f"Scan complete: {stats['findings']} findings, {stats['needs_review']} need review, {stats['rejected']} rejected by the model")
    try:
        plan.generate(project["id"], scan_id, settings)
        _log(scan_id, "Migration plan generated")
    except Exception as e:
        _log(scan_id, f"Plan generation failed: {e}")
    _update(scan_id, phase="done")
