"""Jade v1 model pass for the BETA console (Fahrenheit Research).

The console's rule engine stays the ground truth (grade, findings, plan, CBOM, reports). After the rule scan, this module sends the
relevant material to the real Jade v1 model through the private beta gateway (JADE_API_BASE + JADE_API_KEY, server side only) and
puts Jade's own output beside the rules in bundle["jade"]: detection with the grounding check (ground_findings), certificate
inventory, a CycloneDX 1.6 CBOM written by Jade (validated), explanations for the top three risks, an HNDL ranking and a patch.
No third-party model is ever called. When the gateway is not reachable the scan carries on with rule results and a clear notice.
"""
from __future__ import annotations

import re
import time
from collections import defaultdict
from pathlib import Path

from . import beta as jb
from .rules import certs as rcerts
from .rules import classify, scan_file
from .rules.base import Candidate

OFFLINE_NOTE = ("Jade's model is offline right now, so these results come from the rule checks only. "
                "The grade, findings and reports are complete; Jade's own analysis is added when the model is online.")


def configured() -> bool:
    return bool(jb.api_base() and jb.api_key())


def status() -> dict:
    st = jb.model_status()
    return {"configured": configured(), "online": bool(st.get("online")), "name": "Jade v1"}


def _emitter(q_put):
    """Turn the Jade calls' events into console progress lines."""
    def emit(ev: dict):
        t = ev.get("type")
        if t == "model":
            label = jb.TASK_LABEL.get(ev.get("task"), ev.get("task"))
            if ev.get("state") == "done":
                q_put({"type": "progress", "log": f"Jade: {label} done in {ev.get('seconds')} s ({ev.get('tokens') or 0} tokens)"})
            elif ev.get("state") == "queued":
                q_put({"type": "progress", "log": f"Jade: {label} started"})
        elif t == "notice":
            q_put({"type": "progress", "log": ev.get("text", "")})
        elif t == "progress":
            q_put({"type": "progress", "log": "Jade: " + ev.get("text", "")})
    return emit


def _finish(model: dict, cands: list[Candidate], started: float) -> dict:
    rules = [jb.finding_row(c) for c in jb.sort_cands(cands)]
    rows = jb.agreement(rules, model.get("findings", []) if model.get("online") else [])
    out = dict(model)
    out["name"] = "Jade v1"
    out["seconds"] = round(time.time() - started, 1)
    out["counts"] = {"rule_findings": len(cands), "jade_findings": len(model.get("findings", []) or []),
                     "both": sum(1 for r in rows if r["source"] == "both"), "jade_only": sum(1 for r in rows if r["source"] == "jade"),
                     "rules_only": sum(1 for r in rows if r["source"] == "rules"),
                     "ungrounded_dropped": model.get("ungrounded_dropped", 0)}
    out["agreement"] = [r for r in rows if r["source"] in ("both", "jade")][:1500]
    if not model.get("online"):
        out["notice"] = OFFLINE_NOTE
    expl = model.get("explanations") or {}
    out["explained"] = [{"id": c.id, "title": c.title, "file": c.file, "line": c.line_start, "severity": c.severity,
                         "algorithm": c.algorithm, "text": expl[c.id]} for c in jb.top_distinct(cands) if c.id in expl]
    return out


def for_tree(root: Path, q_put, deadline: float | None = None) -> dict:
    """Jade pass over an unpacked repository, archive or sample (same material selection as the one-page beta)."""
    started = time.time()
    emit = _emitter(q_put)
    if not configured():
        return _finish({"online": False, "calls": []}, [], started)
    walked = []
    for p in sorted(root.rglob("*")):
        if any(part in (".git",) for part in p.parts):
            continue
        if p.is_file() and not p.is_symlink():
            rel = p.relative_to(root).as_posix()
            wf = classify(rel, p)
            if wf:
                walked.append(wf)
    cands: list[Candidate] = []
    for wf in walked[:30000]:
        try:
            cands.extend(scan_file(wf))
        except Exception:
            continue
    by_file = defaultdict(list)
    for c in cands:
        by_file[c.file].append(c)
    order = sorted(by_file, key=lambda f: (min(jb.SEV_RANK.get(c.severity, 5) for c in by_file[f]), -len(by_file[f])))
    kinds = {wf.rel: wf for wf in walked}
    code_files, config_files, cert_dumps = [], [], []
    patch_target = None
    for rel in order:
        wf = kinds.get(rel)
        if not wf or rcerts.is_private_key_path(rel):
            continue
        if wf.kind == "certificate":
            try:
                data = wf.abs.read_bytes()
            except OSError:
                continue
            dumps = [jb.cert_dump(c) for c in jb.load_certs(data)]
            if dumps:
                cert_dumps.append({"path": rel + ".txt", "content": "".join(dumps)})
            continue
        try:
            text = wf.abs.read_text("utf-8", "replace")
        except OSError:
            continue
        text, _ = jb.strip_private(text)
        if not text.strip():
            continue
        f = {"path": rel, "content": text}
        target = code_files if wf.kind == "code" else config_files
        if len(text) > jb.MODEL_CHAR_BUDGET // 2:
            target.extend(jb.excerpts(rel, text, [c.line_start for c in by_file[rel]]))
        else:
            target.append(f)
        if patch_target is None and wf.kind in ("code", "config") and len(text) < 6000 and any(
                c.quantum_vulnerable or c.severity in ("critical", "high") for c in by_file[rel]):
            patch_target = f
    model = jb.model_phase(emit, "repo", cands, code_files, config_files, cert_dumps, "internal only", patch_target)
    model["files_read"] = len(jb.pack_files(code_files)) + len(jb.pack_files(config_files)) + len(jb.pack_files(cert_dumps))
    return _finish(model, cands, started)


def for_site(site: dict, q_put) -> dict:
    """Jade pass over a website's measured TLS, chain and header facts."""
    from . import sitescan
    started = time.time()
    emit = _emitter(q_put)
    if not configured():
        return _finish({"online": False, "calls": []}, [], started)
    domain = site["domain"]
    files = sitescan.evidence_files(site)
    cands = sitescan.candidates(site, files)
    ev = [{"path": p, "content": "\n".join(lines) + "\n"} for p, lines in files.items() if not p.endswith("ct-certificates.txt")]
    model = jb.model_phase(emit, "website", cands, [], ev, [], "internet-facing", None,
                           system_name=lambda c: f"{domain} {('TLS key exchange' if 'tls-handshake' in c.file else 'certificates' if 'cert' in c.file else 'web server')}")
    return _finish(model, cands, started)


def free_part(j: dict | None, top_ids: list[str]) -> dict:
    """What the free view shows of Jade's work: status, counts, timings and the explanations for the three top findings."""
    if not j:
        return {"online": False, "notice": OFFLINE_NOTE}
    return {"online": bool(j.get("online")), "name": "Jade v1", "notice": j.get("notice"), "counts": j.get("counts"),
            "seconds": j.get("seconds"),
            "calls": [{k: c.get(k) for k in ("label", "ok", "seconds", "tokens")} for c in (j.get("calls") or [])],
            "explained": j.get("explained") or [],
            "cbom_valid": bool((j.get("cbom") or {}).get("valid")), "hndl_systems": len(((j.get("hndl") or {}).get("ranking")) or []),
            "patch": bool((j.get("patch") or {}).get("found"))}
