"""Risk scoring.

Per system Jade scores four things (0 to 100):
- HNDL exposure: how much quantum-vulnerable key exchange or encryption protects data in that system;
- data lifetime: how long the data must stay confidential (years, user-editable per system);
- internet exposure: internal, partner-facing or internet-facing (user-editable per system);
- effort to change: how much work the migration looks like (findings, algorithms, native code, PKI).

It also applies Mosca's inequality: if data lifetime plus migration time exceeds the
expected years until a cryptographically relevant quantum computer, the system is at risk now.
"""
from __future__ import annotations

import json
import math
import re

from . import db

OPEN = ("open", "needs_review")
SEV_WEIGHT = {"critical": 100, "high": 75, "medium": 45, "low": 20, "info": 0}
PENALTY = {"critical": 3.0, "high": 1.5, "medium": 0.5, "low": 0.1, "info": 0.0}
EXPOSURE = {"internal": 25, "partner": 60, "internet": 100}


def latest_scan(project_id: str) -> dict | None:
    r = db.conn().execute("SELECT * FROM scans WHERE project_id=? AND status='completed' ORDER BY finished_at DESC LIMIT 1",
                          (project_id,)).fetchone()
    return db.row(r)


def findings(project_id: str, scan_id: str | None = None, include_rejected: bool = False) -> list[dict]:
    if scan_id is None:
        s = latest_scan(project_id)
        if not s:
            return []
        scan_id = s["id"]
    q = "SELECT * FROM findings WHERE project_id=? AND scan_id=?"
    if not include_rejected:
        q += " AND status != 'rejected'"
    rows = [db.row(r) for r in db.conn().execute(q, (project_id, scan_id))]
    return rows


def default_exposure(name: str) -> int:
    n = name.lower()
    if re.search(r"gateway|web|edge|nginx|ingress|haproxy|apache|api|frontend|lb|terraform|k8s", n):
        return EXPOSURE["internet"]
    if re.search(r"vpn|ssh|ipsec|wireguard|partner|bank|reporting", n):
        return EXPOSURE["partner"]
    return EXPOSURE["internal"]


def default_lifetime(name: str) -> float:
    n = name.lower()
    if re.search(r"billing|payment|ledger|report|finance|health|record|archive|backup|native|hsm", n):
        return 10.0
    if re.search(r"auth|session|token|web", n):
        return 3.0
    return 5.0


def ensure_systems(project_id: str, scan_id: str) -> None:
    names = {r["system"] for r in db.conn().execute("SELECT DISTINCT system FROM findings WHERE scan_id=?", (scan_id,))}
    with db.tx() as c:
        for n in names:
            c.execute("INSERT OR IGNORE INTO systems(project_id, name, data_lifetime_years, internet_exposure) VALUES(?,?,?,?)",
                      (project_id, n, default_lifetime(n), default_exposure(n)))


def systems(project_id: str) -> dict[str, dict]:
    return {r["name"]: dict(r) for r in db.conn().execute("SELECT * FROM systems WHERE project_id=?", (project_id,))}


def update_system(project_id: str, name: str, lifetime: float | None, exposure: int | None) -> None:
    with db.tx() as c:
        if lifetime is not None:
            c.execute("UPDATE systems SET data_lifetime_years=?, edited=1 WHERE project_id=? AND name=?", (lifetime, project_id, name))
        if exposure is not None:
            c.execute("UPDATE systems SET internet_exposure=?, edited=1 WHERE project_id=? AND name=?", (exposure, project_id, name))


def readiness(items: list[dict]) -> dict:
    open_items = [f for f in items if f["status"] in OPEN]
    penalty = sum(PENALTY.get(f["data"]["severity"], 0) for f in open_items)
    pq_credit = sum(1 for f in items if f["data"]["severity"] == "info" and not f["data"]["quantum_vulnerable"]
                    and f["data"]["usage"] in ("key_exchange", "signature"))
    penalty = max(0.0, penalty - 0.5 * pq_credit)
    score = round(100 / (1 + penalty / 25))
    grade = "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 55 else "D" if score >= 40 else "E" if score >= 25 else "F"
    counts = {s: sum(1 for f in open_items if f["data"]["severity"] == s) for s in SEV_WEIGHT}
    return {"score": score, "grade": grade, "open": len(open_items), "by_severity": counts,
            "quantum_vulnerable": sum(1 for f in open_items if f["data"]["quantum_vulnerable"]),
            "post_quantum_assets": pq_credit}


def compute(project_id: str) -> dict:
    settings = db.get_settings()
    crqc = float(settings.get("years_to_crqc", 10))
    items = findings(project_id)
    sysmeta = systems(project_id)
    by_sys: dict[str, list[dict]] = {}
    for f in items:
        by_sys.setdefault(f["system"], []).append(f)

    out_systems = []
    for name, fs in by_sys.items():
        meta = sysmeta.get(name) or {"data_lifetime_years": default_lifetime(name), "internet_exposure": default_exposure(name), "edited": 0}
        open_fs = [f for f in fs if f["status"] in OPEN]
        hndl_vals = [f["data"]["hndl_risk"] for f in open_fs if f["data"]["quantum_vulnerable"]
                     and f["data"]["usage"] in ("key_exchange", "encryption")]
        hndl = max(hndl_vals) if hndl_vals else (max([f["data"]["hndl_risk"] for f in open_fs], default=0) // 2)
        lifetime = float(meta["data_lifetime_years"])
        lifetime_score = min(100, round(lifetime / 15 * 100))
        exposure = int(meta["internet_exposure"])
        algos = {f["data"]["algorithm"] for f in open_fs}
        native = any(f["data"]["language"] in ("c", "cpp") for f in open_fs)
        pki = any(f["data"]["category"] == "certificate" for f in open_fs)
        effort = min(100, 10 + 4 * len(open_fs) + 6 * len(algos) + (20 if native else 0) + (15 if pki else 0)) if open_fs else 0
        migration_years = round(1 + effort / 25, 1) if open_fs else 0
        overall = round(0.4 * hndl + 0.25 * lifetime_score + 0.2 * exposure + 0.15 * effort) if open_fs else 0
        out_systems.append({
            "name": name, "hndl": hndl, "lifetime_years": lifetime, "lifetime_score": lifetime_score,
            "exposure": exposure, "effort": effort, "migration_years": migration_years, "overall": overall,
            "mosca_at_risk": bool(open_fs) and hndl >= 50 and lifetime + migration_years > crqc,
            "open_findings": len(open_fs), "quantum_vulnerable": sum(1 for f in open_fs if f["data"]["quantum_vulnerable"]),
            "edited": bool(meta.get("edited")),
        })
    out_systems.sort(key=lambda s: -s["overall"])
    sys_index = {s["name"]: s for s in out_systems}

    ranked = []
    for f in items:
        if f["status"] not in OPEN:
            continue
        d = f["data"]
        s = sys_index.get(f["system"], {"exposure": 25, "lifetime_score": 33})
        score = round(0.45 * d["hndl_risk"] + 0.25 * SEV_WEIGHT[d["severity"]] + 0.15 * s["exposure"] + 0.15 * s["lifetime_score"])
        ranked.append({"id": d["id"], "title": f["title"], "file": d["file"], "line": d["line_start"], "system": f["system"],
                       "algorithm": d["algorithm"], "severity": d["severity"], "usage": d["usage"], "hndl_risk": d["hndl_risk"],
                       "quantum_vulnerable": d["quantum_vulnerable"], "score": score, "status": f["status"]})
    ranked.sort(key=lambda r: (-r["score"], r["file"], r["line"]))
    return {"years_to_crqc": crqc, "systems": out_systems, "ranked": ranked, "readiness": readiness(items)}
