"""Free and full report entitlement.

Every scan result has two views:

- the free view: grade, score, verdict, scope and the top three findings. It is sent in clear to the browser;
- the full view: every finding, the inventory and CBOM, the library path, the migration plan, sources and PDFs.

Nothing is stored on the server. Instead the full bundle is *sealed*: compressed and encrypted with AES-256-GCM under a
server-only key, bound to the scan id. The browser keeps the sealed blob (it cannot read it) and sends it back with an
unlock token when the user is entitled to the full view; the server opens it and returns or uses the full bundle.

Unlock tokens are HMAC-SHA-256 signatures over (scan id, expiry) with JADE_UNLOCK_SECRET. A paid Stripe checkout
mints one (see payments.py), and JADE_TEAM_UNLOCK_PIN mints one by hand for a demonstration or a customer we have
invoiced directly. That PIN is deliberately *not* the console's access PIN: everyone who can reach the console knows
that one, so reusing it would mean anyone who can run a scan could unlock its report for nothing.

Modes:
- enforced (JADE_UNLOCK_SECRET is set): the server sends only the free view and the sealed blob until a valid token
  for that scan id is presented;
- dev (JADE_UNLOCK_SECRET is unset *and* this is not the hosted deployment): the access PIN cookie, which every
  hosted route already requires, unlocks everything, so running Jade on your own machine keeps working and the
  result event still carries the full bundle.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
import zlib

from . import db

SEAL_PREFIX = "js1"
TOKEN_PREFIX = "ju1"
TOKEN_DAYS = int(os.environ.get("JADE_UNLOCK_DAYS", "365"))
MAX_SEALED_CHARS = 4_300_000  # stays inside Vercel's 4.5 MB request body
LOCKED_SECTIONS = ["findings", "inventory", "cbom", "libraries", "certificates", "plan", "timelines_by_phase", "sources",
                   "reports", "risk_systems"]
_SCAN_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

VERDICTS = {
    "A": "Well prepared. Keep the configuration current and track the remaining items in the full report.",
    "B": "Good footing with some quantum-vulnerable cryptography still to plan for.",
    "C": "Moderate exposure. Several quantum-vulnerable or weak uses need a migration plan.",
    "D": "Significant exposure. Prioritise key exchange and long-lived data first.",
    "E": "High exposure. Weak and quantum-vulnerable cryptography is widespread.",
    "F": "Critical exposure. Fix the urgent items before planning the post-quantum migration.",
}


class EntitlementError(Exception):
    def __init__(self, msg: str, status: int = 402):
        super().__init__(msg)
        self.status = status


def enforced() -> bool:
    """Whether the full report is withheld until it is paid for.

    Every entitlement check in the codebase keys off this one call, so a missing JADE_UNLOCK_SECRET
    would otherwise turn the whole paywall off at once, silently, and give the full report away. The
    hosted deployment therefore enforces regardless: without the secret the sealing key is derived
    from the session secret instead, which still seals and still signs, so nothing leaks. Someone
    running Jade on their own machine gets no paywall, which is the point of the offline product.
    """
    return db.HOSTED or bool(os.environ.get("JADE_UNLOCK_SECRET"))


def signing_key_is_trustworthy() -> bool:
    """Whether there is a real unlock secret, as opposed to the dev fallback.

    The fallback key is derived from the session secret and the console access PIN. On your own
    machine that is fine, because there is no paywall to defeat. In the hosted deployment it would
    mean anyone who knows the access PIN, which is everyone who uses the console, could derive the
    signing key from the source and forge a paid entitlement. So hosted mode will not sign or accept
    a token without a real secret: the report stays locked for everyone, including us, which is the
    right way round.
    """
    return bool(os.environ.get("JADE_UNLOCK_SECRET"))


def team_unlock_pin() -> str | None:
    """The courtesy-unlock PIN, a different secret from hosted.access_pin(). Unset means no courtesy unlock."""
    return os.environ.get("JADE_TEAM_UNLOCK_PIN") or None


def mode() -> str:
    return "enforced" if enforced() else "dev"


def _root_secret() -> bytes:
    s = os.environ.get("JADE_UNLOCK_SECRET")
    if s:
        return hashlib.sha256(("jade-unlock|" + s).encode()).digest()
    # dev mode: derive from the session secret and PIN so sealed blobs still cannot be read by the browser
    base = (os.environ.get("JADE_SESSION_SECRET") or "") + "|" + (os.environ.get("JADE_ACCESS_PIN") or "") + "|jade-dev-seal"
    return hashlib.sha256(base.encode()).digest()


def _key(purpose: str) -> bytes:
    return hmac.new(_root_secret(), purpose.encode(), hashlib.sha256).digest()


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def valid_scan_id(scan_id: str) -> bool:
    return bool(scan_id and _SCAN_ID.match(scan_id))


# ------------------------------------------------------------------ sealing

def seal(bundle: dict) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    scan_id = str((bundle.get("scan") or {}).get("id") or "")
    if not valid_scan_id(scan_id):
        raise EntitlementError("The result has no scan id.", 500)
    raw = zlib.compress(json.dumps({"sealed_at": time.time(), "bundle": bundle}, separators=(",", ":")).encode(), 6)
    nonce = os.urandom(12)
    ct = AESGCM(_key("seal-v1")).encrypt(nonce, raw, f"{SEAL_PREFIX}|{scan_id}".encode())
    return f"{SEAL_PREFIX}.{scan_id}.{_b64e(nonce + ct)}"


def sealed_scan_id(sealed: str) -> str:
    parts = (sealed or "").split(".", 2)
    if len(parts) != 3 or parts[0] != SEAL_PREFIX or not valid_scan_id(parts[1]):
        raise EntitlementError("That sealed result is not valid.", 400)
    return parts[1]


def unseal(sealed: str) -> dict:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if not sealed or len(sealed) > MAX_SEALED_CHARS:
        raise EntitlementError("That sealed result is missing or too large.", 400)
    scan_id = sealed_scan_id(sealed)
    try:
        blob = _b64d(sealed.split(".", 2)[2])
        raw = AESGCM(_key("seal-v1")).decrypt(blob[:12], blob[12:], f"{SEAL_PREFIX}|{scan_id}".encode())
        data = json.loads(zlib.decompress(raw, bufsize=1 << 20))
    except (InvalidTag, ValueError, zlib.error):
        raise EntitlementError("That sealed result could not be opened. It may come from another deployment or have been changed.", 400)
    return data["bundle"]


# ------------------------------------------------------------------ unlock tokens

def mint(scan_id: str, days: int | None = None) -> dict:
    if db.HOSTED and not signing_key_is_trustworthy():
        raise EntitlementError("Unlocking is not configured for this deployment.", 503)
    if not valid_scan_id(scan_id):
        raise EntitlementError("That scan id is not valid.", 400)
    exp = int(time.time() + 86400 * (days or TOKEN_DAYS))
    sig = hmac.new(_key("unlock-v1"), f"{scan_id}|{exp}".encode(), hashlib.sha256).digest()
    return {"token": f"{TOKEN_PREFIX}.{scan_id}.{exp}.{_b64e(sig)}", "scan_id": scan_id, "expires_at": exp}


def token_ok(token: str | None, scan_id: str) -> bool:
    if db.HOSTED and not signing_key_is_trustworthy():
        return False  # nothing was legitimately minted, so nothing may verify
    if not token or not valid_scan_id(scan_id):
        return False
    parts = token.strip().split(".")
    if len(parts) != 4 or parts[0] != TOKEN_PREFIX or parts[1] != scan_id or not parts[2].isdigit():
        return False
    if int(parts[2]) < time.time():
        return False
    good = hmac.new(_key("unlock-v1"), f"{scan_id}|{parts[2]}".encode(), hashlib.sha256).digest()
    try:
        return hmac.compare_digest(_b64d(parts[3]), good)
    except ValueError:
        return False


def unlocked(token: str | None, scan_id: str) -> bool:
    """Dev mode: every caller already passed the PIN gate, so everything is unlocked."""
    return (not enforced()) or token_ok(token, scan_id)


# ------------------------------------------------------------------ free view

def _kind(bundle: dict) -> str:
    if bundle.get("site"):
        return "website"
    if bundle.get("repo"):
        return "repository"
    if bundle.get("import"):
        return (bundle["import"].get("kind") or "import")
    return "archive"


def free_view(bundle: dict, readiness: dict | None = None, ranked: list[dict] | None = None) -> dict:
    """The free view. `readiness` and `ranked` come from risk.compute on the bundle; site bundles use the site grade."""
    readiness = readiness or {}
    site = bundle.get("site") or {}
    grade = site.get("grade") or readiness.get("grade")
    score = site.get("score") if site else readiness.get("score")
    scan = bundle.get("scan") or {}
    findings = [f for f in bundle.get("findings") or [] if f.get("status") != "rejected"]
    sev = {}
    for f in findings:
        s = (f.get("data") or {}).get("severity", "info")
        sev[s] = sev.get(s, 0) + 1
    top = []
    by_id = {f["id"]: f for f in findings if f.get("id")}
    for r in (ranked or [])[:3]:
        f = by_id.get(r["id"]) or {}
        d = f.get("data") or {}
        top.append({"id": r["id"], "title": r.get("title"), "severity": r.get("severity"), "algorithm": r.get("algorithm"),
                    "usage": r.get("usage"), "quantum_vulnerable": r.get("quantum_vulnerable"), "system": r.get("system"),
                    "file": r.get("file"), "line": r.get("line"), "hndl_risk": r.get("hndl_risk"),
                    "summary": (d.get("rationale") or "")[:400]})
    repo = bundle.get("repo") or {}
    scope = {
        "kind": _kind(bundle), "name": (bundle.get("project") or {}).get("name"),
        "files_scanned": scan.get("files_scanned"), "findings": len(findings), "by_severity": sev,
        "quantum_vulnerable": sum(1 for f in findings if (f.get("data") or {}).get("quantum_vulnerable")),
        "systems": len(bundle.get("systems") or []), "model_used": bool(scan.get("model_used")),
        "source_type": (bundle.get("project") or {}).get("source_type"),
    }
    if repo:
        scope["repository"] = {k: repo.get(k) for k in ("provider", "name", "url", "ref", "commit", "files", "truncated", "private")}
    if site:
        scope["website"] = {"domain": site.get("domain"),
                            "certificates_in_ct_logs": ((site.get("ct") or {}).get("total") if (site.get("ct") or {}).get("status") == "ok" else None),
                            "ct_status": (site.get("ct") or {}).get("status"), "checks": len(site.get("checks") or [])}
    if bundle.get("import"):
        scope["import"] = {k: bundle["import"].get(k) for k in ("kind", "format", "components", "crypto_assets", "crypto_libraries")}
    return {
        "view": "free", "scan_id": scan.get("id"), "grade": grade, "score": score,
        "verdict": VERDICTS.get(str(grade), "Readiness guidance only."),
        "scope": scope, "top_findings": top, "locked_sections": LOCKED_SECTIONS,
        "note": "Readiness assessment and guidance only.",
    }


def entitlement_info(scan_id: str, token: str | None = None) -> dict:
    return {"mode": mode(), "scan_id": scan_id, "unlocked": unlocked(token, scan_id),
            "unlock_endpoint": "/api/hosted/full", "locked_sections": LOCKED_SECTIONS}
