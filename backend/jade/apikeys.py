"""Self-serve Jade API keys for beta users (Fahrenheit Research, 5 Dec 2026).

Stateless, HMAC-signed keys: no database is needed. A key carries its own id, tier, issue time and expiry and is signed with
JADE_API_SIGNING_SECRET (Vercel, sensitive). publicapi.check_key() accepts these keys beside the static keys in JADE_API_KEYS.

Key format (about 90 characters, safe in an Authorization header):
    jade_beta_1.<kid>.<t>.<iat>.<exp>.<mac>     free tier   (PIN beta user)
    jade_live_1.<kid>.<t>.<iat>.<exp>.<mac>     pro tier    (Jade Pro unlocked in test mode)
  kid  16 lowercase hex characters (random), shown to users as jk_<kid>
  t    f (free) or p (pro); must agree with the prefix
  iat  issue time, Unix seconds;  exp  expiry, Unix seconds (iat + JADE_API_KEY_DAYS, default 30)
  mac  first 32 characters of base64url(HMAC-SHA256(derived key, everything before the last dot))

Revocation: a denylist of key ids. JADE_API_REVOKED (comma-separated jk_ ids, permanent, applied at deploy) plus an in-memory list
filled by the revoke and regenerate actions. Without a shared store the in-memory list is held per function instance, so a revoked
key is refused at once on the instance that revoked it and everywhere after JADE_API_REVOKED is updated; expiry bounds the rest.

Routes (inside the PIN-gated console, /api/hosted/ prefix, same-site POST only):
  GET  /api/hosted/api-keys          tier of this browser, the current key's public details (never the key), limits, base URL
  POST /api/hosted/api-keys          issue a key (regenerate: the browser's previous key is revoked first); the key is shown once
  POST /api/hosted/api-keys/revoke   revoke the browser's current key, or a pasted key ({"key": "..."}) after its signature checks
The browser's current key id is kept in an HttpOnly, Secure, SameSite=Strict cookie (jade_apikey, signed); the key itself is not.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import threading
import time

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

PREFIX = {"free": "jade_beta_", "pro": "jade_live_"}
TIER_CODE = {"free": "f", "pro": "p"}
CODE_TIER = {v: k for k, v in TIER_CODE.items()}
KEY_RE = re.compile(r"^(jade_beta_|jade_live_)1\.([0-9a-f]{16})\.([fp])\.([0-9]{9,11})\.([0-9]{9,11})\.([A-Za-z0-9_-]{32})$")
COOKIE = "jade_apikey"
CLOCK_SKEW = 300
BASE_URL = "https://jade-fr-beta.vercel.app/api/v1"

router = APIRouter()
_lock = threading.Lock()
_revoked_mem: set[str] = set()


# ------------------------------------------------------------------ configuration
def _int_env(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except ValueError:
        return default


def signing_secret() -> bytes | None:
    s = os.environ.get("JADE_API_SIGNING_SECRET") or ""
    return s.encode() if len(s) >= 32 else None


def enabled() -> bool:
    return signing_secret() is not None


def key_days() -> int:
    return _int_env("JADE_API_KEY_DAYS", 30)


def tier_limits() -> dict:
    """Per-key limits by tier. 'partner' is a static key from JADE_API_KEYS (limits as before self-serve keys)."""
    pro = {"requests_per_minute": _int_env("JADE_API_RPM", 60), "scans_per_hour": _int_env("JADE_API_SCANS_PER_HOUR", 60),
           "chats_per_hour": _int_env("JADE_API_CHATS_PER_HOUR", 600)}
    free = {"requests_per_minute": _int_env("JADE_API_FREE_RPM", 30), "scans_per_hour": _int_env("JADE_API_FREE_SCANS_PER_HOUR", 10),
            "chats_per_hour": _int_env("JADE_API_FREE_CHATS_PER_HOUR", 60)}
    return {"free": free, "pro": pro, "partner": dict(pro)}


def _derived(purpose: str) -> bytes:
    sec = signing_secret()
    if sec is None:
        raise RuntimeError("signing secret not configured")
    return hmac.new(sec, ("jade-api-keys|" + purpose).encode(), hashlib.sha256).digest()


def _mac(body: str) -> str:
    d = hmac.new(_derived("key-v1"), body.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(d).decode().rstrip("=")[:32]


def public_id(kid: str) -> str:
    return "jk_" + kid


def revoked_ids() -> set[str]:
    env = {x.strip() for x in (os.environ.get("JADE_API_REVOKED") or "").split(",") if x.strip()}
    with _lock:
        return env | _revoked_mem


def revoke_id(pid: str) -> None:
    with _lock:
        _revoked_mem.add(pid)


# ------------------------------------------------------------------ issue and validate
def issue(tier: str, now: int | None = None, days: int | None = None) -> dict:
    if tier not in PREFIX:
        raise ValueError("unknown tier")
    now = int(now if now is not None else time.time())
    exp = now + (days if days is not None else key_days()) * 86400
    kid = secrets.token_hex(8)
    body = f"{PREFIX[tier]}1.{kid}.{TIER_CODE[tier]}.{now}.{exp}"
    return {"key": f"{body}.{_mac(body)}", "id": public_id(kid), "tier": tier, "created_at": now, "expires_at": exp}


def looks_signed(key: str) -> bool:
    return key.startswith(("jade_beta_1.", "jade_live_1."))


def parse(key: str, now: float | None = None) -> tuple[dict | None, str | None]:
    """Checks a signed key. Returns (info, None) or (None, reason) with reason in invalid, expired, revoked, disabled."""
    if not enabled():
        return None, "disabled"
    m = KEY_RE.match(key or "")
    if not m:
        return None, "invalid"
    prefix, kid, t, iat, exp, mac = m.groups()
    body = key[: key.rfind(".")]
    if not hmac.compare_digest(_mac(body).encode(), mac.encode()):
        return None, "invalid"
    tier = CODE_TIER[t]
    if PREFIX[tier] != prefix:
        return None, "invalid"
    now = time.time() if now is None else now
    iat_i, exp_i = int(iat), int(exp)
    if iat_i > now + CLOCK_SKEW or exp_i <= iat_i:
        return None, "invalid"
    if exp_i <= now:
        return None, "expired"
    pid = public_id(kid)
    if pid in revoked_ids():
        return None, "revoked"
    return {"id": pid, "tier": tier, "created_at": iat_i, "expires_at": exp_i}, None


def mask(key_or_id: str) -> str:
    """Display form that never shows a usable key."""
    m = KEY_RE.match(key_or_id or "")
    if m:
        return f"{m.group(1)}1.{m.group(2)[:6]}..."
    return (key_or_id or "")[:10] + "..."


# ------------------------------------------------------------------ browser cookie (current key id only, never the key)
def _cookie_sign(pid: str, tier: str, iat: int, exp: int) -> str:
    body = f"c1|{pid}|{tier}|{iat}|{exp}"
    mac = hmac.new(_derived("cookie-v1"), body.encode(), hashlib.sha256).hexdigest()[:32]
    return f"c1.{pid}.{tier}.{iat}.{exp}.{mac}"


def cookie_key(request: Request) -> dict | None:
    if not enabled():
        return None
    v = request.cookies.get(COOKIE, "")
    m = re.fullmatch(r"c1\.(jk_[0-9a-f]{16})\.(free|pro)\.([0-9]{9,11})\.([0-9]{9,11})\.([0-9a-f]{32})", v)
    if not m:
        return None
    pid, tier, iat, exp, _ = m.groups()
    if not hmac.compare_digest(_cookie_sign(pid, tier, int(iat), int(exp)), v):
        return None
    st = "active"
    if int(exp) <= time.time():
        st = "expired"
    elif pid in revoked_ids():
        st = "revoked"
    return {"id": pid, "tier": tier, "prefix": PREFIX[tier], "created_at": int(iat), "expires_at": int(exp), "status": st}


def _set_cookie(resp: JSONResponse, k: dict) -> None:
    resp.set_cookie(COOKIE, _cookie_sign(k["id"], k["tier"], k["created_at"], k["expires_at"]),
                    max_age=max(60, k["expires_at"] - int(time.time())), httponly=True, secure=True, samesite="strict", path="/")


def _browser_tier(request: Request) -> str:
    from . import betaweb
    return "pro" if betaweb.pro_ok(request) else "free"


def _limit(request: Request, bucket: str, limit: int, window: int, scope: str | None = None) -> None:
    from . import hosted
    ok, retry = hosted.limiter.allow(bucket, scope or hosted.client_ip(request), limit, window)
    if not ok:
        raise HTTPException(429, f"Too many key requests. Try again in {retry} seconds.", headers={"Retry-After": str(retry)})


def _check_issue_limits(request: Request) -> None:
    from . import hosted
    _limit(request, "apikey-ip", _int_env("JADE_APIKEY_ISSUE_PER_HOUR", 5), 3600)
    sess = request.cookies.get(hosted.COOKIE, "")
    if sess:
        _limit(request, "apikey-session", _int_env("JADE_APIKEY_ISSUE_PER_SESSION", 5), 3600,
               "s_" + hashlib.sha256(sess.encode()).hexdigest()[:16])
    _limit(request, "apikey-global", _int_env("JADE_APIKEY_ISSUE_GLOBAL_PER_HOUR", 200), 3600, "*")


# ------------------------------------------------------------------ routes
class RevokeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: str | None = Field(None, max_length=200)


class IssueIn(BaseModel):
    model_config = ConfigDict(extra="forbid")


@router.get("/api/hosted/api-keys")
def keys_status(request: Request):
    return {"enabled": enabled(), "tier": _browser_tier(request), "current": cookie_key(request), "limits": tier_limits(),
            "key_days": key_days(), "base_url": BASE_URL, "prefixes": PREFIX}


@router.post("/api/hosted/api-keys")
def keys_issue(request: Request, body: IssueIn | None = None):
    if not enabled():
        raise HTTPException(503, "Self-serve API keys are not configured on this deployment.")
    _check_issue_limits(request)
    old = cookie_key(request)
    if old and old["status"] == "active":
        revoke_id(old["id"])
    k = issue(_browser_tier(request))
    out = {**k, "replaced": old["id"] if old and old["status"] == "active" else None, "limits": tier_limits()[k["tier"]],
           "base_url": BASE_URL}
    resp = JSONResponse(out)
    _set_cookie(resp, k)
    return resp


@router.post("/api/hosted/api-keys/revoke")
def keys_revoke(body: RevokeIn, request: Request):
    if not enabled():
        raise HTTPException(503, "Self-serve API keys are not configured on this deployment.")
    _limit(request, "apikey-revoke", _int_env("JADE_APIKEY_REVOKE_PER_HOUR", 30), 3600)
    if body.key:
        info, why = parse(body.key.strip())
        if why == "revoked":
            return {"ok": True, "revoked": None, "detail": "That key was already revoked."}
        if not info:
            raise HTTPException(400, "That is not a valid self-serve Jade key.")
        revoke_id(info["id"])
        resp = JSONResponse({"ok": True, "revoked": info["id"]})
        cur = cookie_key(request)
        if cur and cur["id"] == info["id"]:
            resp.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")
        return resp
    cur = cookie_key(request)
    if not cur:
        raise HTTPException(404, "This browser has no API key to revoke.")
    revoke_id(cur["id"])
    resp = JSONResponse({"ok": True, "revoked": cur["id"]})
    resp.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return resp
