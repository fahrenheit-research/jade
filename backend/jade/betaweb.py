"""BETA hardening and the dummy checkout (Fahrenheit Research, 5 Dec 2026).

- Security headers on every API response, a same-site Origin check and a content-type allow list on POST.
- PIN lockout (5 wrong PINs per address per 10 minutes, 40 globally) on top of the console's PIN gate.
- Dummy checkout: POST /api/hosted/checkout takes only {plan, scan_id}. No card data is ever accepted, sent or stored; the browser
  never sends the card fields. On success it sets a server-signed "Jade Pro" cookie (HMAC under a key derived from
  JADE_UNLOCK_SECRET) and returns an unlock token for the scan; POST /api/hosted/pro/token mints tokens for later scans while
  the Pro cookie is valid. Test mode only: no payment is taken and no payment provider is contacted.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import threading
import time
from collections import defaultdict, deque

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from . import entitlement, hosted

router = APIRouter()
hosted.LIMITS.setdefault("checkout", (20, 600))
# Every scan request counts, valid or not (as in the one-page beta): JADE_SCAN_LIMIT per address per 10 minutes.
hosted.LIMITS.setdefault("scanall", (int(os.environ.get("JADE_SCAN_LIMIT", "30")), 600))
SCAN_PATHS = ("/api/hosted/scan", "/api/hosted/site-scan", "/api/hosted/repo-scan", "/api/hosted/sbom-import", "/api/hosted/cbom-import")

SEC_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-Robots-Tag": "noindex, nofollow",
}
RAW_BODY_PATHS = ("/api/hosted/sbom-import", "/api/hosted/cbom-import")
PRO_COOKIE = "jade_pro"
PRO_HOURS = 8
PLANS = {"pro": {"name": "Jade Pro", "price": "USD 49", "period": "per month", "test": True}}

_lock = threading.Lock()
_fails: dict[str, deque] = defaultdict(deque)


def _headers(resp):
    for k, v in SEC_HEADERS.items():
        resp.headers[k] = v
    return resp


def _pin_blocked(ip: str) -> bool:
    now = time.time()
    with _lock:
        for k in (ip, "*"):
            q = _fails[k]
            while q and q[0] < now - 600:
                q.popleft()
        return len(_fails[ip]) >= 5 or len(_fails["*"]) >= 40


async def harden(request: Request, call_next):
    path = request.url.path
    if not path.startswith("/api/"):
        return await call_next(request)
    if request.method == "POST":
        origin = request.headers.get("origin")
        host = (request.headers.get("host") or "").split(":")[0]
        if origin and host and httpx.URL(origin).host != host:
            return _headers(JSONResponse({"detail": "Cross-site request refused."}, status_code=403))
        ct = request.headers.get("content-type", "")
        clen = request.headers.get("content-length")
        if not (ct.startswith("application/json") or ct.startswith("multipart/form-data") or path in RAW_BODY_PATHS
                or (clen in (None, "0") and not ct)):
            return _headers(JSONResponse({"detail": "Unsupported content type."}, status_code=415))
    ip = hosted.client_ip(request)
    if request.method == "POST" and path in SCAN_PATHS:
        lim, win = hosted.LIMITS["scanall"]
        ok, retry = hosted.limiter.allow("scanall", ip, lim, win)
        if not ok:
            return _headers(JSONResponse({"detail": f"Too many scans from this address. Try again in {retry} seconds."}, status_code=429,
                                         headers={"Retry-After": str(retry)}))
    if path == "/api/auth" and request.method == "POST":
        if _pin_blocked(ip):
            return _headers(JSONResponse({"detail": "Too many attempts. Wait ten minutes and try again."}, status_code=429))
        resp = await call_next(request)
        if resp.status_code == 401:
            with _lock:
                _fails[ip].append(time.time())
                _fails["*"].append(time.time())
            time.sleep(0.8)
        elif resp.status_code == 200:
            # Tighten the session cookie: Secure and SameSite=Strict.
            raw = resp.headers.get("set-cookie", "")
            if raw:
                del resp.headers["set-cookie"]
                raw = re.sub(r"(?i)samesite=lax", "SameSite=strict", raw)
                if "secure" not in raw.lower():
                    raw += "; Secure"
                resp.headers.append("set-cookie", raw)
        return _headers(resp)
    resp = await call_next(request)
    if path == "/api/auth/logout":
        resp.delete_cookie(PRO_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return _headers(resp)


# ------------------------------------------------------------------ Jade Pro (dummy checkout)
def _pro_key() -> bytes:
    return entitlement._key("pro-v1")


def _pro_sign(exp: int, nonce: str) -> str:
    mac = hmac.new(_pro_key(), f"pro|{exp}|{nonce}".encode(), hashlib.sha256).hexdigest()
    return f"p1.{exp}.{nonce}.{mac}"


def pro_ok(request: Request) -> int:
    """Returns the expiry if the Jade Pro cookie is valid, else 0."""
    v = request.cookies.get(PRO_COOKIE, "")
    parts = v.split(".")
    if len(parts) != 4 or parts[0] != "p1" or not parts[1].isdigit() or not re.fullmatch(r"[0-9a-f]{16}", parts[2]):
        return 0
    exp = int(parts[1])
    if exp < time.time():
        return 0
    return exp if hmac.compare_digest(_pro_sign(exp, parts[2]), v) else 0


class CheckoutIn(BaseModel):
    model_config = ConfigDict(extra="forbid")  # card fields are never accepted
    plan: str = Field("pro", max_length=16)
    scan_id: str | None = Field(None, max_length=64)


class TokenIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scan_id: str = Field(min_length=3, max_length=64)


@router.get("/api/hosted/pro")
def pro_status(request: Request):
    exp = pro_ok(request)
    return {"pro": bool(exp), "expires_at": exp or None, "plans": PLANS, "test_mode": True}


@router.post("/api/hosted/checkout")
def checkout(body: CheckoutIn, request: Request):
    hosted.check_limit(request, "checkout")
    if body.plan not in PLANS:
        raise HTTPException(400, "Unknown plan.")
    if not entitlement.enforced():
        raise HTTPException(503, "Checkout is not configured on this deployment.")
    exp = int(time.time()) + PRO_HOURS * 3600
    out = {"ok": True, "test_mode": True, "plan": PLANS[body.plan]["name"], "amount_charged": "none (test mode)",
           "receipt": "test_" + os.urandom(6).hex(), "pro_until": exp}
    if body.scan_id:
        try:
            out["unlock"] = entitlement.mint(body.scan_id, 1)
        except entitlement.EntitlementError as e:
            raise HTTPException(e.status, str(e))
    resp = JSONResponse(out)
    resp.set_cookie(PRO_COOKIE, _pro_sign(exp, os.urandom(8).hex()), max_age=PRO_HOURS * 3600, httponly=True, secure=True,
                    samesite="strict", path="/")
    return resp


@router.post("/api/hosted/pro/token")
def pro_token(body: TokenIn, request: Request):
    if not pro_ok(request):
        raise HTTPException(402, "Jade Pro is not active in this browser.", headers={"X-Jade-Locked": "1"})
    try:
        return entitlement.mint(body.scan_id, 1)
    except entitlement.EntitlementError as e:
        raise HTTPException(e.status, str(e))
