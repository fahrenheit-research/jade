"""Request hardening for the hosted console and the product API (ported from the v2 beta, Fahrenheit Research).

- Security headers on every API response, a same-site Origin check and a content-type allow list on POST.
- PIN lockout (5 wrong PINs per address per 10 minutes, 40 globally) on top of the console's PIN gate.
- Every scan request counts against JADE_SCAN_LIMIT per address per 10 minutes.

The v2 beta's test-mode checkout (POST /api/hosted/checkout, /api/hosted/pro, /api/hosted/pro/token) is deliberately NOT
ported: it minted unlock tokens without any payment, which would bypass the Stripe paywall in payments.py.
"""
from __future__ import annotations

import os
import re
import threading
import time
from collections import defaultdict, deque

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse

from . import hosted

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


# ------------------------------------------------------------------ Jade Pro (API key tier)
def pro_ok(request: Request) -> int:
    """The v2 beta's Jade Pro cookie came from the test-mode checkout, which is not ported. A Stripe payment buys one
    report, not a plan, so no browser is Pro here and self-serve API keys are issued on the free tier."""
    return 0
