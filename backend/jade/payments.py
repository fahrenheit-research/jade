"""One payment unlocks one scan's full report.

Jade never sees a card number. The browser is sent to Stripe's hosted Checkout page and comes back
with a checkout session id; the server then asks Stripe whether that session was really paid and, if
it was, mints an unlock token for the one scan the payment was bound to. Nothing is stored here: the
sealed report stays in the buyer's browser and the token is the only thing the payment buys.

The scan id lives in the session's metadata, so Stripe is the one holding the binding. A buyer who
asks to confirm a different scan than the one they paid for is ignored, which is what keeps one
payment to one report.

Verification happens when the buyer returns, so only payment methods that settle immediately are
offered. A bank debit that clears days later would need a webhook and somewhere to keep the result,
and this deployment has neither.

Configure with environment variables:

  JADE_STRIPE_SECRET_KEY  required; sk_live_... or a restricted key with checkout session read+write
  JADE_STRIPE_PRICE       required; the price id, which carries the amount and its currency_options
  JADE_PUBLIC_URL         required; the origin Stripe returns the buyer to

Until all three are set every endpoint here answers 503 and the console keeps saying "coming soon".
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import time
from contextlib import ExitStack

import httpx
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import entitlement, hosted, netguard
from .siteprobe import is_public_ip

log = logging.getLogger("jade.payments")
router = APIRouter()

API = "https://api.stripe.com"
API_HOST = "api.stripe.com"
STRIPE_VERSION = "2024-06-20"
PURPOSE = "jade_full_report"  # marks a session as ours, so another product's session cannot unlock a report
CHECKOUT_LIMIT = hosted.LIMITS["checkout"][0]
TIMEOUT = httpx.Timeout(20.0, connect=8.0)
PRICE_TTL = 600.0
SESSION_ID = re.compile(r"^cs_[A-Za-z0-9_]{6,}$")
NAT64 = ipaddress.IPv6Network("64:ff9b::/96")  # RFC 6052: a public IPv4 behind a translator

NOT_SET_UP = "Online payment is not switched on for this deployment yet."
UNPAID = "That payment has not completed. If you were charged, contact research@fahrenheitresearch.si."

_TRANSPORT: httpx.BaseTransport | None = None  # tests inject an httpx.MockTransport here
_price_cache: dict[str, tuple[float, dict]] = {}

# Stripe quotes these without decimals, so the smallest unit is the unit itself.
ZERO_DECIMAL = {"bif", "clp", "djf", "gnf", "jpy", "kmf", "krw", "mga", "pyg", "rwf", "ugx", "vnd", "vuv",
                "xaf", "xof", "xpf"}

# Which of the price's currencies to charge a visitor, by the country Vercel reports for their address.
COUNTRY_CURRENCY = {
    "US": "usd",
    "GB": "gbp",
    "IN": "inr",
    "AU": "aud",
    "CA": "cad",
    "JP": "jpy",
    "SG": "sgd",
    "AE": "aed",
    "CH": "chf", "LI": "chf",
    **{c: "eur" for c in ("AT", "BE", "CY", "DE", "EE", "ES", "FI", "FR", "GR", "HR", "IE", "IT", "LT",
                          "LU", "LV", "MT", "NL", "PT", "SI", "SK")},
}

SYMBOLS = {"usd": "$", "eur": "€", "gbp": "£", "jpy": "¥", "inr": "₹",
           "aud": "A$", "cad": "C$", "sgd": "S$"}


class StripeError(Exception):
    """Something went wrong talking to Stripe. The text is for our logs, never for the visitor."""


# ------------------------------------------------------------------ configuration

def _settings() -> tuple[str, str, str] | None:
    key = (os.environ.get("JADE_STRIPE_SECRET_KEY") or "").strip()
    price_id = (os.environ.get("JADE_STRIPE_PRICE") or "").strip()
    public = (os.environ.get("JADE_PUBLIC_URL") or "").strip().rstrip("/")
    if not (key and price_id and public):
        return None
    return key, price_id, public


def configured() -> bool:
    return _settings() is not None


# ------------------------------------------------------------------ talking to Stripe

def _reachable(ip: str) -> bool:
    """Whether Jade may connect to this address.

    `is_public_ip` rejects every NAT64 address, but on a network that answers with them (RFC 6052,
    the 64:ff9b::/96 prefix) the low 32 bits are a real public IPv4 behind a translator, and
    rejecting those makes Stripe unreachable. The embedded address is checked on its own merits, so
    a NAT64 form of 127.0.0.1 is still refused.
    """
    if is_public_ip(ip):
        return True
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address) and a in NAT64:
        return is_public_ip(str(ipaddress.IPv4Address(int(a) & 0xFFFFFFFF)))
    return False


def _open_stripe(stack: ExitStack) -> None:
    """Resolve Stripe once and open just its reachable addresses on 443.

    Jade blocks every outbound connection except the model endpoint, so Stripe has to be allowed
    explicitly: only the addresses this host resolves to, only on 443, and the hole closes as soon
    as the stack unwinds. Scan data still has nowhere to go.

    Anything that is not a public address is left out rather than taken as a reason to give up, so a
    single poisoned or unusable answer among several does not stop payments working. Leaving it out
    is the safe direction: the guard then refuses a connection to it.
    """
    try:
        infos = netguard.raw_getaddrinfo(API_HOST, 443, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise StripeError(f"could not resolve {API_HOST}")
    usable = sorted({i[4][0] for i in infos if _reachable(i[4][0])})
    if not usable:
        raise StripeError(f"{API_HOST} resolved to no address Jade will connect to")
    for ip in usable:
        stack.enter_context(netguard.allow_target(ip, 443))


def _call(method: str, path: str, data: dict | None = None, params: dict | None = None) -> dict:
    s = _settings()
    if not s:
        raise StripeError("Stripe is not configured")
    headers = {"Authorization": f"Bearer {s[0]}", "Stripe-Version": STRIPE_VERSION,
               "User-Agent": "Jade-PQC-Readiness/1.0"}
    with ExitStack() as stack:
        _open_stripe(stack)
        with httpx.Client(base_url=API, timeout=TIMEOUT, trust_env=False, transport=_TRANSPORT,
                          headers=headers, follow_redirects=False) as client:
            try:
                r = client.request(method, path, data=data, params=params)
            except httpx.HTTPError as e:
                raise StripeError(f"{method} {path}: {type(e).__name__}") from e
    if r.status_code >= 300:
        try:
            why = (r.json().get("error") or {}).get("message") or ""
        except ValueError:
            why = r.text[:200]
        raise StripeError(f"{method} {path} -> {r.status_code}: {why}")
    try:
        return r.json()
    except ValueError:
        raise StripeError(f"{method} {path}: reply was not JSON")


# ------------------------------------------------------------------ the price

def price() -> dict:
    """The configured price, with its currency_options. Cached briefly: it changes about never."""
    s = _settings()
    if not s:
        raise StripeError("Stripe is not configured")
    price_id = s[1]
    hit = _price_cache.get(price_id)
    if hit and time.time() - hit[0] < PRICE_TTL:
        return hit[1]
    body = _call("GET", f"/v1/prices/{price_id}", params={"expand[]": "currency_options"})
    _price_cache[price_id] = (time.time(), body)
    return body


def available_currencies(p: dict) -> set[str]:
    out = {str(c).lower() for c in (p.get("currency_options") or {})}
    if p.get("currency"):
        out.add(str(p["currency"]).lower())
    return out


def amount_for(p: dict, currency: str) -> int | None:
    opt = (p.get("currency_options") or {}).get(currency)
    if opt and opt.get("unit_amount") is not None:
        return int(opt["unit_amount"])
    if currency == str(p.get("currency") or "").lower() and p.get("unit_amount") is not None:
        return int(p["unit_amount"])
    return None


def display(amount: int, currency: str) -> str:
    text = f"{amount:,}" if currency in ZERO_DECIMAL else f"{amount / 100:,.2f}"
    sym = SYMBOLS.get(currency)
    return f"{sym}{text}" if sym else f"{text} {currency.upper()}"


def _resolve_currency(request: Request, asked: str | None) -> str | None:
    """The currency to charge in, or None to leave the price's own default standing."""
    country = (request.headers.get("x-vercel-ip-country") or "").strip().upper()
    want = (asked or "").strip().lower() or COUNTRY_CURRENCY.get(country, "")
    if not want:
        return None
    try:
        return want if want in available_currencies(price()) else None
    except StripeError as e:
        log.warning("could not read the price to check %s: %s", want, e)
        return None


# ------------------------------------------------------------------ endpoints

class StartIn(BaseModel):
    scan_id: str = Field(min_length=1, max_length=64)
    currency: str | None = Field(None, max_length=8)


class ConfirmIn(BaseModel):
    session_id: str = Field(min_length=8, max_length=200)
    scan_id: str | None = Field(None, max_length=64)  # accepted and ignored; Stripe holds the binding


@router.get("/api/hosted/checkout/price")
def checkout_price(request: Request):
    """What the unlock button should say."""
    if not configured():
        raise HTTPException(503, NOT_SET_UP)
    try:
        p = price()
    except StripeError as e:
        log.warning("price lookup failed: %s", e)
        raise HTTPException(502, "We could not read the price just now. Try again in a moment.")
    currency = _resolve_currency(request, None) or str(p.get("currency") or "usd").lower()
    amount = amount_for(p, currency)
    if amount is None:
        currency = str(p.get("currency") or "usd").lower()
        amount = int(p.get("unit_amount") or 0)
    return {"amount": amount, "currency": currency, "display": display(amount, currency),
            "currencies": sorted(available_currencies(p))}


@router.post("/api/hosted/checkout/start")
def checkout_start(body: StartIn, request: Request):
    """Open a Stripe Checkout page for one scan. Returns the URL to send the browser to."""
    hosted.check_limit(request, "checkout")
    s = _settings()
    if not s:
        raise HTTPException(503, NOT_SET_UP)
    _, price_id, public = s
    scan_id = body.scan_id.strip()
    if not entitlement.valid_scan_id(scan_id):
        raise HTTPException(400, "That scan id is not valid.")
    # The return addresses are built here, never from the request: a caller must not be able to send
    # a paying visitor somewhere else. Stripe fills in {CHECKOUT_SESSION_ID} itself.
    data = {
        "mode": "payment",
        "line_items[0][price]": price_id,
        "line_items[0][quantity]": "1",
        "payment_method_types[0]": "card",
        "client_reference_id": scan_id,
        "metadata[scan_id]": scan_id,
        "metadata[purpose]": PURPOSE,
        "success_url": f"{public}/app/overview?jade_pay={{CHECKOUT_SESSION_ID}}",
        "cancel_url": f"{public}/app/overview?jade_pay=cancelled",
    }
    currency = _resolve_currency(request, body.currency)
    if currency:
        data["currency"] = currency
    try:
        session = _call("POST", "/v1/checkout/sessions", data=data)
    except StripeError as e:
        log.warning("could not start checkout for %s: %s", scan_id, e)
        raise HTTPException(502, "We could not start the payment just now. Try again in a moment.")
    url = session.get("url")
    if not url:
        raise HTTPException(502, "Stripe did not return a payment page.")
    return {"url": url, "session_id": session.get("id"), "currency": currency}


@router.post("/api/hosted/checkout/confirm")
def checkout_confirm(body: ConfirmIn, request: Request):
    """Check with Stripe that the session was paid, then mint the unlock token for its scan."""
    hosted.check_limit(request, "checkout")
    if not configured():
        raise HTTPException(503, NOT_SET_UP)
    session_id = body.session_id.strip()
    if not SESSION_ID.match(session_id):
        raise HTTPException(400, "That is not a checkout session id.")
    try:
        session = _call("GET", f"/v1/checkout/sessions/{session_id}")
    except StripeError as e:
        log.warning("could not confirm %s: %s", session_id, e)
        raise HTTPException(502, "We could not confirm that payment just now. Try again in a moment.")
    meta = session.get("metadata") or {}
    scan_id = str(meta.get("scan_id") or "")
    # Every one of these has to hold: our own session, actually paid, and bound to a usable scan id.
    if meta.get("purpose") != PURPOSE or session.get("payment_status") != "paid" or not entitlement.valid_scan_id(scan_id):
        log.info("refused confirm for %s (purpose=%r payment_status=%r)", session_id,
                 meta.get("purpose"), session.get("payment_status"))
        raise HTTPException(402, UNPAID)
    try:
        return {**entitlement.mint(scan_id), "paid": True}
    except entitlement.EntitlementError as e:
        raise HTTPException(e.status, str(e))
