"""One payment unlocks one scan's full report.

Jade never sees a card. The browser is sent to Stripe's hosted Checkout and comes back with a
checkout session id, which the server verifies against Stripe before minting an unlock token for
the one scan the payment was bound to.

These tests drive Stripe through an httpx MockTransport, so the real request building (form
encoding, URLs, auth header) is exercised while no socket is opened.
"""
import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from jade import entitlement, hosted, netguard, payments

PRICE = "price_1UjBzvDODGndQgr68DyCGlxr"
SCAN = "scan_a1b2c3d4e5f6"
SESSION = "cs_test_b1XYZ"
CHECKOUT_URL = "https://checkout.stripe.com/c/pay/cs_test_b1XYZ"

PRICE_BODY = {
    "id": PRICE, "object": "price", "unit_amount": 4999, "currency": "usd", "type": "one_time",
    "currency_options": {
        "usd": {"unit_amount": 4999}, "eur": {"unit_amount": 4699}, "gbp": {"unit_amount": 3899},
        "inr": {"unit_amount": 469900}, "jpy": {"unit_amount": 7980}, "chf": {"unit_amount": 4299},
    },
}


def paid_session(**over):
    body = {"id": SESSION, "object": "checkout_session", "payment_status": "paid", "status": "complete",
            "amount_total": 4999, "currency": "usd", "client_reference_id": SCAN,
            "metadata": {"scan_id": SCAN, "purpose": payments.PURPOSE}}
    body.update(over)
    return body


class Stripe:
    """Records what Jade asked Stripe for, and replies with whatever the test queued."""

    def __init__(self):
        self.calls: list[httpx.Request] = []
        self.session = {"id": SESSION, "url": CHECKOUT_URL, "payment_status": "unpaid", "status": "open"}
        self.retrieved = paid_session()
        self.price = PRICE_BODY
        self.error: tuple[int, dict] | None = None
        self.on_request = None

    def form(self) -> dict:
        """The form body Jade posted to create the checkout session, as a flat dict."""
        for c in self.calls:
            if c.method == "POST" and c.url.path == "/v1/checkout/sessions":
                return dict(httpx.QueryParams(c.content.decode()))
        raise AssertionError(f"no checkout session was created; calls: {[(c.method, c.url.path) for c in self.calls]}")

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if self.on_request:
            self.on_request(request)
        if self.error:
            return httpx.Response(self.error[0], json=self.error[1])
        path = request.url.path
        if path == "/v1/checkout/sessions" and request.method == "POST":
            return httpx.Response(200, json=self.session)
        if path.startswith("/v1/checkout/sessions/"):
            return httpx.Response(200, json=self.retrieved)
        if path.startswith("/v1/prices/"):
            return httpx.Response(200, json=self.price)
        return httpx.Response(404, json={"error": {"message": f"unexpected {request.method} {path}"}})


@pytest.fixture()
def stripe(monkeypatch):
    s = Stripe()
    hosted.limiter._hits.clear()
    netguard._site_targets.clear()
    payments._price_cache.clear()
    monkeypatch.setattr(payments, "_TRANSPORT", httpx.MockTransport(s.handler))
    monkeypatch.setattr(netguard, "raw_getaddrinfo",
                        lambda h, p, **kw: [(2, 1, 6, "", ("3.18.7.1", p)), (2, 1, 6, "", ("3.18.7.2", p))])
    monkeypatch.setenv("JADE_STRIPE_SECRET_KEY", "rk_test_fake")
    monkeypatch.setenv("JADE_STRIPE_PRICE", PRICE)
    monkeypatch.setenv("JADE_PUBLIC_URL", "https://jade.fahrenheitresearch.si")
    monkeypatch.setenv("JADE_UNLOCK_SECRET", "unlock-secret-for-tests")
    monkeypatch.delenv("JADE_ACCESS_PIN", raising=False)  # gate off: these routes sit behind it in production
    return s


@pytest.fixture()
def client(stripe):
    app = FastAPI()
    app.middleware("http")(hosted.gate_middleware)
    app.include_router(payments.router)
    return TestClient(app)


# ------------------------------------------------------------------ starting a checkout

def test_start_returns_the_stripe_hosted_url(client):
    r = client.post("/api/hosted/checkout/start", json={"scan_id": SCAN})
    assert r.status_code == 200
    assert r.json()["url"] == CHECKOUT_URL
    assert r.json()["session_id"] == SESSION


def test_start_buys_one_report_for_one_scan(client, stripe):
    client.post("/api/hosted/checkout/start", json={"scan_id": SCAN})
    f = stripe.form()
    assert f["mode"] == "payment"                      # one payment, never a subscription
    assert f["line_items[0][price]"] == PRICE
    assert f["line_items[0][quantity]"] == "1"
    assert f["metadata[scan_id]"] == SCAN              # the payment is bound to this one scan
    assert f["metadata[purpose]"] == payments.PURPOSE
    assert f["client_reference_id"] == SCAN


def test_start_authenticates_with_the_secret_key(client, stripe):
    client.post("/api/hosted/checkout/start", json={"scan_id": SCAN})
    assert stripe.calls[0].headers["authorization"] == "Bearer rk_test_fake"


def test_success_url_keeps_the_stripe_placeholder_literal(client, stripe):
    """Stripe substitutes {CHECKOUT_SESSION_ID} itself, so the braces must survive f-string building."""
    client.post("/api/hosted/checkout/start", json={"scan_id": SCAN})
    assert "{CHECKOUT_SESSION_ID}" in stripe.form()["success_url"]


def test_return_urls_come_from_the_server_not_the_client(client, stripe):
    client.post("/api/hosted/checkout/start",
                json={"scan_id": SCAN, "success_url": "https://evil.example/steal"},
                headers={"origin": "https://evil.example", "referer": "https://evil.example/x"})
    f = stripe.form()
    assert f["success_url"].startswith("https://jade.fahrenheitresearch.si/")
    assert f["cancel_url"].startswith("https://jade.fahrenheitresearch.si/")
    assert "evil.example" not in "".join(f.values())


def test_start_takes_cards_only_so_payment_is_settled_on_return(client, stripe):
    """Verify-on-return only works for methods that settle immediately. No webhook exists."""
    client.post("/api/hosted/checkout/start", json={"scan_id": SCAN})
    assert stripe.form()["payment_method_types[0]"] == "card"


def test_start_refuses_a_malformed_scan_id(client, stripe):
    r = client.post("/api/hosted/checkout/start", json={"scan_id": "../../etc/passwd"})
    assert r.status_code in (400, 422)
    assert stripe.calls == []


@pytest.mark.parametrize("missing", ["JADE_STRIPE_SECRET_KEY", "JADE_STRIPE_PRICE"])
def test_start_says_so_when_stripe_is_not_configured(client, monkeypatch, missing):
    monkeypatch.delenv(missing)
    r = client.post("/api/hosted/checkout/start", json={"scan_id": SCAN})
    assert r.status_code == 503


def test_a_stripe_error_is_reported_not_leaked(client, stripe):
    stripe.error = (400, {"error": {"message": "No such price: price_x", "type": "invalid_request_error"}})
    r = client.post("/api/hosted/checkout/start", json={"scan_id": SCAN})
    assert r.status_code == 502
    assert "price_x" not in r.json()["detail"]  # Stripe's wording is for our logs, not the visitor


def test_start_is_rate_limited(client):
    for _ in range(payments.CHECKOUT_LIMIT):
        client.post("/api/hosted/checkout/start", json={"scan_id": SCAN})
    assert client.post("/api/hosted/checkout/start", json={"scan_id": SCAN}).status_code == 429


# ------------------------------------------------------------------ currency

def test_currency_is_passed_through_when_the_price_offers_it(client, stripe):
    client.post("/api/hosted/checkout/start", json={"scan_id": SCAN, "currency": "eur"})
    assert stripe.form()["currency"] == "eur"


def test_an_unsupported_currency_falls_back_to_the_price_default(client, stripe):
    client.post("/api/hosted/checkout/start", json={"scan_id": SCAN, "currency": "zwl"})
    assert "currency" not in stripe.form()


def test_the_visitors_country_picks_the_currency(client, stripe):
    client.post("/api/hosted/checkout/start", json={"scan_id": SCAN}, headers={"x-vercel-ip-country": "DE"})
    assert stripe.form()["currency"] == "eur"


def test_an_unmapped_country_falls_back_to_the_price_default(client, stripe):
    client.post("/api/hosted/checkout/start", json={"scan_id": SCAN}, headers={"x-vercel-ip-country": "ZW"})
    assert "currency" not in stripe.form()


def test_price_endpoint_describes_the_amount_for_the_button(client):
    r = client.get("/api/hosted/checkout/price")
    assert r.status_code == 200
    assert r.json()["amount"] == 4999 and r.json()["currency"] == "usd"
    assert r.json()["display"] == "$49.99"


def test_zero_decimal_currencies_are_not_divided_by_a_hundred(client):
    r = client.get("/api/hosted/checkout/price", headers={"x-vercel-ip-country": "JP"})
    assert r.json()["display"] == "¥7,980"


# ------------------------------------------------------------------ confirming a payment

def test_confirm_mints_an_unlock_token_for_the_paid_scan(client):
    r = client.post("/api/hosted/checkout/confirm", json={"session_id": SESSION})
    assert r.status_code == 200
    body = r.json()
    assert body["scan_id"] == SCAN
    assert entitlement.token_ok(body["token"], SCAN)


def test_confirm_uses_the_scan_id_stripe_holds_not_the_one_the_client_sends(client):
    """Otherwise one payment would unlock every scan the buyer asks for."""
    r = client.post("/api/hosted/checkout/confirm", json={"session_id": SESSION, "scan_id": "scan_someone_elses"})
    assert r.json()["scan_id"] == SCAN
    assert not entitlement.token_ok(r.json()["token"], "scan_someone_elses")


@pytest.mark.parametrize("state", [{"payment_status": "unpaid"}, {"payment_status": "no_payment_required"}])
def test_confirm_refuses_an_unpaid_session(client, stripe, state):
    stripe.retrieved = paid_session(**state)
    r = client.post("/api/hosted/checkout/confirm", json={"session_id": SESSION})
    assert r.status_code == 402


def test_confirm_refuses_a_session_that_is_not_ours(client, stripe):
    """A session created by another product on the same Stripe account must not unlock a Jade report."""
    stripe.retrieved = paid_session(metadata={"scan_id": SCAN, "purpose": "something_else"})
    assert client.post("/api/hosted/checkout/confirm", json={"session_id": SESSION}).status_code == 402


def test_confirm_refuses_a_session_with_no_scan_id(client, stripe):
    stripe.retrieved = paid_session(metadata={"purpose": payments.PURPOSE})
    assert client.post("/api/hosted/checkout/confirm", json={"session_id": SESSION}).status_code == 402


def test_confirm_refuses_a_session_stripe_does_not_know(client, stripe):
    stripe.error = (404, {"error": {"message": "No such checkout session"}})
    assert client.post("/api/hosted/checkout/confirm", json={"session_id": "cs_test_nope"}).status_code in (402, 502)


def test_confirming_twice_returns_a_working_token_both_times(client):
    """The buyer may reload the return page. That must not be punished."""
    a = client.post("/api/hosted/checkout/confirm", json={"session_id": SESSION})
    b = client.post("/api/hosted/checkout/confirm", json={"session_id": SESSION})
    assert a.status_code == 200 and b.status_code == 200
    assert entitlement.token_ok(b.json()["token"], SCAN)


def test_confirm_is_rate_limited(client):
    for _ in range(payments.CHECKOUT_LIMIT):
        client.post("/api/hosted/checkout/confirm", json={"session_id": SESSION})
    assert client.post("/api/hosted/checkout/confirm", json={"session_id": SESSION}).status_code == 429


# ------------------------------------------------------------------ the offline guard

def test_the_guard_opens_only_for_stripe_and_closes_after(client, stripe):
    """Jade blocks all egress. The hole must be narrow and must not outlive the call."""
    during = {}
    stripe.on_request = lambda req: during.setdefault("targets", dict(netguard._site_targets))
    r = client.post("/api/hosted/checkout/start", json={"scan_id": SCAN})
    assert r.status_code == 200
    assert set(during["targets"]) == {("3.18.7.1", 443), ("3.18.7.2", 443)}
    assert netguard._site_targets == {}


def test_the_guard_closes_even_when_stripe_fails(client, stripe):
    stripe.error = (500, {"error": {"message": "boom"}})
    client.post("/api/hosted/checkout/start", json={"scan_id": SCAN})
    assert netguard._site_targets == {}, "a failed call must not leave the guard open"


# ------------------------------------------------------------------ resolving Stripe

def _resolves_to(monkeypatch, *ips):
    monkeypatch.setattr(netguard, "raw_getaddrinfo",
                        lambda h, p, **kw: [(2, 1, 6, "", (ip, p)) for ip in ips])


def test_a_nat64_address_is_allowed_because_it_is_a_public_ipv4(client, stripe, monkeypatch):
    """Some networks answer with NAT64 (RFC 6052): the low 32 bits are a real public IPv4 behind a
    translator. Refusing those stopped Stripe being reachable at all on such a network."""
    _resolves_to(monkeypatch, "64:ff9b::c689:96dd")           # 198.137.150.221
    during = {}
    stripe.on_request = lambda req: during.setdefault("targets", dict(netguard._site_targets))
    r = client.post("/api/hosted/checkout/start", json={"scan_id": SCAN})
    assert r.status_code == 200
    assert set(during["targets"]) == {("64:ff9b::c689:96dd", 443)}


def test_a_nat64_address_wrapping_a_private_ipv4_is_refused(client, stripe, monkeypatch):
    """Otherwise NAT64 would be a way around the private-address check."""
    _resolves_to(monkeypatch, "64:ff9b::7f00:1")              # 127.0.0.1
    assert client.post("/api/hosted/checkout/start", json={"scan_id": SCAN}).status_code == 502
    assert stripe.calls == []


def test_one_bad_address_does_not_stop_the_good_ones(client, stripe, monkeypatch):
    """A poisoned answer mixed in must not take Stripe down with it. The private address is simply
    never allowed, so the guard would refuse it if the connection went that way."""
    _resolves_to(monkeypatch, "10.0.0.5", "3.18.7.1")
    during = {}
    stripe.on_request = lambda req: during.setdefault("targets", dict(netguard._site_targets))
    assert client.post("/api/hosted/checkout/start", json={"scan_id": SCAN}).status_code == 200
    assert set(during["targets"]) == {("3.18.7.1", 443)}


def test_nothing_usable_in_the_answer_is_an_error(client, stripe, monkeypatch):
    _resolves_to(monkeypatch, "127.0.0.1", "192.168.1.1")
    assert client.post("/api/hosted/checkout/start", json={"scan_id": SCAN}).status_code == 502
    assert stripe.calls == []


# ------------------------------------------------------------------ the console gate

def test_checkout_sits_behind_the_access_pin_like_every_other_hosted_route(client, monkeypatch):
    monkeypatch.setenv("JADE_ACCESS_PIN", "246810")
    assert client.post("/api/hosted/checkout/start", json={"scan_id": SCAN}).status_code == 401
