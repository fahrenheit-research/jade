"""Early access requests: work email only, emailed to the research team, open past the PIN gate."""
import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from jade import access, hosted


class FakeResend:
    sent: list = []
    fail = False

    @classmethod
    def post(cls, url, json=None, headers=None, timeout=None):
        if cls.fail:
            raise httpx.ConnectError("down")
        cls.sent.append((url, json, headers))
        return httpx.Response(200, json={"id": "x"}, request=httpx.Request("POST", url))


@pytest.fixture()
def client(monkeypatch):
    FakeResend.sent, FakeResend.fail = [], False
    hosted.limiter._hits.clear()
    monkeypatch.setattr(access.httpx, "post", FakeResend.post)
    monkeypatch.setenv("RESEND_API_KEY", "re_test_key")
    monkeypatch.delenv("JADE_ACCESS_FROM", raising=False)
    monkeypatch.delenv("JADE_ACCESS_TO", raising=False)
    monkeypatch.setenv("JADE_ACCESS_PIN", "246810")  # gate on: the form must still work without a session
    app = FastAPI()
    app.middleware("http")(hosted.gate_middleware)
    app.include_router(access.router)
    return TestClient(app)


@pytest.mark.parametrize("email", ["a@gmail.com", "b@Outlook.com", "c@yahoo.co.uk", "d@proton.me", "e@icloud.com", "f@gmail.co.in"])
def test_personal_addresses_are_refused(client, email):
    r = client.post("/api/early-access", json={"name": "Ana", "email": email})
    assert r.status_code == 422 and "work email" in r.json()["detail"]
    assert FakeResend.sent == []


@pytest.mark.parametrize("email", ["nope", "a@b", "a@@acme.com", "a b@acme.com"])
def test_invalid_addresses_are_refused(client, email):
    assert client.post("/api/early-access", json={"name": "Ana", "email": email}).status_code == 422


def test_work_address_is_emailed_to_research(client):
    r = client.post("/api/early-access", json={"name": "Ana  Novak\n", "email": "ana.novak@acme-bank.si"})
    assert r.status_code == 200 and r.json() == {"ok": True}
    ((url, payload, headers),) = FakeResend.sent
    assert url == "https://api.resend.com/emails" and headers["Authorization"] == "Bearer re_test_key"
    assert payload["to"] == ["research@fahrenheitresearch.si"]
    assert payload["reply_to"] == "ana.novak@acme-bank.si"
    assert payload["subject"] == "Jade early access request: Ana Novak"
    assert "Name: Ana Novak" in payload["text"] and "Company domain: acme-bank.si" in payload["text"]


def test_honeypot_is_dropped_quietly(client):
    r = client.post("/api/early-access", json={"name": "Bot", "email": "bot@acme.com", "website": "http://spam"})
    assert r.status_code == 200 and FakeResend.sent == []


def test_rate_limited(client):
    for _ in range(5):
        client.post("/api/early-access", json={"name": "Ana", "email": "ana@acme.com"})
    assert client.post("/api/early-access", json={"name": "Ana", "email": "ana@acme.com"}).status_code == 429


def test_send_failure_is_reported(client):
    FakeResend.fail = True
    r = client.post("/api/early-access", json={"name": "Ana", "email": "ana@acme.com"})
    assert r.status_code == 502 and "research@fahrenheitresearch.si" in r.json()["detail"]


def test_missing_key_says_so(client, monkeypatch):
    monkeypatch.delenv("RESEND_API_KEY")
    r = client.post("/api/early-access", json={"name": "Ana", "email": "ana@acme.com"})
    assert r.status_code == 503 and "research@fahrenheitresearch.si" in r.json()["detail"]
