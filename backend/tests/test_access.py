"""Early access requests: work email only, emailed to the research team over SMTP, open past the PIN gate."""
import smtplib

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from jade import access, hosted, netguard


class FakeSMTP:
    """Stands in for smtplib.SMTP. Records what was sent and how it connected."""

    sent: list = []
    connections: list = []
    creds: list = []
    fail: Exception | None = None

    def __init__(self, host, port, timeout=None, context=None):
        type(self).connections.append((type(self).__name__, host, port, timeout))
        if FakeSMTP.fail is not None:
            raise FakeSMTP.fail

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def ehlo(self):
        pass

    def starttls(self, context=None):
        self.started_tls = True

    def login(self, user, password):
        type(self).creds.append((user, password))

    def send_message(self, msg):
        type(self).sent.append(msg)


class FakeSMTPSSL(FakeSMTP):
    pass


@pytest.fixture()
def client(monkeypatch):
    FakeSMTP.sent, FakeSMTP.connections, FakeSMTP.creds, FakeSMTP.fail = [], [], [], None
    hosted.limiter._hits.clear()
    netguard._site_targets.clear()
    monkeypatch.setattr(netguard, "raw_getaddrinfo",
                        lambda h, p, **kw: [(2, 1, 6, "", ("142.250.1.108", p)), (2, 1, 6, "", ("142.250.1.109", p))])
    monkeypatch.setattr(access.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(access.smtplib, "SMTP_SSL", FakeSMTPSSL)
    monkeypatch.setenv("JADE_SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("JADE_SMTP_USER", "research@fahrenheitresearch.si")
    monkeypatch.setenv("JADE_SMTP_PASSWORD", "app-password")
    monkeypatch.delenv("JADE_SMTP_PORT", raising=False)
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
    assert FakeSMTP.sent == []


@pytest.mark.parametrize("email", ["nope", "a@b", "a@@acme.com", "a b@acme.com"])
def test_invalid_addresses_are_refused(client, email):
    assert client.post("/api/early-access", json={"name": "Ana", "email": email}).status_code == 422


def test_work_address_is_emailed_to_research(client):
    r = client.post("/api/early-access", json={"name": "Ana  Novak\n", "email": "ana.novak@acme-bank.si"})
    assert r.status_code == 200 and r.json() == {"ok": True}
    (msg,) = FakeSMTP.sent
    assert msg["To"] == "research@fahrenheitresearch.si"
    assert msg["Reply-To"] == "ana.novak@acme-bank.si"
    assert msg["Subject"] == "Jade early access request: Ana Novak"
    body = msg.get_content()
    assert "Name: Ana Novak" in body and "Company domain: acme-bank.si" in body


def test_from_defaults_to_the_smtp_user(client):
    client.post("/api/early-access", json={"name": "Ana", "email": "ana@acme.com"})
    (msg,) = FakeSMTP.sent
    # Workspace only lets you send as the authenticated mailbox or one of its aliases.
    assert msg["From"] == "Jade early access <research@fahrenheitresearch.si>"


def test_access_from_can_be_overridden(client, monkeypatch):
    monkeypatch.setenv("JADE_ACCESS_FROM", "Jade <noreply@fahrenheitresearch.si>")
    client.post("/api/early-access", json={"name": "Ana", "email": "ana@acme.com"})
    assert FakeSMTP.sent[0]["From"] == "Jade <noreply@fahrenheitresearch.si>"


def test_starttls_on_587_by_default(client):
    client.post("/api/early-access", json={"name": "Ana", "email": "ana@acme.com"})
    (name, host, port, timeout) = FakeSMTP.connections[0]
    assert (name, host, port) == ("FakeSMTP", "smtp.gmail.com", 587)
    assert timeout == access.SMTP_TIMEOUT
    assert FakeSMTP.creds == [("research@fahrenheitresearch.si", "app-password")]


def test_implicit_tls_on_465(client, monkeypatch):
    monkeypatch.setenv("JADE_SMTP_PORT", "465")
    client.post("/api/early-access", json={"name": "Ana", "email": "ana@acme.com"})
    assert FakeSMTP.connections[0][:3] == ("FakeSMTPSSL", "smtp.gmail.com", 465)


def test_bad_port_falls_back_to_587(client, monkeypatch):
    monkeypatch.setenv("JADE_SMTP_PORT", "not-a-number")
    client.post("/api/early-access", json={"name": "Ana", "email": "ana@acme.com"})
    assert FakeSMTP.connections[0][2] == 587


def test_honeypot_is_dropped_quietly(client):
    r = client.post("/api/early-access", json={"name": "Bot", "email": "bot@acme.com", "website": "http://spam"})
    assert r.status_code == 200 and FakeSMTP.sent == []


def test_rate_limited(client):
    for _ in range(5):
        client.post("/api/early-access", json={"name": "Ana", "email": "ana@acme.com"})
    assert client.post("/api/early-access", json={"name": "Ana", "email": "ana@acme.com"}).status_code == 429


@pytest.mark.parametrize("boom", [smtplib.SMTPAuthenticationError(535, b"bad creds"), smtplib.SMTPConnectError(421, "down"), OSError("connection refused")])
def test_send_failure_is_reported(client, boom):
    FakeSMTP.fail = boom
    r = client.post("/api/early-access", json={"name": "Ana", "email": "ana@acme.com"})
    assert r.status_code == 502 and "research@fahrenheitresearch.si" in r.json()["detail"]


@pytest.mark.parametrize("missing", ["JADE_SMTP_HOST", "JADE_SMTP_USER", "JADE_SMTP_PASSWORD"])
def test_missing_smtp_config_says_so(client, monkeypatch, missing):
    monkeypatch.delenv(missing)
    r = client.post("/api/early-access", json={"name": "Ana", "email": "ana@acme.com"})
    assert r.status_code == 503 and "research@fahrenheitresearch.si" in r.json()["detail"]


def test_offline_guard_opens_only_for_the_send_and_closes_after(client, monkeypatch):
    """Jade blocks all egress, so the send needs a hole. It must be narrow and must not outlive the send."""
    during = {}
    original = FakeSMTP.__init__

    def spy(self, host, port, timeout=None, context=None):
        during["targets"] = dict(netguard._site_targets)
        return original(self, host, port, timeout=timeout, context=context)

    monkeypatch.setattr(FakeSMTP, "__init__", spy)
    r = client.post("/api/early-access", json={"name": "Ana", "email": "ana@acme.com"})
    assert r.status_code == 200
    # open while connecting, scoped to the resolved mail server addresses on the SMTP port only
    assert set(during["targets"]) == {("142.250.1.108", 587), ("142.250.1.109", 587)}
    # and shut again afterwards, so nothing else can use it
    assert netguard._site_targets == {}


def test_offline_guard_closes_even_when_the_send_fails(client):
    FakeSMTP.fail = smtplib.SMTPAuthenticationError(535, b"nope")
    r = client.post("/api/early-access", json={"name": "Ana", "email": "ana@acme.com"})
    assert r.status_code == 502
    assert netguard._site_targets == {}, "a failed send must not leave the guard open"
