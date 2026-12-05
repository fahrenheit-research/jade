"""Tests for self-serve Jade API keys (backend/jade/apikeys.py and the /api/v1 key checks in publicapi.py).
Run: cd beta-app && python -m pytest backend/tests/test_apikeys.py -q"""
import json
import pathlib
import sys
import time

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
STATIC = "jade_live_" + "a" * 40
PY_RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
SCAN = {"files": [{"path": "app/keys.py", "content": PY_RSA}], "use_model": False}
ORIGIN = {"Origin": "https://jade-fr-beta.vercel.app"}


@pytest.fixture()
def env(monkeypatch):
    for k in ("JADE_UPSTREAM_URL", "JADE_API_BASE", "JADE_UPSTREAM_SECRET", "JADE_API_KEY", "JADE_CORS_ORIGINS", "JADE_API_RPM",
              "JADE_API_MAX_BYTES", "JADE_API_SCANS_PER_HOUR", "JADE_API_FREE_RPM", "JADE_API_FREE_SCANS_PER_HOUR", "JADE_API_REVOKED",
              "JADE_API_KEY_DAYS", "JADE_API_MAX_INFLIGHT", "JADE_API_GLOBAL_SCANS_PER_MIN", "JADE_APIKEY_ISSUE_PER_HOUR"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("JADE_API_KEYS", STATIC)
    monkeypatch.setenv("JADE_API_SIGNING_SECRET", "k" * 48)
    monkeypatch.setenv("JADE_HOSTED", "1")
    monkeypatch.setenv("JADE_ACCESS_PIN", "123456")
    monkeypatch.setenv("JADE_BETA_SECRET", "s" * 40)
    monkeypatch.setenv("JADE_UNLOCK_SECRET", "u" * 40)
    monkeypatch.setenv("JADE_OFFLINE_GUARD", "0")
    import jade.apikeys as ak
    import jade.hosted as hosted
    import jade.publicapi as pa
    pa._hits.clear()
    pa._inflight = 0
    ak._revoked_mem.clear()
    hosted.limiter._hits.clear()
    return ak, pa


@pytest.fixture()
def client(env):
    _, pa = env
    from starlette.testclient import TestClient
    from jade.main import app as console
    from jade import betaweb
    console.middleware_stack = None
    if betaweb.harden not in [getattr(m, "kwargs", {}).get("dispatch") for m in console.user_middleware]:
        console.middleware("http")(betaweb.harden)
    return TestClient(pa.V1(console), base_url="https://jade-fr-beta.vercel.app")


def B(k):
    return {"Authorization": f"Bearer {k}"}


def signin(c):
    r = c.post("/api/auth", json={"pin": "123456"}, headers=ORIGIN)
    assert r.status_code == 200, r.text


# ------------------------------------------------------------------ unit: issue, validate, tamper, expiry, revoke
def test_issue_format_and_validate(env):
    ak, _ = env
    k = ak.issue("free")
    assert k["key"].startswith("jade_beta_1.") and k["id"].startswith("jk_") and len(k["key"]) < 120
    assert k["expires_at"] - k["created_at"] == 30 * 86400
    info, why = ak.parse(k["key"])
    assert why is None and info["tier"] == "free" and info["id"] == k["id"]
    p = ak.issue("pro")
    assert p["key"].startswith("jade_live_1.") and ak.parse(p["key"])[0]["tier"] == "pro"
    assert ak.mask(p["key"]).endswith("...") and p["key"] not in ak.mask(p["key"])


def test_tampered_and_cross_tier_keys_rejected(env):
    ak, _ = env
    k = ak.issue("free")["key"]
    pre, kid, t, iat, exp, mac = k.split(".")
    assert ak.parse(".".join([pre, kid, "p", iat, exp, mac]))[1] == "invalid"            # tier flipped
    assert ak.parse(".".join(["jade_live_1", kid, t, iat, exp, mac]))[1] == "invalid"     # prefix flipped
    assert ak.parse(".".join([pre, kid, t, iat, str(int(exp) + 86400 * 365), mac]))[1] == "invalid"  # expiry extended
    assert ak.parse(k[:-1] + ("A" if k[-1] != "A" else "B"))[1] == "invalid"
    assert ak.parse("jade_beta_1.zz")[1] == "invalid"


def test_other_secret_rejected(env, monkeypatch):
    ak, _ = env
    k = ak.issue("pro")["key"]
    monkeypatch.setenv("JADE_API_SIGNING_SECRET", "z" * 48)
    assert ak.parse(k)[1] == "invalid"
    monkeypatch.delenv("JADE_API_SIGNING_SECRET")
    assert ak.parse(k)[1] == "disabled"


def test_expiry(env):
    ak, _ = env
    k = ak.issue("free", now=int(time.time()) - 31 * 86400, days=30)["key"]
    assert ak.parse(k)[1] == "expired"
    future = ak.issue("free", now=int(time.time()) + 3600)["key"]
    assert ak.parse(future)[1] == "invalid"  # issued in the future


def test_revocation_memory_and_env(env, monkeypatch):
    ak, _ = env
    a, b = ak.issue("free"), ak.issue("free")
    ak.revoke_id(a["id"])
    assert ak.parse(a["key"])[1] == "revoked" and ak.parse(b["key"])[0]
    monkeypatch.setenv("JADE_API_REVOKED", f"jk_0000000000000000, {b['id']}")
    assert ak.parse(b["key"])[1] == "revoked"


# ------------------------------------------------------------------ /api/v1 with self-serve keys
def test_v1_accepts_signed_and_static_keys(client, env):
    ak, _ = env
    k = ak.issue("free")["key"]
    r = client.get("/api/v1/key", headers=B(k))
    assert r.status_code == 200 and r.json()["tier"] == "free" and r.json()["kind"] == "self_serve"
    assert r.json()["limits"]["scans_per_hour"] == 10 and r.headers["x-jade-key-tier"] == "free"
    assert k not in r.text
    r = client.get("/api/v1/key", headers=B(STATIC))
    assert r.status_code == 200 and r.json()["tier"] == "partner" and r.json()["limits"]["scans_per_hour"] == 60
    r = client.post("/api/v1/scan", headers=B(k), json=SCAN)
    assert r.status_code == 200 and r.json()["mode"] == "rules_only"


def test_v1_error_codes(client, env):
    ak, _ = env
    old = ak.issue("free", now=int(time.time()) - 40 * 86400, days=30)["key"]
    r = client.get("/api/v1/models", headers=B(old))
    assert r.status_code == 401 and r.json()["error"]["code"] == "expired_api_key"
    k = ak.issue("pro")
    ak.revoke_id(k["id"])
    r = client.get("/api/v1/models", headers=B(k["key"]))
    assert r.status_code == 401 and r.json()["error"]["code"] == "revoked_api_key"
    r = client.get("/api/v1/models", headers=B(k["key"][:-3] + "abc"))
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_api_key"


def test_signed_only_deployment(client, env, monkeypatch):
    ak, _ = env
    monkeypatch.setenv("JADE_API_KEYS", "")
    assert client.get("/api/v1/models", headers=B(ak.issue("free")["key"])).status_code == 200
    assert client.get("/api/v1/models", headers=B(STATIC)).status_code == 401


def test_tier_limits(client, env, monkeypatch):
    ak, _ = env
    monkeypatch.setenv("JADE_API_FREE_SCANS_PER_HOUR", "2")
    monkeypatch.setenv("JADE_API_SCANS_PER_HOUR", "4")
    f, p = ak.issue("free")["key"], ak.issue("pro")["key"]
    fc = [client.post("/api/v1/scan", headers=B(f), json=SCAN).status_code for _ in range(3)]
    pc = [client.post("/api/v1/scan", headers=B(p), json=SCAN).status_code for _ in range(5)]
    assert fc == [200, 200, 429] and pc == [200, 200, 200, 200, 429]
    monkeypatch.setenv("JADE_API_FREE_RPM", "3")
    g = ak.issue("free")["key"]
    assert [client.get("/api/v1/models", headers=B(g)).status_code for _ in range(4)] == [200, 200, 200, 429]
    assert client.get("/api/v1/models", headers=B(STATIC)).status_code == 200  # partner key keeps its own limit


def test_global_ceiling_falls_back_to_rules(client, env, monkeypatch):
    ak, pa = env
    k = ak.issue("pro")["key"]
    monkeypatch.setenv("JADE_API_MAX_INFLIGHT", "1")
    pa._inflight = 1  # the single slot is taken
    r = client.post("/api/v1/scan", headers=B(k), json={"files": SCAN["files"]})
    assert r.status_code == 503 and r.json()["error"]["code"] == "model_busy"
    assert r.json()["fallback"]["mode"] == "rules_only" and r.headers["retry-after"] == "30"
    r = client.post("/api/v1/chat/completions", headers=B(k), json={"messages": [{"role": "user", "content": "hi"}]})
    assert r.status_code == 503 and r.json()["error"]["code"] == "model_busy"
    assert client.post("/api/v1/scan", headers=B(k), json=SCAN).status_code == 200  # rules only never needs the model
    pa._inflight = 0
    monkeypatch.setenv("JADE_API_GLOBAL_SCANS_PER_MIN", "1")
    pa._hits["global-scans"].append(time.time())
    r = client.post("/api/v1/scan", headers=B(k), json={"files": SCAN["files"]})
    assert r.status_code == 503 and r.json()["error"]["code"] == "model_busy" and pa._inflight == 0


# ------------------------------------------------------------------ console routes
def test_console_routes_need_pin(client):
    assert client.get("/api/hosted/api-keys").status_code == 401
    assert client.post("/api/hosted/api-keys", json={}, headers=ORIGIN).status_code == 401


def test_issue_regenerate_revoke_flow(client, env):
    ak, _ = env
    signin(client)
    st = client.get("/api/hosted/api-keys").json()
    assert st["enabled"] and st["tier"] == "free" and st["current"] is None and st["limits"]["free"]["scans_per_hour"] == 10
    r = client.post("/api/hosted/api-keys", json={}, headers=ORIGIN)
    assert r.status_code == 200, r.text
    k1 = r.json()
    assert k1["key"].startswith("jade_beta_1.") and k1["tier"] == "free"
    assert "jade_apikey" in r.headers["set-cookie"] and k1["key"] not in r.headers["set-cookie"]
    assert "httponly" in r.headers["set-cookie"].lower() and "samesite=strict" in r.headers["set-cookie"].lower()
    st = client.get("/api/hosted/api-keys").json()
    assert st["current"]["id"] == k1["id"] and st["current"]["status"] == "active" and k1["key"] not in json.dumps(st)
    assert client.post("/api/v1/scan", headers=B(k1["key"]), json=SCAN).status_code == 200
    k2 = client.post("/api/hosted/api-keys", json={}, headers=ORIGIN).json()  # regenerate
    assert k2["replaced"] == k1["id"] and k2["id"] != k1["id"]
    assert client.get("/api/v1/models", headers=B(k1["key"])).json()["error"]["code"] == "revoked_api_key"
    assert client.get("/api/v1/models", headers=B(k2["key"])).status_code == 200
    r = client.post("/api/hosted/api-keys/revoke", json={}, headers=ORIGIN)
    assert r.status_code == 200 and r.json()["revoked"] == k2["id"]
    assert client.get("/api/v1/models", headers=B(k2["key"])).status_code == 401
    assert client.get("/api/hosted/api-keys").json()["current"] is None
    assert client.get("/api/v1/models", headers=B(STATIC)).status_code == 200  # static key untouched


def test_revoke_pasted_key_and_bad_input(client, env):
    ak, _ = env
    signin(client)
    other = ak.issue("free")
    r = client.post("/api/hosted/api-keys/revoke", json={"key": other["key"]}, headers=ORIGIN)
    assert r.status_code == 200 and r.json()["revoked"] == other["id"]
    assert client.post("/api/hosted/api-keys/revoke", json={"key": STATIC}, headers=ORIGIN).status_code == 400  # static keys are admin only
    assert client.post("/api/hosted/api-keys/revoke", json={}, headers=ORIGIN).status_code == 404
    assert client.post("/api/hosted/api-keys/revoke", json={"key": "x", "extra": 1}, headers=ORIGIN).status_code == 422
    assert client.post("/api/hosted/api-keys", json={}, headers={"Origin": "https://evil.example"}).status_code == 403


def test_no_dummy_checkout_and_keys_stay_free(client):
    """The v2 beta's test-mode checkout minted unlock tokens without payment; it must not exist beside Stripe."""
    signin(client)
    assert client.post("/api/hosted/checkout", json={"plan": "pro"}, headers=ORIGIN).status_code in (404, 405)
    assert client.post("/api/hosted/pro/token", json={"scan_id": "scn_abc"}, headers=ORIGIN).status_code in (404, 405)
    assert client.get("/api/hosted/api-keys").json()["tier"] == "free"
    k = client.post("/api/hosted/api-keys", json={}, headers=ORIGIN).json()
    assert k["key"].startswith("jade_beta_1.") and k["tier"] == "free" and k["limits"]["scans_per_hour"] == 10


def test_issue_rate_limited_per_address(client, monkeypatch):
    monkeypatch.setenv("JADE_APIKEY_ISSUE_PER_HOUR", "2")
    signin(client)
    codes = [client.post("/api/hosted/api-keys", json={}, headers=ORIGIN).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_disabled_without_secret(client, monkeypatch):
    monkeypatch.delenv("JADE_API_SIGNING_SECRET")
    signin(client)
    assert client.get("/api/hosted/api-keys").json()["enabled"] is False
    assert client.post("/api/hosted/api-keys", json={}, headers=ORIGIN).status_code == 503
    assert client.get("/api/v1/models", headers=B(STATIC)).status_code == 200
