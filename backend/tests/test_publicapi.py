"""Tests for the Jade product API v1 (backend/jade/publicapi.py). Run: cd beta-app && python -m pytest backend/tests/test_publicapi.py -q"""
import importlib
import json
import os
import pathlib
import sys

import httpx
import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
OUT = pathlib.Path(os.environ.get("JADE_SCHEMA_DIR", "/workspace/projects/548c21f9-99e2-4bcb-940e-f983f550e140/files/outputs"))
K1 = "jade_live_" + "a" * 40
K2 = "jade_live_" + "b" * 40

PY_RSA = """from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
import hashlib

def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def digest(data):
    return hashlib.md5(data).hexdigest()

def ok_digest(data):
    return hashlib.sha256(data).hexdigest()
"""
NGINX = """server {
    listen 443 ssl;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA';
    ssl_ecdh_curve prime256v1;
}
"""


@pytest.fixture()
def client(monkeypatch):
    for k in ("JADE_UPSTREAM_URL", "JADE_API_BASE", "JADE_UPSTREAM_SECRET", "JADE_API_KEY", "JADE_CORS_ORIGINS", "JADE_API_RPM",
              "JADE_API_MAX_BYTES", "JADE_API_SCANS_PER_HOUR"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("JADE_API_KEYS", f"{K1}, {K2}")
    monkeypatch.setenv("JADE_HOSTED", "1")
    monkeypatch.setenv("JADE_ACCESS_PIN", "123456")
    monkeypatch.setenv("JADE_BETA_SECRET", "s" * 40)
    monkeypatch.setenv("JADE_OFFLINE_GUARD", "0")
    import jade.publicapi as pa
    pa._hits.clear()
    from starlette.testclient import TestClient
    from jade.main import app as console
    return TestClient(pa.V1(console), base_url="https://jade-fr-beta.vercel.app")


def H(k=K1, **extra):
    return {"Authorization": f"Bearer {k}", **extra}


def validate(doc):
    """Jade contract, official CycloneDX 1.6 schema and cross references (files/outputs/jade_validate.py)."""
    sys.path.insert(0, str(OUT))
    jv = importlib.import_module("jade_validate")
    p = pathlib.Path("/tmp/jadeapi_test_doc.json")
    p.write_text(json.dumps(doc))
    import contextlib, io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = jv.main(str(p))
    assert rc == 0, buf.getvalue()


def test_health_open(client):
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    j = r.json()
    assert j["status"] == "ok" and j["model"] == "jade-v1" and j["model_online"] is False
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["cache-control"] == "no-store"
    assert "x-request-id" in r.headers


def test_auth_errors(client, monkeypatch):
    r = client.post("/api/v1/scan", json={"content": "x"})
    assert r.status_code == 401 and r.json()["error"]["code"] == "missing_api_key"
    r = client.post("/api/v1/scan", json={"content": "x"}, headers=H("jade_live_wrong_wrong_wrong_wrong"))
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_api_key"
    r = client.post("/api/v1/scan", json={"content": "x"}, headers={"Authorization": K1})
    assert r.status_code == 401
    r = client.get("/api/v1/models", headers=H())
    assert r.status_code == 200 and r.json()["data"][0]["id"] == "jade-v1"
    monkeypatch.setenv("JADE_API_KEYS", "")
    r = client.get("/api/v1/models", headers=H())
    assert r.status_code == 503 and r.json()["error"]["code"] == "api_not_configured"


def test_key_rotation(client):
    for k in (K1, K2):
        assert client.get("/api/v1/models", headers=H(k)).status_code == 200


def test_scan_rules_only_valid_contract(client):
    r = client.post("/api/v1/scan", headers=H(), json={"files": [{"path": "app/keys.py", "content": PY_RSA},
                                                                   {"path": "deploy/nginx.conf", "content": NGINX}],
                                                        "use_model": False, "target": "unit-test"})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["object"] == "jade.scan" and j["mode"] == "rules_only"
    doc = j["result"]
    algs = {f["algorithm"] for f in doc["findings"]}
    assert "RSA" in algs and "MD5" in algs
    assert doc["scan"]["target"]["location"] == "unit-test"
    validate(doc)


def test_scan_model_down_returns_503_with_fallback(client, monkeypatch):
    monkeypatch.setenv("JADE_UPSTREAM_URL", "https://127.0.0.1:9")
    monkeypatch.setenv("JADE_UPSTREAM_SECRET", "x" * 32)
    r = client.post("/api/v1/scan", headers=H(), json={"files": [{"path": "a.py", "content": PY_RSA}]})
    assert r.status_code == 503
    j = r.json()
    assert j["error"]["code"] == "model_unavailable" and r.headers.get("retry-after") == "60"
    assert j["fallback"]["mode"] == "rules_only"
    validate(j["fallback"]["result"])


def test_scan_multipart_and_zip(client):
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("src/k.py", PY_RSA)
        z.writestr("../../etc/evil.py", PY_RSA)
    r = client.post("/api/v1/scan", headers=H(), files={"file": ("repo.zip", buf.getvalue(), "application/zip")},
                    data={"options": json.dumps({"use_model": False})})
    assert r.status_code == 200, r.text
    files = {f["file"] for f in r.json()["result"]["findings"]}
    assert "src/k.py" in files and not any(".." in f for f in files)
    validate(r.json()["result"])


def test_scan_certificate_pem(client):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import datetime as dt
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.example.com")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(7)
            .not_valid_before(dt.datetime(2026, 1, 1)).not_valid_after(dt.datetime(2027, 1, 1)).sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    r = client.post("/api/v1/scan", headers=H(), json={"files": [{"path": "certs/api.pem", "content": pem}], "use_model": False})
    assert r.status_code == 200
    assert any(f["category"] == "certificate" for f in r.json()["result"]["findings"])
    validate(r.json()["result"])


def test_scan_input_errors(client, monkeypatch):
    r = client.post("/api/v1/scan", headers=H(), json={})
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_request"
    r = client.post("/api/v1/scan", headers=H(), json={"files": [{"path": f"f{i}.py", "content": "x"} for i in range(26)]})
    assert r.status_code == 400
    r = client.post("/api/v1/scan", headers=H(), json={"files": [{"path": "a.py", "content": "x" * 1_000_001}]})
    assert r.status_code == 413
    r = client.post("/api/v1/scan", headers={**H(), "Content-Type": "text/plain"}, content=b"hello")
    assert r.status_code == 415
    r = client.post("/api/v1/scan", headers={**H(), "Content-Type": "application/json"}, content=b"{not json")
    assert r.status_code == 400
    monkeypatch.setenv("JADE_API_MAX_BYTES", "1000")
    r = client.post("/api/v1/scan", headers=H(), json={"content": "y" * 5000})
    assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"


def test_routes_and_methods(client):
    assert client.get("/api/v1/nope", headers=H()).status_code == 404
    r = client.get("/api/v1/scan", headers=H())
    assert r.status_code == 405 and "POST" in r.headers["allow"]


def test_cors(client, monkeypatch):
    r = client.options("/api/v1/scan", headers={"Origin": "https://jade-fr-beta.vercel.app", "Access-Control-Request-Method": "POST"})
    assert r.status_code == 204 and r.headers["access-control-allow-origin"] == "https://jade-fr-beta.vercel.app"
    r = client.options("/api/v1/scan", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert r.status_code == 403 and "access-control-allow-origin" not in r.headers
    r = client.post("/api/v1/scan", headers=H(Origin="https://evil.example"), json={"content": "x", "use_model": False})
    assert r.status_code == 403 and r.json()["error"]["code"] == "origin_not_allowed"
    monkeypatch.setenv("JADE_CORS_ORIGINS", "https://www.fahrenheitresearch.si")
    r = client.post("/api/v1/scan", headers=H(Origin="https://www.fahrenheitresearch.si"), json={"files": [{"path": "a.py", "content": PY_RSA}], "use_model": False})
    assert r.status_code == 200 and r.headers["access-control-allow-origin"] == "https://www.fahrenheitresearch.si"


def test_rate_limit_per_key(client, monkeypatch):
    monkeypatch.setenv("JADE_API_RPM", "3")
    codes = [client.get("/api/v1/models", headers=H()).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]
    assert client.get("/api/v1/models", headers=H(K2)).status_code == 200  # limits are per key
    r = client.get("/api/v1/models", headers=H())
    assert int(r.headers["retry-after"]) >= 1


def test_chat_validation_and_offline(client):
    ok = {"model": "jade-v1", "messages": [{"role": "user", "content": "Is RSA-2048 quantum safe?"}]}
    assert client.post("/api/v1/chat/completions", headers=H(), json={**ok, "stream": True}).status_code == 400
    assert client.post("/api/v1/chat/completions", headers=H(), json={**ok, "model": "other"}).status_code == 400
    assert client.post("/api/v1/chat/completions", headers=H(), json={"messages": [{"role": "assistant", "content": "x"}]}).status_code == 400
    assert client.post("/api/v1/chat/completions", headers=H(), json={"messages": []}).status_code == 400
    assert client.post("/api/v1/chat/completions", headers=H(), json={**ok, "temperature": 9}).status_code == 400
    r = client.post("/api/v1/chat/completions", headers=H(), json=ok)
    assert r.status_code == 503 and r.json()["error"]["code"] == "model_unavailable"


def test_chat_passthrough_mocked(client, monkeypatch):
    import jade.publicapi as pa
    seen = {}

    def handler(req):
        assert req.headers["authorization"] == "Bearer " + "u" * 32
        body = json.loads(req.content)
        if req.url.path == "/tokenize":
            seen["prompt"] = body["prompt"]
            return httpx.Response(200, json={"count": 20})
        seen["payload"] = body
        return httpx.Response(200, json={"choices": [{"text": " No. Shor's algorithm breaks RSA.", "finish_reason": "stop"}],
                                         "usage": {"prompt_tokens": 20, "completion_tokens": 9, "total_tokens": 29}})
    real = httpx.Client
    monkeypatch.setattr(pa.httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    monkeypatch.setenv("JADE_UPSTREAM_URL", "https://box.example")
    monkeypatch.setenv("JADE_UPSTREAM_SECRET", "u" * 32)
    r = client.post("/api/v1/chat/completions", headers=H(), json={"model": "jade-v1", "max_tokens": 100, "messages": [
        {"role": "system", "content": "Be brief."}, {"role": "user", "content": "Is RSA-2048 quantum safe?"}]})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["object"] == "chat.completion" and j["model"] == "jade-v1"
    assert j["choices"][0]["message"]["content"].startswith("No.") and j["usage"]["total_tokens"] == 29
    assert seen["prompt"] == "### System:\nBe brief.\n\n### Instruction:\nIs RSA-2048 quantum safe?\n\n### Response:\n"
    assert seen["payload"]["max_tokens"] == 100 and seen["payload"]["temperature"] == 0.0


def test_console_untouched(client):
    assert client.get("/api/health").status_code == 200
    r = client.get("/api/hosted/info")
    assert r.status_code == 401  # PIN gate still in front of the console
    assert client.get("/api/v1/health").status_code == 200
