"""v5: streamed large and private repositories, model prioritisation, Certificate Transparency inventory, SBOM and CBOM
import, jade-cli, and the free and full view entitlement."""
import datetime as dt
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from jade import ctlogs, db, entitlement, gitrepo, hosted, hosted_v5, netguard, sbom, scanner
from jade.rules.base import Candidate

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "samples" / "kestrel-health"
SHA = "0123456789abcdef0123456789abcdef01234567"
TOKEN = "ghp_SECRETsecretSECRET1234567890"


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.delenv("JADE_UNLOCK_SECRET", raising=False)
    app = FastAPI()
    app.include_router(hosted.router)
    app.include_router(hosted_v5.router)
    return TestClient(app)


def _events(text):
    return [json.loads(l) for l in text.splitlines() if l.strip()]


def _sample_targz(extra: dict | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT, pax_headers={"comment": SHA}) as tf:
        def add(name, data: bytes):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        for p in sorted(SAMPLE.rglob("*")):
            if p.is_file():
                add(f"kestrel-{SHA[:7]}/{p.relative_to(SAMPLE).as_posix()}", p.read_bytes())
        add(f"kestrel-{SHA[:7]}/node_modules/x/index.js", b"crypto.createHash('md5')")
        add(f"kestrel-{SHA[:7]}/assets/logo.png", b"\x89PNG\x00\x00")
        add(f"kestrel-{SHA[:7]}/big/model.bin.py", b"version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 9\n")
        add(f"kestrel-{SHA[:7]}/README", b"plain text")
        for k, v in (extra or {}).items():
            add(f"kestrel-{SHA[:7]}/{k}", v)
        link = tarfile.TarInfo(f"kestrel-{SHA[:7]}/evil-link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tf.addfile(link)
    return buf.getvalue()


# ------------------------------------------------------------------ 1. large repositories: streamed tar with filtering

def _untar(blob: bytes, dest: Path, chunk=7000) -> dict:
    stats = {"files": 0, "bytes": 0, "entries": 0, "packed_bytes": 0, "skipped_binary": 0, "skipped_vendor": 0, "skipped_large": 0,
             "skipped_limit": 0, "skipped_lfs": 0, "skipped_type": 0, "skipped_links": 0, "commit": None, "truncated": None, "by_kind": {}}
    it = (blob[i:i + chunk] for i in range(0, len(blob), chunk))
    gitrepo._untar(gitrepo._RawStream(it, lambda n: None), dest.resolve(), stats)
    return stats


def test_untar_streams_and_filters(tmp_path):
    st = _untar(_sample_targz(), tmp_path)
    assert st["commit"] == SHA
    assert st["files"] > 15 and st["skipped_vendor"] == 1 and st["skipped_lfs"] == 1 and st["skipped_links"] == 1
    assert st["skipped_type"] >= 1  # the png
    assert not (tmp_path / "node_modules").exists() and not (tmp_path / "evil-link").exists()
    assert (tmp_path / "README").exists() and st["by_kind"].get("certificate", 0) >= 1


def test_untar_stops_at_file_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(gitrepo, "STREAM_MAX_FILES", 5)
    with pytest.raises(gitrepo._Stop) as e:
        _untar(_sample_targz(), tmp_path)
    assert e.value.reason == "files"


def test_tarball_request_urls_and_auth():
    gh = gitrepo.parse_repo_url("https://github.com/o/r", "v1")
    assert gitrepo.tarball_request(gh) == ("https://codeload.github.com/o/r/tar.gz/v1", {})
    url, h = gitrepo.tarball_request(gh, TOKEN)
    assert url == "https://api.github.com/repos/o/r/tarball/v1" and h["Authorization"] == f"Bearer {TOKEN}"
    gl = gitrepo.parse_repo_url("https://gitlab.com/g/sub/r")
    url, h = gitrepo.tarball_request(gl, "glpat-x")
    assert url == "https://gitlab.com/api/v4/projects/g%2Fsub%2Fr/repository/archive.tar.gz" and h == {"PRIVATE-TOKEN": "glpat-x"}
    bb = gitrepo.parse_repo_url("https://bitbucket.org/o/r", "main")
    url, h = gitrepo.tarball_request(bb, "app-pw", "alice")
    assert url == "https://bitbucket.org/o/r/get/main.tar.gz" and h["Authorization"].startswith("Basic ")


class _Recorder:
    """httpx transport that plays the GitHub API redirect to codeload and records the headers each host received."""

    def __init__(self, blob, refuse=False):
        self.blob, self.refuse, self.seen = blob, refuse, []

    def __call__(self, request: httpx.Request):
        self.seen.append((request.url.host, dict(request.headers)))
        if request.url.host == "api.github.com":
            if self.refuse:
                return httpx.Response(401, json={"message": "Bad credentials"})
            return httpx.Response(302, headers={"location": "https://codeload.github.com/o/r/legacy.tar.gz/refs/heads/main?token=TEMP"})
        if request.url.host == "codeload.github.com":
            return httpx.Response(200, content=self.blob)
        return httpx.Response(404)


def _patch_http(monkeypatch, rec):
    real = httpx.Client
    monkeypatch.setattr(gitrepo, "_open_host", lambda stack, host: None)
    monkeypatch.setattr(httpx, "Client", lambda *a, **k: real(*a, **{**k, "transport": httpx.MockTransport(rec)}))


def test_private_repo_token_only_sent_to_api_host(tmp_path, monkeypatch):
    rec = _Recorder(_sample_targz())
    _patch_http(monkeypatch, rec)
    st = gitrepo.stream_fetch(gitrepo.parse_repo_url("https://github.com/o/r"), tmp_path, token=TOKEN)
    assert st["files"] > 15 and st["private"] is True and st["commit"] == SHA
    hosts = [h for h, _ in rec.seen]
    assert hosts == ["api.github.com", "codeload.github.com"]
    assert rec.seen[0][1].get("authorization") == f"Bearer {TOKEN}"
    assert "authorization" not in rec.seen[1][1]  # never forwarded across the redirect
    assert TOKEN not in json.dumps(st)


def test_private_repo_refused_token_message_has_no_token(tmp_path, monkeypatch):
    rec = _Recorder(b"", refuse=True)
    _patch_http(monkeypatch, rec)
    with pytest.raises(gitrepo.RepoError) as e:
        gitrepo.stream_fetch(gitrepo.parse_repo_url("https://github.com/o/r"), tmp_path, token=TOKEN)
    assert "token" in str(e.value).lower() and TOKEN not in str(e.value) and e.value.status == 404


def test_redirect_off_provider_is_refused(tmp_path, monkeypatch):
    def evil(request):
        return httpx.Response(302, headers={"location": "https://evil.example/x.tar.gz"})
    _patch_http(monkeypatch, evil)
    with pytest.raises(gitrepo.RepoError):
        gitrepo.stream_fetch(gitrepo.parse_repo_url("https://github.com/o/r"), tmp_path)


def test_repo_scan_endpoint_with_token_never_echoes_it(client, monkeypatch):
    seen = {}

    def fake(spec, dest, token=None, username=None, progress=None, deadline=None):
        seen["token"] = token
        return _untar(_sample_targz(), dest) | {"packed_bytes": 1000, "private": bool(token), "fetch_ms": 5}
    monkeypatch.setattr(gitrepo, "stream_fetch", fake)
    r = client.post("/api/hosted/repo-scan", json={"url": "https://github.com/acme/kestrel", "use_model": False, "token": TOKEN})
    assert r.status_code == 200 and seen["token"] == TOKEN
    assert TOKEN not in r.text
    res = [e for e in _events(r.text) if e["type"] == "result"][0]
    assert res["bundle"]["repo"]["private"] is True and res["bundle"]["repo"]["commit"] == SHA
    assert res["free"]["scope"]["repository"]["private"] is True
    bad = client.post("/api/hosted/repo-scan", json={"url": "https://github.com/acme/k", "token": "has space"})
    assert bad.status_code == 400 and "has space" not in bad.text


def test_prioritise_orders_distinct_high_severity_first():
    def c(rule, sev, line, alg="RSA"):
        return Candidate(rule_id=rule, file="a.py", line_start=line, line_end=line, language="python", category="code",
                         algorithm=alg, usage="signature", title=rule, message="", suggested_fix="", severity=sev)
    cands = [c("r.low", "low", 1, "MD5"), c("r.rsa", "high", 2), c("r.rsa", "high", 3), c("r.crit", "critical", 4, "DES"), c("r.rsa", "high", 5)]
    order = [x.line_start for x in scanner.prioritise(cands)]
    assert order[:3] == [4, 2, 1] and set(order[3:]) == {3, 5}


def test_model_review_cap_labels_rule_reviewed(monkeypatch):
    from jade import db, model
    calls = []
    monkeypatch.setattr(model, "review", lambda client, c, lines, text: calls.append(c.id) or {**model.rules_only(c), "source": "model", "calls": 1, "note": None})

    class FakeClient:
        def __init__(self, s): pass
        def ping(self): return {"ok": True}
        def close(self): pass
    monkeypatch.setattr(model, "ModelClient", FakeClient)
    settings = {**hosted.hosted_settings(False), "model_enabled": True, "model_review_cap": 5, "model_name": "fake"}
    with db.ephemeral():
        pid = db.new_id("prj")
        with db.tx() as cx:
            cx.execute("INSERT INTO projects(id, name, source_type, source_path, created_at) VALUES(?,?,?,?,?)", (pid, "k", "folder", str(SAMPLE), db.now()))
        project = db.row(db.conn().execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone())
        sid = db.new_id("scan")
        with db.tx() as cx:
            cx.execute("INSERT INTO scans(id, project_id, status, phase, started_at) VALUES(?,?,?,?,?)", (sid, pid, "running", "walking", db.now()))
        monkeypatch.setattr(scanner.plan, "generate", lambda *a, **k: None)
        scanner._execute(sid, project, settings)
        rows = [db.row(r) for r in db.conn().execute("SELECT * FROM findings WHERE scan_id=?", (sid,))]
    assert len(calls) == 5 and len(rows) > 5
    labelled = [r for r in rows if (r["extra"] or {}).get("review") == "rules"]
    assert len(labelled) == len(rows) - 5 and all(r["model_note"].startswith("Rule-reviewed") for r in labelled)


# ------------------------------------------------------------------ 2. Certificate Transparency

NOW = dt.datetime(2026, 12, 4, tzinfo=dt.timezone.utc)
ROWS = [
    {"issuer_ca_id": 1, "issuer_name": "C=US, O=Let's Encrypt, CN=R13", "common_name": "example.org", "name_value": "example.org\nwww.example.org",
     "id": 11, "not_before": "2026-11-01T00:00:00", "not_after": "2027-01-30T00:00:00", "serial_number": "aa"},
    {"issuer_ca_id": 1, "issuer_name": "C=US, O=Let's Encrypt, CN=R13", "common_name": "example.org", "name_value": "example.org\nwww.example.org",
     "id": 10, "not_before": "2026-11-01T00:00:00", "not_after": "2027-01-30T00:00:00", "serial_number": "AA"},  # precert twin
    {"issuer_ca_id": 2, "issuer_name": "C=US, O=Google Trust Services, CN=WE1", "common_name": "*.api.example.org", "name_value": "*.api.example.org",
     "id": 12, "not_before": "2026-11-20T00:00:00", "not_after": "2026-12-20T00:00:00", "serial_number": "bb"},
    {"issuer_ca_id": 3, "issuer_name": "C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1", "common_name": "old.example.org",
     "name_value": "old.example.org", "id": 13, "not_before": "2025-01-01T00:00:00", "not_after": "2026-01-01T00:00:00", "serial_number": "cc"},  # expired
    {"issuer_ca_id": 4, "issuer_name": "C=US, O=Other CA, CN=Other", "common_name": "evil.com", "name_value": "evil.com", "id": 14,
     "not_before": "2026-11-01T00:00:00", "not_after": "2027-01-01T00:00:00", "serial_number": "dd"},  # not our domain
]


def test_ct_summarise_dedupes_and_counts():
    s = ctlogs.summarise(ROWS, "example.org", NOW)
    assert s["total"] == 2 and s["wildcards"] == 1 and s["issuer_count"] == 2 and s["expiring_30d"] == 1
    assert s["certs"][0]["id"] == 12 and {c["id"] for c in s["certs"]} == {11, 12}
    assert s["key_families_inferred"] == {"RSA": 1, "ECDSA": 1}


@pytest.mark.parametrize("issuer,hint", [("C=US, O=Let's Encrypt, CN=E7", "ECDSA"), ("C=US, O=Let's Encrypt, CN=YR2", "RSA"),
                                         ("C=US, O=Google Trust Services, CN=WR1", "RSA"), ("CN=Sectigo ECC Domain Validation", "ECDSA"),
                                         ("CN=Cloudflare TLS Issuing RSA CA 4", "RSA"), ("CN=Some CA", None)])
def test_ct_key_hint(issuer, hint):
    assert ctlogs.key_hint(issuer) == hint


def _pem(key="rsa", bits=2048) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID
    k = rsa.generate_private_key(65537, bits) if key == "rsa" else ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.org")])
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(7)
         .not_valid_before(NOW).not_valid_after(NOW + dt.timedelta(days=90)).sign(k, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.PEM)


def _ct_client(rows_status=(200,), pems=None):
    state = {"n": 0}

    def handler(request):
        if request.url.params.get("output") == "json":
            st = rows_status[min(state["n"], len(rows_status) - 1)]
            state["n"] += 1
            return httpx.Response(st, json=ROWS) if st == 200 else httpx.Response(st, text="busy")
        cid = int(request.url.params["d"])
        return httpx.Response(200, content=(pems or {}).get(cid, _pem()))
    return httpx.Client(transport=httpx.MockTransport(handler)), state


def test_ct_lookup_retries_then_succeeds(monkeypatch):
    monkeypatch.setattr(ctlogs.time, "sleep", lambda s: None)
    cl, state = _ct_client((502, 200), {12: _pem("ec")})
    r = ctlogs.lookup("example.org", client=cl, now=NOW)
    assert state["n"] == 2 and r["status"] == "ok" and r["sampled"] == 2
    assert r["key_types"] == {"RSA-2048": 1, "ECDSA-256": 1} and "sha256WithRSAEncryption" in r["signature_algorithms"]
    lines = ctlogs.evidence_lines(r)
    cands = ctlogs.candidates(r, "example.org/ct-certificates.txt", lines)
    rules = {c.rule_id for c in cands}
    assert {"ct.key.rsa", "ct.key.ecdsa", "ct.wildcard", "ct.expiry"} <= rules
    assert all(c.severity in ("info", "low", "medium", "high", "critical") for c in cands)


def test_ct_lookup_graceful_skip(monkeypatch):
    monkeypatch.setattr(ctlogs.time, "sleep", lambda s: None)
    cl, state = _ct_client((502, 503))
    r = ctlogs.lookup("example.org", client=cl, now=NOW)
    assert r["status"] == "unavailable" and state["n"] == 2 and "skipped" in r["reason"]
    assert ctlogs.candidates(r, "x", ctlogs.evidence_lines(r)) == []


def test_ct_netguard_opens_crtsh_only_during_lookup(monkeypatch):
    netguard.install()
    monkeypatch.setattr(netguard, "raw_getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("91.199.212.73", 443))])
    from contextlib import ExitStack
    with ExitStack() as st:
        ctlogs._open_crtsh(st)
        assert ("91.199.212.73", 443) in netguard._site_targets
    assert ("91.199.212.73", 443) not in netguard._site_targets
    monkeypatch.setattr(netguard, "raw_getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("10.1.2.3", 443))])
    with ExitStack() as st, pytest.raises(ctlogs.CTError):
        ctlogs._open_crtsh(st)


def test_site_bundle_with_ct_and_cbom(monkeypatch):
    from jade import cbom, db, sitescan
    site = _fake_site()
    monkeypatch.setattr(ctlogs.time, "sleep", lambda s: None)
    cl, _ = _ct_client((200,))
    site["ct"] = ctlogs.lookup("example.org", client=cl, now=NOW)
    b = sitescan.build_bundle(site, hosted.hosted_settings(False))
    ct_path = f"{site['domain']}/ct-certificates.txt"
    assert site["domain"] == "demo.example"
    assert ct_path in b["sources"] and any(f["rule_id"].startswith("ct.") for f in b["findings"])
    with db.ephemeral():
        p = hosted.rehydrate(hosted.BundleIn(**{k: b[k] for k in hosted.BUNDLE_KEYS if k in b}))
        bom = cbom.cyclonedx(p, site=b["site"])
    from tests.test_repo_deps_cbom import _validate_cdx
    _validate_cdx(bom)
    assert any(c["bom-ref"].startswith("crypto:certificate:ct:") for c in bom["components"])


# ------------------------------------------------------------------ 4. SBOM import

CDX_JSON = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"name": "payments-api"}},
    "components": [
        {"type": "library", "name": "cryptography", "version": "41.0.7", "purl": "pkg:pypi/cryptography@41.0.7"},
        {"type": "library", "group": "org.bouncycastle", "name": "bcprov-jdk18on", "version": "1.80", "purl": "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.80"},
        {"type": "library", "name": "stdlib", "version": "go1.22.4", "purl": "pkg:golang/stdlib@go1.22.4"},
        {"type": "library", "name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"},
        {"type": "cryptographic-asset", "name": "RSA-2048", "bom-ref": "a1",
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke", "parameterSetIdentifier": "2048"}}},
        {"type": "cryptographic-asset", "name": "ML-KEM-768", "bom-ref": "a2",
         "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "kem"}}},
        {"type": "cryptographic-asset", "name": "tls", "bom-ref": "p1",
         "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.1"}},
         "evidence": {"occurrences": [{"location": "deploy/nginx.conf", "line": 12}]}},
    ],
}
CDX_XML = """<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="library"><name>openssl</name><version>3.0.13</version><purl>pkg:deb/ubuntu/openssl@3.0.13</purl></component>
    <component type="cryptographic-asset" bom-ref="x"><name>SHA-1</name>
      <cryptoProperties><assetType>algorithm</assetType><algorithmProperties><primitive>hash</primitive></algorithmProperties></cryptoProperties>
    </component>
  </components>
</bom>"""
SPDX_JSON = {"spdxVersion": "SPDX-2.3", "name": "img", "packages": [
    {"SPDXID": "SPDXRef-1", "name": "libssl3", "versionInfo": "3.0.2-0ubuntu1.15",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.15"}]},
    {"SPDXID": "SPDXRef-2", "name": "jsonwebtoken", "versionInfo": "8.5.1"}]}
SPDX_TV = """SPDXVersion: SPDX-2.3
DocumentName: service
PackageName: golang.org/x/crypto
SPDXID: SPDXRef-Package-1
PackageVersion: v0.17.0
ExternalRef: PACKAGE-MANAGER purl pkg:golang/golang.org/x/crypto@v0.17.0
PackageName: bcprov-jdk15on
PackageVersion: 1.70
"""


@pytest.mark.parametrize("text,kind", [(json.dumps(CDX_JSON), "cyclonedx-json"), (CDX_XML, "cyclonedx-xml"),
                                       (json.dumps(SPDX_JSON), "spdx-json"), (SPDX_TV, "spdx-tv")])
def test_sbom_detect_and_parse(text, kind):
    d = sbom.parse(text)
    assert d["detected"] == kind and d["components"]


def test_sbom_mapping_and_findings():
    d = sbom.parse(json.dumps(CDX_JSON))
    cands, files, stats = sbom.build_candidates(d, "payments.cdx.json")
    by = {c.rule_id: c for c in cands}
    assert stats["crypto_libraries"] == 3 and stats["crypto_assets"] == 3
    assert by["dep.bcprov-jdk18on"].extra["pq"]["status"] == "supported"
    assert by["dep.go"].extra["pq"]["status"] == "upgrade"  # Go 1.22 predates ML-KEM in 1.24
    assert by["bom.rsa"].quantum_vulnerable and by["bom.rsa"].key_size == 2048
    assert by["bom.ml-kem-768"].severity == "info" and not by["bom.ml-kem-768"].quantum_vulnerable
    tls = by["bom.tls-1-1"]
    assert tls.file == "deploy/nginx.conf" and tls.line_start == 12
    d2 = sbom.parse(json.dumps(SPDX_JSON))
    c2, _, _ = sbom.build_candidates(d2, "img.spdx.json")
    assert {c.rule_id for c in c2} == {"dep.openssl", "dep.jsonwebtoken"}
    assert next(c for c in c2 if c.rule_id == "dep.openssl").extra["version"] == "3.0.2"


def test_sbom_rejects_entities_and_junk():
    with pytest.raises(sbom.ImportError_):
        sbom.parse('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><bom xmlns="http://cyclonedx.org/schema/bom/1.6"/>')
    with pytest.raises(sbom.ImportError_):
        sbom.parse('{"hello": 1}')
    with pytest.raises(sbom.ImportError_):
        sbom.parse("just text")


def test_sbom_import_endpoint_multipart_and_body(client):
    r = client.post("/api/hosted/sbom-import", files={"file": ("payments.cdx.json", json.dumps(CDX_JSON), "application/json")})
    assert r.status_code == 200, r.text
    ev = r.json()
    assert ev["type"] == "result" and ev["free"]["scope"]["kind"] == "sbom" and ev["free"]["grade"]
    assert len(ev["free"]["top_findings"]) == 3 and ev["bundle"]["import"]["crypto_libraries"] == 3
    r2 = client.post("/api/hosted/sbom-import", content=SPDX_TV, headers={"content-type": "text/plain"})
    assert r2.status_code == 200 and r2.json()["bundle"]["import"]["format"] == "SPDX tag-value"
    r3 = client.post("/api/hosted/sbom-import", files={"file": ("x.json", '{"bomFormat": "CycloneDX", "components": []}', "application/json")})
    assert r3.status_code == 422


# ------------------------------------------------------------------ 5. jade-cli and CBOM import

def _cli_cbom(tmp_path, *extra) -> dict:
    out = tmp_path / "k.cbom.json"
    cli = ROOT / "cli"
    subprocess.run([sys.executable, str(cli / "build.py"), str(tmp_path / "dist")], check=True, capture_output=True)
    pyz = tmp_path / "dist" / "jade-cli.pyz"
    r = subprocess.run([sys.executable, str(pyz), "scan", str(SAMPLE), "-o", str(out), "--json", "-q", *extra], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    summary = json.loads(r.stdout)
    assert summary["findings"] > 20
    return json.loads(out.read_text())


def test_cli_builds_and_writes_valid_cbom(tmp_path):
    bom = _cli_cbom(tmp_path)
    from tests.test_repo_deps_cbom import _validate_cdx
    _validate_cdx(bom)
    assert (tmp_path / "dist" / "jade_cli-0.5.0-py3-none-any.whl").exists()
    assets = [c for c in bom["components"] if c["type"] == "cryptographic-asset"]
    assert assets and any("evidence" in c for c in assets)
    assert not any("snippet" in json.dumps(c) for c in assets)  # no code in the CBOM


def test_cli_no_paths(tmp_path):
    bom = _cli_cbom(tmp_path, "--no-paths")
    assert not any("evidence" in c for c in bom["components"])
    assert not any(p["name"] == "jade:manifest" for c in bom["components"] for p in c.get("properties", []))


def test_cbom_import_round_trip(client, tmp_path):
    bom = _cli_cbom(tmp_path)
    r = client.post("/api/hosted/cbom-import", content=json.dumps(bom), headers={"content-type": "application/json"})
    assert r.status_code == 200, r.text
    ev = r.json()
    b = ev["bundle"]
    assert b["import"]["kind"] == "cbom" and b["import"]["from_jade_cli"] is True
    assert len(b["findings"]) > 20 and ev["free"]["grade"] in "ABCDEF"
    files = {f["data"]["file"] for f in b["findings"]}
    assert any(f.startswith("services/") or "/" in f for f in files)
    assert not b["sources"].get("services/records-api/src/main/java/com/kestrel/records/crypto/KeyWrap.java")
    plain = client.post("/api/hosted/cbom-import", content=json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": "cryptography", "version": "41.0.0"}]}), headers={"content-type": "application/json"})
    assert plain.status_code == 422


def test_cli_download_route(client):
    r = client.get("/api/hosted/cli/jade-cli.pyz")
    assert r.status_code == 200 and r.content[:2] == b"#!"
    assert client.get("/api/hosted/cli/..%2Fhosted.py").status_code == 404


# ------------------------------------------------------------------ 6. entitlement

def _site_bundle():
    from jade import sitescan
    return sitescan.build_bundle(_fake_site(), hosted.hosted_settings(False))


def _fake_site():
    from jade import siteprobe
    from tests.test_site_and_samples import _fake_result
    return siteprobe.grade("demo.example", "203.0.113.9", _fake_result(False), 100, dt.datetime(2026, 12, 3, tzinfo=dt.timezone.utc))


def test_seal_round_trip_and_tamper(monkeypatch):
    monkeypatch.setenv("JADE_UNLOCK_SECRET", "s3cret")
    b = {"scan": {"id": "scan_abc"}, "findings": [{"id": "x"}], "sources": {"a.py": ["print(1)"]}}
    s = entitlement.seal(b)
    assert "print(1)" not in s and entitlement.sealed_scan_id(s) == "scan_abc"
    assert entitlement.unseal(s) == b
    pre, sid, body = s.split(".", 2)
    with pytest.raises(entitlement.EntitlementError):
        entitlement.unseal(f"{pre}.scan_other.{body}")  # scan id is bound into the AEAD
    monkeypatch.setenv("JADE_UNLOCK_SECRET", "different")
    with pytest.raises(entitlement.EntitlementError):
        entitlement.unseal(s)


def test_unlock_tokens(monkeypatch):
    monkeypatch.setenv("JADE_UNLOCK_SECRET", "s3cret")
    t = entitlement.mint("scan_abc")["token"]
    assert entitlement.token_ok(t, "scan_abc") and not entitlement.token_ok(t, "scan_xyz")
    assert not entitlement.token_ok(t[:-2] + "AA", "scan_abc")
    expired = entitlement.mint("scan_abc", 1)["token"].split(".")
    expired[2] = "1000"
    assert not entitlement.token_ok(".".join(expired), "scan_abc")
    monkeypatch.delenv("JADE_UNLOCK_SECRET")
    assert entitlement.unlocked(None, "scan_abc")  # dev mode: the PIN gate already applies


def test_free_view_shape():
    b = _site_bundle()
    ev = hosted.result_event(b)
    f = ev["free"]
    assert set(f) >= {"grade", "score", "verdict", "scope", "top_findings", "locked_sections"}
    assert f["grade"] == b["site"]["grade"] and len(f["top_findings"]) <= 3 and f["scope"]["kind"] == "website"
    assert ev["bundle"] is b and ev["locked"] is False  # dev mode keeps today's console working


def test_enforced_mode_withholds_full_data(client, monkeypatch):
    monkeypatch.setenv("JADE_UNLOCK_SECRET", "s3cret")
    monkeypatch.setenv("JADE_ACCESS_PIN", "123456")
    monkeypatch.setenv("JADE_TEAM_UNLOCK_PIN", "venus-884")
    ev = hosted.result_event(_site_bundle())
    assert "bundle" not in ev and ev["locked"] is True and ev["sealed"].startswith("js1.")
    sid = ev["free"]["scan_id"]
    # locked: full view and the legacy routes refuse
    assert client.post("/api/hosted/full", json={"sealed": ev["sealed"]}).status_code == 402
    assert client.post("/api/hosted/full/cbom", json={"sealed": ev["sealed"]}).status_code == 402
    # admin mint needs the PIN
    assert client.post("/api/hosted/unlock/mint", json={"scan_id": sid, "pin": "000000"}).status_code == 401
    tok = client.post("/api/hosted/unlock/mint", json={"scan_id": sid, "pin": "venus-884"}).json()["token"]
    full = client.post("/api/hosted/full", json={"sealed": ev["sealed"], "unlock_token": tok})
    assert full.status_code == 200 and full.json()["bundle"]["scan"]["id"] == sid
    bundle = full.json()["bundle"]
    lean = {k: v for k, v in bundle.items() if k != "sources"}
    assert client.post("/api/hosted/cbom", json=lean).status_code == 402
    assert client.post("/api/hosted/cbom", json=lean, headers={"X-Jade-Unlock": tok}).status_code == 200
    # actions on the sealed result, with an edit applied
    fid = bundle["findings"][0]["id"]
    d = client.post("/api/hosted/full/derive", json={"sealed": ev["sealed"], "unlock_token": tok,
                                                     "edits": {"findings": {fid: {"status": "accepted"}}}})
    assert d.status_code == 200 and "risk" in d.json()
    pdf = client.post("/api/hosted/full/report?kind=board", json={"sealed": ev["sealed"]}, headers={"X-Jade-Unlock": tok})
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    # a token for another scan does not open this one
    other = client.post("/api/hosted/unlock/mint", json={"scan_id": "scan_other", "pin": "venus-884"}).json()["token"]
    assert client.post("/api/hosted/full", json={"sealed": ev["sealed"], "unlock_token": other}).status_code == 402


def test_the_team_pin_is_not_the_console_pin(client, monkeypatch):
    """Everyone who can reach the console knows the access PIN. If that PIN also minted unlock
    tokens, anyone who can run a scan could unlock its report for nothing."""
    monkeypatch.setenv("JADE_UNLOCK_SECRET", "s3cret")
    monkeypatch.setenv("JADE_ACCESS_PIN", "123456")
    monkeypatch.setenv("JADE_TEAM_UNLOCK_PIN", "venus-884")
    sid = hosted.result_event(_site_bundle())["free"]["scan_id"]
    assert client.post("/api/hosted/unlock/mint", json={"scan_id": sid, "pin": "123456"}).status_code == 401
    ok = client.post("/api/hosted/unlock/mint", json={"scan_id": sid, "pin": "venus-884"})
    assert ok.status_code == 200 and entitlement.token_ok(ok.json()["token"], sid)


def test_team_unlock_is_off_unless_its_own_pin_is_set(client, monkeypatch):
    """No fallback to the access PIN: unset means the courtesy unlock simply does not exist."""
    monkeypatch.setenv("JADE_UNLOCK_SECRET", "s3cret")
    monkeypatch.setenv("JADE_ACCESS_PIN", "123456")
    monkeypatch.delenv("JADE_TEAM_UNLOCK_PIN", raising=False)
    sid = hosted.result_event(_site_bundle())["free"]["scan_id"]
    assert client.post("/api/hosted/unlock/mint", json={"scan_id": sid, "pin": "123456"}).status_code == 503


def test_the_hosted_deployment_cannot_serve_results_with_the_paywall_off(monkeypatch):
    """Every entitlement check in the codebase keys off enforced(), so one missing environment
    variable used to switch the whole paywall off at once, silently, and give the full report away.
    In the hosted deployment the paywall holds whether or not the secret survived the last deploy."""
    monkeypatch.delenv("JADE_UNLOCK_SECRET", raising=False)
    monkeypatch.setattr(db, "HOSTED", True)
    assert entitlement.enforced() is True
    ev = hosted.result_event(_site_bundle())
    assert "bundle" not in ev and ev["locked"] is True and ev["sealed"].startswith("js1.")


def test_running_jade_yourself_without_the_secret_still_opens_everything(monkeypatch):
    """The offline console is the product for people who run Jade on their own machine. The paywall
    is a hosted-deployment concern and must not appear there."""
    monkeypatch.delenv("JADE_UNLOCK_SECRET", raising=False)
    monkeypatch.setattr(db, "HOSTED", False)
    assert entitlement.enforced() is False
    assert hosted.result_event(_site_bundle())["locked"] is False


def test_hosted_without_the_unlock_secret_locks_everyone_out_rather_than_in(client, monkeypatch):
    """Fail closed, not open. Without JADE_UNLOCK_SECRET the signing key falls back to a derivation
    from the console access PIN, which everyone who uses the console knows, so it must not be used to
    sign a paid entitlement. Refusing to mint locks the report away from everybody, including us,
    which is the right way round: the alternative is a paywall anyone with the PIN can forge."""
    monkeypatch.delenv("JADE_UNLOCK_SECRET", raising=False)
    monkeypatch.setenv("JADE_ACCESS_PIN", "123456")
    monkeypatch.setenv("JADE_TEAM_UNLOCK_PIN", "venus-884")
    monkeypatch.setattr(db, "HOSTED", True)
    sid = hosted.result_event(_site_bundle())["free"]["scan_id"]
    assert client.post("/api/hosted/unlock/mint", json={"scan_id": sid, "pin": "venus-884"}).status_code == 503


def test_a_token_forged_from_the_fallback_key_is_not_accepted(monkeypatch):
    """The whole point of refusing to mint is that such a token must not verify either."""
    monkeypatch.delenv("JADE_UNLOCK_SECRET", raising=False)
    monkeypatch.setenv("JADE_ACCESS_PIN", "123456")
    monkeypatch.setattr(db, "HOSTED", False)
    forged = entitlement.mint("scan_abc")["token"]        # mintable while running locally
    assert entitlement.token_ok(forged, "scan_abc")
    monkeypatch.setattr(db, "HOSTED", True)               # same key, but now a hosted deployment
    assert not entitlement.token_ok(forged, "scan_abc")


def test_dev_mode_full_endpoints_open(client):
    ev = hosted.result_event(_site_bundle())
    assert client.post("/api/hosted/full", json={"sealed": ev["sealed"]}).status_code == 200
    assert client.get("/api/hosted/entitlement").json()["mode"] == "dev"


@pytest.mark.parametrize("comp,expect", [
    ({"name": "bcpkix-jdk15on", "version": "1.62", "purl": "pkg:maven/org.bouncycastle/bcpkix-jdk15on@1.62"}, ("bcpkix-jdk15on", "1.62")),
    ({"name": "openssl-libs", "version": "3.0.7-27.el9", "purl": "pkg:rpm/redhat/openssl-libs@3.0.7-27.el9"}, ("openssl", "3.0.7-27.el9")),
    ({"name": "golang.org/x/crypto", "version": "v0.31.0", "purl": "pkg:golang/golang.org/x/crypto@v0.31.0"}, ("golang.org/x/crypto", "v0.31.0")),
    ({"name": "openssl-sys", "version": "0.9.100", "purl": "pkg:cargo/openssl-sys@0.9.100"}, ("openssl-rs", "0.9.100")),
    ({"name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"}, None),
])
def test_sbom_component_mapping(comp, expect):
    assert sbom.map_component(comp) == expect


# ------------------------------------------------------------------ v6: Cert Spotter fallback

CS_ITEMS = [
    {"id": "101", "tbs_sha256": "aa", "cert_sha256": "c1", "dns_names": ["*.example.org", "example.org"],
     "pubkey": {"type": "ecdsa", "bit_length": 256}, "issuer": {"name": "C=US, O=Let's Encrypt, CN=E7", "pubkey_sha256": "i1"},
     "not_before": "2026-11-20T00:00:00Z", "not_after": "2026-12-20T00:00:00Z", "revoked": False},
    {"id": "102", "tbs_sha256": "bb", "cert_sha256": "c2", "dns_names": ["api.example.org"],
     "pubkey": {"type": "rsa", "bit_length": 2048}, "issuer": {"name": "C=US, O=Let's Encrypt, CN=R13", "pubkey_sha256": "i2"},
     "not_before": "2026-11-01T00:00:00Z", "not_after": "2027-01-30T00:00:00Z", "revoked": False},
    {"id": "103", "tbs_sha256": "cc", "cert_sha256": "c3", "dns_names": ["old.example.org"],
     "pubkey": {"type": "rsa", "bit_length": 2048}, "issuer": {"name": "C=US, O=Let's Encrypt, CN=R13", "pubkey_sha256": "i2"},
     "not_before": "2025-01-01T00:00:00Z", "not_after": "2025-04-01T00:00:00Z", "revoked": False},
]


def _cs_client(status=200):
    seen = {"n": 0}

    def handler(request):
        seen["n"] += 1
        assert request.url.host == "api.certspotter.com" and "authorization" not in request.headers
        return httpx.Response(status, json=CS_ITEMS) if status == 200 else httpx.Response(status, text="slow down")
    return httpx.Client(transport=httpx.MockTransport(handler)), seen


def test_certspotter_fallback_when_crtsh_fails(monkeypatch):
    monkeypatch.setattr(ctlogs.time, "sleep", lambda s: None)
    cl, _ = _ct_client((502, 503))
    cs, seen = _cs_client()
    r = ctlogs.lookup("example.org", client=cl, cs_client=cs, now=NOW)
    assert r["status"] == "ok" and r["source"] == "certspotter" and r["fallback_from"] == "crt.sh" and seen["n"] == 1
    assert r["total"] == 2 and r["key_types"] == {"ECDSA-256": 1, "RSA-2048": 1} and r["wildcards"] == 1
    assert r["key_families_inferred"] == {} and r["key_families_measured"] == {"ECDSA": 1, "RSA": 1}
    lines = ctlogs.evidence_lines(r)
    assert "Cert Spotter" in lines[0]
    cands = ctlogs.candidates(r, "example.org/ct-certificates.txt", lines)
    assert {"ct.key.rsa", "ct.key.ecdsa", "ct.wildcard"} <= {c.rule_id for c in cands}
    assert not any((c.extra or {}).get("inferred") for c in cands)


def test_certspotter_failure_is_graceful(monkeypatch):
    monkeypatch.setattr(ctlogs.time, "sleep", lambda s: None)
    cl, _ = _ct_client((502, 503))
    cs, _ = _cs_client(429)
    r = ctlogs.lookup("example.org", client=cl, cs_client=cs, now=NOW)
    assert r["status"] == "unavailable" and "Cert Spotter" in r["reason"]


def test_ct_budget_is_tight():
    assert ctlogs.TOTAL_BUDGET <= 25 and ctlogs.LIST_TIMEOUT <= 12 and ctlogs.CS_RESERVE < ctlogs.TOTAL_BUDGET
