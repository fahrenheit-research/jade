"""Git repository scan (URL parsing, guard, extraction, endpoint), dependency awareness, timelines, CBOM and report grade."""
import io
import json
import zipfile
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from jade import gitrepo, hosted, netguard, timelines
from jade.rules import deps

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "samples" / "meridian-payments"
SHA = "b924272f29192e12926b5414546f7c5bfcc9579d"


# ------------------------------------------------------------------ URL parsing

@pytest.mark.parametrize("url,ref,expect", [
    ("https://github.com/auth0/node-jsonwebtoken", None, ("github", "auth0", "node-jsonwebtoken", None)),
    ("github.com/auth0/node-jsonwebtoken.git", None, ("github", "auth0", "node-jsonwebtoken", None)),
    ("https://github.com/pyca/cryptography/tree/46.0.0", None, ("github", "pyca", "cryptography", "46.0.0")),
    ("https://github.com/pyca/cryptography/tree/main/src/rust", None, ("github", "pyca", "cryptography", "main")),
    ("https://github.com/pyca/cryptography", "v1.2", ("github", "pyca", "cryptography", "v1.2")),
    ("https://gitlab.com/gitlab-org/security/gitlab-shell/-/tree/v14.0.0", None, ("gitlab", "gitlab-org/security", "gitlab-shell", "v14.0.0")),
    ("https://bitbucket.org/tutorials/markdowndemo/src/master/", None, ("bitbucket", "tutorials", "markdowndemo", "master")),
])
def test_parse_repo_url(url, ref, expect):
    s = gitrepo.parse_repo_url(url, ref)
    assert (s["provider"], s["owner"], s["repo"], s["ref"]) == expect


@pytest.mark.parametrize("url,ref", [
    ("git@github.com:owner/repo.git", None), ("http://github.com/a/b", None), ("https://example.com/a/b", None),
    ("https://github.com/a", None), ("https://user:pw@github.com/a/b", None), ("https://github.com:8443/a/b", None),
    ("https://github.com/a/b", "../etc"), ("https://github.com/a/b", "main;rm"), ("https://169.254.169.254/a/b", None),
    ("https://github.com/a%2e%2e/b", None), ("", None),
])
def test_parse_repo_url_refused(url, ref):
    with pytest.raises(gitrepo.RepoError):
        gitrepo.parse_repo_url(url, ref)


def test_archive_urls():
    gh = gitrepo.parse_repo_url("https://github.com/o/r")
    assert gitrepo.archive_url(gh) == "https://codeload.github.com/o/r/zip/HEAD"
    gl = gitrepo.parse_repo_url("https://gitlab.com/g/sub/r", "v1.0")
    assert gitrepo.archive_url(gl) == "https://gitlab.com/g/sub/r/-/archive/v1.0/r-v1.0.zip"
    bb = gitrepo.parse_repo_url("https://bitbucket.org/o/r", "main")
    assert gitrepo.archive_url(bb) == "https://bitbucket.org/o/r/get/main.zip"


def test_open_host_refuses_private_addresses(monkeypatch):
    from contextlib import ExitStack
    monkeypatch.setattr(netguard, "raw_getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("10.0.0.5", 443))])
    with ExitStack() as st, pytest.raises(gitrepo.RepoError):
        gitrepo._open_host(st, "codeload.github.com")


def test_open_host_scopes_netguard(monkeypatch):
    from contextlib import ExitStack
    netguard.install()
    monkeypatch.setattr(netguard, "raw_getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("140.82.112.10", 443))])
    with ExitStack() as st:
        gitrepo._open_host(st, "codeload.github.com")
        netguard._check(("140.82.112.10", 443))
    with pytest.raises(PermissionError):
        netguard._check(("140.82.112.10", 443))


# ------------------------------------------------------------------ extraction

def _zip(files: dict[str, bytes], comment: bytes = b"") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
        z.comment = comment
    return buf.getvalue()


def test_extract_caps_and_commit(tmp_path):
    blob = _zip({
        "repo-main/src/app.py": b"import hashlib\nhashlib.md5(b'x')\n",
        "repo-main/node_modules/x/index.js": b"var a = 1;",
        "repo-main/vendor/lib.go": b"package x",
        "repo-main/logo.png": b"\x89PNG\r\n\x1a\n\x00\x00",
        "repo-main/data.bin2": b"abc\x00def",
        "repo-main/big.txt": b"a" * (gitrepo.MAX_FILE_BYTES + 10),
        "repo-main/certs/server.der": b"\x30\x82\x00\x00",
        "repo-main/../evil.txt": b"no",
    }, SHA.encode())
    st = gitrepo.extract(blob, tmp_path)
    assert st["commit"] == SHA
    assert (tmp_path / "src/app.py").exists() and (tmp_path / "certs/server.der").exists()
    assert not (tmp_path / "node_modules").exists() and not (tmp_path / "logo.png").exists()
    assert st["skipped_vendor"] == 2 and st["skipped_binary"] == 2 and st["skipped_large"] == 1
    assert not (tmp_path.parent / "evil.txt").exists()


def test_extract_commit_from_bitbucket_folder(tmp_path):
    st = gitrepo.extract(_zip({"o-r-5b6c39df3196/README.md": b"hi"}), tmp_path)
    assert st["commit"] == "5b6c39df3196"


def test_extract_rejects_empty_and_invalid(tmp_path):
    with pytest.raises(gitrepo.RepoError):
        gitrepo.extract(b"not a zip", tmp_path)
    with pytest.raises(gitrepo.RepoError):
        gitrepo.extract(_zip({"r/a.png": b"\x89PNG\x00"}), tmp_path)


# ------------------------------------------------------------------ endpoint

@pytest.fixture()
def client():
    app = FastAPI()
    app.include_router(hosted.router)
    return TestClient(app)


def _sample_zip() -> bytes:
    files = {f"meridian-{SHA[:7]}/{p.relative_to(SAMPLE).as_posix()}": p.read_bytes() for p in SAMPLE.rglob("*") if p.is_file()}
    return _zip(files, SHA.encode())


def _events(text: str) -> list[dict]:
    return [json.loads(l) for l in text.splitlines() if l.strip()]


def _fake_stream(blob_fn):
    def fake(spec, dest, token=None, username=None, progress=None, deadline=None):
        blob = blob_fn(spec)
        st = gitrepo.extract(blob, dest)
        return {**st, "packed_bytes": len(blob), "skipped_lfs": 0, "skipped_type": 0, "skipped_links": 0, "truncated": None,
                "private": bool(token), "by_kind": {}, "fetch_ms": 1}
    return fake


def test_repo_scan_endpoint(client, monkeypatch):
    monkeypatch.setattr(gitrepo, "stream_fetch", _fake_stream(lambda spec: _sample_zip()))
    r = client.post("/api/hosted/repo-scan", json={"url": "https://github.com/acme/meridian/tree/v2.1", "use_model": False})
    assert r.status_code == 200
    ev = _events(r.text)
    assert ev[0]["type"] == "start" and ev[0]["repo"]["name"] == "acme/meridian"
    res = [e for e in ev if e["type"] == "result"]
    assert res, [e for e in ev if e["type"] == "error"]
    b = res[0]["bundle"]
    assert b["repo"]["commit"] == SHA and b["repo"]["ref"] == "v2.1" and b["repo"]["files"] > 10
    assert b["project"]["git_commit"] == SHA and len(b["findings"]) > 10
    # CBOM for a repository bundle is valid CycloneDX 1.6 and carries the commit and VCS link
    lean = {k: v for k, v in b.items() if k != "sources"}
    c = client.post("/api/hosted/cbom", json=lean)
    assert c.status_code == 200
    bom = c.json()
    _validate_cdx(bom)
    root = bom["metadata"]["component"]
    assert root["version"] == SHA and root["externalReferences"][0]["url"] == "https://github.com/acme/meridian"


def test_repo_scan_errors(client, monkeypatch):
    def nope(spec, dest=None, **kw):
        raise gitrepo.RepoError(gitrepo.NOT_FOUND, 404)
    monkeypatch.setattr(gitrepo, "stream_fetch", nope)
    ev = _events(client.post("/api/hosted/repo-scan", json={"url": "https://github.com/acme/private", "use_model": False}).text)
    err = [e for e in ev if e["type"] == "error"]
    assert err and "private" in err[0]["detail"]
    bad = client.post("/api/hosted/repo-scan", json={"url": "https://evil.example/a/b"})
    assert bad.status_code == 400


def _validate_cdx(bom: dict):
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    err = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom))
    assert err is None, str(err)


# ------------------------------------------------------------------ dependencies

def test_dependency_pq_support():
    by = lambda path, txt: {c.extra["package"]: c.extra["pq"]["status"] for c in deps.scan_manifest(path, txt)}
    assert by("go.mod", "module x\n\ngo 1.22\n") == {"go": "upgrade"}
    assert by("go.mod", "module x\n\ngo 1.24.2\n") == {"go": "supported"}
    assert by("build.gradle", "implementation 'org.bouncycastle:bcprov-jdk18on:1.78.1'") == {"bcprov-jdk18on": "upgrade"}
    assert by("conanfile.txt", "[requires]\nopenssl/3.5.1\n") == {"openssl": "supported"}
    assert by("Dockerfile", "RUN apk add openssl=3.0.15-r0\n") == {"openssl": "upgrade"}
    assert by("Cargo.toml", '[dependencies]\nopenssl = "0.10"\nrustls = "0.23"\n') == {"openssl-rs": "none", "rustls": "check"}
    assert by("pyproject.toml", '[project]\ndependencies = ["cryptography>=41", "liboqs-python==0.12.0"]\n') == {
        "cryptography": "none", "liboqs-python": "supported"}
    lock = json.dumps({"packages": {"": {}, "node_modules/jsonwebtoken": {"version": "8.5.1"}}})
    assert by("package-lock.json", lock) == {"jsonwebtoken": "none"}
    assert by("requirements.txt", "pycryptodome\n") == {"pycryptodome": "none"}


def test_supported_claims_are_sourced():
    for name, (_d, _n, src, pq_from, _o, algs) in deps.KNOWN.items():
        if src and src != "check":
            assert src in deps.PQ_SOURCES and pq_from and algs, name
            assert deps.PQ_SOURCES[src][1].startswith("https://")


def test_dependency_copy_rules():
    for name in deps.KNOWN:
        for v in (None, "0.1", "99.0"):
            pq = deps.pq_support(name, v)
            text = pq["note"] + pq["label"]
            assert "compliant" not in text.lower() and "certified" not in text.lower() and "\u2014" not in text and "~" not in text


# ------------------------------------------------------------------ timelines and copy

def test_timelines(client):
    t = client.get("/api/hosted/timelines").json()
    flat = json.dumps(t)
    for needle in ("After 2030", "After 2035", "1 January 2027", "31 December 2030", "31 December 2031"):
        assert needle in flat
    assert all(s["url"].startswith("https://") for s in t["sources"])
    for bad in ("compliant", "compliance", "certified", "\u2014", "~"):
        assert bad not in flat.lower()
    assert set(t["by_phase"]) == {"quick_wins", "hybrid_tls", "signatures_pki", "long_tail"}


# ------------------------------------------------------------------ website report grade

def test_website_report_uses_site_grade(client, monkeypatch):
    from pypdf import PdfReader
    from jade import sitescan
    import datetime as dt
    from test_site_and_samples import _fake_result
    from jade import siteprobe
    res = _fake_result(False)
    res["cert"]["chain"][0]["not_after"] = "2020-01-01T00:00:00+00:00"
    site = siteprobe.grade("expired.example", "203.0.113.9", res, 100, dt.datetime(2026, 12, 3, tzinfo=dt.timezone.utc))
    site["grade"], site["score"] = "F", 12  # what the console shows
    bundle = sitescan.build_bundle(site, hosted.hosted_settings(False), lambda e: None)
    lean = {k: v for k, v in bundle.items() if k != "sources"}
    for kind in ("board", "engineering"):
        r = client.post(f"/api/hosted/report/{kind}", json=lean)
        assert r.status_code == 200
        text = PdfReader(io.BytesIO(r.content)).pages[0].extract_text()
        assert "WEBSITE SCORE" in text and "12/100" in text.replace(" ", "")
    _validate_cdx(client.post("/api/hosted/cbom", json=lean).json())
