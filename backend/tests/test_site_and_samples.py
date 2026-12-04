"""Website scan guard, grading and finding shape; demo samples; relaxed explanation guard."""
from pathlib import Path

import pytest

from jade import netguard, siteprobe, sitescan
from jade.rules import run_prepass
from jade.rules.base import Candidate

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("raw", ["localhost", "10.0.0.1", "169.254.169.254", "http://169.254.169.254/latest/meta-data", "[::1]",
                                 "127.0.0.1", "0x7f000001", "2130706433", "metadata.google.internal", "printer.local",
                                 "ftp://example.org", "example.org:8443", "user@example.org", ""])
def test_target_refused(raw):
    with pytest.raises(siteprobe.SiteError):
        siteprobe.normalise_target(raw)


def test_target_normalised():
    assert siteprobe.normalise_target("https://Www.Example.org/path?q=1") == "www.example.org"
    assert siteprobe.normalise_target("example.org:443") == "example.org"


@pytest.mark.parametrize("ip,ok", [("8.8.8.8", True), ("10.1.2.3", False), ("127.0.0.1", False), ("169.254.169.254", False),
                                   ("100.64.0.1", False), ("192.168.1.1", False), ("::1", False), ("fe80::1", False),
                                   ("fd00::1", False), ("::ffff:127.0.0.1", False), ("2606:4700::6810:84e5", True), ("224.0.0.1", False)])
def test_public_ip(ip, ok):
    assert siteprobe.is_public_ip(ip) is ok


def test_allow_target_is_scoped():
    netguard.install()
    with netguard.allow_target("203.0.113.9", 443):
        netguard._check(("203.0.113.9", 443))           # allowed inside the scope
        with pytest.raises(PermissionError):
            netguard._check(("203.0.113.9", 22))        # other ports stay blocked
    with pytest.raises(PermissionError):
        netguard._check(("203.0.113.9", 443))           # and the address is blocked again afterwards


def _fake_result(pq: bool):
    leaf = {"subject": "demo.example", "issuer": "Demo CA", "self_signed": False, "is_ca": False, "key_algorithm": "ECDSA",
            "key_size": 256, "curve": "secp256r1", "signature_algorithm": "ecdsa-with-SHA256", "signature_oid": "1.2.840.10045.4.3.2",
            "signature_hash": "SHA-256", "not_before": "2026-10-01T00:00:00+00:00", "not_after": "2027-03-01T00:00:00+00:00", "serial": "01"}
    return {"v10": True, "v11": False, "v12": True, "v13": True, "mlkem": pq, "p256mlkem": False, "p384mlkem": False, "kyber": False,
            "pref": {"kind": "hello_retry_request" if pq else "server_hello", "group": 0x11EC if pq else 0x001D, "cipher": 0x1301},
            "weak": 0x000A, "rsakex": None,
            "cert": {"chain": [leaf], "protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "authorized": True, "auth_error": None},
            "http": {"status": "HTTP/1.1 200 OK", "headers": {"strict-transport-security": "max-age=63072000"}}}


def test_grade_and_findings():
    import datetime as dt
    now = dt.datetime(2026, 12, 3, tzinfo=dt.timezone.utc)
    classical = siteprobe.grade("demo.example", "203.0.113.9", _fake_result(False), 100, now)
    hybrid = siteprobe.grade("demo.example", "203.0.113.9", _fake_result(True), 100, now)
    assert classical["grade"] in ("C", "D", "E", "F") and not classical["facts"]["hybrid_pq"]
    assert hybrid["score"] > classical["score"] and hybrid["facts"]["pq_negotiated"]
    files = sitescan.evidence_files(classical)
    cands = sitescan.candidates(classical, files)
    rules = {c.rule_id for c in cands}
    assert {"site.classical_kex", "site.tls10", "site.weak_ciphers", "cert.key", "site.headers"} <= rules
    for c in cands:
        f = c.to_finding()
        assert f["file"] in files and 1 <= f["line_start"] <= len(files[f["file"]])
    assert "site.pq_kex" in {c.rule_id for c in sitescan.candidates(hybrid, sitescan.evidence_files(hybrid))}
    assert sitescan.explanation_ok(classical, sitescan.rule_explanation(classical))


@pytest.mark.parametrize("name", ["meridian-payments", "kestrel-health", "atlas-grid"])
def test_demo_samples_have_a_spread_of_findings(name):
    root = ROOT / "samples" / name
    assert (root / "README.md").is_file()
    res = run_prepass([(root, "")], lambda n: None, lambda i, c: None)
    assert 20 <= len(res.candidates) <= 60
    assert len({c.language for c in res.candidates}) >= 5
    assert {c.severity for c in res.candidates} >= {"critical", "high", "medium"}


def test_explanation_guard_allows_new_figures_but_not_contradictions():
    from jade.model import rationale_ok
    c = Candidate(rule_id="py.rsa.generate", file="a.py", line_start=1, line_end=1, language="python", category="code",
                  algorithm="RSA", usage="signature", title="t", message="RSA key generation.", suggested_fix="Use ML-DSA-65.",
                  key_size=2048, quantum_vulnerable=True, severity="medium", hndl_risk=25)
    assert rationale_ok(c, "This generates a 2048-bit RSA key for signing, which Shor's algorithm breaks; NIST plans to retire it by 2035.")
    assert rationale_ok(c, "The key signs settlement files with SHA-1 nearby, so the 30 day tokens inherit both weaknesses.")
    assert not rationale_ok(c, "This 1024-bit RSA key is weak today and quantum-vulnerable later.")
