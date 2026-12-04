"""Tests for schema validation, model-output handling and the CycloneDX export."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from jade import schema
from jade.model import apply_guards, review
from jade.rules import code
from jade.rules.base import Candidate

ROOT = Path(__file__).resolve().parents[2]


def good_finding(**over):
    f = {
        "id": "JF-1", "file": "a.py", "line_start": 3, "line_end": 3, "language": "python", "category": "code",
        "algorithm": "RSA", "key_size": 2048, "library": "pyca/cryptography", "protocol": None, "usage": "signature",
        "quantum_vulnerable": True, "severity": "medium", "hndl_risk": 25, "confidence": 0.9,
        "rationale": "RSA signatures can be forged by a quantum computer.", "suggested_fix": "Plan ML-DSA-65.", "patch": None,
    }
    f.update(over)
    return f


def good_response(**over):
    r = {k: v for k, v in good_finding().items() if k not in ("id", "file", "line_start", "line_end", "language", "category")}
    r["is_cryptography"] = True
    r.update(over)
    return r


def test_valid_finding_passes():
    assert schema.finding_errors(good_finding()) == []


@pytest.mark.parametrize("field,value", [
    ("severity", "urgent"), ("usage", "magic"), ("hndl_risk", 101), ("hndl_risk", -1), ("confidence", 1.5),
    ("quantum_vulnerable", "yes"), ("line_start", 0), ("category", "binary"), ("key_size", "2048"),
])
def test_invalid_values_fail(field, value):
    assert schema.finding_errors(good_finding(**{field: value}))


def test_missing_and_extra_fields_fail():
    f = good_finding()
    del f["patch"]
    assert any("patch" in e for e in schema.finding_errors(f))
    assert schema.finding_errors(good_finding(colour="green"))


def test_model_response_schema():
    assert schema.model_response_errors(good_response()) == []
    assert schema.model_response_errors(good_response(is_cryptography="maybe"))


def test_parse_json_strict_accepts_fenced_json():
    assert schema.parse_json_strict('```json\n{"a": 1}\n```') == {"a": 1}
    with pytest.raises(ValueError):
        schema.parse_json_strict("Sure! Here is the JSON: {")


def test_sanitise_removes_forbidden_words():
    out = schema.sanitise("This makes you compliant and certified. Non-compliant before.")
    assert not re.search(r"compliant|certified", out, re.I)


# ---------------------------------------------------------- model handling

class FakeClient:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = 0

    def chat(self, messages, json_schema=None, name="x"):
        self.calls += 1
        return self.replies.pop(0)


def cand():
    text = "import hashlib\n\ndef f(b):\n    return hashlib.md5(b).hexdigest()\n"
    return code.scan_code("svc/f.py", text, "python")[0], text


def test_review_accepts_valid_reply():
    c, text = cand()
    reply = json.dumps(good_response(algorithm="MD5", key_size=None, library="hashlib", usage="hashing", quantum_vulnerable=False,
                                     severity="medium", hndl_risk=5, patch=None))
    out = review(FakeClient([reply]), c, text.splitlines(), text)
    assert out["status"] == "open" and out["source"] == "model" and out["calls"] == 1
    assert schema.finding_errors(out["finding"]) == []


def test_review_retries_once_then_needs_review():
    c, text = cand()
    client = FakeClient(["not json", '{"is_cryptography": true}'])
    out = review(client, c, text.splitlines(), text)
    assert client.calls == 2
    assert out["status"] == "needs_review" and out["source"] == "rules"
    assert schema.finding_errors(out["finding"]) == []


def test_review_recovers_on_retry():
    c, text = cand()
    good = json.dumps(good_response(algorithm="MD5", key_size=None, usage="hashing", quantum_vulnerable=False, severity="medium"))
    out = review(FakeClient(["{bad", good]), c, text.splitlines(), text)
    assert out["status"] == "open" and out["calls"] == 2


def test_guards_fix_quantum_flag_severity_and_bad_patch():
    c = Candidate(rule_id="r", file="a.py", line_start=1, line_end=1, language="python", category="code", algorithm="RSA",
                  usage="key_exchange", title="t", message="m", suggested_fix="s", key_size=1024, quantum_vulnerable=True,
                  severity="critical", hndl_risk=95, patch=None)
    f = good_finding(algorithm="RSA", quantum_vulnerable=False, severity="low", key_size=4096,
                     patch="--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-this line is not in the file\n+x\n")
    f, notes = apply_guards(c, f, "rsa.generate_private_key(key_size=1024)\n")
    assert f["quantum_vulnerable"] is True
    assert f["severity"] == "high"
    assert f["key_size"] == 1024
    assert f["patch"] is None
    assert notes


def test_model_rejection_of_high_confidence_rule_needs_review():
    c, text = cand()
    c.confidence = 0.99
    reply = json.dumps(good_response(is_cryptography=False, algorithm="MD5", key_size=None, usage="hashing", quantum_vulnerable=False))
    assert review(FakeClient([reply]), c, text.splitlines(), text)["status"] == "needs_review"


def test_model_rejection_of_low_confidence_rule_is_rejected():
    c, text = cand()
    c.confidence, c.severity = 0.6, "low"
    reply = json.dumps(good_response(is_cryptography=False, algorithm="MD5", key_size=None, usage="hashing", quantum_vulnerable=False,
                                     severity="low"))
    assert review(FakeClient([reply]), c, text.splitlines(), text)["status"] == "rejected"


def test_endpoint_failure_marks_needs_review():
    class Down:
        def chat(self, *a, **k):
            from jade.model import ModelError
            raise ModelError("connection refused")
    c, text = cand()
    out = review(Down(), c, text.splitlines(), text)
    assert out["status"] == "needs_review" and "endpoint error" in out["note"]


# ---------------------------------------------------------- product copy

def test_no_forbidden_words_in_product_copy():
    pat = re.compile(r"\b(certified|compliant)\b", re.I)
    offenders = []
    for base in ("console/backend/jade", "console/frontend/src", "scan/app", "scan/lib", "scan/components"):
        d = ROOT / base
        if not d.exists():
            continue
        for p in d.rglob("*"):
            if p.suffix in (".py", ".ts", ".tsx", ".css", ".json") and p.is_file():
                for i, line in enumerate(p.read_text(errors="ignore").splitlines(), 1):
                    if pat.search(line) and "sanitise" not in line and "_FORBIDDEN" not in line and "Never use" not in line \
                            and "never use the words" not in line.lower() and "re.compile" not in line:
                        offenders.append(f"{p.relative_to(ROOT)}:{i}")
    assert not offenders, offenders


def test_plan_detail_guard_keeps_expert_terms():
    from jade.model import plan_detail_ok
    g = "Re-generate RSA and DH keys at 3072 bits as an interim step while the post-quantum migration is planned."
    assert plan_detail_ok(g, ["auth"], "In the auth service, re-generate RSA and DH keys at 3072 bits as an interim step before migrating.")
    assert not plan_detail_ok(g, ["auth"], "Use stronger key sizes like 256 bits or 384 bits in the auth service today.")
    g2 = "Abstract signing behind one interface so RSA and ECDSA can be swapped for ML-DSA-65 without touching callers."
    assert not plan_detail_ok(g2, ["billing"], "Use this key exchange algorithm to secure signing code.")
    assert plan_detail_ok(g2, ["billing"], "Wrap the billing signer behind one interface so ECDSA can later be swapped for ML-DSA-65.")


def test_guards_keep_rule_identity_and_clamp_judgement():
    """A dependency finding: the model may not invent an algorithm, key size or usage, nor inflate severity and HNDL."""
    c = Candidate(rule_id="dep.jsonwebtoken", file="package.json", line_start=6, line_end=6, language="json", category="dependency",
                  algorithm="Classical PKI library", usage="other", title="t", message="m", suggested_fix="s",
                  library="jsonwebtoken", quantum_vulnerable=True, severity="medium", hndl_risk=40)
    f = good_finding(algorithm="RSA", key_size=2048, usage="key_exchange", library="node", severity="critical", hndl_risk=100,
                     quantum_vulnerable=True)
    text = '{\n "dependencies": {\n  "express": "4.18.2",\n\n\n  "jsonwebtoken": "8.5.1"\n }\n}\n'
    f, _ = apply_guards(c, f, text)
    assert f["algorithm"] == "Classical PKI library"
    assert f["key_size"] is None
    assert f["usage"] == "other"
    assert f["library"] == "jsonwebtoken"
    assert f["severity"] == "high"
    assert f["hndl_risk"] == 60


def test_guards_allow_refinement_visible_in_source():
    c = Candidate(rule_id="py.generic", file="a.py", line_start=2, line_end=2, language="python", category="code",
                  algorithm="Classical PKI library", usage="other", title="t", message="m", suggested_fix="s",
                  quantum_vulnerable=True, severity="medium", hndl_risk=40)
    text = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 3072)\n"
    f, notes = apply_guards(c, good_finding(algorithm="RSA", key_size=3072, usage="signature"), text)
    assert f["algorithm"] == "RSA" and f["key_size"] == 3072 and f["usage"] == "signature"
    assert any("refined" in n for n in notes)


@pytest.mark.parametrize("model_fix,ok", [
    ("Replace the ECDSA host key with a stronger algorithm like RSA.", False),
    ("Use a stronger curve, such as P-384 or P-521, which are resistant to side-channel attacks.", False),
    ("Replace `crypto.createDiffieHellman(1024)` with a more secure algorithm, such as `crypto.generateKeyPairSync(", False),
    ("Replace the DH exchange in `legacyHandshake` with ML-KEM-768, combined with X25519 as a hybrid.", True),
])
def test_fix_guard(model_fix, ok):
    from jade.model import fix_ok
    rule_fix = "Replace finite-field DH with ML-KEM-768 (FIPS 203), ideally as a hybrid with X25519."
    assert fix_ok(rule_fix, model_fix, "ECDSA") is ok


def test_phase_summary_guard():
    from jade.model import phase_summary_ok
    ph = {"summary": "Prepare certificates, signing keys and tokens for ML-DSA.", "steps": [
        {"title": "Prepare signing code for ML-DSA", "detail": "Abstract signing behind one interface.", "systems": ["services/billing"]},
        {"title": "Re-issue certificates and plan ML-DSA PKI", "detail": "Inventory every certificate.", "systems": ["certs"]}]}
    assert not phase_summary_ok(ph, "Signatures and PKI")
    assert not phase_summary_ok(ph, "Prepare signing code for ML-DSA, re-issue certificates and plan ML-DSA PKI.")
    assert not phase_summary_ok(ph, "Billing signs 40 webhooks a second with RSA, so start there before the certificates.")
    assert phase_summary_ok(ph, "Billing signs webhooks with RSA and the certs folder holds weak certificates, so these move to ML-DSA first.")


def test_fix_guard_rejects_unverifiable_and_invented_numbers():
    from jade.model import fix_ok
    assert not fix_ok("Upgrade to a current release and pin it.", "Upgrade to a more secure cryptographic library such as 'crypto-js'.", "RSA")
    rule = "Upgrade PyCryptodome and plan a move to a library with ML-KEM support."
    assert not fix_ok(rule, "Update the dependency to PyCryptodome 3.10.1, which adds ML-KEM.", "RSA", "pycryptodome==3.9.0")
    assert fix_ok(rule, "Move off pycryptodome 3.9.0 to a library with ML-KEM support.", "RSA", "pycryptodome==3.9.0")


def test_rationale_guard():
    from jade.model import rationale_ok
    c = Candidate(rule_id="cfg.wireguard.noise.kex", file="wg0.conf", line_start=1, line_end=1, language="wireguard", category="config",
                  algorithm="Curve25519", usage="key_exchange", title="t",
                  message="WireGuard's Noise handshake uses Curve25519, which a quantum computer can break.",
                  suggested_fix="Add a pre-shared key to each peer.", quantum_vulnerable=True, severity="high", hndl_risk=85)
    assert not rationale_ok(c, "Curve25519 is a post-quantum algorithm, which means it is resistant to quantum attacks.")
    assert not rationale_ok(c, "The tunnel uses Curve25519. It is recommended to use a stronger key exchange algorithm like ECDH.")
    assert not rationale_ok(c, "Curve25519 keys of 256 bits are below the 3072-bit threshold and easy to brute force.")
    assert rationale_ok(c, "This tunnel relies on Curve25519 alone, which is not quantum-safe, so recorded traffic could be read later.")


def test_rationale_guard_for_quantum_safe_findings():
    from jade.model import rationale_ok
    c = Candidate(rule_id="c.oqs", file="pq.cpp", line_start=1, line_end=1, language="cpp", category="code", algorithm="ML-KEM-768",
                  usage="key_exchange", title="t", message="liboqs ML-KEM-768 is a post-quantum key encapsulation mechanism.",
                  suggested_fix="No change needed.", quantum_vulnerable=False, severity="info", hndl_risk=0)
    assert not rationale_ok(c, "The code calls OQS_KEM_new for ML-KEM-768. This algorithm is vulnerable to quantum attacks.")
    assert rationale_ok(c, "The code calls OQS_KEM_new for ML-KEM-768, which is not vulnerable to quantum attacks.")
