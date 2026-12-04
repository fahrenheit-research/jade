"""Tests for the rule-based pre-pass."""
from __future__ import annotations

from pathlib import Path

import pytest

from jade.rules import certs, code, config, deps, run_prepass
from jade.rules.base import patch_applies

SAMPLE = Path(__file__).resolve().parents[2] / "sample-repo"


def algos(cands):
    return {(c.algorithm, c.key_size) for c in cands}


def one(cands, rule_prefix):
    hits = [c for c in cands if c.rule_id.startswith(rule_prefix)]
    assert hits, f"no candidate for {rule_prefix}: {[c.rule_id for c in cands]}"
    return hits[0]


# ------------------------------------------------------------------ code

@pytest.mark.parametrize("lang,src,rule,algorithm,bits", [
    ("python", "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)", "py.rsa.generate", "RSA", 1024),
    ("python", "k = rsa.generate_private_key(\n    public_exponent=65537,\n    key_size=2048,\n)", "py.rsa.generate", "RSA", 2048),
    ("python", "RSA.generate(1024)", "py.pycryptodome.rsa", "RSA", 1024),
    ("python", "h = hashlib.md5(b'x')", "py.hashlib.weak", "MD5", None),
    ("python", "c = DES3.new(key, DES3.MODE_ECB)", "py.des", "3DES", None),
    ("python", "shared = priv.exchange(ec.ECDH(), peer)", "py.ecdh", "ECDH", None),
    ("java", 'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\nkpg.initialize(1024);', "java.kpg", "RSA", 1024),
    ("java", 'Signature.getInstance("SHA1withRSA")', "java.signature", "RSA-SHA1", None),
    ("java", 'MessageDigest.getInstance("MD5")', "java.digest", "MD5", None),
    ("java", 'Cipher.getInstance("DESede/ECB/PKCS5Padding")', "java.cipher", "3DES", None),
    ("java", 'KeyAgreement.getInstance("ECDH")', "java.keyagreement", "ECDH", None),
    ("go", "k, _ := rsa.GenerateKey(rand.Reader, 1024)", "go.rsa.generate", "RSA", 1024),
    ("go", "MinVersion: tls.VersionTLS10,", "go.tls.minversion", "TLS 1.0", None),
    ("go", "CurvePreferences: []tls.CurveID{tls.CurveP256},", "go.tls.curves", "TLS classical key exchange", None),
    ("typescript", 'crypto.createHash("md5")', "js.createhash", "MD5", None),
    ("typescript", 'crypto.generateKeyPairSync("rsa", { modulusLength: 2048 })', "js.keypair", "RSA", 2048),
    ("javascript", "crypto.createDiffieHellman(1024)", "js.dh", "DH", 1024),
    ("javascript", 'jwt.sign(p, k, { algorithm: "RS256" })', "js.jwt", "RSA-PKCS1v15", None),
    ("c", "RSA_generate_key_ex(rsa, 1024, e, NULL);", "c.rsa.generate_ex", "RSA", 1024),
    ("c", "const EVP_MD *md = EVP_sha1();", "c.evp.weakmd", "SHA-1", None),
    ("c", "EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);", "c.ec.curve", "ECDH", None),
    ("cpp", "OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);", "c.oqs", "ML-KEM-768", None),
    ("csharp", "var rsa = new RSACryptoServiceProvider(1024);", "cs.rsa", "RSA", 1024),
    ("csharp", "var t = TripleDES.Create();", "cs.des", "3DES", None),
    ("csharp", "var e = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);", "cs.ecdh", "ECDH", None),
])
def test_code_rules(lang, src, rule, algorithm, bits):
    cands = code.scan_code("x", src, lang)
    c = one(cands, rule)
    assert c.algorithm == algorithm
    assert c.key_size == bits


def test_comments_are_ignored():
    src = "# hashlib.md5 is banned here\n// MessageDigest.getInstance(\"MD5\")\n"
    assert code.scan_code("a.py", src.splitlines()[0], "python") == []
    assert code.scan_code("A.java", src.splitlines()[1], "java") == []


def test_post_quantum_is_info_and_not_vulnerable():
    c = one(code.scan_code("x.cpp", "OQS_KEM_new(OQS_KEM_alg_ml_kem_768);", "cpp"), "c.oqs")
    assert c.severity == "info" and c.quantum_vulnerable is False


def test_small_rsa_is_critical_and_quantum_vulnerable():
    c = one(code.scan_code("x.go", "rsa.GenerateKey(rand.Reader, 1024)", "go"), "go.rsa.generate")
    assert c.severity == "critical" and c.quantum_vulnerable


def test_non_security_hash_is_low():
    src = "def etag(body):\n    return hashlib.md5(body).hexdigest()\n"
    c = one(code.scan_code("x.py", src, "python"), "py.hashlib.weak")
    assert c.severity == "low"


def test_password_hash_is_not_downgraded():
    src = "def password_hash(pw):\n    return hashlib.sha1(pw).hexdigest()\n"
    c = one(code.scan_code("x.py", src, "python"), "py.hashlib.weak")
    assert c.severity in ("medium", "high")


def test_rule_patches_apply_to_their_files():
    text = "import hashlib\n\ndef f(b):\n    return hashlib.md5(b).hexdigest()\n"
    c = one(code.scan_code("svc/f.py", text, "python"), "py.hashlib.weak")
    assert c.patch and "+    return hashlib.sha256(b).hexdigest()" in c.patch
    assert patch_applies(c.patch, text)


def test_python_import_parser():
    libs = code.python_imports("from Crypto.Cipher import AES\nimport hashlib\nfrom cryptography.hazmat import x\n")
    assert libs == {"PyCryptodome", "hashlib", "pyca/cryptography"}


# ------------------------------------------------------------------ config

def test_detects_config_formats():
    assert config.detect("etc/nginx/site.conf", "server { ssl_protocols TLSv1.2; }") == "nginx"
    assert config.detect("etc/ssh/sshd_config", "KexAlgorithms curve25519-sha256") == "openssh"
    assert config.detect("wg0.conf", "[Interface]\nPrivateKey = x\n") == "wireguard"
    assert config.detect("ipsec.conf", "conn a\n ike=aes256-sha256-modp2048\n") == "ipsec"
    assert config.detect("server.conf", "dev tun\nproto udp\n") == "openvpn"
    assert config.detect("haproxy.cfg", "frontend a\n bind *:443 ssl crt x\n") == "haproxy"
    assert config.detect("main.tf", "resource {}") == "terraform"
    assert config.detect("k.yaml", "apiVersion: v1\nkind: Ingress\n") == "kubernetes"
    assert config.detect("site.yml", "- hosts: all\n  tasks: []\n") == "ansible"
    assert config.detect("README.md", "hello") is None


def test_nginx_flags_old_tls_and_missing_hybrid_group():
    text = "server {\n listen 443 ssl;\n ssl_protocols TLSv1 TLSv1.2;\n ssl_ecdh_curve prime256v1;\n}\n"
    cands = config.scan_config("nginx.conf", text)
    assert one(cands, "cfg.nginx.tls.version").algorithm == "TLS 1.0"
    g = one(cands, "cfg.nginx.tls.groups")
    assert g.quantum_vulnerable and "X25519MLKEM768" in g.patch


def test_nginx_with_hybrid_group_is_positive():
    text = "server {\n listen 443 ssl;\n ssl_protocols TLSv1.3;\n ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n"
    cands = config.scan_config("nginx.conf", text)
    assert [c.rule_id for c in cands] == ["cfg.nginx.tls.groups.pq"]
    assert cands[0].severity == "info"


def test_sshd_pq_kex_is_not_flagged():
    text = "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"
    assert not [c for c in config.scan_config("sshd_config", text) if c.rule_id.startswith("cfg.openssh.kex")]


def test_sshd_weak_kex_is_critical():
    c = one(config.scan_config("sshd_config", "KexAlgorithms diffie-hellman-group14-sha1\n"), "cfg.openssh.kex.classical")
    assert c.severity == "critical"


def test_wireguard_peer_without_psk():
    text = "[Interface]\nPrivateKey = x\n\n[Peer]\nPublicKey = y\nAllowedIPs = 10.0.0.2/32\n"
    c = one(config.scan_config("wg0.conf", text), "cfg.wireguard.peer.nopsk")
    assert "PresharedKey" in c.patch


def test_ipsec_modp1024():
    c = one(config.scan_config("ipsec.conf", "conn x\n  ike=3des-sha1-modp1024!\n"), "cfg.ipsec.ike.classical")
    assert c.key_size == 1024 and c.severity == "critical"


def test_apache_all_minus_sslv3_still_allows_tls10():
    c = one(config.scan_config("ssl.conf", "SSLEngine on\nSSLProtocol all -SSLv3\n"), "cfg.apache.tls.version")
    assert c.algorithm == "TLS 1.0"


def test_terraform_kms_and_policy():
    text = 'resource "aws_kms_key" "k" {\n  customer_master_key_spec = "RSA_2048"\n  key_usage = "SIGN_VERIFY"\n}\nresource "aws_lb_listener" "l" {\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n'
    cands = config.scan_config("main.tf", text)
    assert one(cands, "cfg.terraform.kms.keyspec").key_size == 2048
    assert one(cands, "cfg.terraform.elb.policy").algorithm == "TLS 1.0"


# ------------------------------------------------------------------ certificates

def test_certificate_metadata_and_sha1():
    cands = certs.scan_cert_file("certs/legacy-api.pem", lambda: (SAMPLE / "certs/legacy-api.pem").read_bytes())
    key = one(cands, "cert.key")
    assert key.algorithm == "RSA" and key.key_size == 1024 and key.severity == "critical"
    assert one(cands, "cert.sighash").algorithm == "RSA-SHA1"


def test_der_certificate():
    cands = certs.scan_cert_file("certs/root-ca.der", lambda: (SAMPLE / "certs/root-ca.der").read_bytes())
    c = one(cands, "cert.key")
    assert c.extra["certificate"]["is_ca"] is True and c.severity == "high"


def test_private_key_files_are_never_opened():
    def boom():
        raise AssertionError("private key file was read")
    cands = certs.scan_cert_file("certs/server.key", boom)
    assert [c.rule_id for c in cands] == ["cert.privatekey"]
    assert "not opened" in cands[0].snippet


def test_pem_bundle_reports_key_without_contents():
    data = (SAMPLE / "certs/edge-bundle.pem").read_bytes()
    cands = certs.scan_cert_file("certs/edge-bundle.pem", lambda: data)
    pk = one(cands, "cert.privatekey")
    blob = repr([c.as_dict() for c in cands])
    body = data.split(b"-----BEGIN PRIVATE KEY-----")[1].split(b"-----END")[0].strip().splitlines()[1].decode()
    assert body not in blob, "private key bytes leaked into candidates"
    assert pk.extra.get("private_key") is True


def test_redaction_for_viewer():
    text = "x\n-----BEGIN PRIVATE KEY-----\nSECRETSECRET\n-----END PRIVATE KEY-----\n"
    assert "SECRETSECRET" not in certs.redact_private_keys(text)


def test_pkcs12_metadata_only():
    cands = certs.scan_cert_file("certs/partner.p12", lambda: (SAMPLE / "certs/partner.p12").read_bytes())
    pbe = one(cands, "cert.p12.pbe")
    assert pbe.algorithm == "PBE-SHA1-3DES"


def test_jks_trusted_certs():
    cands = certs.scan_cert_file("certs/truststore.jks", lambda: (SAMPLE / "certs/truststore.jks").read_bytes())
    sizes = sorted(c.key_size for c in cands if c.rule_id.startswith("cert.key."))
    assert sizes == [1024, 2048]


# ------------------------------------------------------------------ dependencies

def test_dependency_manifests():
    r = deps.scan_manifest("requirements.txt", "pycryptodome==3.9.0\nrequests==2.0\n")
    assert [c.extra["package"] for c in r] == ["pycryptodome"] and r[0].severity == "medium"
    j = deps.scan_manifest("package.json", '{"dependencies": {"node-forge": "^0.10.0"}}')
    assert j[0].library == "node-forge"
    p = deps.scan_manifest("pom.xml", "<artifactId>bcprov-jdk18on</artifactId><version>1.80</version>")
    assert p[0].severity == "info" and not p[0].quantum_vulnerable


# ------------------------------------------------------------------ whole repository

def test_sample_repository_end_to_end():
    res = run_prepass([(SAMPLE, "")])
    assert not res.errors
    langs = {c.language for c in res.candidates}
    for lang in ("python", "java", "go", "typescript", "javascript", "c", "cpp", "csharp", "nginx", "apache", "haproxy",
                 "openssh", "openvpn", "wireguard", "ipsec", "kubernetes", "terraform", "ansible", "certificate", "dependency"):
        assert lang in langs, f"nothing found for {lang}"
    ids = [c.id for c in res.candidates]
    assert len(ids) == len(set(ids)), "candidate ids must be unique"
    for c in res.candidates:
        if c.patch:
            text = (SAMPLE / c.file).read_text()
            assert patch_applies(c.patch, text), f"rule patch does not apply: {c.rule_id} {c.file}"
