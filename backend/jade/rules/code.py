"""Source code rules for Python, Java, Go, JavaScript/TypeScript, C/C++ and C#.

Each rule is a pattern evaluated over a small window (the line plus the next
three) so that multi-line calls still yield their key size. A match only
counts if it starts on the line being examined. Library attribution comes
from a light import parser per language.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Callable, Optional

from .base import Candidate, baseline, is_comment, sub_patch

Resolver = Callable[[re.Match], Optional[str]]


@dataclass
class CodeRule:
    id: str
    langs: tuple[str, ...]
    pattern: re.Pattern
    algorithm: str | Resolver
    usage: str | Resolver | None
    title: str
    fix_text: str
    library: str | None = None
    protocol: str | None = None
    bits_group: str | None = "bits"
    fix: tuple[str, str] | Callable[[re.Match], tuple[str, str] | None] | None = None
    severity: str | None = None
    confidence: float = 0.9
    security_context: bool = True


def R(p: str, flags: int = 0) -> re.Pattern:
    return re.compile(p, flags)


PY, JAVA, GO, JS, C, CS = ("python",), ("java",), ("go",), ("javascript", "typescript"), ("c", "cpp"), ("csharp",)

HASH_FIX = "Use SHA-256 (or SHA3-256). If this hash is not used for security, document that and keep it out of signatures, MACs and password storage."
RSA_FIX = ("Plan the move to ML-KEM-768 for key establishment or ML-DSA-65 for signatures. "
           "As an interim step, use at least 3072-bit keys.")
EC_FIX = "Elliptic-curve keys fall to Shor's algorithm. Plan hybrid X25519MLKEM768 for key exchange and ML-DSA-65 for signatures."
DES_FIX = "Replace 3DES/DES with AES-256-GCM. 3DES has a 64-bit block (Sweet32) and is withdrawn by NIST."
DH_FIX = "Finite-field and elliptic-curve Diffie-Hellman are quantum-vulnerable. Use hybrid X25519MLKEM768, then ML-KEM-768."


def _curve_algo(kind: str) -> Resolver:
    return lambda m: kind


def _java_kpg(m: re.Match) -> str:
    return {"RSA": "RSA", "EC": "ECDSA", "DSA": "DSA", "DH": "DH", "DiffieHellman": "DH",
            "Ed25519": "Ed25519", "EdDSA": "Ed25519", "X25519": "X25519", "XDH": "X25519"}.get(m.group("alg"), m.group("alg"))


def _java_sig(m: re.Match) -> str:
    s = m.group("alg").upper()
    if "MLDSA" in s or "ML-DSA" in s:
        return "ML-DSA-65"
    if "SHA1" in s and "RSA" in s:
        return "RSA-SHA1"
    if "ECDSA" in s:
        return "ECDSA"
    if "DSA" in s:
        return "DSA"
    if "ED25519" in s:
        return "Ed25519"
    return "RSA"


def _java_cipher(m: re.Match) -> str:
    s = m.group("alg").upper()
    if s.startswith("DESEDE"):
        return "3DES"
    if s.startswith("DES"):
        return "DES"
    if s.startswith(("RC4", "ARCFOUR")):
        return "RC4"
    if s.startswith("BLOWFISH"):
        return "Blowfish"
    if s.startswith("RSA"):
        return "RSA"
    if s.startswith("AES/ECB") or s == "AES":
        return "AES-ECB"
    return s


def _java_cipher_usage(m: re.Match) -> str:
    return "encryption"


def _hash_name(m: re.Match) -> str:
    s = m.group("alg").lower().replace("-", "")
    return {"md5": "MD5", "md4": "MD4", "sha1": "SHA-1", "sha": "SHA-1", "md2": "MD5"}.get(s, s.upper())


def _js_keytype(m: re.Match) -> str:
    return {"rsa": "RSA", "rsa-pss": "RSA", "ec": "ECDSA", "dsa": "DSA", "dh": "DH",
            "ed25519": "Ed25519", "x25519": "X25519", "ml-kem-768": "ML-KEM-768", "ml-dsa-65": "ML-DSA-65"}.get(m.group("alg").lower(), m.group("alg"))


def _js_cipher(m: re.Match) -> str:
    s = m.group("alg").lower()
    if s.startswith("des-ede3") or s.startswith("des3"):
        return "3DES"
    if s.startswith("des"):
        return "DES"
    if s.startswith("rc4"):
        return "RC4"
    if s.startswith("bf"):
        return "Blowfish"
    if s.endswith("-ecb"):
        return "AES-ECB"
    return s


def _nid(m: re.Match) -> str:
    n = m.group("alg")
    if "25519" in n:
        return "X25519"
    return "ECDH"


def _jwt(m: re.Match) -> str:
    return {"RS": "RSA-PKCS1v15", "PS": "RSA", "ES": "ECDSA", "Ed": "Ed25519"}.get(m.group("fam"), "RSA")


def _usage_from_context(window: str) -> str:
    w = window.lower()
    if re.search(r"\bsign|verify|signature|jwt|token", w):
        return "signature"
    if re.search(r"exchange|agree|derive|ecdh|handshake|kem", w):
        return "key_exchange"
    if re.search(r"encrypt|decrypt|oaep|wrap|cipher", w):
        return "encryption"
    return "signature"


def _non_security_hash(window: str) -> bool:
    if re.search(r"password|passwd|secret|token|sign|hmac|\bmac\b|auth", window, re.I):
        return False
    return bool(re.search(r"etag|cache|checksum|request.?id|dedup|fingerprint", window, re.I))


RULES: list[CodeRule] = [
    # ---------------- Python ----------------
    CodeRule("py.rsa.generate", PY, R(r"rsa\.generate_private_key\((?:[^)]*?key_size\s*=\s*(?P<bits>\d+))?"), "RSA", None,
             "RSA key generation", RSA_FIX, library="pyca/cryptography",
             fix=(r"key_size\s*=\s*(1024|2048)", "key_size=3072")),
    CodeRule("py.pycryptodome.rsa", PY, R(r"\bRSA\.generate\(\s*(?P<bits>\d+)"), "RSA", None,
             "RSA key generation (PyCryptodome)", RSA_FIX, library="PyCryptodome",
             fix=(r"RSA\.generate\(\s*(1024|2048)", "RSA.generate(3072")),
    CodeRule("py.pkcs1v15", PY, R(r"padding\.PKCS1v15\(\)"), "RSA-PKCS1v15", "signature",
             "RSA PKCS#1 v1.5 signature", "Use ML-DSA-65 for new signatures; RSA-PSS with SHA-256 is the interim step.",
             library="pyca/cryptography"),
    CodeRule("py.ec.generate", PY, R(r"ec\.generate_private_key\(\s*ec\.(?P<alg>\w+)"), "ECDSA", None,
             "Elliptic-curve key generation", EC_FIX, library="pyca/cryptography", bits_group=None),
    CodeRule("py.ecdh", PY, R(r"ec\.ECDH\(\)"), "ECDH", "key_exchange", "ECDH key agreement", DH_FIX,
             library="pyca/cryptography", bits_group=None),
    CodeRule("py.x25519", PY, R(r"X25519PrivateKey\.generate\(\)"), "X25519", "key_exchange", "X25519 key agreement", DH_FIX,
             library="pyca/cryptography", bits_group=None),
    CodeRule("py.dh", PY, R(r"dh\.generate_parameters\([^)]*key_size\s*=\s*(?P<bits>\d+)"), "DH", "key_exchange",
             "Finite-field Diffie-Hellman", DH_FIX, library="pyca/cryptography"),
    CodeRule("py.dsa", PY, R(r"dsa\.generate_private_key\((?:[^)]*key_size\s*=\s*(?P<bits>\d+))?"), "DSA", "signature",
             "DSA key generation", "DSA is withdrawn (FIPS 186-5). Use ML-DSA-65.", library="pyca/cryptography"),
    CodeRule("py.ed25519", PY, R(r"Ed25519PrivateKey\.generate\(\)"), "Ed25519", "signature", "Ed25519 signing key",
             EC_FIX, library="pyca/cryptography", bits_group=None),
    CodeRule("py.hashlib.weak", PY, R(r"hashlib\.(?P<alg>md5|sha1|md4)\("), _hash_name, "hashing", "Weak hash function",
             HASH_FIX, library="hashlib", bits_group=None, fix=(r"hashlib\.(md5|sha1|md4)\(", "hashlib.sha256(")),
    CodeRule("py.hashes.weak", PY, R(r"hashes\.(?P<alg>SHA1|MD5)\(\)"), _hash_name, None, "Weak hash in a signature or MAC",
             HASH_FIX, library="pyca/cryptography", bits_group=None, fix=(r"hashes\.(SHA1|MD5)\(\)", "hashes.SHA256()")),
    CodeRule("py.pycryptodome.hash", PY, R(r"\b(?P<alg>MD5|SHA1|SHA)\.new\("), _hash_name, "hashing", "Weak hash (PyCryptodome)",
             HASH_FIX, library="PyCryptodome", bits_group=None),
    CodeRule("py.des", PY, R(r"\b(?P<alg>DES3|DES)\.new\("), lambda m: "3DES" if m.group("alg") == "DES3" else "DES",
             "encryption", "3DES/DES encryption", DES_FIX, library="PyCryptodome", bits_group=None, severity="high"),
    CodeRule("py.tripledes", PY, R(r"algorithms\.TripleDES\("), "3DES", "encryption", "3DES encryption", DES_FIX,
             library="pyca/cryptography", bits_group=None),
    CodeRule("py.arc4", PY, R(r"\bARC4\.new\(|algorithms\.ARC4\("), "RC4", "encryption", "RC4 stream cipher", DES_FIX,
             bits_group=None),
    CodeRule("py.ecb", PY, R(r"\bAES\.MODE_ECB\b|modes\.ECB\(\)"), "AES-ECB", "encryption", "AES in ECB mode",
             "ECB leaks patterns in the plaintext. Use AES-256-GCM.", bits_group=None),
    CodeRule("py.random", PY, R(r"\brandom\.(?:getrandbits|randint|random|choice|randrange)\("), "Non-cryptographic RNG", "random",
             "Non-cryptographic random number generator",
             "Use the secrets module (secrets.token_hex, secrets.token_bytes) for identifiers, tokens and keys.",
             library="random", bits_group=None, confidence=0.7,
             fix=(r'"%032x" % random\.getrandbits\(128\)', "secrets.token_hex(16)")),
    CodeRule("py.oqs", PY, R(r"oqs\.(?:KeyEncapsulation|Signature)\(\s*['\"](?P<alg>[\w-]+)"), lambda m: m.group("alg"), "key_exchange",
             "Post-quantum algorithm (liboqs)", "Already post-quantum. Keep a classical hybrid during transition.",
             library="liboqs-python", bits_group=None),

    # ---------------- Java ----------------
    CodeRule("java.kpg", JAVA, R(r'KeyPairGenerator\.getInstance\(\s*"(?P<alg>RSA|EC|DSA|DH|DiffieHellman|Ed25519|EdDSA|X25519|XDH)"'
                                 r'(?:[\s\S]{0,200}?\.initialize\(\s*(?P<bits>\d+))?'), _java_kpg, None,
             "Key pair generation (JCA)", RSA_FIX, library="Java JCA",
             fix=lambda m: (r'\.initialize\(\s*(1024|2048)', ".initialize(3072") if m.group("alg") == "RSA" else None),
    CodeRule("java.signature", JAVA, R(r'Signature\.getInstance\(\s*"(?P<alg>[^"]+)"'), _java_sig, "signature",
             "Digital signature (JCA)", "Plan ML-DSA-65 (available in JDK 24+ and Bouncy Castle 1.79+). Never sign with SHA-1.",
             library="Java JCA", bits_group=None, fix=(r'"SHA1with(RSA|ECDSA)"', r'"SHA256with\1"')),
    CodeRule("java.digest", JAVA, R(r'MessageDigest\.getInstance\(\s*"(?P<alg>MD5|MD2|SHA-?1|SHA)"'), _hash_name, "hashing",
             "Weak hash (JCA)", HASH_FIX, library="Java JCA", bits_group=None,
             fix=(r'getInstance\(\s*"(MD5|MD2|SHA-?1|SHA)"', 'getInstance("SHA-256"')),
    CodeRule("java.cipher", JAVA, R(r'Cipher\.getInstance\(\s*"(?P<alg>DESede[^"]*|DES[^"]*|RC4[^"]*|ARCFOUR[^"]*|Blowfish[^"]*|RSA[^"]*|AES/ECB[^"]*|AES)"'),
             _java_cipher, _java_cipher_usage, "Cipher (JCE)", DES_FIX, library="Java JCE", bits_group=None,
             fix=(r'"(DESede|DES|Blowfish)/[^"]*"', '"AES/GCM/NoPadding"')),
    CodeRule("java.keyagreement", JAVA, R(r'KeyAgreement\.getInstance\(\s*"(?P<alg>ECDH|DH|DiffieHellman|X25519|XDH)"'),
             lambda m: "ECDH" if m.group("alg") == "ECDH" else ("X25519" if "X" in m.group("alg") else "DH"), "key_exchange",
             "Key agreement (JCE)", DH_FIX + " JDK 24 ships ML-KEM through the KEM API.", library="Java JCE", bits_group=None),
    CodeRule("java.keygen.des", JAVA, R(r'KeyGenerator\.getInstance\(\s*"(?P<alg>DESede|DES)"'),
             lambda m: "3DES" if m.group("alg") == "DESede" else "DES", "encryption", "DES key generation", DES_FIX,
             library="Java JCE", bits_group=None),
    CodeRule("java.bc.pqc", JAVA, R(r'(?:MLKEM|MLDSA|Kyber|Dilithium)\w*(?:ParameterSpec|Generator|KeyPairGenerator)'),
             lambda m: "ML-KEM-768", "key_exchange", "Post-quantum algorithm (Bouncy Castle)", "Already post-quantum.",
             library="Bouncy Castle", bits_group=None),

    # ---------------- Go ----------------
    CodeRule("go.rsa.generate", GO, R(r"rsa\.GenerateKey\(\s*[\w.]+\s*,\s*(?P<bits>\d+)"), "RSA", None,
             "RSA key generation (Go)", RSA_FIX, library="Go crypto/rsa",
             fix=(r"(rsa\.GenerateKey\(\s*[\w.]+\s*,\s*)(1024|2048)", r"\g<1>3072")),
    CodeRule("go.ecdsa.generate", GO, R(r"ecdsa\.GenerateKey\(\s*elliptic\.(?P<alg>P\d+)\(\)"), "ECDSA", "signature",
             "ECDSA key generation (Go)", EC_FIX, library="Go crypto/ecdsa", bits_group=None),
    CodeRule("go.ecdh", GO, R(r"ecdh\.(?P<alg>P256|P384|P521|X25519)\(\)"), lambda m: "X25519" if m.group("alg") == "X25519" else "ECDH",
             "key_exchange", "ECDH (Go)", DH_FIX + " Go 1.24+ has crypto/mlkem.", library="Go crypto/ecdh", bits_group=None),
    CodeRule("go.weakhash", GO, R(r"\b(?P<alg>md5|sha1)\.(?:Sum|New)\("), _hash_name, "hashing", "Weak hash (Go)", HASH_FIX,
             library="Go crypto", bits_group=None),
    CodeRule("go.des", GO, R(r"des\.(?P<alg>NewTripleDESCipher|NewCipher)\("), lambda m: "3DES" if "Triple" in m.group("alg") else "DES",
             "encryption", "3DES/DES (Go)", DES_FIX, library="Go crypto/des", bits_group=None),
    CodeRule("go.rc4", GO, R(r"rc4\.NewCipher\("), "RC4", "encryption", "RC4 (Go)", DES_FIX, library="Go crypto/rc4", bits_group=None),
    CodeRule("go.tls.minversion", GO, R(r"MinVersion:\s*tls\.(?P<alg>VersionTLS10|VersionTLS11|VersionSSL30)"),
             lambda m: "TLS 1.1" if m.group("alg").endswith("11") else "TLS 1.0", "key_exchange",
             "TLS minimum version below 1.2", "Set MinVersion to tls.VersionTLS12 or tls.VersionTLS13.",
             library="Go crypto/tls", protocol="TLS", bits_group=None, severity="high",
             fix=(r"tls\.(VersionTLS10|VersionTLS11|VersionSSL30)", "tls.VersionTLS12")),
    CodeRule("go.tls.curves", GO, R(r"CurvePreferences:\s*\[\]tls\.CurveID\{(?P<alg>(?![^}]*X25519MLKEM768)[^}]*)\}"),
             "TLS classical key exchange", "key_exchange", "TLS groups without a post-quantum hybrid",
             "Go 1.24+ supports tls.X25519MLKEM768. Put it first in CurvePreferences (or leave CurvePreferences unset to get it by default).",
             library="Go crypto/tls", protocol="TLS", bits_group=None,
             fix=(r"CurvePreferences:\s*\[\]tls\.CurveID\{", "CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, ")),
    CodeRule("go.x509.weaksig", GO, R(r"x509\.(?P<alg>SHA1WithRSA|MD5WithRSA|DSAWithSHA1|ECDSAWithSHA1)"), lambda m: "RSA-SHA1",
             "signature", "Weak X.509 signature algorithm (Go)", "Use x509.SHA256WithRSA now and plan ML-DSA certificates.",
             library="Go crypto/x509", bits_group=None),
    CodeRule("go.mlkem", GO, R(r"mlkem\.GenerateKey768\(|tls\.X25519MLKEM768"), "X25519MLKEM768", "key_exchange",
             "Post-quantum key exchange (Go)", "Already post-quantum.", library="Go crypto/mlkem", bits_group=None),

    # ---------------- JavaScript / TypeScript ----------------
    CodeRule("js.createhash", JS, R(r"createHash\(\s*['\"](?P<alg>md5|sha1|md4)['\"]", re.I), _hash_name, "hashing",
             "Weak hash (Node crypto)", HASH_FIX, library="Node crypto", bits_group=None,
             fix=(r"createHash\(\s*(['\"])(md5|sha1|md4)\1", r"createHash(\1sha256\1")),
    CodeRule("js.keypair", JS, R(r"generateKeyPair(?:Sync)?\(\s*['\"](?P<alg>rsa|rsa-pss|ec|dsa|dh|ed25519|x25519|ml-kem-768|ml-dsa-65)['\"]"
                                 r"(?:[\s\S]{0,120}?modulusLength:\s*(?P<bits>\d+))?"), _js_keytype, None,
             "Key pair generation (Node crypto)", RSA_FIX, library="Node crypto",
             fix=(r"modulusLength:\s*(1024|2048)", "modulusLength: 3072")),
    CodeRule("js.dh", JS, R(r"createDiffieHellman\(\s*(?P<bits>\d+)"), "DH", "key_exchange", "Finite-field Diffie-Hellman (Node)",
             DH_FIX, library="Node crypto"),
    CodeRule("js.ecdh", JS, R(r"createECDH\(\s*['\"](?P<alg>[\w-]+)['\"]"), "ECDH", "key_exchange", "ECDH (Node)", DH_FIX,
             library="Node crypto", bits_group=None),
    CodeRule("js.cipher", JS, R(r"createCipheriv\(\s*['\"](?P<alg>des[\w-]*|rc4[\w-]*|bf[\w-]*|aes-\d+-ecb)['\"]", re.I), _js_cipher,
             "encryption", "Weak cipher (Node crypto)", DES_FIX, library="Node crypto", bits_group=None,
             fix=(r"createCipheriv\(\s*(['\"])(des[\w-]*|bf[\w-]*)\1", r"createCipheriv(\1aes-256-gcm\1")),
    CodeRule("js.sign.weak", JS, R(r"(?:crypto\.sign|createSign)\(\s*['\"](?P<alg>sha1|md5|RSA-SHA1|RSA-MD5)['\"]", re.I),
             lambda m: "RSA-SHA1", "signature", "Signature with a weak hash (Node crypto)",
             "Sign with SHA-256 now; plan ML-DSA-65 (Node 24+ with OpenSSL 3.5).", library="Node crypto", bits_group=None,
             fix=(r"(crypto\.sign\(\s*)(['\"])(sha1|md5)\2", r"\1\2sha256\2")),
    CodeRule("js.jwt", JS, R(r"algorithm:\s*['\"](?P<fam>RS|PS|ES|Ed)(?P<n>256|384|512|DSA)['\"]"), _jwt, "signature",
             "JWT signed with a classical algorithm", "JWTs signed with RS/ES/PS algorithms are forgeable once a CRQC exists. "
             "Track the IETF ML-DSA JOSE draft and keep tokens short-lived.", library="jsonwebtoken", bits_group=None, confidence=0.85),
    CodeRule("js.forge.rsa", JS, R(r"forge\.pki\.rsa\.generateKeyPair\(\s*\{?[^}]*?bits:\s*(?P<bits>\d+)"), "RSA", None,
             "RSA key generation (node-forge)", RSA_FIX, library="node-forge",
             fix=(r"bits:\s*(1024|2048)", "bits: 3072")),

    # ---------------- C / C++ ----------------
    CodeRule("c.rsa.generate_ex", C, R(r"RSA_generate_key_ex\(\s*\w+\s*,\s*(?P<bits>\d+)"), "RSA", None,
             "RSA key generation (OpenSSL)", RSA_FIX + " OpenSSL 3.5 provides ML-KEM and ML-DSA through EVP_PKEY.", library="OpenSSL",
             fix=(r"(RSA_generate_key_ex\(\s*\w+\s*,\s*)(1024|2048)", r"\g<1>3072")),
    CodeRule("c.rsa.generate", C, R(r"RSA_generate_key\(\s*(?P<bits>\d+)"), "RSA", None, "RSA key generation (OpenSSL, deprecated)",
             RSA_FIX, library="OpenSSL"),
    CodeRule("c.evp.weakmd", C, R(r"EVP_(?P<alg>md5|sha1|md4)\(\)"), _hash_name, None, "Weak digest (OpenSSL EVP)", HASH_FIX,
             library="OpenSSL", bits_group=None, fix=(r"EVP_(md5|sha1|md4)\(\)", "EVP_sha256()")),
    CodeRule("c.lowlevel.hash", C, R(r"\b(?P<alg>MD5|SHA1)_Init\("), _hash_name, "hashing", "Weak digest (OpenSSL low-level API)",
             HASH_FIX, library="OpenSSL", bits_group=None),
    CodeRule("c.evp.weakcipher", C, R(r"EVP_(?P<alg>des_ede3\w*|des_\w+|rc4\w*|bf_\w+)\(\)"), _js_cipher, "encryption",
             "Weak cipher (OpenSSL EVP)", DES_FIX, library="OpenSSL", bits_group=None,
             fix=(r"EVP_(des_ede3_cbc|des_ede3\w*|des_\w+)\(\)", "EVP_aes_256_gcm()")),
    CodeRule("c.ec.curve", C, R(r"EC_KEY_new_by_curve_name\(\s*(?P<alg>NID_\w+)"), _nid, "key_exchange",
             "Elliptic-curve key (OpenSSL)", EC_FIX, library="OpenSSL", bits_group=None, confidence=0.8),
    CodeRule("c.dh", C, R(r"DH_generate_parameters_ex\(\s*\w+\s*,\s*(?P<bits>\d+)"), "DH", "key_exchange",
             "Finite-field Diffie-Hellman (OpenSSL)", DH_FIX, library="OpenSSL",
             fix=(r"(DH_generate_parameters_ex\(\s*\w+\s*,\s*)(1024)", r"\g<1>3072")),
    CodeRule("c.evp.pkey", C, R(r"EVP_PKEY_CTX_new_id\(\s*EVP_PKEY_(?P<alg>RSA|EC|DH|DSA|X25519|ED25519)"),
             lambda m: {"RSA": "RSA", "EC": "ECDSA", "DH": "DH", "DSA": "DSA", "X25519": "X25519", "ED25519": "Ed25519"}[m.group("alg")],
             None, "Asymmetric key context (OpenSSL EVP)", RSA_FIX, library="OpenSSL", bits_group=None),
    CodeRule("c.ssl.minproto", C, R(r"SSL_CTX_set_min_proto_version\([^,]+,\s*(?P<alg>SSL3_VERSION|TLS1_VERSION|TLS1_1_VERSION)"),
             lambda m: "TLS 1.1" if "1_1" in m.group("alg") else "TLS 1.0", "key_exchange", "TLS minimum version below 1.2 (OpenSSL)",
             "Set the minimum to TLS1_2_VERSION (TLS1_3_VERSION where possible).", library="OpenSSL", protocol="TLS",
             bits_group=None, fix=(r"(SSL3_VERSION|TLS1_VERSION|TLS1_1_VERSION)", "TLS1_2_VERSION")),
    CodeRule("c.ssl.groups", C, R(r"SSL_CTX_set1_groups_list\([^,]+,\s*\"(?P<alg>(?![^\"]*MLKEM)[^\"]*)\""),
             "TLS classical key exchange", "key_exchange", "TLS groups without a post-quantum hybrid",
             "With OpenSSL 3.5+, list X25519MLKEM768 first.", library="OpenSSL", protocol="TLS", bits_group=None,
             fix=(r'(SSL_CTX_set1_groups_list\([^,]+,\s*")', r"\1X25519MLKEM768:")),
    CodeRule("c.oqs", C, R(r"OQS_(?P<kind>KEM|SIG)_new\(\s*OQS_(?:KEM|SIG)_alg_(?P<alg>\w+)"),
             lambda m: m.group("alg").replace("ml_kem_", "ML-KEM-").replace("ml_dsa_", "ML-DSA-"),
             lambda m: "key_exchange" if m.group("kind") == "KEM" else "signature",
             "Post-quantum algorithm (liboqs)", "Already post-quantum. liboqs is for prototyping; plan a production library before roll-out.",
             library="liboqs", bits_group=None),

    # ---------------- C# / .NET ----------------
    CodeRule("cs.rsa", CS, R(r"new\s+RSACryptoServiceProvider\(\s*(?P<bits>\d*)\s*\)|RSA\.Create\(\s*(?P<bits2>\d*)\s*\)"), "RSA", None,
             "RSA (.NET)", RSA_FIX + " .NET 10 adds MLKem and MLDsa.", library=".NET System.Security.Cryptography",
             fix=(r"RSACryptoServiceProvider\(\s*(1024|2048)\s*\)", "RSACryptoServiceProvider(3072)")),
    CodeRule("cs.weakhash", CS, R(r"new\s+(?P<alg>SHA1|MD5)(?:CryptoServiceProvider|Managed|Cng)\(\)|\b(?P<alg2>SHA1|MD5)\.Create\(\)"),
             lambda m: "SHA-1" if "SHA1" in (m.group("alg") or m.group("alg2")) else "MD5", None, "Weak hash (.NET)", HASH_FIX,
             library=".NET System.Security.Cryptography", bits_group=None,
             fix=(r"(?:new\s+)?\b(SHA1|MD5)(?:\.Create\(\)|CryptoServiceProvider\(\)|Managed\(\))", "SHA256.Create()")),
    CodeRule("cs.des", CS, R(r"\b(?P<alg>TripleDES|DES|RC2)\.Create\(\)|new\s+(?P<alg2>TripleDES|DES|RC2)CryptoServiceProvider\(\)"),
             lambda m: "3DES" if "Triple" in (m.group("alg") or m.group("alg2")) else "DES", "encryption", "Weak cipher (.NET)",
             DES_FIX, library=".NET System.Security.Cryptography", bits_group=None,
             fix=(r"\bTripleDES\.Create\(\)", "Aes.Create()")),
    CodeRule("cs.ecdh", CS, R(r"ECDiffieHellman(?:Cng)?\.Create\(|new\s+ECDiffieHellmanCng\("), "ECDH", "key_exchange", "ECDH (.NET)",
             DH_FIX, library=".NET System.Security.Cryptography", bits_group=None),
    CodeRule("cs.ecdsa", CS, R(r"ECDsa(?:Cng)?\.Create\(|new\s+ECDsaCng\("), "ECDSA", "signature", "ECDSA (.NET)", EC_FIX,
             library=".NET System.Security.Cryptography", bits_group=None),
    CodeRule("cs.sslprotocols", CS, R(r"SslProtocols\.(?P<alg>Tls|Tls11|Ssl3)\b"), lambda m: "TLS 1.1" if m.group("alg") == "Tls11" else "TLS 1.0",
             "key_exchange", "Legacy TLS version (.NET)", "Use SslProtocols.Tls13 | SslProtocols.Tls12, or let the OS choose.",
             library=".NET System.Net.Security", protocol="TLS", bits_group=None),
    CodeRule("cs.pq", CS, R(r"\b(?P<alg>MLKem|MLDsa)\.(?:GenerateKey|Import)"), lambda m: "ML-KEM-768" if m.group("alg") == "MLKem" else "ML-DSA-65",
             None, "Post-quantum algorithm (.NET)", "Already post-quantum.", library=".NET System.Security.Cryptography", bits_group=None),
]


# ---------------------------------------------------------------- imports

IMPORT_PATTERNS = {
    "java": [(r"org\.bouncycastle", "Bouncy Castle"), (r"javax\.crypto", "Java JCE"), (r"java\.security", "Java JCA")],
    "go": [(r'"golang\.org/x/crypto', "golang.org/x/crypto"), (r'"crypto/', "Go crypto")],
    "javascript": [(r"node-forge", "node-forge"), (r"jsonwebtoken", "jsonwebtoken"), (r"['\"](node:)?crypto['\"]", "Node crypto")],
    "c": [(r"<openssl/", "OpenSSL"), (r"<oqs/", "liboqs"), (r"boringssl", "BoringSSL")],
    "csharp": [(r"System\.Security\.Cryptography", ".NET System.Security.Cryptography"), (r"Org\.BouncyCastle", "Bouncy Castle .NET")],
}
IMPORT_PATTERNS["typescript"] = IMPORT_PATTERNS["javascript"]
IMPORT_PATTERNS["cpp"] = IMPORT_PATTERNS["c"]


def python_imports(text: str) -> set[str]:
    """Parse Python imports with ast so aliases and from-imports resolve."""
    libs: set[str] = set()
    try:
        import warnings
        with warnings.catch_warnings():  # invalid escape sequences in scanned code are not our concern
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(text)
    except SyntaxError:
        return libs
    for node in ast.walk(tree):
        mods = []
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods = [node.module]
        for m in mods:
            if m.startswith("cryptography"):
                libs.add("pyca/cryptography")
            elif m.startswith("Crypto") or m.startswith("Cryptodome"):
                libs.add("PyCryptodome")
            elif m.startswith("oqs"):
                libs.add("liboqs-python")
            elif m in ("hashlib", "random", "secrets", "ssl"):
                libs.add(m)
    return libs


def file_libraries(text: str, language: str) -> set[str]:
    if language == "python":
        return python_imports(text)
    head = text[:8000]
    return {lib for pat, lib in IMPORT_PATTERNS.get(language, []) if re.search(pat, head)}


# ---------------------------------------------------------------- scanning

def _resolve(v, m):
    return v(m) if callable(v) else v


def scan_code(path: str, text: str, language: str) -> list[Candidate]:
    lines = text.splitlines()
    libs = file_libraries(text, language)
    out: list[Candidate] = []
    seen: set[tuple[int, str]] = set()
    for idx, line in enumerate(lines):
        if is_comment(line, language):
            continue
        window = "\n".join(lines[idx: idx + 4])
        for rule in RULES:
            if language not in rule.langs:
                continue
            m = rule.pattern.search(window)
            if not m or m.start() >= len(line):
                continue
            if (idx, rule.id) in seen:
                continue
            seen.add((idx, rule.id))
            algorithm = _resolve(rule.algorithm, m)
            if not algorithm:
                continue
            ctx = "\n".join(lines[max(0, idx - 6): idx + 6])
            usage = _resolve(rule.usage, m) if rule.usage else _usage_from_context(ctx)
            if algorithm in ("MD5", "SHA-1") and usage not in ("hashing",):
                usage = "signature" if re.search(r"sign", ctx, re.I) else "hashing"
            bits = None
            for g in ("bits", "bits2"):
                if g in m.re.groupindex and m.group(g):
                    bits = int(m.group(g))
            if algorithm == "RSA" and bits is None and rule.id == "cs.rsa":
                bits = 1024 if "RSACryptoServiceProvider()" in line else None
            end_line = idx + 1 + window[: m.end()].count("\n")
            near = "\n".join(lines[max(0, idx - 2): idx + 2])
            security_ctx = not _non_security_hash(near) if usage == "hashing" else True
            qv, sev, hndl = baseline(algorithm, usage, bits, security_ctx)
            if rule.severity and algorithm not in ("ML-KEM-768",):
                sev = rule.severity if bits is None or bits >= 2048 else sev
            library = rule.library
            if library and libs and library not in libs:
                # Prefer an import-confirmed library when the rule's default is generic.
                if library in ("Java JCA", "Java JCE") and "Bouncy Castle" in libs and re.search(r'"BC"', ctx):
                    library = "Bouncy Castle"
            patch = None
            fix = rule.fix(m) if callable(rule.fix) else rule.fix
            if fix:
                for ln in range(idx + 1, end_line + 1):
                    patch = sub_patch(path, lines, ln, fix[0], fix[1])
                    if patch:
                        break
            note = ""
            if usage == "hashing" and not security_ctx:
                note = " The surrounding code suggests a non-security use (cache key, ETag or identifier), so the risk is low."
            out.append(Candidate(
                rule_id=rule.id, file=path, line_start=idx + 1, line_end=end_line, language=language, category="code",
                algorithm=algorithm, usage=usage, title=rule.title,
                message=_message(algorithm, usage, bits) + note, suggested_fix=rule.fix_text,
                key_size=bits, library=library, protocol=rule.protocol, quantum_vulnerable=qv, severity=sev,
                hndl_risk=hndl, confidence=rule.confidence, patch=patch, snippet=line.strip()[:240],
            ))
    return out


def _message(algorithm: str, usage: str, bits: int | None) -> str:
    from . import catalogue as cat
    a = cat.get(algorithm)
    size = f" with a {bits}-bit key" if bits else ""
    if cat.is_post_quantum(algorithm):
        return f"{algorithm} is a post-quantum algorithm. This is a positive finding recorded for the inventory."
    parts = [f"{algorithm}{size} is used for {usage.replace('_', ' ')}."]
    if a and a.quantum_vulnerable:
        if usage in ("key_exchange", "encryption"):
            parts.append("A large quantum computer running Shor's algorithm could recover the key, so traffic or data "
                         "captured today could be decrypted later (harvest now, decrypt later).")
        else:
            parts.append("A large quantum computer could forge these signatures. Signatures are not exposed to harvest-now-decrypt-later, "
                         "but long-lived roots and firmware keys need to move early.")
    if a and a.classically_weak:
        parts.append("It is also weak against classical attacks today.")
    if bits and algorithm in ("RSA", "DH", "DSA") and bits < 2048:
        parts.append(f"{bits} bits is below the 2048-bit minimum and is within reach of well-funded attackers now.")
    return " ".join(parts)
