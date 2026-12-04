"""Fallback used when the `cryptography` package is not installed.

Certificate files are still listed by name and private key files are flagged by name (never opened), but certificate
contents are not parsed. Install `cryptography` (pip install cryptography) for key types, sizes and expiry dates.
"""
from __future__ import annotations

import re
from pathlib import PurePosixPath

CERT_EXT = {".pem", ".crt", ".cer", ".der", ".cert"}
P12_EXT = {".p12", ".pfx"}
JKS_EXT = {".jks", ".keystore", ".truststore"}
KEY_EXT = {".key", ".ppk"}
KEY_NAMES = re.compile(r"(^id_(rsa|ecdsa|ed25519|dsa)$)|(_host_\w+_key$)")
PARSED = False


def is_cert_file(path: str) -> bool:
    p = PurePosixPath(path.lower())
    return p.suffix in CERT_EXT | P12_EXT | JKS_EXT | KEY_EXT or bool(KEY_NAMES.search(p.name))


def is_private_key_path(path: str) -> bool:
    p = PurePosixPath(path.lower())
    return p.suffix in KEY_EXT or bool(KEY_NAMES.search(p.name))


def redact_private_keys(text: str) -> str:
    return re.sub(r"-----BEGIN ([A-Z ]*PRIVATE KEY)-----.*?-----END \1-----", "[private key redacted]", text, flags=re.S)


def scan_cert_file(path: str, read_bytes):
    from jade_cli._rules.base import Candidate
    if is_private_key_path(path):
        return [Candidate(rule_id="cert.private_key", file=path, line_start=1, line_end=1, language="certificate",
                          category="certificate", algorithm="Private key material", usage="other",
                          title=f"Private key file in the tree: {PurePosixPath(path).name}",
                          message="A private key file is stored with the source. Jade did not open it.",
                          suggested_fix="Move keys into a secrets manager or HSM and remove them from source control.",
                          severity="high", quantum_vulnerable=False, hndl_risk=0, confidence=0.9, snippet=PurePosixPath(path).name)]
    data = read_bytes()
    if b"PRIVATE KEY-----" in data:
        return [Candidate(rule_id="cert.private_key", file=path, line_start=1, line_end=1, language="certificate",
                          category="certificate", algorithm="Private key material", usage="other",
                          title=f"Private key block in {PurePosixPath(path).name}",
                          message="A PEM private key block is stored with the source. Jade did not decode it.",
                          suggested_fix="Move keys into a secrets manager or HSM and remove them from source control.",
                          severity="high", quantum_vulnerable=False, hndl_risk=0, confidence=0.9, snippet="(private key block)")]
    return []
