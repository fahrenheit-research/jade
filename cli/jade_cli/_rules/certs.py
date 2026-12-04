"""Certificate and key store rules: PEM, DER, PKCS12 and JKS.

Metadata only. Private keys are never parsed, stored or displayed:
- files named *.key (and similar) are reported from their name alone, never opened;
- in PEM files only CERTIFICATE blocks are decoded, other blocks are noted by label;
- PKCS12 files are not decrypted: Jade reads the outer ASN.1 to report the
  encryption and MAC algorithms;
- JKS trusted-certificate entries are decoded, private-key entries are skipped.
"""
from __future__ import annotations

import base64
import datetime as dt
import re
import struct
from pathlib import PurePosixPath

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from .base import Candidate, baseline

CERT_EXT = {".pem", ".crt", ".cer", ".der", ".cert"}
P12_EXT = {".p12", ".pfx"}
JKS_EXT = {".jks", ".keystore", ".truststore"}
KEY_EXT = {".key", ".ppk"}
KEY_NAMES = re.compile(r"(^id_(rsa|ecdsa|ed25519|dsa)$)|(_host_\w+_key$)")

PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)-----END \1-----", re.S)

SIG_HASH_OIDS = {
    "1.2.840.113549.1.1.5": ("RSA-SHA1", "SHA-1"), "1.2.840.113549.1.1.4": ("RSA-SHA1", "MD5"),
    "1.2.840.10045.4.1": ("ECDSA", "SHA-1"), "1.2.840.10040.4.3": ("DSA", "SHA-1"),
}
P12_OIDS = {
    "1.2.840.113549.1.12.1.3": "PBE-SHA1-3DES", "1.2.840.113549.1.12.1.6": "PBE-SHA1-RC2-40",
    "1.2.840.113549.1.12.1.5": "PBE-SHA1-RC2-128", "1.2.840.113549.1.5.13": "PBES2",
    "2.16.840.1.101.3.4.1.42": "AES-256-CBC", "1.3.14.3.2.26": "SHA-1", "2.16.840.1.101.3.4.2.1": "SHA-256",
}


def is_cert_file(path: str) -> bool:
    p = PurePosixPath(path.lower())
    return p.suffix in CERT_EXT | P12_EXT | JKS_EXT | KEY_EXT or bool(KEY_NAMES.search(p.name))


def is_private_key_path(path: str) -> bool:
    p = PurePosixPath(path.lower())
    return p.suffix in KEY_EXT or bool(KEY_NAMES.search(p.name))


def _key_info(pub) -> tuple[str, int | None]:
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "ECDSA", pub.curve.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed25519", 456
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size
    return type(pub).__name__, None


def describe_cert(c: x509.Certificate) -> dict:
    try:
        pub = c.public_key()
        key_alg, bits = _key_info(pub)
        curve = pub.curve.name if isinstance(pub, ec.EllipticCurvePublicKey) else None
    except Exception:  # unknown key type, for example ML-DSA on an older library
        key_alg, bits, curve = "unknown", None, None
    sig_oid = c.signature_algorithm_oid.dotted_string
    try:
        sig_hash = c.signature_hash_algorithm.name.upper().replace("SHA", "SHA-") if c.signature_hash_algorithm else None
    except Exception:
        sig_hash = SIG_HASH_OIDS.get(sig_oid, (None, None))[1]
    sig_name = getattr(c.signature_algorithm_oid, "_name", sig_oid)
    if sig_oid in SIG_HASH_OIDS:
        sig_hash = SIG_HASH_OIDS[sig_oid][1]
    def cn(n):
        attrs = n.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return attrs[0].value if attrs else n.rfc4514_string()
    is_ca = False
    try:
        is_ca = c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        pass
    return {
        "subject": cn(c.subject), "issuer": cn(c.issuer), "self_signed": c.subject == c.issuer,
        "is_ca": is_ca, "key_algorithm": key_alg, "key_size": bits, "curve": curve,
        "signature_algorithm": sig_name, "signature_oid": sig_oid, "signature_hash": sig_hash,
        "not_before": c.not_valid_before_utc.isoformat(), "not_after": c.not_valid_after_utc.isoformat(),
        "serial": format(c.serial_number, "x")[:40],
    }


def _cert_candidates(path: str, meta: dict, where: str, line: int = 1, now: dt.datetime | None = None) -> list[Candidate]:
    now = now or dt.datetime.now(dt.timezone.utc)
    out = []
    alg, bits = meta["key_algorithm"], meta["key_size"]
    role = "CA certificate" if meta["is_ca"] else "certificate"
    title = f"{alg}{'-' + str(bits) if bits else ''} {role}: {meta['subject']}"
    qv, sev, hndl = baseline(alg, "signature", bits)
    if meta["is_ca"] and sev in ("medium", "low"):
        sev = "high"  # roots live for decades and anchor everything beneath them
    not_after = dt.datetime.fromisoformat(meta["not_after"])
    life_note = f"Valid until {not_after.date().isoformat()}."
    msg = (f"{where} holds a {role} for '{meta['subject']}' issued by '{meta['issuer']}' with a {alg}"
           f"{' ' + str(bits) + '-bit' if bits else ''} key. {life_note} ")
    if qv:
        msg += ("Certificate signatures and keys are quantum-vulnerable. A long-lived CA key is the most urgent case because "
                "everything it signs inherits its lifetime.")
    out.append(Candidate(
        rule_id="cert.key", file=path, line_start=line, line_end=line, language="certificate", category="certificate",
        algorithm=alg, usage="signature", title=title, message=msg,
        suggested_fix=("Re-issue with at least RSA-3072 or ECDSA P-256 now and plan ML-DSA certificates (or composite "
                       "ML-DSA + classical) as your CA supports them." if qv else "No change needed."),
        key_size=bits, library="X.509", protocol="X.509", quantum_vulnerable=qv, severity=sev, hndl_risk=hndl, confidence=1.0,
        snippet=f"{meta['subject']} ({meta['signature_algorithm']})", extra={"certificate": meta},
    ))
    if meta.get("signature_hash") in ("SHA-1", "MD5"):
        out.append(Candidate(
            rule_id="cert.sighash", file=path, line_start=line, line_end=line, language="certificate", category="certificate",
            algorithm="RSA-SHA1" if meta["signature_hash"] == "SHA-1" else "MD5", usage="signature",
            title=f"{meta['signature_hash']} certificate signature: {meta['subject']}",
            message=f"The certificate is signed with {meta['signature_algorithm']}. {meta['signature_hash']} signatures are forgeable with "
                    "classical computing (chosen-prefix collisions) and are rejected by modern browsers.",
            suggested_fix="Re-issue the certificate with a SHA-256 (or stronger) signature.",
            key_size=bits, library="X.509", protocol="X.509", quantum_vulnerable=True, severity="critical", hndl_risk=30,
            confidence=1.0, snippet=meta["signature_algorithm"], extra={"certificate": meta},
        ))
    if not_after < now:
        out.append(Candidate(
            rule_id="cert.expired", file=path, line_start=line, line_end=line, language="certificate", category="certificate",
            algorithm=alg, usage="signature", title=f"Expired certificate: {meta['subject']}",
            message=f"The certificate expired on {not_after.date().isoformat()}. Expired material in a repository is often still trusted somewhere.",
            suggested_fix="Remove it, or re-issue and rotate wherever it is still deployed.",
            key_size=bits, library="X.509", protocol="X.509", quantum_vulnerable=qv, severity="medium", hndl_risk=0, confidence=1.0,
            snippet=meta["not_after"], extra={"certificate": meta},
        ))
    return out


def _private_key_candidate(path: str, line: int, label: str) -> Candidate:
    return Candidate(
        rule_id="cert.privatekey", file=path, line_start=line, line_end=line, language="certificate", category="certificate",
        algorithm="Private key material", usage="other", title=f"Private key stored in the repository ({label})",
        message="A private key is stored alongside the code. Jade did not open, parse or copy it; this finding is based on the "
                "file name or PEM label only. Anyone with read access to the repository has the key.",
        suggested_fix="Remove the key from version control and history, rotate it, and load it from a secrets manager or HSM.",
        library=None, protocol=None, quantum_vulnerable=False, severity="high", hndl_risk=0, confidence=0.95, snippet=label,
        extra={"private_key": True},
    )


# --------------------------------------------------------------- DER walker

def _der_oids(data: bytes, limit: int = 4000) -> list[str]:
    """Collect OIDs from DER without decrypting anything."""
    oids: list[str] = []

    def read_len(i):
        b = data[i]
        if b < 0x80:
            return b, i + 1
        n = b & 0x7F
        if n == 0 or n > 4:
            raise ValueError
        return int.from_bytes(data[i + 1:i + 1 + n], "big"), i + 1 + n

    def walk(i, end, depth=0):
        while i < end and len(oids) < limit:
            tag = data[i]
            ln, j = read_len(i + 1)
            if j + ln > len(data):
                return
            if tag == 0x06:
                oids.append(_decode_oid(data[j:j + ln]))
            elif tag & 0x20 and depth < 12:  # constructed
                walk(j, j + ln, depth + 1)
            elif tag == 0x04 and depth < 12 and ln > 2 and data[j] == 0x30:
                # OCTET STRING that often wraps DER (PKCS12 authSafe)
                try:
                    walk(j, j + ln, depth + 1)
                except Exception:
                    pass
            i = j + ln

    try:
        walk(0, len(data))
    except Exception:
        pass
    return oids


def _decode_oid(b: bytes) -> str:
    if not b:
        return ""
    first = b[0]
    parts = [str(min(first // 40, 2)), str(first - 40 * min(first // 40, 2))]
    v = 0
    for byte in b[1:]:
        v = (v << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(v))
            v = 0
    return ".".join(parts)


def scan_pkcs12(path: str, data: bytes) -> list[Candidate]:
    oids = _der_oids(data)
    found = [P12_OIDS[o] for o in oids if o in P12_OIDS]
    weak = [f for f in found if f in ("PBE-SHA1-3DES", "PBE-SHA1-RC2-40", "PBE-SHA1-RC2-128")]
    mac_sha1 = "SHA-1" in found and "SHA-256" not in found
    out = [_private_key_candidate(path, 1, "PKCS12 key store")]
    if weak or mac_sha1:
        alg = weak[0] if weak else "SHA-1"
        out.append(Candidate(
            rule_id="cert.p12.pbe", file=path, line_start=1, line_end=1, language="certificate", category="certificate",
            algorithm=alg, usage="encryption", title="PKCS12 store uses legacy encryption",
            message=f"The PKCS12 container is protected with {', '.join(sorted(set(weak))) or 'legacy algorithms'}"
                    f"{' and a SHA-1 MAC' if mac_sha1 else ''}. Jade read only the outer structure and did not decrypt it.",
            suggested_fix="Re-export with PBES2, AES-256-CBC and PBKDF2-HMAC-SHA-256 (openssl pkcs12 -export with OpenSSL 3 defaults).",
            library="PKCS12", protocol=None, quantum_vulnerable=False, severity="medium", hndl_risk=20, confidence=0.95,
            snippet=", ".join(sorted(set(found))),
        ))
    return out


def scan_jks(path: str, data: bytes) -> list[Candidate]:
    out: list[Candidate] = []
    try:
        magic, version, count = struct.unpack(">IIi", data[:12])
        if magic not in (0xFEEDFEED, 0xCECECECE):
            return out
        i = 12
        for _ in range(count):
            tag = struct.unpack(">i", data[i:i + 4])[0]
            i += 4
            alen = struct.unpack(">H", data[i:i + 2])[0]
            alias = data[i + 2:i + 2 + alen].decode("utf-8", "replace")
            i += 2 + alen + 8
            if tag == 1:  # private key entry: skip the protected key, never decrypt it
                klen = struct.unpack(">i", data[i:i + 4])[0]
                i += 4 + klen
                n_chain = struct.unpack(">i", data[i:i + 4])[0]
                i += 4
                out.append(_private_key_candidate(path, 1, f"JKS private key entry '{alias}'"))
                for _ in range(n_chain):
                    i = _jks_cert(path, data, i, alias, out, version)
            elif tag == 2:
                i = _jks_cert(path, data, i, alias, out, version)
            else:
                break
    except Exception:
        pass
    return out


def _jks_cert(path, data, i, alias, out, version):
    if version == 2:
        tlen = struct.unpack(">H", data[i:i + 2])[0]
        i += 2 + tlen
    clen = struct.unpack(">i", data[i:i + 4])[0]
    der = data[i + 4:i + 4 + clen]
    i += 4 + clen
    try:
        meta = describe_cert(x509.load_der_x509_certificate(der))
        for c in _cert_candidates(path, meta, f"JKS entry '{alias}'"):
            c.rule_id = c.rule_id + "." + alias
            out.append(c)
    except Exception:
        pass
    return i


def scan_cert_file(path: str, read_bytes) -> list[Candidate]:
    """read_bytes is a callable so that private key files are never opened."""
    p = PurePosixPath(path.lower())
    if is_private_key_path(path):
        return [_private_key_candidate(path, 1, f"{p.name} (not opened)")]
    data: bytes = read_bytes()
    if p.suffix in P12_EXT:
        return scan_pkcs12(path, data)
    if p.suffix in JKS_EXT:
        return scan_jks(path, data)
    out: list[Candidate] = []
    if b"-----BEGIN" in data:
        for m in PEM_BLOCK.finditer(data):
            label = m.group(1).decode()
            line = data[: m.start()].count(b"\n") + 1
            if label == "CERTIFICATE":
                try:
                    c = x509.load_der_x509_certificate(base64.b64decode(m.group(2)))
                    out.extend(_cert_candidates(path, describe_cert(c), "This file", line))
                except Exception:
                    continue
            elif "PRIVATE KEY" in label:
                out.append(_private_key_candidate(path, line, f"PEM block '{label}', contents not read"))
        return out
    try:
        c = x509.load_der_x509_certificate(data)
        out.extend(_cert_candidates(path, describe_cert(c), "This file"))
    except Exception:
        pass
    return out


def redact_private_keys(text: str) -> str:
    """Used by the code viewer: never send private key material to the browser."""
    return re.sub(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----)",
                  r"\1\n[private key contents withheld by Jade]\n\2", text)
