"""Generate the demo certificate material in sample-repo/certs.

Run with the console backend venv:
    console/backend/.venv/bin/python scripts/make_sample_certs.py

Produces deliberately weak material (RSA-1024 with SHA-1, an expired
certificate, a PKCS12 file with legacy encryption, a JKS truststore) so the
certificate rules have something to find. None of it protects anything.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import struct
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

OUT = Path(__file__).resolve().parent.parent / "sample-repo" / "certs"
NOW = dt.datetime(2026, 11, 1, tzinfo=dt.timezone.utc)


def name(cn: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Northwind Ledger (demo)"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def cert(subject, issuer, pub, signer, algo, not_before, days, ca=False):
    b = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_before + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if not ca:
        b = b.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value)]),
            critical=False,
        )
    if isinstance(algo, hashes.SHA1):
        return sha1_resign(b.sign(signer, hashes.SHA256()), signer)
    return b.sign(signer, algo)


def sha1_resign(c: x509.Certificate, signer) -> x509.Certificate:
    """Modern OpenSSL refuses to build SHA-1 certificates, so build with
    SHA-256 and swap the algorithm identifier and signature by hand."""
    from cryptography.hazmat.primitives.asymmetric import padding

    oid256 = bytes.fromhex("06092a864886f70d01010b")  # sha256WithRSAEncryption
    oid1 = bytes.fromhex("06092a864886f70d010105")    # sha1WithRSAEncryption
    der = c.public_bytes(serialization.Encoding.DER)
    tbs = c.tbs_certificate_bytes.replace(oid256, oid1)
    sig = signer.sign(tbs, padding.PKCS1v15(), hashes.SHA1())
    der = der.replace(c.tbs_certificate_bytes, tbs).replace(oid256, oid1).replace(c.signature, sig)
    return x509.load_der_x509_certificate(der)


def jks_bytes(password: str, entries: list[tuple[str, bytes]]) -> bytes:
    """Minimal JKS writer: trusted certificate entries only."""
    body = struct.pack(">IIi", 0xFEEDFEED, 2, len(entries))
    for alias, der in entries:
        a = alias.encode("utf-8")
        body += struct.pack(">i", 2)
        body += struct.pack(">H", len(a)) + a
        body += struct.pack(">q", int(time.mktime(NOW.timetuple())) * 1000)
        t = b"X.509"
        body += struct.pack(">H", len(t)) + t
        body += struct.pack(">i", len(der)) + der
    pw = password.encode("utf-16-be")
    digest = hashlib.sha1(pw + b"Mighty Aphrodite" + body).digest()
    return body + digest


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)

    # Root CA: RSA 2048, SHA-256. Quantum-vulnerable but classically fine.
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root = cert(name("Northwind Root CA"), name("Northwind Root CA"), root_key.public_key(),
                root_key, hashes.SHA256(), NOW - dt.timedelta(days=900), 3650, ca=True)
    (OUT / "root-ca.der").write_bytes(root.public_bytes(serialization.Encoding.DER))

    # Legacy API: RSA 1024, SHA-1, already expired.
    legacy_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    legacy = cert(name("legacy-api.northwind.example"), name("Northwind Root CA"), legacy_key.public_key(),
                  root_key, hashes.SHA1(), NOW - dt.timedelta(days=800), 730)
    (OUT / "legacy-api.pem").write_bytes(legacy.public_bytes(serialization.Encoding.PEM))

    # Edge: ECDSA P-256, SHA-256, valid. Bundled with its private key the way
    # some teams do it, so Jade can show that it reports the key without reading it.
    edge_key = ec.generate_private_key(ec.SECP256R1())
    edge = cert(name("pay.northwind.example"), name("Northwind Root CA"), edge_key.public_key(),
                root_key, hashes.SHA256(), NOW - dt.timedelta(days=30), 398)
    (OUT / "edge.crt").write_bytes(edge.public_bytes(serialization.Encoding.PEM))
    bundle = edge.public_bytes(serialization.Encoding.PEM) + edge_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    (OUT / "edge-bundle.pem").write_bytes(bundle)

    # A loose private key file. Jade notes it exists and never opens it.
    (OUT / "server.key").write_bytes(legacy_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))

    # PKCS12 with legacy PBE (3DES + SHA-1 MAC).
    enc = (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(2048)
        .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
        .hmac_hash(hashes.SHA1())
        .build(b"demo-password")
    )
    (OUT / "partner.p12").write_bytes(pkcs12.serialize_key_and_certificates(
        b"partner", legacy_key, legacy, None, enc))

    # JKS truststore with the root and the legacy cert.
    (OUT / "truststore.jks").write_bytes(jks_bytes("changeit", [
        ("northwind-root", root.public_bytes(serialization.Encoding.DER)),
        ("legacy-api", legacy.public_bytes(serialization.Encoding.DER)),
    ]))
    print("wrote", sorted(p.name for p in OUT.iterdir()))


if __name__ == "__main__":
    main()
