"""What Jade knows about each algorithm family.

These facts are deterministic and are used both by the pre-pass and as a
guard rail on model output: the model cannot, for example, decide that RSA
is safe against a quantum adversary.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Algo:
    name: str
    family: str                 # pke, signature, kex, hash, block-cipher, stream-cipher, mac, protocol, drbg, kem
    quantum_vulnerable: bool
    classically_weak: bool
    oid: str | None = None
    nist_quantum_level: int = 0  # CycloneDX nistQuantumSecurityLevel (0 = none)
    replacement: str = ""


A = Algo
CATALOGUE: dict[str, Algo] = {a.name: a for a in [
    # Public key, broken by Shor's algorithm
    A("RSA", "pke", True, False, "1.2.840.113549.1.1.1", 0, "ML-KEM-768 (FIPS 203) for key establishment, ML-DSA-65 (FIPS 204) for signatures"),
    A("RSA-SHA1", "signature", True, True, "1.2.840.113549.1.1.5", 0, "ML-DSA-65, or RSA-PSS with SHA-256 as an interim step"),
    A("RSA-PKCS1v15", "signature", True, False, "1.2.840.113549.1.1.11", 0, "ML-DSA-65; RSA-PSS with SHA-256 as an interim step"),
    A("ECDSA", "signature", True, False, "1.2.840.10045.2.1", 0, "ML-DSA-65 (FIPS 204), or a hybrid ECDSA + ML-DSA scheme during transition"),
    A("ECDH", "kex", True, False, "1.3.132.1.12", 0, "Hybrid X25519MLKEM768, then ML-KEM-768"),
    A("DH", "kex", True, False, "1.2.840.113549.1.3.1", 0, "Hybrid X25519MLKEM768 or ML-KEM-768"),
    A("DSA", "signature", True, True, "1.2.840.10040.4.1", 0, "ML-DSA-65"),
    A("X25519", "kex", True, False, "1.3.101.110", 0, "Hybrid X25519MLKEM768"),
    A("Ed25519", "signature", True, False, "1.3.101.112", 0, "ML-DSA-65, or Ed25519 + ML-DSA hybrid"),
    A("Curve25519", "kex", True, False, "1.3.101.110", 0, "Add a post-quantum pre-shared key (for example Rosenpass) or a hybrid KEM"),
    # Hashes and MACs
    A("MD5", "hash", False, True, "1.2.840.113549.2.5", 0, "SHA-256 or SHA3-256"),
    A("MD4", "hash", False, True, "1.2.840.113549.2.4", 0, "SHA-256"),
    A("SHA-1", "hash", False, True, "1.3.14.3.2.26", 0, "SHA-256 or SHA3-256"),
    A("HMAC-MD5", "mac", False, True, "1.3.6.1.5.5.8.1.1", 0, "HMAC-SHA-256"),
    A("HMAC-SHA1", "mac", False, True, "1.2.840.113549.2.7", 0, "HMAC-SHA-256"),
    A("SHA-256", "hash", False, False, "2.16.840.1.101.3.4.2.1", 2, ""),
    # Symmetric
    A("3DES", "block-cipher", False, True, "1.2.840.113549.3.7", 0, "AES-256-GCM"),
    A("DES", "block-cipher", False, True, "1.3.14.3.2.7", 0, "AES-256-GCM"),
    A("RC4", "stream-cipher", False, True, "1.2.840.113549.3.4", 0, "AES-256-GCM or ChaCha20-Poly1305"),
    A("Blowfish", "block-cipher", False, True, "1.3.6.1.4.1.3029.1.2", 0, "AES-256-GCM"),
    A("AES-ECB", "block-cipher", False, True, "2.16.840.1.101.3.4.1.41", 1, "AES-256-GCM"),
    A("AES-128", "block-cipher", False, False, "2.16.840.1.101.3.4.1.2", 1, "AES-256 for long-lived data"),
    A("AES-256", "block-cipher", False, False, "2.16.840.1.101.3.4.1.46", 5, ""),
    A("PBE-SHA1-3DES", "block-cipher", False, True, "1.2.840.113549.1.12.1.3", 0, "PBES2 with AES-256-CBC and PBKDF2-HMAC-SHA-256"),
    A("PBE-SHA1-RC2-40", "block-cipher", False, True, "1.2.840.113549.1.12.1.6", 0, "PBES2 with AES-256-CBC and PBKDF2-HMAC-SHA-256"),
    # Protocols
    A("TLS 1.0", "protocol", True, True, None, 0, "TLS 1.3 (TLS 1.2 minimum) with a hybrid post-quantum group"),
    A("TLS 1.1", "protocol", True, True, None, 0, "TLS 1.3 (TLS 1.2 minimum) with a hybrid post-quantum group"),
    A("TLS classical key exchange", "protocol", True, False, None, 0, "Offer X25519MLKEM768 first, keep X25519 as fallback"),
    A("SSH classical key exchange", "protocol", True, False, None, 0, "mlkem768x25519-sha256 or sntrup761x25519-sha512"),
    A("IKE classical key exchange", "protocol", True, False, None, 0, "IKEv2 with an additional ML-KEM exchange (RFC 9370)"),
    A("Weak TLS cipher suites", "protocol", False, True, None, 0, "AEAD suites only: AES-GCM or ChaCha20-Poly1305"),
    A("Weak SSH algorithms", "protocol", False, True, None, 0, "AES-GCM or ChaCha20-Poly1305 ciphers and ETM SHA-2 MACs"),
    # Randomness
    A("Non-cryptographic RNG", "drbg", False, True, None, 0, "The platform CSPRNG (secrets, crypto.randomBytes, SecureRandom)"),
    # Post-quantum (good)
    A("ML-KEM-768", "kem", False, False, "2.16.840.1.101.3.4.4.2", 3, ""),
    A("ML-DSA-65", "signature", False, False, "2.16.840.1.101.3.4.3.18", 3, ""),
    A("X25519MLKEM768", "kex", False, False, None, 3, ""),
    # Libraries and stores
    A("Private key material", "other", False, False, None, 0, "Move keys into a secrets manager or HSM and remove them from source control"),
    A("Classical PKI library", "other", True, False, None, 0, "Track a release with ML-KEM and ML-DSA support"),
]}


def get(name: str) -> Algo | None:
    return CATALOGUE.get(name)


def is_post_quantum(name: str) -> bool:
    n = name.upper().replace("_", "-")
    return any(t in n for t in ("ML-KEM", "MLKEM", "ML-DSA", "MLDSA", "SLH-DSA", "KYBER", "DILITHIUM", "SNTRUP", "FALCON"))


SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def severity_rank(s: str) -> int:
    return SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else 0
