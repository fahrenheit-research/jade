"""Card tokenisation: per-session ECDH, then AES (demo)."""
import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def session_key(peer_public_key):
    ours = ec.generate_private_key(ec.SECP256R1())
    shared = ours.exchange(ec.ECDH(), peer_public_key)
    return HKDF(algorithm=hashes.SHA1(), length=32, salt=None, info=b"card-vault").derive(shared)


def card_fingerprint(pan: str) -> str:
    return hashlib.sha1(pan.encode()).hexdigest()
