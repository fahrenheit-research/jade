"""Session token issuing for the Northwind auth service."""
import hashlib
import random

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def load_signing_key():
    # Long-lived signing key for customer session tokens.
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def sign_token(private_key, payload: bytes) -> bytes:
    return private_key.sign(payload, padding.PKCS1v15(), hashes.SHA1())


def fingerprint(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def password_hash(password: str, salt: str) -> str:
    return hashlib.sha1((salt + password).encode()).hexdigest()


def new_session_id() -> str:
    return "%032x" % random.getrandbits(128)


def device_key_agreement(peer_public_key):
    private_key = ec.generate_private_key(ec.SECP256R1())
    return private_key.exchange(ec.ECDH(), peer_public_key)
