"""Factory provisioning helper (demo)."""
import hashlib
import random

from cryptography.hazmat.primitives.asymmetric import ec


def device_serial() -> str:
    return "%032x" % random.getrandbits(128)


def device_key():
    return ec.generate_private_key(ec.SECP256R1())


def image_digest(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()
