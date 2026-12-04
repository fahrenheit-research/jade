"""Settlement file signing (demo)."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def sign_settlement(data: bytes) -> bytes:
    return _key.sign(data, padding.PKCS1v15(), hashes.SHA1())
