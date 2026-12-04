"""Merchant session tokens (demo)."""
import time

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

_signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PRIVATE_PEM = _signing_key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
)


def issue_merchant_token(merchant_id: str) -> str:
    claims = {"sub": merchant_id, "iat": int(time.time()), "exp": int(time.time()) + 86400 * 30}
    return jwt.encode(claims, PRIVATE_PEM, algorithm="RS256")
