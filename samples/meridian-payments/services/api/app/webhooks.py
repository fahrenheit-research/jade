"""Merchant webhook signing (demo)."""
import hashlib
import hmac


def sign_webhook(secret: bytes, body: bytes) -> str:
    return hmac.new(secret, body, hashlib.sha1).hexdigest()


def legacy_checksum(body: bytes) -> str:
    return hashlib.md5(body).hexdigest()
