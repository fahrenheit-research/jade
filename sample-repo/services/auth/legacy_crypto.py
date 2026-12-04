"""Legacy card vault helpers kept for the 2014 batch importer."""
from Crypto.Cipher import DES3, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Hash import SHA256

VAULT_KEY = b"0123456789abcdef01234567"


def encrypt_pan(pan: bytes) -> bytes:
    cipher = DES3.new(VAULT_KEY, DES3.MODE_ECB)
    return cipher.encrypt(pan.ljust(24, b"\0"))


def wrap_key_for_partner(data_key: bytes) -> bytes:
    partner = RSA.generate(1024)
    return PKCS1_OAEP.new(partner).encrypt(data_key)


def checksum(blob: bytes) -> str:
    # Already fine: SHA-256 is not weakened in a meaningful way by quantum attacks.
    return SHA256.new(blob).hexdigest()
