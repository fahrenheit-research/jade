"""PIN block encryption for the legacy acquirer link (demo)."""
from Crypto.Cipher import DES3

ZPK = bytes.fromhex("0123456789abcdeffedcba98765432100123456789abcdef")  # TEST ONLY zone key


def encrypt_pin_block(block: bytes) -> bytes:
    return DES3.new(ZPK, DES3.MODE_ECB).encrypt(block)
