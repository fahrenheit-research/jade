"""De-duplicate scanned letters before indexing (demo)."""
import hashlib


def letter_id(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
