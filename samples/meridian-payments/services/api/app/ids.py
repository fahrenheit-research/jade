"""Identifiers (demo)."""
import random


def payment_reference() -> str:
    return "%032x" % random.getrandbits(128)
