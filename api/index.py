"""Vercel Python entry point for the Jade BETA console (Fahrenheit Research): the full console flow, Jade v1 through the private
beta gateway (backend/jade/jadepass.py), BETA hardening and the dummy checkout (backend/jade/betaweb.py), and the key-protected
product API under /api/v1/ (backend/jade/publicapi.py), which is answered before the console app and its PIN gate."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))
os.environ.setdefault("JADE_HOSTED", "1")
os.environ.setdefault("JADE_SAMPLE_REPO", os.path.join(ROOT, "sample-repo"))
if os.environ.get("JADE_BETA_SECRET") and not os.environ.get("JADE_SESSION_SECRET"):
    os.environ["JADE_SESSION_SECRET"] = os.environ["JADE_BETA_SECRET"]
os.environ.setdefault("JADE_PIN_LIMIT", "30")  # all sign-ins; wrong PINs are locked out after 5 by betaweb.harden
os.environ.pop("FIREWORKS_API_KEY", None)
os.environ.pop("JADE_MODEL_API_KEY", None)

from jade.main import app as console  # noqa: E402
from jade import betaweb, publicapi  # noqa: E402

console.middleware("http")(betaweb.harden)
app = publicapi.V1(console)

__all__ = ["app"]
