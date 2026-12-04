"""Vercel Python entry point for Jade Console (hosted test deployment)."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))
os.environ.setdefault("JADE_HOSTED", "1")
os.environ.setdefault("JADE_SAMPLE_REPO", os.path.join(ROOT, "sample-repo"))

from jade.main import app  # noqa: E402

__all__ = ["app"]
