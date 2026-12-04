"""Schema loading and validation for model output and findings."""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator

HERE = Path(__file__).parent


@lru_cache
def _validator(name: str) -> Draft202012Validator:
    schema = json.loads((HERE / name).read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def load(name: str) -> dict:
    return json.loads((HERE / name).read_text())


def errors(name: str, obj) -> list[str]:
    v = _validator(name)
    out = []
    for e in sorted(v.iter_errors(obj), key=lambda e: list(e.path)):
        where = "/".join(str(p) for p in e.path) or "(root)"
        out.append(f"{where}: {e.message}")
    return out


def finding_errors(obj) -> list[str]:
    return errors("finding.schema.json", obj)


def model_response_errors(obj) -> list[str]:
    return errors("model_response.schema.json", obj)


def plan_errors(obj) -> list[str]:
    return errors("plan.schema.json", obj)


def parse_json_strict(text: str):
    """Parse a model reply. Accepts a bare object, or one fenced in ```json.
    Anything else is a failure so the retry can explain the problem."""
    t = text.strip()
    m = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", t, re.S)
    if m:
        t = m.group(1)
    return json.loads(t)


# Jade gives readiness assessment and guidance only. These words never appear in its output.
_FORBIDDEN = [
    (re.compile(r"\bnon-?compliant\b", re.I), "not aligned"),
    (re.compile(r"\bcompliant\b", re.I), "aligned"),
    (re.compile(r"\bcompliance\b", re.I), "alignment"),
    (re.compile(r"\bcertified\b", re.I), "assessed"),
    (re.compile(r"\bcertify\b", re.I), "assess"),
]


def sanitise(text: str | None) -> str | None:
    if text is None:
        return None
    for pat, repl in _FORBIDDEN:
        text = pat.sub(repl, text)
    return text
