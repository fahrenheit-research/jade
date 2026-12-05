"""SQLite storage. One file, no server."""
from __future__ import annotations

import contextvars
import json
import os
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

DB_PATH = Path(os.environ.get("JADE_DB", Path(__file__).resolve().parent.parent / "data" / "jade.db"))
_local = threading.local()
_write_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, source_type TEXT NOT NULL, source_path TEXT NOT NULL,
  config_paths TEXT NOT NULL DEFAULT '[]', cert_paths TEXT NOT NULL DEFAULT '[]',
  git_branch TEXT, git_commit TEXT, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY, project_id TEXT NOT NULL, status TEXT NOT NULL, phase TEXT NOT NULL,
  files_found INTEGER DEFAULT 0, files_scanned INTEGER DEFAULT 0, candidates INTEGER DEFAULT 0,
  reviewed INTEGER DEFAULT 0, findings INTEGER DEFAULT 0, model_calls INTEGER DEFAULT 0,
  needs_review INTEGER DEFAULT 0, rejected INTEGER DEFAULT 0, model_name TEXT, model_used INTEGER DEFAULT 0,
  started_at REAL, finished_at REAL, error TEXT, log TEXT DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT NOT NULL, scan_id TEXT NOT NULL, project_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
  data TEXT NOT NULL, status TEXT NOT NULL, status_reason TEXT, system TEXT NOT NULL, rule_id TEXT NOT NULL,
  title TEXT, source TEXT NOT NULL, snippet TEXT, extra TEXT DEFAULT '{}', model_note TEXT,
  PRIMARY KEY (scan_id, id)
);
CREATE INDEX IF NOT EXISTS findings_project ON findings(project_id, scan_id);
CREATE TABLE IF NOT EXISTS systems (
  project_id TEXT NOT NULL, name TEXT NOT NULL, data_lifetime_years REAL NOT NULL,
  internet_exposure INTEGER NOT NULL, edited INTEGER DEFAULT 0, PRIMARY KEY (project_id, name)
);
CREATE TABLE IF NOT EXISTS plans (
  project_id TEXT NOT NULL, scan_id TEXT NOT NULL, data TEXT NOT NULL, generated_by TEXT NOT NULL,
  created_at REAL NOT NULL, PRIMARY KEY (project_id, scan_id)
);
"""

HOSTED = os.environ.get("JADE_HOSTED", "1" if os.environ.get("VERCEL") else "0") == "1"
FIREWORKS_URL = "https://api.fireworks.ai/inference/v1"
HOSTED_DEFAULT_MODEL = "accounts/fireworks/models/deepseek-v4p1-flash"


def model_api_key() -> str | None:
    """Bearer token for the model endpoint. Read from the environment on every call and never stored or returned."""
    # BETA: the console never calls a third-party model. Jade v1 runs through jadepass.py (JADE_API_BASE / JADE_API_KEY).
    return None


DEFAULT_SETTINGS = {
    "model_endpoint": os.environ.get("JADE_MODEL_URL", FIREWORKS_URL if HOSTED else "http://localhost:11434/v1"),
    "model_name": os.environ.get("JADE_MODEL_NAME", HOSTED_DEFAULT_MODEL if HOSTED else "qwen2.5-coder:1.5b"),
    "max_tokens": int(os.environ.get("JADE_MAX_TOKENS", "1400" if HOSTED else "700")),
    "model_concurrency": int(os.environ.get("JADE_MODEL_CONCURRENCY", "8" if HOSTED else "3")),
    "request_timeout": int(os.environ.get("JADE_REQUEST_TIMEOUT", "60" if HOSTED else "120")),
    "model_enabled": (bool(model_api_key()) if HOSTED else True),
    "years_to_crqc": 10,
    "allow_git_clone": False,
}


_ephemeral: contextvars.ContextVar[sqlite3.Connection | None] = contextvars.ContextVar("jade_ephemeral_db", default=None)


@contextmanager
def ephemeral():
    """A private in-memory database for one hosted request. Nothing persists after the block ends."""
    c = sqlite3.connect(":memory:", check_same_thread=False)
    c.row_factory = sqlite3.Row
    c.executescript(SCHEMA)
    token = _ephemeral.set(c)
    try:
        yield c
    finally:
        _ephemeral.reset(token)
        c.close()


def conn() -> sqlite3.Connection:
    eph = _ephemeral.get()
    if eph is not None:
        return eph
    c = getattr(_local, "conn", None)
    if c is None:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(DB_PATH, timeout=30, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA foreign_keys=ON")
        _local.conn = c
    return c


@contextmanager
def tx():
    with _write_lock:
        c = conn()
        try:
            yield c
            c.commit()
        except Exception:
            c.rollback()
            raise


def init() -> None:
    with tx() as c:
        c.executescript(SCHEMA)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def now() -> float:
    return time.time()


# ---------------------------------------------------------------- settings

def get_settings() -> dict:
    s = dict(DEFAULT_SETTINGS)
    for row in conn().execute("SELECT key, value FROM settings"):
        s[row["key"]] = json.loads(row["value"])
    return s


def put_settings(values: dict) -> dict:
    with tx() as c:
        for k, v in values.items():
            if k in DEFAULT_SETTINGS:
                c.execute("INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                          (k, json.dumps(v)))
    return get_settings()


def row(r: sqlite3.Row | None) -> dict | None:
    if r is None:
        return None
    d = dict(r)
    for k in ("config_paths", "cert_paths", "log", "extra"):
        if k in d and isinstance(d[k], str):
            d[k] = json.loads(d[k])
    if "data" in d and isinstance(d["data"], str):
        d["data"] = json.loads(d["data"])
    return d
