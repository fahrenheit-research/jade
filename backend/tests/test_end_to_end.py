"""End to end, rules only: scan the sample repository through the API, then check the CBOM, reports and patch export."""
from __future__ import annotations

import io
import json
import time

import pytest

from jade import db


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    import os
    os.environ["JADE_OFFLINE_GUARD"] = "0"
    db.DB_PATH = tmp_path_factory.mktemp("jade") / "test.db"
    db._local.conn = None
    from fastapi.testclient import TestClient
    from jade.main import app
    with TestClient(app) as c:
        c.put("/api/settings", json={"model_enabled": False})
        yield c
    db._local.conn = None


@pytest.fixture(scope="module")
def scanned(client):
    pid = client.post("/api/projects/sample").json()["id"]
    sid = client.post(f"/api/projects/{pid}/scans", json={}).json()["scan_id"]
    for _ in range(300):
        s = client.get(f"/api/scans/{sid}").json()
        if s["status"] in ("completed", "failed", "cancelled"):
            break
        time.sleep(0.2)
    assert s["status"] == "completed", s
    return pid


def test_sample_scan_finds_the_planted_problems(client, scanned):
    fs = client.get(f"/api/projects/{scanned}/findings").json()
    items = fs["findings"] if isinstance(fs, dict) else fs
    assert len(items) >= 80
    algs = {f["data"]["algorithm"] for f in items}
    for a in ("RSA", "MD5", "SHA-1", "3DES", "DH"):
        assert a in algs, a
    shown = json.dumps(items)
    assert "PRIVATE KEY-----\n" not in shown and "MII" not in shown.split("PRIVATE KEY")[-1][:10]


def test_cyclonedx_export_is_valid_1_6(client, scanned):
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    r = client.get(f"/api/projects/{scanned}/cbom.cdx.json")
    assert r.status_code == 200
    bom = r.json()
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert any(c.get("type") == "cryptographic-asset" for c in bom["components"])
    err = JsonStrictValidator(SchemaVersion.V1_6).validate_str(r.text)
    assert err is None, str(err)[:500]


def test_board_report_is_two_pages_and_engineering_report_renders(client, scanned):
    from pypdf import PdfReader
    board = client.get(f"/api/projects/{scanned}/reports/board.pdf")
    assert board.status_code == 200 and board.content[:4] == b"%PDF"
    assert len(PdfReader(io.BytesIO(board.content)).pages) == 2
    eng = client.get(f"/api/projects/{scanned}/reports/engineering.pdf")
    assert eng.status_code == 200 and len(PdfReader(io.BytesIO(eng.content)).pages) >= 3


def test_accept_fix_exports_patch_and_leaves_repo_untouched(client, scanned):
    import subprocess
    from jade.main import SAMPLE_REPO
    fs = client.get(f"/api/projects/{scanned}/findings").json()
    items = fs["findings"] if isinstance(fs, dict) else fs
    with_patch = next(f for f in items if f["data"].get("patch"))
    r = client.post(f"/api/projects/{scanned}/findings/{with_patch['id']}/accept")
    assert r.status_code == 200 and "\n--- a/" in r.text and "\n+++ b/" in r.text
    check = subprocess.run(["git", "apply", "--check", "-"], cwd=SAMPLE_REPO, input=r.text, capture_output=True, text=True)
    assert check.returncode == 0, check.stderr
    status = subprocess.run(["git", "status", "--porcelain"], cwd=SAMPLE_REPO, capture_output=True, text=True).stdout
    assert status.strip() == ""
