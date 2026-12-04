"""Build jade-cli: vendor the rule engine, then write a single-file zipapp (.pyz) and a pure-Python wheel.

    python cli/build.py [OUTDIR ...]

Outputs go to each OUTDIR (default: ../backend/jade/static and ../../files/outputs/jade-cli relative to this file).
"""
from __future__ import annotations

import base64
import hashlib
import shutil
import sys
import zipapp
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = HERE.parent / "backend" / "jade" / "rules"
PKG = HERE / "jade_cli"
VERSION = (PKG / "__init__.py").read_text().split('__version__ = "')[1].split('"')[0]


def vendor():
    dst = PKG / "_rules"
    shutil.rmtree(dst, ignore_errors=True)
    dst.mkdir()
    for f in sorted(RULES.glob("*.py")):
        shutil.copy2(f, dst / f.name)
    (dst / "VENDORED.txt").write_text("Copied from backend/jade/rules by cli/build.py. Do not edit here.\n")


def _files():
    for p in sorted(PKG.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts and p.suffix in (".py", ".txt"):
            yield p, p.relative_to(HERE).as_posix()


def build_pyz(out: Path):
    stage = HERE / "_stage"
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir()
    for p, rel in _files():
        (stage / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, stage / rel)
    target = out / "jade-cli.pyz"
    zipapp.create_archive(stage, target, interpreter="/usr/bin/env python3", main="jade_cli.cli:main", compressed=True)
    shutil.rmtree(stage, ignore_errors=True)
    return target


def build_wheel(out: Path):
    name = f"jade_cli-{VERSION}-py3-none-any.whl"
    di = f"jade_cli-{VERSION}.dist-info"
    records = []
    target = out / name

    def add(zf, arc, data: bytes):
        zf.writestr(arc, data)
        h = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
        records.append(f"{arc},sha256={h},{len(data)}")

    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
        for p, rel in _files():
            add(zf, rel, p.read_bytes())
        meta = (f"Metadata-Version: 2.1\nName: jade-cli\nVersion: {VERSION}\nSummary: Jade post-quantum readiness scan for a local "
                "folder; writes a CycloneDX CBOM and optionally uploads only the CBOM.\nRequires-Python: >=3.9\n"
                "Provides-Extra: certs\nRequires-Dist: cryptography>=41; extra == \"certs\"\n")
        add(zf, f"{di}/METADATA", meta.encode())
        add(zf, f"{di}/WHEEL", b"Wheel-Version: 1.0\nGenerator: jade-cli build.py\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        add(zf, f"{di}/entry_points.txt", b"[console_scripts]\njade-cli = jade_cli.cli:main\n")
        add(zf, f"{di}/top_level.txt", b"jade_cli\n")
        records.append(f"{di}/RECORD,,")
        zf.writestr(f"{di}/RECORD", "\n".join(records) + "\n")
    return target


if __name__ == "__main__":
    vendor()
    outs = [Path(a) for a in sys.argv[1:]] or [HERE.parent / "backend" / "jade" / "static",
                                              HERE.parent.parent.parent / "files" / "outputs" / "jade-cli"]
    for o in outs:
        o.mkdir(parents=True, exist_ok=True)
        for old in o.glob("jade_cli-*.whl"):
            old.unlink()
        print(build_pyz(o), build_wheel(o))
        shutil.copy2(HERE / "README.md", o / "README.md")
