"""Rule-based pre-pass: walk the files and collect candidate locations."""
from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable, Iterable

from . import certs, code, config, deps
from .base import LANG_BY_EXT, Candidate

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "target", ".venv", "venv", "__pycache__", ".idea",
             ".gradle", ".next", "bin", "obj", ".terraform", ".tox", "coverage"}
MAX_BYTES = 1_500_000
CONFIG_EXT = {".conf", ".cfg", ".yaml", ".yml", ".tf", ".ovpn", ".cnf", ""}


@dataclass
class WalkedFile:
    rel: str           # path shown to the user, relative to its root (prefixed for extra roots)
    abs: Path
    kind: str          # code, config, certificate, dependency
    language: str | None = None


@dataclass
class PrepassResult:
    files: list[WalkedFile] = field(default_factory=list)
    candidates: list[Candidate] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def classify(rel: str, abs_path: Path) -> WalkedFile | None:
    p = PurePosixPath(rel)
    ext = p.suffix.lower()
    if certs.is_cert_file(rel):
        return WalkedFile(rel, abs_path, "certificate")
    if deps.is_manifest(rel):
        return WalkedFile(rel, abs_path, "dependency")
    if ext in LANG_BY_EXT:
        return WalkedFile(rel, abs_path, "code", LANG_BY_EXT[ext])
    if ext in CONFIG_EXT or p.name in ("sshd_config", "ssh_config", "haproxy.cfg"):
        return WalkedFile(rel, abs_path, "config")
    return None


def git_files(root: Path) -> list[str] | None:
    if not (root / ".git").exists():
        return None
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                             capture_output=True, timeout=30, check=True)
        return [f for f in out.stdout.decode("utf-8", "replace").split("\0") if f]
    except Exception:
        return None


def walk(root: Path, prefix: str = "") -> Iterable[WalkedFile]:
    listed = git_files(root)
    if listed is not None:
        for rel in sorted(listed):
            if any(part in SKIP_DIRS for part in PurePosixPath(rel).parts):
                continue
            ap = root / rel
            if ap.is_file() and not ap.is_symlink():
                wf = classify(prefix + rel, ap)
                if wf:
                    yield wf
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            ap = Path(dirpath) / fn
            if ap.is_symlink():
                continue
            rel = prefix + ap.relative_to(root).as_posix()
            wf = classify(rel, ap)
            if wf:
                yield wf


def read_text(p: Path) -> str | None:
    try:
        if p.stat().st_size > MAX_BYTES:
            return None
        data = p.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:4096]:
        return None
    return data.decode("utf-8", "replace")


def scan_file(wf: WalkedFile) -> list[Candidate]:
    if wf.kind == "certificate":
        return certs.scan_cert_file(wf.rel, lambda: wf.abs.read_bytes())
    text = read_text(wf.abs)
    if text is None:
        return []
    if wf.kind == "dependency":
        return deps.scan_manifest(wf.rel, text)
    if wf.kind == "code":
        return code.scan_code(wf.rel, text, wf.language)
    if wf.kind == "config":
        found = config.scan_config(wf.rel, text)
        if deps.is_dockerfile(wf.rel):
            found += deps.scan_manifest(wf.rel, text)
        return found
    return []


def run_prepass(roots: list[tuple[Path, str]], on_found: Callable[[int], None] | None = None,
                on_scanned: Callable[[int, int], None] | None = None) -> PrepassResult:
    """roots: list of (directory, display prefix)."""
    res = PrepassResult()
    seen: set[Path] = set()
    for root, prefix in roots:
        for wf in walk(root, prefix):
            if wf.abs.resolve() in seen:
                continue
            seen.add(wf.abs.resolve())
            res.files.append(wf)
            if on_found:
                on_found(len(res.files))
    for i, wf in enumerate(res.files, 1):
        try:
            res.candidates.extend(scan_file(wf))
        except Exception as e:  # one bad file must not stop the scan
            res.errors.append(f"{wf.rel}: {e}")
        if on_scanned:
            on_scanned(i, len(res.candidates))
    return res
