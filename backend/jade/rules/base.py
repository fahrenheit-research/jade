"""Shared types and helpers for the rule-based pre-pass."""
from __future__ import annotations

import difflib
import hashlib
import re
from dataclasses import asdict, dataclass, field
from typing import Optional

from . import catalogue

LANG_BY_EXT = {
    ".py": "python", ".java": "java", ".kt": "java", ".go": "go",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
    ".cs": "csharp",
}


@dataclass
class Candidate:
    rule_id: str
    file: str
    line_start: int
    line_end: int
    language: str
    category: str          # code, config, certificate, dependency
    algorithm: str
    usage: str
    title: str
    message: str           # rule-level explanation used when the model is unavailable
    suggested_fix: str
    key_size: Optional[int] = None
    library: Optional[str] = None
    protocol: Optional[str] = None
    quantum_vulnerable: bool = False
    severity: str = "medium"
    hndl_risk: int = 0
    confidence: float = 0.9
    patch: Optional[str] = None
    snippet: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def id(self) -> str:
        h = hashlib.sha256(f"{self.file}:{self.line_start}:{self.rule_id}".encode()).hexdigest()
        return "JF-" + h[:10]

    @property
    def fingerprint(self) -> str:
        """Stable across rescans even if lines shift: file + rule + matched text."""
        return hashlib.sha256(f"{self.file}|{self.rule_id}|{self.snippet.strip()}".encode()).hexdigest()[:16]

    def to_finding(self) -> dict:
        """Project onto the finding schema."""
        return {
            "id": self.id, "file": self.file, "line_start": self.line_start, "line_end": self.line_end,
            "language": self.language, "category": self.category, "algorithm": self.algorithm,
            "key_size": self.key_size, "library": self.library, "protocol": self.protocol,
            "usage": self.usage, "quantum_vulnerable": self.quantum_vulnerable,
            "severity": self.severity, "hndl_risk": self.hndl_risk, "confidence": self.confidence,
            "rationale": self.message, "suggested_fix": self.suggested_fix, "patch": self.patch,
        }

    def as_dict(self) -> dict:
        d = asdict(self)
        d["id"] = self.id
        d["fingerprint"] = self.fingerprint
        return d


def baseline(algorithm: str, usage: str, key_size: int | None, context_security: bool = True) -> tuple[bool, str, int]:
    """Deterministic (quantum_vulnerable, severity, hndl_risk) for a finding."""
    if catalogue.is_post_quantum(algorithm):
        return False, "info", 0
    a = catalogue.get(algorithm)
    qv = a.quantum_vulnerable if a else False
    weak = a.classically_weak if a else False
    small_key = key_size is not None and algorithm in ("RSA", "DH", "DSA") and key_size < 2048

    if small_key:
        return qv, "critical", 95 if usage in ("key_exchange", "encryption") else 60
    if usage in ("key_exchange", "encryption") and qv:
        return qv, ("critical" if weak else "high"), 85
    if usage == "signature" and qv:
        return qv, ("high" if weak else "medium"), 25
    if weak:
        if usage == "hashing" and not context_security:
            return qv, "low", 5
        if usage == "encryption":
            return qv, "high", 60
        if usage == "random":
            return qv, "high", 10
        return qv, ("medium" if usage == "hashing" else "high"), 10
    if qv:
        return qv, "medium", 40
    return qv, "low", 5


def make_patch(path: str, lines: list[str], edits: dict[int, list[str]]) -> str | None:
    """Unified diff replacing line numbers (1-based) with new lines."""
    new = []
    for i, line in enumerate(lines, start=1):
        if i in edits:
            new.extend(edits[i])
        else:
            new.append(line)
    if new == lines:
        return None
    diff = difflib.unified_diff(
        [l + "\n" for l in lines], [l + "\n" for l in new],
        fromfile=f"a/{path}", tofile=f"b/{path}", n=3,
    )
    return "".join(diff) or None


def sub_patch(path: str, lines: list[str], line_no: int, pattern: str, repl: str, flags: int = 0) -> str | None:
    old = lines[line_no - 1]
    new = re.sub(pattern, repl, old, count=1, flags=flags)
    if new == old:
        return None
    return make_patch(path, lines, {line_no: [new]})


def patch_applies(patch: str, text: str) -> bool:
    """Check a unified diff's context and removed lines exist in the file in order."""
    if not patch or "@@" not in patch:
        return False
    file_lines = text.splitlines()
    hunks = re.split(r"^@@[^\n]*@@[^\n]*\n", patch, flags=re.M)[1:]
    if not hunks:
        return False
    for hunk in hunks:
        expected = []
        for raw in hunk.splitlines():
            if raw.startswith("\\"):
                continue
            if raw.startswith((" ", "-")):
                expected.append(raw[1:])
            elif raw.startswith("+"):
                continue
            elif raw == "":
                expected.append("")
        if not expected:
            continue
        found = any(file_lines[i:i + len(expected)] == expected for i in range(0, max(1, len(file_lines) - len(expected) + 1)))
        if not found:
            return False
    return True


COMMENT_PREFIXES = ("#", "//", "/*", "*", "--", ";")


def is_comment(line: str, language: str) -> bool:
    s = line.strip()
    if not s:
        return True
    if language == "python":
        return s.startswith("#") or s.startswith('"""') and s.endswith('"""') and len(s) > 6 and not "(" in s
    return s.startswith(("//", "/*", "* ", "*/")) or s == "*"
