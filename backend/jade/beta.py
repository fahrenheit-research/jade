"""Jade BETA web app (Fahrenheit Research). Deterministic scanners are the ground truth; the Jade v1 model adds its own
detection, certificate inventory, CBOM, HNDL ranking, explanations and patches beside them.

Model access: JADE_API_BASE + JADE_API_KEY (server-side only). Prompts are the evaluation templates (jadecore/prompts.py),
decoded with the release setting: context 12,288 tokens, max new tokens min(8,192, room), greedy, same stop strings.
Access: PIN (JADE_ACCESS_PIN) exchanged for a signed HttpOnly cookie (JADE_BETA_SECRET); every /api route except
/api/auth, /api/session and /api/health requires it.
"""
from __future__ import annotations

import base64
import datetime as dt
import difflib
import hashlib
import hmac
import io
import json
import os
import queue
import re
import shutil
import tempfile
import threading
import time
import uuid
import zipfile
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath

import httpx
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import gitrepo, netguard, siteprobe, sitescan
from .jadecore import prompts
from .rules import certs as rcerts
from .rules import classify, scan_file
from .rules.base import Candidate
from .scanner import system_for

# ------------------------------------------------------------------ configuration
CTX, MAXNEW = 12288, 8192
STOP = ["\n### Instruction:", "\n### System:", "\n### Response:"]
SERVED = "jade-v1"
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
MAX_FILES = 25
MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 3_000_000
MAX_PASTE = 400_000
MODEL_CHAR_BUDGET = 15_000      # input characters per model call (about 4,500 tokens), leaves room for long outputs
SCAN_BUDGET_S = 600
TEXT_EXT = {".py", ".java", ".kt", ".go", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".c", ".h", ".cpp", ".cc", ".cxx",
            ".hpp", ".hh", ".cs", ".conf", ".cfg", ".cnf", ".yaml", ".yml", ".tf", ".ovpn", ".ini", ".toml", ".json", ".xml",
            ".properties", ".txt", ".pem", ".crt", ".cer", ".der", ".gradle", ".kts", ".mod", ".lock", ".rb", ".php", ".rs",
            ".sh", ".env", ".config", ".swift", ".scala", ""}
CERT_EXT = {".pem", ".crt", ".cer", ".der", ".p7b"}
BINARY_OK = {".der", ".cer", ".crt", ".p12", ".pfx", ".jks", ".keystore"}

PIN = lambda: os.environ.get("JADE_ACCESS_PIN", "")  # noqa: E731
SECRET = lambda: (os.environ.get("JADE_BETA_SECRET") or "").encode()  # noqa: E731
COOKIE = "jade_beta"
COOKIE_AGE = 8 * 3600


def api_base() -> str:
    return (os.environ.get("JADE_UPSTREAM_URL") or os.environ.get("JADE_API_BASE") or "").rstrip("/")


def api_key() -> str:
    return os.environ.get("JADE_UPSTREAM_SECRET") or os.environ.get("JADE_API_KEY") or ""


def scrub(text: str) -> str:
    """Never let the endpoint or key leave the server, whatever a model or an upstream error says."""
    if not isinstance(text, str):
        return text
    for s in (api_key(), api_base(), (httpx.URL(api_base()).host if api_base() else "")):
        if s and len(s) > 6:
            text = text.replace(s, "[withheld]")
    return text


# ------------------------------------------------------------------ app, errors, headers
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

SEC_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin",
}


@app.exception_handler(StarletteHTTPException)
async def _http_err(request, exc):
    msg = exc.detail if isinstance(exc.detail, str) and exc.status_code < 500 else "Request failed."
    return JSONResponse({"error": msg}, status_code=exc.status_code)


@app.exception_handler(RequestValidationError)
async def _val_err(request, exc):
    return JSONResponse({"error": "The request was not in the expected form."}, status_code=422)


@app.exception_handler(Exception)
async def _any_err(request, exc):
    return JSONResponse({"error": "Something went wrong on the server. Please try again."}, status_code=500)


# ------------------------------------------------------------------ rate limits (per instance; soft on serverless)
_rl_lock = threading.Lock()
_hits: dict[str, deque] = defaultdict(deque)


def client_ip(request: Request) -> str:
    xf = request.headers.get("x-real-ip") or (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    return xf or (request.client.host if request.client else "unknown")


def limited(key: str, limit: int, window: float) -> bool:
    now = time.time()
    with _rl_lock:
        q = _hits[key]
        while q and q[0] < now - window:
            q.popleft()
        if len(q) >= limit:
            return True
        q.append(now)
        return False


_active = {"n": 0}
_active_lock = threading.Lock()
MAX_ACTIVE = 4
SCAN_LIMIT = int(os.environ.get("JADE_SCAN_LIMIT", "30"))


# ------------------------------------------------------------------ access
def _sign(exp: int, nonce: str) -> str:
    mac = hmac.new(SECRET(), f"v1|{exp}|{nonce}".encode(), hashlib.sha256).hexdigest()
    return f"v1.{exp}.{nonce}.{mac}"


def cookie_ok(request: Request) -> bool:
    if not SECRET():
        return False
    v = request.cookies.get(COOKIE, "")
    parts = v.split(".")
    if len(parts) != 4 or parts[0] != "v1" or not parts[1].isdigit():
        return False
    exp, nonce, mac = int(parts[1]), parts[2], parts[3]
    if exp < time.time() or not re.fullmatch(r"[0-9a-f]{16}", nonce):
        return False
    return hmac.compare_digest(_sign(exp, nonce), v)


OPEN_PATHS = {"/api/auth", "/api/session", "/api/health"}


@app.middleware("http")
async def gate(request: Request, call_next):
    path = request.url.path
    if path not in OPEN_PATHS and not cookie_ok(request):
        resp = JSONResponse({"error": "Enter the beta PIN first."}, status_code=401)
    elif path.startswith("/api/check/") and limited(f"scan:{client_ip(request)}", SCAN_LIMIT, 600):
        resp = JSONResponse({"error": "Too many checks from this address. Wait a few minutes."}, status_code=429)
    else:
        if request.method == "POST" and path != "/api/auth":
            ct = request.headers.get("content-type", "")
            # A same-site check stops cross-site form posts riding on the cookie (SameSite=Strict also covers this).
            origin = request.headers.get("origin")
            host = request.headers.get("host")
            if origin and host and httpx.URL(origin).host != host.split(":")[0]:
                resp = JSONResponse({"error": "Cross-site request refused."}, status_code=403)
                for k, v in SEC_HEADERS.items():
                    resp.headers[k] = v
                return resp
            if not (ct.startswith("application/json") or ct.startswith("multipart/form-data")):
                resp = JSONResponse({"error": "Unsupported content type."}, status_code=415)
                for k, v in SEC_HEADERS.items():
                    resp.headers[k] = v
                return resp
        resp = await call_next(request)
    for k, v in SEC_HEADERS.items():
        resp.headers[k] = v
    return resp


@app.get("/api/health")
def health():
    return {"ok": True}


@app.get("/api/session")
def session(request: Request):
    return {"signed_in": cookie_ok(request)}


@app.post("/api/auth")
async def auth(request: Request):
    ip = client_ip(request)
    if _auth_blocked(ip):
        return JSONResponse({"error": "Too many attempts. Wait ten minutes and try again."}, status_code=429)
    try:
        body = await request.json()
        pin = str(body.get("pin", ""))[:32]
    except Exception:
        pin = ""
    if not PIN() or not SECRET():
        return JSONResponse({"error": "Access is not configured."}, status_code=503)
    if hmac.compare_digest(pin.strip().encode(), PIN().encode()):
        exp = int(time.time()) + COOKIE_AGE
        r = JSONResponse({"signed_in": True})
        r.set_cookie(COOKIE, _sign(exp, os.urandom(8).hex()), max_age=COOKIE_AGE, httponly=True, secure=True, samesite="strict", path="/")
        return r
    _auth_fail(ip)
    time.sleep(0.8)
    return JSONResponse({"error": "That PIN is not right."}, status_code=401)


_fails: dict[str, deque] = defaultdict(deque)


def _auth_blocked(ip: str) -> bool:
    now = time.time()
    with _rl_lock:
        q = _fails[ip]
        while q and q[0] < now - 600:
            q.popleft()
        g = _fails["*"]
        while g and g[0] < now - 600:
            g.popleft()
        return len(q) >= 5 or len(g) >= 40


def _auth_fail(ip: str):
    with _rl_lock:
        _fails[ip].append(time.time())
        _fails["*"].append(time.time())


@app.post("/api/signout")
def signout():
    r = JSONResponse({"signed_in": False})
    r.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return r


# ------------------------------------------------------------------ model client
def model_status() -> dict:
    if not api_base() or not api_key():
        return {"online": False, "reason": "not configured"}
    try:
        r = httpx.get(api_base() + "/v1/models", headers=_hdr(), timeout=8.0)
        return {"online": r.status_code == 200}
    except Exception:
        return {"online": False, "reason": "unreachable"}


def _hdr():
    return {"Authorization": f"Bearer {api_key()}", "X-Daytona-Skip-Preview-Warning": "true", "Content-Type": "application/json"}


def chat_prompt(user: str) -> str:
    return "### Instruction:\n" + user.strip() + "\n\n### Response:\n"


def count_tokens(text: str) -> int:
    try:
        r = httpx.post(api_base() + "/tokenize", headers=_hdr(), json={"model": SERVED, "prompt": text, "add_special_tokens": False}, timeout=30.0)
        if r.status_code == 200:
            return int(r.json().get("count"))
    except Exception:
        pass
    return int(len(text) / 3.2) + 1


def generate(task: str, user: str, emit) -> dict:
    """One greedy completion with the release decoding settings. Streams progress; returns text, tokens, seconds."""
    t0 = time.time()
    prompt = chat_prompt(user)
    n = count_tokens(prompt)
    room = CTX - n
    if room < 64:
        return {"task": task, "ok": False, "error": "input too long for the model context", "seconds": 0, "prompt_tokens": n}
    max_new = min(MAXNEW, room)
    payload = {"model": SERVED, "prompt": prompt, "max_tokens": max_new, "temperature": 0.0, "stop": STOP, "stream": True,
               "add_special_tokens": False, "skip_special_tokens": True, "stream_options": {"include_usage": True}}
    text, ntok, last, finish = "", 0, 0.0, None
    try:
        with httpx.Client(timeout=httpx.Timeout(300.0, connect=10.0)) as cl:
            with cl.stream("POST", api_base() + "/v1/completions", headers=_hdr(), json=payload) as r:
                if r.status_code != 200:
                    return {"task": task, "ok": False, "error": f"model returned HTTP {r.status_code}", "seconds": round(time.time() - t0, 1)}
                for line in r.iter_lines():
                    if not line.startswith("data:"):
                        continue
                    d = line[5:].strip()
                    if d == "[DONE]":
                        break
                    j = json.loads(d)
                    if j.get("usage"):
                        ntok = j["usage"].get("completion_tokens", ntok)
                    for c in j.get("choices", []):
                        text += c.get("text") or ""
                        finish = c.get("finish_reason") or finish
                    if time.time() - last > 1.5:
                        last = time.time()
                        emit({"type": "model", "task": task, "state": "writing", "chars": len(text)})
    except Exception:
        return {"task": task, "ok": False, "error": "the model did not answer", "seconds": round(time.time() - t0, 1)}
    sec = round(time.time() - t0, 1)
    emit({"type": "model", "task": task, "state": "done", "seconds": sec, "tokens": ntok})
    return {"task": task, "ok": True, "text": scrub(text), "tokens": ntok, "prompt_tokens": n, "seconds": sec, "finish": finish}


# ------------------------------------------------------------------ parsing model output (as in the evaluation console)
def json_from(text):
    if not isinstance(text, str):
        return None
    m = re.search(r"<cbom>\s*(.*?)\s*</cbom>", text, re.S)
    cands = ([m.group(1)] if m else []) + re.findall(r"```(?:json)?\s*\n(.*?)```", text, re.S) + [text]
    for c in cands:
        c = c.strip()
        for s in (c, c[c.find("{"):c.rfind("}") + 1] if "{" in c else ""):
            if s:
                try:
                    return json.loads(s)
                except Exception:
                    pass
    return None


def jade_findings(out: str) -> list[dict]:
    d = json_from(out)
    rows = []
    for f in (d.get("findings", []) if isinstance(d, dict) else []):
        if isinstance(f, dict):
            rows.append({"file": str(f.get("file") or "")[:300], "line": f.get("line_start", f.get("line")), "algorithm": str(f.get("algorithm") or "")[:60],
                         "key_size": f.get("key_size"), "category": f.get("category"), "severity": f.get("severity"),
                         "quantum_vulnerable": f.get("quantum_vulnerable"), "usage": f.get("usage")})
    return rows[:2000]


def jade_certs(out: str) -> list[dict]:
    d = json_from(out)
    return [{k: c.get(k) for k in ("subject_cn", "key_algorithm", "key_size", "weak_signature_hash", "quantum_vulnerable")}
            for c in (d.get("certificates", []) if isinstance(d, dict) else []) if isinstance(c, dict)][:500]


def cbom_view(out: str) -> dict:
    from .jadecore.cbom_validate import validate
    bom = json_from(out)
    if not isinstance(bom, dict):
        return {"present": False, "valid": False, "error": "Jade did not return a JSON document."}
    try:
        ok, err = validate(bom)
    except Exception:
        ok, err = False, "validation failed to run"
    comps = []
    for c in bom.get("components", []) or []:
        if isinstance(c, dict):
            cp = c.get("cryptoProperties") or {}
            occ = ((c.get("evidence") or {}).get("occurrences") or [])
            comps.append({"name": str(c.get("name"))[:120], "assetType": cp.get("assetType"),
                          "primitive": (cp.get("algorithmProperties") or {}).get("primitive"),
                          "level": (cp.get("algorithmProperties") or {}).get("nistQuantumSecurityLevel"),
                          "occurrences": "; ".join(f"{o.get('location')}:{o.get('line')}" for o in occ if isinstance(o, dict))[:300]})
    return {"present": True, "valid": bool(ok), "error": err, "components": comps[:500], "document": json.dumps(bom, indent=2)}


def hndl_view(out: str) -> list[dict]:
    d = json_from(out)
    if isinstance(d, dict):
        rk = [str(x) for x in d.get("ranking", []) or []]
        sc = d.get("scores", {}) if isinstance(d.get("scores"), dict) else {}
        return [{"rank": i + 1, "system": s[:120], "score": sc.get(s)} for i, s in enumerate(rk[:100])]
    return []


def explain_text(out: str) -> str:
    t = (out or "").strip()
    t = re.sub(r"^```.*?\n|```$", "", t, flags=re.S).strip()
    return t[:2500]


def extract_patch(output):
    m = re.search(r"<patched_file>\s*\n?(.*?)</patched_file>", output or "", re.S)
    if m:
        t = m.group(1)
        mm = re.match(r"^```[\w+-]*\n(.*?)```\s*$", t.strip() + "\n", re.S)
        return (mm.group(1) if mm else t).strip("\n") + "\n"
    blocks = re.findall(r"```[\w+-]*\n(.*?)```", output or "", re.S)
    return max(blocks, key=len) if blocks else None


# ------------------------------------------------------------------ private material
PEM_ANY = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----\s*", re.S)
PRIV_BLOCK = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----|\Z)", re.S)
PUTTY = re.compile(r"PuTTY-User-Key-File-\d+:.*?(Private-MAC:[^\n]*\n?|\Z)", re.S)


def strip_private(text: str) -> tuple[str, int]:
    n = 0

    def rep(m):
        nonlocal n
        n += 1
        return "[private key removed by Jade]\n"
    text = PRIV_BLOCK.sub(rep, text)
    text = PUTTY.sub(rep, text)
    return text, n


# ------------------------------------------------------------------ certificate text dumps (OpenSSL style, hex blocks elided)
def _name(n: x509.Name) -> str:
    try:
        return ", ".join(f"{a.oid._name if a.oid._name != 'Unknown OID' else a.oid.dotted_string}={a.value}" for a in n).replace("commonName", "CN") \
            .replace("organizationName", "O").replace("countryName", "C").replace("organizationalUnitName", "OU").replace("localityName", "L") \
            .replace("stateOrProvinceName", "ST")
    except Exception:
        return n.rfc4514_string()


def cert_dump(c: x509.Certificate) -> str:
    pub = c.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        pk = f"            Public Key Algorithm: rsaEncryption\n                Public-Key: ({pub.key_size} bit)\n                Exponent: {pub.public_numbers().e} ({hex(pub.public_numbers().e)})\n"
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        nist = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}.get(pub.curve.name)
        asn = {"secp256r1": "prime256v1"}.get(pub.curve.name, pub.curve.name)
        pk = f"            Public Key Algorithm: id-ecPublicKey\n                Public-Key: ({pub.curve.key_size} bit)\n                ASN1 OID: {asn}\n" + (f"                NIST CURVE: {nist}\n" if nist else "")
    elif isinstance(pub, dsa.DSAPublicKey):
        pk = f"            Public Key Algorithm: dsaEncryption\n                Public-Key: ({pub.key_size} bit)\n"
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        pk = "            Public Key Algorithm: ED25519\n                ED25519 Public-Key:\n"
    elif isinstance(pub, ed448.Ed448PublicKey):
        pk = "            Public Key Algorithm: ED448\n                ED448 Public-Key:\n"
    else:
        pk = f"            Public Key Algorithm: {c.public_key_algorithm_oid.dotted_string}\n"
    sig = getattr(c.signature_algorithm_oid, "_name", c.signature_algorithm_oid.dotted_string)
    serial = format(c.serial_number, "x")
    serial = ":".join(serial[i:i + 2] for i in range(0, len(serial), 2)) if len(serial) > 16 else f"{c.serial_number} ({hex(c.serial_number)})"
    fmt = lambda d: d.strftime("%b %d %H:%M:%S %Y GMT").replace(" 0", "  ", 1)  # noqa: E731
    ext = ""
    try:
        bc = c.extensions.get_extension_for_class(x509.BasicConstraints).value
        ext += f"            X509v3 Basic Constraints: critical\n                CA:{'TRUE' if bc.ca else 'FALSE'}\n"
    except Exception:
        pass
    try:
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = san.get_values_for_type(x509.DNSName)[:8]
        if names:
            ext += "            X509v3 Subject Alternative Name: \n                " + ", ".join(f"DNS:{x}" for x in names) + "\n"
    except Exception:
        pass
    return (f"Certificate:\n    Data:\n        Version: {c.version.value + 1} ({hex(c.version.value)})\n        Serial Number:\n            {serial}\n"
            f"        Signature Algorithm: {sig}\n        Issuer: {_name(c.issuer)}\n        Validity\n            Not Before: {fmt(c.not_valid_before_utc)}\n"
            f"            Not After : {fmt(c.not_valid_after_utc)}\n        Subject: {_name(c.subject)}\n        Subject Public Key Info:\n{pk}"
            + (f"        X509v3 extensions:\n{ext}" if ext else "") + f"    Signature Algorithm: {sig}\n")


def load_certs(data: bytes) -> list[x509.Certificate]:
    out = []
    if b"-----BEGIN" in data:
        for m in re.finditer(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", data, re.S):
            try:
                out.append(x509.load_der_x509_certificate(base64.b64decode(re.sub(rb"\s+", b"", m.group(1)))))
            except Exception:
                continue
    else:
        try:
            out.append(x509.load_der_x509_certificate(data))
        except Exception:
            pass
    return out[:200]


# ------------------------------------------------------------------ helpers shared by flows
def finding_row(c: Candidate) -> dict:
    return {"id": c.id, "file": c.file, "line": c.line_start, "algorithm": c.algorithm, "key_size": c.key_size, "severity": c.severity,
            "quantum_vulnerable": c.quantum_vulnerable, "hndl": c.hndl_risk, "title": c.title, "usage": c.usage, "category": c.category,
            "why": c.message, "fix": c.suggested_fix, "snippet": (c.snippet or "")[:200]}


def sort_cands(cands: list[Candidate]) -> list[Candidate]:
    return sorted(cands, key=lambda c: (SEV_RANK.get(c.severity, 5), -c.hndl_risk, not c.quantum_vulnerable, c.file, c.line_start))


def grade_from(cands: list[Candidate]) -> tuple[int, str]:
    pen = {"critical": 20, "high": 9, "medium": 4, "low": 1, "info": 0}
    score = 100
    seen = defaultdict(int)
    for c in cands:
        k = (c.rule_id, c.algorithm, c.severity)
        seen[k] += 1
        score -= pen.get(c.severity, 0) if seen[k] <= 3 else 0  # repeats of the same issue count up to three times
    score = max(0, score)
    if any(c.quantum_vulnerable for c in cands):
        score = min(score, 79)
    if any(c.severity == "critical" for c in cands):
        score = min(score, 49)
    g = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "E" if score >= 35 else "F"
    return score, g


def norm_alg(a) -> str:
    a = str(a or "").upper().replace("_", "-").replace("TLS ", "TLSV").replace(" ", "")
    a = re.sub(r"-?\d{3,5}$", "", a)
    return {"ECDHE": "ECDH", "EC": "ECDSA", "TLS1.0": "TLSV1.0", "TLS1.1": "TLSV1.1", "SHA1": "SHA-1", "RSA-SHA1": "SHA-1",
            "TRIPLEDES": "3DES", "DES-EDE3": "3DES", "TLSV1": "TLSV1.0"}.get(a, a)


def agreement(rules: list[dict], jade: list[dict]) -> list[dict]:
    """Rows with source both, rules or jade. A match is the same file (basename), same algorithm family, line within 2."""
    used = set()
    out = []
    for r in rules:
        hit = None
        for i, j in enumerate(jade):
            if i in used:
                continue
            jn, rn = PurePosixPath(str(j["file"])).name, PurePosixPath(r["file"]).name
            dump = jn.endswith(".txt") and jn[:-4] == rn  # certificate text dump made from this file: lines differ
            same_file = jn == rn or dump
            try:
                near = dump or abs(int(j["line"]) - int(r["line"])) <= 2
            except Exception:
                near = False
            ja, ra = norm_alg(j["algorithm"]), norm_alg(r["algorithm"])
            if same_file and near and (ja == ra or ja in ra or ra in ja or len(ra) > 12):
                hit = i
                break
        if hit is not None:
            used.add(hit)
        out.append({**r, "source": "both" if hit is not None else "rules", "jade_severity": jade[hit].get("severity") if hit is not None else None})
    for i, j in enumerate(jade):
        if i not in used:
            out.append({"id": f"J{i}", "file": j["file"], "line": j["line"], "algorithm": j["algorithm"], "key_size": j["key_size"],
                        "severity": j.get("severity") or "", "quantum_vulnerable": j.get("quantum_vulnerable"), "title": f"{j['algorithm']} reported by Jade",
                        "source": "jade", "category": j.get("category"), "usage": j.get("usage"), "why": "", "fix": ""})
    return out


def excerpts(rel: str, text: str, lines: list[int], pad: int = 40) -> list[dict]:
    """Windows around rule findings for files too large to send whole. Path 'file@N' means the excerpt starts at line N+1."""
    all_lines = text.split("\n")
    spans = []
    for ln in sorted(set(lines)):
        a, b = max(0, ln - 1 - pad), min(len(all_lines), ln + pad)
        if spans and a <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], b)
        else:
            spans.append([a, b])
    best = max(spans, key=lambda sp: sum(1 for ln in lines if sp[0] < ln <= sp[1]))
    a, b = best
    return [{"path": f"{rel}@{a}", "content": "\n".join(all_lines[a:b]) + "\n"}]



def unexcerpt(rows: list[dict], offsets: dict) -> list[dict]:
    for r in rows:
        m = re.match(r"^(.*)@(\d+)$", str(r.get("file") or ""))
        f, off = (m.group(1), int(m.group(2))) if m else (str(r.get("file") or ""), offsets.get(str(r.get("file") or "")))
        if off is not None:
            r["file"] = f
            try:
                r["line"] = int(r["line"]) + off
            except Exception:
                pass
    return rows


GROUND_CATS = {"qv_public_key", "weak_symmetric", "weak_hash", "weak_protocol", "pqc_present", None}
CRYPTO_TOKEN = re.compile(r"(?i)rsa|dsa|ecdh|ecc|\bec\b|curve|secp|prime256|p-?256|p-?384|ed25519|ed448|x25519|x448|\bdh\b|diffie|des|rc4|rc2|arcfour|blowfish|aes|ecb|md5|md4|sha|ssl|tls|ssh|ike|cipher|kex|crypt|pkey|key|cert|sign|digest|hash|hmac|kyber|dilithium|ml-?kem|ml-?dsa|slh-?dsa|sphincs|mlkem|algorithm|protocol")


def ground_findings(rows: list[dict], sent: list[dict]) -> tuple[list[dict], int]:
    """Grounding check (v1.1 Stage 0, 5 Dec 2026). Keep a Jade finding only if it names a file Jade was actually sent, its line lies inside the
    material sent for that file, the category is one of the contract categories, and a cryptographic token appears within 2 lines of it.
    Added after the pyca/pyopenssl beta scan, where Jade reported RSA-2048 at src/OpenSSL/crypto_config.py line 1, a file that does not
    exist and was never sent (the detect_config input was pyproject.toml only)."""
    spans = {}
    for f in sent:
        path, off = f["path"], 0
        m = re.match(r"^(.*)@(\d+)$", path)
        if m:
            path, off = m.group(1), int(m.group(2))
        lines = f["content"].split("\n")
        for p in {path, path[:-4] if path.endswith(".txt") else path}:
            spans.setdefault(p, []).append((off, lines))
    keep, dropped = [], 0
    for r in rows:
        f = str(r.get("file") or "")
        cand = spans.get(f)
        if cand is None:
            base = [p for p in spans if PurePosixPath(p).name == PurePosixPath(f).name]
            cand = spans.get(base[0]) if len(base) == 1 else None
            if cand is not None:
                r["file"] = base[0]
        ok = False
        if cand is not None and r.get("category") in GROUND_CATS:
            try:
                ln = int(r.get("line"))
            except Exception:
                ln = None
            for off, lines in cand:
                if ln is not None and off < ln <= off + len(lines):
                    i = ln - off - 1
                    if any(CRYPTO_TOKEN.search(lines[j]) for j in range(max(0, i - 2), min(len(lines), i + 3))):
                        ok = True
                        break
        if ok:
            keep.append(r)
        else:
            dropped += 1
    return keep, dropped


def pack_files(files: list[dict], budget: int = MODEL_CHAR_BUDGET) -> list[dict]:
    out, used = [], 0
    for f in files:
        n = len(f["content"])
        if n > budget:
            continue
        if used + n > budget:
            continue
        out.append(f)
        used += n
    return out


ASSUMED = {"lifetime": 10, "migration": 3}


def hndl_table(rows: list[tuple[str, str, str]]) -> str:
    head = "| System | Cryptography | Data | Confidentiality lifetime (years) | Migration time (years) | Exposure |\n|---|---|---|---|---|---|"
    return head + "\n" + "\n".join(f"| {s} | {c} | {d} | {ASSUMED['lifetime']} | {ASSUMED['migration']} | {e} |" for s, c, d, e in rows)


def systems_from(cands: list[Candidate], exposure: str, namer=None) -> list[tuple[str, str, str, str]]:
    by = defaultdict(list)
    for c in cands:
        if c.severity == "info":
            continue
        by[(namer or (lambda x: system_for(x.file)))(c)].append(c)
    if len(by) < 2:
        by = defaultdict(list)
        for c in cands:
            if c.severity != "info":
                by[c.file].append(c)
    rows = []
    for sysname, cs in sorted(by.items(), key=lambda kv: min(SEV_RANK.get(c.severity, 5) for c in kv[1]))[:10]:
        algs = []
        for c in sort_cands(cs):
            label = f"{c.algorithm}{'-' + str(c.key_size) if c.key_size else ''} ({c.usage})"
            if label not in algs:
                algs.append(label)
        rows.append((re.sub(r"[|\n]", " ", sysname)[:60], ", ".join(algs[:5]).replace("|", " "), "application data", exposure))
    return rows


def explain_card(c: Candidate, system: str) -> str:
    e = {"algorithm": f"{c.algorithm}{'-' + str(c.key_size) if c.key_size else ''}", "usage": c.usage, "context_line": (c.snippet or c.title)[:200], "system": system}
    return prompts.explain(e, "val")["A"]


def run_model_jobs(jobs: list[tuple[str, str]], emit, deadline: float) -> dict[str, dict]:
    """jobs: (task key, user prompt). Runs in parallel (the server batches them)."""
    res: dict[str, dict] = {}
    if not jobs:
        return res
    for k, _ in jobs:
        emit({"type": "model", "task": k, "state": "queued"})
    with ThreadPoolExecutor(max_workers=min(8, len(jobs))) as ex:
        futs = {k: ex.submit(generate, k, u, emit) for k, u in jobs}
        for k, f in futs.items():
            try:
                res[k] = f.result(timeout=max(5, deadline - time.time()))
            except Exception:
                res[k] = {"task": k, "ok": False, "error": "timed out"}
    return res


TASK_LABEL = {"detect_code": "Finding cryptography in code", "detect_config": "Finding cryptography in configuration",
              "cert_inventory": "Certificate inventory", "cbom": "Writing the CBOM (CycloneDX 1.6)", "hndl": "Ranking harvest-now-decrypt-later risk",
              "patch": "Drafting a patch", "explain1": "Explaining risk 1", "explain2": "Explaining risk 2", "explain3": "Explaining risk 3"}


def model_phase(emit, kind: str, cands: list[Candidate], code_files: list[dict], config_files: list[dict], cert_dumps: list[dict],
                exposure: str, patch_target: dict | None, system_name=lambda c: system_for(c.file)) -> dict:
    """Builds every Jade call for a scan, runs them, and parses them. Returns the model part of the result."""
    st = model_status()
    if not st["online"]:
        emit({"type": "notice", "level": "warn", "text": "Jade's model is offline right now, so these results come from the rule checks only. Try again later for Jade's analysis."})
        return {"online": False, "calls": []}
    emit({"type": "progress", "text": "Jade is reading the material"})
    deadline = time.time() + SCAN_BUDGET_S - 60
    jobs = []
    code_in, conf_in, cert_in = pack_files(code_files), pack_files(config_files), pack_files(cert_dumps)
    if code_in:
        jobs.append(("detect_code", prompts.detection(code_in, "code")["A"]))
    if conf_in:
        jobs.append(("detect_config", prompts.detection(conf_in, "config")["A"]))
    if cert_in:
        jobs.append(("cert_inventory", prompts.cert_inventory(cert_in)["A"]))
    cbom_in = pack_files(code_files + config_files + cert_dumps)
    if cbom_in:
        jobs.append(("cbom", prompts.cbom(cbom_in)["A"]))
    top = top_distinct(cands)
    for i, c in enumerate(top, 1):
        jobs.append((f"explain{i}", explain_card(c, system_name(c))))
    systems = systems_from(cands, exposure, system_name if kind == "website" else None)
    if len(systems) >= 2:
        jobs.append(("hndl", prompts.hndl(HNDL_POLICY, hndl_table(systems), None)["A"]))
    if patch_target:
        p = {"target": patch_target["path"], "interface": "keep every existing public function name, signature and return type", "need_hybrid": False}
        jobs.append(("patch", prompts.patch(p, [patch_target])["A"]))
    res = run_model_jobs(jobs, emit, deadline)
    out = {"online": True, "calls": [{"task": k, "label": TASK_LABEL.get(k, k), "ok": v.get("ok"), "seconds": v.get("seconds"), "tokens": v.get("tokens"),
                                       "error": v.get("error")} for k, v in res.items()]}
    jf = []
    for k in ("detect_code", "detect_config", "cert_inventory"):
        if res.get(k, {}).get("ok"):
            jf += unexcerpt(jade_findings(res[k]["text"]), {f["path"].rsplit("@", 1)[0]: int(f["path"].rsplit("@", 1)[1]) for f in code_files + config_files if re.search(r"@\d+$", f["path"])})
    jf, dropped = ground_findings(jf, code_in + conf_in + cert_in)
    out["findings"] = jf
    out["ungrounded_dropped"] = dropped
    if res.get("cert_inventory", {}).get("ok"):
        out["certificates"] = jade_certs(res["cert_inventory"]["text"])
    if res.get("cbom", {}).get("ok"):
        out["cbom"] = cbom_view(res["cbom"]["text"])
        out["cbom"]["truncated"] = res["cbom"].get("finish") == "length"
    out["explanations"] = {}
    for i, c in enumerate(top, 1):
        r = res.get(f"explain{i}")
        if r and r.get("ok"):
            out["explanations"][c.id] = explain_text(r["text"])
    if "hndl" in res:
        known = {s for s, _, _, _ in systems}
        rk = [r for r in (hndl_view(res["hndl"]["text"]) if res["hndl"].get("ok") else []) if r["system"] in known]
        for i, r in enumerate(rk, 1):
            r["rank"] = i
        out["hndl"] = {"ranking": rk,
                       "systems": [{"system": s, "cryptography": c, "exposure": e} for s, c, _, e in systems], "assumptions": ASSUMED}
    if patch_target and res.get("patch", {}).get("ok"):
        cand = extract_patch(res["patch"]["text"])
        out["patch"] = {"target": patch_target["path"], "found": cand is not None,
                        "diff": "".join(difflib.unified_diff(patch_target["content"].splitlines(True), (cand or "").splitlines(True),
                                                             "a/" + patch_target["path"], "b/" + patch_target["path"]))[:60000] if cand else ""}
    return out


HNDL_POLICY = prompts.__dict__.get("HNDL_POLICY") or (
    "Score each system as Q x (L + M) x E and rank from highest to lowest score. Q = 1.0 if any key establishment or key wrapping that protects "
    "confidentiality relies on RSA, elliptic-curve, finite-field Diffie-Hellman, X25519 or X448 (including a classical fallback that is still accepted); "
    "Q = 0.3 if key establishment is post-quantum (ML-KEM or a hybrid with ML-KEM) or there is no public-key encryption, but signatures or authentication "
    "rely on RSA, ECDSA or EdDSA; Q = 0 if both are post-quantum or no public-key cryptography is used. L = years the data must stay confidential. "
    "M = years needed to migrate the system. E = 1.0 internet-facing, 0.7 partner network, 0.4 internal only.")


def top_distinct(cands: list[Candidate], n: int = 3) -> list[Candidate]:
    out, seen = [], set()
    for c in sort_cands(cands):
        k = (c.rule_id, c.algorithm, c.key_size)
        if c.severity == "info" or k in seen:
            continue
        seen.add(k)
        out.append(c)
    return out[:n]


def summarise(kind: str, label: str, cands: list[Candidate], score: int, grade: str, model: dict, extra: dict) -> dict:
    top = top_distinct(cands)
    expl = model.get("explanations", {}) if model else {}
    risks = [{"id": c.id, "title": c.title, "severity": c.severity, "where": f"{c.file}:{c.line_start}", "quantum_vulnerable": c.quantum_vulnerable,
              "rule_says": c.message, "jade_says": expl.get(c.id), "fix": c.suggested_fix} for c in top]
    steps = []
    for c in top:
        if c.suggested_fix and c.suggested_fix not in steps and c.suggested_fix != "No change needed.":
            steps.append(c.suggested_fix)
    if not steps:
        steps = ["Nothing urgent was found. Keep libraries current and re-check after configuration changes."]
    rules = [finding_row(c) for c in sort_cands(cands)]
    rows = agreement(rules, model.get("findings", []) if model else [])
    qv = sum(1 for c in cands if c.quantum_vulnerable)
    return {"kind": kind, "label": label, "grade": grade, "score": score, "top_risks": risks, "next_steps": steps[:3],
            "counts": {"rule_findings": len(cands), "quantum_vulnerable": qv, "jade_findings": len(model.get("findings", [])) if model else 0,
                       "both": sum(1 for r in rows if r["source"] == "both"), "jade_only": sum(1 for r in rows if r["source"] == "jade"),
                       "rules_only": sum(1 for r in rows if r["source"] == "rules")},
            "findings": rows[:3000], "model": model, **extra}


# ------------------------------------------------------------------ streaming wrapper
def stream_job(request: Request, kind: str, work):
    with _active_lock:
        if _active["n"] >= MAX_ACTIVE:
            return JSONResponse({"error": "Jade is busy with other checks. Try again in a minute."}, status_code=429)
        _active["n"] += 1
    netguard.install()
    if api_base():
        netguard.set_model_endpoint(api_base())
    q: "queue.Queue[dict | None]" = queue.Queue()
    started = time.time()

    def runner():
        try:
            res = work(q.put)
            res["elapsed_s"] = round(time.time() - started, 1)
            q.put({"type": "result", "result": res})
        except UserError as e:
            q.put({"type": "error", "text": str(e)})
        except (siteprobe.SiteError, gitrepo.RepoError) as e:
            q.put({"type": "error", "text": scrub(str(e))[:300]})
        except Exception:
            q.put({"type": "error", "text": "The check failed unexpectedly. Please try again."})
        finally:
            with _active_lock:
                _active["n"] -= 1
            q.put(None)

    threading.Thread(target=runner, daemon=True, name=f"{kind}-{uuid.uuid4().hex[:6]}").start()

    def gen():
        yield json.dumps({"type": "start", "kind": kind}) + "\n"
        while True:
            try:
                ev = q.get(timeout=10)
            except queue.Empty:
                yield json.dumps({"type": "beat"}) + "\n"
                continue
            if ev is None:
                break
            yield json.dumps(ev, default=str) + "\n"

    return StreamingResponse(gen(), media_type="application/x-ndjson", headers={**SEC_HEADERS, "X-Accel-Buffering": "no"})


class UserError(Exception):
    pass


async def json_body(request: Request, limit: int = 20000) -> dict:
    raw = await request.body()
    if len(raw) > limit:
        raise StarletteHTTPException(413, "Request too large.")
    try:
        d = json.loads(raw or b"{}")
    except Exception:
        raise StarletteHTTPException(400, "Invalid JSON.")
    if not isinstance(d, dict):
        raise StarletteHTTPException(400, "Invalid JSON.")
    return d


# ------------------------------------------------------------------ flow 1: website
@app.post("/api/check/website")
async def check_website(request: Request):
    body = await json_body(request)
    raw = str(body.get("target") or "")[:300]
    try:
        domain = siteprobe.normalise_target(raw)
    except siteprobe.SiteError as e:
        return JSONResponse({"error": str(e)}, status_code=400)

    def work(emit):
        emit({"type": "progress", "text": f"Looking up {domain}"})
        ip = siteprobe.resolve_public(domain)
        emit({"type": "progress", "text": f"Checking the secure connection to {domain}"})
        site = siteprobe.run(domain, ip)
        files = sitescan.evidence_files(site)
        cands = sitescan.candidates(site, files)
        emit({"type": "progress", "text": f"Connection checks done: grade {site['grade']}, {len(cands)} findings"})
        ev = [{"path": p, "content": "\n".join(lines) + "\n"} for p, lines in files.items()]
        model = model_phase(emit, "website", cands, [], ev, [], "internet-facing", None,
                            system_name=lambda c: f"{domain} {('TLS key exchange' if 'tls-handshake' in c.file else 'certificates' if 'cert' in c.file else 'web server')}")
        chain = site["facts"].get("chain", [])
        certs_det = [{"subject": c.get("subject"), "issuer": c.get("issuer"), "key": f"{c.get('key_algorithm')}{'-' + str(c['key_size']) if c.get('key_size') else ''}",
                      "signature": c.get("signature_algorithm"), "expires": str(c.get("not_after", ""))[:10],
                      "quantum_vulnerable": str(c.get("key_algorithm", "")).upper() in ("RSA", "ECDSA", "EC", "DSA", "ED25519", "ED448")} for c in chain]
        extra = {"site": {"domain": domain, "summary": site.get("summary"), "checks": [{k: c.get(k) for k in ("title", "status", "value", "explanation")} for c in site["checks"]],
                          "hybrid_pq": site["facts"].get("hybrid_pq"), "pq_groups": site["facts"].get("pq_groups")},
                 "certificates": certs_det, "grade_basis": "Website grade from Jade's measured connection checks"}
        return summarise("website", domain, cands, site["score"], site["grade"], model, extra)

    return stream_job(request, "website", work)


# ------------------------------------------------------------------ flow 2: repository
@app.post("/api/check/repo")
async def check_repo(request: Request):
    body = await json_body(request)
    try:
        spec = gitrepo.parse_repo_url(str(body.get("url") or "")[:500], (str(body.get("ref"))[:200] if body.get("ref") else None))
    except gitrepo.RepoError as e:
        return JSONResponse({"error": str(e)}, status_code=400)

    def work(emit):
        tmp = Path(tempfile.mkdtemp(prefix="jbeta-"))
        try:
            emit({"type": "progress", "text": f"Downloading {spec['display']}"})
            stats = gitrepo.stream_fetch(spec, tmp, deadline=time.time() + 150,
                                         progress=lambda p: emit({"type": "progress", "text": f"Downloaded {p['packed_kb']} KB, kept {p['kept']} files"}))
            emit({"type": "progress", "text": f"{stats['files']} files kept; running the rule checks"})
            return scan_tree(emit, tmp, "repo", spec["display"] + (f" @ {spec['ref']}" if spec.get("ref") else ""),
                             {"repo": {"name": spec["display"], "url": spec.get("web_url"), "commit": stats.get("commit"), "files": stats.get("files"),
                                       "truncated": stats.get("truncated")}})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    return stream_job(request, "repo", work)


def scan_tree(emit, root: Path, kind: str, label: str, extra: dict, exposure: str = "internal only") -> dict:
    walked = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            rel = p.relative_to(root).as_posix()
            wf = classify(rel, p)
            if wf:
                walked.append(wf)
    cands: list[Candidate] = []
    for wf in walked[:30000]:
        try:
            cands.extend(scan_file(wf))
        except Exception:
            continue
    emit({"type": "progress", "text": f"Rule checks found {len(cands)} findings in {len(walked)} files"})
    # Material for the model: files with findings first (most severe first); private key material never included.
    by_file = defaultdict(list)
    for c in cands:
        by_file[c.file].append(c)
    order = sorted(by_file, key=lambda f: (min(SEV_RANK.get(c.severity, 5) for c in by_file[f]), -len(by_file[f])))
    kinds = {wf.rel: wf for wf in walked}
    code_files, config_files, cert_dumps = [], [], []
    patch_target = None
    for rel in order:
        wf = kinds.get(rel)
        if not wf or rcerts.is_private_key_path(rel):
            continue
        if wf.kind == "certificate":
            try:
                data = wf.abs.read_bytes()
            except OSError:
                continue
            dumps = [cert_dump(c) for c in load_certs(data)]
            if dumps:
                cert_dumps.append({"path": rel + ".txt", "content": "".join(dumps)})
            continue
        try:
            text = wf.abs.read_text("utf-8", "replace")
        except OSError:
            continue
        text, _ = strip_private(text)
        if not text.strip():
            continue
        f = {"path": rel, "content": text}
        target = code_files if wf.kind == "code" else config_files
        if len(text) > MODEL_CHAR_BUDGET // 2:
            target.extend(excerpts(rel, text, [c.line_start for c in by_file[rel]]))
        else:
            target.append(f)
        if patch_target is None and wf.kind in ("code", "config") and len(text) < 6000 and any(c.quantum_vulnerable or c.severity in ("critical", "high") for c in by_file[rel]):
            patch_target = f
    score, grade = grade_from(cands)
    model = model_phase(emit, kind, cands, code_files, config_files, cert_dumps, exposure, patch_target)
    sent = len(pack_files(code_files)) + len(pack_files(config_files)) + len(pack_files(cert_dumps))
    extra = {**extra, "grade_basis": "Readiness grade from the rule checks", "files_scanned": len(walked), "files_read_by_jade": sent}
    certs_det = []
    for c in cands:
        if c.rule_id == "cert.key" and isinstance(c.extra.get("certificate"), dict):
            m = c.extra["certificate"]
            certs_det.append({"subject": m.get("subject"), "issuer": m.get("issuer"), "key": f"{m.get('key_algorithm')}{'-' + str(m['key_size']) if m.get('key_size') else ''}",
                              "signature": m.get("signature_algorithm"), "expires": str(m.get("not_after", ""))[:10], "quantum_vulnerable": c.quantum_vulnerable,
                              "file": c.file})
    extra["certificates"] = certs_det[:500]
    return summarise(kind, label, cands, score, grade, model, extra)


# ------------------------------------------------------------------ flow 3 and 4: pasted or uploaded files, certificates
async def read_uploads(request: Request, default_name: str = "pasted.conf") -> tuple[list[tuple[str, bytes]], list[str]]:
    clen = int(request.headers.get("content-length") or 0)
    if clen > MAX_TOTAL_BYTES + 200_000:
        raise UserError("The upload is larger than 3 MB. Send fewer or smaller files.")
    form = await request.form(max_files=MAX_FILES + 1, max_fields=10)
    items, notes = [], []
    total = 0
    paste = form.get("paste")
    if isinstance(paste, str) and paste.strip():
        if len(paste) > MAX_PASTE:
            raise UserError("Pasted text is longer than 400,000 characters.")
        name = re.sub(r"[^A-Za-z0-9._-]", "_", str(form.get("paste_name") or default_name))[:80] or default_name
        items.append((name, paste.encode()))
        total += len(paste)
    files = form.getlist("files")
    if len(files) > MAX_FILES:
        raise UserError(f"Send at most {MAX_FILES} files at a time.")
    for uf in files:
        if isinstance(uf, str):
            continue
        name = PurePosixPath((uf.filename or "file").replace("\\", "/")).name
        name = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:120] or "file"
        data = await uf.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            notes.append(f"{name}: skipped (larger than 1 MB)")
            continue
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise UserError("The upload is larger than 3 MB in total.")
        ext = PurePosixPath(name.lower()).suffix
        if ext == ".zip":
            items.extend(unzip(name, data, notes))
            continue
        if ext in (".key",) or ext in (".p8", ".ppk"):
            notes.append(f"{name}: skipped (private key files are never read)")
            continue
        if ext not in TEXT_EXT and ext not in BINARY_OK:
            notes.append(f"{name}: skipped (file type not supported)")
            continue
        items.append((name, data))
    return items, notes


def unzip(name: str, data: bytes, notes: list[str]) -> list[tuple[str, bytes]]:
    out = []
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        notes.append(f"{name}: not a readable zip")
        return out
    total = 0
    for zi in z.infolist()[:2000]:
        if zi.is_dir():
            continue
        rel = zi.filename.replace("\\", "/")
        if rel.startswith("/") or ".." in PurePosixPath(rel).parts or zi.file_size > MAX_FILE_BYTES:
            continue
        ext = PurePosixPath(rel.lower()).suffix
        if ext not in TEXT_EXT and ext not in BINARY_OK or ext in (".key", ".p8", ".ppk"):
            continue
        total += zi.file_size
        if total > 20_000_000 or len(out) >= 3000:
            notes.append(f"{name}: stopped at the unpacked size limit")
            break
        with z.open(zi) as fh:
            out.append((rel, fh.read(MAX_FILE_BYTES + 1)[:MAX_FILE_BYTES]))
    notes.append(f"{name}: {len(out)} files unpacked")
    return out


def write_items(items: list[tuple[str, bytes]], root: Path) -> tuple[int, list[str]]:
    removed, notes = 0, []
    for rel, data in items:
        rel = "/".join(p for p in PurePosixPath(rel).parts if p not in ("..", "/", "")) or "file"
        dest = (root / rel).resolve()
        if not str(dest).startswith(str(root.resolve())):
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        if b"\0" not in data[:2048]:
            try:
                t = data.decode("utf-8")
                t2, n = strip_private(t)
                if n:
                    removed += n
                    notes.append(f"{rel}: {n} private key block(s) removed before analysis")
                data = t2.encode()
            except UnicodeDecodeError:
                pass
        dest.write_bytes(data)
    return removed, notes


@app.post("/api/check/files")
async def check_files(request: Request):
    try:
        items, notes = await read_uploads(request)
    except UserError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    if not items:
        return JSONResponse({"error": "Paste some configuration or code, or choose files first." + (" " + "; ".join(notes) if notes else "")}, status_code=400)

    def work(emit):
        tmp = Path(tempfile.mkdtemp(prefix="jbeta-"))
        try:
            removed, n2 = write_items(items, tmp)
            emit({"type": "progress", "text": f"Read {len(items)} file(s); running the rule checks"})
            res = scan_tree(emit, tmp, "files", f"{len(items)} file(s)" if len(items) > 1 else items[0][0], {})
            res["notes"] = notes + n2
            res["private_keys_removed"] = removed
            return res
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    return stream_job(request, "files", work)


@app.post("/api/check/certs")
async def check_certs(request: Request):
    try:
        items, notes = await read_uploads(request, "pasted.pem")
    except UserError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    if not items:
        return JSONResponse({"error": "Paste a certificate (PEM) or choose certificate files first."}, status_code=400)

    def work(emit):
        cands: list[Candidate] = []
        dumps, rows = [], []
        removed = 0
        for name, data in items:
            low = name.lower()
            if b"\0" not in data[:2048]:
                try:
                    t, n = strip_private(data.decode("utf-8"))
                    removed += n
                    data = t.encode()
                except UnicodeDecodeError:
                    pass
            path = name if PurePosixPath(low).suffix in CERT_EXT | {".p12", ".pfx", ".jks", ".keystore"} else name + ".pem"
            name = path
            try:
                cands.extend(rcerts.scan_cert_file(path, lambda d=data: d))
            except Exception:
                pass
            certs = load_certs(data)
            if certs:
                dumps.append({"path": f"certs/{PurePosixPath(name).name}.txt", "content": "".join(cert_dump(c) for c in certs)})
            elif PurePosixPath(low).suffix in (".p12", ".pfx", ".jks", ".keystore"):
                notes.append(f"{name}: key store read by the rule checks only (not sent to the model)")
            else:
                notes.append(f"{name}: no certificate found")
        cands = [c for c in cands if c.rule_id != "cert.privatekey"] + [c for c in cands if c.rule_id == "cert.privatekey"]
        for c in cands:
            if c.rule_id == "cert.key" and isinstance(c.extra.get("certificate"), dict):
                m = c.extra["certificate"]
                rows.append({"subject": m.get("subject"), "issuer": m.get("issuer"), "key": f"{m.get('key_algorithm')}{'-' + str(m['key_size']) if m.get('key_size') else ''}",
                             "signature": m.get("signature_algorithm"), "expires": str(m.get("not_after", ""))[:10], "quantum_vulnerable": c.quantum_vulnerable, "file": c.file})
        if not rows and not cands:
            raise UserError("No certificate could be read. Paste PEM text (-----BEGIN CERTIFICATE-----) or upload .pem, .crt, .cer or .der files.")
        emit({"type": "progress", "text": f"Read {len(rows)} certificate(s); Jade is building the inventory"})
        score, grade = grade_from(cands)
        model = model_phase(emit, "certs", cands, [], [], dumps, "internet-facing", None, system_name=lambda c: "certificate estate")
        extra = {"certificates": rows, "grade_basis": "Readiness grade from the certificate rule checks", "notes": notes, "private_keys_removed": removed}
        return summarise("certs", f"{len(rows)} certificate(s)", cands, score, grade, model, extra)

    return stream_job(request, "certs", work)


@app.get("/api/model")
def model_info():
    s = model_status()
    return {"online": s["online"]}
