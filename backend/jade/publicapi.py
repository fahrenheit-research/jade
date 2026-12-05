"""Jade product API v1 (Fahrenheit Research), 5 Dec 2026.

Stable, key-protected API served by the Vercel project jade-beta under /api/v1/. The website that calls it only needs
JADE_API_BASE_URL and JADE_API_KEY; the model box behind it can move without any change on the caller's side.

Routes
  GET  /api/v1/health             open; product status and whether the Jade model is online
  GET  /api/v1/models             key; OpenAI-style model list (jade-v1)
  POST /api/v1/scan               key; code, configuration or certificate text or files -> findings and a CycloneDX 1.6 CBOM
                                  (Jade output contract 1.0.0, files/outputs/jade_output_schema.json) plus Jade's model analysis
  POST /api/v1/chat/completions   key; OpenAI-compatible chat completion, model "jade-v1" (non-streaming)
  GET  /api/v1/key                key; the calling key's id, tier, expiry and limits (never the key)

Keys: static keys in JADE_API_KEYS (tier "partner", limits as before) and self-serve signed keys created by beta users in the
console under API access (backend/jade/apikeys.py; tiers "free" jade_beta_ and "pro" jade_live_, signed with
JADE_API_SIGNING_SECRET, 30 days, revocable). Per-key limits by tier come from apikeys.tier_limits(). A global ceiling protects the
single model box: JADE_API_MAX_INFLIGHT model-using requests at once (default 4) and JADE_API_GLOBAL_SCANS_PER_MIN (default 20);
beyond it a scan returns 503 model_busy with the rule-based result in "fallback", and chat returns 503 model_busy.

Environment (Vercel, server side only)
  JADE_API_KEYS          comma-separated product keys (jade_live_...); several allowed so keys can rotate
  JADE_UPSTREAM_URL      model gateway base URL (falls back to JADE_API_BASE)
  JADE_UPSTREAM_SECRET   shared secret the gateway on the box checks (falls back to JADE_API_KEY)
  JADE_CORS_ORIGINS      comma-separated extra browser origins; https://jade-fr-beta.vercel.app is always allowed
  JADE_API_RPM           requests per minute per pro or partner key (default 60); JADE_API_FREE_RPM for free keys (default 30)
  JADE_API_SCANS_PER_HOUR scans per hour per pro or partner key (default 60); JADE_API_FREE_SCANS_PER_HOUR (default 10)
  JADE_API_CHATS_PER_HOUR chats per hour per pro or partner key (default 600); JADE_API_FREE_CHATS_PER_HOUR (default 60)
  JADE_API_MAX_BYTES     largest request body in bytes (default 3,000,000)
Rate limits are kept in memory per function instance, so they are soft across instances.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
import zipfile
from collections import defaultdict, deque
from pathlib import Path

import httpx

from . import beta as jb

API_VERSION = "1.0.0"
MODEL_ID = "jade-v1"
BETA_ORIGIN = "https://jade-fr-beta.vercel.app"
MAX_FILES = 25
MAX_FILE_BYTES = 1_000_000
MAX_CHAT_CHARS = 120_000
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

LANGS = {"python", "java", "go", "javascript", "typescript", "c", "cpp", "csharp", "nginx", "apache", "haproxy", "openssh", "openvpn",
         "wireguard", "ipsec", "kubernetes", "terraform", "ansible", "cloud_kms", "yaml", "json", "xml", "properties", "pem", "der", "jks",
         "pkcs12", "dependency_manifest", "other"}
LANG_ALIAS = {"sshd": "openssh", "ssh": "openssh", "ssh_config": "openssh", "sshd_config": "openssh", "dockerfile": "other", "toml": "other",
              "ini": "properties", "conf": "other", "certificate": "pem", "crt": "pem", "cer": "der", "p12": "pkcs12", "pfx": "pkcs12",
              "keystore": "jks", "manifest": "dependency_manifest", "requirements": "dependency_manifest", "pip": "dependency_manifest",
              "npm": "dependency_manifest", "maven": "dependency_manifest", "gradle": "dependency_manifest", "kotlin": "java",
              "k8s": "kubernetes", "tf": "terraform", "hcl": "terraform", "yml": "yaml", "website": "other"}
CATS = {"code", "config", "iac", "certificate", "dependency"}
USAGES = {"key_exchange", "signature", "encryption", "hashing", "mac", "kdf", "random", "certificate", "protocol_config", "other"}
USAGE_ALIAS = {"kex": "key_exchange", "key_agreement": "key_exchange", "key_transport": "key_exchange", "sign": "signature",
               "signing": "signature", "hash": "hashing", "digest": "hashing", "cipher": "encryption", "protocol": "protocol_config",
               "tls": "protocol_config", "rng": "random", "key_derivation": "kdf"}
PRIMITIVE = {"key_exchange": "key-agree", "signature": "signature", "encryption": "block-cipher", "hashing": "hash", "mac": "mac",
             "kdf": "kdf", "random": "drbg", "certificate": "signature", "protocol_config": "other", "other": "other"}
FUNCS = {"key_exchange": ["keygen", "keyderive"], "signature": ["sign", "verify"], "encryption": ["encrypt", "decrypt"], "hashing": ["digest"],
         "mac": ["tag"], "kdf": ["keyderive"], "random": ["generate"], "certificate": ["sign", "verify"], "protocol_config": ["other"],
         "other": ["other"]}
CLASSICAL = {("RSA", 1024): 80, ("RSA", 2048): 112, ("RSA", 3072): 128, ("RSA", 4096): 152, ("DH", 1024): 80, ("DH", 2048): 112,
             ("DSA", 1024): 80, ("DSA", 2048): 112, ("ECDSA", 256): 128, ("ECDH", 256): 128, ("ECDSA", 384): 192, ("ECDH", 384): 192}
CLASSICAL_FIXED = {"MD5": 0, "MD4": 0, "SHA-1": 63, "SHA1": 63, "3DES": 112, "DES": 56, "RC4": 0, "RC2": 0, "Blowfish": 64, "X25519": 128,
                   "Ed25519": 128, "Curve25519": 128, "SHA-256": 128, "SHA-384": 192, "SHA-512": 256, "AES-256": 256, "AES-128": 128,
                   "AES": 128, "ML-KEM-768": 192, "ML-DSA-65": 192, "ML-KEM-1024": 256, "ML-DSA-87": 256}
NIST_PQ = {"ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5, "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5, "AES-128": 1, "AES-256": 5,
           "SHA-256": 2, "SHA-384": 4, "SHA-512": 5}
BANDS = [(80, "critical"), (60, "high"), (40, "medium"), (1, "low"), (0, "none")]


# ------------------------------------------------------------------ configuration
def _env_list(name: str) -> list[str]:
    return [x.strip() for x in (os.environ.get(name) or "").split(",") if x.strip()]


def api_keys() -> list[str]:
    return [k for k in _env_list("JADE_API_KEYS") if len(k) >= 24]


def upstream_url() -> str:
    return (os.environ.get("JADE_UPSTREAM_URL") or os.environ.get("JADE_API_BASE") or "").rstrip("/")


def upstream_secret() -> str:
    return os.environ.get("JADE_UPSTREAM_SECRET") or os.environ.get("JADE_API_KEY") or ""


def cors_origins() -> set[str]:
    return {BETA_ORIGIN, *(o.rstrip("/") for o in _env_list("JADE_CORS_ORIGINS"))}


def _int_env(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except ValueError:
        return default


def max_bytes() -> int:
    return _int_env("JADE_API_MAX_BYTES", 3_000_000)


# ------------------------------------------------------------------ limits (in memory, per instance)
_lock = threading.Lock()
_hits: dict[str, deque] = defaultdict(deque)


def _allow(bucket: str, limit: int, window: int) -> tuple[bool, int]:
    now = time.time()
    with _lock:
        q = _hits[bucket]
        while q and q[0] <= now - window:
            q.popleft()
        if len(q) >= limit:
            return False, max(1, int(q[0] + window - now) + 1)
        q.append(now)
        return True, 0


def key_id(key: str) -> str:
    return "key_" + hashlib.sha256(key.encode()).hexdigest()[:12]


def check_key(auth: str) -> tuple[dict | None, str | None]:
    """Returns (identity, error code). identity = {"id", "tier", "kind", "expires_at"}; never holds the key itself.

    Static keys (JADE_API_KEYS) are compared in constant time against every configured key, as before. Self-serve keys
    (jade_beta_1. or jade_live_1.) are checked by their HMAC signature, expiry and the revocation list (apikeys.parse)."""
    from . import apikeys
    keys = api_keys()
    if not keys and not apikeys.enabled():
        return None, "api_not_configured"
    if not auth:
        return None, "missing_api_key"
    if not auth.lower().startswith("bearer "):
        return None, "invalid_api_key"
    given = auth[7:].strip()
    if apikeys.looks_signed(given):
        info, why = apikeys.parse(given)
        if info:
            return {"id": info["id"], "tier": info["tier"], "kind": "self_serve", "expires_at": info["expires_at"]}, None
        return None, {"expired": "expired_api_key", "revoked": "revoked_api_key"}.get(why or "", "invalid_api_key")
    ok = None
    gd = hashlib.sha256(given.encode()).digest()
    for k in keys:  # constant time over every configured key
        if hmac.compare_digest(gd, hashlib.sha256(k.encode()).digest()):
            ok = k
    if not ok:
        return None, "invalid_api_key"
    return {"id": key_id(ok), "tier": "partner", "kind": "static", "expires_at": None}, None


# ------------------------------------------------------------------ global ceiling protecting the single model box
_inflight = 0


def _model_slot_take() -> bool:
    """One of JADE_API_MAX_INFLIGHT model-using API requests at once per instance, and JADE_API_GLOBAL_SCANS_PER_MIN
    model scans per minute across every key. When either is full the caller gets the 503 path (scan: rule-based fallback)."""
    global _inflight
    with _lock:
        if _inflight >= _int_env("JADE_API_MAX_INFLIGHT", 4):
            return False
        _inflight += 1
        return True


def _model_slot_give() -> None:
    global _inflight
    with _lock:
        _inflight = max(0, _inflight - 1)


# ------------------------------------------------------------------ ASGI plumbing
SEC_HEADERS = [(b"content-type", b"application/json"), (b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff"),
               (b"strict-transport-security", b"max-age=63072000; includeSubDomains"), (b"referrer-policy", b"no-referrer"),
               (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"), (b"x-frame-options", b"DENY"),
               (b"x-robots-tag", b"noindex, nofollow")]

ERR_STATUS = {"missing_api_key": 401, "invalid_api_key": 401, "expired_api_key": 401, "revoked_api_key": 401, "model_busy": 503, "api_not_configured": 503, "rate_limited": 429, "payload_too_large": 413,
              "unsupported_media_type": 415, "invalid_request": 400, "not_found": 404, "method_not_allowed": 405, "model_unavailable": 503,
              "origin_not_allowed": 403, "context_length_exceeded": 400, "internal_error": 500, "upstream_error": 502, "timeout": 504}
ERR_MSG = {"missing_api_key": "Send your API key in the Authorization header as: Bearer <key>.",
           "invalid_api_key": "The API key is not valid.",
           "api_not_configured": "The API has no keys configured on this deployment.",
           "not_found": "No such endpoint.", "method_not_allowed": "Method not allowed for this endpoint.",
           "origin_not_allowed": "This browser origin is not allowed. Call the API from your server instead.",
           "model_unavailable": "The Jade model is temporarily unavailable. Please retry shortly.",
           "internal_error": "Something went wrong on our side.",
           "expired_api_key": "This API key has expired. Create a new key in the Jade console under API access.",
           "revoked_api_key": "This API key has been revoked. Create a new key in the Jade console under API access.",
           "model_busy": "The Jade model is busy. Please retry shortly."}


class Resp:
    def __init__(self, status: int, body: dict, headers: list | None = None):
        self.status, self.body, self.headers = status, body, headers or []


def error(code: str, message: str | None = None, status: int | None = None, extra: dict | None = None, headers: list | None = None) -> Resp:
    body = {"error": {"type": "invalid_request_error" if (status or ERR_STATUS.get(code, 400)) < 500 else "api_error", "code": code,
                      "message": message or ERR_MSG.get(code, code.replace("_", " "))}}
    if extra:
        body.update(extra)
    return Resp(status or ERR_STATUS.get(code, 400), body, headers)


async def _read_body(receive, limit: int) -> bytes | None:
    chunks, size = [], 0
    while True:
        m = await receive()
        if m["type"] == "http.disconnect":
            break
        b = m.get("body", b"")
        size += len(b)
        if size > limit:
            return None
        chunks.append(b)
        if not m.get("more_body"):
            break
    return b"".join(chunks)


class V1:
    """ASGI wrapper: /api/v1/* is answered here; everything else goes to the console app unchanged."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not (scope.get("path", "") + "/").startswith("/api/v1/"):
            return await self.app(scope, receive, send)
        rid = "req_" + uuid.uuid4().hex[:16]
        hdrs = {k.decode().lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        origin = hdrs.get("origin", "").rstrip("/")
        cors = []
        if origin and origin in cors_origins():
            cors = [(b"access-control-allow-origin", origin.encode()), (b"vary", b"Origin"),
                    (b"access-control-expose-headers", b"X-Request-Id, Retry-After, X-Jade-Mode")]
        try:
            if scope["method"] == "OPTIONS":
                if not cors:
                    r = error("origin_not_allowed")
                else:
                    r = Resp(204, {}, [(b"access-control-allow-methods", b"GET, POST, OPTIONS"),
                                       (b"access-control-allow-headers", b"Authorization, Content-Type"), (b"access-control-max-age", b"600")])
            elif origin and not cors and scope["method"] != "GET":
                r = error("origin_not_allowed")
            else:
                r = await self.route(scope, receive, hdrs)
        except Exception:
            r = error("internal_error")
        out = [] if r.status == 204 else [h for h in SEC_HEADERS]
        out += cors + [(b"x-request-id", rid.encode())] + [(k if isinstance(k, bytes) else k.encode(), v if isinstance(v, bytes) else str(v).encode()) for k, v in r.headers]
        body = b"" if r.status == 204 else json.dumps({**r.body, **({"request_id": rid} if "error" in r.body else {})}, ensure_ascii=False).encode()
        await send({"type": "http.response.start", "status": r.status, "headers": out + [(b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})

    async def route(self, scope, receive, hdrs) -> Resp:
        path = scope["path"].rstrip("/")
        method = scope["method"]
        routes = {"/api/v1/health": ("GET",), "/api/v1/models": ("GET",), "/api/v1/key": ("GET",), "/api/v1/scan": ("POST",), "/api/v1/chat/completions": ("POST",)}
        if path not in routes:
            return error("not_found")
        if method not in routes[path]:
            return error("method_not_allowed", headers=[("allow", ", ".join(routes[path]))])
        if path == "/api/v1/health":
            st = jb.model_status() if upstream_url() else {"online": False}
            return Resp(200, {"status": "ok", "api_version": API_VERSION, "product": "Jade by Fahrenheit Research", "model": MODEL_ID,
                              "model_online": bool(st.get("online")), "time": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")})
        ident, err = check_key(hdrs.get("authorization", ""))
        if err:
            return error(err)
        from . import apikeys
        kid, lim = ident["id"], apikeys.tier_limits()[ident["tier"]]
        th = [("x-jade-key-tier", ident["tier"])]
        ok, retry = _allow("rpm:" + kid, lim["requests_per_minute"], 60)
        if not ok:
            return error("rate_limited", f"Too many requests for this key. Retry in {retry} seconds.", headers=[("retry-after", retry)] + th)
        if path == "/api/v1/key":
            return Resp(200, {"object": "jade.key", "id": kid, "tier": ident["tier"], "kind": ident["kind"],
                              "expires_at": ident["expires_at"], "limits": lim}, th)
        if path == "/api/v1/models":
            return Resp(200, {"object": "list", "data": [{"id": MODEL_ID, "object": "model", "created": 1796428800, "owned_by": "fahrenheit-research",
                                                          "context_length": jb.CTX, "max_output_tokens": jb.MAXNEW}]})
        cl = hdrs.get("content-length")
        if cl and cl.isdigit() and int(cl) > max_bytes():
            return error("payload_too_large", f"The request body is larger than {max_bytes():,} bytes.")
        ct = hdrs.get("content-type", "").lower()
        if not (ct.startswith("application/json") or (path == "/api/v1/scan" and ct.startswith("multipart/form-data"))):
            return error("unsupported_media_type", "Send application/json" + (" or multipart/form-data." if path == "/api/v1/scan" else "."))
        raw = await _read_body(receive, max_bytes())
        if raw is None:
            return error("payload_too_large", f"The request body is larger than {max_bytes():,} bytes.")
        if path == "/api/v1/scan":
            ok, retry = _allow("scan:" + kid, lim["scans_per_hour"], 3600)
            if not ok:
                return error("rate_limited", f"Scan limit for this key reached. Retry in {retry} seconds.", headers=[("retry-after", retry)] + th)
            r = await self._with_model(lambda busy: scan_request(raw, ct, busy), scan=True)
        else:
            ok, retry = _allow("chat:" + kid, lim["chats_per_hour"], 3600)
            if not ok:
                return error("rate_limited", f"Chat limit for this key reached. Retry in {retry} seconds.", headers=[("retry-after", retry)] + th)
            r = await self._with_model(lambda busy: error("model_busy", headers=[("retry-after", 30)]) if busy else chat_request(raw), scan=False)
        r.headers = list(r.headers) + th
        return r

    async def _with_model(self, fn, scan: bool) -> Resp:
        """Runs fn(busy) in a worker thread inside the global ceiling. busy=True means no model slot was free."""
        import anyio
        got = _model_slot_take()
        if got and scan:
            okg, _ = _allow("global-scans", _int_env("JADE_API_GLOBAL_SCANS_PER_MIN", 20), 60)
            if not okg:
                _model_slot_give()
                got = False
        try:
            return await anyio.to_thread.run_sync(fn, not got)
        finally:
            if got:
                _model_slot_give()


# ------------------------------------------------------------------ scan
def _parse_scan_input(raw: bytes, ct: str) -> tuple[list[tuple[str, bytes]], dict] | Resp:
    files: list[tuple[str, bytes]] = []
    opts: dict = {}
    if ct.startswith("multipart/form-data"):
        m = re.search(r'boundary="?([^";]+)"?', ct)
        boundary = m.group(1).encode() if m else None
        if not boundary:
            return error("invalid_request", "Multipart body without a boundary.")
        for part in raw.split(b"--" + boundary):
            if b"\r\n\r\n" not in part:
                continue
            head, _, data = part.partition(b"\r\n\r\n")
            data = data[:-2] if data.endswith(b"\r\n") else data
            disp = next((ln for ln in head.decode("utf-8", "replace").split("\r\n") if ln.lower().startswith("content-disposition")), "")
            nm = re.search(r'\bname="([^"]*)"', disp)
            fn = re.search(r'filename="([^"]*)"', disp)
            if fn:
                files.append((fn.group(1), data))
            elif nm:
                opts[nm.group(1)] = data.decode("utf-8", "replace")
        if "options" in opts:
            try:
                opts.update(json.loads(opts.pop("options")))
            except Exception:
                return error("invalid_request", "The options field must be JSON.")
    else:
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            return error("invalid_request", "The body is not valid JSON.")
        if not isinstance(body, dict):
            return error("invalid_request", "The body must be a JSON object.")
        opts = body
        for f in body.get("files") or []:
            if not isinstance(f, dict) or not isinstance(f.get("path"), str) or not isinstance(f.get("content"), str):
                return error("invalid_request", "Each item in files needs a path and a content string.")
            data = f["content"].encode()
            if f.get("encoding") == "base64":
                try:
                    data = base64.b64decode(f["content"], validate=True)
                except Exception:
                    return error("invalid_request", f"File {f['path'][:80]} is not valid base64.")
            files.append((f["path"], data))
        if isinstance(body.get("content"), str) and body["content"].strip():
            files.append((body.get("filename") or "input.txt", body["content"].encode()))
    if not files:
        return error("invalid_request", "Nothing to scan. Send files (path and content) or a content string.")
    clean = []
    for name, data in files:
        name = name.replace("\\", "/").lstrip("/")
        parts = [p for p in name.split("/") if p not in ("", ".", "..")]
        if not parts:
            return error("invalid_request", "A file has an empty path.")
        if len(data) > MAX_FILE_BYTES:
            return error("payload_too_large", f"File {name[:80]} is larger than {MAX_FILE_BYTES:,} bytes.")
        clean.append(("/".join(parts)[:300], data))
    if len(clean) > MAX_FILES and not (len(clean) == 1 and clean[0][0].endswith(".zip")):
        return error("invalid_request", f"At most {MAX_FILES} files per scan.")
    return clean, opts


def _unpack(files: list[tuple[str, bytes]], root: Path) -> int | Resp:
    n = 0
    for name, data in files:
        if name.lower().endswith(".zip"):
            try:
                zf = zipfile.ZipFile(io.BytesIO(data))
            except Exception:
                return error("invalid_request", f"{name[:80]} is not a valid zip file.")
            infos = [i for i in zf.infolist() if not i.is_dir()]
            if len(infos) > 2000 or sum(i.file_size for i in infos) > 20_000_000:
                return error("payload_too_large", "The zip file unpacks to more than 2,000 files or 20 MB.")
            for i in infos:
                parts = [p for p in i.filename.replace("\\", "/").split("/") if p not in ("", ".", "..")]
                if not parts or i.file_size > MAX_FILE_BYTES:
                    continue
                dst = root.joinpath(*parts)
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(zf.read(i))
                n += 1
            continue
        dst = root.joinpath(*name.split("/"))
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        n += 1
    return n


def _slug(s) -> str:
    return re.sub(r"[^a-z0-9.]+", "-", str(s).lower()).strip("-.") or "unknown"


def _band(score: int) -> str:
    return next(lvl for t, lvl in BANDS if score >= t)


def _alg_name(alg: str, size) -> str:
    return f"{alg}-{size}" if size and not re.search(r"\d{3,}$", alg) else alg


def _alg_ref(alg: str, size) -> str:
    return "crypto/algorithm/" + _slug(_alg_name(alg, size))


def _proto_ref(proto: str) -> str:
    return "crypto/protocol/" + _slug(proto)


def _usage(u) -> str:
    u = (u or "other").lower()
    u = USAGE_ALIAS.get(u, u)
    return u if u in USAGES else "other"


def _lang(lang, path: str) -> str:
    lang = (lang or "").lower()
    lang = LANG_ALIAS.get(lang, lang)
    if lang in LANGS:
        return lang
    low = path.lower()
    if low.endswith((".pem", ".crt", ".txt")) and "cert" in low:
        return "pem"
    if low.endswith((".der", ".cer")):
        return "der"
    if "sshd_config" in low or "ssh_config" in low:
        return "openssh"
    if "nginx" in low:
        return "nginx"
    if low.endswith((".yaml", ".yml")):
        return "yaml"
    if low.endswith(".json"):
        return "json"
    if low.endswith(".xml"):
        return "xml"
    if low.endswith(".tf"):
        return "terraform"
    return "other"


def _cat(cat) -> str:
    cat = (cat or "config").lower()
    return cat if cat in CATS else ("code" if cat == "code" else "config")


def _phase(f: dict) -> str:
    if f["usage"] in ("signature", "certificate") or f["category"] == "certificate":
        return "signatures_pki"
    if f["usage"] in ("key_exchange", "protocol_config") and (f.get("protocol") or "").upper().startswith(("TLS", "SSL")):
        return "hybrid_tls"
    if not f["quantum_vulnerable"] and f["severity"] in ("critical", "high", "medium"):
        return "quick_wins"
    if f["category"] == "config" and f["quantum_vulnerable"]:
        return "hybrid_tls"
    return "long_tail"


def _ease(cat: str) -> str:
    return {"config": "easy", "code": "moderate", "dependency": "moderate", "certificate": "hard", "iac": "easy"}.get(cat, "unknown")


def build_contract(cands, jade: dict, files_scanned: int, target: str, generated: str, lifetime: float | None = None) -> dict:
    """Jade output contract 1.0.0 document from the rule candidates and Jade's grounded model findings."""
    expl = (jade or {}).get("explanations_by_id") or {}
    patch = (jade or {}).get("patch") or {}
    findings, rejected, occ = [], [], defaultdict(list)
    algs: dict[str, dict] = {}
    protos: dict[str, dict] = {}
    life_src = "user" if lifetime is not None else "default"
    life = float(lifetime) if lifetime is not None else 10.0

    def add_alg(alg, size, usage, qv, where):
        ref = _alg_ref(alg, size)
        a = algs.setdefault(ref, {"name": _alg_name(alg, size), "alg": alg, "size": size, "usage": usage, "qv": qv})
        occ[ref].append(where)
        return ref

    def add_proto(proto, where, alg_ref):
        ref = _proto_ref(proto)
        p = protos.setdefault(ref, {"name": proto, "algs": set()})
        p["algs"].add(alg_ref)
        occ[ref].append(where)
        return ref

    for c in sorted(cands, key=lambda c: (SEV_RANK.get(c.severity, 5), c.file, c.line_start)):
        usage, cat = _usage(c.usage), _cat(c.category)
        where = {"location": c.file, "line": max(0, int(c.line_start or 0))}
        if c.snippet:
            where["additionalContext"] = c.snippet.strip()[:200]
        ref = add_alg(c.algorithm or "unknown", c.key_size, usage, c.quantum_vulnerable, where)
        if c.severity == "info" and not c.quantum_vulnerable:
            rejected.append({"candidate_id": c.id, "file": c.file, "line_start": max(1, c.line_start or 1),
                             "line_end": max(1, c.line_end or c.line_start or 1),
                             "reason": (c.message or f"{c.algorithm} is not affected by quantum attacks in this use; no change is needed.").strip(),
                             "cbom_ref": ref})
            continue
        refs = [ref]
        if c.protocol:
            refs.insert(0, add_proto(c.protocol, where, ref))
        score = max(0, min(100, int(c.hndl_risk or 0)))
        harvest = bool(c.quantum_vulnerable and usage in ("key_exchange", "encryption", "protocol_config"))
        p = patch.get("diff") if patch.get("found") and patch.get("target") == c.file else (c.patch or None)
        findings.append({"candidate_id": c.id, "file": c.file, "line_start": max(1, c.line_start or 1),
                         "line_end": max(1, c.line_end or c.line_start or 1), "language": _lang(c.language, c.file), "category": cat,
                         "algorithm": c.algorithm or "unknown", "key_size": c.key_size if (c.key_size or 0) >= 1 else None,
                         "library": c.library, "protocol": c.protocol, "usage": usage, "quantum_vulnerable": bool(c.quantum_vulnerable),
                         "severity": c.severity if c.severity in SEV_RANK else "medium",
                         "hndl_risk": {"score": score, "level": _band(score),
                                       "drivers": {"harvestable": harvest, "data_lifetime_years": life, "data_lifetime_source": life_src,
                                                   "internet_exposed": None, "ease_of_change": _ease(cat)}},
                         "confidence": max(0.0, min(1.0, float(c.confidence or 0.9))),
                         "rationale": (expl.get(c.id) or c.message or c.title or "Cryptographic use found.").strip(),
                         "suggested_fix": (c.suggested_fix or "Plan a move to a post-quantum or hybrid alternative.").strip(),
                         "patch": p, "cbom_refs": refs, "_source": "rules+jade" if c.id in (jade or {}).get("agreed_ids", set()) else "rules"})
    for r in (jade or {}).get("jade_only", []):
        alg = (r.get("algorithm") or "unknown").strip() or "unknown"
        size = r.get("key_size") if isinstance(r.get("key_size"), int) and r.get("key_size") > 0 else None
        line = max(1, int(r.get("line") or r.get("line_start") or 1))
        usage = _usage(r.get("usage"))
        qv = bool(r.get("quantum_vulnerable", alg.upper().startswith(("RSA", "EC", "DH", "DSA", "X25519", "ED25519"))))
        sev = r.get("severity") if r.get("severity") in SEV_RANK else ("high" if qv else "medium")
        score = 70 if qv and usage in ("key_exchange", "encryption") else (40 if qv else 10)
        where = {"location": r.get("file") or "unknown", "line": line}
        ref = add_alg(alg, size, usage, qv, where)
        findings.append({"candidate_id": None, "file": r.get("file") or "unknown", "line_start": line, "line_end": max(line, int(r.get("line_end") or line)),
                         "language": _lang(None, r.get("file") or ""), "category": "config" if r.get("category") in ("weak_protocol",) else "code",
                         "algorithm": alg, "key_size": size, "library": None, "protocol": None, "usage": usage, "quantum_vulnerable": qv,
                         "severity": sev,
                         "hndl_risk": {"score": score, "level": _band(score),
                                       "drivers": {"harvestable": qv and usage in ("key_exchange", "encryption"), "data_lifetime_years": life,
                                                   "data_lifetime_source": life_src, "internet_exposed": None, "ease_of_change": "unknown"}},
                         "confidence": 0.6, "rationale": (r.get("why") or r.get("evidence") or "Raised by the Jade model and checked against the material sent.").strip()[:2000] or "Raised by the Jade model.",
                         "suggested_fix": "Review this use and plan a move to a post-quantum or hybrid alternative where it protects data or identities.",
                         "patch": None, "cbom_refs": [ref], "_source": "jade"})
    findings.sort(key=lambda f: (-f["hndl_risk"]["score"], SEV_RANK[f["severity"]], f["file"], f["line_start"]))
    sources = {}
    for i, f in enumerate(findings, 1):
        f["id"] = f"jf-{i:04d}"
        sources[f["id"]] = f.pop("_source")
    order = ["id", "candidate_id", "file", "line_start", "line_end", "language", "category", "algorithm", "key_size", "library", "protocol",
             "usage", "quantum_vulnerable", "severity", "hndl_risk", "confidence", "rationale", "suggested_fix", "patch", "cbom_refs"]
    findings = [{k: f[k] for k in order} for f in findings]
    register = [{"rank": i, "finding_id": f["id"], "hndl_score": f["hndl_risk"]["score"], "severity": f["severity"], "migration_phase": _phase(f)}
                for i, f in enumerate(findings, 1)]
    fid_by_ref = defaultdict(list)
    for f in findings:
        for r in f["cbom_refs"]:
            fid_by_ref[r].append(f["id"])
    comps = []
    for ref, a in algs.items():
        alg, size = a["alg"], a["size"]
        cls = CLASSICAL.get((alg, size), CLASSICAL_FIXED.get(alg, CLASSICAL_FIXED.get(a["name"], 112 if a["qv"] else 128)))
        props = {"primitive": "pke" if alg == "RSA" and a["usage"] in ("encryption",) else PRIMITIVE.get(a["usage"], "other"),
                 "executionEnvironment": "software-plain-ram", "implementationPlatform": "generic",
                 "cryptoFunctions": FUNCS.get(a["usage"], ["other"]), "classicalSecurityLevel": int(cls),
                 "nistQuantumSecurityLevel": 0 if a["qv"] else NIST_PQ.get(a["name"], NIST_PQ.get(alg, 0))}
        if size:
            props["parameterSetIdentifier"] = str(size)
        m = re.search(r"-(cbc|ecb|gcm|ctr|ccm|cfb|ofb)$", a["name"].lower())
        if m:
            props["mode"] = m.group(1)
        comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": a["name"],
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
                "evidence": {"occurrences": occ[ref][:50]}}
        if fid_by_ref.get(ref):
            comp["properties"] = [{"name": "fahrenheit-research:jade:finding_id", "value": x} for x in fid_by_ref[ref][:50]]
        comps.append(comp)
    deps = []
    for ref, p in protos.items():
        m = re.match(r"(?i)\s*(TLS|SSL|SSH|IPsec|IKE)\s*v?([0-9.]*)", p["name"])
        ptype = {"tls": "tls", "ssl": "tls", "ssh": "ssh", "ipsec": "ipsec", "ike": "ike"}.get((m.group(1) if m else "").lower(), "other")
        pp = {"type": ptype, "version": (m.group(2) if m and m.group(2) else "unknown"), "cryptoRefArray": sorted(p["algs"])}
        comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": p["name"],
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": pp}, "evidence": {"occurrences": occ[ref][:50]}}
        if fid_by_ref.get(ref):
            comp["properties"] = [{"name": "fahrenheit-research:jade:finding_id", "value": x} for x in fid_by_ref[ref][:50]]
        comps.append(comp)
        deps.append({"ref": ref, "dependsOn": sorted(p["algs"])})
    cbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
            "metadata": {"timestamp": generated, "lifecycles": [{"phase": "discovery"}],
                         "tools": {"components": [{"type": "application", "name": "Jade API", "version": API_VERSION, "manufacturer": {"name": "Fahrenheit Research"}},
                                                  {"type": "machine-learning-model", "name": "Jade", "version": "1.0.0", "manufacturer": {"name": "Fahrenheit Research"}}]}},
            "components": comps}
    if deps:
        cbom["dependencies"] = deps
    doc = {"schema_version": "1.0.0",
           "scan": {"target": {"type": "directory", "location": target, "revision": None}, "generated_at": generated,
                    "model": {"name": "jade", "version": "1.0.0"}, "files_scanned": files_scanned,
                    "candidates_evaluated": sum(1 for f in findings if f["candidate_id"]) + len(rejected)},
           "findings": findings, "rejected_candidates": rejected, "risk_register": register, "cbom": cbom}
    return doc, sources


def _rule_cands(root: Path):
    from .rules import classify, scan_file
    walked, cands = [], []
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            wf = classify(p.relative_to(root).as_posix(), p)
            if wf:
                walked.append(wf)
    for wf in walked:
        try:
            cands.extend(scan_file(wf))
        except Exception:
            continue
    return walked, cands


def _json_or_none(s):
    try:
        return json.loads(s) if isinstance(s, str) else s
    except Exception:
        return None


def scan_request(raw: bytes, ct: str, busy: bool = False) -> Resp:
    parsed = _parse_scan_input(raw, ct)
    if isinstance(parsed, Resp):
        return parsed
    files, opts = parsed
    use_model = opts.get("use_model", True) is not False and str(opts.get("use_model", "true")).lower() != "false"
    wanted_model = use_model
    if busy:
        use_model = False  # global ceiling reached: rule-based result with the 503 below
    target = str(opts.get("target") or "api-upload")[:200]
    lifetime = opts.get("data_lifetime_years")
    try:
        lifetime = None if lifetime in (None, "") else max(0.0, min(100.0, float(lifetime)))
    except (TypeError, ValueError):
        return error("invalid_request", "data_lifetime_years must be a number.")
    t0 = time.time()
    root = Path(tempfile.mkdtemp(prefix="jadeapi-"))
    try:
        n = _unpack(files, root)
        if isinstance(n, Resp):
            return n
        walked, cands = _rule_cands(root)
        jade, mode = {}, "rules_only"
        model_part = {"online": False, "name": MODEL_ID}
        if use_model:
            from . import jadepass
            bundle = jadepass.for_tree(root, lambda e: None)
            if bundle.get("online"):
                mode = "model"
                agreed = {r.get("id") for r in bundle.get("agreement", []) if r.get("source") == "both"}
                jade = {"explanations_by_id": {e["id"]: e["text"] for e in bundle.get("explained", [])}, "patch": bundle.get("patch") or {},
                        "agreed_ids": {x for x in agreed if x},
                        "jade_only": [r for r in bundle.get("agreement", []) if r.get("source") == "jade"]}
                cb = bundle.get("cbom") or {}
                model_part = {"online": True, "name": MODEL_ID, "seconds": bundle.get("seconds"), "counts": bundle.get("counts"),
                              "calls": [{k: c.get(k) for k in ("task", "ok", "seconds", "tokens")} for c in bundle.get("calls") or []],
                              "explanations": bundle.get("explained") or [],
                              "cbom": {"valid": bool(cb.get("valid")), "truncated": bool(cb.get("truncated")),
                                       "document": _json_or_none(cb.get("document")) if cb.get("valid") else None,
                                       "error": None if cb.get("valid") else (str(cb.get("error") or "not produced")[:300])},
                              "hndl": bundle.get("hndl"), "patch": bundle.get("patch"), "certificates": bundle.get("certificates")}
        generated = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        doc, sources = build_contract(cands, jade, len(walked), target, generated, lifetime)
        out = {"object": "jade.scan", "id": "scan_" + uuid.uuid4().hex[:16], "api_version": API_VERSION, "mode": mode,
               "seconds": round(time.time() - t0, 1),
               "summary": {"files_received": n, "files_scanned": len(walked), "findings": len(doc["findings"]),
                           "quantum_vulnerable": sum(1 for f in doc["findings"] if f["quantum_vulnerable"]),
                           "by_severity": {s: sum(1 for f in doc["findings"] if f["severity"] == s) for s in SEV_RANK},
                           "rejected_candidates": len(doc["rejected_candidates"])},
               "finding_sources": sources, "result": doc, "model": model_part}
        if wanted_model and busy:
            out["notice"] = "The Jade model is busy right now, so this result comes from the rule checks only."
            return error("model_busy", None, 503, {"fallback": out}, headers=[("retry-after", 30), ("x-jade-mode", "rules_only")])
        if use_model and mode != "model":
            out["notice"] = "The Jade model is temporarily unavailable, so this result comes from the rule checks only."
            return error("model_unavailable", None, 503, {"fallback": out}, headers=[("retry-after", 60), ("x-jade-mode", "rules_only")])
        return Resp(200, out, [("x-jade-mode", mode)])
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ------------------------------------------------------------------ chat completions (OpenAI-compatible, non-streaming)
def build_prompt(messages: list[dict]) -> str:
    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system").strip()
    out = ("### System:\n" + system + "\n\n") if system else ""
    turns = [m for m in messages if m["role"] in ("user", "assistant")]
    for m in turns:
        if m["role"] == "user":
            out += "### Instruction:\n" + m["content"].strip() + "\n\n### Response:\n"
        else:
            out += m["content"].strip() + "\n\n"
    return out


def chat_request(raw: bytes) -> Resp:
    try:
        body = json.loads(raw.decode("utf-8") or "{}")
    except Exception:
        return error("invalid_request", "The body is not valid JSON.")
    if not isinstance(body, dict):
        return error("invalid_request", "The body must be a JSON object.")
    if body.get("model", MODEL_ID) not in (MODEL_ID, "jade", "jade-v1.0"):
        return error("invalid_request", f"Unknown model. Use \"{MODEL_ID}\".")
    if body.get("stream"):
        return error("invalid_request", "Streaming is not supported in API v1. Send stream: false.")
    if int(body.get("n", 1) or 1) != 1:
        return error("invalid_request", "Only n = 1 is supported.")
    msgs = body.get("messages")
    if not isinstance(msgs, list) or not msgs:
        return error("invalid_request", "messages must be a non-empty list.")
    clean = []
    for m in msgs:
        if not isinstance(m, dict) or m.get("role") not in ("system", "user", "assistant", "developer"):
            return error("invalid_request", "Each message needs a role of system, user or assistant.")
        c = m.get("content")
        if isinstance(c, list):
            c = "".join(p.get("text", "") for p in c if isinstance(p, dict) and p.get("type") == "text")
        if not isinstance(c, str):
            return error("invalid_request", "Message content must be text.")
        clean.append({"role": "system" if m["role"] == "developer" else m["role"], "content": c})
    if clean[-1]["role"] != "user":
        return error("invalid_request", "The last message must come from the user.")
    if sum(len(m["content"]) for m in clean) > MAX_CHAT_CHARS:
        return error("payload_too_large", f"Messages are longer than {MAX_CHAT_CHARS:,} characters in total.")
    try:
        temp = float(body.get("temperature", 0.0) or 0.0)
        top_p = float(body.get("top_p", 1.0) or 1.0)
        req_max = body.get("max_completion_tokens", body.get("max_tokens"))
        req_max = None if req_max is None else int(req_max)
    except (TypeError, ValueError):
        return error("invalid_request", "temperature, top_p and max_tokens must be numbers.")
    if not (0.0 <= temp <= 2.0) or not (0.0 < top_p <= 1.0) or (req_max is not None and req_max < 1):
        return error("invalid_request", "temperature must be 0 to 2, top_p above 0 up to 1, max_tokens at least 1.")
    stop = body.get("stop") or []
    stop = [stop] if isinstance(stop, str) else [s for s in stop if isinstance(s, str)][:4]
    if not upstream_url() or not upstream_secret():
        return error("model_unavailable", headers=[("retry-after", 60)])
    prompt = build_prompt(clean)
    hdr = {"Authorization": f"Bearer {upstream_secret()}", "X-Daytona-Skip-Preview-Warning": "true", "Content-Type": "application/json"}
    try:
        with httpx.Client(timeout=httpx.Timeout(280.0, connect=10.0)) as cl:
            tr = cl.post(upstream_url() + "/tokenize", headers=hdr, json={"model": MODEL_ID, "prompt": prompt, "add_special_tokens": False})
            if tr.status_code != 200:
                return error("model_unavailable", headers=[("retry-after", 60)])
            n = int(tr.json().get("count"))
            room = jb.CTX - n
            if room < 16:
                return error("context_length_exceeded", f"The prompt uses {n:,} tokens; the context is {jb.CTX:,} tokens.")
            max_new = min(jb.MAXNEW, room, req_max or jb.MAXNEW)
            payload = {"model": MODEL_ID, "prompt": prompt, "max_tokens": max_new, "temperature": temp, "top_p": top_p,
                       "stop": jb.STOP + stop, "add_special_tokens": False, "skip_special_tokens": True}
            if body.get("seed") is not None:
                payload["seed"] = int(body["seed"])
            r = cl.post(upstream_url() + "/v1/completions", headers=hdr, json=payload)
    except httpx.TimeoutException:
        return error("timeout", "The model took too long to answer.")
    except Exception:
        return error("model_unavailable", headers=[("retry-after", 60)])
    if r.status_code != 200:
        if r.status_code in (401, 403, 404, 502, 503):
            return error("model_unavailable", headers=[("retry-after", 60)])
        return error("upstream_error", "The model could not complete this request.")
    j = r.json()
    ch = (j.get("choices") or [{}])[0]
    usage = j.get("usage") or {}
    return Resp(200, {"id": "chatcmpl-" + uuid.uuid4().hex[:24], "object": "chat.completion", "created": int(time.time()), "model": MODEL_ID,
                      "system_fingerprint": "jade-v1-rl_s100",
                      "choices": [{"index": 0, "message": {"role": "assistant", "content": jb.scrub(ch.get("text") or "").strip()},
                                   "finish_reason": ch.get("finish_reason") or "stop", "logprobs": None}],
                      "usage": {"prompt_tokens": usage.get("prompt_tokens", n), "completion_tokens": usage.get("completion_tokens", 0),
                                "total_tokens": usage.get("total_tokens", n + usage.get("completion_tokens", 0))}})
