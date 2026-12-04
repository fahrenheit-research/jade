"""Fetch a public Git repository as an archive (GitHub, GitLab or Bitbucket) for a hosted scan.

No git client is used. The server downloads the host's own archive of one ref:

- GitHub:    https://codeload.github.com/<owner>/<repo>/zip/<ref>
- GitLab:    https://gitlab.com/<group>/<repo>/-/archive/<ref>/<repo>-<ref>.zip
- Bitbucket: https://bitbucket.org/<owner>/<repo>/get/<ref>.zip

Safety:
- only https URLs on github.com, gitlab.com and bitbucket.org are accepted; the owner, repository and ref are
  checked against tight patterns, so nothing the user types reaches a URL unescaped;
- each hop (including redirects) must stay on the archive hosts for that provider; every address a host resolves
  to must be public, and netguard opens exactly those addresses on port 443 for the duration of the download;
- the download is capped (25 MB compressed by default), with connect and total timeouts;
- extraction caps the file count, per-file size and total size, skips binaries, vendored and build folders,
  links, absolute paths and '..'.
"""
from __future__ import annotations

import io
import os
import re
import socket
import time
import zipfile
from contextlib import ExitStack
from pathlib import Path, PurePosixPath
from urllib.parse import quote, urlparse

from . import netguard
from .siteprobe import is_public_ip

MAX_ARCHIVE_BYTES = int(os.environ.get("JADE_REPO_MAX_MB", "25")) * 1024 * 1024
MAX_FILES = int(os.environ.get("JADE_REPO_MAX_FILES", "4000"))
MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 120 * 1024 * 1024
CONNECT_TIMEOUT = 10.0
TOTAL_TIMEOUT = float(os.environ.get("JADE_REPO_TIMEOUT", "60"))

SKIP_PARTS = {".git", "node_modules", "vendor", "third_party", "third-party", "dist", "build", "target", ".venv", "venv",
              "__pycache__", ".idea", ".gradle", ".next", "bin", "obj", ".terraform", ".tox", "coverage", "bower_components",
              "Pods", ".yarn", "site-packages"}
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z",
              ".rar", ".jar", ".war", ".class", ".so", ".dll", ".dylib", ".exe", ".o", ".a", ".lib", ".bin", ".woff", ".woff2",
              ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".wav", ".ogg", ".psd", ".sqlite", ".db", ".pyc", ".wasm",
              ".min.js", ".map", ".lock.bin", ".parquet", ".npy", ".pt", ".onnx", ".safetensors"}
# Certificates and key stores are binary but are exactly what Jade reads.
KEEP_BINARY_EXT = {".der", ".cer", ".crt", ".p12", ".pfx", ".jks", ".keystore", ".p7b"}

PROVIDERS = {
    "github": {"web": {"github.com", "www.github.com"}, "archive_hosts": {"codeload.github.com", "github.com"}},
    "gitlab": {"web": {"gitlab.com", "www.gitlab.com"}, "archive_hosts": {"gitlab.com"}},
    "bitbucket": {"web": {"bitbucket.org", "www.bitbucket.org"}, "archive_hosts": {"bitbucket.org", "bbuseruploads.s3.amazonaws.com"}},
}
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+-]{0,119}$")


class RepoError(Exception):
    """A problem the user can act on; the message is shown as is."""

    def __init__(self, msg: str, status: int = 400):
        super().__init__(msg)
        self.status = status


def _clean_ref(ref: str | None) -> str | None:
    ref = (ref or "").strip()
    if not ref:
        return None
    if not _REF.match(ref) or ".." in ref or ref.endswith((".", "/", ".lock")) or "//" in ref:
        raise RepoError("That branch, tag or commit name is not valid.")
    return ref


def parse_repo_url(url: str, ref: str | None = None) -> dict:
    """Parse a public repository URL. Returns provider, owner (or group path), repo, ref (may be None) and a display name."""
    raw = (url or "").strip()
    if not raw:
        raise RepoError("Enter a repository address, for example https://github.com/owner/repo.")
    if len(raw) > 400:
        raise RepoError("That address is too long.")
    if raw.startswith("git@") or raw.startswith("ssh://"):
        raise RepoError("Use the https address of the repository; SSH addresses are not supported.")
    if "://" not in raw:
        raw = "https://" + raw
    u = urlparse(raw)
    if u.scheme != "https":
        raise RepoError("Only https repository addresses are supported.")
    if u.username or u.password or u.port not in (None, 443):
        raise RepoError("Remove any user name, password or port from the address.")
    host = (u.hostname or "").lower()
    provider = next((p for p, spec in PROVIDERS.items() if host in spec["web"]), None)
    if not provider:
        raise RepoError("Jade can fetch public repositories from GitHub, GitLab or Bitbucket only.")
    parts = [p for p in u.path.split("/") if p]
    url_ref = None
    if provider == "gitlab":
        if "-" in parts:
            i = parts.index("-")
            tail, parts = parts[i + 1:], parts[:i]
            if len(tail) >= 2 and tail[0] in ("tree", "blob", "commits"):
                url_ref = tail[1]
        owner_parts, repo = parts[:-1], (parts[-1] if parts else "")
    else:
        if len(parts) >= 4 and provider == "github" and parts[2] in ("tree", "blob", "commit"):
            url_ref = parts[3]
        if len(parts) >= 4 and provider == "bitbucket" and parts[2] in ("src", "branch", "commits"):
            url_ref = parts[3]
        owner_parts, repo = parts[:1], (parts[1] if len(parts) > 1 else "")
    repo = repo.removesuffix(".git")
    if not owner_parts or not repo or not all(_NAME.match(p) for p in owner_parts + [repo]) or len(owner_parts) > 6:
        raise RepoError("That does not look like a repository address. Use https://<host>/<owner>/<repository>.")
    chosen = _clean_ref(ref) or _clean_ref(url_ref)
    owner = "/".join(owner_parts)
    return {"provider": provider, "host": host.removeprefix("www."), "owner": owner, "repo": repo, "ref": chosen,
            "display": f"{owner}/{repo}", "web_url": f"https://{host.removeprefix('www.')}/{owner}/{repo}"}


def archive_url(spec: dict) -> str:
    ref = spec["ref"] or "HEAD"
    r = quote(ref, safe="/")
    o, n = spec["owner"], spec["repo"]
    if spec["provider"] == "github":
        return f"https://codeload.github.com/{o}/{n}/zip/{r}"
    if spec["provider"] == "gitlab":
        flat = re.sub(r"[^A-Za-z0-9._-]", "-", ref)
        return f"https://gitlab.com/{o}/{n}/-/archive/{r}/{n}-{quote(flat)}.zip"
    return f"https://bitbucket.org/{o}/{n}/get/{r}.zip"


def _open_host(stack: ExitStack, host: str):
    """Resolve once, refuse any non-public address, and open exactly those addresses on 443 for this download."""
    try:
        infos = netguard.raw_getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise RepoError(f"Could not resolve {host}. Try again in a moment.", 502)
    ips = sorted({i[4][0] for i in infos})
    if not ips or not all(is_public_ip(ip) for ip in ips):
        raise RepoError(f"{host} resolved to an address Jade will not connect to.", 502)
    for ip in ips:
        stack.enter_context(netguard.allow_target(ip, 443))


NOT_FOUND = ("Jade could not find that repository or ref. Check the address and the branch or tag. For a private repository, "
             "add a read-only access token.")


def download(spec: dict, progress=None) -> bytes:
    """Download the archive for spec with redirects checked hop by hop. Returns the zip bytes."""
    import httpx

    allowed = PROVIDERS[spec["provider"]]["archive_hosts"]
    url = archive_url(spec)
    started = time.time()
    with ExitStack() as stack:
        opened: set[str] = set()
        timeout = httpx.Timeout(TOTAL_TIMEOUT, connect=CONNECT_TIMEOUT)
        with httpx.Client(timeout=timeout, follow_redirects=False, headers={"User-Agent": "Jade-PQC-Readiness/1.0"}, trust_env=False) as client:
            for _hop in range(5):
                host = (urlparse(url).hostname or "").lower()
                if urlparse(url).scheme != "https" or host not in allowed:
                    raise RepoError(NOT_FOUND, 404)
                if host not in opened:
                    _open_host(stack, host)
                    opened.add(host)
                try:
                    with client.stream("GET", url) as r:
                        if r.status_code in (301, 302, 303, 307, 308):
                            loc = r.headers.get("location", "")
                            nxt = str(httpx.URL(url).join(loc))
                            if "sign_in" in nxt or "login" in nxt:
                                raise RepoError(NOT_FOUND, 404)
                            url = nxt
                            continue
                        if r.status_code in (401, 403, 404):
                            raise RepoError(NOT_FOUND, 404)
                        if r.status_code == 429:
                            raise RepoError("The repository host is rate limiting requests. Try again in a few minutes.", 429)
                        if r.status_code >= 400:
                            raise RepoError(f"The repository host answered with an error ({r.status_code}). Try again later.", 502)
                        size = int(r.headers.get("content-length") or 0)
                        if size > MAX_ARCHIVE_BYTES:
                            raise RepoError(f"The repository archive is larger than {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB. "
                                            "Scan a smaller repository, or download it and upload the folders that matter as a .zip.", 413)
                        buf = io.BytesIO()
                        last = 0.0
                        for chunk in r.iter_bytes(65536):
                            buf.write(chunk)
                            if buf.tell() > MAX_ARCHIVE_BYTES:
                                raise RepoError(f"The repository archive is larger than {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB. "
                                                "Scan a smaller repository, or upload the folders that matter as a .zip.", 413)
                            if time.time() - started > TOTAL_TIMEOUT:
                                raise RepoError("Downloading the repository took too long. Try a smaller repository or a specific tag.", 504)
                            if progress and time.time() - last > 1.5:
                                last = time.time()
                                progress(buf.tell())
                        return buf.getvalue()
                except httpx.TimeoutException:
                    raise RepoError("The repository host did not answer in time. Try again in a moment.", 504)
                except httpx.HTTPError as e:
                    raise RepoError(f"Could not download the repository archive ({type(e).__name__}).", 502)
    raise RepoError("Too many redirects while fetching the repository archive.", 502)


def _is_binary(name: str, head: bytes) -> bool:
    low = name.lower()
    ext = PurePosixPath(low).suffix
    if ext in KEEP_BINARY_EXT:
        return False
    if ext in BINARY_EXT or low.endswith(".min.js"):
        return True
    return b"\x00" in head


def extract(blob: bytes, dest: Path) -> dict:
    """Unpack the archive under dest with caps. Returns counts and the commit id when the archive carries it."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile:
        raise RepoError("The repository host did not return a valid archive.", 502)
    commit = None
    comment = (zf.comment or b"").decode("ascii", "ignore").strip()
    if re.fullmatch(r"[0-9a-f]{40}", comment):
        commit = comment
    infos = [i for i in zf.infolist() if not i.is_dir()]
    names = [PurePosixPath(i.filename) for i in infos]
    tops = {n.parts[0] for n in names if n.parts}
    strip = len(tops) == 1 and all(len(n.parts) > 1 for n in names)
    if strip and not commit:
        m = re.search(r"-([0-9a-f]{7,40})$", next(iter(tops)))
        if m:
            commit = m.group(1)
    stats = {"files": 0, "skipped_binary": 0, "skipped_vendor": 0, "skipped_large": 0, "skipped_limit": 0, "bytes": 0,
             "entries": len(infos), "commit": commit}
    root = dest.resolve()
    for i in infos:
        p = PurePosixPath(i.filename.replace("\\", "/"))
        parts = p.parts[1:] if strip else p.parts
        if not parts or p.is_absolute() or ".." in parts or parts[0].startswith("__MACOSX"):
            continue
        if (i.external_attr >> 16) & 0o170000 == 0o120000:
            continue
        if any(part in SKIP_PARTS for part in parts[:-1]):
            stats["skipped_vendor"] += 1
            continue
        if i.file_size > MAX_FILE_BYTES:
            stats["skipped_large"] += 1
            continue
        if stats["files"] >= MAX_FILES or stats["bytes"] + i.file_size > MAX_TOTAL_BYTES:
            stats["skipped_limit"] += 1
            continue
        with zf.open(i) as src:
            data = src.read(MAX_FILE_BYTES + 1)
        if _is_binary(parts[-1], data[:4096]):
            stats["skipped_binary"] += 1
            continue
        target = dest.joinpath(*parts)
        if root not in target.resolve().parents:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        stats["files"] += 1
        stats["bytes"] += len(data)
    if stats["files"] == 0:
        raise RepoError("The repository has no source or configuration files Jade can read.", 422)
    return stats


# ================================================================== v5: streamed tarball fetch for large and private repositories
#
# The archive is never held in memory or on disk. The server streams the provider's .tar.gz, decompresses it on the fly and
# keeps only the files the rule engine reads (source, configuration, manifests and lockfiles, certificates and key stores).
# Everything else (binaries, vendored and build folders, Git LFS pointers, oversized files) is skipped as it streams past.
# Archives are always a single commit with no history (the hosts' archive endpoints are shallow by nature).
#
# Private repositories: an optional read-only token is sent only to the provider's API host for the first request; it is
# never forwarded to a redirect target (GitHub and GitLab hand back a short-lived signed URL), never logged, stored or returned.

import tarfile
import threading

STREAM_MAX_PACKED = int(os.environ.get("JADE_REPO_MAX_PACKED_MB", "500")) * 1024 * 1024
STREAM_MAX_FILES = int(os.environ.get("JADE_REPO_MAX_KEPT_FILES", "30000"))
STREAM_MAX_KEPT_BYTES = int(os.environ.get("JADE_REPO_MAX_KEPT_MB", "300")) * 1024 * 1024
STREAM_TIMEOUT = float(os.environ.get("JADE_REPO_STREAM_TIMEOUT", "240"))
STREAM_SKIP_PARTS = SKIP_PARTS | {"external", "deps", "_deps", "Godeps", "jspm_packages", "elm-stuff", ".cache", "out", "__snapshots__"}
LFS_MAGIC = b"version https://git-lfs.github.com/spec/"
API_HOSTS = {"github": "api.github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org"}
STREAM_ARCHIVE_HOSTS = {
    "github": {"codeload.github.com", "github.com", "api.github.com"},
    "gitlab": {"gitlab.com"},
    "bitbucket": {"bitbucket.org", "bbuseruploads.s3.amazonaws.com"},
}

TOKEN_REFUSED = ("The repository host refused the access token, or the token cannot read this repository. Check that the token "
                 "has read access to the repository contents (GitHub fine-grained token with Contents: read, GitLab token with "
                 "read_repository, Bitbucket app password with Repositories: read) and has not expired.")


def tarball_request(spec: dict, token: str | None = None, username: str | None = None) -> tuple[str, dict]:
    """First URL and the headers for it. Auth headers apply to this first request only."""
    ref = spec["ref"]
    o, n = spec["owner"], spec["repo"]
    headers: dict[str, str] = {}
    if spec["provider"] == "github":
        if token:
            headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
            return f"https://api.github.com/repos/{o}/{n}/tarball" + (f"/{quote(ref, safe='/')}" if ref else ""), headers
        return f"https://codeload.github.com/{o}/{n}/tar.gz/{quote(ref or 'HEAD', safe='/')}", headers
    if spec["provider"] == "gitlab":
        if token:
            headers = {"PRIVATE-TOKEN": token}
            pid = quote(f"{o}/{n}", safe="")
            return f"https://gitlab.com/api/v4/projects/{pid}/repository/archive.tar.gz" + (f"?sha={quote(ref, safe='')}" if ref else ""), headers
        r = ref or "HEAD"
        flat = re.sub(r"[^A-Za-z0-9._-]", "-", r)
        return f"https://gitlab.com/{o}/{n}/-/archive/{quote(r, safe='/')}/{n}-{quote(flat)}.tar.gz", headers
    if token:
        import base64
        if username:
            headers = {"Authorization": "Basic " + base64.b64encode(f"{username}:{token}".encode()).decode()}
        else:
            headers = {"Authorization": f"Bearer {token}"}  # repository or workspace access token
    return f"https://bitbucket.org/{o}/{n}/get/{quote(ref or 'HEAD', safe='/')}.tar.gz", headers


class _RawStream:
    """File-like view over an httpx byte iterator that counts packed bytes and enforces the caps."""

    def __init__(self, it, on_bytes):
        self._it = it
        self._buf = b""
        self._on = on_bytes
        self.packed = 0

    def read(self, n=-1):
        while n < 0 or len(self._buf) < n:
            try:
                chunk = next(self._it)
            except StopIteration:
                break
            self.packed += len(chunk)
            self._on(self.packed)
            self._buf += chunk
        if n < 0:
            out, self._buf = self._buf, b""
        else:
            out, self._buf = self._buf[:n], self._buf[n:]
        return out


class _Stop(Exception):
    def __init__(self, reason):
        self.reason = reason


def keep_kind(rel: str) -> str | None:
    """What the rule engine would read this file as (code, config, certificate, dependency), or None to skip."""
    from .rules import classify
    wf = classify(rel, Path(rel))
    return wf.kind if wf else None


def stream_fetch(spec: dict, dest: Path, token: str | None = None, username: str | None = None, progress=None,
                 deadline: float | None = None) -> dict:
    """Stream the repository tarball into dest, keeping only files Jade scans. Returns stats (never contains the token)."""
    import httpx

    started = time.time()
    hard_deadline = min(deadline or (started + STREAM_TIMEOUT), started + STREAM_TIMEOUT)
    allowed = STREAM_ARCHIVE_HOSTS[spec["provider"]]
    url, auth_headers = tarball_request(spec, token, username)
    auth_host = (urlparse(url).hostname or "").lower() if auth_headers else None
    stats = {"files": 0, "bytes": 0, "entries": 0, "packed_bytes": 0, "skipped_binary": 0, "skipped_vendor": 0,
             "skipped_large": 0, "skipped_limit": 0, "skipped_lfs": 0, "skipped_type": 0, "skipped_links": 0,
             "commit": None, "truncated": None, "private": bool(token), "format": "tar.gz", "by_kind": {}}
    root = dest.resolve()
    last = [0.0]

    def on_bytes(n):
        stats["packed_bytes"] = n
        if n > STREAM_MAX_PACKED:
            raise _Stop("size")
        if time.time() > hard_deadline:
            raise _Stop("time")
        if progress and time.time() - last[0] > 1.5:
            last[0] = time.time()
            progress({"packed_kb": n // 1024, "kept": stats["files"], "entries": stats["entries"]})

    def scrub(msg: str) -> str:
        return msg.replace(token, "[token]") if token else msg

    with ExitStack() as stack:
        opened: set[str] = set()
        timeout = httpx.Timeout(60.0, connect=CONNECT_TIMEOUT)
        client = stack.enter_context(httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False,
                                                  headers={"User-Agent": "Jade-PQC-Readiness/1.0"}))
        for _hop in range(6):
            pu = urlparse(url)
            host = (pu.hostname or "").lower()
            if pu.scheme != "https" or host not in allowed:
                raise RepoError(NOT_FOUND, 404)
            if host not in opened:
                _open_host(stack, host)
                opened.add(host)
            # Credentials go only to the host they were issued for, and only before any redirect.
            hdrs = auth_headers if (auth_host and host == auth_host and _hop == 0) else {}
            try:
                with client.stream("GET", url, headers=hdrs) as r:
                    if r.status_code in (301, 302, 303, 307, 308):
                        loc = r.headers.get("location", "")
                        nxt = str(httpx.URL(url).join(loc))
                        if "sign_in" in nxt or "/login" in nxt:
                            raise RepoError(TOKEN_REFUSED if token else NOT_FOUND, 404)
                        url = nxt
                        continue
                    if r.status_code in (401, 403, 404):
                        if r.status_code == 403 and "rate limit" in (r.read()[:400].decode("utf-8", "ignore").lower()):
                            raise RepoError("The repository host is rate limiting requests. Try again in a few minutes.", 429)
                        raise RepoError(TOKEN_REFUSED if token else NOT_FOUND, 404)
                    if r.status_code == 429:
                        raise RepoError("The repository host is rate limiting requests. Try again in a few minutes.", 429)
                    if r.status_code >= 400:
                        raise RepoError(f"The repository host answered with an error ({r.status_code}). Try again later.", 502)
                    raw = _RawStream(r.iter_bytes(256 * 1024), on_bytes)
                    try:
                        _untar(raw, root, stats, progress)
                    except _Stop as s:
                        stats["truncated"] = s.reason
                    except (tarfile.TarError, EOFError, OSError, zlib_error()) as e:
                        if stats["files"] == 0:
                            raise RepoError("The repository host did not return a valid archive.", 502)
                        stats["truncated"] = "stream"
                    break
            except httpx.TimeoutException:
                if stats["files"]:
                    stats["truncated"] = "time"
                    break
                raise RepoError("The repository host did not answer in time. Try again in a moment.", 504)
            except httpx.HTTPError as e:
                if stats["files"]:
                    stats["truncated"] = "stream"
                    break
                raise RepoError(scrub(f"Could not download the repository archive ({type(e).__name__})."), 502)
        else:
            raise RepoError("Too many redirects while fetching the repository archive.", 502)
    if stats["files"] == 0:
        raise RepoError("The repository has no source or configuration files Jade can read.", 422)
    stats["fetch_ms"] = int((time.time() - started) * 1000)
    return stats


def zlib_error():
    import zlib
    return zlib.error


def _untar(raw: _RawStream, root: Path, stats: dict, progress=None):
    tf = tarfile.open(fileobj=raw, mode="r|gz")
    top = None
    for m in tf:
        if stats["commit"] is None:
            c = (tf.pax_headers or {}).get("comment", "")
            if re.fullmatch(r"[0-9a-f]{40}", c or ""):
                stats["commit"] = c
        name = m.name.replace("\\", "/")
        if m.type in (tarfile.XGLTYPE, tarfile.XHDTYPE) or name == "pax_global_header":
            continue
        p = PurePosixPath(name)
        parts = p.parts
        if top is None and parts:
            top = parts[0]
            if not stats["commit"]:
                mm = re.search(r"-([0-9a-f]{7,40})$", top)
                if mm:
                    stats["commit"] = mm.group(1)
        if m.isdir():
            continue
        stats["entries"] += 1
        parts = parts[1:] if (top and parts and parts[0] == top and len(parts) > 1) else parts
        if not parts or p.is_absolute() or ".." in parts or parts[0].startswith("__MACOSX"):
            continue
        if not m.isfile():
            stats["skipped_links"] += 1
            continue
        if any(part in STREAM_SKIP_PARTS for part in parts[:-1]):
            stats["skipped_vendor"] += 1
            continue
        rel = "/".join(parts)
        kind = keep_kind(rel)
        low = parts[-1].lower()
        if not kind or low.endswith(".min.js") or PurePosixPath(low).suffix in BINARY_EXT and PurePosixPath(low).suffix not in KEEP_BINARY_EXT:
            stats["skipped_type"] += 1
            continue
        if m.size > MAX_FILE_BYTES:
            stats["skipped_large"] += 1
            continue
        if stats["files"] >= STREAM_MAX_FILES or stats["bytes"] + m.size > STREAM_MAX_KEPT_BYTES:
            stats["skipped_limit"] += 1
            raise _Stop("files")
        f = tf.extractfile(m)
        if f is None:
            continue
        data = f.read(MAX_FILE_BYTES + 1)
        if data.startswith(LFS_MAGIC):
            stats["skipped_lfs"] += 1
            continue
        if _is_binary(parts[-1], data[:4096]):
            stats["skipped_binary"] += 1
            continue
        target = root.joinpath(*parts)
        if root not in target.resolve().parents:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        stats["files"] += 1
        stats["bytes"] += len(data)
        stats["by_kind"][kind] = stats["by_kind"].get(kind, 0) + 1
