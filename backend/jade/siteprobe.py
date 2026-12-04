"""Public website probe for Jade (port of Jade Scan's tlsprobe.ts, checks.ts and guard.ts).

Only public endpoints on port 443 are contacted. The name is validated, resolved
once, every resolved address must be public, and all connections go to that one
validated address (the name is sent only as SNI and Host), so DNS cannot be
swapped mid-scan. Raw ClientHello probes read the ServerHello only; no handshake
is completed by them and no application data is sent.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import os
import re
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor

from . import netguard

PORT = 443
TIMEOUT = float(os.environ.get("JADE_SITE_TIMEOUT", "6"))

GROUPS = {
    0x001D: "x25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001E: "x448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072",
    0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024", 0x6399: "X25519Kyber768Draft00",
}
CIPHERS = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02F: "ECDHE-RSA-AES128-GCM-SHA256", 0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
    0xC030: "ECDHE-RSA-AES256-GCM-SHA384", 0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305", 0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305",
    0xC009: "ECDHE-ECDSA-AES128-SHA", 0xC013: "ECDHE-RSA-AES128-SHA", 0xC00A: "ECDHE-ECDSA-AES256-SHA", 0xC014: "ECDHE-RSA-AES256-SHA",
    0x009C: "AES128-GCM-SHA256 (RSA key exchange)", 0x009D: "AES256-GCM-SHA384 (RSA key exchange)",
    0x002F: "AES128-SHA (RSA key exchange)", 0x0035: "AES256-SHA (RSA key exchange)",
    0x000A: "DES-CBC3-SHA (3DES)", 0x0005: "RC4-SHA", 0x0004: "RC4-MD5",
}
TLS13_SUITES = [0x1301, 0x1302, 0x1303]
TLS12_SUITES = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
                0x000A, 0x0005, 0x0004]
WEAK_SUITES = [0x000A, 0x0005, 0x0004]
RSA_KEX_SUITES = [0x009C, 0x009D, 0x002F, 0x0035]
SIG_ALGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0203, 0x0201]
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
VERSIONS = {"1.0": 0x0301, "1.1": 0x0302, "1.2": 0x0303, "1.3": 0x0304}


class SiteError(Exception):
    """A problem the user should see (bad name, private address, unreachable)."""


# ------------------------------------------------------------------ guard (port of guard.ts)

_DOMAIN = re.compile(r"^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}[a-z0-9]$")
_BLOCKED_TLD = re.compile(r"\.(local|localhost|internal|lan|home|corp|test|invalid|example|onion|arpa|localdomain|intranet)$")
_EXTRA_BLOCKED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
    "::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16",
    "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8")]


def normalise_target(raw: str) -> str:
    """Accept a domain or URL and return the bare host name, or raise SiteError."""
    s = (raw or "").strip().lower()
    if not s:
        raise SiteError("Enter a domain or web address, for example example.org.")
    if len(s) > 300:
        raise SiteError("That address is too long.")
    m = re.match(r"^([a-z][a-z0-9+.-]*)://", s)
    if m and m.group(1) not in ("http", "https"):
        raise SiteError("Only web addresses (https) can be scanned.")
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)
    s = re.split(r"[/?#]", s, maxsplit=1)[0]
    if "@" in s:
        raise SiteError("Addresses with a user name are not accepted.")
    port = None
    if s.startswith("["):
        raise SiteError("Jade scans public domain names, not raw IP addresses.")
    if re.search(r":\d+$", s):
        s, port = s.rsplit(":", 1)
        if port != "443":
            raise SiteError("Only port 443 (standard HTTPS) can be scanned.")
    s = s.rstrip(".")
    try:
        ipaddress.ip_address(s)
        raise SiteError("Jade scans public domain names, not raw IP addresses.")
    except ValueError:
        pass
    if re.fullmatch(r"[0-9.]+", s) or re.fullmatch(r"0x[0-9a-f]+", s):
        raise SiteError("Jade scans public domain names, not raw IP addresses.")
    try:
        s = s.encode("idna").decode("ascii")
    except Exception:
        raise SiteError("That is not a valid domain name.")
    if s == "localhost" or _BLOCKED_TLD.search(s) or not _DOMAIN.match(s):
        raise SiteError("That is not a public domain name.")
    return s


def is_public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    if (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified
            or not a.is_global):
        return False
    return not any(a in n for n in _EXTRA_BLOCKED if n.version == a.version)


def resolve_public(domain: str) -> str:
    """Resolve once; refuse if ANY address is non-public. Prefer IPv4."""
    try:
        infos = netguard.raw_getaddrinfo(domain, PORT, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        raise SiteError(f"{domain} does not resolve.")
    addrs = []
    for info in infos:
        ip = info[4][0]
        if ip not in addrs:
            addrs.append(ip)
    if not addrs:
        raise SiteError(f"{domain} does not resolve.")
    if any(not is_public_ip(ip) for ip in addrs):
        raise SiteError("Jade only scans public endpoints. That name resolves to a private, local or reserved address.")
    v4 = [ip for ip in addrs if ":" not in ip]
    return (v4 or addrs)[0]


# ------------------------------------------------------------------ raw ClientHello probes (port of tlsprobe.ts)

def _u16(n): return struct.pack(">H", n)
def _vec8(b): return bytes([len(b)]) + b
def _vec16(b): return _u16(len(b)) + b
def _list16(xs): return b"".join(_u16(x) for x in xs)
def _ext(t, body): return _u16(t) + _vec16(body)


def build_client_hello(sni: str, version: str, groups=None, key_shares=None, suites=None) -> bytes:
    is13 = version == "1.3"
    legacy = 0x0303 if is13 else VERSIONS[version]
    groups = groups or [0x001D, 0x0017, 0x0018]
    suites = suites or (TLS13_SUITES + TLS12_SUITES if is13 else TLS12_SUITES)
    host = sni.encode("ascii")
    exts = [
        _ext(0x0000, _vec16(b"\x00" + _vec16(host))),
        _ext(0x000A, _vec16(_list16(groups))),
        _ext(0x000B, _vec8(b"\x00")),
        _ext(0x000D, _vec16(_list16(SIG_ALGS))),
        _ext(0xFF01, _vec8(b"")),
    ]
    if is13:
        exts.append(_ext(0x002B, _vec8(_list16([0x0304]))))
        exts.append(_ext(0x002D, _vec8(b"\x01")))
        shares = b"".join(_u16(g) + _vec16(k) for g, k in (key_shares or []))
        exts.append(_ext(0x0033, _vec16(shares)))
    body = (_u16(legacy) + os.urandom(32) + _vec8(os.urandom(32) if is13 else b"") + _vec16(_list16(suites)) + _vec8(b"\x00")
            + _vec16(b"".join(exts)))
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + _u16(len(hs)) + hs


def parse_server_hello(buf: bytes) -> dict | None:
    if len(buf) < 5:
        return None
    rtype = buf[0]
    ln = struct.unpack(">H", buf[3:5])[0]
    if len(buf) < 5 + ln:
        return None
    rec = buf[5:5 + ln]
    if rtype == 0x15:
        return {"kind": "alert", "alert": rec[1] if len(rec) > 1 else None}
    if rtype != 0x16 or not rec or rec[0] != 0x02:
        return {"kind": "error", "error": f"unexpected record {rtype}"}
    hs_len = int.from_bytes(rec[1:4], "big")
    b = rec[4:4 + hs_len]
    p = 0
    legacy = struct.unpack(">H", b[p:p + 2])[0]; p += 2
    rnd = b[p:p + 32]; p += 32
    sid = b[p]; p += 1 + sid
    cipher = struct.unpack(">H", b[p:p + 2])[0]; p += 2
    p += 1
    info = {"kind": "hello_retry_request" if rnd == HRR_RANDOM else "server_hello", "version": legacy, "cipher": cipher, "group": None}
    if p + 2 > len(b):
        return info
    ext_end = p + 2 + struct.unpack(">H", b[p:p + 2])[0]
    p += 2
    while p + 4 <= ext_end and p + 4 <= len(b):
        et, el = struct.unpack(">HH", b[p:p + 4])
        ed = b[p + 4:p + 4 + el]
        if et == 0x002B and el >= 2:
            info["version"] = struct.unpack(">H", ed[:2])[0]
        if et == 0x0033 and el >= 2:
            info["group"] = struct.unpack(">H", ed[:2])[0]
        p += 4 + el
    return info


def _connect(ip: str) -> socket.socket:
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(TIMEOUT)
    s.connect((ip, PORT))
    return s


def probe(ip: str, hello: bytes) -> dict:
    try:
        s = _connect(ip)
    except OSError as e:
        return {"kind": "error", "error": str(e)[:120]}
    try:
        s.sendall(hello)
        data = b""
        deadline = time.time() + TIMEOUT
        while time.time() < deadline:
            chunk = s.recv(16384)
            if not chunk:
                return {"kind": "error", "error": "closed"}
            data += chunk
            try:
                r = parse_server_hello(data)
            except Exception as e:  # malformed
                return {"kind": "error", "error": str(e)[:120]}
            if r:
                return r
        return {"kind": "error", "error": "timeout"}
    except OSError as e:
        return {"kind": "error", "error": str(e)[:120]}
    finally:
        s.close()


def version_supported(ip: str, sni: str, v: str) -> bool:
    if v == "1.3":
        r = probe(ip, build_client_hello(sni, v, groups=[0x001D, 0x0017], key_shares=[(0x001D, os.urandom(32))]))
        if r["kind"] == "hello_retry_request":
            return r["version"] == 0x0304
        return r["kind"] == "server_hello" and r["version"] == 0x0304
    r = probe(ip, build_client_hello(sni, v))
    return r["kind"] == "server_hello" and r["version"] == VERSIONS[v]


def group_supported(ip: str, sni: str, group: int) -> bool:
    r = probe(ip, build_client_hello(sni, "1.3", groups=[group], key_shares=[]))
    return r["kind"] in ("hello_retry_request", "server_hello") and r.get("group") == group


def preferred_group(ip: str, sni: str) -> dict:
    """Offer hybrid and classical groups with only an X25519 share. A server preferring ML-KEM replies with an HRR naming it."""
    return probe(ip, build_client_hello(sni, "1.3", groups=[0x11EC, 0x001D, 0x0017], key_shares=[(0x001D, os.urandom(32))]))


def suites_accepted(ip: str, sni: str, suites: list[int]) -> int | None:
    r = probe(ip, build_client_hello(sni, "1.2", suites=suites))
    if r["kind"] == "server_hello" and r.get("cipher") in suites:
        return r["cipher"]
    return None


# ------------------------------------------------------------------ certificate and headers

def _cert_meta(der: bytes) -> dict | None:
    from cryptography import x509
    from .rules.certs import describe_cert
    try:
        return describe_cert(x509.load_der_x509_certificate(der))
    except Exception:
        return None


def cert_info(ip: str, domain: str) -> dict:
    """Unverified handshake for the chain, then a verified one against public roots."""
    out = {"chain": [], "protocol": None, "cipher": None, "authorized": False, "auth_error": None}
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = _connect(ip)
    try:
        with ctx.wrap_socket(raw, server_hostname=domain) as s:
            out["protocol"] = s.version()
            c = s.cipher()
            out["cipher"] = c[0] if c else None
            ders = []
            getter = getattr(s, "get_unverified_chain", None) or getattr(getattr(s, "_sslobj", None), "get_unverified_chain", None)
            if getter:
                try:
                    for item in getter() or []:
                        ders.append(item if isinstance(item, (bytes, bytearray)) else item.public_bytes(ssl._ssl.ENCODING_DER))
                except Exception:
                    ders = []
            if not ders:
                leaf = s.getpeercert(binary_form=True)
                ders = [leaf] if leaf else []
            out["chain"] = [m for m in (_cert_meta(bytes(d)) for d in ders[:6]) if m]
    except (ssl.SSLError, OSError) as e:
        raw.close()
        raise SiteError(f"The TLS handshake with {domain} failed ({str(e)[:120]}).")
    # Verified connection to the same address
    try:
        import certifi
        vctx = ssl.create_default_context(cafile=certifi.where())
    except Exception:
        vctx = ssl.create_default_context()
    try:
        raw2 = _connect(ip)
        with vctx.wrap_socket(raw2, server_hostname=domain) as s2:
            out["authorized"] = True
            out["verified_protocol"] = s2.version()
            c2 = s2.cipher()
            out["verified_cipher"] = c2[0] if c2 else None
    except ssl.SSLCertVerificationError as e:
        out["auth_error"] = (e.verify_message or str(e))[:160]
    except (ssl.SSLError, OSError) as e:
        out["auth_error"] = str(e)[:160]
    return out


SEC_HEADERS = ["strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options",
               "referrer-policy", "permissions-policy", "server", "location"]


def http_headers(ip: str, domain: str) -> dict:
    """One HEAD request over TLS to the validated address. Returns lower-cased headers of interest plus the status line."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        raw = _connect(ip)
        with ctx.wrap_socket(raw, server_hostname=domain) as s:
            s.sendall(f"HEAD / HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: JadeConsole/0.2 (post-quantum readiness check)\r\n"
                      "Accept: */*\r\nConnection: close\r\n\r\n".encode())
            data = b""
            deadline = time.time() + TIMEOUT
            while b"\r\n\r\n" not in data and time.time() < deadline and len(data) < 65536:
                chunk = s.recv(8192)
                if not chunk:
                    break
                data += chunk
    except (ssl.SSLError, OSError):
        return {"status": None, "headers": {}}
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin1", "replace").split("\r\n")
    hdrs: dict[str, str] = {}
    for line in head[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            k = k.strip().lower()
            if k in SEC_HEADERS and k not in hdrs:
                hdrs[k] = v.strip()[:300]
    return {"status": head[0][:80] if head else None, "headers": hdrs}


# ------------------------------------------------------------------ run and grade (port of checks.ts)

def run(domain: str, ip: str) -> dict:
    t0 = time.time()
    jobs = {
        "v10": lambda: version_supported(ip, domain, "1.0"), "v11": lambda: version_supported(ip, domain, "1.1"),
        "v12": lambda: version_supported(ip, domain, "1.2"), "v13": lambda: version_supported(ip, domain, "1.3"),
        "mlkem": lambda: group_supported(ip, domain, 0x11EC), "p256mlkem": lambda: group_supported(ip, domain, 0x11EB),
        "p384mlkem": lambda: group_supported(ip, domain, 0x11ED), "kyber": lambda: group_supported(ip, domain, 0x6399),
        "pref": lambda: preferred_group(ip, domain), "weak": lambda: suites_accepted(ip, domain, WEAK_SUITES),
        "rsakex": lambda: suites_accepted(ip, domain, RSA_KEX_SUITES),
        "cert": lambda: cert_info(ip, domain), "http": lambda: http_headers(ip, domain),
    }
    res: dict = {}
    with netguard.allow_target(ip, PORT):
        with ThreadPoolExecutor(max_workers=len(jobs)) as ex:
            futs = {k: ex.submit(fn) for k, fn in jobs.items()}
            for k, f in futs.items():
                try:
                    res[k] = f.result(timeout=TIMEOUT * 3)
                except SiteError:
                    raise
                except Exception as e:
                    res[k] = None if k not in ("cert",) else e
    if isinstance(res.get("cert"), Exception) or not res.get("cert"):
        raise SiteError(f"Could not complete a TLS handshake with {domain} on port 443.")
    return grade(domain, ip, res, int((time.time() - t0) * 1000))


def grade(domain: str, ip: str, r: dict, duration_ms: int, now: dt.datetime | None = None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    v = {"TLS 1.0": bool(r.get("v10")), "TLS 1.1": bool(r.get("v11")), "TLS 1.2": bool(r.get("v12")), "TLS 1.3": bool(r.get("v13"))}
    cert = r["cert"]
    if cert.get("protocol") == "TLSv1.3":
        v["TLS 1.3"] = True
    if cert.get("protocol") == "TLSv1.2":
        v["TLS 1.2"] = True
    checks = []
    score = 100

    old = [k for k in ("TLS 1.0", "TLS 1.1") if v[k]]
    if not v["TLS 1.2"] and not v["TLS 1.3"]:
        score -= 60
    if v["TLS 1.0"]:
        score -= 10
    if v["TLS 1.1"]:
        score -= 5
    if not v["TLS 1.3"]:
        score -= 15
    checks.append({"id": "versions", "title": "TLS versions offered",
                   "status": "fail" if old else "pass" if v["TLS 1.3"] else "warn",
                   "value": ", ".join(k for k, on in v.items() if on) or "none detected",
                   "explanation": (f"{' and '.join(old)} {'are' if len(old) > 1 else 'is'} still accepted. These versions are deprecated "
                                   "(RFC 8996) and rely on weak hashing in the handshake. Turn them off.") if old else
                   ("Only modern versions are accepted. TLS 1.3 is the version that carries post-quantum key exchange." if v["TLS 1.3"]
                    else "TLS 1.3 is not offered. Post-quantum key exchange is only defined for TLS 1.3, so this is a prerequisite.")})

    pq = bool(r.get("mlkem") or r.get("p256mlkem") or r.get("p384mlkem"))
    pq_groups = [n for k, n in (("mlkem", "X25519MLKEM768"), ("p256mlkem", "SecP256r1MLKEM768"), ("p384mlkem", "SecP384r1MLKEM1024"),
                                ("kyber", "X25519Kyber768Draft00")) if r.get(k)]
    if not pq:
        score -= 30
    checks.append({"id": "pq", "title": "Hybrid post-quantum key exchange", "status": "pass" if pq else "fail",
                   "value": ", ".join(pq_groups) if pq else ("Only the old Kyber draft" if r.get("kyber") else "Not supported"),
                   "explanation": "The server accepts a hybrid ML-KEM group. Browsers that support it get key exchange that resists a "
                                  "future quantum computer, so recorded traffic stays private." if pq else
                   "The server only negotiates classical key exchange (elliptic-curve Diffie-Hellman). Anyone recording this traffic "
                   "today could decrypt it once a large quantum computer exists. Enabling X25519MLKEM768 fixes this; with OpenSSL 3.5 "
                   "or a CDN that supports it, it is often a configuration change."})

    pref = r.get("pref") or {}
    pref_name = GROUPS.get(pref.get("group"), f"0x{pref['group']:04x}") if pref.get("group") is not None else None
    pq_negotiated = bool(pref_name and "MLKEM" in pref_name.upper())
    checks.append({"id": "groups", "title": "Key exchange group chosen", "status": "pass" if pq_negotiated else "info",
                   "value": pref_name or "unknown",
                   "explanation": "When a client offers both, the server prefers the hybrid post-quantum group." if pq_negotiated else
                   "This is the group the server picks for a typical client today. X25519 and P-256 are strong against classical "
                   "attackers but not against a quantum computer."})
    neg_cipher = CIPHERS.get(pref.get("cipher")) if pref.get("cipher") else None
    neg_cipher = neg_cipher or cert.get("verified_cipher") or cert.get("cipher")
    checks.append({"id": "cipher", "title": "Negotiated cipher suite", "status": "info", "value": neg_cipher or "unknown",
                   "explanation": "The symmetric cipher protecting the session. AES-256-GCM and ChaCha20-Poly1305 stay strong against "
                                  "quantum attack; the key exchange that sets up the key is the part to migrate."})

    weak = r.get("weak")
    if weak:
        score -= 10
    checks.append({"id": "weakciphers", "title": "Legacy cipher suites (3DES, RC4)", "status": "fail" if weak else "pass",
                   "value": CIPHERS.get(weak, "accepted") if weak else "Refused",
                   "explanation": "The server still accepts a legacy cipher suite that is weak today (Sweet32, RC4 biases). Remove it."
                   if weak else "Legacy 3DES and RC4 suites are refused."})
    rsakex = r.get("rsakex")
    if rsakex:
        score -= 5
    checks.append({"id": "rsakex", "title": "Static RSA key exchange", "status": "warn" if rsakex else "pass",
                   "value": CIPHERS.get(rsakex, "accepted") if rsakex else "Refused",
                   "explanation": "TLS 1.2 suites with RSA key transport are accepted. They have no forward secrecy, so one stolen or "
                                  "quantum-recovered server key decrypts every recorded session. Remove them."
                   if rsakex else "Every TLS 1.2 suite uses ephemeral key exchange."})

    chain = cert.get("chain") or []
    leaf = chain[0] if chain else {}
    kalg, kbits = leaf.get("key_algorithm", "unknown"), leaf.get("key_size")
    key_label = f"RSA {kbits}" if kalg == "RSA" else f"ECDSA {(leaf.get('curve') or '').replace('secp256r1', 'P-256').replace('secp384r1', 'P-384')}".strip() if kalg == "ECDSA" else kalg
    key_status = "info"
    if kalg == "RSA" and kbits and kbits < 2048:
        score -= 30
        key_status = "fail"
    else:
        score -= 5
    checks.append({"id": "certkey", "title": "Certificate key", "status": key_status, "value": key_label,
                   "explanation": "The key is below 2048 bits and is weak even against today's computers. Re-issue the certificate now."
                   if key_status == "fail" else
                   "A standard key for today. Like every RSA and elliptic-curve key it is quantum-vulnerable, but certificates are "
                   "short-lived, so the move to ML-DSA certificates can follow the ecosystem. Key exchange is the urgent part."})
    sig = leaf.get("signature_algorithm") or "unknown"
    weak_sig = leaf.get("signature_hash") in ("SHA-1", "MD5") or bool(re.search(r"sha1|md5", sig, re.I))
    if weak_sig:
        score -= 30
    checks.append({"id": "sig", "title": "Certificate signature algorithm", "status": "fail" if weak_sig else "pass", "value": sig,
                   "explanation": "SHA-1 and MD5 signatures can be forged with classical computing. Browsers reject them; re-issue now."
                   if weak_sig else "The signature uses a modern hash. It will need to move to a post-quantum signature (ML-DSA) as "
                                    "certificate authorities adopt it."})
    if not cert.get("authorized"):
        score -= 20
    checks.append({"id": "chain", "title": "Certificate chain", "status": "pass" if cert.get("authorized") else "fail",
                   "value": " > ".join(c.get("subject", "?") for c in chain) or "unknown",
                   "explanation": "The chain validates against public trust stores." if cert.get("authorized") else
                   f"The chain does not validate ({cert.get('auth_error') or 'unknown error'}). Visitors may see warnings and automated "
                   "clients may refuse to connect."})
    days = None
    if leaf.get("not_after"):
        days = (dt.datetime.fromisoformat(leaf["not_after"]) - now).days
    exp_status = "pass"
    if days is not None:
        if days < 0:
            score -= 50; exp_status = "fail"
        elif days < 14:
            score -= 10; exp_status = "warn"
        elif days < 30:
            score -= 3; exp_status = "warn"
    checks.append({"id": "expiry", "title": "Certificate expiry", "status": exp_status,
                   "value": "unknown" if days is None else (f"Expired {-days} days ago" if days < 0 else f"{days} days left ({leaf['not_after'][:10]})"),
                   "explanation": "The certificate has expired." if days is not None and days < 0 else
                   "Renew soon, ideally with automated renewal." if days is not None and days < 30 else
                   "Plenty of time. Short, automated renewal also makes a future switch to post-quantum certificates easier."})

    http = r.get("http") or {"status": None, "headers": {}}
    h = http.get("headers") or {}
    hsts = h.get("strict-transport-security")
    m = re.search(r"max-age=\"?(\d+)", hsts or "", re.I)
    max_age = int(m.group(1)) if m else 0
    hsts_status = "pass"
    if not hsts:
        score -= 10; hsts_status = "fail"
    elif max_age < 15552000:
        score -= 5; hsts_status = "warn"
    checks.append({"id": "hsts", "title": "HSTS", "status": hsts_status, "value": hsts or "Not set",
                   "explanation": "Without Strict-Transport-Security, a first visit can be downgraded to plain HTTP. Add the header with "
                                  "a long max-age." if not hsts else
                   "HSTS is set but the max-age is under six months. Raise it to at least a year." if max_age < 15552000 else
                   "Browsers will only connect over HTTPS."})
    missing = [n for n, ok in (("Content-Security-Policy", "content-security-policy" in h),
                                ("X-Content-Type-Options", "x-content-type-options" in h),
                                ("X-Frame-Options or frame-ancestors", "x-frame-options" in h or "frame-ancestors" in h.get("content-security-policy", "")),
                                ("Referrer-Policy", "referrer-policy" in h)) if not ok]
    checks.append({"id": "headers", "title": "Security headers", "status": "pass" if not missing else "warn" if len(missing) < 3 else "fail",
                   "value": "All present" if not missing else "Missing: " + ", ".join(missing),
                   "explanation": "The common browser security headers are set." if not missing else
                   "These headers are not part of the post-quantum grade, but they harden the site against classical attacks such as "
                   "clickjacking and content sniffing."})

    score = max(0, min(100, score))
    letter = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "E" if score >= 35 else "F"
    if not pq and letter in ("A", "B"):
        letter = "C"  # no A or B without post-quantum key exchange
    if (days is not None and days < 0) or (not v["TLS 1.2"] and not v["TLS 1.3"]):
        letter = "F"
    summary = (f"{domain} already offers hybrid post-quantum key exchange, which protects recorded traffic from future decryption."
               if pq else f"{domain} uses only classical key exchange, so traffic recorded today could be decrypted by a future "
                          "quantum computer.")
    return {
        "domain": domain, "ip": ip, "grade": letter, "score": score, "scanned_at": now.isoformat(), "duration_ms": duration_ms,
        "checks": checks, "summary": summary,
        "facts": {"tls_versions": v, "hybrid_pq": pq, "pq_groups": pq_groups, "negotiated_group": pref_name, "pq_negotiated": pq_negotiated,
                  "negotiated_cipher": neg_cipher, "weak_cipher": CIPHERS.get(weak) if weak else None,
                  "rsa_key_exchange": CIPHERS.get(rsakex) if rsakex else None, "cert_key": key_label, "cert_signature": sig,
                  "chain_valid": bool(cert.get("authorized")), "chain_error": cert.get("auth_error"), "chain": chain,
                  "days_to_expiry": days, "hsts": hsts, "headers": h, "http_status": http.get("status"),
                  "missing_headers": missing},
    }
