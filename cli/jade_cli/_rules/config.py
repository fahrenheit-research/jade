"""Configuration rules: nginx, Apache, HAProxy, OpenSSH, OpenVPN, WireGuard,
IPsec (strongSwan/Libreswan), Kubernetes, Terraform and Ansible.

Each format has a small directive parser. Rules look at directive values,
not raw text, so comments and ordering do not cause false matches.
"""
from __future__ import annotations

import re
from pathlib import PurePosixPath

from .base import Candidate, baseline, make_patch, sub_patch

PQ_TLS_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519Kyber768")
PQ_SSH_KEX = ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")
WEAK_CIPHER_TOKENS = ("DES-CBC3", "3DES", "DES-", "RC4", "MD5", "NULL", "EXPORT", "MEDIUM", "LOW", "aNULL!", "IDEA")
OLD_TLS = {"SSLv2": "TLS 1.0", "SSLv3": "TLS 1.0", "TLSv1": "TLS 1.0", "TLSv1.0": "TLS 1.0", "TLSv1.1": "TLS 1.1"}


def detect(path: str, text: str) -> str | None:
    p = PurePosixPath(path.lower())
    name = p.name
    t = text[:20000]
    if p.suffix == ".tf" or name.endswith(".tf.json"):
        return "terraform"
    if name in ("sshd_config", "ssh_config") or (p.parent.name in ("ssh", ".ssh") and re.search(r"^\s*(KexAlgorithms|HostKey|Ciphers)\b", t, re.M)):
        return "openssh"
    if name == "haproxy.cfg" or (re.search(r"^\s*frontend\s", t, re.M) and re.search(r"^\s*bind\s", t, re.M)):
        return "haproxy"
    if p.suffix in (".yaml", ".yml"):
        if re.search(r"^\s*apiVersion:", t, re.M) and re.search(r"^\s*kind:", t, re.M):
            return "kubernetes"
        if re.search(r"^\s*-?\s*hosts:", t, re.M) or "community.crypto" in t or re.search(r"^\s*tasks:", t, re.M):
            return "ansible"
        return None
    if "[Interface]" in t and re.search(r"^\s*(PrivateKey|ListenPort|Address)\s*=", t, re.M):
        return "wireguard"
    if name in ("ipsec.conf", "swanctl.conf") or (re.search(r"^\s*conn\s+\S+", t, re.M) and re.search(r"\b(ike|esp|keyexchange)\s*=", t)):
        return "ipsec"
    if p.suffix == ".ovpn" or re.search(r"^\s*(dev\s+(tun|tap)|tls-version-min|remote\s+\S+\s+\d+)\b", t, re.M):
        return "openvpn"
    if re.search(r"^\s*(SSLProtocol|SSLCipherSuite|SSLEngine)\b", t, re.M):
        return "apache"
    if re.search(r"\bssl_(protocols|ciphers|certificate|ecdh_curve)\b", t) or ("nginx" in path.lower() and p.suffix == ".conf"):
        return "nginx"
    return None


def _cand(path, lines, ln, fmt, rule_id, algorithm, usage, title, message, fix_text, *, protocol=None, key_size=None,
          severity=None, hndl=None, patch=None, confidence=0.9, library=None) -> Candidate:
    qv, sev, h = baseline(algorithm, usage, key_size)
    return Candidate(
        rule_id=f"cfg.{fmt}.{rule_id}", file=path, line_start=ln, line_end=ln, language=fmt, category="config",
        algorithm=algorithm, usage=usage, title=title, message=message, suggested_fix=fix_text, key_size=key_size,
        library=library or fmt, protocol=protocol, quantum_vulnerable=qv, severity=severity or sev,
        hndl_risk=h if hndl is None else hndl, confidence=confidence, patch=patch,
        snippet=lines[ln - 1].strip()[:240] if 0 < ln <= len(lines) else "",
    )


HNDL_TLS = ("The server negotiates only classical key exchange. Sessions recorded today could be decrypted once a "
            "cryptographically relevant quantum computer exists (harvest now, decrypt later).")


def _tls_versions(tokens: list[str]) -> list[str]:
    return sorted({OLD_TLS[t] for t in tokens if t in OLD_TLS})


def _weak_ciphers(value: str) -> list[str]:
    parts = re.split(r"[:\s,]+", value)
    return [p for p in parts if p and not p.startswith("!") and any(w in p.upper() for w in WEAK_CIPHER_TOKENS)]


def scan_nginx(path, text, lines, fmt="nginx"):
    out = []
    has_ecdh = False
    ssl_listen = None
    for i, line in enumerate(lines, 1):
        s = line.split("#", 1)[0].strip().rstrip(";")
        if not s:
            continue
        if re.match(r"listen\s+.*\bssl\b", s) and ssl_listen is None:
            ssl_listen = i
        m = re.match(r"ssl_protocols\s+(.+)", s)
        if m:
            old = _tls_versions(m.group(1).split())
            if old:
                out.append(_cand(path, lines, i, fmt, "tls.version", old[0], "key_exchange", "Legacy TLS versions enabled",
                                 f"{', '.join(old)} are enabled. They rely on SHA-1 and MD5 in the handshake and are deprecated by RFC 8996.",
                                 "Allow only TLSv1.2 and TLSv1.3.", protocol="TLS", severity="high", hndl=70,
                                 patch=sub_patch(path, lines, i, r"ssl_protocols\s+[^;]+", "ssl_protocols       TLSv1.2 TLSv1.3")))
        m = re.match(r"ssl_ciphers\s+['\"]?([^'\"]+)", s)
        if m:
            weak = _weak_ciphers(m.group(1))
            if weak:
                out.append(_cand(path, lines, i, fmt, "tls.ciphers", "Weak TLS cipher suites", "encryption", "Weak cipher suites offered",
                                 f"Weak suites are offered: {', '.join(weak)}. 3DES suites are open to Sweet32.",
                                 "Offer only AEAD suites (ECDHE with AES-GCM or ChaCha20-Poly1305).", protocol="TLS", severity="high",
                                 patch=sub_patch(path, lines, i, r"ssl_ciphers\s+[^;]+",
                                                 "ssl_ciphers         ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305")))
        m = re.match(r"ssl_ecdh_curve\s+(.+)", s)
        if m:
            has_ecdh = True
            groups = m.group(1).split(":")
            if not any(g in PQ_TLS_GROUPS for g in groups):
                out.append(_cand(path, lines, i, fmt, "tls.groups", "TLS classical key exchange", "key_exchange",
                                 "No hybrid post-quantum key exchange group", HNDL_TLS + f" Groups configured: {', '.join(groups)}.",
                                 "With nginx built against OpenSSL 3.5+, set ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1.",
                                 protocol="TLS",
                                 patch=sub_patch(path, lines, i, r"ssl_ecdh_curve\s+[^;]+", "ssl_ecdh_curve      X25519MLKEM768:X25519:prime256v1")))
            else:
                out.append(_cand(path, lines, i, fmt, "tls.groups.pq", "X25519MLKEM768", "key_exchange",
                                 "Hybrid post-quantum key exchange configured", "A hybrid ML-KEM group is offered. Clients that support it are protected against harvest-now-decrypt-later.",
                                 "No change needed.", protocol="TLS"))
    if ssl_listen and not has_ecdh:
        out.append(_cand(path, lines, ssl_listen, fmt, "tls.groups.default", "TLS classical key exchange", "key_exchange",
                         "Key exchange groups left at defaults", HNDL_TLS + " No ssl_ecdh_curve is set, so the groups depend on the OpenSSL build; versions before 3.5 offer no post-quantum group.",
                         "Set ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1 explicitly (OpenSSL 3.5+).", protocol="TLS", confidence=0.7))
    return out


def scan_apache(path, text, lines):
    out = []
    for i, line in enumerate(lines, 1):
        s = line.split("#", 1)[0].strip()
        m = re.match(r"SSLProtocol\s+(.+)", s, re.I)
        if m:
            toks = m.group(1).split()
            enabled = set()
            for t in toks:
                t2 = t.lstrip("+")
                if t2.lower() == "all":
                    enabled |= {"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
                elif t.startswith("-"):
                    enabled.discard(t[1:])
                else:
                    enabled.add(t2)
            old = _tls_versions(list(enabled))
            if old:
                out.append(_cand(path, lines, i, "apache", "tls.version", old[0], "key_exchange", "Legacy TLS versions enabled",
                                 f"This SSLProtocol line leaves {', '.join(old)} enabled.", "Use: SSLProtocol -all +TLSv1.2 +TLSv1.3",
                                 protocol="TLS", severity="high", hndl=70,
                                 patch=sub_patch(path, lines, i, r"SSLProtocol\s+.+", "SSLProtocol -all +TLSv1.2 +TLSv1.3")))
        m = re.match(r"SSLCipherSuite\s+(.+)", s, re.I)
        if m:
            weak = _weak_ciphers(m.group(1))
            if weak:
                out.append(_cand(path, lines, i, "apache", "tls.ciphers", "Weak TLS cipher suites", "encryption",
                                 "Weak cipher suites offered", f"Weak suites or classes are allowed: {', '.join(weak)}.",
                                 "Restrict to ECDHE with AES-GCM or ChaCha20-Poly1305.", protocol="TLS", severity="high",
                                 patch=sub_patch(path, lines, i, r"SSLCipherSuite\s+.+",
                                                 "SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305")))
    if any(re.match(r"\s*SSLEngine\s+on", l, re.I) for l in lines) and not re.search(r"SSLOpenSSLConfCmd\s+(Curves|Groups)\s+\S*MLKEM", text):
        ln = next(i for i, l in enumerate(lines, 1) if re.match(r"\s*SSLEngine\s+on", l, re.I))
        out.append(_cand(path, lines, ln, "apache", "tls.groups.default", "TLS classical key exchange", "key_exchange",
                         "No hybrid post-quantum key exchange group", HNDL_TLS,
                         "Add: SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1 (OpenSSL 3.5+).", protocol="TLS", confidence=0.75,
                         patch=make_patch(path, lines, {ln: [lines[ln - 1], re.match(r"\s*", lines[ln - 1]).group(0) + "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1"]})))
    return out


def scan_haproxy(path, text, lines):
    out = []
    for i, line in enumerate(lines, 1):
        s = line.split("#", 1)[0].strip()
        m = re.search(r"ssl-min-ver\s+(SSLv3|TLSv1\.0|TLSv1\.1)", s)
        if m:
            v = "TLS 1.1" if m.group(1) == "TLSv1.1" else "TLS 1.0"
            out.append(_cand(path, lines, i, "haproxy", "tls.version", v, "key_exchange", "Legacy TLS minimum version",
                             f"ssl-min-ver allows {m.group(1)}.", "Set ssl-min-ver TLSv1.2.", protocol="TLS", severity="high", hndl=70,
                             patch=sub_patch(path, lines, i, r"ssl-min-ver\s+\S+", "ssl-min-ver TLSv1.2")))
        m = re.search(r"ssl-default-bind-ciphers\s+(\S+)|\bciphers\s+(\S+)", s)
        if m:
            weak = _weak_ciphers(m.group(1) or m.group(2))
            if weak:
                out.append(_cand(path, lines, i, "haproxy", "tls.ciphers", "Weak TLS cipher suites", "encryption", "Weak cipher suites offered",
                                 f"Weak suites are offered: {', '.join(weak)}.", "Offer only ECDHE with AES-GCM or ChaCha20-Poly1305.",
                                 protocol="TLS", severity="high",
                                 patch=sub_patch(path, lines, i, r"(ssl-default-bind-ciphers\s+)\S+", r"\1ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305")))
        if re.match(r"bind\s+.*\bssl\b", s) and not re.search(r"\bcurves\s+\S*MLKEM", s) and "ssl-default-bind-curves" not in text:
            out.append(_cand(path, lines, i, "haproxy", "tls.groups.default", "TLS classical key exchange", "key_exchange",
                             "No hybrid post-quantum key exchange group", HNDL_TLS,
                             "Add 'curves X25519MLKEM768:X25519' to the bind line (HAProxy with OpenSSL 3.5+).", protocol="TLS",
                             confidence=0.75, patch=sub_patch(path, lines, i, r"(bind\s+.*)$", r"\1 curves X25519MLKEM768:X25519")))
    return out


SSH_WEAK_KEX = ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1")
SSH_WEAK_CIPHERS = ("3des-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc", "aes128-cbc", "aes256-cbc")
SSH_WEAK_MACS = ("hmac-md5", "hmac-sha1", "hmac-md5-96", "hmac-sha1-96", "umac-64@openssh.com")


def scan_openssh(path, text, lines):
    out = []
    kex_line = None
    for i, line in enumerate(lines, 1):
        s = line.split("#", 1)[0].strip()
        if not s:
            continue
        key, _, val = s.partition(" ")
        key = key.lower()
        vals = [v.strip() for v in val.replace(" ", "").split(",") if v.strip()]
        if key == "kexalgorithms":
            kex_line = i
            weak = [v for v in vals if v in SSH_WEAK_KEX]
            if not any(v in PQ_SSH_KEX for v in vals):
                out.append(_cand(path, lines, i, "openssh", "kex.classical", "SSH classical key exchange", "key_exchange",
                                 "No post-quantum SSH key exchange", "Every listed key exchange is classical. Recorded SSH sessions could be decrypted later. "
                                 + (f"{', '.join(weak)} also use SHA-1." if weak else ""),
                                 "Use mlkem768x25519-sha256 (OpenSSH 9.9+) and sntrup761x25519-sha512, with curve25519-sha256 as fallback.",
                                 protocol="SSH", severity="critical" if weak else "high",
                                 patch=sub_patch(path, lines, i, r"KexAlgorithms\s+\S+", "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256")))
        elif key == "ciphers":
            weak = [v for v in vals if v in SSH_WEAK_CIPHERS]
            if weak:
                good = [v for v in vals if v not in SSH_WEAK_CIPHERS] or ["aes256-gcm@openssh.com"]
                out.append(_cand(path, lines, i, "openssh", "ciphers", "3DES" if "3des-cbc" in weak else "Weak SSH algorithms", "encryption",
                                 "Weak SSH ciphers", f"Weak ciphers are allowed: {', '.join(weak)}.",
                                 "Use chacha20-poly1305@openssh.com and aes256-gcm@openssh.com.", protocol="SSH", severity="high",
                                 patch=sub_patch(path, lines, i, r"Ciphers\s+\S+", "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com," + ",".join(good))))
        elif key == "macs":
            weak = [v for v in vals if v in SSH_WEAK_MACS]
            if weak:
                out.append(_cand(path, lines, i, "openssh", "macs", "HMAC-MD5" if any("md5" in w for w in weak) else "HMAC-SHA1", "other",
                                 "Weak SSH MACs", f"Weak MACs are allowed: {', '.join(weak)}.",
                                 "Use hmac-sha2-256-etm@openssh.com and hmac-sha2-512-etm@openssh.com.", protocol="SSH", severity="medium",
                                 patch=sub_patch(path, lines, i, r"MACs\s+\S+", "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com")))
        elif key == "hostkey":
            alg = "RSA" if "rsa" in val else ("ECDSA" if "ecdsa" in val else ("Ed25519" if "ed25519" in val else None))
            if alg:
                out.append(_cand(path, lines, i, "openssh", "hostkey", alg, "signature", f"{alg} SSH host key",
                                 f"Host authentication uses {alg}, which a quantum computer could forge.",
                                 "Keep an Ed25519 host key for now and watch for ML-DSA host keys in OpenSSH.", protocol="SSH", severity="low"))
    if kex_line is None and lines:
        out.append(_cand(path, lines, 1, "openssh", "kex.default", "SSH classical key exchange", "key_exchange",
                         "Key exchange left at defaults", "No KexAlgorithms line. OpenSSH 9.0+ prefers sntrup761x25519 and 10.0+ prefers mlkem768x25519; older builds are classical only.",
                         "Pin KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256.", protocol="SSH", confidence=0.6))
    return out


def scan_openvpn(path, text, lines):
    out = []
    for i, line in enumerate(lines, 1):
        s = line.split("#", 1)[0].split(";", 1)[0].strip()
        parts = s.split()
        if not parts:
            continue
        k = parts[0]
        v = parts[1] if len(parts) > 1 else ""
        if k == "cipher" and re.match(r"(BF|DES|DES-EDE3|RC2|CAST)", v, re.I):
            out.append(_cand(path, lines, i, "openvpn", "cipher", "Blowfish" if v.upper().startswith("BF") else "3DES", "encryption",
                             "Legacy data channel cipher", f"{v} has a 64-bit block and is open to Sweet32. Recorded VPN traffic is a prime harvest target.",
                             "Use: data-ciphers AES-256-GCM:CHACHA20-POLY1305", protocol="OpenVPN", severity="high", hndl=70,
                             patch=sub_patch(path, lines, i, r"^cipher\s+\S+", "data-ciphers AES-256-GCM:CHACHA20-POLY1305")))
        elif k == "auth" and v.upper() in ("SHA1", "MD5"):
            out.append(_cand(path, lines, i, "openvpn", "auth", "HMAC-SHA1" if v.upper() == "SHA1" else "HMAC-MD5", "other",
                             "Weak HMAC digest", f"auth {v} authenticates packets with a weak digest.", "Use: auth SHA256",
                             protocol="OpenVPN", severity="medium", patch=sub_patch(path, lines, i, r"^auth\s+\S+", "auth SHA256")))
        elif k == "dh" and v and v != "none":
            m = re.search(r"(\d{3,4})", v)
            bits = int(m.group(1)) if m else None
            out.append(_cand(path, lines, i, "openvpn", "dh", "DH", "key_exchange", "Finite-field Diffie-Hellman",
                             "The TLS control channel uses finite-field DH" + (f" with {bits}-bit parameters" if bits else "") + ".",
                             "Use 'dh none' so ECDHE is used, and plan for a post-quantum OpenVPN build or a PQ-capable tunnel.",
                             protocol="OpenVPN", key_size=bits, patch=sub_patch(path, lines, i, r"^dh\s+\S+", "dh none")))
        elif k == "tls-version-min" and v in ("1.0", "1.1"):
            out.append(_cand(path, lines, i, "openvpn", "tls.version", "TLS " + v, "key_exchange", "Legacy TLS minimum version",
                             f"tls-version-min {v} allows a deprecated TLS version.", "Use: tls-version-min 1.2", protocol="TLS",
                             severity="high", hndl=70, patch=sub_patch(path, lines, i, r"tls-version-min\s+\S+", "tls-version-min 1.2")))
    return out


def scan_wireguard(path, text, lines):
    out = []
    iface = next((i for i, l in enumerate(lines, 1) if l.strip() == "[Interface]"), 1)
    out.append(_cand(path, lines, iface, "wireguard", "noise.kex", "Curve25519", "key_exchange", "WireGuard Curve25519 handshake",
                     "WireGuard's Noise handshake uses Curve25519 only. Without a pre-shared key, recorded tunnels could be decrypted later.",
                     "Add a PresharedKey per peer (rotated by Rosenpass or another PQ key exchange) to add post-quantum protection.",
                     protocol="WireGuard", severity="high", hndl=85))
    peer_starts = [i for i, l in enumerate(lines, 1) if l.strip() == "[Peer]"]
    for ps in peer_starts:
        block_end = next((j for j in range(ps + 1, len(lines) + 1) if lines[j - 1].strip().startswith("[")), len(lines) + 1)
        block = lines[ps:block_end - 1]
        if not any(re.match(r"\s*PresharedKey\s*=", l) for l in block):
            pk = next((ps + 1 + k for k, l in enumerate(block) if re.match(r"\s*PublicKey\s*=", l)), ps)
            out.append(_cand(path, lines, ps, "wireguard", "peer.nopsk", "Curve25519", "key_exchange", "Peer without a pre-shared key",
                             "This peer has no PresharedKey, so its tunnel has no post-quantum protection.",
                             "Generate one with 'wg genpsk' and add PresharedKey to both ends.", protocol="WireGuard", severity="high", hndl=85,
                             patch=make_patch(path, lines, {pk: [lines[pk - 1], "PresharedKey = <output of: wg genpsk>"]})))
    return out


IKE_WEAK = {"3des": "3DES", "des": "DES", "md5": "MD5", "sha1": "SHA-1", "modp768": "DH", "modp1024": "DH", "modp1536": "DH"}


def scan_ipsec(path, text, lines):
    out = []
    for i, line in enumerate(lines, 1):
        s = line.split("#", 1)[0].strip()
        m = re.match(r"(ike|esp|ah|proposals)\s*=\s*(\S+)", s)
        if m:
            key, val = m.group(1), m.group(2).rstrip("!")
            toks = re.split(r"[-,]", val.lower())
            weak = sorted({IKE_WEAK[t] for t in toks if t in IKE_WEAK})
            has_pq = any("mlkem" in t or "kyber" in t for t in toks)
            dh_bits = next((int(t[4:]) for t in toks if t.startswith("modp") and t[4:].isdigit()), None)
            if not has_pq and key in ("ike", "proposals"):
                out.append(_cand(path, lines, i, "ipsec", f"{key}.classical", "IKE classical key exchange", "key_exchange",
                                 "IKE without a post-quantum key exchange", "The IKE proposal uses classical Diffie-Hellman only. "
                                 + (f"Weak elements: {', '.join(weak)}." if weak else ""),
                                 "Move to IKEv2 and add an ML-KEM additional key exchange (RFC 9370), for example "
                                 "ike=aes256gcm16-prfsha384-ecp384-ke1_mlkem768! on strongSwan 6.",
                                 protocol="IPsec", key_size=dh_bits, severity="critical" if weak else "high", hndl=90 if weak else 85,
                                 patch=sub_patch(path, lines, i, r"(ike\s*=\s*)\S+", r"\1aes256gcm16-prfsha384-ecp384-ke1_mlkem768!")))
            elif weak:
                out.append(_cand(path, lines, i, "ipsec", f"{key}.weak", weak[0], "encryption", f"Weak {key.upper()} proposal",
                                 f"The {key} proposal includes {', '.join(weak)}.", "Use esp=aes256gcm16-ecp384-ke1_mlkem768!",
                                 protocol="IPsec", severity="high",
                                 patch=sub_patch(path, lines, i, r"(esp\s*=\s*)\S+", r"\1aes256gcm16-ecp384-ke1_mlkem768!")))
        m = re.match(r"keyexchange\s*=\s*ikev1", s)
        if m:
            out.append(_cand(path, lines, i, "ipsec", "ikev1", "IKE classical key exchange", "key_exchange", "IKEv1 in use",
                             "IKEv1 is deprecated (RFC 9395) and cannot carry post-quantum key exchanges.", "Use keyexchange=ikev2.",
                             protocol="IPsec", severity="high", patch=sub_patch(path, lines, i, r"ikev1", "ikev2")))
        m = re.match(r"authby\s*=\s*(rsasig|pubkey|ecdsasig)", s)
        if m:
            out.append(_cand(path, lines, i, "ipsec", "auth", "RSA" if "rsa" in m.group(1) else "ECDSA", "signature",
                             "Classical peer authentication", "Peers authenticate with classical signatures.",
                             "Plan ML-DSA certificates once your IPsec stack supports them.", protocol="IPsec", severity="medium"))
    return out


def _yaml_tls(path, lines, fmt):
    out = []
    for i, line in enumerate(lines, 1):
        m = re.search(r"ssl-protocols:\s*['\"]?([^'\"\n]+)", line)
        if m:
            old = _tls_versions(m.group(1).split())
            if old:
                out.append(_cand(path, lines, i, fmt, "ingress.tls.version", old[0], "key_exchange", "Legacy TLS versions on ingress",
                                 f"The ingress allows {', '.join(old)}.", "Set the annotation to \"TLSv1.2 TLSv1.3\".", protocol="TLS",
                                 severity="high", hndl=70, patch=sub_patch(path, lines, i, r"(ssl-protocols:\s*)['\"][^'\"]*['\"]", r'\1"TLSv1.2 TLSv1.3"')))
        m = re.search(r"ssl-ciphers:\s*['\"]?([^'\"\n]+)", line)
        if m and _weak_ciphers(m.group(1)):
            out.append(_cand(path, lines, i, fmt, "ingress.tls.ciphers", "Weak TLS cipher suites", "encryption", "Weak cipher suites on ingress",
                             f"Weak suites: {', '.join(_weak_ciphers(m.group(1)))}.", "Use AEAD suites only.", protocol="TLS", severity="high",
                             patch=sub_patch(path, lines, i, r"(ssl-ciphers:\s*)['\"][^'\"]*['\"]", r'\1"ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305"')))
        m = re.search(r"ssl-ecdh-curve:\s*['\"]?([^'\"\n]+)", line)
        if m and not any(g in m.group(1) for g in PQ_TLS_GROUPS):
            out.append(_cand(path, lines, i, fmt, "ingress.tls.groups", "TLS classical key exchange", "key_exchange",
                             "Ingress without hybrid post-quantum group", HNDL_TLS, "Set ssl-ecdh-curve to X25519MLKEM768:X25519.", protocol="TLS"))
    return out


def scan_kubernetes(path, text, lines):
    out = _yaml_tls(path, lines, "kubernetes")
    for i, line in enumerate(lines, 1):
        m = re.match(r"\s*algorithm:\s*(RSA|ECDSA|Ed25519)\b", line)
        if m:
            size = None
            for j in range(i, min(i + 4, len(lines))):
                sm = re.match(r"\s*size:\s*(\d+)", lines[j])
                if sm:
                    size = int(sm.group(1))
            alg = m.group(1)
            out.append(_cand(path, lines, i, "kubernetes", "certmanager.key", alg, "signature", f"cert-manager {alg} certificate key",
                             f"cert-manager issues {alg}{f'-{size}' if size else ''} keys for this certificate. TLS certificates authenticate the server "
                             "and are quantum-vulnerable, but are short-lived and rotate automatically.",
                             "Keep automatic rotation; switch to ML-DSA once your CA and clients support it.", key_size=size, library="cert-manager",
                             severity="low" if (size or 2048) >= 2048 else "critical", protocol="TLS"))
    if re.search(r"kind:\s*Ingress", text) and not any("ssl-ecdh-curve" in l for l in lines):
        ln = next((i for i, l in enumerate(lines, 1) if re.match(r"\s*tls:", l)), None)
        if ln:
            out.append(_cand(path, lines, ln, "kubernetes", "ingress.tls.groups.default", "TLS classical key exchange", "key_exchange",
                             "Ingress key exchange left at defaults", HNDL_TLS + " The ingress controller's defaults decide the groups.",
                             "Set ssl-ecdh-curve: \"X25519MLKEM768:X25519\" in the controller ConfigMap (ingress-nginx with OpenSSL 3.5+).",
                             protocol="TLS", confidence=0.65))
    return out


def scan_terraform(path, text, lines):
    out = []
    for i, line in enumerate(lines, 1):
        s = line.split("#", 1)[0]
        m = re.search(r'algorithm\s*=\s*"(RSA|ECDSA|ED25519)"', s)
        if m:
            size = None
            for j in range(i, min(i + 4, len(lines))):
                bm = re.search(r"rsa_bits\s*=\s*(\d+)", lines[j])
                if bm:
                    size = int(bm.group(1))
            alg = {"RSA": "RSA", "ECDSA": "ECDSA", "ED25519": "Ed25519"}[m.group(1)]
            out.append(_cand(path, lines, i, "terraform", "tls_private_key", alg, "signature", f"Terraform-generated {alg} key",
                             f"A {alg}{f'-{size}' if size else ''} key is generated in Terraform state. It is quantum-vulnerable and the private key is stored in state.",
                             "Generate keys in a KMS or HSM instead of Terraform state, and plan ML-DSA keys.", key_size=size, library="hashicorp/tls"))
        m = re.search(r'customer_master_key_spec\s*=\s*"(RSA_\d+|ECC_\w+)"', s)
        if m:
            spec = m.group(1)
            bits = int(spec.split("_")[1]) if spec.startswith("RSA") else None
            usage = "signature" if re.search(r"SIGN_VERIFY", text) else "encryption"
            out.append(_cand(path, lines, i, "terraform", "kms.keyspec", "RSA" if bits else "ECDSA", usage, "Classical KMS key spec",
                             f"AWS KMS key uses {spec}.", "AWS KMS supports ML-DSA key specs (ML_DSA_65) for signing; plan the move for long-lived signing keys.",
                             key_size=bits, library="AWS KMS"))
        m = re.search(r'ssl_policy\s*=\s*"([^"]+)"', s)
        if m and "PQ" not in m.group(1):
            pol = m.group(1)
            old = re.search(r"2015|2016|TLS-1-0|TLS-1-1|TLS-1-0-2015", pol)
            out.append(_cand(path, lines, i, "terraform", "elb.policy", "TLS 1.0" if old else "TLS classical key exchange", "key_exchange",
                             "Load balancer TLS policy without post-quantum key exchange",
                             f"{pol} " + ("allows TLS 1.0 and 1.1 and " if old else "") + "offers only classical key exchange. " + HNDL_TLS,
                             "Switch to a TLS 1.3 policy now (for example ELBSecurityPolicy-TLS13-1-2-2021-06) and to AWS's PQ hybrid policy once you have confirmed its name for your region.",
                             protocol="TLS", library="AWS ELB", severity="high", hndl=80,
                             patch=sub_patch(path, lines, i, r'ssl_policy\s*=\s*"[^"]+"', 'ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"')))
    return out


def scan_ansible(path, text, lines):
    out = []
    for i, line in enumerate(lines, 1):
        m = re.match(r"\s*type:\s*(RSA|ECC|DSA|Ed25519)\b", line)
        if m and re.search(r"openssl_privatekey|openssh_keypair", "\n".join(lines[max(0, i - 4): i])):
            size = None
            for j in range(i, min(i + 3, len(lines))):
                sm = re.match(r"\s*size:\s*(\d+)", lines[j])
                if sm:
                    size, size_ln = int(sm.group(1)), j + 1
            alg = {"RSA": "RSA", "ECC": "ECDSA", "DSA": "DSA", "Ed25519": "Ed25519"}[m.group(1)]
            patch = sub_patch(path, lines, size_ln, r"size:\s*(1024|2048)", "size: 3072") if size and size < 3072 else None
            out.append(_cand(path, lines, i, "ansible", "privatekey", alg, "signature", f"Ansible-generated {alg} key",
                             f"Ansible generates {alg}{f'-{size}' if size else ''} keys.", "Use 3072-bit keys now and plan ML-DSA.",
                             key_size=size, library="community.crypto", patch=patch))
        m = re.match(r"\s*digest:\s*(sha1|md5)\b", line, re.I)
        if m:
            out.append(_cand(path, lines, i, "ansible", "csr.digest", "RSA-SHA1" if m.group(1).lower() == "sha1" else "MD5", "signature",
                             "CSR signed with a weak digest", f"The CSR uses {m.group(1)}.", "Use digest: sha256.", library="community.crypto",
                             severity="high", patch=sub_patch(path, lines, i, r"digest:\s*\w+", "digest: sha256")))
    return out


SCANNERS = {
    "nginx": scan_nginx, "apache": scan_apache, "haproxy": scan_haproxy, "openssh": scan_openssh, "openvpn": scan_openvpn,
    "wireguard": scan_wireguard, "ipsec": scan_ipsec, "kubernetes": scan_kubernetes, "terraform": scan_terraform,
    "ansible": scan_ansible,
}


def scan_config(path: str, text: str, fmt: str | None = None) -> list[Candidate]:
    fmt = fmt or detect(path, text)
    if not fmt:
        return []
    return SCANNERS[fmt](path, text, text.splitlines())
