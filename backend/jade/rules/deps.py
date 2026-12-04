"""Dependency manifests and lockfiles: which cryptographic libraries a project pulls in, at which versions, and whether
that version is known to provide ML-KEM or ML-DSA.

Support claims are deliberately narrow. A library is marked as providing post-quantum algorithms only when a published
release note says so for that version (sources in PQ_SOURCES, checked 4 December 2026). Everything else is reported as
"no published support recorded" or "check the vendor's notes", never as unsupported.
"""
from __future__ import annotations

import json
import re
from pathlib import PurePosixPath

from .base import Candidate

PQ_SOURCES = {
    "openssl": ("OpenSSL 3.5.0 (8 April 2025) added ML-KEM, ML-DSA and SLH-DSA and offers X25519MLKEM768 in TLS by default.",
                "https://openssl-library.org/news/openssl-3.5-notes/"),
    "go": ("Go 1.24 (February 2025) added crypto/mlkem (ML-KEM-768 and ML-KEM-1024) and enables X25519MLKEM768 in crypto/tls by "
           "default. It does not add ML-DSA.", "https://go.dev/doc/go1.24"),
    "bc-java": ("Bouncy Castle Java 1.79 (30 October 2024) added ML-KEM, ML-DSA and SLH-DSA to the provider and lightweight API.",
                "https://www.bouncycastle.org/resources/latest-nist-pqc-standards-and-more-bouncy-castle-java-1-79"),
    "liboqs": ("liboqs implements final FIPS 203 ML-KEM from 0.11.0 and final FIPS 204 ML-DSA from 0.12.0 (December 2024). "
               "OQS positions it for prototyping and testing.", "https://github.com/open-quantum-safe/liboqs/releases/tag/0.12.0"),
}

# key -> (display, notes, support source id or None, minimum version with ML-KEM/ML-DSA, outdated_below, pq algorithms)
KNOWN = {
    "cryptography": ("pyca/cryptography", "Python cryptography", None, None, "42.0.0", ""),
    "pycryptodome": ("PyCryptodome", "Python PyCryptodome", None, None, "3.19.0", ""),
    "pycryptodomex": ("PyCryptodome", "Python PyCryptodome", None, None, "3.19.0", ""),
    "pycrypto": ("PyCrypto", "Unmaintained since 2013", None, None, "99", ""),
    "pyopenssl": ("pyOpenSSL", "Python OpenSSL binding; support depends on the OpenSSL it links", None, None, None, ""),
    "pyjwt": ("PyJWT", "JWT signing (RS/ES algorithms)", None, None, "2.4.0", ""),
    "python-jose": ("python-jose", "JOSE/JWT", None, None, None, ""),
    "paramiko": ("Paramiko", "SSH for Python", None, None, None, ""),
    "liboqs-python": ("liboqs-python", "Post-quantum (Open Quantum Safe) wrapper", "liboqs", "0.12.0", None, "ML-KEM, ML-DSA"),
    "liboqs": ("liboqs", "Post-quantum (Open Quantum Safe)", "liboqs", "0.12.0", None, "ML-KEM, ML-DSA"),
    "jsonwebtoken": ("jsonwebtoken", "JWT signing (RS/ES algorithms)", None, None, "9.0.0", ""),
    "node-forge": ("node-forge", "Pure-JS RSA and TLS", None, None, "1.3.0", ""),
    "jose": ("jose", "JOSE/JWT", None, None, None, ""),
    "jws": ("jws", "JSON Web Signatures", None, None, None, ""),
    "crypto-js": ("crypto-js", "Discontinued JavaScript crypto library", None, None, "4.2.0", ""),
    "elliptic": ("elliptic", "JavaScript elliptic curves", None, None, "6.6.1", ""),
    "bcprov-jdk15on": ("Bouncy Castle Java", "Java provider (jdk15on line ended at 1.70; move to jdk18on)", "bc-java", "1.79", "1.78", "ML-KEM, ML-DSA"),
    "bcprov-jdk18on": ("Bouncy Castle Java", "Java provider", "bc-java", "1.79", "1.78", "ML-KEM, ML-DSA"),
    "bcprov-jdk15to18": ("Bouncy Castle Java", "Java provider", "bc-java", "1.79", "1.78", "ML-KEM, ML-DSA"),
    "bcpkix-jdk18on": ("Bouncy Castle Java PKIX", "Certificates and CMS", "bc-java", "1.79", "1.78", "ML-KEM, ML-DSA"),
    "bcpkix-jdk15on": ("Bouncy Castle Java PKIX", "Certificates and CMS (jdk15on line ended at 1.70; move to jdk18on)", "bc-java", "1.79", "1.78", "ML-KEM, ML-DSA"),
    "bcpkix-jdk15to18": ("Bouncy Castle Java PKIX", "Certificates and CMS", "bc-java", "1.79", "1.78", "ML-KEM, ML-DSA"),
    "bctls-jdk18on": ("Bouncy Castle Java TLS", "JSSE provider", "bc-java", "1.79", "1.78", "ML-KEM, ML-DSA"),
    "bctls-jdk15on": ("Bouncy Castle Java TLS", "JSSE provider (jdk15on line ended at 1.70; move to jdk18on)", "bc-java", "1.79", "1.78", "ML-KEM, ML-DSA"),
    "xmlsec": ("Apache Santuario xmlsec", "XML Signature and XML Encryption (RSA and ECDSA signatures)", None, None, None, ""),
    "jose4j": ("jose4j", "Java JOSE/JWT", None, None, None, ""),
    "tink": ("Google Tink", "Multi-language crypto library", "check", None, None, ""),
    "conscrypt-openjdk-uber": ("Conscrypt", "BoringSSL-based Java provider", "check", None, None, ""),
    "jjwt": ("JJWT", "Java JWT", None, None, None, ""),
    "nimbus-jose-jwt": ("Nimbus JOSE+JWT", "Java JOSE/JWT", None, None, None, ""),
    "golang.org/x/crypto": ("golang.org/x/crypto", "Go extended crypto", None, None, "0.31.0", ""),
    "github.com/golang-jwt/jwt": ("golang-jwt", "Go JWT", None, None, None, ""),
    "github.com/golang-jwt/jwt/v5": ("golang-jwt", "Go JWT", None, None, None, ""),
    "github.com/open-quantum-safe/liboqs-go": ("liboqs-go", "Post-quantum (Open Quantum Safe) wrapper", "liboqs", "0.12.0", None, "ML-KEM, ML-DSA"),
    "go": ("Go toolchain", "Go standard library crypto", "go", "1.24", None, "ML-KEM"),
    "openssl": ("OpenSSL", "C library and TLS stack", "openssl", "3.5.0", "3.0.0", "ML-KEM, ML-DSA"),
    "boringssl": ("BoringSSL", "Google's OpenSSL fork", "check", None, None, ""),
    "aws-lc": ("AWS-LC", "AWS libcrypto", "check", None, None, ""),
    "aws-lc-rs": ("aws-lc-rs", "Rust binding to AWS-LC", "check", None, None, ""),
    "aws-lc-sys": ("aws-lc-rs", "Rust binding to AWS-LC", "check", None, None, ""),
    "boring": ("boring (Rust)", "Rust binding to BoringSSL", "check", None, None, ""),
    "ring": ("ring", "Rust crypto", None, None, None, ""),
    "rustls": ("rustls", "Rust TLS; post-quantum key exchange depends on the crypto provider", "check", None, None, ""),
    "rsa": ("rsa (Rust)", "Pure-Rust RSA", None, None, None, ""),
    "openssl-rs": ("openssl (Rust)", "Rust binding; support depends on the OpenSSL it links", None, None, None, ""),
    "mbedtls": ("Mbed TLS", "Embedded TLS", None, None, None, ""),
    "wolfssl": ("wolfSSL", "Embedded TLS", "check", None, None, ""),
    "BouncyCastle.Cryptography": ("Bouncy Castle .NET", ".NET provider", "check", None, None, ""),
    "Portable.BouncyCastle": ("Bouncy Castle .NET (old package)", ".NET provider, superseded by BouncyCastle.Cryptography", None, None, "99", ""),
    "System.Security.Cryptography.Pkcs": (".NET PKCS", ".NET", None, None, None, ""),
    "System.IdentityModel.Tokens.Jwt": (".NET JWT", "JWT signing", None, None, None, ""),
}
RUST_ALIASES = {"openssl-sys": "openssl-rs", "openssl": "openssl-rs"}


def _vtuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3]) or (0,)


def _clean_version(v: str | None) -> str | None:
    if not v:
        return None
    m = re.search(r"\d+(?:\.\d+){0,3}", str(v))
    return m.group(0) if m else None


def pq_support(name: str, version: str | None) -> dict:
    """What is known about post-quantum support for this library at this version."""
    display, _notes, src, pq_from, _old, algs = KNOWN[name]
    if src == "check":
        return {"status": "check", "label": "Check vendor notes",
                "note": f"Recent {display} releases may include ML-KEM; Jade cannot confirm support from the version alone, so check the vendor's release notes."}
    if not src:
        return {"status": "none", "label": "No PQ support recorded",
                "note": f"Jade has no published record of ML-KEM or ML-DSA in {display}. Plan a library that provides them, or a provider that adds them."}
    text, url = PQ_SOURCES[src]
    base = {"min_version": pq_from, "algorithms": algs, "source": url, "evidence": text}
    if not version:
        return {**base, "status": "unknown", "label": f"Unpinned; {algs} from {pq_from}",
                "note": f"The version is not pinned, so Jade cannot tell whether it provides {algs}. {algs} arrived in {pq_from}."}
    if _vtuple(version) >= _vtuple(pq_from):
        return {**base, "status": "supported", "label": f"{algs} available",
                "note": f"{display} {version} is at or above {pq_from}, which provides {algs}. Using them still needs code or configuration changes."}
    return {**base, "status": "upgrade", "label": f"Upgrade to {pq_from}+ for {algs}",
            "note": f"{display} {version} predates {pq_from}, the first release with {algs}."}


def _cand(path, line, name, version, lines) -> Candidate | None:
    if name not in KNOWN:
        low = name.lower()
        name = next((k for k in KNOWN if k.lower() == low), None)
        if not name:
            return None
    version = _clean_version(version)
    display, notes, _src, pq_from, outdated_below, _algs = KNOWN[name]
    pq = pq_support(name, version)
    supported = pq["status"] == "supported"
    outdated = bool(outdated_below and version and _vtuple(version) < _vtuple(outdated_below))
    if supported:
        sev, alg = "info", "ML-KEM-768"
        msg = f"{display} {version} provides post-quantum algorithms ({pq.get('algorithms')}). {pq['note']}"
    else:
        sev = "medium" if outdated else "low"
        alg = "Classical PKI library"
        msg = (f"{display} {version or '(unpinned)'} is a cryptographic dependency ({notes}). "
               + ("This version is old and has published security fixes since. " if outdated else "")
               + pq["note"] + " The code findings show where it is used.")
    if supported:
        fix = "No change needed for availability; adopt ML-KEM (and ML-DSA where offered) in the code paths Jade lists."
    elif pq_from:
        fix = f"Upgrade {display} to {pq_from} or later and pin it, then adopt {pq.get('algorithms')} where Jade flags classical key exchange or signatures."
    else:
        fix = f"Upgrade {display} to a current release and pin it. Plan a post-quantum capable library or provider for key exchange and signatures."
    return Candidate(
        rule_id=f"dep.{name}", file=path, line_start=line, line_end=line, language="dependency", category="dependency",
        algorithm=alg, usage="other", title=f"Dependency: {display} {version or ''}".strip(), message=msg,
        suggested_fix=fix, library=display, quantum_vulnerable=not supported, severity=sev, hndl_risk=0,
        confidence=0.95, snippet=lines[line - 1].strip()[:240] if 0 < line <= len(lines) else name,
        extra={"package": name, "version": version, "manifest": PurePosixPath(path).name, "pq": pq},
    )


def _line_of(lines, needle) -> int:
    return next((i for i, l in enumerate(lines, 1) if needle in l), 1)


def _add(out, c):
    if c and not any(o.rule_id == c.rule_id and o.line_start == c.line_start for o in out):
        out.append(c)


def scan_manifest(path: str, text: str) -> list[Candidate]:
    name = PurePosixPath(path).name
    low = name.lower()
    lines = text.splitlines()
    out: list[Candidate] = []
    if low.startswith("requirements") and low.endswith(".txt") or low in ("constraints.txt",):
        for i, l in enumerate(lines, 1):
            m = re.match(r"\s*([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(?:[=~<>!]=?\s*([\w.]+))?", l)
            if m and not l.strip().startswith(("#", "-")):
                _add(out, _cand(path, i, m.group(1).lower(), m.group(2), lines))
    elif low == "pyproject.toml":
        for i, l in enumerate(lines, 1):
            for m in re.finditer(r'"([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*(?:[=~<>!^]=?\s*([\w.]+))?[^"]*"', l):
                _add(out, _cand(path, i, m.group(1).lower(), m.group(2), lines))
            m = re.match(r'\s*([A-Za-z0-9_.\-]+)\s*=\s*(?:"[\^~>=<]*\s*([\w.]+)"|\{[^}]*version\s*=\s*"[\^~>=<]*\s*([\w.]+)")', l)
            if m:
                _add(out, _cand(path, i, m.group(1).lower(), m.group(2) or m.group(3), lines))
    elif low == "package.json":
        try:
            data = json.loads(text)
        except ValueError:
            return out
        for sect in ("dependencies", "devDependencies", "optionalDependencies"):
            for pkg, ver in (data.get(sect) or {}).items():
                _add(out, _cand(path, _line_of(lines, f'"{pkg}"'), pkg, str(ver).lstrip("^~>=") or None, lines))
    elif low == "package-lock.json":
        try:
            data = json.loads(text)
        except ValueError:
            return out
        seen = set()
        for key, meta in (data.get("packages") or {}).items():
            pkg = key.rsplit("node_modules/", 1)[-1] if "node_modules/" in key else None
            if pkg and pkg in KNOWN and pkg not in seen and isinstance(meta, dict):
                seen.add(pkg)
                _add(out, _cand(path, _line_of(lines, f'"node_modules/{pkg}"'), pkg, meta.get("version"), lines))
        for pkg, meta in (data.get("dependencies") or {}).items():
            if pkg in KNOWN and pkg not in seen and isinstance(meta, dict):
                seen.add(pkg)
                _add(out, _cand(path, _line_of(lines, f'"{pkg}"'), pkg, meta.get("version"), lines))
    elif low == "pom.xml":
        props = dict(re.findall(r"<([\w.\-]+)>([^<${}]+)</\1>", text))
        for m in re.finditer(r"<artifactId>([^<]+)</artifactId>\s*(?:<version>([^<]+)</version>)?", text):
            ver = (m.group(2) or "").strip() or None
            if ver and ver.startswith("${"):
                ver = props.get(ver[2:-1])
            _add(out, _cand(path, text[: m.start()].count("\n") + 1, m.group(1).strip(), ver, lines))
    elif low in ("build.gradle", "build.gradle.kts"):
        for i, l in enumerate(lines, 1):
            for m in re.finditer(r"""['"]([\w.\-]+):([\w.\-]+):([\w.\-]+)['"]""", l):
                _add(out, _cand(path, i, m.group(2), m.group(3), lines))
    elif low == "go.mod":
        for i, l in enumerate(lines, 1):
            m = re.match(r"\s*go\s+(\d+\.\d+(?:\.\d+)?)\s*$", l) or re.match(r"\s*toolchain\s+go(\d+\.\d+(?:\.\d+)?)", l)
            if m:
                _add(out, _cand(path, i, "go", m.group(1), lines))
                continue
            m = re.match(r"\s*(?:require\s+)?([\w./\-]+)\s+v([\w.\-]+)", l)
            if m:
                _add(out, _cand(path, i, m.group(1), m.group(2), lines))
    elif low.endswith(".csproj"):
        for m in re.finditer(r'PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"', text):
            _add(out, _cand(path, text[: m.start()].count("\n") + 1, m.group(1), m.group(2), lines))
    elif low == "cargo.toml":
        for i, l in enumerate(lines, 1):
            m = re.match(r'\s*([A-Za-z0-9_\-]+)\s*=\s*(?:"[\^~>=<]*\s*([\w.]+)"|\{[^}]*version\s*=\s*"[\^~>=<]*\s*([\w.]+)")', l)
            if m:
                _add(out, _cand(path, i, RUST_ALIASES.get(m.group(1), m.group(1)), m.group(2) or m.group(3), lines))
    elif low == "cargo.lock":
        for m in re.finditer(r'name = "([^"]+)"\nversion = "([^"]+)"', text):
            _add(out, _cand(path, text[: m.start()].count("\n") + 1, RUST_ALIASES.get(m.group(1), m.group(1)), m.group(2), lines))
    elif low in ("conanfile.txt", "conanfile.py"):
        for i, l in enumerate(lines, 1):
            for m in re.finditer(r"\b(openssl|liboqs|mbedtls|wolfssl|boringssl|aws-lc)/(\d[\w.]*)", l, re.I):
                _add(out, _cand(path, i, m.group(1).lower(), m.group(2), lines))
    elif low == "vcpkg.json":
        try:
            data = json.loads(text)
        except ValueError:
            return out
        over = {o.get("name"): o.get("version") for o in data.get("overrides") or [] if isinstance(o, dict)}
        for dep in data.get("dependencies") or []:
            n = dep if isinstance(dep, str) else (dep.get("name") if isinstance(dep, dict) else None)
            ver = over.get(n) or (dep.get("version>=") if isinstance(dep, dict) else None)
            if n:
                _add(out, _cand(path, _line_of(lines, f'"{n}"'), n.lower(), ver, lines))
    elif low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
        for i, l in enumerate(lines, 1):
            m = re.search(r"\bopenssl(?:3)?[=-](\d+\.\d+(?:\.\d+)?)", l, re.I) or re.search(r"openssl-(\d+\.\d+\.\d+)\.tar", l, re.I)
            if m:
                _add(out, _cand(path, i, "openssl", m.group(1), lines))
            m = re.match(r"\s*FROM\s+(?:[\w./-]+/)?golang:(\d+\.\d+(?:\.\d+)?)", l, re.I)
            if m:
                _add(out, _cand(path, i, "go", m.group(1), lines))
    return out


MANIFESTS = re.compile(
    r"(^requirements[\w.-]*\.txt$)|(^constraints\.txt$)|(^pyproject\.toml$)|(^package\.json$)|(^package-lock\.json$)|(^pom\.xml$)"
    r"|(^build\.gradle(\.kts)?$)|(^go\.mod$)|(\.csproj$)|(^cargo\.(toml|lock)$)|(^conanfile\.(txt|py)$)|(^vcpkg\.json$)", re.I)
DOCKERFILE = re.compile(r"(^dockerfile$)|(^dockerfile\.)|(\.dockerfile$)", re.I)


def is_manifest(path: str) -> bool:
    return bool(MANIFESTS.search(PurePosixPath(path).name))


def is_dockerfile(path: str) -> bool:
    return bool(DOCKERFILE.search(PurePosixPath(path).name))
