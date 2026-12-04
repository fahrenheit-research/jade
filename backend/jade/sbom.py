"""SBOM and CBOM import.

Accepts CycloneDX (JSON or XML, any 1.x version) and SPDX (2.x JSON or tag-value). Components are mapped to the
cryptographic-library readiness data in rules/deps.py; CycloneDX cryptographic assets (a CBOM, including one written by
jade-cli) become algorithm, certificate, protocol and key-material findings. No source code is involved: findings point
at the SBOM itself (a synthetic evidence listing) or, for a CBOM with evidence occurrences, at the file and line the CBOM
names.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import PurePosixPath
from urllib.parse import unquote

from .rules import catalogue, deps
from .rules.base import Candidate, baseline

MAX_BYTES = 4 * 1024 * 1024
MAX_COMPONENTS = 50000
MAX_OCCURRENCES_PER_ASSET = 200
MAX_CANDIDATES = 15000


class ImportError_(Exception):
    def __init__(self, msg: str, status: int = 400):
        super().__init__(msg)
        self.status = status


# ------------------------------------------------------------------ parsing

def detect(text: str) -> str:
    t = text.lstrip("\ufeff \t\r\n")
    if t.startswith("{"):
        try:
            d = json.loads(t)
        except ValueError:
            raise ImportError_("The file looks like JSON but could not be parsed.")
        if isinstance(d, dict) and d.get("bomFormat") == "CycloneDX":
            return "cyclonedx-json"
        if isinstance(d, dict) and str(d.get("spdxVersion", "")).startswith("SPDX-"):
            return "spdx-json"
        raise ImportError_("The JSON file is neither a CycloneDX BOM (bomFormat) nor an SPDX document (spdxVersion).")
    if t.startswith("<"):
        if re.search(r"<!(DOCTYPE|ENTITY)", t[:4000], re.I):
            raise ImportError_("XML with a DOCTYPE or entity declarations is not accepted.")
        if "cyclonedx.org/schema/bom" in t[:2000]:
            return "cyclonedx-xml"
        raise ImportError_("The XML file is not a CycloneDX BOM.")
    if re.search(r"^SPDXVersion:\s*SPDX-", t, re.M):
        return "spdx-tv"
    raise ImportError_("Jade could not recognise the file. Upload CycloneDX (JSON or XML) or SPDX (JSON or tag-value).")


def _props(obj) -> dict:
    out = {}
    for p in obj.get("properties") or []:
        if isinstance(p, dict) and "name" in p:
            out.setdefault(p["name"], p.get("value"))
    return out


def _cdx_components(items, out, depth=0):
    for c in items or []:
        if not isinstance(c, dict) or len(out) >= MAX_COMPONENTS:
            continue
        out.append({"name": str(c.get("name") or ""), "version": c.get("version"), "group": c.get("group"), "purl": c.get("purl"),
                    "type": c.get("type"), "bom_ref": c.get("bom-ref"), "crypto": c.get("cryptoProperties"),
                    "props": _props(c), "occurrences": ((c.get("evidence") or {}).get("occurrences") or [])})
        if depth < 8:
            _cdx_components(c.get("components"), out, depth + 1)


def parse_cyclonedx_json(text: str) -> dict:
    d = json.loads(text)
    comps: list[dict] = []
    _cdx_components(d.get("components"), comps)
    meta = d.get("metadata") or {}
    root = meta.get("component") or {}
    return {"format": "CycloneDX " + str(d.get("specVersion", "")), "name": root.get("name"), "components": comps,
            "properties": _props(meta)}


def _strip(tag: str) -> str:
    return tag.split("}", 1)[-1]


def _xml_props(el) -> dict:
    out = {}
    for child in el:
        if _strip(child.tag) == "properties":
            for p in child:
                if _strip(p.tag) == "property":
                    out.setdefault(p.get("name"), (p.text or "").strip())
    return out


def _xml_crypto(el) -> dict | None:
    """Convert a CycloneDX XML cryptoProperties element into the JSON shape (enough of it for the mapper)."""
    def conv(e):
        kids = list(e)
        if not kids:
            return (e.text or "").strip()
        d: dict = {}
        for k in kids:
            key = _strip(k.tag)
            v = conv(k)
            if key in d:
                d[key] = d[key] if isinstance(d[key], list) else [d[key]]
                d[key].append(v)
            else:
                d[key] = v
        return d
    for child in el:
        if _strip(child.tag) == "cryptoProperties":
            return conv(child)
    return None


def parse_cyclonedx_xml(text: str) -> dict:
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise ImportError_(f"The CycloneDX XML could not be parsed ({str(e)[:80]}).")
    comps = []
    for el in root.iter():
        if _strip(el.tag) != "component" or len(comps) >= MAX_COMPONENTS:
            continue
        f = {_strip(k.tag): (k.text or "").strip() for k in el if not list(k)}
        occ = []
        for ev in el:
            if _strip(ev.tag) == "evidence":
                for o in ev.iter():
                    if _strip(o.tag) == "occurrence":
                        occ.append({_strip(k.tag): (k.text or "").strip() for k in o})
        comps.append({"name": f.get("name", ""), "version": f.get("version"), "group": f.get("group"), "purl": f.get("purl"),
                      "type": el.get("type"), "bom_ref": el.get("bom-ref"), "crypto": _xml_crypto(el), "props": _xml_props(el),
                      "occurrences": occ})
    return {"format": "CycloneDX " + (root.get("version") and "XML" or "XML"), "name": None, "components": comps, "properties": {}}


def _purl_from_refs(refs) -> str | None:
    for r in refs or []:
        if isinstance(r, dict) and r.get("referenceType") == "purl":
            return r.get("referenceLocator")
    return None


def parse_spdx_json(text: str) -> dict:
    d = json.loads(text)
    comps = []
    for p in (d.get("packages") or [])[:MAX_COMPONENTS]:
        if isinstance(p, dict):
            comps.append({"name": str(p.get("name") or ""), "version": p.get("versionInfo"), "group": None,
                          "purl": _purl_from_refs(p.get("externalRefs")), "type": "library", "bom_ref": p.get("SPDXID"),
                          "crypto": None, "props": {}, "occurrences": []})
    return {"format": str(d.get("spdxVersion")) + " JSON", "name": d.get("name"), "components": comps, "properties": {}}


def parse_spdx_tv(text: str) -> dict:
    comps, cur, name = [], None, None
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip(), v.strip()
        if k == "DocumentName":
            name = v
        elif k == "PackageName":
            cur = {"name": v, "version": None, "group": None, "purl": None, "type": "library", "bom_ref": None, "crypto": None,
                   "props": {}, "occurrences": []}
            comps.append(cur)
        elif cur is not None and k == "PackageVersion":
            cur["version"] = v
        elif cur is not None and k == "SPDXID":
            cur["bom_ref"] = v
        elif cur is not None and k == "ExternalRef":
            parts = v.split()
            if len(parts) >= 3 and parts[1] == "purl":
                cur["purl"] = parts[2]
        if len(comps) >= MAX_COMPONENTS:
            break
    return {"format": "SPDX tag-value", "name": name, "components": comps, "properties": {}}


def parse(text: str) -> dict:
    if len(text.encode("utf-8", "ignore")) > MAX_BYTES:
        raise ImportError_(f"The file is larger than {MAX_BYTES // (1024 * 1024)} MB.", 413)
    kind = detect(text)
    doc = {"cyclonedx-json": parse_cyclonedx_json, "cyclonedx-xml": parse_cyclonedx_xml, "spdx-json": parse_spdx_json,
           "spdx-tv": parse_spdx_tv}[kind](text)
    doc["detected"] = kind
    doc["is_cbom"] = any(c.get("crypto") or c.get("type") == "cryptographic-asset" for c in doc["components"])
    doc["jade_cbom"] = any(n == "Jade" for n in [doc.get("properties", {}).get("jade:tool")]) or "jade:scan_id" in doc.get("properties", {})
    return doc


# ------------------------------------------------------------------ mapping components to the library readiness data

SYSTEM_OPENSSL = re.compile(r"^(openssl|openssl-libs|libssl\d*(\.\d+)*|libssl-dev|libcrypto\d*|openssl3)$", re.I)


def parse_purl(purl: str | None) -> dict:
    if not purl or not purl.startswith("pkg:"):
        return {}
    body = purl[4:].split("#", 1)[0].split("?", 1)[0]
    version = None
    if "@" in body:
        body, version = body.rsplit("@", 1)
    parts = [unquote(p) for p in body.split("/")]
    return {"type": parts[0].lower(), "namespace": "/".join(parts[1:-1]) or None, "name": parts[-1] if len(parts) > 1 else "",
            "version": unquote(version) if version else None}


def map_component(c: dict) -> tuple[str, str | None] | None:
    """Return (deps.KNOWN key, version) or None."""
    p = parse_purl(c.get("purl"))
    name = (p.get("name") or c.get("name") or "").strip()
    version = c.get("version") or p.get("version")
    ptype = p.get("type")
    candidates = []
    if ptype == "golang":
        full = f"{p['namespace']}/{name}" if p.get("namespace") else name
        if name == "stdlib" or full == "stdlib":
            return "go", (version or "").lstrip("gov") or None
        candidates.append(full)
    if ptype == "cargo":
        candidates.append(deps.RUST_ALIASES.get(name, name))
    if ptype in ("deb", "apk", "rpm", "generic", "conan", "alpm", "brew", None) and SYSTEM_OPENSSL.match(name):
        return "openssl", version
    if name.lower() in ("go", "golang") and ptype in (None, "generic"):
        return "go", (version or "").lstrip("gov") or None
    candidates += [name, name.lower()]
    if c.get("group") and ptype in (None, "maven"):
        candidates.append(name)
    for cand in candidates:
        if cand in deps.KNOWN:
            return cand, version
        low = cand.lower()
        hit = next((k for k in deps.KNOWN if k.lower() == low), None)
        if hit:
            return hit, version
    return None


# ------------------------------------------------------------------ crypto assets

_ALG_PATTERNS = [
    (re.compile(r"ML-?KEM|KYBER", re.I), "ML-KEM-768"), (re.compile(r"ML-?DSA|DILITHIUM", re.I), "ML-DSA-65"),
    (re.compile(r"SLH-?DSA|SPHINCS", re.I), "ML-DSA-65"),
    (re.compile(r"X25519MLKEM|MLKEM.*X25519", re.I), "X25519MLKEM768"),
    (re.compile(r"RSA.*SHA-?1\b|SHA-?1.*RSA|sha1WithRSA", re.I), "RSA-SHA1"),
    (re.compile(r"\bRSA", re.I), "RSA"), (re.compile(r"ECDSA|secp\d+r1|P-?(256|384|521)|prime256", re.I), "ECDSA"),
    (re.compile(r"ECDH", re.I), "ECDH"), (re.compile(r"X25519|Curve25519", re.I), "X25519"), (re.compile(r"Ed25519|EdDSA", re.I), "Ed25519"),
    (re.compile(r"^DSA|\bDSA\b", re.I), "DSA"), (re.compile(r"\b(FF)?DHE?\b|Diffie", re.I), "DH"),
    (re.compile(r"HMAC-?MD5", re.I), "HMAC-MD5"), (re.compile(r"HMAC-?SHA-?1\b", re.I), "HMAC-SHA1"),
    (re.compile(r"\bMD5\b", re.I), "MD5"), (re.compile(r"\bMD4\b", re.I), "MD4"), (re.compile(r"SHA-?1\b", re.I), "SHA-1"),
    (re.compile(r"3DES|DES-?EDE|TripleDES|TDEA", re.I), "3DES"), (re.compile(r"\bDES\b", re.I), "DES"), (re.compile(r"RC4|ARC4", re.I), "RC4"),
    (re.compile(r"Blowfish", re.I), "Blowfish"), (re.compile(r"AES.*ECB", re.I), "AES-ECB"),
    (re.compile(r"AES-?128", re.I), "AES-128"), (re.compile(r"AES", re.I), "AES-256"), (re.compile(r"SHA-?(2|256|384|512)|SHA3", re.I), "SHA-256"),
]
_USAGE = {"signature": "signature", "key-agree": "key_exchange", "kem": "key_exchange", "pke": "encryption", "hash": "hashing",
          "mac": "hashing", "block-cipher": "encryption", "stream-cipher": "encryption", "ae": "encryption", "drbg": "random",
          "kdf": "other", "xof": "hashing", "combiner": "key_exchange"}


def canonical_algorithm(name: str) -> str | None:
    for rx, alg in _ALG_PATTERNS:
        if rx.search(name or ""):
            return alg
    return None


def _key_size(name: str, ap: dict) -> int | None:
    v = ap.get("parameterSetIdentifier") if isinstance(ap, dict) else None
    for s in (str(v or ""), name or ""):
        m = re.search(r"(?<!\d)(512|768|1024|1536|2048|3072|4096|8192|256|384|521)(?!\d)", s)
        if m:
            return int(m.group(1))
    return None


def asset_candidates(c: dict, ev_path: str, ev_line: int, ev_lines: list[str]) -> tuple[list[Candidate], str | None]:
    """Findings for one CycloneDX cryptographic asset. Returns (candidates, skip reason)."""
    cp = c.get("crypto") or {}
    props = c.get("props") or {}
    atype = cp.get("assetType") if isinstance(cp, dict) else None
    name = c.get("name") or ""
    ap = cp.get("algorithmProperties") or {} if isinstance(cp, dict) else {}
    usage, alg, size, protocol = "other", None, None, None
    category = None
    ja = props.get("jade:algorithm")
    if ja and (catalogue.get(ja) or catalogue.is_post_quantum(ja)):
        # A Jade CBOM (jade-cli) names the catalogue algorithm exactly
        alg = ja
        usage = (props.get("jade:usage") or "other").split(",")[0]
        ks = str(props.get("jade:key_size") or "")
        size = int(ks) if ks.isdigit() else None
        protocol = props.get("jade:protocol") or None
        category = props.get("jade:category") if props.get("jade:category") in ("code", "config", "certificate", "dependency") else None
    elif atype == "algorithm" or (not atype and c.get("type") == "cryptographic-asset"):
        alg = canonical_algorithm(name) or canonical_algorithm(str(ap.get("parameterSetIdentifier") or ""))
        prim = str(ap.get("primitive") or "")
        usage = _USAGE.get(prim, "other")
        if props.get("jade:usage"):
            usage = props["jade:usage"].split(",")[0] or usage
        if alg in ("RSA",) and usage == "other":
            usage = "encryption"
        size = _key_size(name, ap) if alg in ("RSA", "DH", "DSA", "ECDSA", "ECDH") else None
        if alg in ("ECDSA", "ECDH") and size not in (256, 384, 521):
            size = None
    elif atype == "certificate":
        k = props.get("jade:key_algorithm") or ""
        alg = canonical_algorithm(k) or "RSA"
        size = _key_size(k, {}) if alg == "RSA" else None
        usage = "signature"
        if not k:
            return [], "certificate without key details"
    elif atype == "protocol":
        pp = cp.get("protocolProperties") or {}
        ver = str(pp.get("version") or "")
        ptype = str(pp.get("type") or "").lower()
        if ptype == "tls" and ver in ("1.0", "1.1"):
            alg, usage, protocol = f"TLS {ver}", "key_exchange", "TLS"
        elif ptype in ("tls", "ssh", "ipsec", "ike"):
            alg = {"tls": "TLS classical key exchange", "ssh": "SSH classical key exchange"}.get(ptype, "IKE classical key exchange")
            usage, protocol = "key_exchange", ptype.upper() if ptype != "ipsec" else "IPsec"
        else:
            return [], "protocol type not assessed"
    elif atype == "related-crypto-material":
        rtype = str((cp.get("relatedCryptoMaterialProperties") or {}).get("type") or "")
        if rtype in ("private-key", "secret-key"):
            alg, usage = "Private key material", "other"
        else:
            return [], "related material not assessed"
    if not alg:
        return [], "algorithm not recognised"
    if catalogue.is_post_quantum(alg) or alg == "X25519MLKEM768":
        qv, sev, hndl = False, "info", 0
    elif alg in ("TLS 1.0", "TLS 1.1"):
        qv, sev, hndl = True, "high", 70
    elif alg == "Private key material":
        qv, sev, hndl = False, "high", 0
    else:
        qv, sev, hndl = baseline(alg, usage if usage in ("key_exchange", "signature", "encryption", "hashing", "random") else "other", size)
    # A Jade CBOM carries its own severity; keep it when it is within one band of the rule baseline.
    js = props.get("jade:max_severity")
    if js in catalogue.SEVERITY_ORDER and (ja == alg or abs(catalogue.severity_rank(js) - catalogue.severity_rank(sev)) <= 1):
        sev = js
    if ja == alg and str(props.get("jade:hndl_risk") or "").isdigit():
        hndl = max(0, min(100, int(props["jade:hndl_risk"])))
    meta = catalogue.get(alg)
    fix = (f"Plan the move to {meta.replacement}." if meta and meta.replacement else "No change needed; keep it in the inventory.")
    label = name or alg
    occs = [o for o in (c.get("occurrences") or []) if isinstance(o, dict) and o.get("location")][:MAX_OCCURRENCES_PER_ASSET]
    out = []
    targets = [(str(o["location"])[:300], int(o.get("line") or 1) if str(o.get("line") or "1").isdigit() else 1) for o in occs] \
        or [(ev_path, ev_line)]
    for loc, line in targets:
        snippet = ev_lines[ev_line - 1] if loc == ev_path and 0 < ev_line <= len(ev_lines) else f"{label} (from CBOM evidence)"
        out.append(Candidate(
            rule_id=f"bom.{_slug(alg)}", file=loc, line_start=max(1, line), line_end=max(1, line), language="cbom",
            category=category or ("certificate" if atype == "certificate" else "config" if protocol else "code"),
            algorithm=alg, usage=usage, key_size=size, protocol=protocol, library=None, quantum_vulnerable=qv, severity=sev,
            hndl_risk=hndl, confidence=0.9,
            title=(f"{label} in {PurePosixPath(loc).name}" if loc != ev_path
                   else f"{label} ({'certificate' if atype == 'certificate' else atype or 'algorithm'} in the bill of materials)"),
            message=(f"The bill of materials lists {label}"
                     + (f" ({'quantum-vulnerable' if qv else 'not quantum-vulnerable'})" if alg not in ("Private key material",) else "")
                     + (". " + (meta.replacement and f"Recommended direction: {meta.replacement}." or "") if meta else ".")),
            suggested_fix=fix, snippet=snippet[:240],
            extra={"bom_ref": c.get("bom_ref"), "asset_type": atype, "from": "cbom-import"}))
    return out, None


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def build_candidates(doc: dict, filename: str) -> tuple[list[Candidate], dict[str, list[str]], dict]:
    """Candidates, evidence files and import statistics for a parsed SBOM or CBOM."""
    ev_path = f"bom/{PurePosixPath(filename or 'sbom').name}.txt"
    lines = [f"# {doc['format']} imported as {filename or 'upload'}" + (f" for {doc['name']}" if doc.get("name") else ""),
             f"components: {len(doc['components'])}"]
    plan: list[tuple[str, dict, int]] = []
    stats = {"components": len(doc["components"]), "crypto_libraries": 0, "crypto_assets": 0, "unmapped_assets": 0, "skipped": {}}
    for c in doc["components"]:
        if c.get("crypto") or c.get("type") == "cryptographic-asset":
            lines.append(f"asset {c.get('name')} type={(c.get('crypto') or {}).get('assetType', 'unknown') if isinstance(c.get('crypto'), dict) else 'unknown'}"
                         f" ref={c.get('bom_ref') or ''}")
            plan.append(("asset", c, len(lines)))
            continue
        m = map_component(c)
        if m:
            lines.append(f"component {c.get('name')} {c.get('version') or '(no version)'} {c.get('purl') or ''}".rstrip())
            plan.append(("dep", {**c, "_map": m}, len(lines)))
    cands: list[Candidate] = []
    for kind, c, ln in plan:
        if len(cands) >= MAX_CANDIDATES:
            stats["truncated"] = True
            break
        if kind == "dep":
            key, version = c["_map"]
            manifest = (c.get("props") or {}).get("jade:manifest")
            cand = deps._cand(manifest or ev_path, 1 if manifest else ln, key, version, lines if not manifest else [])
            if cand:
                cand.extra["purl"] = c.get("purl")
                cand.extra["from"] = "sbom-import"
                if manifest:
                    cand.snippet = f"{c.get('name')} {c.get('version') or ''}".strip()
                cands.append(cand)
                stats["crypto_libraries"] += 1
        else:
            got, why = asset_candidates(c, ev_path, ln, lines)
            if got:
                cands.extend(got)
                stats["crypto_assets"] += 1
            else:
                stats["unmapped_assets"] += 1
                stats["skipped"][why] = stats["skipped"].get(why, 0) + 1
    # Distinct ids: the same algorithm may legitimately appear at one location from two assets
    seen, uniq = set(), []
    for c in cands:
        if c.id in seen:
            continue
        seen.add(c.id)
        uniq.append(c)
    lines.append(f"cryptographic libraries recognised: {stats['crypto_libraries']}; cryptographic assets assessed: {stats['crypto_assets']}")
    return uniq, {ev_path: lines}, stats
