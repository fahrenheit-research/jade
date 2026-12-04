"""jade-cli command line.

    python jade-cli.pyz scan PATH [-o out.cbom.json] [--no-paths] [--upload] [--server URL] [--pin PIN]

Only the CBOM is ever uploaded: algorithm, certificate and library inventory with file paths and line numbers (or none
with --no-paths). Source code never leaves the machine.
"""
from __future__ import annotations

import argparse
import datetime as dt
import getpass
import http.cookiejar
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from . import __version__

DEFAULT_SERVER = os.environ.get("JADE_SERVER", "https://jade-fr.vercel.app")


def _load_rules():
    """Import the bundled rule engine. Without `cryptography`, certificates are listed by name only."""
    try:
        import cryptography  # noqa: F401
        certs_parsed = True
    except ImportError:
        from . import _certs_stub
        sys.modules["jade_cli._rules.certs"] = _certs_stub
        certs_parsed = False
    from . import _rules
    from ._rules import catalogue
    return _rules, catalogue, certs_parsed


# ------------------------------------------------------------------ CBOM

PRIMITIVE = {"pke": "pke", "signature": "signature", "kex": "key-agree", "hash": "hash", "mac": "mac", "block-cipher": "block-cipher",
             "stream-cipher": "stream-cipher", "drbg": "drbg", "kem": "kem", "other": "other"}
FUNCTIONS = {"key_exchange": ["keygen", "keyderive"], "signature": ["sign", "verify"], "encryption": ["encrypt", "decrypt"],
             "hashing": ["digest"], "random": ["generate"], "other": ["other"]}
SEV = ["info", "low", "medium", "high", "critical"]


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(s).lower()).strip("-")


def build_cbom(name: str, cands, catalogue, no_paths: bool = False) -> dict:
    assets: dict[tuple, dict] = {}
    libs: dict[str, dict] = {}
    certs: dict[str, dict] = {}
    for c in cands:
        f = c.to_finding()
        if c.category == "dependency":
            key = c.extra.get("package") or c.library
            lib = libs.setdefault(key, {"name": key, "display": c.library, "versions": set(), "files": set(), "pq": None})
            if c.extra.get("version"):
                lib["versions"].add(c.extra["version"])
            lib["files"].add(c.file)
            lib["pq"] = lib["pq"] or c.extra.get("pq")
            continue
        cert = c.extra.get("certificate")
        if cert:
            k = f"{cert.get('subject')}|{cert.get('serial')}"
            certs.setdefault(k, {**cert, "files": set()})["files"].add(c.file)
            if c.rule_id.startswith(("cert.sighash", "cert.expired")):
                continue
        k = (f["algorithm"], f["key_size"], f["library"], f["protocol"], c.category)
        a = assets.setdefault(k, {"algorithm": f["algorithm"], "key_size": f["key_size"], "library": f["library"], "protocol": f["protocol"],
                                  "category": c.category, "usages": set(), "locations": [], "qv": f["quantum_vulnerable"],
                                  "sev": "info", "hndl": 0})
        a["usages"].add(f["usage"])
        a["locations"].append({"location": c.file, "line": c.line_start})
        if SEV.index(f["severity"]) > SEV.index(a["sev"]):
            a["sev"] = f["severity"]
        a["hndl"] = max(a["hndl"], f["hndl_risk"])
    comps = []
    for lib in sorted(libs.values(), key=lambda l: l["name"]):
        comp = {"type": "library", "bom-ref": f"lib:{_slug(lib['name'])}", "name": lib["name"],
                "properties": [{"name": "jade:display_name", "value": lib["display"] or lib["name"]}]
                + ([] if no_paths else [{"name": "jade:manifest", "value": f} for f in sorted(lib["files"])[:20]])}
        if lib["versions"]:
            comp["version"] = sorted(lib["versions"])[0]
        if lib["pq"]:
            comp["properties"].append({"name": "jade:pq_support", "value": lib["pq"].get("status", "")})
            comp["properties"].append({"name": "jade:pq_note", "value": lib["pq"].get("note", "")})
        comps.append(comp)
    for a in sorted(assets.values(), key=lambda a: (-SEV.index(a["sev"]), a["algorithm"])):
        meta = catalogue.get(a["algorithm"])
        nm = a["algorithm"] + (f"-{a['key_size']}" if a["key_size"] and a["algorithm"] in ("RSA", "DH", "DSA") else "")
        if a["algorithm"] == "Private key material":
            props = {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "private-key"}}
        elif a["protocol"] and (a["algorithm"].startswith(("TLS", "SSH", "IKE")) or a["algorithm"].startswith("Weak ")):
            m = re.match(r"TLS (\d\.\d)", a["algorithm"])
            pp = {"type": {"TLS": "tls", "SSH": "ssh", "IPsec": "ipsec", "IKE": "ike"}.get(a["protocol"], "other")}
            if m:
                pp["version"] = m.group(1)
            props = {"assetType": "protocol", "protocolProperties": pp}
        else:
            fam = meta.family if meta else ("kem" if catalogue.is_post_quantum(a["algorithm"]) else "other")
            ap = {"primitive": PRIMITIVE.get(fam, "other"), "executionEnvironment": "software-plain-ram", "implementationPlatform": "unknown",
                  "cryptoFunctions": sorted({fn for u in a["usages"] for fn in FUNCTIONS.get(u, ["other"])}),
                  "nistQuantumSecurityLevel": meta.nist_quantum_level if meta else 0}
            if a["key_size"]:
                ap["parameterSetIdentifier"] = str(a["key_size"])
            props = {"assetType": "algorithm", "algorithmProperties": ap}
            if meta and meta.oid:
                props["oid"] = meta.oid
        comp = {"type": "cryptographic-asset", "bom-ref": f"crypto:{_slug(nm)}:{_slug(a['library'] or 'none')}:{_slug(a['protocol'] or 'none')}:{a['category']}",
                "name": nm, "cryptoProperties": props,
                "properties": [{"name": "jade:algorithm", "value": a["algorithm"]}, {"name": "jade:quantum_vulnerable", "value": str(a["qv"]).lower()},
                               {"name": "jade:max_severity", "value": a["sev"]}, {"name": "jade:hndl_risk", "value": str(a["hndl"])},
                               {"name": "jade:usage", "value": ",".join(sorted(a["usages"]))}, {"name": "jade:category", "value": a["category"]},
                               {"name": "jade:occurrences", "value": str(len(a["locations"]))}]}
        if a["key_size"]:
            comp["properties"].append({"name": "jade:key_size", "value": str(a["key_size"])})
        if a["protocol"]:
            comp["properties"].append({"name": "jade:protocol", "value": a["protocol"]})
        if a["library"]:
            comp["properties"].append({"name": "jade:library", "value": a["library"]})
        if not no_paths:
            comp["evidence"] = {"occurrences": a["locations"][:200]}
        comps.append(comp)
    for c in certs.values():
        comp = {"type": "cryptographic-asset", "bom-ref": f"crypto:certificate:{_slug(c.get('subject', ''))}:{str(c.get('serial', ''))[:12]}",
                "name": c.get("subject") or "certificate",
                "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                    "subjectName": c.get("subject", ""), "issuerName": c.get("issuer", ""), "notValidBefore": c.get("not_before", ""),
                    "notValidAfter": c.get("not_after", ""), "certificateFormat": "X.509"}},
                "properties": [{"name": "jade:key_algorithm", "value": f"{c.get('key_algorithm')}-{c.get('key_size')}"},
                               {"name": "jade:signature_algorithm", "value": str(c.get("signature_algorithm"))},
                               {"name": "jade:is_ca", "value": str(bool(c.get("is_ca"))).lower()}]}
        if not no_paths:
            comp["evidence"] = {"occurrences": [{"location": f} for f in sorted(c["files"])]}
        comps.append(comp)
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "tools": {"components": [{"type": "application", "name": "jade-cli", "version": __version__,
                                      "manufacturer": {"name": "Fahrenheit Research"}}]},
            "component": {"type": "application", "bom-ref": "project", "name": name},
            "properties": [{"name": "jade:scan_id", "value": f"local-{uuid.uuid4().hex[:12]}"}, {"name": "jade:source", "value": "jade-cli"},
                           {"name": "jade:paths_included", "value": str(not no_paths).lower()},
                           {"name": "jade:note", "value": "Readiness assessment and guidance only."}],
        },
        "components": comps,
        "dependencies": [{"ref": "project", "dependsOn": [c["bom-ref"] for c in comps if c["type"] == "library"]}],
    }


# ------------------------------------------------------------------ upload

def upload(cbom: dict, server: str, pin: str | None, name: str | None = None, timeout: float = 120.0) -> dict:
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    hdr = {"User-Agent": f"jade-cli/{__version__}", "Content-Type": "application/json"}
    server = server.rstrip("/")
    if pin:
        req = urllib.request.Request(f"{server}/api/auth", data=json.dumps({"pin": pin}).encode(), headers=hdr, method="POST")
        try:
            opener.open(req, timeout=30).read()
        except urllib.error.HTTPError as e:
            raise SystemExit(f"Sign-in failed: {e.code} {e.read()[:200].decode('utf-8', 'replace')}")
    req = urllib.request.Request(f"{server}/api/hosted/cbom-import", data=json.dumps(cbom).encode(), headers=hdr, method="POST")
    try:
        with opener.open(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise SystemExit(f"Upload failed: {e.code} {e.read()[:300].decode('utf-8', 'replace')}")


# ------------------------------------------------------------------ main

def scan(path: Path, quiet: bool = False):
    rules, catalogue, parsed = _load_rules()
    t = time.time()
    res = rules.run_prepass([(path, "")])
    if not quiet:
        print(f"jade-cli {__version__}: {len(res.files)} files read, {len(res.candidates)} findings in {time.time() - t:.1f} s"
              + ("" if parsed else " (install 'cryptography' to read certificate details)"), file=sys.stderr)
    return res, catalogue


def summary(cands) -> dict:
    by = {s: 0 for s in SEV}
    for c in cands:
        by[c.severity] = by.get(c.severity, 0) + 1
    return {"findings": len(cands), "by_severity": by, "quantum_vulnerable": sum(1 for c in cands if c.quantum_vulnerable)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="jade-cli", description="Jade post-quantum readiness scan for a local folder (readiness guidance only).")
    ap.add_argument("--version", action="version", version=f"jade-cli {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a folder and write a CycloneDX 1.6 CBOM")
    s.add_argument("path", type=Path)
    s.add_argument("-o", "--output", type=Path, help="CBOM file to write (default: <folder>.cbom.cdx.json)")
    s.add_argument("--name", help="project name in the CBOM (default: folder name)")
    s.add_argument("--no-paths", action="store_true", help="leave file paths and line numbers out of the CBOM")
    s.add_argument("--upload", action="store_true", help="upload ONLY the CBOM to Jade for a readiness result")
    s.add_argument("--server", default=DEFAULT_SERVER)
    s.add_argument("--pin", default=os.environ.get("JADE_PIN"), help="access PIN (or set JADE_PIN); asked for if needed")
    s.add_argument("--json", action="store_true", help="print the summary (and upload result) as JSON")
    s.add_argument("-q", "--quiet", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "scan":
        root = a.path.expanduser().resolve()
        if not root.is_dir():
            print(f"Not a folder: {root}", file=sys.stderr)
            return 2
        res, catalogue = scan(root, a.quiet)
        name = a.name or root.name
        bom = build_cbom(name, res.candidates, catalogue, a.no_paths)
        out = a.output or Path.cwd() / f"{_slug(name) or 'project'}.cbom.cdx.json"
        out.write_text(json.dumps(bom, indent=2))
        result = {"cbom": str(out), "components": len(bom["components"]), **summary(res.candidates)}
        if not a.quiet and not a.json:
            print(f"CBOM written to {out} ({len(bom['components'])} components)")
            print("Findings by severity: " + ", ".join(f"{k} {v}" for k, v in result["by_severity"].items() if v))
        if a.upload:
            pin = a.pin
            if pin is None and sys.stdin.isatty():
                pin = getpass.getpass("Jade access PIN: ")
            r = upload(bom, a.server, pin, name)
            free = r.get("free") or {}
            result["upload"] = {"grade": free.get("grade"), "score": free.get("score"), "verdict": free.get("verdict"),
                                "scan_id": free.get("scan_id"), "locked": r.get("locked"),
                                "top_findings": [f.get("title") for f in free.get("top_findings") or []]}
            if not a.json:
                print(f"Jade readiness: grade {free.get('grade')}, score {free.get('score')}/100. {free.get('verdict', '')}")
                for t in result["upload"]["top_findings"]:
                    print(f"  - {t}")
        if a.json:
            print(json.dumps(result, indent=2))
    return 0
