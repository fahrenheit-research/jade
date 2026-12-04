"""Cryptographic bill of materials: the inventory view and CycloneDX 1.6 export."""
from __future__ import annotations

import datetime as dt
import re
import uuid

from . import __version__, risk
from .rules import catalogue

PRIMITIVE = {"pke": "pke", "signature": "signature", "kex": "key-agree", "hash": "hash", "mac": "mac", "block-cipher": "block-cipher",
             "stream-cipher": "stream-cipher", "drbg": "drbg", "kem": "kem", "other": "other"}
FUNCTIONS = {"key_exchange": ["keygen", "keyderive"], "signature": ["sign", "verify"], "encryption": ["encrypt", "decrypt"],
             "hashing": ["digest"], "random": ["generate"], "other": ["other"]}
PROTO_TYPE = {"TLS": "tls", "SSH": "ssh", "IPsec": "ipsec", "IKE": "ike"}
CLASSICAL_BITS = {("RSA", 1024): 80, ("RSA", 2048): 112, ("RSA", 3072): 128, ("RSA", 4096): 152, ("DH", 1024): 80, ("DH", 2048): 112,
                  ("ECDSA", 256): 128, ("ECDH", 256): 128, ("ECDSA", 384): 192}
CLASSICAL_FIXED = {"MD5": 0, "SHA-1": 63, "3DES": 112, "DES": 56, "RC4": 0, "Blowfish": 64, "X25519": 128, "Ed25519": 128,
                   "Curve25519": 128, "SHA-256": 128, "AES-256": 256, "AES-128": 128, "ML-KEM-768": 192, "ML-DSA-65": 192}


_PQ_RANK = {"upgrade": 1, "unknown": 2, "none": 3, "check": 4, "supported": 5}


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def inventory(project_id: str) -> dict:
    """Group findings into cryptographic assets for the Inventory screen."""
    items = risk.findings(project_id)
    assets: dict[tuple, dict] = {}
    certs: dict[str, dict] = {}
    libraries: dict[str, dict] = {}
    for f in items:
        d = f["data"]
        if f["status"] == "false_positive":
            continue
        cert = (f.get("extra") or {}).get("certificate")
        if cert:
            k = f"{cert['subject']}|{cert['serial']}"
            c = certs.setdefault(k, {**cert, "files": set(), "finding_ids": set()})
            c["files"].add(d["file"])
            c["finding_ids"].add(d["id"])
        if f["rule_id"].startswith(("cert.sighash", "cert.expired")):
            continue
        if d["category"] == "dependency":
            pkg = (f.get("extra") or {}).get("package") or d["library"]
            lib = libraries.setdefault(d["library"] or pkg, {"name": d["library"] or pkg, "versions": set(), "files": set()})
            if (f.get("extra") or {}).get("version"):
                lib["versions"].add(f["extra"]["version"])
            lib["files"].add(d["file"])
            pq = (f.get("extra") or {}).get("pq")
            if pq and (not lib.get("pq") or _PQ_RANK.get(pq.get("status"), 0) < _PQ_RANK.get(lib["pq"].get("status"), 0)):
                lib["pq"] = pq  # keep the least favourable reading when several manifests disagree
            lib["package"] = pkg
            continue
        key = (d["algorithm"], d["key_size"], d["library"], d["protocol"])
        a = assets.setdefault(key, {"algorithm": d["algorithm"], "key_size": d["key_size"], "library": d["library"],
                                    "protocol": d["protocol"], "usages": set(), "locations": [], "count": 0,
                                    "quantum_vulnerable": d["quantum_vulnerable"], "max_severity": "info", "finding_ids": []})
        a["usages"].add(d["usage"])
        a["locations"].append({"file": d["file"], "line": d["line_start"], "finding_id": d["id"]})
        a["count"] += 1
        a["finding_ids"].append(d["id"])
        if catalogue.severity_rank(d["severity"]) > catalogue.severity_rank(a["max_severity"]):
            a["max_severity"] = d["severity"]
        if d["library"] and d["library"] not in ("X.509",) and d["category"] == "code":
            libraries.setdefault(d["library"], {"name": d["library"], "versions": set(), "files": set()})["files"].add(d["file"])

    def asset_type(a):
        if a["algorithm"] == "Private key material":
            return "related-crypto-material"
        if a["protocol"] and (a["algorithm"].startswith(("TLS", "SSH", "IKE")) or a["algorithm"].startswith("Weak ")):
            return "protocol"
        return "algorithm"

    out_assets = []
    for a in assets.values():
        a["usages"] = sorted(a["usages"])
        a["asset_type"] = asset_type(a)
        a["name"] = a["algorithm"] + (f"-{a['key_size']}" if a["key_size"] and a["algorithm"] in ("RSA", "DH", "DSA") else "")
        a["files"] = sorted({l["file"] for l in a["locations"]})
        out_assets.append(a)
    out_assets.sort(key=lambda a: (-catalogue.severity_rank(a["max_severity"]), -a["count"], a["name"]))
    out_certs = [{**c, "files": sorted(c["files"]), "finding_ids": sorted(c["finding_ids"])} for c in certs.values()]
    out_libs = [{"name": l["name"], "versions": sorted(l["versions"]), "files": sorted(l["files"]), "pq": l.get("pq"),
                 "package": l.get("package")} for l in libraries.values()]
    out_libs.sort(key=lambda l: l["name"])
    return {"assets": out_assets, "certificates": out_certs, "libraries": out_libs,
            "totals": {"assets": len(out_assets), "occurrences": sum(a["count"] for a in out_assets),
                       "quantum_vulnerable": sum(1 for a in out_assets if a["quantum_vulnerable"]),
                       "certificates": len(out_certs), "libraries": len(out_libs)}}


def cyclonedx(project: dict, site: dict | None = None, repo: dict | None = None) -> dict:
    inv = inventory(project["id"])
    scan = risk.latest_scan(project["id"])
    components = []
    lib_refs = {}
    for lib in inv["libraries"]:
        ref = f"lib:{_slug(lib['name'])}"
        lib_refs[lib["name"]] = ref
        comp = {"type": "library", "bom-ref": ref, "name": lib["name"]}
        if lib["versions"]:
            comp["version"] = lib["versions"][0]
        props = [{"name": "jade:manifest", "value": f} for f in lib["files"][:20]]
        if lib.get("pq"):
            props.append({"name": "jade:pq_support", "value": lib["pq"]["status"]})
            props.append({"name": "jade:pq_note", "value": lib["pq"]["note"]})
            if lib["pq"].get("source"):
                comp["externalReferences"] = [{"type": "release-notes", "url": lib["pq"]["source"]}]
        if props:
            comp["properties"] = props
        components.append(comp)

    provides: dict[str, list[str]] = {}
    alg_refs: dict[str, str] = {}
    for a in inv["assets"]:
        ref = f"crypto:{a['asset_type']}:{_slug(a['name'])}:{_slug(a['library'] or 'none')}:{_slug(a['protocol'] or 'none')}"
        meta = catalogue.get(a["algorithm"])
        props: dict = {"assetType": a["asset_type"]}
        if a["asset_type"] == "algorithm":
            fam = meta.family if meta else ("kem" if catalogue.is_post_quantum(a["algorithm"]) else "other")
            prim = PRIMITIVE.get(fam, "other")
            if prim == "pke" and a["usages"] == ["signature"]:
                prim = "signature"
            ap = {
                "primitive": prim,
                "executionEnvironment": "software-plain-ram",
                "implementationPlatform": "unknown",
                "cryptoFunctions": sorted({fn for u in a["usages"] for fn in FUNCTIONS.get(u, ["other"])}),
                "nistQuantumSecurityLevel": meta.nist_quantum_level if meta else (3 if catalogue.is_post_quantum(a["algorithm"]) else 0),
            }
            if a["key_size"]:
                ap["parameterSetIdentifier"] = str(a["key_size"])
            cl = CLASSICAL_BITS.get((a["algorithm"], a["key_size"])) or CLASSICAL_FIXED.get(a["algorithm"])
            if cl is not None:
                ap["classicalSecurityLevel"] = cl
            if a["algorithm"] == "AES-ECB":
                ap["mode"] = "ecb"
            props["algorithmProperties"] = ap
            if meta and meta.oid:
                props["oid"] = meta.oid
            alg_refs[a["algorithm"]] = ref
        elif a["asset_type"] == "protocol":
            ptype = PROTO_TYPE.get(a["protocol"] or "", "other")
            pp: dict = {"type": ptype}
            m = re.match(r"TLS (\d\.\d)", a["algorithm"])
            if m:
                pp["version"] = m.group(1)
            props["protocolProperties"] = pp
        else:
            props["relatedCryptoMaterialProperties"] = {"type": "private-key"}
        comp = {
            "type": "cryptographic-asset", "bom-ref": ref, "name": a["name"], "cryptoProperties": props,
            "evidence": {"occurrences": [{"location": l["file"], "line": l["line"]} for l in a["locations"][:200]]},
            "properties": [
                {"name": "jade:quantum_vulnerable", "value": str(a["quantum_vulnerable"]).lower()},
                {"name": "jade:max_severity", "value": a["max_severity"]},
                {"name": "jade:usage", "value": ",".join(a["usages"])},
                {"name": "jade:occurrences", "value": str(a["count"])},
            ],
        }
        if a["protocol"]:
            comp["properties"].append({"name": "jade:protocol", "value": a["protocol"]})
        components.append(comp)
        if a["library"] in lib_refs:
            provides.setdefault(lib_refs[a["library"]], []).append(ref)

    for c in inv["certificates"]:
        ref = f"crypto:certificate:{_slug(c['subject'])}:{c['serial'][:12]}"
        cp = {"subjectName": c["subject"], "issuerName": c["issuer"], "notValidBefore": c["not_before"],
              "notValidAfter": c["not_after"], "certificateFormat": "X.509",
              "certificateExtension": c["files"][0].rsplit(".", 1)[-1] if "." in c["files"][0] else "der"}
        if c["key_algorithm"] in alg_refs:
            cp["subjectPublicKeyRef"] = alg_refs[c["key_algorithm"]]
        components.append({
            "type": "cryptographic-asset", "bom-ref": ref, "name": c["subject"],
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": cp},
            "evidence": {"occurrences": [{"location": f} for f in c["files"]]},
            "properties": [
                {"name": "jade:key_algorithm", "value": f"{c['key_algorithm']}-{c['key_size']}"},
                {"name": "jade:signature_algorithm", "value": c["signature_algorithm"]},
                {"name": "jade:is_ca", "value": str(c["is_ca"]).lower()},
            ],
        })

    ct = (site or {}).get("ct") or {}
    if ct.get("status") == "ok":
        for c in ct.get("certificates") or []:
            ref = f"crypto:certificate:ct:{c['crtsh_id']}"
            cp = {"subjectName": f"CN={c.get('common_name') or ''}", "issuerName": c.get("issuer") or "",
                  "notValidBefore": _iso(c.get("not_before")), "notValidAfter": _iso(c.get("not_after")),
                  "certificateFormat": "X.509", "certificateExtension": "crt"}
            if c.get("key_algorithm") in alg_refs:
                cp["subjectPublicKeyRef"] = alg_refs[c["key_algorithm"]]
            props = [{"name": "jade:source", "value": "certificate-transparency (" + ("certspotter" if ct.get("source") == "certspotter" else "crt.sh") + ")"},
                     {"name": "jade:wildcard", "value": str(bool(c.get("wildcard"))).lower()},
                     {"name": "jade:names", "value": ",".join(c.get("names") or [])[:500]}]
            if c.get("key_algorithm"):
                props.append({"name": "jade:key_algorithm",
                              "value": f"{c['key_algorithm']}-{c['key_size']}" if c.get("key_size") else c["key_algorithm"]})
            if c.get("signature_algorithm"):
                props.append({"name": "jade:signature_algorithm", "value": c["signature_algorithm"]})
            components.append({"type": "cryptographic-asset", "bom-ref": ref, "name": c.get("common_name") or str(c["crtsh_id"]),
                               "cryptoProperties": {"assetType": "certificate", "certificateProperties": cp},
                               "externalReferences": [{"type": "other", "url": c["url"]}], "properties": props})

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "tools": {"components": [{"type": "application", "name": "Jade", "version": __version__,
                                      "manufacturer": {"name": "Fahrenheit Research"}}]},
            "component": _root_component(project, site, repo),
            "properties": [{"name": "jade:scan_id", "value": scan["id"] if scan else ""},
                           {"name": "jade:source", "value": "website" if site else "git" if repo else "archive"},
                           {"name": "jade:note", "value": "Readiness assessment and guidance only."}]
            + ([{"name": "jade:site_grade", "value": str(site.get("grade"))}, {"name": "jade:site_score", "value": str(site.get("score"))}]
               if site else [])
            + ([{"name": "jade:git_ref", "value": str(repo.get("ref") or "")}] if repo else [])
            + ([{"name": "jade:ct_certificates", "value": str(ct.get("total"))}] if ct.get("status") == "ok" else []),
        },
        "components": components,
        "dependencies": [{"ref": "project", "dependsOn": list(lib_refs.values())}]
        + [{"ref": ref, "provides": sorted(set(p))} for ref, p in provides.items()],
    }


def _iso(v: str | None) -> str:
    if not v:
        return ""
    v = str(v)
    return v if v.endswith("Z") or "+" in v[10:] else v + "Z"


def _root_component(project: dict, site: dict | None, repo: dict | None) -> dict:
    comp: dict = {"type": "application", "bom-ref": "project", "name": project["name"]}
    commit = (repo or {}).get("commit") or project.get("git_commit")
    if commit:
        comp["version"] = commit
    refs = []
    if repo and str(repo.get("url", "")).startswith("https://"):
        refs.append({"type": "vcs", "url": repo["url"]})
    if site and site.get("domain"):
        comp["type"] = "application"
        refs.append({"type": "website", "url": f"https://{site['domain']}/"})
    if refs:
        comp["externalReferences"] = refs
    return comp
