"""Migration plan.

Jade builds the structure deterministically from the findings (which finding
belongs to which phase and step), then asks the model to write the narrative.
If the model is unavailable or its reply fails validation, Jade's own text is used.
"""
from __future__ import annotations

import json

from . import db, model, risk, schema

PHASES = [
    ("quick_wins", "Quick wins", "0 to 3 months",
     "Fix what is weak today regardless of quantum computing. These changes are small, low-risk and reduce exposure immediately."),
    ("hybrid_tls", "Hybrid key exchange", "3 to 12 months",
     "Stop harvest-now-decrypt-later on the wire by adding hybrid post-quantum key exchange to TLS, SSH and VPNs, starting with internet-facing systems."),
    ("signatures_pki", "Signatures and PKI", "6 to 24 months",
     "Prepare certificates, signing keys and tokens for ML-DSA. Long-lived roots and firmware signing keys come first."),
    ("long_tail", "Long tail", "12 to 36 months",
     "Upgrade libraries, native code and hardware, and keep the inventory current so nothing new slips in."),
]

STEP_TEXT = {
    "hashes": ("Replace MD5 and SHA-1", "Switch hashing, signing digests and MACs to SHA-256 or better. Keep any non-security uses documented."),
    "ciphers": ("Retire 3DES, DES and other legacy ciphers", "Move symmetric encryption to AES-256-GCM or ChaCha20-Poly1305 and remove weak suites from TLS, SSH and VPN configuration."),
    "protocols": ("Turn off TLS 1.0 and 1.1", "Set TLS 1.2 as the minimum and prefer TLS 1.3, which is a prerequisite for post-quantum key exchange."),
    "small_keys": ("Lift keys below 2048 bits", "Re-generate RSA and DH keys at 3072 bits as an interim step while the post-quantum migration is planned."),
    "secrets": ("Clean up keys and stale certificates", "Remove private keys and expired certificates from the repository, rotate them, and load keys from a secrets manager or HSM."),
    "rng": ("Use a cryptographic random generator", "Generate tokens, identifiers and keys with the platform CSPRNG."),
    "tls": ("Enable X25519MLKEM768 on TLS endpoints", "Upgrade to OpenSSL 3.5+ (or Go 1.24+, current BoringSSL) and offer X25519MLKEM768 first, keeping X25519 as fallback."),
    "ssh": ("Enable post-quantum SSH key exchange", "Use mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512 and drop SHA-1 key exchanges."),
    "vpn": ("Protect VPN tunnels", "Add an ML-KEM exchange to IKEv2 (RFC 9370), add pre-shared keys to WireGuard peers, and move OpenVPN to ECDHE with modern ciphers."),
    "app_kex": ("Move application key exchange to ML-KEM", "Replace ECDH, DH and RSA key transport in code with ML-KEM-768, ideally as a hybrid with X25519."),
    "certs": ("Re-issue certificates and plan ML-DSA PKI", "Inventory every certificate, re-issue weak ones now, and plan ML-DSA (or composite) roots and intermediates with your CA."),
    "signing": ("Prepare signing code for ML-DSA", "Abstract signing behind one interface so RSA and ECDSA can be swapped for ML-DSA-65 without touching callers."),
    "managed_keys": ("Move managed keys to post-quantum specs", "Plan ML-DSA key specs in KMS and HSMs for long-lived signing keys."),
    "deps": ("Upgrade cryptographic libraries", "Pin current releases with ML-KEM and ML-DSA support (for example OpenSSL 3.5+, Bouncy Castle Java 1.79+, Go 1.24+ for ML-KEM)."),
    "native": ("Plan native and HSM changes", "Native code and HSM firmware change slowly. Confirm vendor roadmaps for ML-KEM and ML-DSA and schedule the work early."),
    "other": ("Review remaining items", "Work through the remaining findings and keep the cryptographic inventory up to date."),
}
LEGACY_CIPHERS = {"3DES", "DES", "RC4", "Blowfish", "AES-ECB", "Weak TLS cipher suites", "Weak SSH algorithms", "HMAC-MD5", "HMAC-SHA1",
                  "PBE-SHA1-3DES", "PBE-SHA1-RC2-40"}


def classify(f: dict) -> tuple[str, str]:
    d = f["data"]
    alg, usage, cat, proto = d["algorithm"], d["usage"], d["category"], (d.get("protocol") or "")
    if alg in ("MD5", "SHA-1", "MD4", "RSA-SHA1") and cat != "certificate" or usage == "hashing":
        return "quick_wins", "hashes"
    if alg in LEGACY_CIPHERS:
        return "quick_wins", "ciphers"
    if alg in ("TLS 1.0", "TLS 1.1"):
        return "quick_wins", "protocols"
    if d.get("key_size") and alg in ("RSA", "DH", "DSA") and d["key_size"] < 2048:
        return "quick_wins", "small_keys"
    if alg == "Private key material" or f["rule_id"].startswith("cert.expired") or f["rule_id"].startswith("cert.sighash"):
        return "quick_wins", "secrets"
    if usage == "random":
        return "quick_wins", "rng"
    if cat == "dependency":
        return "long_tail", "deps"
    if d["language"] in ("c", "cpp"):
        return "long_tail", "native"
    if usage in ("key_exchange", "encryption") and d["quantum_vulnerable"]:
        if proto == "SSH":
            return "hybrid_tls", "ssh"
        if proto in ("IPsec", "WireGuard", "OpenVPN"):
            return "hybrid_tls", "vpn"
        if proto == "TLS" or "TLS" in alg:
            return "hybrid_tls", "tls"
        return "hybrid_tls", "app_kex"
    if usage == "signature" and d["quantum_vulnerable"]:
        if cat == "certificate":
            return "signatures_pki", "certs"
        if cat == "config":
            return "signatures_pki", "managed_keys"
        return "signatures_pki", "signing"
    return "long_tail", "other"


def skeleton(project_id: str, scan_id: str) -> dict:
    items = [f for f in risk.findings(project_id, scan_id) if f["status"] in risk.OPEN and f["data"]["severity"] != "info"]
    buckets: dict[str, dict[str, list[dict]]] = {k: {} for k, *_ in PHASES}
    for f in items:
        ph, step = classify(f)
        buckets[ph].setdefault(step, []).append(f)
    phases = []
    for key, name, window, summary in PHASES:
        steps = []
        for step_key, fs in sorted(buckets[key].items(), key=lambda kv: -len(kv[1])):
            title, detail = STEP_TEXT[step_key]
            n = len(fs)
            native = any(f["data"]["language"] in ("c", "cpp") for f in fs)
            steps.append({"key": step_key, "title": title, "detail": detail, "systems": sorted({f["system"] for f in fs}),
                          "finding_ids": [f["id"] for f in fs], "finding_count": n,
                          "effort": "L" if n > 8 or native else "M" if n > 3 else "S"})
        phases.append({"key": key, "name": name, "window": window, "summary": summary, "steps": steps})
    return {"phases": phases, "totals": {"open_findings": len(items), "systems": len({f["system"] for f in items})}}


def generate(project_id: str, scan_id: str, settings: dict | None = None) -> dict:
    settings = settings or db.get_settings()
    sk = skeleton(project_id, scan_id)
    generated_by = "Jade rules (model unavailable)"
    import time
    plan_deadline = settings.get("plan_deadline")
    if settings.get("model_enabled") and plan_deadline and time.time() > plan_deadline:
        generated_by = "Jade rules (no time left for the model in this request)"
    elif settings.get("model_enabled"):
        if plan_deadline:
            settings = {**settings, "request_timeout": max(10, min(float(settings.get("request_timeout", 60)), plan_deadline + 40 - time.time()))}
        client = model.ModelClient(settings)
        try:
            narrative = model.complete_plan(client, sk)
        except Exception:
            narrative = None
        finally:
            client.close()
        if narrative:
            for ph, nph in zip(sk["phases"], narrative["phases"]):
                summary = schema.sanitise(nph["summary"])
                if model.phase_summary_ok(ph, summary):
                    ph["summary"] = summary
                for st, nst in zip(ph["steps"], nph["steps"]):
                    detail = schema.sanitise(nst["detail"])
                    if model.plan_detail_ok(st["detail"], st["systems"], detail):
                        st["guidance"], st["detail"], st["written_by"] = st["detail"], detail, "model"
                    else:
                        st["written_by"] = "rules"
            kept = sum(1 for ph in sk["phases"] for st in ph["steps"] if st.get("written_by") == "model" and st["detail"] != st.get("guidance"))
            kept += sum(1 for ph, (_, _, _, default) in zip(sk["phases"], PHASES) if ph["summary"] != default)
            generated_by = (f"{settings['model_name']} via {settings['model_endpoint']}" if kept
                            else f"Jade rules ({settings['model_name']} added nothing that passed the checks)")
    sk["generated_by"] = generated_by
    with db.tx() as c:
        c.execute("INSERT OR REPLACE INTO plans(project_id, scan_id, data, generated_by, created_at) VALUES(?,?,?,?,?)",
                  (project_id, scan_id, json.dumps(sk), generated_by, db.now()))
    return sk


def get(project_id: str) -> dict | None:
    s = risk.latest_scan(project_id)
    if not s:
        return None
    r = db.conn().execute("SELECT data FROM plans WHERE project_id=? AND scan_id=?", (project_id, s["id"])).fetchone()
    return json.loads(r["data"]) if r else None
