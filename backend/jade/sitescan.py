"""Turn a website probe into Jade findings, a bundle and a plain-English explanation."""
from __future__ import annotations

import json
import re
import shutil
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import httpx

from . import ctlogs, db, model, plan, risk, schema
from .rules.base import Candidate, baseline
from .rules.certs import _cert_candidates


def evidence_files(site: dict) -> dict[str, list[str]]:
    """Plain-text evidence the finding detail view shows as 'source'. One file per area, under the domain."""
    f = site["facts"]
    d = site["domain"]
    tls = [f"# TLS handshake evidence for {d} ({site['ip']}:443), probed {site['scanned_at'][:19]}Z",
           *(f"{k}: {'offered' if on else 'refused'}" for k, on in f["tls_versions"].items()),
           f"hybrid post-quantum groups accepted: {', '.join(f['pq_groups']) or 'none'}",
           f"group chosen for a client offering X25519MLKEM768, x25519, secp256r1: {f['negotiated_group'] or 'unknown'}",
           f"negotiated cipher suite: {f['negotiated_cipher'] or 'unknown'}",
           f"legacy 3DES or RC4 suite accepted: {f['weak_cipher'] or 'no'}",
           f"static RSA key exchange suite accepted: {f['rsa_key_exchange'] or 'no'}"]
    certs = [f"# Certificate chain presented by {d}"]
    for i, c in enumerate(f["chain"]):
        certs.append(f"[{i}] subject={c['subject']} issuer={c['issuer']} key={c['key_algorithm']}"
                     f"{'-' + str(c['key_size']) if c.get('key_size') else ''}{' ' + c['curve'] if c.get('curve') else ''} "
                     f"signature={c['signature_algorithm']} not_after={c['not_after'][:10]} ca={str(c['is_ca']).lower()}")
    certs.append(f"chain validates against public roots: {'yes' if f['chain_valid'] else 'no (' + str(f['chain_error']) + ')'}")
    http = [f"# HTTP response headers from HEAD https://{d}/", f"status: {f.get('http_status') or 'no response'}"]
    for k in ("strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy",
              "permissions-policy", "server"):
        http.append(f"{k}: {f['headers'].get(k, '(not set)')}")
    out = {f"{d}/tls-handshake.txt": tls, f"{d}/certificate-chain.txt": certs, f"{d}/http-headers.txt": http}
    if site.get("ct"):
        out[f"{d}/ct-certificates.txt"] = ctlogs.evidence_lines(site["ct"])
    return out


def _line(lines: list[str], needle: str) -> int:
    for i, l in enumerate(lines, start=1):
        if l.startswith(needle):
            return i
    return 1


def candidates(site: dict, files: dict[str, list[str]]) -> list[Candidate]:
    f = site["facts"]
    d = site["domain"]
    tls_path, cert_path, http_path = f"{d}/tls-handshake.txt", f"{d}/certificate-chain.txt", f"{d}/http-headers.txt"
    tls, http = files[tls_path], files[http_path]
    out: list[Candidate] = []

    def add(rule, path, lines, needle, **kw):
        n = _line(lines, needle)
        kw.setdefault("snippet", lines[n - 1])
        out.append(Candidate(rule_id=rule, file=path, line_start=n, line_end=n, **kw))

    common = dict(language="tls", category="config", protocol="TLS", library=None, confidence=1.0)
    if f["hybrid_pq"]:
        add("site.pq_kex", tls_path, tls, "hybrid post-quantum", algorithm="X25519MLKEM768", usage="key_exchange",
            title=f"Hybrid post-quantum key exchange offered on {d}",
            message=f"{d} accepts {', '.join(f['pq_groups'])}. Clients that support it get key exchange that resists a future quantum "
                    "computer, so traffic recorded today stays private.",
            suggested_fix="Keep X25519MLKEM768 enabled and preferred; keep classical X25519 only as a fallback for older clients.",
            quantum_vulnerable=False, severity="info", hndl_risk=0, **common)
        if not f.get("pq_negotiated"):
            add("site.pq_not_preferred", tls_path, tls, "group chosen", algorithm="TLS classical key exchange", usage="key_exchange",
                title=f"Classical group preferred over the hybrid group on {d}",
                message=f"When a client offers both, {d} picks {f['negotiated_group']} rather than the hybrid ML-KEM group, so most "
                        "sessions still use quantum-vulnerable key exchange.",
                suggested_fix="Offer X25519MLKEM768 first in the server's group preference order, keep X25519 as fallback.",
                quantum_vulnerable=True, severity="medium", hndl_risk=60, **common)
    else:
        add("site.classical_kex", tls_path, tls, "hybrid post-quantum", algorithm="TLS classical key exchange", usage="key_exchange",
            title=f"No post-quantum key exchange on {d}",
            message=f"{d} negotiates only classical key exchange ({f['negotiated_group'] or 'elliptic-curve Diffie-Hellman'}). Traffic "
                    "recorded today could be decrypted once a large quantum computer exists (harvest now, decrypt later).",
            suggested_fix="Offer X25519MLKEM768 first, keep X25519 as fallback. With OpenSSL 3.5 or a CDN that supports it this is "
                          "usually a configuration change.",
            quantum_vulnerable=True, severity="high", hndl_risk=85, **common)
    for ver in ("TLS 1.0", "TLS 1.1"):
        if f["tls_versions"].get(ver):
            qv, sev, hndl = baseline(ver, "key_exchange", None)
            add(f"site.{ver.replace(' ', '').replace('.', '').lower()}", tls_path, tls, ver, algorithm=ver, usage="key_exchange",
                title=f"{ver} still accepted on {d}",
                message=f"{d} still accepts {ver}. It is deprecated (RFC 8996), relies on MD5 and SHA-1 in the handshake and cannot "
                        "carry post-quantum key exchange.",
                suggested_fix="Disable TLS 1.0 and TLS 1.1; allow TLS 1.3 (TLS 1.2 minimum) with a hybrid post-quantum group.",
                quantum_vulnerable=qv, severity="high" if sev == "critical" else sev, hndl_risk=hndl, **common)
    if not f["tls_versions"].get("TLS 1.3"):
        add("site.no_tls13", tls_path, tls, "TLS 1.3", algorithm="TLS classical key exchange", usage="key_exchange",
            title=f"TLS 1.3 not offered on {d}",
            message="TLS 1.3 is not offered. Hybrid post-quantum key exchange is only defined for TLS 1.3, so this is a prerequisite.",
            suggested_fix="Enable TLS 1.3 alongside TLS 1.2, then add X25519MLKEM768.",
            quantum_vulnerable=True, severity="high", hndl_risk=80, **common)
    if f["weak_cipher"]:
        add("site.weak_ciphers", tls_path, tls, "legacy 3DES", algorithm="3DES" if "3DES" in f["weak_cipher"] else "RC4",
            usage="encryption", title=f"Legacy cipher suite accepted on {d}",
            message=f"{d} accepts {f['weak_cipher']}, a legacy suite that is weak today (Sweet32 for 3DES, keystream biases for RC4).",
            suggested_fix="Allow AEAD suites only: AES-256-GCM, AES-128-GCM or ChaCha20-Poly1305.",
            quantum_vulnerable=False, severity="high", hndl_risk=60, **common)
    if f["rsa_key_exchange"]:
        add("site.rsa_kex", tls_path, tls, "static RSA", algorithm="RSA", usage="key_exchange",
            title=f"Static RSA key exchange accepted on {d}",
            message=f"{d} accepts {f['rsa_key_exchange']}. RSA key transport has no forward secrecy: one stolen or quantum-recovered "
                    "server key decrypts every recorded session that used it.",
            suggested_fix="Remove RSA key transport suites and keep ECDHE suites with a hybrid ML-KEM group (X25519MLKEM768) on TLS 1.3.",
            quantum_vulnerable=True, severity="high", hndl_risk=85, **common)

    # Certificates: reuse the repository certificate rules on the presented chain.
    for i, meta in enumerate(f["chain"]):
        where = f"{d} presents" if i == 0 else f"The chain of {d} includes"
        for c in _cert_candidates(cert_path, meta, where, line=i + 2):
            if i > 0 and c.rule_id == "cert.key" and c.severity == "high":
                c.severity = "medium"  # public CA roots and intermediates are managed by the CA, not by the site owner
            out.append(c)
    if not f["chain_valid"] and f["chain"]:
        leaf = f["chain"][0]
        n = len(f["chain"]) + 2
        out.append(Candidate(rule_id="site.chain_invalid", file=cert_path, line_start=n, line_end=n, language="certificate",
                             category="certificate", algorithm=leaf["key_algorithm"], usage="signature",
                             title=f"Certificate chain does not validate for {d}",
                             message=f"The chain does not validate against public roots ({f['chain_error']}). Browsers warn and automated "
                                     "clients refuse to connect.",
                             suggested_fix="Serve a valid, current certificate with the full intermediate chain from a public CA.",
                             key_size=leaf.get("key_size"), library="X.509", protocol="X.509", quantum_vulnerable=True,
                             severity="high", hndl_risk=10, confidence=1.0, snippet=files[cert_path][n - 1]))
    days = f.get("days_to_expiry")
    if days is not None and 0 <= days < 30 and f["chain"]:
        leaf = f["chain"][0]
        out.append(Candidate(rule_id="site.expiry_soon", file=cert_path, line_start=2, line_end=2, language="certificate",
                             category="certificate", algorithm=leaf["key_algorithm"], usage="signature",
                             title=f"Certificate for {d} expires in {days} days",
                             message=f"The certificate expires on {leaf['not_after'][:10]}.",
                             suggested_fix="Renew now and automate renewal (ACME), which also eases the later move to ML-DSA certificates.",
                             key_size=leaf.get("key_size"), library="X.509", protocol="X.509", quantum_vulnerable=True,
                             severity="medium" if days < 14 else "low", hndl_risk=0, confidence=1.0, snippet=files[cert_path][1]))

    hcommon = dict(language="http", category="config", protocol="HTTPS", library=None, confidence=1.0, quantum_vulnerable=False)
    hsts = f.get("hsts")
    if not hsts:
        add("site.hsts_missing", http_path, http, "strict-transport-security", algorithm="HSTS", usage="other",
            title=f"HSTS not set on {d}",
            message="Without Strict-Transport-Security a first visit can be downgraded to plain HTTP, which bypasses any TLS "
                    "improvement, including post-quantum key exchange.",
            suggested_fix="Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response.",
            severity="medium", hndl_risk=20, **hcommon)
    else:
        m = re.search(r"max-age=\"?(\d+)", hsts, re.I)
        if (int(m.group(1)) if m else 0) < 15552000:
            add("site.hsts_short", http_path, http, "strict-transport-security", algorithm="HSTS", usage="other",
                title=f"Short HSTS max-age on {d}", message="HSTS is set but its max-age is under six months.",
                suggested_fix="Raise the HSTS max-age to at least 31536000 (one year).", severity="low", hndl_risk=10, **hcommon)
    if f.get("missing_headers"):
        add("site.headers", http_path, http, "content-security-policy" if "Content-Security-Policy" in f["missing_headers"] else "x-",
            algorithm="Security headers", usage="other", title=f"Security headers missing on {d}",
            message="Missing: " + ", ".join(f["missing_headers"]) + ". These are not part of the post-quantum grade but harden the "
                    "site against classical attacks such as clickjacking and content sniffing.",
            suggested_fix="Add Content-Security-Policy, X-Content-Type-Options: nosniff, a frame-ancestors policy and Referrer-Policy.",
            severity="low", hndl_risk=0, **hcommon)
    if site.get("ct") and f"{d}/ct-certificates.txt" in files:
        out += ctlogs.candidates(site["ct"], f"{d}/ct-certificates.txt", files[f"{d}/ct-certificates.txt"])
    return out


EXPLAIN_PROMPT = """You are Jade, the post-quantum readiness reviewer from Fahrenheit Research.
You are given the results of a public TLS check of one website. Write a plain-English explanation for a non-specialist reader:
two short paragraphs, 90 to 160 words in total. Say what the grade means, what matters most for quantum risk (key exchange first,
certificates later), and the two or three most useful next steps for this site. Only state facts present in the results.
British spelling. Formal tone. Do not use em dashes or the tilde character. Write percentages with the % symbol.
Never use the words "certified" or "compliant"; this is readiness guidance only.
Reply with one JSON object: {"explanation": "..."}"""


def rule_explanation(site: dict) -> str:
    f = site["facts"]
    todo = [c for c in site["checks"] if c["status"] in ("fail", "warn")]
    first = (f"{site['domain']} scores {site['score']} out of 100, grade {site['grade']}. {site['summary']}")
    steps = " ".join(f"{c['title']}: {c['explanation']}" for c in todo[:3]) or "No changes are needed beyond keeping the configuration current."
    return f"{first}\n\n{steps}"


def explanation_ok(site: dict, text: str) -> bool:
    t = (text or "").strip()
    if len(t) < 120 or len(t) > 2000:
        return False
    if re.search(r"\b(certified|compliant)\b|\u2014|~", t, re.I):
        return False
    pq = site["facts"]["hybrid_pq"]
    # Must not claim post-quantum protection the site does not have.
    if not pq and re.search(r"(already|is|are)\s+(using|offering|offers|supports?)\s+(hybrid\s+)?post-quantum", t, re.I):
        return False
    if re.search(r"\bgrade\s+([A-F])\b", t) and re.search(r"\bgrade\s+([A-F])\b", t).group(1) != site["grade"]:
        return False
    return True


def model_explanation(client: model.ModelClient, site: dict) -> str | None:
    brief = {k: site[k] for k in ("domain", "grade", "score", "summary")}
    brief["checks"] = [{k: c[k] for k in ("title", "status", "value")} for c in site["checks"]]
    msgs = [{"role": "system", "content": EXPLAIN_PROMPT}, {"role": "user", "content": json.dumps(brief, indent=1)}]
    sch = {"type": "object", "properties": {"explanation": {"type": "string"}}, "required": ["explanation"], "additionalProperties": False}
    for _ in range(2):
        try:
            raw = client.chat(msgs, sch, "jade_site", max_tokens=1500)
            obj = schema.parse_json_strict(model.strip_think(raw))
            text = schema.sanitise(str(obj.get("explanation", ""))).replace("\u2014", ", ").replace("~", "about ")
            if explanation_ok(site, text):
                return text.strip()
        except Exception:
            continue
    return None


def build_bundle(site: dict, settings: dict, emit=lambda e: None) -> dict:
    """Ephemeral database run: findings (with optional model review), risk systems, plan, bundle."""
    from .hosted import export_bundle  # late import to avoid a cycle
    files = evidence_files(site)
    cands = candidates(site, files)
    tmp = Path(tempfile.mkdtemp(prefix="jade-site-"))
    try:
        for rel, lines in files.items():
            p = tmp / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("\n".join(lines) + "\n")
        with db.ephemeral():
            pid = db.new_id("prj")
            name = f"{site['domain']} (website)"
            with db.tx() as c:
                c.execute("INSERT INTO projects(id, name, source_type, source_path, created_at) VALUES(?,?,?,?,?)",
                          (pid, name, "folder", str(tmp), db.now()))
            project = db.row(db.conn().execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone())
            sid = db.new_id("scan")
            use_model = bool(settings.get("model_enabled"))
            with db.tx() as c:
                c.execute("INSERT INTO scans(id, project_id, status, phase, started_at, model_name, model_used, files_found, files_scanned, "
                          "candidates) VALUES(?,?,?,?,?,?,?,?,?,?)",
                          (sid, pid, "running", "model" if use_model else "aggregating", db.now(), settings["model_name"], int(use_model),
                           len(files), len(files), len(cands)))
            emit({"type": "progress", "phase": "model" if use_model else "aggregating", "files_found": len(files),
                  "files_scanned": len(files), "candidates": len(cands), "log": f"{len(site['checks'])} checks, {len(cands)} findings"})
            client = model.ModelClient(settings) if use_model else None
            results = []
            calls = 0
            explanation, explained_by = None, "rules"
            try:
                def work(c: Candidate):
                    if not client:
                        return c, model.rules_only(c)
                    text = (tmp / c.file).read_text() if c.category != "certificate" else None
                    o = model.review(client, c, text.splitlines() if text else [], text)
                    # Website findings are measured facts: the model explains them but does not re-grade or dismiss them.
                    o["finding"]["severity"], o["finding"]["hndl_risk"] = c.severity, c.hndl_risk
                    o["finding"]["quantum_vulnerable"] = c.quantum_vulnerable
                    if o["source"] == "model" and o["status"] in ("rejected", "needs_review"):
                        o["status"], o["note"] = "open", None
                    return c, o
                with ThreadPoolExecutor(max_workers=max(1, int(settings.get("model_concurrency", 8)))) as ex:
                    futs = [ex.submit(work, c) for c in cands]
                    if client:
                        fut_explain = ex.submit(model_explanation, client, site)
                    for fu in as_completed(futs):
                        c, o = fu.result()
                        results.append((c, o))
                        calls += o["calls"]
                        emit({"type": "progress", "reviewed": len(results)})
                    if client:
                        explanation = fut_explain.result()
                        calls += 1
                        if explanation:
                            explained_by = "model"
            finally:
                if client:
                    client.close()
            if not explanation:
                explanation = rule_explanation(site)
            order = {c.id: i for i, c in enumerate(cands)}
            results.sort(key=lambda r: order.get(r[0].id, 0))
            stats = {"needs_review": sum(1 for _, o in results if o["status"] == "needs_review"),
                     "rejected": sum(1 for _, o in results if o["status"] == "rejected")}
            # A website finding is a measured fact, so a model "not cryptography" verdict never hides it.
            with db.tx() as conn:
                for c, o in results:
                    status = "open" if o["status"] == "rejected" else o["status"]
                    conn.execute(
                        "INSERT OR REPLACE INTO findings(id, scan_id, project_id, fingerprint, data, status, status_reason, system, rule_id, "
                        "title, source, snippet, extra, model_note) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (c.id, sid, pid, c.fingerprint, json.dumps(o["finding"]), status, None, site["domain"], c.rule_id, c.title,
                         o["source"], c.snippet, json.dumps(c.extra), o["note"]))
                conn.execute("INSERT OR REPLACE INTO systems(project_id, name, data_lifetime_years, internet_exposure, edited) VALUES(?,?,?,?,?)",
                             (pid, site["domain"], 5.0, 100, 0))
                conn.execute("UPDATE scans SET status='completed', phase='planning', finished_at=?, reviewed=?, findings=?, model_calls=?, "
                             "needs_review=?, rejected=0 WHERE id=?", (db.now(), len(results), len(results), calls, stats["needs_review"], sid))
            risk.ensure_systems(pid, sid)
            emit({"type": "progress", "phase": "planning", "log": "Building the migration plan"})
            try:
                plan.generate(pid, sid, settings)
            except Exception as e:
                emit({"type": "progress", "log": f"Plan generation failed: {str(e)[:120]}"})
            with db.tx() as conn:
                conn.execute("UPDATE scans SET phase='done' WHERE id=?", (sid,))
            b = export_bundle(project, sid, tmp)
            ct_path = f"{site['domain']}/ct-certificates.txt"
            if ct_path in files:  # certificate-category findings are skipped by export_bundle; the CT evidence is plain text
                b["sources"][ct_path] = files[ct_path]
            b["project"]["source_type"] = "website"
            b["site"] = {**site, "explanation": explanation, "explained_by": explained_by,
                         "model": settings["model_name"] if explained_by == "model" else None}
            return b
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
