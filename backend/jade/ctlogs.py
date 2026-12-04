"""Certificate inventory from Certificate Transparency logs (crt.sh).

For a website scan Jade asks crt.sh which unexpired certificates have been logged for the domain and its subdomains,
dedupes them, summarises issuers, expiries and wildcard use, and downloads a capped sample of the certificates
themselves to read key types, key sizes and signature algorithms (the crt.sh JSON list does not carry them).

Safety and robustness:
- netguard opens exactly the public addresses crt.sh resolves to, on port 443, only while this lookup runs;
- every request has a timeout; the list query is retried once; any failure returns status "unavailable" and the
  website scan carries on without a certificate inventory;
- results are capped (rows read, certificates sampled) and only public log data is used.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import socket
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import ExitStack
from urllib.parse import quote

from . import netguard

CRT_HOST = "crt.sh"
CS_HOST = "api.certspotter.com"
# Tight caps so a website scan stays near 30 s: crt.sh gets the first part of the budget, Cert Spotter the reserve.
LIST_TIMEOUT = float(os.environ.get("JADE_CT_TIMEOUT", "10"))
TOTAL_BUDGET = float(os.environ.get("JADE_CT_BUDGET", "22"))
CS_RESERVE = float(os.environ.get("JADE_CT_FALLBACK_S", "9"))  # Cert Spotter default budget when called on its own
CS_PAGES = int(os.environ.get("JADE_CT_FALLBACK_PAGES", "2"))
MAX_ROWS = int(os.environ.get("JADE_CT_MAX_ROWS", "20000"))
SAMPLE = int(os.environ.get("JADE_CT_SAMPLE", "24"))
UA = {"User-Agent": "Jade-PQC-Readiness/1.0 (+https://jade-fr.vercel.app)"}


class CTError(Exception):
    pass


def _open_crtsh(stack: ExitStack, host: str = CRT_HOST):
    """Open exactly the public addresses of one log host on 443 in netguard, for the life of `stack` only."""
    from .siteprobe import is_public_ip
    try:
        infos = netguard.raw_getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise CTError(f"{host} could not be resolved")
    ips = sorted({i[4][0] for i in infos})
    if not ips or not all(is_public_ip(ip) for ip in ips):
        raise CTError(f"{host} resolved to an address Jade will not connect to")
    for ip in ips:
        stack.enter_context(netguard.allow_target(ip, 443))
    return ips


def _parse_time(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    try:
        return dt.datetime.fromisoformat(s.replace("Z", "")).replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def _names(row: dict) -> list[str]:
    raw = (row.get("name_value") or "") + "\n" + (row.get("common_name") or "")
    return sorted({n.strip().lower() for n in raw.split("\n") if n.strip()})


def _issuer_short(name: str) -> str:
    parts = dict(p.strip().split("=", 1) for p in (name or "").split(",") if "=" in p)
    o, cn = parts.get("O"), parts.get("CN")
    return f"{o} ({cn})" if o and cn else (o or cn or name or "unknown")


_RSA_HINT = re.compile(r"(^|[^A-Z])(Y?R\d{1,2}|WR\d|GTS CA 1[CD]\d)($|[^A-Z0-9])|\bRSA\b")
_EC_HINT = re.compile(r"(^|[^A-Z])(Y?E\d{1,2}|WE\d|GTS CA 1P\d)($|[^A-Z0-9])|\b(ECC|ECDSA|EC)\b")


def key_hint(issuer_name: str) -> str | None:
    """Key family the issuing intermediate implies (for example Let's Encrypt R13 issues for RSA keys, E7 for ECDSA keys).
    An inference from the issuer name only; the sampled certificates give the measured view."""
    parts = dict(p.strip().split("=", 1) for p in (issuer_name or "").split(",") if "=" in p)
    cn = parts.get("CN", "")
    if _EC_HINT.search(cn):
        return "ECDSA"
    if _RSA_HINT.search(cn):
        return "RSA"
    return None


def summarise(rows: list[dict], domain: str, now: dt.datetime | None = None) -> dict:
    """Dedupe crt.sh rows (a precertificate and its final certificate share issuer and serial) and summarise them."""
    now = now or dt.datetime.now(dt.timezone.utc)
    domain = domain.lower().strip(".")
    seen: dict[tuple, dict] = {}
    for r in rows[:MAX_ROWS]:
        names = [n for n in _names(r) if n == domain or n.endswith("." + domain)]
        if not names:
            continue
        na = _parse_time(r.get("not_after"))
        if na and na < now:
            continue
        key = (r.get("issuer_ca_id"), (r.get("serial_number") or "").lower() or r.get("id"))
        cur = seen.get(key)
        if cur is None or int(r.get("id") or 0) > int(cur.get("id") or 0):
            seen[key] = {**r, "_names": names, "_na": na}
    certs = sorted(seen.values(), key=lambda r: (r.get("not_before") or ""), reverse=True)
    issuers = Counter(_issuer_short(c.get("issuer_name")) for c in certs)
    wild = [c for c in certs if any(n.startswith("*.") for n in c["_names"])]
    in30 = [c for c in certs if c["_na"] and c["_na"] < now + dt.timedelta(days=30)]
    in90 = [c for c in certs if c["_na"] and c["_na"] < now + dt.timedelta(days=90)]
    lifetimes = []
    for c in certs:
        nb = _parse_time(c.get("not_before"))
        if nb and c["_na"]:
            lifetimes.append((c["_na"] - nb).days)
    nxt = min((c["_na"] for c in certs if c["_na"]), default=None)
    hints = Counter(key_hint(c.get("issuer_name")) or "unknown" for c in certs)
    return {
        "certs": certs,
        "total": len(certs),
        "unique_names": len({n for c in certs for n in c["_names"]}),
        "wildcards": len(wild),
        "wildcard_names": sorted({n for c in wild for n in c["_names"] if n.startswith("*.")})[:20],
        "issuers": [{"name": k, "count": v} for k, v in issuers.most_common(12)],
        "issuer_count": len(issuers),
        "expiring_30d": len(in30),
        "expiring_90d": len(in90),
        "next_expiry": nxt.isoformat().replace("+00:00", "Z") if nxt else None,
        "max_lifetime_days": max(lifetimes, default=None),
        "median_lifetime_days": sorted(lifetimes)[len(lifetimes) // 2] if lifetimes else None,
        "key_families_inferred": dict(hints.most_common()),
    }


def choose_sample(certs: list[dict], n: int = SAMPLE) -> list[dict]:
    """Newest certificate per issuer first, then newest per distinct leading name, up to n."""
    out, ids = [], set()
    for key in (lambda c: c.get("issuer_ca_id"), lambda c: (c["_names"] or [""])[0]):
        groups = set()
        for c in certs:
            k = key(c)
            if k in groups or c.get("id") in ids:
                continue
            groups.add(k)
            out.append(c)
            ids.add(c.get("id"))
            if len(out) >= n:
                return out
    return out


def describe_pem(pem: bytes) -> dict | None:
    from cryptography import x509
    from .rules.certs import _key_info
    try:
        cert = x509.load_pem_x509_certificate(pem)
    except ValueError:
        try:
            cert = x509.load_der_x509_certificate(pem)
        except ValueError:
            return None
    try:
        alg, size = _key_info(cert.public_key())
    except Exception:
        alg, size = "unknown", None
    try:
        h = cert.signature_hash_algorithm
        hname = h.name.upper().replace("SHA", "SHA-") if h else None
    except Exception:
        hname = None
    oid_name = getattr(cert.signature_algorithm_oid, "_name", None) or cert.signature_algorithm_oid.dotted_string
    return {"key_algorithm": alg, "key_size": size, "signature_algorithm": oid_name, "signature_hash": hname}


def lookup_crtsh(domain: str, client=None, now: dt.datetime | None = None, budget: float | None = None,
                 list_budget: float | None = None) -> dict:
    """Query crt.sh for domain and subdomains. Never raises: returns status ok or unavailable."""
    import httpx

    started = time.time()
    budget = budget or TOTAL_BUDGET
    attempts = []
    with ExitStack() as stack:
        try:
            if client is None:
                _open_crtsh(stack)
                client = stack.enter_context(httpx.Client(timeout=httpx.Timeout(LIST_TIMEOUT, connect=5.0), headers=UA,
                                                          trust_env=False, follow_redirects=False))
            rows = None
            for attempt in range(2):
                t = time.time()
                try:
                    left = (list_budget or budget) - (time.time() - started)
                    if left < 2:
                        break
                    r = client.get(f"https://{CRT_HOST}/?q={quote(domain)}&output=json&exclude=expired",
                                   timeout=httpx.Timeout(min(LIST_TIMEOUT, left), connect=min(5.0, left)))
                    if r.status_code == 200:
                        rows = json.loads(r.text or "[]")
                        attempts.append({"status": 200, "ms": int((time.time() - t) * 1000)})
                        break
                    attempts.append({"status": r.status_code, "ms": int((time.time() - t) * 1000)})
                except (httpx.HTTPError, ValueError) as e:
                    attempts.append({"status": type(e).__name__, "ms": int((time.time() - t) * 1000)})
                if time.time() - started + 3 > (list_budget or budget):
                    break
                time.sleep(1.0)
            if rows is None:
                return {"status": "unavailable", "source": "crt.sh", "domain": domain, "attempts": attempts,
                        "reason": "crt.sh did not answer in time or returned an error, so the certificate inventory was skipped. "
                                  "Run the scan again later to include it."}
            if not isinstance(rows, list):
                rows = []
            s = summarise(rows, domain, now)
            sample = choose_sample(s["certs"])
            described: dict[int, dict] = {}

            def fetch(c):
                left = budget - (time.time() - started)
                if left < 3:
                    return c, None
                try:
                    rr = client.get(f"https://{CRT_HOST}/?d={int(c['id'])}", timeout=min(6.0, left))
                    return c, (describe_pem(rr.content) if rr.status_code == 200 else None)
                except (httpx.HTTPError, ValueError):
                    return c, None

            with ThreadPoolExecutor(max_workers=8) as ex:
                for fut in as_completed([ex.submit(fetch, c) for c in sample]):
                    c, d = fut.result()
                    if d:
                        described[c["id"]] = d
        except CTError as e:
            return {"status": "unavailable", "source": "crt.sh", "domain": domain, "reason": str(e), "attempts": attempts}
    key_types = Counter(f"{d['key_algorithm']}-{d['key_size']}" if d.get("key_size") else d["key_algorithm"] for d in described.values())
    sig_algs = Counter(d["signature_algorithm"] for d in described.values())
    out_certs = []
    for c in sample:
        d = described.get(c["id"]) or {}
        out_certs.append({
            "crtsh_id": c["id"], "common_name": c.get("common_name"), "names": c["_names"][:8], "name_count": len(c["_names"]),
            "issuer": _issuer_short(c.get("issuer_name")), "serial": c.get("serial_number"),
            "not_before": c.get("not_before"), "not_after": c.get("not_after"),
            "wildcard": any(n.startswith("*.") for n in c["_names"]),
            "key_algorithm": d.get("key_algorithm"), "key_size": d.get("key_size"),
            "signature_algorithm": d.get("signature_algorithm"), "signature_hash": d.get("signature_hash"),
            "url": f"https://crt.sh/?id={c['id']}",
        })
    res = {k: v for k, v in s.items() if k != "certs"}
    return {"status": "ok", "source": "crt.sh", "domain": domain, **res,
            "queried_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "sampled": len(described), "sample_requested": len(sample), "key_types": dict(key_types.most_common()),
            "signature_algorithms": dict(sig_algs.most_common()), "certificates": out_certs, "attempts": attempts,
            "duration_ms": int((time.time() - started) * 1000),
            "note": "Unexpired certificates logged in Certificate Transparency for the domain and its subdomains. Key types and "
                    "signature algorithms come from a sample of the newest certificate per issuer and per name."}


# ------------------------------------------------------------------ Cert Spotter fallback

_CURVE_BITS = {"P-256": 256, "P-384": 384, "P-521": 521}
_CS_KEY = {"rsa": "RSA", "ecdsa": "ECDSA", "ed25519": "Ed25519", "dsa": "DSA"}


def _cs_rows(items: list[dict]) -> list[dict]:
    """Cert Spotter issuances in the crt.sh row shape that summarise() reads."""
    rows = []
    for it in items:
        if not isinstance(it, dict):
            continue
        names = [n for n in (it.get("dns_names") or []) if isinstance(n, str)]
        iss = it.get("issuer") or {}
        pk = it.get("pubkey") or {}
        rows.append({"id": str(it.get("id") or ""), "name_value": "\n".join(names), "common_name": names[0] if names else "",
                     "issuer_name": iss.get("name") or iss.get("friendly_name") or "", "issuer_ca_id": iss.get("pubkey_sha256") or iss.get("name"),
                     "serial_number": it.get("tbs_sha256") or it.get("cert_sha256") or it.get("id"),
                     "not_before": it.get("not_before"), "not_after": it.get("not_after"),
                     "_key": _CS_KEY.get(str(pk.get("type") or "").lower(), str(pk.get("type") or "") or None),
                     "_bits": pk.get("bit_length") or _CURVE_BITS.get(str(pk.get("curve") or "")), "_sha256": it.get("cert_sha256"), "_revoked": bool(it.get("revoked"))})
    return rows


def lookup_certspotter(domain: str, client=None, now: dt.datetime | None = None, budget: float | None = None) -> dict:
    """Cert Spotter (SSLMate) public issuances API, unauthenticated. Returns key type and size for every certificate,
    so nothing is inferred. Used only when crt.sh fails. Never raises."""
    import httpx

    started = time.time()
    budget = budget or CS_RESERVE
    attempts: list[dict] = []
    items: list[dict] = []
    partial = False
    with ExitStack() as stack:
        try:
            if client is None:
                _open_crtsh(stack, CS_HOST)
                client = stack.enter_context(httpx.Client(timeout=httpx.Timeout(budget, connect=4.0), headers=UA,
                                                          trust_env=False, follow_redirects=False))
            after = None
            for page in range(max(1, CS_PAGES)):
                left = budget - (time.time() - started)
                if left < 1.5:
                    partial = partial or page > 0
                    break
                params = [("domain", domain), ("include_subdomains", "true"), ("expand", "dns_names"), ("expand", "issuer"),
                          ("expand", "pubkey")]
                if after:
                    params.append(("after", after))
                t = time.time()
                try:
                    r = client.get(f"https://{CS_HOST}/v1/issuances", params=params, timeout=httpx.Timeout(left, connect=min(4.0, left)))
                except httpx.HTTPError as e:
                    attempts.append({"source": "certspotter", "status": type(e).__name__, "ms": int((time.time() - t) * 1000)})
                    break
                attempts.append({"source": "certspotter", "status": r.status_code, "ms": int((time.time() - t) * 1000)})
                if r.status_code != 200:
                    break
                try:
                    batch = json.loads(r.text or "[]")
                except ValueError:
                    break
                if not isinstance(batch, list) or not batch:
                    break
                items += batch
                nxt = 'rel="next"' in (r.headers.get("link") or "")
                if not nxt:
                    break
                after = str(batch[-1].get("id") or "")
                if page == CS_PAGES - 1:
                    partial = True
        except CTError as e:
            return {"status": "unavailable", "source": "certspotter", "domain": domain, "reason": str(e), "attempts": attempts}
    if not items:
        return {"status": "unavailable", "source": "certspotter", "domain": domain, "attempts": attempts,
                "reason": "Cert Spotter did not answer in time or returned an error."}
    rows = _cs_rows(items)
    s = summarise(rows, domain, now)
    certs = s["certs"]
    key_types = Counter(f"{c['_key']}-{c['_bits']}" if c.get("_bits") else c["_key"] for c in certs if c.get("_key"))
    sample = choose_sample(certs)
    out_certs = [{
        "crtsh_id": c["id"], "common_name": c.get("common_name"), "names": c["_names"][:8], "name_count": len(c["_names"]),
        "issuer": _issuer_short(c.get("issuer_name")), "serial": None,
        "not_before": c.get("not_before"), "not_after": c.get("not_after"),
        "wildcard": any(n.startswith("*.") for n in c["_names"]),
        "key_algorithm": c.get("_key"), "key_size": c.get("_bits"), "signature_algorithm": None, "signature_hash": None,
        "url": f"https://crt.sh/?sha256={c['_sha256']}" if c.get("_sha256") else f"https://sslmate.com/certspotter/",
    } for c in sample]
    res = {k: v for k, v in s.items() if k != "certs"}
    # Cert Spotter reports the key of every certificate, so the families are measured rather than inferred.
    fams = Counter((c.get("_key") or "unknown") for c in certs)
    res["key_families_inferred"] = {}
    return {"status": "ok", "source": "certspotter", "domain": domain, **res,
            "queried_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "sampled": len(certs), "sample_requested": len(certs), "key_types": dict(key_types.most_common()),
            "key_families_measured": dict(fams.most_common()), "signature_algorithms": {}, "certificates": out_certs,
            "attempts": attempts, "partial": partial, "duration_ms": int((time.time() - started) * 1000),
            "note": ("Unexpired certificates logged in Certificate Transparency for the domain and its subdomains, from Cert Spotter "
                     "(crt.sh was unavailable). Key types are reported for every certificate; signature algorithms are not."
                     + (" Only the first pages of results were read, so counts are a lower bound." if partial else ""))}


HEDGE_S = float(os.environ.get("JADE_CT_HEDGE_S", "6"))


def lookup(domain: str, client=None, now: dt.datetime | None = None, budget: float | None = None, cs_client=None) -> dict:
    """crt.sh first. If crt.sh fails, or has not answered within HEDGE_S seconds, Cert Spotter is asked as well and the
    first good answer wins (crt.sh preferred when both arrive). Never raises and never runs past `budget`.
    With a test `client` and no `cs_client`, the fallback is not attempted."""
    from concurrent.futures import FIRST_COMPLETED, wait
    started = time.time()
    budget = budget or TOTAL_BUDGET
    ex = ThreadPoolExecutor(max_workers=2)
    try:
        f1 = ex.submit(lookup_crtsh, domain, client, now, budget, max(4.0, budget - 3))
        done, _ = wait([f1], timeout=HEDGE_S)
        if f1 in done and (f1.result().get("status") == "ok" or (client is not None and cs_client is None)):
            return f1.result()
        if client is not None and cs_client is None:
            return f1.result(timeout=max(0.1, budget - (time.time() - started)))
        left = budget - (time.time() - started)
        if left < 3:
            return f1.result() if f1.done() else _unavailable(domain, [])
        f2 = ex.submit(lookup_certspotter, domain, cs_client, now, left - 0.5)
        pending = {f1, f2}
        first_bad = []
        while pending:
            rem = budget - (time.time() - started)
            if rem <= 0:
                break
            done, pending = wait(pending, timeout=rem, return_when=FIRST_COMPLETED)
            for f in done:
                r = f.result()
                if r.get("status") == "ok":
                    if f is f2:
                        r["attempts"] = ((f1.result().get("attempts") or []) if f1.done() else []) + r.get("attempts", [])
                        r["fallback_from"] = "crt.sh"
                    return r
                first_bad += r.get("attempts") or []
        return _unavailable(domain, first_bad)
    finally:
        ex.shutdown(wait=False, cancel_futures=True)


def _unavailable(domain: str, attempts: list) -> dict:
    return {"status": "unavailable", "source": "crt.sh", "domain": domain, "attempts": attempts,
            "reason": "Certificate logs (crt.sh and Cert Spotter) did not answer in time, so the certificate inventory was skipped. "
                      "Run the scan again later to include it."}


# ------------------------------------------------------------------ evidence and findings

def evidence_lines(ct: dict) -> list[str]:
    d = ct.get("domain", "")
    if ct.get("status") != "ok":
        return [f"# Certificate Transparency inventory for {d} (crt.sh)", f"status: unavailable", f"reason: {ct.get('reason', '')}"]
    src = "Cert Spotter" if ct.get("source") == "certspotter" else "crt.sh"
    lines = [f"# Certificate Transparency inventory for {d} and subdomains ({src}, unexpired), queried {ct['queried_at']}",
             f"certificates: {ct['total']}", f"distinct names: {ct['unique_names']}",
             f"wildcard certificates: {ct['wildcards']}" + (f" ({', '.join(ct['wildcard_names'][:6])})" if ct["wildcard_names"] else ""),
             f"issuers: {ct['issuer_count']}: " + "; ".join(f"{i['name']} x{i['count']}" for i in ct["issuers"][:8]),
             f"expiring within 30 days: {ct['expiring_30d']}", f"expiring within 90 days: {ct['expiring_90d']}",
             f"next expiry: {ct['next_expiry'] or 'none'}",
             f"longest validity: {ct['max_lifetime_days']} days",
             f"sampled certificates: {ct['sampled']} of {ct['total']}",
             ("key families across all certificates (measured): " + ", ".join(f"{k} x{v}" for k, v in ct.get("key_families_measured", {}).items())
              if ct.get("key_families_measured") else
              "key families across all certificates (inferred from issuer): " + ", ".join(f"{k} x{v}" for k, v in ct.get("key_families_inferred", {}).items())),
             "key types in sample: " + (", ".join(f"{k} x{v}" for k, v in ct["key_types"].items()) or "none read"),
             "signature algorithms in sample: " + (", ".join(f"{k} x{v}" for k, v in ct["signature_algorithms"].items()) or "none read"),
             "# sampled certificates"]
    for c in ct["certificates"]:
        lines.append(f"cert {c['crtsh_id']} cn={c['common_name']} key={c.get('key_algorithm') or '?'}"
                     f"{'-' + str(c['key_size']) if c.get('key_size') else ''} sig={c.get('signature_algorithm') or '?'} "
                     f"issuer={c['issuer']} not_after={(c.get('not_after') or '')[:10]} wildcard={str(c['wildcard']).lower()}")
    return lines


def candidates(ct: dict, path: str, lines: list[str]):
    """Aggregate findings (one per key type, plus weak signatures, wildcards, short expiry, issuer spread)."""
    from .rules.base import Candidate, baseline
    out = []
    if ct.get("status") != "ok" or not ct.get("total"):
        return out

    def line_of(prefix):
        return next((i for i, l in enumerate(lines, 1) if l.startswith(prefix)), 1)

    def add(rule, needle, **kw):
        n = line_of(needle)
        kw.setdefault("confidence", 0.95)
        out.append(Candidate(rule_id=rule, file=path, line_start=n, line_end=n, language="config", category="certificate",
                             snippet=lines[n - 1][:240], **kw))

    sampled = ct.get("sampled") or 0
    groups: dict[tuple, int] = {}
    if ct.get("source") == "certspotter":  # key type known for every certificate
        for k, n in (ct.get("key_types") or {}).items():
            alg, _, bits = k.partition("-")
            groups[(alg, int(bits) if bits.isdigit() else None)] = n
    else:
        for c in ct["certificates"]:
            if c.get("key_algorithm"):
                groups[(c["key_algorithm"], c.get("key_size"))] = groups.get((c["key_algorithm"], c.get("key_size")), 0) + 1
    for (alg, size), n in sorted(groups.items(), key=lambda kv: -kv[1]):
        algo = "ECDSA" if alg == "ECDSA" else "RSA" if alg == "RSA" else alg
        qv, sev, hndl = baseline(algo, "signature", size if algo in ("RSA", "DSA") else None)
        label = f"{algo}-{size}" if size else algo
        add(f"ct.key.{algo.lower()}", "key types in sample", algorithm=algo, usage="signature", key_size=size,
            title=f"Public certificates use {label} keys ({n} of {sampled} {'read' if ct.get('source') == 'certspotter' else 'sampled'})", quantum_vulnerable=qv, severity=sev, hndl_risk=hndl,
            message=(f"Certificate Transparency logs show {ct['total']} unexpired certificates for {ct['domain']} and its subdomains. "
                     f"{n} of the {sampled} {'read' if ct.get('source') == 'certspotter' else 'sampled'} carry {label} keys"
                     + (", which a large quantum computer could forge signatures for. Server authentication is not exposed to "
                        "harvest-now-decrypt-later, so this follows key exchange in priority." if qv else ".")),
            suggested_fix=("Keep certificate lifetimes short and automated so the move to ML-DSA (FIPS 204) certificates is a "
                           "reissue rather than a project once public CAs offer them."
                           + (" Reissue keys under 2048 bits now." if algo == "RSA" and size and size < 2048 else "")),
            protocol="TLS", library="X.509", extra={"source": ct.get("source", "crt.sh"), "count": n, "sampled": sampled})
    sampled_fams = {a for a, _ in groups}
    # Families seen only through the issuer-name inference (the sample is capped and crt.sh is often slow): labelled as inferred
    for fam, n in (ct.get("key_families_inferred") or {}).items():
        if fam not in ("RSA", "ECDSA") or fam in sampled_fams:
            continue
        if True:
            qv, sev, hndl = baseline(fam, "signature", None)
            add(f"ct.key.{fam.lower()}", "key families across all certificates", algorithm=fam, usage="signature",
                title=f"Public certificates use {fam} keys ({n} of {ct['total']}, inferred from the issuing CA)",
                quantum_vulnerable=qv, severity=sev, hndl_risk=hndl, protocol="TLS", library="X.509",
                message=(f"Certificate Transparency logs show {ct['total']} unexpired certificates for {ct['domain']}. The downloaded "
                         f"sample did not include this key family, so it is inferred from the issuing intermediate: {n} look like "
                         f"{fam} certificates. {fam} signatures are quantum-vulnerable, but server authentication is not exposed to "
                         "harvest-now-decrypt-later, so this follows key exchange in priority."),
                suggested_fix="Keep certificate lifetimes short and automated so the move to ML-DSA (FIPS 204) certificates is a "
                              "reissue rather than a project once public CAs offer them.",
                confidence=0.7, extra={"source": ct.get("source", "crt.sh"), "count": n, "inferred": True})
    weak = [c for c in ct["certificates"] if (c.get("signature_hash") or "").upper() in ("SHA-1", "MD5")]
    if weak:
        add("ct.sig.sha1", "signature algorithms in sample", algorithm="RSA-SHA1", usage="signature", title=f"Certificates signed with SHA-1 ({len(weak)})",
            quantum_vulnerable=True, severity="high", hndl_risk=10, protocol="TLS", library="X.509",
            message="Some logged certificates are signed with SHA-1, which is broken for collision resistance.",
            suggested_fix="Reissue these certificates with SHA-256 or stronger signatures.", extra={"source": ct.get("source", "crt.sh")})
    if ct["wildcards"]:
        main = max(groups, key=groups.get)[0] if groups else "RSA"
        add("ct.wildcard", "wildcard certificates", algorithm="ECDSA" if main == "ECDSA" else "RSA", usage="signature",
            title=f"Wildcard certificates in use ({ct['wildcards']})", quantum_vulnerable=True, severity="low", hndl_risk=5,
            protocol="TLS", library="X.509",
            message=(f"{ct['wildcards']} unexpired wildcard certificates cover names such as {', '.join(ct['wildcard_names'][:3])}. "
                     "One key shared across many hosts widens the blast radius of a compromise and makes rotation to new "
                     "algorithms harder to stage."),
            suggested_fix="Prefer per-service certificates from automated issuance so keys and algorithms can be rotated host by host.",
            extra={"source": ct.get("source", "crt.sh")})
    if ct["expiring_30d"]:
        add("ct.expiry", "expiring within 30 days", algorithm="RSA", usage="signature", title=f"{ct['expiring_30d']} certificates expire within 30 days",
            quantum_vulnerable=True, severity="low" if (ct.get("median_lifetime_days") or 999) <= 100 else "medium", hndl_risk=0,
            protocol="TLS", library="X.509",
            message=(f"{ct['expiring_30d']} logged certificates expire within 30 days (next on {(ct['next_expiry'] or '')[:10]}). "
                     "With short automated lifetimes this is normal; otherwise check renewals are in hand."),
            suggested_fix="Confirm automated renewal covers these names, and use each renewal to review key type and size.",
            extra={"source": ct.get("source", "crt.sh")})
    if ct["issuer_count"] >= 3:
        add("ct.issuers", "issuers", algorithm="Classical PKI library", usage="other",
            title=f"Certificates come from {ct['issuer_count']} issuing CAs", quantum_vulnerable=True, severity="info", hndl_risk=0,
            protocol="TLS", library="X.509",
            message=(f"Certificates for this domain come from {ct['issuer_count']} issuing CAs. Each CA will offer post-quantum "
                     "certificates on its own timeline, so the migration needs a per-CA view."),
            suggested_fix="Record which teams request certificates from which CA and consolidate where practical.",
            extra={"source": ct.get("source", "crt.sh")})
    return out
