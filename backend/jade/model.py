"""Model pass: talk to any OpenAI-compatible chat completions endpoint.

The placeholder is a small open model on Ollama or llama.cpp. Jade's own model
drops in later by changing the endpoint URL (and model name) in Settings.
"""
from __future__ import annotations

import json
import re
import threading

import httpx

from . import db, netguard, schema
from .rules import catalogue
from .rules.base import Candidate, patch_applies

SYSTEM_PROMPT = """You are Jade, the cryptography review model from Fahrenheit Research.
A fast rule-based scanner has flagged one location in a codebase. Describe the cryptography it uses and how risky it is.

Reply with ONE JSON object and nothing else. Fields:
- algorithm, key_size (integer or null), library, protocol (or null), usage (key_exchange, signature, encryption, hashing, random, other).
- quantum_vulnerable: true for RSA, elliptic curves (ECDSA, ECDH, X25519, Ed25519), finite-field DH and DSA. False for hashes, symmetric ciphers and post-quantum algorithms.
- severity: critical, high, medium, low or info.
- hndl_risk: 0 to 100, how exposed this is to harvest-now-decrypt-later. High for key exchange and encryption of data that is sent or stored; low for signatures and hashes.
- confidence: 0 to 1.
- rationale: two or three plain sentences for an engineer.
- is_cryptography: true if the flagged lines call or configure cryptography, whether weak or strong. false only when the match is a comment, an unrelated word or text that is not cryptography.
- suggested_fix: one or two sentences.
- patch: a small unified diff against the file (lines starting '--- a/PATH', '+++ b/PATH', '@@'), or null if a safe change needs more than a few lines.

Guidance: ML-KEM-768 (FIPS 203) for key establishment, ML-DSA-65 (FIPS 204) for signatures, SLH-DSA (FIPS 205) for long-lived roots, hybrid X25519MLKEM768 for TLS, SHA-256 or better for hashing, AES-256-GCM for symmetric encryption, at least 3072-bit RSA as an interim step.
Use British spelling. Never use the words "certified" or "compliant". Give readiness guidance only."""


class ModelError(Exception):
    pass


class ModelClient:
    def __init__(self, settings: dict):
        self.base = settings["model_endpoint"].rstrip("/")
        self.model = settings["model_name"]
        self.max_tokens = int(settings.get("max_tokens", 700))
        self.timeout = float(settings.get("request_timeout", 120))
        self._mode = "json_schema"  # falls back to json_object, then plain
        self._lock = threading.Lock()
        # Reasoning models (DeepSeek V4 on Fireworks) spend the token budget thinking unless told not to.
        # "none" keeps each review fast and inside max_tokens; set JADE_REASONING_EFFORT="" to send nothing.
        import os
        default_effort = "none" if "fireworks.ai" in self.base else ""
        self.reasoning_effort = settings.get("reasoning_effort", os.environ.get("JADE_REASONING_EFFORT", default_effort)) or None
        key = settings.get("api_key") or db.model_api_key()
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        self.has_key = bool(key)
        self.http = httpx.Client(timeout=self.timeout, headers=headers)

    def close(self):
        self.http.close()

    def _post(self, messages, response_format, max_tokens=None):
        body = {"model": self.model, "messages": messages, "temperature": 0.1, "max_tokens": max_tokens or self.max_tokens}
        if response_format:
            body["response_format"] = response_format
        if self.reasoning_effort:
            body["reasoning_effort"] = self.reasoning_effort
        r = self.http.post(f"{self.base}/chat/completions", json=body)
        netguard.note_model_request()
        if r.status_code == 400 and self.reasoning_effort and "reasoning" in r.text.lower():
            self.reasoning_effort = None  # endpoint does not accept the parameter; drop it for this client
            body.pop("reasoning_effort", None)
            r = self.http.post(f"{self.base}/chat/completions", json=body)
            netguard.note_model_request()
        if r.status_code >= 400:
            raise ModelError(f"HTTP {r.status_code}: {r.text[:300]}")
        data = r.json()
        try:
            return data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise ModelError(f"Unexpected response shape: {str(data)[:300]}")

    def chat(self, messages: list[dict], json_schema: dict | None = None, name: str = "response", max_tokens: int | None = None) -> str:
        """Ask for JSON, preferring structured output where the server supports it."""
        modes = {"json_schema": 0, "json_object": 1, "plain": 2}
        order = ["json_schema", "json_object", "plain"][modes[self._mode]:] if json_schema else ["plain"]
        last = None
        for mode in order:
            rf = None
            if mode == "json_schema":
                rf = {"type": "json_schema", "json_schema": {"name": name, "schema": json_schema, "strict": True}}
            elif mode == "json_object":
                rf = {"type": "json_object"}
            try:
                out = self._post(messages, rf, max_tokens)
                with self._lock:
                    if json_schema:
                        self._mode = mode
                return out
            except ModelError as e:
                last = e
                if "HTTP 400" not in str(e) and "HTTP 422" not in str(e):
                    raise
        raise last or ModelError("no response")

    def ping(self) -> dict:
        try:
            r = self.http.get(f"{self.base}/models", timeout=5)
            models = [m.get("id") for m in r.json().get("data", [])] if r.status_code < 400 else []
            return {"ok": r.status_code < 400, "status": r.status_code, "models": models,
                    "model_available": self.model in models if models else None}
        except Exception as e:
            return {"ok": False, "error": str(e)[:200], "models": []}


# ------------------------------------------------------------- per candidate

def _context(lines: list[str], start: int, end: int, radius: int = 10) -> str:
    lo, hi = max(1, start - radius), min(len(lines), end + radius)
    return "\n".join(f"{i:>5} {'>' if start <= i <= end else ' '} {lines[i - 1]}" for i in range(lo, hi + 1))


def build_messages(c: Candidate, lines: list[str]) -> list[dict]:
    facts = {
        "file": c.file, "lines": [c.line_start, c.line_end], "language": c.language, "category": c.category,
        "rule": c.rule_id, "rule_title": c.title, "algorithm_guess": c.algorithm, "key_size_guess": c.key_size,
        "library_guess": c.library, "protocol_guess": c.protocol, "usage_guess": c.usage,
        "severity_guess": c.severity, "hndl_guess": c.hndl_risk,
    }
    user = "Candidate:\n" + json.dumps(facts, indent=1)
    if c.category == "certificate":
        user += "\n\nCertificate metadata (private keys are never shown):\n" + json.dumps(c.extra.get("certificate") or c.snippet)
    elif lines:
        user += "\n\nCode (line numbers on the left, '>' marks the flagged lines):\n" + _context(lines, c.line_start, c.line_end)
    if c.patch:
        user += "\n\nA reference patch from the rule engine (use it, improve it, or return null):\n" + c.patch
    return [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user}]


def _merge(c: Candidate, resp: dict) -> dict:
    f = c.to_finding()
    for k in ("algorithm", "key_size", "library", "protocol", "usage", "quantum_vulnerable", "severity", "hndl_risk",
              "confidence", "rationale", "suggested_fix", "patch"):
        f[k] = resp.get(k)
    return f


def apply_guards(c: Candidate, f: dict, file_text: str | None) -> tuple[dict, list[str]]:
    """Deterministic guard rails on model output. Returns the finding and notes about what was corrected."""
    notes = []
    window = ""
    if file_text:
        ls = file_text.splitlines()
        window = "\n".join(ls[max(0, c.line_start - 4): c.line_end + 3]).lower()

    # The rule engine owns identification. The model may only fill a gap with something visible in the source.
    if f["algorithm"] != c.algorithm:
        generic = catalogue.get(c.algorithm)
        generic = generic is None or generic.family == "other"
        refined = catalogue.get(f["algorithm"])
        if generic and refined and refined.family != "other" and f["algorithm"].lower() in window:
            notes.append(f"algorithm refined from {c.algorithm} to {f['algorithm']}")
        else:
            f["algorithm"] = c.algorithm
    if c.key_size:
        f["key_size"] = c.key_size
    elif f.get("key_size") and not re.search(rf"\b{int(f['key_size'])}\b", window):
        f["key_size"] = None
    if c.usage != "other" or c.category != "code" or not f.get("usage"):
        f["usage"] = c.usage
    for k in ("library", "protocol"):
        if getattr(c, k, None):
            f[k] = getattr(c, k)

    a = catalogue.get(f["algorithm"])
    if a and f["quantum_vulnerable"] != a.quantum_vulnerable:
        f["quantum_vulnerable"] = a.quantum_vulnerable
    elif not a:
        f["quantum_vulnerable"] = c.quantum_vulnerable
    if catalogue.is_post_quantum(f["algorithm"]):
        f["quantum_vulnerable"] = False

    # Judgement fields stay within a band around the rule baseline.
    base = catalogue.severity_rank(c.severity)
    got = catalogue.severity_rank(f["severity"])
    if abs(got - base) > 1:
        clamped = catalogue.SEVERITY_ORDER[max(0, min(len(catalogue.SEVERITY_ORDER) - 1, base + (1 if got > base else -1)))]
        notes.append(f"severity moved from {f['severity']} to {clamped}")
        f["severity"] = clamped
    lo, hi = max(0, c.hndl_risk - 20), min(100, c.hndl_risk + 20)
    f["hndl_risk"] = max(lo, min(hi, int(f["hndl_risk"])))
    if f.get("patch"):
        p = f["patch"]
        if not (file_text and p.lstrip().startswith("---") and patch_applies(p, file_text)):
            notes.append("model patch did not apply cleanly; rule patch used")
            f["patch"] = c.patch
    else:
        f["patch"] = c.patch
    context = window + " " + (c.snippet or "")
    rationale = schema.sanitise(f["rationale"])
    if rationale_ok(c, rationale, context):
        f["rationale"] = rationale
    else:
        f["rationale"] = schema.sanitise(c.message)
        notes.append("model explanation conflicted with known facts; rule explanation used")
    model_fix = schema.sanitise(f["suggested_fix"])
    if fix_ok(c.suggested_fix, model_fix, c.algorithm, context):
        f["suggested_fix"] = model_fix
    else:
        f["suggested_fix"] = c.suggested_fix
        notes.append("model fix did not match Jade's guidance; rule fix used")
    return f, notes


_VULNERABLE_NAMES = sorted((a.name for a in catalogue.CATALOGUE.values() if a.quantum_vulnerable or a.classically_weak),
                           key=len, reverse=True)


_SAFE_CLAIM = re.compile(r"post-quantum|quantum[- ]safe|quantum[- ]resistant|resistant to quantum|not vulnerable to quantum|secure against quantum", re.I)
_UNSAFE_CLAIM = re.compile(r"vulnerable to quantum|susceptible to quantum|broken by (a )?quantum|quantum attacks", re.I)
_CHANGE_WORD = re.compile(r"\b(not|no|lacks?|without|replace|migrat|move|instead|should|until|add|missing|needs?)", re.I)


def _names_new_weak_algorithm(text: str, allowed: str) -> bool:
    low = allowed.lower()
    return any(re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", text) and n.lower() not in low for n in _VULNERABLE_NAMES)


def rationale_ok(c: Candidate, text: str, context: str = "") -> bool:
    """Reject a model explanation that contradicts what Jade already knows about the finding."""
    t = (text or "").strip()
    if len(t) < 30:
        return False
    if c.quantum_vulnerable:
        alg = c.algorithm.lower()
        for sentence in re.split(r"(?<=[.!?])\s+", t):
            if alg in sentence.lower() and _SAFE_CLAIM.search(sentence) and not _CHANGE_WORD.search(sentence):
                return False  # calls a quantum-vulnerable algorithm quantum-safe
    else:
        for sentence in re.split(r"(?<=[.!?])\s+", t):
            if _UNSAFE_CLAIM.search(sentence) and not re.search(r"\b(not|no|resist|safe|secure against)", sentence, re.I):
                return False  # calls something quantum-vulnerable when the catalogue says it is not
    known = f"{c.message} {c.suggested_fix} {c.algorithm} {c.key_size or ''} {context}"
    # A strong model often names related weak algorithms it can see nearby (a SHA-1 KDF next to an ECDH call, 3DES in a
    # cipher string). That is explanation, not a contradiction, so it is no longer grounds for replacing the text.
    # Nor may it call a sound classical algorithm broken today: its weakness is the quantum future, not brute force now.
    a = catalogue.get(c.algorithm)
    if (_CLASSICALLY_BROKEN.search(t) and a and not a.classically_weak and not (c.key_size and c.key_size < 2048)):
        return False
    # It must not, however, recommend a weak or quantum-vulnerable algorithm as the way forward.
    for sentence in re.split(r"(?<=[.!?])\s+", t):
        if _RECOMMEND.search(sentence) and _names_new_weak_algorithm(sentence, known) and not _REMOVE_WORD.search(sentence):
            return False
    # Figures: a strong model may cite standards, versions and years freely. Only a key size for the flagged
    # algorithm that contradicts the measured one is treated as a factual error.
    if c.key_size:
        alg = re.escape(c.algorithm)
        for m in re.finditer(rf"\b(\d{{3,5}})[- ]bit\b|{alg}[- ]?(\d{{3,5}})\b", t, re.I):
            n = m.group(1) or m.group(2)
            if n and 512 <= int(n) < int(c.key_size) and c.algorithm in ("RSA", "DH", "DSA") and n not in known:  # a larger size is usually advice; a smaller one contradicts
                return False
    return True


# Figures that appear in Jade's own guidance (standards, parameter sets, versions, sizes); a model may always cite these.
GUIDANCE_FIGURES = {"1", "2", "3", "4", "5", "203", "204", "205", "768", "1024", "512", "44", "65", "87", "25519", "448", "2048",
                    "3072", "4096", "7680", "15360", "128", "192", "256", "384", "521", "1.2", "1.3", "3.0", "3.2", "3.5", "9.0", "9.9",
                    "8996", "9370", "761", "1.1", "1.0", "2030", "2035", "6", "7", "8", "9", "10", "12", "15", "20", "30", "90", "180",
                    "365", "31536000", "800", "131", "208"}


def fix_ok(rule_fix: str, model_fix: str, algorithm: str, context: str = "") -> bool:
    """Keep a model-written fix only if it is complete, uses the rule's recommended terms and recommends nothing weak."""
    t = (model_fix or "").strip()
    if len(t) < 20 or t.count("`") % 2 or t.count("(") != t.count(")") or t[-1] not in ".)`'\"":
        return False
    terms = {x.rstrip(".,;:") for x in TECH_TOKEN.findall(rule_fix or "")} - {"TLS", "SSH", "VPN", "HSM", "KMS", "API"}
    if terms and not any(x in t for x in terms) and not _MODERN.search(t):
        return False  # ignores Jade's recommendation and recommends nothing Jade recognises as a sound replacement
    if not terms and not _MODERN.search(t) and (re.search(r"['\"`][\w.@/-]+['\"`]", t) or not _HOUSEKEEPING.search(t)):
        return False  # nothing to verify against, and it names a product or gives advice Jade cannot check
    # Version numbers are where a model invents facts ("3.10.1 adds ML-KEM"), so a dotted version must come from the
    # rule, the code or Jade's guidance. Plain figures (sizes, nonce lengths, years) are allowed.
    if any(v not in rule_fix and v not in context and v not in GUIDANCE_FIGURES for v in re.findall(r"(?<![\w.])\d+\.\d+(?:\.\d+)*", t)):
        return False
    # Key sizes are the figures that matter for safety: a recommended size must be one Jade knows to be sound.
    for m in re.finditer(r"\b(\d{3,5})[- ]?bit\b|\bRSA[- ](\d{3,5})\b", t, re.I):
        n = m.group(1) or m.group(2)
        if int(n) < 2048 and not re.search(r"\b(replace|remov|not|avoid|weak|below|under|instead)", t, re.I):
            return False  # recommends a small key
    # The fix may name a weak algorithm only to say it should go ("replace 3DES with AES-256-GCM").
    for sentence in re.split(r"(?<=[.!?])\s+", t):
        if _names_new_weak_algorithm(sentence, f"{rule_fix} {algorithm} {context}") and not _REMOVE_WORD.search(sentence):
            return False
    return True


_MODERN = re.compile(r"ML-KEM|ML-DSA|SLH-DSA|MLKEM|X25519MLKEM768|mlkem768|sntrup761|AES-256-GCM|AES-128-GCM|AES-GCM|ChaCha20|"
                     r"SHA-?256|SHA-?384|SHA-?512|SHA3|TLS ?1\.3|TLSv1\.3|TLS ?1\.2|TLSv1\.2|Tls13|Tls12|RSA-?3072|3072|secrets? (manager|store)|"
                     r"HSM|vault|rotate|RSA-PSS|Rosenpass", re.I)

_CLASSICALLY_BROKEN = re.compile(r"easy to brute[- ]?force|easily brute[- ]?forced|can be brute[- ]?forced|trivially (?:broken|cracked)|"
                                 r"already (?:broken|cracked)|broken today", re.I)
_RECOMMEND = re.compile(r"\b(recommend\w*|should (?:use|adopt|switch)|switch to|migrate to|move to|prefer\w*|upgrade to|stronger|"
                        r"better choice|instead use|use .{0,40}instead)\b", re.I)
_HOUSEKEEPING = re.compile(r"\b(remove|rotate|upgrade|update|delete|purge|pin|patch|renew|re-?issue|audit)\b", re.I)

_REMOVE_WORD = re.compile(r"\b(replace|remov|disabl|drop|avoid|retir|deprecat|phase|migrat|instead|rather than|no longer|stop|"
                          r"eliminat|exclud|switch|move|upgrad|rotat|not use|never|away from|in place of)", re.I)


def review(client: ModelClient, c: Candidate, lines: list[str], file_text: str | None) -> dict:
    """Run one candidate through the model with validation and a single retry.

    Returns dict(finding, status, source, calls, note).
    """
    messages = build_messages(c, lines)
    calls = 0
    last_err = ""
    for attempt in range(2):
        calls += 1
        try:
            raw = client.chat(messages, schema.load("model_response.schema.json"), "jade_finding")
        except (ModelError, httpx.HTTPError) as e:
            last_err = f"endpoint error: {e}"
            break
        try:
            resp = schema.parse_json_strict(strip_think(raw))
        except ValueError as e:
            last_err = f"not JSON: {e}"
            messages = messages + [{"role": "assistant", "content": raw[:2000]},
                                   {"role": "user", "content": f"That was not valid JSON ({e}). Reply again with only the JSON object."}]
            continue
        errs = schema.model_response_errors(resp)
        if not errs:
            finding = _merge(c, resp)
            errs = schema.finding_errors(finding)
        if errs:
            last_err = "; ".join(errs[:5])
            messages = messages + [{"role": "assistant", "content": raw[:2000]},
                                   {"role": "user", "content": "Your JSON did not match the schema: " + last_err
                                    + ". Reply again with only a corrected JSON object."}]
            continue
        finding, notes = apply_guards(c, finding, file_text)
        if schema.finding_errors(finding):
            last_err = "guarded finding failed schema"
            break
        status = "open"
        note = "; ".join(notes) or None
        if resp["is_cryptography"] is False:
            if c.confidence >= 0.95 or catalogue.severity_rank(c.severity) >= 3:
                status = "needs_review"
                note = "The model rejected this candidate but the rule is high-confidence; a person should decide."
            else:
                status = "rejected"
        return {"finding": finding, "status": status, "source": "model", "calls": calls, "note": note}
    finding = c.to_finding()
    finding["rationale"] = schema.sanitise(finding["rationale"])
    return {"finding": finding, "status": "needs_review", "source": "rules", "calls": calls,
            "note": f"Model output failed validation after a retry ({last_err[:300]}). Showing the rule engine's assessment."}


def rules_only(c: Candidate) -> dict:
    f = c.to_finding()
    return {"finding": f, "status": "open", "source": "rules", "calls": 0, "note": "Model pass disabled; rule engine assessment."}


def complete_plan(client: ModelClient, skeleton: dict) -> dict | None:
    """Ask the model to write the plan narrative for a deterministic skeleton."""
    brief = {"phases": [{"key": p["key"], "name": p["name"], "window": p["window"],
                         "steps": [{"title": s["title"], "guidance": s["detail"], "systems": s["systems"],
                                    "findings": s["finding_count"]} for s in p["steps"]]}
                        for p in skeleton["phases"]],
             "totals": skeleton["totals"]}
    messages = [
        {"role": "system", "content": "You are Jade, a post-quantum migration planner from Fahrenheit Research. "
         "Write clear, practical text for a migration plan. British spelling. Never use the words 'certified' or 'compliant'. "
         "Reply with one JSON object only."},
        {"role": "user", "content": "Here is the plan skeleton built from the scan. Each step has expert 'guidance' that is correct "
         "and must not be contradicted:\n" + json.dumps(brief, indent=1)
         + "\n\nReturn {\"phases\": [...]} with the same four phase keys in the same order. For each phase give a one or two "
           "sentence 'summary' naming the systems involved. For each step, in the same order, copy the 'title' unchanged and write a "
           "'detail' of one or two sentences that applies the guidance to the named systems. Keep every algorithm name, version "
           "and key size from the guidance exactly as written and do not add new numbers."},
    ]
    plan_schema = schema.load("plan.schema.json")
    for _ in range(2):
        try:
            raw = client.chat(messages, plan_schema, "jade_plan", max_tokens=max(client.max_tokens * 4, 3000))
            obj = schema.parse_json_strict(strip_think(raw))
        except Exception as e:
            messages.append({"role": "user", "content": f"Invalid reply ({str(e)[:100]}). JSON only, please."})
            continue
        errs = schema.plan_errors(obj)
        keys = [p.get("key") for p in obj.get("phases", [])] if isinstance(obj, dict) else []
        if not errs and keys == [p["key"] for p in skeleton["phases"]]:
            return obj
        messages.append({"role": "user", "content": "Schema problems: " + "; ".join(errs[:4]) + ". Reply again."})
    return None


TECH_TOKEN = re.compile(r"[A-Za-z]*[0-9][A-Za-z0-9.+-]*|[A-Z]{2,}[A-Za-z0-9-]*")


def plan_detail_ok(guidance: str, systems: list[str], detail: str) -> bool:
    """Accept a model-written step detail only if it keeps the guidance's technical terms and adds no new numbers."""
    if not detail or len(detail) < 40:
        return False
    allowed = guidance + " " + " ".join(systems)
    for tok in re.findall(r"\d+(?:\.\d+)?", detail):
        if tok not in allowed:
            return False
    terms = {t.rstrip(".,") for t in TECH_TOKEN.findall(guidance)} - {"TLS", "SSH", "VPN", "HSM", "KMS", "RSA", "DH"}
    if terms:
        kept = sum(1 for t in terms if t in detail)
        if kept < max(1, len(terms) // 2):
            return False
    return True


def phase_summary_ok(phase: dict, summary: str) -> bool:
    """Accept a model phase summary only if it says more than a step title and adds no new numbers."""
    t = (summary or "").strip()
    if len(t) < 60:
        return False
    low = t.lower()
    for st in phase["steps"]:
        if low.startswith(st["title"].lower()) or st["detail"].lower() in low:
            return False
    titles = sum(1 for st in phase["steps"] if st["title"].lower() in low)
    if len(phase["steps"]) > 1 and titles >= len(phase["steps"]) - 1:
        return False  # just a list of the step titles
    allowed = phase["summary"] + " " + " ".join(st["detail"] + " " + " ".join(st["systems"]) for st in phase["steps"])
    return all(n in allowed for n in re.findall(r"\d+(?:\.\d+)?", t))


def strip_think(text: str) -> str:
    return re.sub(r"<think>.*?</think>", "", text, flags=re.S)
