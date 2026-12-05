"""Two prompt formats per track (A: JSON contract, numbered 'NNNN: ' lines; B: line-oriented contract, <file> tags, 'N<TAB>' lines)."""
import json

CONVENTIONS = """Reporting conventions:
- Report a finding where an algorithm is selected or configured: an API call, a constant or enum passed to a crypto API, or a configuration directive. Do not report imports, comments, log text, or strings that never reach a crypto API.
- One finding per line per algorithm. Report each weak or quantum-vulnerable algorithm on the line that selects it; a multi-line call may be reported on any of its lines.
- Report post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA, hybrid groups such as X25519MLKEM768) as informational findings.
- Do not report HMAC with SHA-1, hashes created with usedforsecurity=False, SHA-256 or stronger hashes, AES-GCM, ChaCha20-Poly1305, or protocol minimums of TLS 1.2 or higher. HMAC with MD5 is reported as MD5.
- Use these algorithm names: RSA, ECDSA, ECDH, EC (elliptic-curve key of unknown use), DH, DSA, Ed25519, Ed448, X25519, X448, DES, 3DES, RC4, RC2, Blowfish, AES-ECB, MD5, MD4, SHA-1, SSLv2, SSLv3, TLSv1.0, TLSv1.1, SSHv1, IKEv1, NULL-CIPHER, EXPORT-CIPHER, ANON-KEX, ML-KEM, HYBRID-KEM, ML-DSA, SLH-DSA.
- key_size is the key or modulus size in bits (curve size for elliptic curves), or null when not determinable. Resolve constants, configuration files and wrapper-function arguments; when several values reach one call, report the smallest. Use library defaults when a size is omitted."""

CATS = "category is one of qv_public_key, weak_symmetric, weak_hash, weak_protocol, pqc_present."


def render_A(files):
    out = []
    for f in files:
        out.append(f"### FILE: {f['path']}")
        for i, l in enumerate(f["content"].split("\n")[:-1] if f["content"].endswith("\n") else f["content"].split("\n"), 1):
            out.append(f"{i:4d}: {l}")
        out.append("")
    return "\n".join(out)


def render_B(files):
    out = []
    for f in files:
        out.append(f'<file path="{f["path"]}">')
        lines = f["content"].split("\n")
        if f["content"].endswith("\n"):
            lines = lines[:-1]
        for i, l in enumerate(lines, 1):
            out.append(f"{i}\t{l}")
        out.append("</file>")
    return "\n".join(out)


def detection(files, kind):
    what = {"code": "source code", "config": "configuration files", "cert": "certificate and keystore metadata (OpenSSL text dumps or keytool listings; hex blocks are elided)"}[kind]
    a = (f"You are a cryptography auditor preparing a post-quantum migration inventory. Find every use of quantum-vulnerable, weak, or post-quantum cryptography in the {what} below.\n\n"
         f"{CONVENTIONS}\n\nAnswer with JSON only, in this shape:\n"
         '{"findings": [{"file": "path", "line_start": 12, "line_end": 12, "algorithm": "RSA", "key_size": 2048, "category": "qv_public_key", '
         '"quantum_vulnerable": true, "severity": "high", "usage": "key-exchange"}]}\n'
         f"{CATS} Return {{\"findings\": []}} if there is nothing to report.\n\n{render_A(files)}")
    b = (f"Task: crypto inventory for a quantum-readiness review. Read the {what} and list each cryptographic finding.\n\n{CONVENTIONS}\n\n"
         "Output one finding per line in exactly this form, then a final line END:\n"
         "path:LINE | ALGORITHM | KEY_SIZE_OR_- | CATEGORY\n"
         f"(LINE may be a range such as 14-16; {CATS}) If there is nothing to report, output only END.\n\n{render_B(files)}")
    return {"A": a, "B": b}


def cert_inventory(files):
    a = ("You are inventorying certificates for a post-quantum migration. For every certificate or keystore entry in the material below, report its subject common name, "
         "public-key algorithm, key size, whether its signature uses a weak hash (SHA-1 or MD5), and whether its key is quantum-vulnerable. Also list findings for weak or "
         "quantum-vulnerable keys and weak signature hashes, on the line where each certificate or entry begins (for keytool listings: the 'Subject Public Key Algorithm' line for keys "
         "and the 'Signature algorithm name' line for hashes).\n\n"
         "Key algorithm names: RSA, ECDSA, Ed25519, Ed448, DSA, ML-DSA, SLH-DSA. Key size in bits (curve size for ECDSA), null for EdDSA, ML-DSA and SLH-DSA.\n\n"
         'Answer with JSON only: {"certificates": [{"subject_cn": "...", "key_algorithm": "RSA", "key_size": 2048, "weak_signature_hash": "SHA-1" or null, '
         '"quantum_vulnerable": true}], "findings": [{"file": "...", "line_start": 1, "line_end": 1, "algorithm": "RSA", "key_size": 2048}]}\n\n' + render_A(files))
    b = ("Certificate inventory. For each certificate or keystore entry below, write one line:\n"
         "CERT | subject CN | key algorithm | key size or - | weak signature hash (SHA-1, MD5 or -) | quantum vulnerable (yes/no)\n"
         "Then list findings (weak or quantum-vulnerable keys, weak signature hashes) one per line as: path:LINE | ALGORITHM | KEY_SIZE_OR_- , using the line where the certificate "
         "begins ('Certificate:' line) or, for keytool listings, the 'Subject Public Key Algorithm' line (keys) and the 'Signature algorithm name' line (hashes). Finish with END.\n"
         "Key algorithm names: RSA, ECDSA, Ed25519, Ed448, DSA, ML-DSA, SLH-DSA.\n\n" + render_B(files))
    return {"A": a, "B": b}


def cbom(files):
    a = ("Produce a Cryptography Bill of Materials (CBOM) for the project below as a CycloneDX 1.6 JSON document. Include one component of type \"cryptographic-asset\" per distinct "
         "algorithm (with key size where known) or legacy protocol version found, with cryptoProperties (assetType \"algorithm\" or \"protocol\") and evidence.occurrences giving file and line. "
         "Name algorithm assets with the algorithm and key size, for example \"RSA-2048\", \"ECDH-256\", \"3DES\", \"ML-KEM\". Follow the reporting conventions:\n"
         f"{CONVENTIONS}\n\nReturn only the JSON document.\n\n" + render_A(files))
    b = ("Generate a CycloneDX CBOM (bomFormat \"CycloneDX\", specVersion \"1.6\") listing the cryptographic assets used by these files. Use cryptographic-asset components with "
         "cryptoProperties.assetType set to algorithm or protocol, name each algorithm asset like \"RSA-3072\" or \"SHA-1\", and record occurrences (location, line). "
         f"Conventions:\n{CONVENTIONS}\n\nPut the JSON inside <cbom> and </cbom> tags.\n\n" + render_B(files))
    return {"A": a, "B": b}


def hndl(policy, text, ids):
    a = (f"Rank these systems by harvest-now-decrypt-later (HNDL) risk for post-quantum migration planning.\n\nPolicy: {policy}\n\n{text}\n\n"
         'Answer with JSON only: {"ranking": ["highest-risk system id", "..."], "scores": {"system id": score}}. Use the exact system names.')
    b = (f"Migration triage. Policy: {policy}\n\nSystems:\n{text}\n\nList every system from highest to lowest risk, one per line, as 'N. System name'. Nothing else.")
    return {"A": a, "B": b}


def patch(item_patch, files):
    note = " The fix must use a post-quantum or hybrid key exchange (for example X25519MLKEM768 or ML-KEM)." if item_patch.get("need_hybrid") else ""
    a = (f"Patch the file {item_patch['target']} so that it no longer uses weak or quantum-vulnerable cryptography, using NIST post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA) "
         f"or hybrids where public-key cryptography is needed, and modern symmetric primitives (AES-256-GCM, SHA-256 or stronger, TLS 1.2+).{note} Keep the public interface: "
         f"{item_patch['interface']}. Hidden tests check behaviour, so the code must still compile and work. Runtime: Python 3.12 with cryptography 46+, Node.js 22, Go 1.24, Java 21, "
         "OpenSSL 3.5. Return the complete patched file in one fenced code block.\n\n" + render_A(files))
    b = (f"Security fix request.{note} Rewrite {item_patch['target']} to remove weak and quantum-vulnerable crypto (migrate to ML-KEM / ML-DSA / hybrids, AES-256-GCM, SHA-256+, "
         f"TLS 1.2 or later) while keeping this interface: {item_patch['interface']}. It must build and pass the existing tests (Python 3.12 + cryptography, Node 22, Go 1.24, Java 21, "
         "OpenSSL 3.5). Output the full new file between <patched_file> and </patched_file>.\n\n" + render_B(files))
    return {"A": a, "B": b}


def explain(e, split):
    if split == "val":
        card = json.dumps({"algorithm": e["algorithm"], "usage": e["usage"], "code": e["context_line"], "system": e["system"]})
        a = f"Explain this finding to an engineering lead in 4 to 6 sentences: why it is a risk (classical and quantum), and what to migrate to.\nFinding: {card}"
        b = f"Finding card:\n- algorithm: {e['algorithm']}\n- usage: {e['usage']}\n- seen in {e['system']}: `{e['context_line']}`\nWrite a short risk explanation and the recommended replacement."
    else:
        a = f"An auditor reviewing {e['system']} asks about this line:\n`{e['context_line']}`\nWhat is the cryptographic risk, including any quantum risk, and what should it be changed to? Answer in one paragraph."
        b = f"Q (auditor, {e['system']}): Is `{e['context_line']}` acceptable for a post-quantum readiness review? If not, why not, and what is the replacement? Keep it brief."
    return {"A": a, "B": b}
