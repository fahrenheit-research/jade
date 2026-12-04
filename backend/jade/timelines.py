"""Published post-quantum transition timelines, shown as reference context next to the migration plan.

Verified 4 December 2026 against the primary sources listed in each entry. These are guidance for planning only:
Jade does not assess conformance with any of them.
"""
from __future__ import annotations

VERIFIED_ON = "2026-12-04"

TIMELINES = {
    "verified_on": VERIFIED_ON,
    "note": ("Reference dates from published government guidance, to help sequence the plan. They are context for planning, "
             "not an assessment of conformance. Check the source documents for the scope that applies to you."),
    "sources": [
        {
            "id": "nist-ir-8547",
            "name": "NIST IR 8547, Transition to Post-Quantum Cryptography Standards",
            "status": "Final, published 27 October 2026 (initial public draft November 2024)",
            "url": "https://csrc.nist.gov/pubs/ir/8547/final",
            "milestones": [
                {"date": "After 2030", "year": 2030, "label": "Quantum-vulnerable public-key algorithms deprecated",
                 "detail": "RSA, ECDSA, EdDSA, DH, ECDH and MQV become deprecated under NIST standards. The November 2024 draft "
                           "proposed deprecating 112-bit RSA and ECC after 2030; the final report deprecates all quantum-vulnerable "
                           "public-key cryptography after 2030."},
                {"date": "2030", "year": 2030, "label": "112-bit symmetric standards disallowed",
                 "detail": "NIST symmetric standards at the 112-bit security level (for example three-key 3DES) are disallowed."},
                {"date": "After 2035", "year": 2035, "label": "Quantum-vulnerable public-key algorithms disallowed",
                 "detail": "Their use is disallowed under NIST standards and guidelines. 2035 remains the overall federal migration goal set by NSM-10."},
            ],
        },
        {
            "id": "eo-14412",
            "name": "Executive Order 14412 and OMB M-26-15 (US federal systems)",
            "status": "As summarised in NIST IR 8547 (October 2026)",
            "url": "https://csrc.nist.gov/pubs/ir/8547/final",
            "milestones": [
                {"date": "2 January 2030", "year": 2030, "label": "TLS 1.3 support required",
                 "detail": "Agencies must support TLS 1.3 no later than this date (EO 14306 and OMB M-26-15)."},
                {"date": "31 December 2030", "year": 2030, "label": "Post-quantum key establishment for high value assets",
                 "detail": "High value assets and high impact systems adopt post-quantum key establishment."},
                {"date": "31 December 2031", "year": 2031, "label": "Post-quantum signatures for high value assets",
                 "detail": "The same systems adopt post-quantum digital signatures."},
            ],
        },
        {
            "id": "cnsa-2",
            "name": "NSA CNSA 2.0 (US National Security Systems)",
            "status": "CNSA 2.0 FAQ version 2.2, October 2026",
            "url": "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF",
            "milestones": [
                {"date": "1 January 2027", "year": 2027, "label": "CNSA 2.0 algorithms in new acquisitions",
                 "detail": "Required in all new National Security System acquisitions; new deployments expected to use CNSA 2.0."},
                {"date": "31 December 2030", "year": 2030, "label": "Equipment without CNSA 2.0 phased out",
                 "detail": "Equipment and services that cannot support CNSA 2.0 are phased out unless an exception is granted."},
                {"date": "31 December 2031", "year": 2031, "label": "CNSA 2.0 algorithms mandated",
                 "detail": "ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384 or SHA-512 for full quantum resistance in National Security Systems."},
                {"date": "2035", "year": 2035, "label": "NSM-10 goal",
                 "detail": "All National Security Systems quantum-resistant, the goal set by National Security Memorandum 10."},
            ],
        },
    ],
}


def phase_context(phase_key: str) -> list[str]:
    """Short reference lines for a plan phase, by its key."""
    by_phase = {
        "quick_wins": ["NIST disallows 112-bit symmetric standards such as three-key 3DES in 2030."],
        "hybrid_tls": ["US federal high value assets: post-quantum key establishment by 31 December 2030 (EO 14412).",
                       "CNSA 2.0: new National Security System acquisitions from 1 January 2027."],
        "signatures_pki": ["NIST IR 8547: quantum-vulnerable signatures deprecated after 2030, disallowed after 2035.",
                       "US federal high value assets: post-quantum signatures by 31 December 2031."],
        "long_tail": ["NIST IR 8547: all quantum-vulnerable public-key cryptography disallowed after 2035."],
    }
    return by_phase.get(phase_key, [])


TIMELINES["by_phase"] = {k: phase_context(k) for k in ("quick_wins", "hybrid_tls", "signatures_pki", "long_tail")}
