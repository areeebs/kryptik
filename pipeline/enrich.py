"""Derived fields for actor reports and vulnerability remediation. Standard library only.

Everything here is computed from public text (MITRE ATT&CK descriptions, CISA KEV
entries). Industries and origins are read from the wording of those descriptions,
so the UI labels them as "per MITRE text" and never as ground truth.
"""
from __future__ import annotations

import re

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

INDUSTRIES = {
    "Government": r"government|ministr(?:y|ies)|diplomat|embass|political|public sector",
    "Defense and aerospace": r"defen[cs]e|aerospace|military|armed forces",
    "Financial services": r"financial|bank(?:s|ing)?\b|cryptocurrenc|crypto\b|fintech|payment|insurance",
    "Healthcare": r"health ?care|hospital|pharmaceutic|medical|biotech|vaccine",
    "Energy and utilities": r"\benergy\b|\boil\b|\bgas\b|utilit(?:y|ies)|power grid|nuclear|electric(?:al|ity)",
    "Telecommunications": r"telecom|\bISPs?\b|mobile operator",
    "Technology": r"technology|software|IT services|managed service|cloud provider|semiconductor|supply chain",
    "Education and research": r"education|universit|academic|research|think tank",
    "Manufacturing": r"manufactur|industrial|automotive",
    "Media and entertainment": r"\bmedia\b|journalis|entertainment|gaming|news organi",
    "Transportation": r"transport|aviation|airline|shipping|maritime|logistic",
    "Retail and hospitality": r"retail|hospitality|hotel|casino|e-commerce",
    "Civil society": r"non-?profit|\bNGOs?\b|human rights|activist|dissident|civil society",
    "Critical infrastructure": r"critical infrastructure|\bICS\b|SCADA|water (?:system|treatment|utilit)",
}
_IND = {k: re.compile(v, re.I) for k, v in INDUSTRIES.items()}

ORIGINS = [
    ("China", r"Chinese|\bChina\b|\bPRC\b|People's Republic of China"),
    ("Russia", r"Russia"),
    ("Iran", r"\bIran"),
    ("North Korea", r"\bDPRK\b|North Korea|Democratic People's Republic of Korea"),
    ("Vietnam", r"Vietnam"),
    ("India", r"\bIndia(?:n)?-based|\bIndian\b"),
    ("Pakistan", r"Pakistan"),
    ("Turkey", r"Turk(?:ey|ish)"),
    ("Israel", r"Israel"),
    ("Belarus", r"Belarus"),
    ("Lebanon", r"Lebanon|Lebanese"),
    ("Palestine", r"Palestin"),
    ("Nigeria", r"Nigeria"),
]
_ORI = [(n, re.compile(p, re.I)) for n, p in ORIGINS]

MOTIVES = [
    ("Espionage", r"espionage|intelligence collection|intelligence gathering"),
    ("Financial gain", r"financially[- ]motivated|financial gain|ransomware|criminal|monetary|extortion"),
    ("Destruction", r"destructive|wiper|sabotage|disrupt"),
    ("Hacktivism", r"hacktivis"),
]
_MOT = [(n, re.compile(p, re.I)) for n, p in MOTIVES]


def actor_profile(text: str):
    """Return industries [(name, count)], origin or None, motives [name]."""
    inds = []
    for name, rx in _IND.items():
        n = len(rx.findall(text))
        if n:
            inds.append((name, n))
    inds.sort(key=lambda x: (-x[1], x[0]))
    origin, best = None, 10**9
    for name, rx in _ORI:
        m = rx.search(text)
        if m and m.start() < best:
            origin, best = name, m.start()
    motives = [n for n, rx in _MOT if rx.search(text)]
    return inds[:6], origin, motives


def find_cves(*texts):
    out = []
    for t in texts:
        for c in CVE_RE.findall(t or ""):
            c = c.upper()
            if c not in out:
                out.append(c)
    return out


# ----------------------------------------------------------------------------
# Vulnerabilities
# ----------------------------------------------------------------------------
VULN_TYPES = [
    ("Remote code execution", r"remote code execution|code injection|command injection|arbitrary code|os command", "T1190"),
    ("Authentication bypass", r"authentication bypass|improper authentication|missing authentication|auth(?:entication)? bypass", "T1190"),
    ("Privilege escalation", r"privilege escalation|elevation of privilege|local privilege", "T1068"),
    ("Deserialization", r"deserializ", "T1190"),
    ("SQL injection", r"sql injection", "T1190"),
    ("Path traversal", r"path traversal|directory traversal", "T1190"),
    ("Memory corruption", r"use[- ]after[- ]free|buffer overflow|out-of-bounds|memory corruption|heap|stack-based", "T1203"),
    ("Cross-site scripting", r"cross-site scripting|\bxss\b", "T1189"),
    ("Information disclosure", r"information disclosure|sensitive information|credential", "T1552"),
    ("Security feature bypass", r"security feature bypass|bypass", "T1562"),
    ("Server-side request forgery", r"server-side request forgery|\bssrf\b", "T1190"),
    ("File upload", r"file upload|unrestricted upload", "T1190"),
]
_VT = [(n, re.compile(p, re.I), t) for n, p, t in VULN_TYPES]

EDGE = re.compile(r"firewall|vpn|gateway|router|netscaler|fortinet|fortios|palo alto|pan-os|ivanti|citrix|"
                  r"sonicwall|cisco asa|big-ip|f5|exchange|sharepoint|confluence|jira|vcenter|esxi", re.I)


def classify_vuln(name: str, desc: str, vendor: str = "", product: str = ""):
    text = f"{name} {desc}"
    for label, rx, tech in _VT:
        if rx.search(text):
            return label, tech
    return "Other", None


def patch_guidance(v: dict, vtype: str, tech: str | None, hunt_ids):
    """Plain steps built from the CISA required action plus generic, safe hardening."""
    steps = []
    product = f'{v.get("vendor") or "the vendor"} {v.get("product") or ""}'.strip()
    action = (v.get("action") or "").strip()
    steps.append(f"Apply the vendor fix for {product}. " + (f"CISA's required action: {action}" if action else
                 "Follow the vendor advisory."))
    if v.get("due"):
        steps.append(f"CISA federal deadline: {v['due']}. Treat it as your target if the product is internet facing.")
    exposed = bool(EDGE.search(f'{v.get("vendor","")} {v.get("product","")} {v.get("name","")}'))
    if exposed:
        steps.append("This looks like internet facing or edge software. Check it is not exposed to the internet while you wait "
                     "to patch, and review logs back to the date it was first exploited.")
    if vtype in ("Remote code execution", "Deserialization", "File upload", "Path traversal", "SQL injection",
                 "Authentication bypass", "Server-side request forgery"):
        steps.append("Restrict network access to the affected service, put it behind a VPN or an allow list, "
                     "and inspect web or application logs for the exploit pattern.")
    if vtype == "Privilege escalation":
        steps.append("Limit local access to trusted users and watch for new admin accounts and services.")
    if v.get("ransom"):
        steps.append("CISA reports use in ransomware campaigns. Verify offline backups and review recent "
                     "access to this system first.")
    steps.append("If it cannot be patched, follow the vendor's mitigation or stop using the product, as CISA advises.")
    hid = None
    if tech and tech in hunt_ids:
        hid = tech
    return steps, hid
