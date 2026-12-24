"""Searchable detection rule library: one record per open rule, with the filters people hunt by.

Sources (metadata only, the rule bodies stay in their own repositories and every row links to the original):
  SigmaHQ rules          Detection Rule License 1.1 (credit to each rule author, kept in every record)
  Azure Sentinel rules   MIT
  Splunk detections      Apache 2.0 (Splunk security_content)
  Suricata rules         BSD (Emerging Threats Open, the BSD licensed sid range only). Only the higher value ones are kept (Critical, or naming a CVE): the full set is 50,000 rules.
Output: docs/data/rules.json, read by the Detection rules page in the browser. Standard library only.

Beyond the ATT&CK tags the rules carry, two things are worked out here so a person can search by what they care about:
  malware and tools   the ATT&CK software names (Mimikatz, Cobalt Strike, ...) found in a rule's title, description and tags
  threat actors       ATT&CK group names, and the group tags (attack.gNNNN) Sigma authors add
"""
from __future__ import annotations

import io
import re
import tarfile
import urllib.parse
from pathlib import Path

import community
import sigma

LEVELS = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SIGMA_BASE = "https://github.com/SigmaHQ/sigma/blob/master/"
SENT_BASE = "https://github.com/Azure/Azure-Sentinel/blob/master/"
SPL_BASE = "https://github.com/splunk/security_content/blob/develop/"
ET_BASE = "https://rules.emergingthreats.net/open/suricata/rules/"
ET_SEV = {"critical": "critical", "major": "high", "minor": "low", "informational": "informational"}
# ATT&CK lists some very common words and built in Windows commands as "software". Matching them would tag half the library.
COMMON = {"empire", "spark", "route", "cmd", "net", "at", "ping", "reg", "sc", "arp", "ftp", "netsh", "tasklist", "systeminfo", "netstat",
          "ipconfig", "nbtstat", "whoami", "hostname", "dsquery", "xcopy", "robocopy", "mshta", "regsvr32", "rundll32", "wmic", "bitsadmin"}
PRODUCT = {"windows": "Windows", "linux": "Linux", "macos": "macOS", "azure": "Azure", "aws": "AWS", "gcp": "Google Cloud", "m365": "Microsoft 365",
           "okta": "Okta", "github": "GitHub", "zeek": "Zeek", "cisco": "Cisco", "juniper": "Juniper", "paloalto": "Palo Alto", "fortinet": "Fortinet",
           "qualys": "Qualys", "onelogin": "OneLogin", "kubernetes": "Kubernetes", "django": "Django", "spring": "Spring", "velocity": "Velocity",
           "apache": "Apache", "nodejs": "Node.js", "python": "Python", "ruby_on_rails": "Ruby on Rails", "huawei": "Huawei", "gworkspace": "Google Workspace"}


def pretty(s: str) -> str:
    """process_creation -> Process Creation, InitialAccess -> Initial Access."""
    s = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", s.replace("_", " ").replace("-", " ")).strip()
    return " ".join(w[:1].upper() + w[1:] for w in s.split())


def day(s: str) -> str:
    m = re.match(r"^(\d{4})[-/_](\d{2})[-/_](\d{2})", str(s or "").strip())
    return f"{m.group(1)}-{m.group(2)}-{m.group(3)}" if m else ""


def block(text: str, key: str) -> str:
    """A top level text field, whether written on one line or as a | or > block."""
    m = re.search(rf"^{re.escape(key)}:[ \t]*([|>][-+]?)?[ \t]*(.*)$", text, re.M)
    if not m:
        return ""
    if not m.group(1):
        return m.group(2).strip().strip("'\"")
    tail = text[m.end():].split("\n")
    out = []
    for ln in tail[1:] if tail and tail[0] == "" else tail:
        if ln.strip() == "":
            continue
        if not ln.startswith((" ", "\t")):
            break
        out.append(ln.strip())
    return " ".join(out)


def sentinel_platform(connectors: list[str]) -> str:
    c = " ".join(connectors).lower()
    for pat, name in (("office365|m365|microsoft365|teams|sharepoint", "Microsoft 365"), ("windows|securityevents|sysmon", "Windows"),
                      ("syslog|linux", "Linux"), ("azure|aad|entra|signinlogs", "Azure"), ("aws", "AWS"), ("gcp|google", "Google Cloud"),
                      ("okta", "Okta"), ("github", "GitHub")):
        if re.search(pat, c):
            return name
    return "Microsoft Sentinel"


def sigma_records(blob: bytes) -> list[dict]:
    recs = []
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
        for m in tf:
            if not m.isfile() or not m.name.endswith(".yml"):
                continue
            rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
            if not rel.startswith(sigma.DIRS):
                continue
            f = tf.extractfile(m)
            if not f:
                continue
            r = sigma.parse_rule(f.read(200_000).decode("utf-8", "replace"))
            if not r:
                continue
            c = sigma.compact(r, rel)
            ls = r["ls"]
            prod = ls.get("product", "")
            recs.append({
                "t": c["t"], "d": (r.get("description") or "")[:240], "l": c["l"] or "medium", "g": "Sigma", "a": c["a"], "m": day(c["m"]),
                "pf": PRODUCT.get(prod.lower(), pretty(prod)) if prod else "Generic",
                "ca": pretty(ls.get("category") or ls.get("service") or "") or "Other",
                "pr": pretty(ls.get("service", "")) if ls.get("service") else "",
                "te": c["te"], "cv": c["cv"], "u": SIGMA_BASE + urllib.parse.quote(rel),
                "_tags": [t.lower() for t in r["tags"]], "_text": " ".join([c["t"], r.get("description") or "", " ".join(r["tags"]), rel]),
            })
    return recs


def sentinel_records(root: Path) -> list[dict]:
    recs = []
    for p in root.rglob("*.yaml"):
        rel = p.relative_to(root).as_posix()
        if rel.startswith(".git/") or not (rel.startswith("Detections/") or "/Analytic Rules/" in rel):
            continue
        try:
            text = p.read_text("utf-8", "replace")[:200_000]
        except OSError:
            continue
        name = community.scalar(text, "name")
        desc = block(text, "description")
        if not name or "this file is moved" in desc.lower() or "as part of content migration" in desc.lower():
            continue
        techs = [t.strip().upper() for t in community.list_items(text, "relevantTechniques") if re.match(r"^T\d{4}(\.\d{3})?$", t.strip(), re.I)]
        tactics = [pretty(t) for t in community.list_items(text, "tactics")]
        conns = re.findall(r"connectorId:[ \t]*['\"]?([A-Za-z0-9_.-]+)", text)
        sev = (community.scalar(text, "severity") or "medium").lower()
        recs.append({
            "t": name[:140], "d": desc[:240], "l": sev if sev in LEVELS else "medium", "g": "Microsoft Sentinel", "a": "Microsoft and community", "m": "",
            "pf": sentinel_platform(conns), "ca": tactics[0] if tactics else "Other", "pr": pretty(conns[0]) if conns else "",
            "te": sorted(set(techs)), "cv": sorted(set(x.upper() for x in re.findall(r"CVE-\d{4}-\d{4,}", name + " " + desc, re.I))),
            "u": SENT_BASE + urllib.parse.quote(rel), "_tags": [], "_text": name + " " + desc,
        })
    return recs


def splunk_records(root: Path) -> list[dict]:
    recs = []
    for p in (root / "detections").rglob("*.yml"):
        rel = p.relative_to(root).as_posix()
        if "/deprecated/" in rel:
            continue
        try:
            text = p.read_text("utf-8", "replace")[:200_000]
        except OSError:
            continue
        name = community.scalar(text, "name")
        if not name or community.scalar(text, "status") in ("deprecated", "experimental"):
            continue
        kind = community.scalar(text, "type")
        story = community.list_items(text, "analytic_story")
        srcs = community.list_items(text, "data_source")
        techs = [t.upper() for t in community.list_items(text, "mitre_attack_id") if re.match(r"^T\d{4}(\.\d{3})?$", t, re.I)]
        desc = block(text, "description")
        recs.append({
            "t": name[:140], "d": desc[:240], "l": {"TTP": "high", "Anomaly": "medium", "Hunting": "low", "Correlation": "high"}.get(kind, "medium"),
            "g": "Splunk", "a": (community.scalar(text, "author") or "Splunk")[:80], "m": day(community.scalar(text, "modification_date") or community.scalar(text, "creation_date")),
            "pf": pretty(community.scalar(text, "asset_type")) or "Splunk", "ca": story[0] if story else pretty(community.scalar(text, "category")) or "Other",
            "pr": srcs[0] if srcs else "", "te": sorted(set(techs)), "cv": sorted(set(x.upper() for x in community.list_items(text, "cve") if re.match(r"^CVE-\d{4}-\d{4,}$", x, re.I))),
            "u": SPL_BASE + urllib.parse.quote(rel), "_tags": [], "_text": name + " " + desc + " " + " ".join(story),
        })
    return recs


def suricata_records(blob: bytes) -> list[dict]:
    """Emerging Threats Open, keeping the rules that are rated Critical or name a CVE."""
    recs = []
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
        for m in tf:
            base = m.name.rsplit("/", 1)[-1]
            if not m.isfile() or not (base.startswith("emerging-") and base.endswith(".rules")):
                continue
            cat = base[len("emerging-"):-len(".rules")]
            if cat in ("deleted", "retired", "info", "games", "inappropriate", "chat", "p2p", "voip", "tftp", "icmp_info", "policy"):
                continue
            f = tf.extractfile(m)
            if not f:
                continue
            for ln in f.read().decode("utf-8", "replace").splitlines():
                if not ln.startswith("alert"):
                    continue
                msg = re.search(r'msg:"([^"]+)"', ln)
                sid = re.search(r"sid:(\d+);", ln)
                if not msg or not sid:
                    continue
                n = int(sid.group(1))
                if n <= 3464 or 100000000 <= n <= 100000908:
                    continue  # these ranges are GPLv2 licensed, the rest is BSD
                md = re.search(r"metadata:([^;]*);", ln)
                meta = {}
                for part in (md.group(1) if md else "").split(","):
                    k, _, v = part.strip().partition(" ")
                    if k:
                        meta.setdefault(k, []).append(v.strip())
                cves = sorted({"CVE-" + x for x in re.findall(r"reference:cve,(\d{4}-\d{4,})", ln)})
                techs = sorted({t.upper() for t in meta.get("mitre_technique_id", []) if re.match(r"^T\d{4}(\.\d{3})?$", t, re.I)})
                fam = [x.replace("_", " ") for x in meta.get("malware_family", [])]
                sev = (meta.get("signature_severity") or ["Major"])[0].lower()
                if not (sev == "critical" or cves):
                    continue
                cls = re.search(r"classtype:([a-z-]+);", ln)
                title = re.sub(r"^ET \w+ ", "", msg.group(1))[:140]
                prod = meta.get("affected_product", [""])[0].replace("_", " ")
                recs.append({
                    "t": title, "d": f"Suricata rule, sid {sid.group(1)}. {pretty(cls.group(1)) if cls else ''}" + (f" targeting {prod}" if prod else "") + ".", "l": ET_SEV.get(sev, "medium"),
                    "g": "Suricata", "a": "Emerging Threats", "m": day((meta.get("updated_at") or meta.get("created_at") or [""])[0]), "pf": "Network",
                    "ca": pretty(cat), "pr": prod, "te": techs, "cv": cves, "u": ET_BASE + base, "i": sid.group(1), "_rule": ln.strip(), "_tags": [], "_text": msg.group(1), "_fam": fam,
                })
    return recs


def matchers(actors: list[dict]):
    """(software regex, id -> name, group regex, id/alias -> name) built from the ATT&CK data the site already holds."""
    soft, sid = {}, {}
    for a in actors:
        for s in a.get("software", []):
            sid[s["id"].lower()] = s["name"]
            if len(s["name"]) >= 5 and s["name"].lower() not in COMMON:
                soft[s["name"].lower()] = s["name"]
    grp, gid = {}, {}
    for a in actors:
        gid[a["id"].lower()] = a["name"]
        for n in [a["name"]] + list(a.get("aliases") or []):
            if len(n) >= 5:
                grp[n] = a["name"]
    sre = re.compile(r"(?<![a-z0-9])(" + "|".join(re.escape(n) for n in sorted(soft, key=len, reverse=True)) + r")(?![a-z0-9])", re.I) if soft else None
    gre = re.compile(r"(?<![A-Za-z0-9])(" + "|".join(re.escape(n) for n in sorted(grp, key=len, reverse=True)) + r")(?![A-Za-z0-9])") if grp else None
    return sre, soft, sid, gre, grp, gid


def build(groups: dict, actors: list[dict], now_iso: str) -> dict:
    """groups: {language name: [records]}. Returns the library written to rules.json."""
    sre, soft, sid, gre, grp, gid = matchers(actors)
    rules, bodies = [], {}
    for recs in groups.values():
        for r in recs:
            text = r.pop("_text")
            if "_rule" in r:
                bodies[r["i"]] = r.pop("_rule")
            tags = r.pop("_tags")
            mw, ac = set(r.pop("_fam", [])), set(r.pop("_ac", []))
            for t in tags:
                m = re.match(r"^attack\.([sg]\d{4})$", t)
                if m and m.group(1) in sid:
                    mw.add(sid[m.group(1)])
                if m and m.group(1) in gid:
                    ac.add(gid[m.group(1)])
            if sre:
                mw.update(soft[x.lower()] for x in sre.findall(text))
            if gre:
                ac.update(grp[x] for x in gre.findall(text))
            r["mw"], r["ac"] = sorted(mw), sorted(ac)
            rules.append(r)
    rules.sort(key=lambda x: x["t"].lower())
    rules.sort(key=lambda x: -LEVELS.get(x["l"], 2))
    rules.sort(key=lambda x: x["m"], reverse=True)  # newest first, undated Sentinel rules last
    return {"updated": now_iso, "sources": {k: len(v) for k, v in groups.items()}, "rules": rules, "_bodies": bodies}
