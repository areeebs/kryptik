#!/usr/bin/env python3
"""KRYPTIK data pipeline.

Pulls public threat intelligence, scores and ages indicators, maps threat
actors to ATT&CK techniques and writes static JSON for the web platform.
Standard library only.

    python3 pipeline/build.py            # full run
    python3 pipeline/build.py --offline  # rebuild from cached raw files only
"""
from __future__ import annotations

import csv
import uuid
import datetime as dt
import io
import ipaddress
import json
import math
import re
import sys
import time
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import community  # noqa: E402
import rulelib  # noqa: E402
import breaches as breachmod  # noqa: E402
import usernames as usermod  # noqa: E402
import enrich  # noqa: E402
import hunts  # noqa: E402
import news as newsmod  # noqa: E402
import digest as digestmod
import patchtuesday as patchmod
import netintel as netmod
import ransomlive as ransommod
import threatmap as tmmod
import vulninfo as vulnmod
import sigma as sigmamod

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "data"
EXPORTS = ROOT / "docs" / "exports"
HIST_PATH = ROOT / "data" / "history.json"
STATE_PATH = ROOT / "data" / "state.json"
DROP_MIN_GAP_S = 55 * 60  # Spamhaus asks that DROP is not fetched more than once an hour
UA = "kryptik/1.0 (+https://github.com/areeebs/kryptik)"

TODAY = dt.datetime.now(dt.timezone.utc).date()

# --------------------------------------------------------------------------
# Scoring configuration (documented in the Methodology page)
# --------------------------------------------------------------------------

SOURCE_WEIGHT = {
    "feodo": 0.95,
    "spamhaus_drop": 0.90,
    "ipsum": 0.70,
    "et_compromised": 0.55,
    "blocklist_de": 0.35,
    "cins": 0.45,
    "binarydefense": 0.45,
    "greensnow": 0.40,
    "botvrij_domain": 0.60,
    "botvrij_sha256": 0.60,
}
HALF_LIFE_DAYS = {"ip": 14, "cidr": 90, "url": 7, "domain": 30, "sha256": 60}
TTL_DAYS = {"ip": 45, "cidr": 180, "url": 14, "domain": 90, "sha256": 180}
KEEP_IN_HISTORY_MIN_BASE = 40
MAX_EXPORTED_IOCS = 6000
IPSUM_MIN_LEVEL = 3

FEEDS = {
    "feodo": {
        "name": "abuse.ch Feodo Tracker",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        "kind": "Botnet C2 IPs",
        "license": "CC0",
    },
    "spamhaus_drop": {
        "name": "Spamhaus DROP",
        "url": "https://www.spamhaus.org/drop/drop.txt",
        "kind": "Hijacked and criminal netblocks",
        "license": "Free for use, see Spamhaus terms",
    },
    "ipsum": {
        "name": "IPsum (stamparm)",
        "url": "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        "kind": "Aggregated malicious IPs, level = number of blocklists",
        "license": "Unlicense",
    },
    "et_compromised": {
        "name": "Emerging Threats compromised IPs",
        "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "kind": "Compromised hosts",
        "license": "See Proofpoint ET terms",
    },
    "cins": {
        "name": "CINS Army list",
        "url": "https://cinsscore.com/list/ci-badguys.txt",
        "kind": "Poorly rated attack sources",
        "license": "Free for use, see CINS terms",
    },
    "binarydefense": {
        "name": "Binary Defense banlist",
        "url": "https://www.binarydefense.com/banlist.txt",
        "kind": "Attackers seen by Artillery honeypots",
        "license": "Free for use, see Binary Defense terms",
    },
    "greensnow": {
        "name": "GreenSnow blocklist",
        "url": "https://blocklist.greensnow.co/greensnow.txt",
        "kind": "Brute force and scanning sources",
        "license": "Free for use, see GreenSnow terms",
    },
    "botvrij_domain": {
        "name": "Botvrij.eu domains",
        "url": "https://www.botvrij.eu/data/ioclist.domain",
        "kind": "Malicious domains from analysed incidents",
        "license": "Free for use, see botvrij.eu",
    },
    "botvrij_sha256": {
        "name": "Botvrij.eu file hashes",
        "url": "https://www.botvrij.eu/data/ioclist.sha256",
        "kind": "SHA-256 hashes of malware samples",
        "license": "Free for use, see botvrij.eu",
    },
    "blocklist_de": {
        "name": "blocklist.de",
        "url": "https://lists.blocklist.de/lists/all.txt",
        "kind": "Reported attack sources (corroboration only)",
        "license": "Free for use, see blocklist.de terms",
    },
}
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack.json")
EPSS_URL = "https://api.first.org/data/v1/epss?cve="

TACTIC_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "defense-evasion", "credential-access", "discovery",
    "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
]


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def fetch(url: str, timeout: int = 90, retries: int = 2) -> bytes:
    last = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read(80_000_000)  # cap what one feed can send
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"fetch failed for {url}: {last}")


def write_json(path: Path, data, compact: bool = True):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        if compact:
            json.dump(data, f, separators=(",", ":"), ensure_ascii=False)
        else:
            json.dump(data, f, indent=2, ensure_ascii=False)


def read_json(path: Path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def valid_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------
# Feed parsers. Each returns a list of dicts: value, type, conf, strong, meta
# --------------------------------------------------------------------------

def parse_feodo(raw: bytes):
    rows = []
    for e in json.loads(raw):
        ip = e.get("ip_address")
        if not ip or not valid_ip(ip):
            continue
        online = (e.get("status") or "").lower() == "online"
        rows.append({
            "value": ip, "type": "ip", "conf": 1.0 if online else 0.6, "strong": True,
            "last_seen": e.get("last_online"), "first_seen": (e.get("first_seen") or "")[:10] or None,
            "meta": {"malware": e.get("malware"), "port": e.get("port"),
                     "country": e.get("country"), "asn": e.get("as_name"), "status": e.get("status")},
        })
    return rows


def parse_drop(raw: bytes):
    rows = []
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        cidr, _, rest = line.partition(";")
        cidr = cidr.strip()
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        rows.append({"value": cidr, "type": "cidr", "conf": 1.0, "strong": True,
                     "meta": {"sbl": rest.strip() or None}})
    return rows


def _report(note: str):
    """Botvrij lines look like 'value # domain - Report title (123)'. Keep the report title."""
    t = note.split(" - ", 1)[1] if " - " in note else ""
    t = re.sub(r"\s*\(\d+\)\s*$", "", t).strip()
    return {"report": t[:140]} if t else {}


_DOM = re.compile(r"^(?=.{4,200}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
_SHA = re.compile(r"^[a-f0-9]{64}$")


def parse_domains(raw: bytes):
    rows = []
    for line in raw.decode("utf-8", "replace").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        val, _, note = line.partition(" # ")
        d = val.strip().lower()
        if _DOM.match(d):
            rows.append({"value": d, "type": "domain", "conf": 1.0, "strong": True, "meta": _report(note)})
    return rows


def parse_sha256(raw: bytes):
    rows = []
    for line in raw.decode("utf-8", "replace").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        val, _, note = line.partition(" # ")
        h = val.strip().lower()
        if _SHA.match(h):
            rows.append({"value": h, "type": "sha256", "conf": 1.0, "strong": True, "meta": _report(note)})
    return rows


def parse_ipsum(raw: bytes):
    rows = []
    for line in raw.decode("utf-8", "replace").splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2 or not valid_ip(parts[0]):
            continue
        try:
            level = int(parts[1])
        except ValueError:
            continue
        if level < IPSUM_MIN_LEVEL:
            continue
        rows.append({"value": parts[0], "type": "ip", "conf": min(level, 8) / 8.0,
                     "strong": level >= 5, "meta": {"lists": level}})
    return rows


def parse_iplist(raw: bytes):
    rows = []
    for line in raw.decode("utf-8", "replace").splitlines():
        ip = line.strip()
        if ip and not ip.startswith("#") and valid_ip(ip):
            rows.append({"value": ip, "type": "ip", "conf": 1.0, "strong": False, "meta": {}})
    return rows


PARSERS = {
    "feodo": parse_feodo, "spamhaus_drop": parse_drop,
    "ipsum": parse_ipsum, "et_compromised": parse_iplist, "blocklist_de": parse_iplist,
    "cins": parse_iplist, "binarydefense": parse_iplist, "greensnow": parse_iplist,
    "botvrij_domain": parse_domains, "botvrij_sha256": parse_sha256,
}


# --------------------------------------------------------------------------
# Scoring and aging
# --------------------------------------------------------------------------

def noisy_or(parts):
    """Combine independent confidences: 1 - prod(1 - p)."""
    prod = 1.0
    for p in parts:
        prod *= (1.0 - max(0.0, min(1.0, p)))
    return 1.0 - prod


def decay(age_days: int, ioc_type: str) -> float:
    return 0.5 ** (max(age_days, 0) / HALF_LIFE_DAYS[ioc_type])


def band(score: int) -> str:
    if score >= 90:
        return "critical"
    if score >= 75:
        return "high"
    if score >= 55:
        return "medium"
    return "low"


def parse_date(s):
    try:
        return dt.date.fromisoformat(s[:10])
    except (TypeError, ValueError):
        return None


def build_lookup(per_feed: dict) -> dict:
    """Every raw indicator from every feed, so any IP typed into the search box can be checked,
    not only the top scored ones. Compact: one list per feed."""
    ips, cidr, urls, levels = {}, [], [], {}
    for fid, rows in per_feed.items():
        for r in rows:
            if r["type"] == "ip":
                ips.setdefault(fid, []).append(r["value"])
                if fid == "ipsum":
                    levels[r["value"]] = (r.get("meta") or {}).get("lists")
            elif r["type"] == "cidr" and ":" not in r["value"]:
                cidr.append(r["value"])
            elif r["type"] == "url":
                urls.append(r["value"])
    return {"ip": ips, "cidr": cidr, "url": urls, "ipsum_level": levels,
            "kinds": {k: {"name": v["name"], "kind": v["kind"]} for k, v in FEEDS.items()}}


def score_iocs(per_feed: dict, history: dict, today: dt.date):
    """Merge feeds, apply history based aging and return (exported, new_history)."""
    merged = {}
    for src, rows in per_feed.items():
        for r in rows:
            key = (r["type"], r["value"])
            m = merged.setdefault(key, {"value": r["value"], "type": r["type"], "sources": {},
                                        "strong": False, "meta": {}, "last_feed_seen": None,
                                        "first_feed_seen": None})
            m["sources"][src] = round(SOURCE_WEIGHT[src] * r["conf"], 4)
            m["strong"] = m["strong"] or r["strong"]
            m["meta"].update({k: v for k, v in r["meta"].items() if v not in (None, "")})
            if r.get("last_seen"):
                d = parse_date(r["last_seen"])
                if d and (m["last_feed_seen"] is None or d > m["last_feed_seen"]):
                    m["last_feed_seen"] = d
            if r.get("first_seen"):
                d = parse_date(r["first_seen"])
                if d and (m["first_feed_seen"] is None or d < m["first_feed_seen"]):
                    m["first_feed_seen"] = d

    new_hist = {}
    out = []
    seen_keys = set()
    today_s = today.isoformat()

    for (typ, val), m in merged.items():
        hkey = f"{typ}|{val}"
        seen_keys.add(hkey)
        base = noisy_or(m["sources"].values()) * 100.0
        h = history.get(hkey, {})
        first = parse_date(h.get("f")) or m["first_feed_seen"] or today
        # An indicator that appears in a feed today was seen today, unless the feed
        # itself says when it was last online (Feodo does).
        last = today
        if m["last_feed_seen"] and set(m["sources"]) == {"feodo"}:
            last = min(today, m["last_feed_seen"])
        age = (today - last).days
        score = int(round(base * decay(age, typ)))
        if age > TTL_DAYS[typ]:
            continue
        if not (m["strong"] or len(m["sources"]) >= 2):
            continue
        status = "active" if age == 0 else "aging"
        out.append({
            "v": val, "t": typ, "s": score, "b": band(score), "src": sorted(m["sources"]),
            "n": len(m["sources"]), "f": first.isoformat(), "l": last.isoformat(),
            "st": status, "m": m["meta"],
        })
        if base >= KEEP_IN_HISTORY_MIN_BASE:
            new_hist[hkey] = {"f": first.isoformat(), "l": last.isoformat(),
                              "s": sorted(m["sources"]), "b": round(base, 1), "m": m["meta"]}

    # Indicators that dropped out of every feed but are still inside their TTL.
    for hkey, h in history.items():
        if hkey in seen_keys:
            continue
        typ, _, val = hkey.partition("|")
        last = parse_date(h.get("l"))
        if not last or typ not in TTL_DAYS:
            continue
        age = (today - last).days
        if age > TTL_DAYS[typ] or age <= 0:
            continue
        score = int(round(h.get("b", 0) * decay(age, typ)))
        out.append({
            "v": val, "t": typ, "s": score, "b": band(score), "src": h.get("s", []),
            "n": len(h.get("s", [])), "f": h.get("f", today_s), "l": h["l"],
            "st": "aging", "m": h.get("m", {}),
        })
        new_hist[hkey] = h

    out.sort(key=lambda x: (-x["s"], -x["n"], x["v"]))
    # Rare types (domains, hashes) would be crowded out by thousands of IPs, so they always get a place.
    rare = [x for x in out if x["t"] in ("domain", "sha256")][:1500]
    keep = {id(x) for x in rare}
    rest = [x for x in out if id(x) not in keep][:max(0, MAX_EXPORTED_IOCS - len(rare))]
    merged = rest + rare
    merged.sort(key=lambda x: (-x["s"], -x["n"], x["v"]))
    return merged, new_hist


# --------------------------------------------------------------------------
# CISA KEV and EPSS
# --------------------------------------------------------------------------

def build_kev(raw: bytes, today: dt.date):
    data = json.loads(raw)
    vulns = data.get("vulnerabilities", [])
    cves = [v["cveID"] for v in vulns]
    epss = {}
    for i in range(0, len(cves), 100):
        chunk = cves[i:i + 100]
        try:
            resp = json.loads(fetch(EPSS_URL + ",".join(chunk), timeout=60))
            for row in resp.get("data", []):
                epss[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
        except Exception as e:  # noqa: BLE001
            print(f"  EPSS batch {i} failed: {e}", file=sys.stderr)
    rows = []
    for v in vulns:
        added = parse_date(v.get("dateAdded"))
        p = epss.get(v["cveID"])
        ransom = (v.get("knownRansomwareCampaignUse") or "").lower() == "known"
        recent = bool(added and (today - added).days <= 30)
        percentile = p[1] if p else 0.0
        priority = min(100, int(round(60 * percentile + (25 if ransom else 0) + (15 if recent else 0))))
        rows.append({
            "id": v["cveID"], "vendor": v.get("vendorProject"), "product": v.get("product"),
            "name": v.get("vulnerabilityName"), "added": v.get("dateAdded"),
            "due": v.get("dueDate"), "ransom": ransom,
            "desc": (v.get("shortDescription") or "")[:420],
            "action": (v.get("requiredAction") or "")[:500],
            "cwes": v.get("cwes") or [],
            "epss": round(p[0], 5) if p else None, "pct": round(percentile, 4) if p else None,
            "prio": priority, "notes": (v.get("notes") or "").split(";")[0].strip()[:200],
        })
        vt, tech = enrich.classify_vuln(rows[-1]["name"] or "", v.get("shortDescription") or "")
        steps, hid = enrich.patch_guidance(rows[-1], vt, tech, hunts.HUNTS)
        rows[-1].update(vtype=vt, tech=tech, steps=steps, hunt=hid,
                        days=(today - added).days if added else None)
    rows.sort(key=lambda r: (-r["prio"], r["id"]))
    return rows, data.get("catalogVersion"), epss


# --------------------------------------------------------------------------
# MITRE ATT&CK
# --------------------------------------------------------------------------

CITE = re.compile(r"\(Citation:[^)]*\)")
MDLINK = re.compile(r"\[([^\]]+)\]\([^)]+\)")


def clean(text: str, limit: int) -> str:
    text = CITE.sub("", text or "")
    text = MDLINK.sub(r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        cut = text[:limit].rsplit(" ", 1)[0]
        text = cut.rstrip(",;:") + "…"
    return text


def ext_id(obj):
    for r in obj.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id"), r.get("url")
    return None, None


def build_attack(raw: bytes):
    bundle = json.loads(raw)
    objs = bundle["objects"]
    version = None
    for o in objs:
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version")
    by_id = {o["id"]: o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated")}
    tactic_objs = {o["id"]: o for o in by_id.values() if o.get("type") == "x-mitre-tactic"}
    tactics_meta = []
    for o in objs:
        if o.get("type") == "x-mitre-matrix":
            for ref in o.get("tactic_refs", []):
                t = tactic_objs.get(ref)
                if t:
                    tactics_meta.append({"id": t["x_mitre_shortname"], "name": t["name"]})
            break
    if not tactics_meta:
        tactics_meta = [{"id": t, "name": t.replace("-", " ").title()} for t in TACTIC_ORDER]

    techniques = {}
    for o in by_id.values():
        if o.get("type") != "attack-pattern":
            continue
        tid, url = ext_id(o)
        if not tid:
            continue
        tactics = [p["phase_name"] for p in o.get("kill_chain_phases", [])
                   if p.get("kill_chain_name") == "mitre-attack"]
        techniques[o["id"]] = {
            "id": tid, "name": o["name"], "tactics": tactics,
            "desc": clean(o.get("description"), 380), "platforms": o.get("x_mitre_platforms", []),
            "sub": bool(o.get("x_mitre_is_subtechnique")), "url": url,
            "data_sources": o.get("x_mitre_data_sources", [])[:6],
        }

    software = {}
    for o in by_id.values():
        if o.get("type") in ("malware", "tool"):
            sid, _ = ext_id(o)
            if sid:
                software[o["id"]] = {"id": sid, "name": o["name"], "type": o["type"]}

    groups = {}
    for o in by_id.values():
        if o.get("type") != "intrusion-set":
            continue
        gid, url = ext_id(o)
        if not gid:
            continue
        groups[o["id"]] = {
            "id": gid, "name": o["name"], "aliases": [a for a in o.get("aliases", []) if a != o["name"]],
            "desc": clean(o.get("description"), 700), "url": url,
            "techniques": [], "software": [],
            "modified": (o.get("modified") or "")[:10],
            "_raw": o.get("description") or "", "_rel": [], "campaigns": [],
        }

    camp_objs = {o["id"]: o for o in by_id.values() if o.get("type") == "campaign"}

    for o in objs:
        if o.get("type") != "relationship" or o.get("relationship_type") != "uses":
            continue
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        s, t = o["source_ref"], o["target_ref"]
        if s in groups:
            groups[s]["_rel"].append(o.get("description") or "")
            if t in techniques:
                groups[s]["techniques"].append(techniques[t]["id"])
            elif t in software:
                groups[s]["software"].append(software[t])

    for o in objs:
        if (o.get("type") == "relationship" and o.get("relationship_type") == "attributed-to"
                and o.get("source_ref") in camp_objs and o.get("target_ref") in groups):
            c = camp_objs[o["source_ref"]]
            cid, curl = ext_id(c)
            groups[o["target_ref"]]["campaigns"].append({
                "id": cid, "name": c["name"], "url": curl,
                "first": (c.get("first_seen") or "")[:7], "last": (c.get("last_seen") or "")[:7],
                "desc": clean(c.get("description"), 260),
                "_raw": c.get("description") or "",
            })

    actors = []
    prevalence = Counter()
    for g in groups.values():
        raw = g.pop("_raw"); rel = g.pop("_rel")
        inds, origin, motives = enrich.actor_profile(raw + " " + " ".join(c["_raw"] for c in g["campaigns"]))
        g["industries"] = inds
        g["origin"] = origin
        g["motives"] = motives
        g["cves"] = enrich.find_cves(raw, *rel, *[c["_raw"] for c in g["campaigns"]])[:12]
        g["report"] = clean(raw, 1800)
        for c in g["campaigns"]:
            c.pop("_raw", None)
        g["campaigns"] = sorted(g["campaigns"], key=lambda c: c["last"], reverse=True)[:6]
        g["techniques"] = sorted(set(g["techniques"]))
        seen = set()
        g["software"] = [x for x in sorted(g["software"], key=lambda z: z["name"])
                         if not (x["id"] in seen or seen.add(x["id"]))]
        if not g["techniques"]:
            continue
        for t in g["techniques"]:
            prevalence[t] += 1
        actors.append(g)
    actors.sort(key=lambda g: (-len(g["techniques"]), g["name"]))

    tech_list = []
    for t in techniques.values():
        t["actors"] = prevalence.get(t["id"], 0)
        exact = t["id"] in hunts.HUNTS
        parent = t["id"].split(".")[0]
        if exact:
            t["hunt"], t["hunt_exact"] = t["id"], True
        elif parent in hunts.HUNTS:
            t["hunt"], t["hunt_exact"] = parent, False
        else:
            t["hunt"], t["hunt_exact"] = None, False
        tech_list.append(t)
    tech_list.sort(key=lambda t: t["id"])
    return actors, tech_list, version, tactics_meta


# --------------------------------------------------------------------------
# Exports
# --------------------------------------------------------------------------

def write_exports(iocs):
    EXPORTS.mkdir(parents=True, exist_ok=True)
    ips = [i for i in iocs if i["t"] in ("ip", "cidr") and i["s"] >= 40]

    with open(EXPORTS / "sentinel_watchlist_ips.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["SearchKey", "Type", "Score", "Band", "Sources", "LastSeen", "Malware"])
        for i in ips:
            w.writerow([i["v"], i["t"], i["s"], i["b"], ";".join(i["src"]), i["l"], i["m"].get("malware", "")])
    (EXPORTS / "secops_reference_ips.txt").write_text(
        "\n".join(i["v"] for i in ips) + "\n", encoding="utf-8")
    return {"ips": len(ips)}


STIX_NS = uuid.UUID("6f1c2a52-6b0e-4c7e-9a52-3d0f6f0c0a11")


def _stix_id(kind, key):
    return f"{kind}--{uuid.uuid5(STIX_NS, kind + ':' + key)}"


def _stix_str(v):
    return v.replace("\\", "\\\\").replace("'", "\\'")


def write_stix(iocs, kev, actors, now):
    """STIX 2.1 bundle plus plain lists for firewalls, SOAR and ticketing tools."""
    EXPORTS.mkdir(parents=True, exist_ok=True)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    me = _stix_id("identity", "kryptik")
    objs = [{"type": "identity", "spec_version": "2.1", "id": me, "created": "2026-01-01T00:00:00.000Z",
             "modified": "2026-01-01T00:00:00.000Z", "name": "KRYPTIK", "identity_class": "system",
             "description": "Open source threat intelligence built from public feeds."}]
    sel = sorted((i for i in iocs if i["t"] in ("ip", "cidr", "url", "domain", "sha256") and i["s"] >= 40), key=lambda i: -i["s"])[:3000]
    for i in sel:
        v = i["v"]
        if i["t"] == "url":
            pat = f"[url:value = '{_stix_str(v)}']"
        elif i["t"] == "domain":
            pat = f"[domain-name:value = '{_stix_str(v)}']"
        elif i["t"] == "sha256":
            pat = f"[file:hashes.'SHA-256' = '{v}']"
        else:
            kind = "ipv6-addr" if ":" in v else "ipv4-addr"
            pat = f"[{kind}:value = '{v}']"
        objs.append({"type": "indicator", "spec_version": "2.1", "id": _stix_id("indicator", i["t"] + v),
                     "created": stamp, "modified": stamp, "created_by_ref": me,
                     "name": v if i["t"] != "url" else v.replace("http", "hxxp", 1),
                     "description": f"KRYPTIK score {i['s']} ({i['b']}). Sources: {', '.join(i['src'])}.",
                     "indicator_types": ["malicious-activity"], "pattern": pat, "pattern_type": "stix",
                     "valid_from": (i.get("f") or stamp[:10]) + "T00:00:00.000Z", "confidence": min(100, int(i["s"])),
                     "labels": [i["b"]] + list(i["src"])})
    for k in sorted((k for k in kev if k.get("days") is not None), key=lambda k: k["days"])[:500]:
        objs.append({"type": "vulnerability", "spec_version": "2.1", "id": _stix_id("vulnerability", k["id"]),
                     "created": stamp, "modified": stamp, "created_by_ref": me, "name": k["id"],
                     "description": k.get("name") or k.get("desc") or "",
                     "external_references": [{"source_name": "cve", "external_id": k["id"]}],
                     "labels": ["exploited-in-the-wild"] + (["ransomware"] if k.get("ransom") else [])})
    for a in actors:
        objs.append({"type": "intrusion-set", "spec_version": "2.1", "id": _stix_id("intrusion-set", a["id"]),
                     "created": stamp, "modified": stamp, "created_by_ref": me, "name": a["name"],
                     "aliases": a.get("aliases", []), "description": (a.get("desc") or "")[:1500],
                     "external_references": [{"source_name": "mitre-attack", "external_id": a["id"], "url": a.get("url", "")}]})
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid5(STIX_NS, stamp)}", "objects": objs}
    (EXPORTS / "kryptik.stix.json").write_text(json.dumps(bundle, separators=(",", ":")), encoding="utf-8")
    with open(EXPORTS / "indicators.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["indicator", "type", "score", "severity", "sources", "first_seen", "last_seen"])
        for i in sel:
            w.writerow([i["v"], i["t"], i["s"], i["b"], ";".join(i["src"]), i.get("f", ""), i["l"]])
    hi = [i["v"] for i in sel if i["t"] in ("ip", "cidr") and i["s"] >= 75]
    (EXPORTS / "blocklist_ips_high.txt").write_text("\n".join(hi) + "\n", encoding="utf-8")
    return {"stix_objects": len(objs), "stix_indicators": len(sel), "blocklist": len(hi)}


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def community_urls():
    return {"sigma": "https://github.com/SigmaHQ/sigma/archive/refs/heads/master.tar.gz"}


LIVE_URL = "https://areeebs.github.io/kryptik/"
ET_URL = "https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz"


def fetch_splunk() -> Path:
    """Sparse clone of the Splunk detections folder. Set SPLUNK_DIR to reuse a checkout."""
    import os
    import subprocess
    import tempfile
    pre = os.environ.get("SPLUNK_DIR")
    if pre:
        return Path(pre)
    d = Path(tempfile.mkdtemp(prefix="splunk-"))
    subprocess.run(["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse",
                    "https://github.com/splunk/security_content", str(d)], check=True, capture_output=True, timeout=600)
    subprocess.run(["git", "sparse-checkout", "set", "--no-cone", "/detections/**/*.yml"], cwd=d, check=True, capture_output=True, timeout=600)
    return d


def fetch_sentinel() -> Path:
    """Sparse clone of the Azure Sentinel rule folders. Set SENTINEL_DIR to reuse a checkout."""
    import os
    import subprocess
    import tempfile
    pre = os.environ.get("SENTINEL_DIR")
    if pre:
        return Path(pre)
    d = Path(tempfile.mkdtemp(prefix="sentinel-"))
    run = lambda *a: subprocess.run(a, cwd=d, check=True, capture_output=True, timeout=600)  # noqa: E731
    subprocess.run(["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse",
                    "https://github.com/Azure/Azure-Sentinel", str(d)], check=True, capture_output=True, timeout=600)
    run("git", "sparse-checkout", "set", "--no-cone", "/Solutions/*/Analytic Rules/*.yaml", "/Detections/**/*.yaml")
    return d


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    history = read_json(HIST_PATH, {})
    feed_status = []
    per_feed = {}

    print("Fetching IOC feeds")
    state = read_json(STATE_PATH, {})
    for fid, meta in FEEDS.items():
        entry = {"id": fid, **meta, "ok": False, "count": 0, "fetched": now.isoformat()}
        try:
            cached = state.get("drop") if fid == "spamhaus_drop" else None
            if cached and cached.get("rows") and (now - dt.datetime.fromisoformat(cached["t"])).total_seconds() < DROP_MIN_GAP_S:
                rows = cached["rows"]  # fetched less than an hour ago: reuse it, as the Spamhaus fair use note asks
            else:
                rows = PARSERS[fid](fetch(meta["url"]))
                if fid == "spamhaus_drop":
                    state["drop"] = {"t": now.isoformat(), "rows": rows}
            per_feed[fid] = rows
            entry.update(ok=True, count=len(rows))
            print(f"  {fid}: {len(rows)}")
        except Exception as e:  # noqa: BLE001
            entry["error"] = str(e)[:160]
            print(f"  {fid}: FAILED {e}", file=sys.stderr)
        feed_status.append(entry)
    if not per_feed:
        sys.exit("No feeds could be fetched, refusing to overwrite data")
    try:
        STATE_PATH.parent.mkdir(exist_ok=True)
        STATE_PATH.write_text(json.dumps(state), encoding="utf-8")
    except OSError:
        pass

    iocs, new_hist = score_iocs(per_feed, history, TODAY)
    write_json(OUT / "iocs.json", iocs)
    write_json(OUT / "lookup.json", build_lookup(per_feed))
    write_json(HIST_PATH, new_hist)
    export_counts = write_exports(iocs)

    print("Fetching CISA KEV and EPSS")
    try:
        kev, kev_version, epss = build_kev(fetch(KEV_URL, timeout=120), TODAY)
        write_json(OUT / "kev.json", kev)
    except Exception as e:  # noqa: BLE001
        print(f"  KEV failed: {e}", file=sys.stderr)
        kev = read_json(OUT / "kev.json", [])
        kev_version = None

    print("Fetching MITRE ATT&CK")
    try:
        actors, techs, attack_version, tactics_meta = build_attack(fetch(ATTACK_URL, timeout=180))
        write_json(OUT / "tactics.json", tactics_meta)
        write_json(OUT / "actors.json", actors)
        write_json(OUT / "techniques.json", techs)
    except Exception as e:  # noqa: BLE001
        print(f"  ATT&CK failed: {e}", file=sys.stderr)
        actors = read_json(OUT / "actors.json", [])
        techs = read_json(OUT / "techniques.json", [])
        tactics_meta = read_json(OUT / "tactics.json", [{"id": t, "name": t} for t in TACTIC_ORDER])
        attack_version = None

    write_json(OUT / "hunts.json", {"techniques": hunts.HUNTS, "ioc": hunts.IOC_HUNTS})

    print("Fetching threat news")
    news_items, news_status = [], []
    try:
        news_items, news_status = newsmod.collect(actors)
    except Exception as e:  # noqa: BLE001
        print(f"  news failed: {e}", file=sys.stderr)
    if news_items:
        write_json(OUT / "news.json", {"generated": now.isoformat(), "sources": news_status, "items": [{k: v for k, v in n.items() if k != "xl"} for n in news_items]})
    else:
        old = read_json(OUT / "news.json", {})
        news_items, news_status = old.get("items", []), old.get("sources", [])
    print(f"  news: {len(news_items)} items, {sum(1 for s in news_status if s['ok'])}/{len(news_status)} sources")

    print("Indexing community detection rules")
    comm_totals = {"sigma_rules": 0, "sentinel_rules": 0, "techniques": 0}
    rule_total = 0
    try:
        sigma_blob = fetch(community_urls()["sigma"], timeout=180)
        sentinel_dir = fetch_sentinel()
        sigma_rules = community.sigma_from_tarball(sigma_blob)
        sentinel_rules = community.sentinel_from_dir(sentinel_dir)
        try:
            groups = {"Sigma": rulelib.sigma_records(sigma_blob), "Microsoft Sentinel": rulelib.sentinel_records(sentinel_dir)}
            for name, get in (("Splunk", lambda: rulelib.splunk_records(fetch_splunk())),
                              ("Suricata", lambda: rulelib.suricata_records(fetch(ET_URL, timeout=180)))):
                try:
                    groups[name] = get()
                except Exception as e:  # noqa: BLE001
                    print(f"  {name} rules failed: {e}", file=sys.stderr)
            # A source that is down for one run keeps its last published rules instead of vanishing from the library.
            if any(not groups.get(n) for n in ("Sigma", "Microsoft Sentinel", "Splunk", "Suricata")):
                try:
                    old = json.loads(fetch(LIVE_URL + "data/rules.json", timeout=60))
                    oldb = json.loads(fetch(LIVE_URL + "data/suricata.json", timeout=60))
                    for n in ("Sigma", "Microsoft Sentinel", "Splunk", "Suricata"):
                        if not groups.get(n):
                            groups[n] = [dict(r, _tags=[], _text="", _fam=r.get("mw", []), _ac=r.get("ac", []), **({"_rule": oldb.get(r.get("i", ""), "")} if n == "Suricata" else {})) for r in old["rules"] if r["g"] == n]
                            print(f"  {n}: reusing {len(groups[n])} rules from the last deploy")
                except Exception as e:  # noqa: BLE001
                    print(f"  could not reuse old rules: {e}", file=sys.stderr)
            lib = rulelib.build(groups, actors, now.isoformat())
            bodies = lib.pop("_bodies")
            if len(lib["rules"]) > 1000:
                write_json(OUT / "rules.json", lib)
                write_json(OUT / "suricata.json", bodies)
                rule_total = len(lib["rules"])
                print(f"  rule library: {len(lib['rules'])} rules")
        except Exception as e:  # noqa: BLE001
            print(f"  rule library failed: {e}", file=sys.stderr)
        by_tech, comm_totals = community.index(sigma_rules, sentinel_rules)
        write_json(OUT / "community.json", {"totals": comm_totals, "by_technique": by_tech})
    except Exception as e:  # noqa: BLE001
        print(f"  community rules failed: {e}", file=sys.stderr)
        comm_totals = read_json(OUT / "community.json", {}).get("totals", comm_totals)
    print(f"  {comm_totals}")

    print("Collecting breached companies")
    try:
        raw_b = json.loads(fetch("https://haveibeenpwned.com/api/v3/breaches", timeout=90))
        bl = breachmod.build(raw_b, actors, news_items, now.isoformat())
        if bl["n"] > 500:
            write_json(OUT / "breaches.json", bl)
            print(f"  breaches: {bl['n']}")
    except Exception as e:  # noqa: BLE001
        print(f"  breaches failed: {e}", file=sys.stderr)
        try:  # keep the last published list rather than an empty page
            (OUT / "breaches.json").write_bytes(fetch(LIVE_URL + "data/breaches.json", timeout=60))
            print("  breaches: reusing the last deploy")
        except Exception as e2:  # noqa: BLE001
            print(f"  could not reuse old breaches: {e2}", file=sys.stderr)

    print("Checking username profile addresses")
    try:  # opening about 690 sites takes about a minute, so this is redone about once a week and reused in between
        last = state.get("usernames_t")
        if last and (now - dt.datetime.fromisoformat(last)).days < 6:
            (OUT / "usernames.json").write_bytes(fetch(LIVE_URL + "data/usernames.json", timeout=60))
            print("  usernames: reusing the last deploy")
        else:
            ud = usermod.build(lambda u: fetch(u, timeout=60))
            if ud["kept"] > 300:
                write_json(OUT / "usernames.json", ud)
                state["usernames_t"] = now.isoformat()
                print(f"  usernames: kept {ud['kept']} of {ud['checked']} sites")
                try:
                    STATE_PATH.write_text(json.dumps(state), encoding="utf-8")
                except OSError:
                    pass
            else:
                raise RuntimeError("too few sites passed the check")
    except Exception as e:  # noqa: BLE001
        print(f"  usernames failed: {e}", file=sys.stderr)
        try:
            (OUT / "usernames.json").write_bytes(fetch(LIVE_URL + "data/usernames.json", timeout=60))
            print("  usernames: reusing the last deploy")
        except Exception as e2:  # noqa: BLE001
            print(f"  could not reuse old usernames: {e2}", file=sys.stderr)

    # Summary for the dashboard
    by_src = Counter(s for i in iocs for s in i["src"])
    by_band = Counter(i["b"] for i in iocs)
    by_type = Counter(i["t"] for i in iocs)
    malware = Counter(i["m"].get("malware") for i in iocs if i["m"].get("malware"))
    countries = Counter(i["m"].get("country") for i in iocs if i["m"].get("country"))
    kev_year = Counter((k["added"] or "")[:4] for k in kev if k.get("added"))
    kev_vendor = Counter(k["vendor"] for k in kev)
    tech_by_id = {t["id"]: t for t in techs}
    tactic_counts = Counter()
    top_techs = sorted((t for t in techs if t["actors"]), key=lambda t: -t["actors"])[:15]
    for t in techs:
        if not t["sub"]:
            for tac in t["tactics"]:
                tactic_counts[tac] += 1
    covered = sum(1 for t in techs if t["hunt"])
    recent_kev = sorted((k for k in kev if k.get("added")), key=lambda k: k["added"], reverse=True)[:8]

    export_counts.update(write_stix(iocs, kev, actors, now))

    summary = {
        "generated": now.isoformat(),
        "counts": {
            "iocs": len(iocs), "active": sum(1 for i in iocs if i["st"] == "active"),
            "aging": sum(1 for i in iocs if i["st"] == "aging"),
            "kev": len(kev), "kev_ransomware": sum(1 for k in kev if k["ransom"]),
            "actors": len(actors), "techniques": len(techs),
            "techniques_with_hunt": covered, "hunt_templates": len(hunts.HUNTS), "rules": rule_total,
        },
        "feeds": feed_status,
        "kev_version": kev_version, "attack_version": attack_version,
        "by_source": dict(by_src), "by_band": dict(by_band), "by_type": dict(by_type),
        "malware": malware.most_common(8), "countries": countries.most_common(8),
        "kev_by_year": sorted(kev_year.items()),
        "kev_vendors": kev_vendor.most_common(10),
        "top_techniques": [{"id": t["id"], "name": t["name"], "actors": t["actors"]} for t in top_techs],
        "tactics": [{"id": t["id"], "n": tactic_counts.get(t["id"], 0)} for t in tactics_meta],
        "recent_kev": [{"id": k["id"], "vendor": k["vendor"], "product": k["product"],
                        "added": k["added"], "ransom": k["ransom"]} for k in recent_kev],
        "exports": export_counts,
        "community": comm_totals,
        "news_sources": news_status,
        "tactic_order": [t["id"] for t in tactics_meta],
        "tactic_names": {t["id"]: t["name"] for t in tactics_meta},
    }
    # Trends that come from the news and from actor profiles
    cutoff7 = (now - dt.timedelta(days=7)).isoformat()
    mention = Counter(a for n in news_items for a in n["a"])
    mention7 = Counter(a for n in news_items if n["d"] >= cutoff7 for a in n["a"])
    actor_by_id = {a["id"]: a for a in actors}
    summary["trending_actors"] = [
        {"id": a, "name": actor_by_id[a]["name"], "n": c, "n7": mention7.get(a, 0), "origin": actor_by_id[a]["origin"]}
        for a, c in mention.most_common(8) if a in actor_by_id]
    kev_by_id = {k["id"]: k for k in kev}
    cve_news = Counter(c for n in news_items for c in n["c"])
    summary["trending_cves"] = [
        {"id": c, "n": n, "kev": c in kev_by_id, "name": (kev_by_id.get(c) or {}).get("name"),
         "vendor": (kev_by_id.get(c) or {}).get("vendor"), "prio": (kev_by_id.get(c) or {}).get("prio")}
        for c, n in cve_news.most_common(8)]
    per_day = Counter(n["d"][:10] for n in news_items)
    days = [(now.date() - dt.timedelta(days=i)).isoformat() for i in range(13, -1, -1)]
    summary["news_per_day"] = [[d, per_day.get(d, 0)] for d in days]
    summary["news_total"] = len(news_items)
    ind_c = Counter(); org_c = Counter(); mot_c = Counter()
    for a in actors:
        for name, _ in a.get("industries", []):
            ind_c[name] += 1
        if a.get("origin"):
            org_c[a["origin"]] += 1
        for m in a.get("motives", []):
            mot_c[m] += 1
    summary["actor_industries"] = ind_c.most_common(10)
    summary["actor_origins"] = org_c.most_common(8)
    summary["actor_motives"] = mot_c.most_common(5)
    vt_c = Counter(k["vtype"] for k in kev)
    summary["kev_types"] = vt_c.most_common(8)
    summary["kev_fresh7"] = sum(1 for k in kev if k.get("days") is not None and k["days"] <= 7)
    summary["kev_fresh30"] = sum(1 for k in kev if k.get("days") is not None and k["days"] <= 30)
    kev_month = Counter((k["added"] or "")[:7] for k in kev if k.get("added"))
    months = []
    y, m = now.year, now.month
    for _ in range(12):
        months.append(f"{y:04d}-{m:02d}")
        m -= 1
        if m == 0:
            y, m = y - 1, 12
    summary["kev_by_month"] = [[mm, kev_month.get(mm, 0)] for mm in reversed(months)]
    try:
        summary["exports"].update(digestmod.write_all(ROOT / "docs", news_items, kev, news_status, now))
    except Exception as e:  # noqa: BLE001
        print(f"  digest failed: {e}", file=sys.stderr)
    try:
        summary["exports"].update(patchmod.run(ROOT, kev, now))
    except Exception as e:  # noqa: BLE001
        print(f"  patch tuesday failed: {e}", file=sys.stderr)
    try:
        summary["exports"].update(netmod.run(ROOT))
    except Exception as e:  # noqa: BLE001
        print(f"  netintel failed: {e}", file=sys.stderr)
    print("Adding scores and affected packages to exploited vulnerabilities")
    try:
        summary["exports"].update(vulnmod.run(ROOT, kev, state, now))
        try:
            STATE_PATH.write_text(json.dumps(state), encoding="utf-8")
        except OSError:
            pass
    except Exception as e:  # noqa: BLE001
        print(f"  vulninfo failed: {type(e).__name__}: {e}", file=sys.stderr)

    try:
        summary["exports"].update(ransommod.run(ROOT))
    except Exception as e:  # noqa: BLE001
        print(f"  ransomware.live failed: {type(e).__name__}", file=sys.stderr)
        ransommod.placeholder(ROOT)
    try:
        srcs = {x["id"]: (x["name"], x["group"]) for x in newsmod.SOURCES}
        summary["exports"].update(tmmod.run(ROOT, news_items, {k["id"] for k in kev}, srcs, actors_list=actors))
    except Exception as e:  # noqa: BLE001
        print(f"  threat map failed: {type(e).__name__}: {e}", file=sys.stderr)
    try:
        summary["exports"].update(sigmamod.run(ROOT))
    except Exception as e:  # noqa: BLE001
        print(f"  sigma failed: {e}", file=sys.stderr)
    write_json(OUT / "summary.json", summary, compact=False)
    print(f"Done: {len(iocs)} IOCs, {len(kev)} KEV, {len(actors)} actors, {len(techs)} techniques")


if __name__ == "__main__":
    main()
