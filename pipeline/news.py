"""Threat news aggregation for KRYPTIK. Standard library only.

Only the headline, a short excerpt, the date and a link are kept. Everything
points back to the publisher.
"""
from __future__ import annotations

import datetime as dt
import time
import email.utils
import hashlib
import html
import re
import urllib.request
import xml.etree.ElementTree as ET
import geo

UA = "Mozilla/5.0 (compatible; kryptik-feed/1.0; +https://github.com/areeebs/kryptik)"
MS = "https://www.microsoft.com/en-us/security/blog"

SOURCES = [
    {"id": "thn", "name": "The Hacker News", "group": "News", "url": "https://feeds.feedburner.com/TheHackersNews"},
    {"id": "bleeping", "name": "BleepingComputer", "group": "News", "url": "https://www.bleepingcomputer.com/feed/"},
    {"id": "krebs", "name": "Krebs on Security", "group": "News", "url": "https://krebsonsecurity.com/feed/"},
    {"id": "darkreading", "name": "Dark Reading", "group": "News", "url": "https://www.darkreading.com/rss.xml"},
    {"id": "securityweek", "name": "SecurityWeek", "group": "News", "url": "https://www.securityweek.com/feed/"},
    {"id": "hn", "name": "Hacker News", "group": "News", "url": "https://news.ycombinator.com/rss", "filter": True},
    {"id": "gti", "name": "Google Threat Intelligence", "group": "Threat intel",
     "url": "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v"},
    {"id": "mstic", "name": "Microsoft Threat Intelligence", "group": "Threat intel",
     "url": MS + "/topic/threat-intelligence/feed/"},
    {"id": "msdef", "name": "Microsoft Defender", "group": "Threat intel", "url": MS + "/product/microsoft-defender/feed/"},
    {"id": "mssent", "name": "Microsoft Sentinel", "group": "Threat intel", "url": MS + "/product/microsoft-sentinel/feed/"},
    {"id": "unit42", "name": "Unit 42", "group": "Threat intel", "url": "https://unit42.paloaltonetworks.com/feed/"},
    {"id": "talos", "name": "Cisco Talos", "group": "Threat intel", "url": "https://blog.talosintelligence.com/rss/"},
    {"id": "s1", "name": "SentinelOne Labs", "group": "Threat intel", "url": "https://www.sentinelone.com/labs/feed/"},
    {"id": "securelist", "name": "Securelist", "group": "Threat intel", "url": "https://securelist.com/feed/"},
    {"id": "checkpoint", "name": "Check Point Research", "group": "Threat intel", "url": "https://research.checkpoint.com/feed/"},
    {"id": "eset", "name": "WeLiveSecurity", "group": "Threat intel", "url": "https://www.welivesecurity.com/en/rss/feed/"},
    {"id": "dfir", "name": "The DFIR Report", "group": "Threat intel", "url": "https://thedfirreport.com/feed/"},
    {"id": "redcanary", "name": "Red Canary", "group": "Threat intel", "url": "https://redcanary.com/blog/feed/"},
    {"id": "sans", "name": "SANS ISC", "group": "Threat intel", "url": "https://isc.sans.edu/rssfeed.xml"},
    {"id": "cisa", "name": "CISA advisories", "group": "Advisories",
     "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml"},
    {"id": "crowdstrike", "name": "CrowdStrike", "group": "Threat intel", "url": "https://www.crowdstrike.com/en-us/blog/feed"},
    {"id": "rapid7", "name": "Rapid7", "group": "Threat intel", "url": "https://blog.rapid7.com/rss/"},
    {"id": "huntress", "name": "Huntress", "group": "Threat intel", "url": "https://www.huntress.com/blog/rss.xml"},
    {"id": "proofpoint", "name": "Proofpoint", "group": "Threat intel", "url": "https://www.proofpoint.com/us/rss.xml"},
    {"id": "malwarebytes", "name": "Malwarebytes Labs", "group": "Threat intel", "url": "https://www.malwarebytes.com/blog/feed/index.xml"},
    {"id": "p0", "name": "Google Project Zero", "group": "Threat intel", "url": "https://googleprojectzero.blogspot.com/feeds/posts/default"},
    {"id": "wiz", "name": "Wiz Research", "group": "Threat intel", "url": "https://www.wiz.io/feed/rss.xml"},
    {"id": "qualys", "name": "Qualys", "group": "Threat intel", "url": "https://blog.qualys.com/feed"},
    {"id": "arcticwolf", "name": "Arctic Wolf", "group": "Threat intel", "url": "https://arcticwolf.com/resources/blog/feed/"},
    {"id": "therecord", "name": "The Record", "group": "News", "url": "https://therecord.media/feed"},
    {"id": "helpnet", "name": "Help Net Security", "group": "News", "url": "https://www.helpnetsecurity.com/feed/"},
    {"id": "cybdive", "name": "Cybersecurity Dive", "group": "News", "url": "https://www.cybersecuritydive.com/feeds/news/"},
    {"id": "zdi", "name": "Zero Day Initiative advisories", "group": "Advisories", "url": "https://www.zerodayinitiative.com/rss/published/"},
    {"id": "ncsc", "name": "UK NCSC", "group": "Advisories", "url": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml"},
    {"id": "certeu", "name": "CERT-EU advisories", "group": "Advisories", "url": "https://cert.europa.eu/publications/security-advisories-rss"},
    {"id": "fortinet", "name": "Fortinet Threat Research", "group": "Threat intel", "url": "https://feeds.fortinet.com/fortinet/blog/threat-research"},
    {"id": "reversinglabs", "name": "ReversingLabs", "group": "Threat intel", "url": "https://www.reversinglabs.com/blog/rss.xml"},
    {"id": "ghsec", "name": "GitHub Security", "group": "Threat intel", "url": "https://github.blog/security/feed/"},
    {"id": "jfrog", "name": "JFrog Security Research", "group": "Threat intel", "url": "https://jfrog.com/blog/feed/"},
    {"id": "socket", "name": "Socket", "group": "Threat intel", "url": "https://socket.dev/api/blog/feed.atom"},
    {"id": "snyk", "name": "Snyk", "group": "Threat intel", "url": "https://snyk.io/blog/feed/"},
    {"id": "cloudflare", "name": "Cloudflare Security", "group": "Threat intel", "url": "https://blog.cloudflare.com/tag/security/rss/"},
    {"id": "tenable", "name": "Tenable", "group": "Threat intel", "url": "https://www.tenable.com/blog/feed"},
    {"id": "paloalto", "name": "Palo Alto Networks Blog", "group": "Threat intel", "url": "https://www.paloaltonetworks.com/blog/feed/"},
    {"id": "infosec", "name": "Infosecurity Magazine", "group": "News", "url": "https://www.infosecurity-magazine.com/rss/news/"},
    {"id": "csoonline", "name": "CSO Online", "group": "News", "url": "https://www.csoonline.com/feed/"},
    {"id": "secaffairs", "name": "Security Affairs", "group": "News", "url": "https://securityaffairs.com/feed"},
    {"id": "gbhackers", "name": "GBHackers", "group": "News", "url": "https://gbhackers.com/feed/"},
    {"id": "hackread", "name": "HackRead", "group": "News", "url": "https://hackread.com/feed/"},
    {"id": "schneier", "name": "Schneier on Security", "group": "News", "url": "https://www.schneier.com/feed/atom/"},
    {"id": "cluley", "name": "Graham Cluley", "group": "News", "url": "https://grahamcluley.com/feed/"},
    {"id": "register", "name": "The Register Security", "group": "News", "url": "https://www.theregister.com/security/headlines.atom"},
    {"id": "wired", "name": "WIRED Security", "group": "News", "url": "https://www.wired.com/feed/category/security/latest/rss"},
    {"id": "icsadv", "name": "CISA ICS advisories", "group": "Advisories", "url": "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml"},
    {"id": "certcc", "name": "CERT/CC vulnerability notes", "group": "Advisories", "url": "https://www.kb.cert.org/vuls/atomfeed/"},
    {"id": "cccs", "name": "Canadian Cyber Centre", "group": "Advisories", "url": "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en"},
    {"id": "itnews", "name": "iTnews (Australia)", "group": "News", "url": "https://www.itnews.com.au/RSS/rss.ashx", "filter": True},
    {"id": "acsm", "name": "Australian Cyber Security Magazine", "group": "News", "url": "https://australiancybersecuritymagazine.com.au/feed/"},
    {"id": "mandarin", "name": "The Mandarin (Australia)", "group": "News", "url": "https://www.themandarin.com.au/feed/", "filter": True},
    {"id": "jpcert", "name": "JPCERT/CC", "group": "Advisories", "url": "https://www.jpcert.or.jp/english/rss/jpcert-en.rdf"},
]

MAX_AGE_DAYS = 14
PER_SOURCE = 25
MAX_BYTES = 6_000_000
SECURITY_WORDS = re.compile(
    r"\b(security|vulnerab\w*|exploit\w*|malware|ransomware|breach\w*|hack\w*|cve-\d{4}|zero-day|0-day|"
    r"phishing|botnet|backdoor|infosec|cyber\w*|leak\w*|patch\w*|encryption|privacy|attack\w*)\b", re.I)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")


def fetch_bytes(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/rss+xml, application/xml, text/xml, */*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        data = data[:MAX_BYTES]
    return data


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _text(el, *names):
    for child in el:
        if _local(child.tag) in names and (child.text or "").strip():
            return child.text.strip()
    return ""


def clean_text(s: str, limit: int) -> str:
    s = html.unescape(TAG_RE.sub(" ", s or ""))
    s = WS_RE.sub(" ", s).strip()
    if len(s) > limit:
        s = s[:limit].rsplit(" ", 1)[0].rstrip(",;:.") + "…"
    return s


def parse_date(s: str):
    if not s:
        return None
    try:
        d = email.utils.parsedate_to_datetime(s)
    except (TypeError, ValueError):
        d = None
    if d is None:
        try:
            d = dt.datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.astimezone(dt.timezone.utc)


def parse_feed(raw: bytes):
    """Return a list of dicts: title, link, date, summary. Raises on bad XML."""
    head = raw[:4096].lower()
    if b"<!entity" in raw.lower() or (b"<rss" not in head and b"<feed" not in head and b"<?xml" not in head):
        raise ValueError("not a plain RSS or Atom document")
    root = ET.fromstring(raw)
    items = []
    for el in root.iter():
        name = _local(el.tag)
        if name not in ("item", "entry"):
            continue
        title = _text(el, "title")
        link = _text(el, "link")
        if not link:
            for c in el:
                if _local(c.tag) == "link" and c.attrib.get("href"):
                    if c.attrib.get("rel", "alternate") == "alternate":
                        link = c.attrib["href"]
                        break
        date = parse_date(_text(el, "pubDate", "published", "updated", "date"))
        summary = _text(el, "description", "summary", "encoded", "content")
        if title and link.startswith(("http://", "https://")):
            items.append({"title": title, "link": link, "date": date, "summary": summary})
    return items


def build_actor_matcher(actors):
    """Regex that finds actor names and aliases in text, mapped back to actor ids."""
    lookup = {}
    for a in actors:
        for n in [a["name"], *a.get("aliases", [])]:
            n = n.strip()
            if len(n) >= 5 and n.lower() not in lookup and not n.lower().startswith("group "):
                lookup[n.lower()] = a["id"]
    if not lookup:
        return None, lookup
    pat = "|".join(re.escape(k) for k in sorted(lookup, key=len, reverse=True))
    return re.compile(rf"(?<![\w-])({pat})(?![\w-])", re.I), lookup


COUNTRIES = {
    "United States": r"United States|U\.S\.|\bUS\b|\bUSA\b|American", "United Kingdom": r"United Kingdom|\bUK\b|Britain|British|England",
    "Australia": r"Australia|Australian", "Canada": r"Canada|Canadian", "India": r"\bIndia\b|Indian", "China": r"China|Chinese|Beijing",
    "Russia": r"Russia|Russian|Moscow", "Ukraine": r"Ukraine|Ukrainian", "Iran": r"\bIran\b|Iranian", "North Korea": r"North Korea|DPRK|Pyongyang",
    "Israel": r"Israel|Israeli", "Germany": r"Germany|German\b", "France": r"France|French", "Japan": r"Japan|Japanese", "South Korea": r"South Korea|Korean",
    "Brazil": r"Brazil|Brazilian", "Singapore": r"Singapore", "Netherlands": r"Netherlands|Dutch", "Italy": r"\bItaly\b|Italian", "Spain": r"\bSpain\b|Spanish",
    "Poland": r"Poland|Polish", "Taiwan": r"Taiwan", "Turkey": r"Turkey|Turkish|T\u00fcrkiye", "Saudi Arabia": r"Saudi", "United Arab Emirates": r"\bUAE\b|Emirates|Dubai",
    "Pakistan": r"Pakistan", "Vietnam": r"Vietnam", "Indonesia": r"Indonesia", "Mexico": r"Mexico|Mexican", "South Africa": r"South Africa", "Nigeria": r"Nigeria",
    "Sweden": r"Sweden|Swedish", "Switzerland": r"Switzerland|Swiss", "Ireland": r"Ireland|Irish", "New Zealand": r"New Zealand", "Egypt": r"Egypt",
}
INDUSTRIES = {
    "Healthcare": r"healthcare|hospital|medical|patient|pharma|clinic|health system|health insur",
    "Financial services": r"bank|financ|insurance|fintech|payment|credit card|crypto|brokerage",
    "Government": r"government|ministry|federal|municipal|city of|county|state agency|parliament|public sector",
    "Defense and aerospace": r"defen[cs]e|military|aerospace|army|navy|air force|nato",
    "Energy and utilities": r"energy|oil and gas|power grid|utility|utilities|pipeline|electric",
    "Education": r"universit|school|college|education|student",
    "Telecommunications": r"telecom|telco|mobile carrier|isp\b|broadband",
    "Technology": r"software vendor|saas|cloud provider|tech compan|developer|open[- ]source",
    "Retail and e-commerce": r"retail|e-?commerce|shopping|merchant|store",
    "Manufacturing": r"manufactur|industrial|factory|automotive|supply chain",
    "Transportation and logistics": r"airline|airport|shipping|logistics|railway|transport|port authority",
    "Media and entertainment": r"media|broadcast|newspaper|gaming|game studio|streaming",
    "Critical infrastructure": r"critical infrastructure|ics\b|scada|operational technology|water system",
}
_CO = {k: re.compile(v) for k, v in COUNTRIES.items()}
_IN = {k: re.compile(v, re.I) for k, v in INDUSTRIES.items()}


def tag_geo_sector(text):
    co = [k for k, r in _CO.items() if r.search(text)]
    for iso in geo.geo_names(text) + geo.geo_extra(text):  # every country, not only the first few hundred stories' worth
        name = geo.ISO2NAME.get(iso)
        if name and name not in co:
            co.append(name)
    ind = [k for k, r in _IN.items() if r.search(text)]
    return co[:4], ind[:3]


def collect(actors, now=None, sources=None, max_age_days=None, per_source=None, deadline=None, fetch_timeout=60):
    now = now or dt.datetime.now(dt.timezone.utc)
    cutoff = now - dt.timedelta(days=max_age_days or MAX_AGE_DAYS)
    per_source = per_source or PER_SOURCE
    matcher, lookup = build_actor_matcher(actors)
    out, status, seen = [], [], set()
    for src in (sources or SOURCES):
        entry = {"id": src["id"], "name": src["name"], "group": src["group"], "url": src["url"], "ok": False, "count": 0}
        try:
            if deadline and time.monotonic() > deadline:
                entry["error"] = "time budget used"
                status.append(entry)
                continue
            parsed = parse_feed(fetch_bytes(src["url"], fetch_timeout))
            parsed = [p for p in parsed if p["date"] and p["date"] <= now + dt.timedelta(hours=6)]
            parsed.sort(key=lambda p: p["date"], reverse=True)
            kept = 0
            for p in parsed:
                if p["date"] < cutoff or kept >= per_source:
                    continue
                text = f'{p["title"]} {p["summary"]}'
                if src.get("filter") and not SECURITY_WORDS.search(text):
                    continue
                key = p["link"].split("#")[0].rstrip("/")
                if key in seen:
                    continue
                seen.add(key)
                cves = sorted({c.upper() for c in CVE_RE.findall(text)})[:6]
                actors_found = []
                if matcher:
                    for m in matcher.findall(text):
                        aid = lookup[m.lower()]
                        if aid not in actors_found:
                            actors_found.append(aid)
                out.append({
                    "id": hashlib.sha1(key.encode()).hexdigest()[:10], "s": src["id"],
                    "t": clean_text(p["title"], 200), "u": p["link"],
                    "d": p["date"].replace(microsecond=0).isoformat(),
                    "x": ("" if clean_text(p["summary"], 210) in ("Comments", "Article URL") else clean_text(p["summary"], 480)), "xl": ("" if clean_text(p["summary"], 210) in ("Comments", "Article URL") else clean_text(p["summary"], 650)), "c": cves, "a": actors_found[:3], "co": tag_geo_sector(p["title"] + ". " + p["summary"])[0], "in": tag_geo_sector(p["title"] + ". " + p["summary"])[1],
                })
                kept += 1
            entry.update(ok=True, count=kept)
        except Exception as e:  # noqa: BLE001
            entry["error"] = str(e)[:140]
        status.append(entry)
    out.sort(key=lambda i: i["d"], reverse=True)
    return out, status
