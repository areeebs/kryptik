"""Breached companies: one record per publicly reported breach, with who, how, what and what the company did.

Source: the Have I Been Pwned breach catalogue (https://haveibeenpwned.com/api/v3/breaches). The text is licensed CC BY 4.0, so every record
keeps the attribution and the original report links. Nothing here is invented: the "who", "how", "confirmed" and "response" fields are read
from the sentences of that report, and each one keeps the sentence it came from. The rest (country, industry) is an estimate from the
domain and the wording, and the page says so. Related stories come from the news KRYPTIK already collects.
Writes docs/data/breaches.json. Standard library only.
"""
from __future__ import annotations

import html
import re
from datetime import datetime

CCTLD = {"au": "Australia", "uk": "United Kingdom", "co.uk": "United Kingdom", "ac.uk": "United Kingdom", "fr": "France", "de": "Germany", "it": "Italy", "es": "Spain",
         "pt": "Portugal", "nl": "Netherlands", "be": "Belgium", "ch": "Switzerland", "at": "Austria", "se": "Sweden", "no": "Norway", "dk": "Denmark", "fi": "Finland",
         "ie": "Ireland", "pl": "Poland", "cz": "Czechia", "ru": "Russia", "ua": "Ukraine", "tr": "Turkey", "il": "Israel", "in": "India", "pk": "Pakistan",
         "cn": "China", "jp": "Japan", "kr": "South Korea", "tw": "Taiwan", "hk": "Hong Kong", "sg": "Singapore", "my": "Malaysia", "id": "Indonesia", "ph": "Philippines",
         "th": "Thailand", "vn": "Vietnam", "nz": "New Zealand", "ca": "Canada", "mx": "Mexico", "br": "Brazil", "ar": "Argentina", "cl": "Chile", "co": "Colombia",
         "pe": "Peru", "za": "South Africa", "ng": "Nigeria", "ke": "Kenya", "eg": "Egypt", "sa": "Saudi Arabia", "ae": "United Arab Emirates", "gr": "Greece",
         "ro": "Romania", "hu": "Hungary", "bg": "Bulgaria", "rs": "Serbia", "hr": "Croatia", "lt": "Lithuania", "lv": "Latvia", "ee": "Estonia", "is": "Iceland"}
COUNTRY_WORDS = {"Australia": "Australian|Australia", "United Kingdom": "UK-based|British|United Kingdom|\\bUK\\b|England|Scottish|Welsh", "France": "French|France",
                 "Germany": "German|Germany", "Italy": "Italian|Italy", "Spain": "Spanish|Spain", "Portugal": "Portuguese|Portugal", "Netherlands": "Dutch|Netherlands",
                 "Belgium": "Belgian|Belgium", "Switzerland": "Swiss|Switzerland", "Sweden": "Swedish|Sweden", "Norway": "Norwegian|Norway", "Denmark": "Danish|Denmark",
                 "Finland": "Finnish|Finland", "Ireland": "Irish|Ireland", "Poland": "Polish|Poland", "Russia": "Russian|Russia", "Ukraine": "Ukrainian|Ukraine",
                 "Turkey": "Turkish|Turkey", "Israel": "Israeli|Israel", "India": "Indian|India", "Pakistan": "Pakistani|Pakistan", "China": "Chinese|China",
                 "Japan": "Japanese|Japan", "South Korea": "Korean|South Korea", "Taiwan": "Taiwanese|Taiwan", "Singapore": "Singaporean|Singapore",
                 "Malaysia": "Malaysian|Malaysia", "Indonesia": "Indonesian|Indonesia", "Philippines": "Filipino|Philippines", "Thailand": "Thai\\b|Thailand",
                 "Vietnam": "Vietnamese|Vietnam", "New Zealand": "New Zealand", "Canada": "Canadian|Canada", "Mexico": "Mexican|Mexico", "Brazil": "Brazilian|Brazil",
                 "Argentina": "Argentin", "Colombia": "Colombian|Colombia", "South Africa": "South African", "Nigeria": "Nigerian|Nigeria", "Saudi Arabia": "Saudi",
                 "United Arab Emirates": "Emirati|\\bUAE\\b|Dubai", "Greece": "Greek|Greece", "United States": "American|United States|\\bUS-based|\\bU\\.S\\.|\\bUS\\b"}
COUNTRY_RE = [(c, re.compile(p)) for c, p in COUNTRY_WORDS.items()]
INDUSTRY = [("Healthcare", r"health ?care|medical|hospital|patient|pharma|clinic|dental|cancer|therap|diagnos"), ("Education", r"universit|college|school|student|education|e-learning|learning platform"),
            ("Government", r"government|ministry|municipal|police|political party|city council|public sector|federal agency|state agency"), ("Financial services", r"\bbank(?:ing)?\b|stock|fintech|insurance|lender|payments? (?:company|provider|platform)|loan|financial (?:services|firm|institution)|crypto|brokerage"),
            ("Telecommunications", r"telecom|mobile network|broadband|internet service provider|cable (?:company|operator)"), ("Retail and e-commerce", r"retailer|e-commerce|online (?:store|shop|marketplace)|fashion|apparel|beauty|grocery|cosmetic|clothing|jewell?ery|furniture|sporting goods"),
            ("Gaming", r"gaming|video game|esports|game (?:studio|developer|publisher|service)|cheat"), ("Technology and software", r"software|saas|cloud|hosting|vpn|developer|technology (?:company|provider)|analytics|cybersecurity|web platform"),
            ("Media and entertainment", r"media|broadcast|streaming|news (?:site|outlet|organi[sz]ation)|music|film|entertainment|publisher|social network|dating"), ("Travel and hospitality", r"travel|hotel|airline|airport|hospitality|cruise|tourism|rail(?:way|road)|holiday"),
            ("Manufacturing and industry", r"manufactur|industrial|engineering|construction|automotive|distributor|logistics|wholesale|tool maker"), ("Energy and utilities", r"energy (?:company|provider)|utility|utilities|electricity|oil and gas")]
INDUSTRY_RE = [(n, re.compile(p, re.I)) for n, p in INDUSTRY]
# How it happened: tag, label, pattern. The sentence that matched is kept as the evidence.
METHODS = [
    ("extortion", "Extortion (pay or leak)", r"pay or leak|extortion|ransom|threatened to (?:publish|leak)"),
    ("exploit", "Exploited a software flaw", r"zero-day|vulnerabilit|exploit|CVE-\d{4}-\d{4,}|unpatched"),
    ("saas", "Cloud or CRM account access", r"salesforce|snowflake|zendesk|okta|sharepoint|mixpanel|drift|hubspot|oauth|api key|access token|cloud (?:storage|instance)|microsoft entra|azure|amazon s3|bucket"),
    ("social", "Phishing or social engineering", r"phish|vishing|social engineering|impersonat|help ?desk"),
    ("thirdparty", "Third party or supplier", r"third[- ]party|service provider|external provider|supplier|vendor|supply chain"),
    ("creds", "Stolen or reused passwords", r"credential stuffing|stolen credentials|compromised (?:account|credentials)|password reuse|brute[- ]force"),
    ("stealer", "Infostealer malware", r"stealer|infostealer|infected (?:computers|devices)|malware"),
    ("scrape", "Scraping", r"scrap(?:ed|ing)"),
    ("misconfig", "Exposed or misconfigured system", r"misconfigur|exposed (?:database|server|bucket)|unsecured|publicly accessible|left open|without (?:a )?password|unprotected"),
    ("insider", "Insider or leaked by an employee", r"insider|former employee|rogue employee"),
    ("ai", "AI-assisted attack", r"AI-(?:powered|assisted|driven)|artificial intelligence"),
]
METHOD_RE = [(t, l, re.compile(p, re.I)) for t, l, p in METHODS]
CONFIRM = re.compile(r"confirm|acknowledg|disclosure notice|self-?submitted|self-?reported|publicly (?:disclosed|stated)|notified (?:customers|users|affected)|advised (?:customers|users|that|the)|stated that|said that|issued a statement|filed with|regulator|SEC filing|8-K", re.I)
CLAIM = re.compile(r"alleged|claimed|purported|appeared on|listed (?:on|them)|posted (?:to|on)|published (?:to|on) a", re.I)
RESPONSE = re.compile(r"notified|advised|engaged|engaged forensic|investigat|reset|forced|credit monitoring|identity protection|law enforcement|regulator|report(?:ed)? (?:it )?to|took (?:the )?(?:system|service|site) offline|shut down|patched|rotated|revoked|offered|invalidated|self-?submitted", re.I)
GENERIC_GROUPS = {"The", "A", "An", "Europol", "Eurojust", "Microsoft", "Google", "Operation", "Telegram", "Discord", "Salesforce", "Version", "Verified", "Turkish", "Russian", "Chinese", "Iranian", "Real", "Little", "Master"}
WORDS = {"broader", "larger", "wider", "major", "global", "recent", "new", "similar", "separate", "targeted", "coordinated", "large", "wide", "ongoing", "massive", "sophisticated", "alleged", "broad", "mass", "known", "notorious"}
GROUP_PATTERNS = [re.compile(p) for p in (
    r"(?:extortion|ransomware|hacking|threat|cybercrime|hacktivist) (?:group|gang|collective|actor|crew)s? (?:known as |called |named |dubbed )?[\"“']?([A-Z][\w-]+(?: [A-Z][\w-]+)?)",
    r"\b([A-Z][\w-]+(?: [A-Z][\w-]+)?) (?:extortion|ransomware|hacking|hacker|cybercrime|hacktivist) (?:group|gang|collective|crew)",
    r"\ban? ([A-Za-z0-9][\w-]{3,24}) (?:extortion|ransomware|hacking) (?:attack|campaign|group)",
    r"(?:calling|called|known as|dubbed|named) (?:themselves |itself )?[\"“]([A-Z][^\"”]{2,28})[\"”]",
)]
SENT = re.compile(r"(?<=[.!?])\s+(?=[A-Z“\"'(])")


def clean(desc: str) -> tuple[str, list[str]]:
    links = [u for u in re.findall(r'href="([^"]+)"', desc)]
    text = html.unescape(re.sub(r"<[^>]+>", "", desc))
    return re.sub(r"\s+", " ", text).strip(), links


def country_of(domain: str, text: str) -> tuple[str, str]:
    d = (domain or "").lower()
    for suf in sorted(CCTLD, key=len, reverse=True):
        if d.endswith("." + suf):
            return CCTLD[suf], "domain"
    best = None
    for c, rx in COUNTRY_RE:
        m = rx.search(text)
        if m and (best is None or m.start() < best[1]):
            best = (c, m.start())
    return (best[0], "text") if best else ("", "")


def industry_of(text: str) -> str:
    head = (sentences(text) or [""])[0][:300]
    for n, rx in INDUSTRY_RE:
        if rx.search(head):
            return n
    return ""


def named_groups(text: str, actors: list[dict]) -> list[dict]:
    """Actors the report names: known ones from our ATT&CK data first, then groups the sentence itself calls a group."""
    found, seen = [], set()
    for a in actors:
        for n in [a["name"]] + list(a.get("aliases") or []):
            if len(n) >= 5 and re.search(r"(?<![A-Za-z0-9])" + re.escape(n) + r"(?![A-Za-z0-9])", text):
                if a["id"] not in seen:
                    seen.add(a["id"])
                    found.append({"n": a["name"], "id": a["id"]})
                break
    for rx in GROUP_PATTERNS:
        for m in rx.finditer(text):
            n = re.sub(r"^The ", "", m.group(1).strip(" ,.'\""))
            n = re.split(r"\s+(?:group|gang|claimed|published|said|and)\b", n)[0].strip()
            if n.lower() in WORDS or len(n) < 3 or n in GENERIC_GROUPS or n.split()[0] in GENERIC_GROUPS:
                continue
            if any(n.lower() == f["n"].lower() for f in found):
                continue
            sent = next((x for x in sentences(text) if n in x), "")
            if not re.search(r"group|gang|collective|hacker|extortion|ransom|actor|threat", sent, re.I) or re.search(r"forum|board|incarnation|iteration|version", sent, re.I) and rx is GROUP_PATTERNS[2]:
                continue
            found.append({"n": n, "id": ""})
    return found[:4]


def sentences(text: str) -> list[str]:
    return [s.strip() for s in SENT.split(text) if s.strip()]


def build_one(b: dict, actors: list[dict], news: list[dict], cves_seen: set[str]) -> dict | None:
    if b.get("IsFabricated") or b.get("IsSpamList") or b.get("IsRetired"):
        return None
    text, links = clean(b.get("Description", ""))
    sents = sentences(text)
    dom = (b.get("Domain") or "").lower()
    own = {dom, "www." + dom}
    srcs = []
    for u in links:
        host = re.sub(r"^https?://(www\.)?", "", u).split("/")[0].lower()
        if u.startswith("http") and host not in own and u not in srcs and "haveibeenpwned.com" not in host:
            srcs.append(u)
    methods, used = [], set()
    for tag, label, rx in METHOD_RE:
        ev = next((s for s in sents if rx.search(s)), "")
        if ev and tag not in used:
            used.add(tag)
            methods.append({"t": tag, "l": label, "e": ev[:300]})
    if b.get("IsStealerLog") and "stealer" not in used:
        methods.append({"t": "stealer", "l": "Infostealer malware", "e": "Listed as a stealer log collection."})
    conf_s = next((s for s in sents if CONFIRM.search(s)), "")
    claim_s = next((s for s in sents if CLAIM.search(s)), "")
    if conf_s and re.search(r"confirm|acknowledg|disclosure notice|self-?submitted|self-?reported|statement|filed", conf_s, re.I):
        status = "confirmed"
    elif conf_s:
        status = "reported"
    elif claim_s:
        status = "claimed"
    else:
        status = "reported"
    resp = [s[:300] for s in sents if RESPONSE.search(s)][:3]
    actors_named = named_groups(text, actors)
    country, basis = country_of(dom, text)
    # Our own news: a story about this company (its name or domain) published since the breach.
    key = re.sub(r"\.(com|net|org|io|co|uk|edu|gov|fr|de|au|ca)$", "", dom.split("/")[0])
    title = (b.get("Title") or b.get("Name") or "").strip()
    toks = {t.lower() for t in (title, key) if len(t) >= 5 and t.lower() not in ("breach", "stealer logs")}
    rel = []
    for n in news:
        hay = (n["t"] + " " + (n.get("x") or "")[:200]).lower()
        if any(re.search(r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])", hay) for t in toks) and (n["d"] or "")[:10] >= (b.get("BreachDate") or "")[:7] + "-01":
            rel.append({"t": n["t"][:140], "u": n["u"], "d": (n["d"] or "")[:10], "s": n["s"]})
    cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", text)))
    return {
        "id": b["Name"], "t": title, "dom": dom, "date": b.get("BreachDate") or "", "added": (b.get("AddedDate") or "")[:10], "n": b.get("PwnCount") or 0,
        "cls": b.get("DataClasses") or [], "ver": bool(b.get("IsVerified")), "sens": bool(b.get("IsSensitive")),
        "txt": text, "src": srcs[:3], "ac": actors_named, "m": methods, "st": status, "stm": (conf_s or claim_s)[:300], "resp": resp,
        "co": country, "cob": basis, "ind": industry_of(text), "news": rel[:5], "cv": cves,
    }


def build(raw: list[dict], actors: list[dict], news: list[dict], now_iso: str) -> dict:
    out = []
    for b in raw:
        r = build_one(b, actors, news, set())
        if r:
            out.append(r)
    out.sort(key=lambda x: (x["date"], x["added"]), reverse=True)
    return {"updated": now_iso, "source": "https://haveibeenpwned.com", "license": "CC BY 4.0", "n": len(out), "breaches": out}
