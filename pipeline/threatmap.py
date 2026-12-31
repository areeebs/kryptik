"""Data for the Live threat map. Standard library only, no AI.

Every report on the map is a news or advisory item from the feeds KRYPTIK already reads. A report is kept only when it has a
link to its source. The label on a report comes from who published it, never from a guess:

  Advisories (CISA, NCSC, CERT-EU, ...)  -> "Published by an agency"
  a headline that says "confirms", "discloses" ... -> "Confirmed by the victim"
  "claims", "allegedly", "leak site" ...  -> "Claim, not confirmed"
  anything else                           -> "Reported by the press" or "Reported by a security firm"

Ransomware.live data is reduced to counts by country, industry and gang. Victim names are never stored.
Malware servers come from abuse.ch Feodo Tracker (CC0). Exploit chances come from FIRST EPSS.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
import time
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

UA = "KRYPTIK/1.0 (+https://github.com/areeebs/kryptik)"
KEEP_DAYS = 400
MAX_REPORTS = 1500

# ISO alpha-2 for the country names the news tagger produces
from geo import NAME2ISO, GEO_RX, geo_names, geo_extra  # noqa: E402

INCIDENT = re.compile(r"\b(breach\w*|ransomware|data leak\w*|leaks?|leaked|hacked|hackers?|cyber ?attack\w*|cyber ?incident|ddos|denial[- ]of[- ]service|"
                      r"skimm\w*|extort\w*|compromis\w*|stolen|intrusion|attack(?:s|ed)? (?:on|against|hits?)|outage|exposed)\b", re.I)
HOWTO = re.compile(r"\b(how to|tutorial|webinar|podcast|guide|survey|report finds|top \d+|best practices|what is)\b", re.I)
CONFIRM = re.compile(r"\b(confirms?|confirmed|discloses?|disclosed|notif(?:y|ies|ied)|says it|announces?|admits?|warns customers|tells customers|statement)\b", re.I)
CLAIM = re.compile(r"\b(claims?|claimed|allegedly|alleged|purported(?:ly)?|threat actor says|hackers? say|listed on|leak site|for sale|selling)\b", re.I)
KINDS = [
    ("ransom", re.compile(r"ransomware|extort|leak site|encrypt(?:ed|s) (?:files|systems)", re.I)),
    ("supplier", re.compile(r"third[- ]party|supplier|vendor|supply[- ]chain|service provider|outsourc", re.I)),
    ("ddos", re.compile(r"\bddos\b|denial[- ]of[- ]service", re.I)),
    ("skim", re.compile(r"skimm|magecart|checkout (?:page|script)", re.I)),
    ("phish", re.compile(r"phish|smish|vish|social engineering|fake (?:it )?support", re.I)),
    ("breach", re.compile(r"data breach|breach(?:ed)?|data leak|leaked|exposed (?:data|records|database)|stolen data|records (?:stolen|exposed)|customer data|personal (?:data|information)|passport|credentials (?:stolen|leaked)", re.I)),
    ("malware", re.compile(r"malware|trojan|backdoor|botnet|infostealer|info-stealer|spyware|wiper|rootkit|loader|stealer", re.I)),
    ("outage", re.compile(r"outage|went down|services? (?:down|disrupted)|disruption", re.I)),
    ("hacktivism", re.compile(r"hacktivis\w*|defac\w+|pro-(?:russian|ukrainian|palestinian|israeli)|noname057|killnet|anonymous sudan", re.I)),
    ("aisys", re.compile(r"(?:gemini|chatgpt|openai|anthropic|copilot|llm|ai model|ai platform|mcp server|ai agent)s?\b.{0,60}(?:attack|breach|leak|compromis|hijack|jailbreak|prompt injection|vulnerab)|(?:attack|breach|leak|compromis|hijack|prompt injection).{0,60}(?:gemini|chatgpt|openai|anthropic|copilot|llm|ai model|ai platform|mcp server)", re.I)),
    ("attack", re.compile(r"cyber ?-?attack|hacked|hackers?|intrusion|compromis\w+|unauthori[sz]ed access|breach", re.I)),
    ("state", re.compile(r"nation[- ]state|state[- ]sponsored|state[- ]backed|\bAPT\d+|cyber ?war|cyber espionage|critical infrastructure|scada|\bICS\b|sabotage", re.I)),
]
OPINION = re.compile(r"\b(opinion|editorial|op-ed|podcast|webinar|survey|predictions?|trends? (?:for|in) 20|top \d+|explained|what is|what to know|how to|tips|guide|checklist|rules|regulations?|policy|bill|lawmakers|conference|summit|awards?|appoints?|hires|funding|raises|acquires?|acquisition|partnership|launches|unveils|market (?:size|report)|stock|shares)\b", re.I)
STRONG = re.compile(r"data breach|breached|ransomware|hacked|data leak|leaked|compromis\w+|exposed|stolen|outage|ddos|malware|cyber ?attack|intrusion|extort", re.I)
AI_TOOL = re.compile(r"\bAI[- ](?:powered|driven|enabled|agent\w*|tools?)|agentic|\bLLM[- ]|ARTEX|HexStrike|PentAGI|Cairn|Cyber Strike AI|AI-assisted", re.I)
ATTACKER = re.compile(r"\b(attackers?|threat actors?|hackers?|cyber ?criminals?|intruders?|adversar\w+|criminals|attacks? (?:tools?|framework))\b", re.I)


AI_ACT = re.compile(r"\b(?:AI|agentic|LLM)[- ](?:\w+[- ]){0,3}?(?:cyber ?)?(?:attacks?|attackers?|intrusions?|hack\w*|campaigns?|breach\w*|malware|ransomware|exploit\w*|zero-days?)\b", re.I)
AI_TOOLS = re.compile(r"\b(?:ARTEX|HexStrike|PentAGI|CyberStrikeAI|Cyber Strike AI)\b")
AI_USED = re.compile(r"\b(?:used|using|uses|abus\w+|weaponi[sz]\w+|leverag\w+)\W+(?:\w+\W+){0,3}(?:AI|agentic|LLM)\b", re.I)
DEFENCE = re.compile(r"attack (?:testing|simulation|surface|path)|AI[- ]powered (?:cyber ?security|SOC|defen[cs]e|detection)|AI scanner|AI finds|to fight AI|fight AI with|shadow AI|AI security (?:tool|platform)|best .{0,30}tools", re.I)


PAGED = [("securityweek", "https://www.securityweek.com/feed/?paged=%d", 60, 1, 1), ("secaffairs", "https://securityaffairs.com/feed?paged=%d", 60, 1, 1),
         ("thn", "https://thehackernews.com/feeds/posts/default?alt=rss&start-index=%d&max-results=25", 26, 25, 1), ("cluley", "https://grahamcluley.com/feed/?paged=%d", 12, 1, 1), ("acsm", "https://australiancybersecuritymagazine.com.au/feed/?paged=%d", 9, 1, 1)]
NONCYBER = re.compile(r"hacked to death|hacked down|machete|massacre|gunmen|armed (?:attackers|men)|shot dead|stabbed|beheaded|\bbandits?\b|\bkilled\b", re.I)
GN_EN = {"AU", "BD", "CA", "GH", "IN", "ID", "IE", "IL", "KE", "MY", "NZ", "NG", "PK", "PH", "SG", "ZA", "GB", "US"}  # countries with their own English Google News edition


def country_news(budget: int = 100) -> list:
    """Recent incident headlines per country from Bing News search feeds. Each item links straight to its publisher.
    The country is read from the headline or article by classify and apply_articles, never assumed from the search."""
    import time
    import urllib.parse
    import concurrent.futures as cf
    import news
    deadline = time.monotonic() + budget
    jobs = [(name, v) for name, _ in sorted(set(NAME2ISO.items())) for v in (0, 1)]
    terms = ['("data breach" OR cyberattack OR ransomware OR "data leak")', '(hacked OR outage OR malware OR "cyber attack" OR DDoS)']

    def one(job):
        name, v = job
        if time.monotonic() > deadline:
            return []
        url = "https://www.bing.com/news/search?q=%s&format=rss&setlang=en&qft=interval%%3d%%228%%22" % urllib.parse.quote(terms[v] + ' "' + name + '"')
        try:
            rows = news.parse_feed(http(url, 15, 2_000_000, {"Accept": "application/rss+xml"}))
        except Exception:
            return []
        out = []
        for p in rows[:25]:
            link = str(p.get("link", ""))
            real = urllib.parse.parse_qs(urllib.parse.urlparse(link).query).get("url", [link])[0]
            host = urllib.parse.urlparse(real).netloc.lower().removeprefix("www.")
            title = str(p.get("title", "")).strip()
            d = p.get("date")
            out.append({"t": title, "u": real, "d": d.replace(microsecond=0).isoformat() if d else "", "x": news.clean_text(str(p.get("summary", "")), 400), "sn": host or "News",
                        "g": "News", "s": "bn", "co": news.tag_geo_sector(title + ". " + str(p.get("summary", "")))[0], "in": news.tag_geo_sector(title)[1],
                        "c": sorted({c.upper() for c in news.CVE_RE.findall(title)})[:6], "a": []})
        return out
    got = []
    with cf.ThreadPoolExecutor(8) as ex:
        for part in ex.map(one, jobs):
            got += part
    seen, uniq = set(), []
    for i in got:
        if i["u"].startswith("http") and i["u"] not in seen:
            seen.add(i["u"]); uniq.append(i)
    print("  threat map: country searches gave %d items for %d countries" % (len(uniq), len(jobs) // 2))
    return uniq


HOME = {"itnews": "AU", "acsm": "AU", "mandarin": "AU"}  # an incident story from an Australian outlet with no other country named is placed in Australia


def pcollect(actors: list, sources: list, days: int, per_source: int, budget: int) -> list:
    """Read many feed pages at the same time (10 at once) inside a time budget, so a long list never slows the hourly build."""
    import time
    import concurrent.futures as cf
    import news
    deadline = time.monotonic() + budget

    def one(src):
        try:
            items, _ = news.collect(actors, sources=[src], max_age_days=days, per_source=per_source, deadline=deadline, fetch_timeout=12)
            return items
        except Exception:
            return []
    out = []
    with cf.ThreadPoolExecutor(10) as ex:
        for part in ex.map(one, sources):
            out += part
    return out


def collect_extra(actors: list, days: int, per_source: int, budget: int = 150) -> list:
    from feeds_extra import EXTRA, EXTRA_HOME
    HOME.update(EXTRA_HOME)
    out = pcollect(actors, EXTRA, days, per_source, budget)
    print("  threat map: extra feeds gave %d items from %d feeds" % (len(out), len(EXTRA)))
    return out


def backfill(root: Path, actors: list, srcs_all: list, days: int = 90) -> list:
    """One time: read as far back as the feeds allow, so the 30 and 90 day views have real history. Same feeds, same tagging, same rules."""
    import news
    sources = list(srcs_all)
    for sid, tpl, pages, step, first in PAGED:
        base = next((x for x in srcs_all if x["id"] == sid), None)
        if base:
            sources += [dict(base, url=tpl % ((pg - 1) * step + first)) for pg in range(2, pages + 1)]
    import time
    items = pcollect(actors, sources, days, 600, 400)
    items += collect_extra(actors, days, 600, 240)
    print("  threat map: backfill read %d items from %d feed pages" % (len(items), len(sources)))
    return items


def ai_used(text: str) -> bool:
    """AI counts only when the text puts AI or a named attack framework with an attack, or says attackers used AI.
    A vendor's AI product, or AI used for defence, does not qualify."""
    title = text
    if DEFENCE.search(title) and not AI_TOOLS.search(title):
        return False
    if AI_TOOLS.search(text):
        return True
    if AI_ACT.search(text) or AI_USED.search(text):
        return bool(ATTACKER.search(text) or re.search(r"attack|intrusion|hack|breach|campaign|exploit", text, re.I))
    return any(ATTACKER.search(text[max(0, m.start() - 100): m.end() + 100]) for m in AI_TOOL.finditer(text))


ORIGINS = [("KP", r"North Korea|DPRK|Democratic People's Republic of Korea"), ("RU", r"\bRussia|\bRussian"), ("CN", r"\bChina\b|\bChinese\b|\bPRC\b"), ("IR", r"\bIran\b|\bIranian"),
           ("VN", r"\bVietnam"), ("PK", r"\bPakistan"), ("IN", r"\bIndia\b|\bIndian\b"), ("BY", r"\bBelarus"), ("IL", r"\bIsrael"), ("TR", r"\bTurkey\b|\bTurkish\b"), ("UA", r"\bUkrain")]


def actor_origins(actors: list) -> dict:
    """Where a group is based, read from the first 300 characters of its MITRE ATT&CK description. Empty when the text does not say."""
    out = {}
    for a in actors or []:
        head = str(a.get("desc", ""))[:300]
        best = None
        for cc, rx in ORIGINS:
            m = re.search(rx, head)
            if m and (best is None or m.start() < best[0]):
                best = (m.start(), cc)
        out[a.get("id")] = (str(a.get("name", ""))[:60], best[1] if best else "")
    return out


NAME_IND = [("Healthcare", r"hospital|health|medical|clinic|dental|pharma|therapeutic|care\b|physician|wellness|lab(?:oratory|s)?\b|surgical|radiology"),
            ("Financial services", r"\bbank|bancorp|bancshares|credit union|financ|insurance|assurance|capital|trust\b|mortgage|lending|payment|crypto|invest|wealth|securities|fund\b"),
            ("Education", r"universit|college|school|academy|district|education|institute|campus"),
            ("Government", r"\bcity of|county|state of|department|ministry|township|municipal|council|authority|agency|commission|\bport of|parish|village of|town of|public"),
            ("Telecommunications", r"telecom|communications|wireless|broadband|mobile|cable"),
            ("Energy and utilities", r"energy|power|electric|\boil\b|\bgas\b|petrol|utility|utilities|water\b|solar|fuel"),
            ("Transportation and logistics", r"airline|airways|airport|logistics|freight|shipping|transport|trucking|rail|cargo|aviation|marine|delivery"),
            ("Retail and e-commerce", r"retail|store|stores|shop|market|foods?\b|grocery|restaurant|brands?\b|apparel|fashion|e-?commerce|outlet|hotel|resort|casino|gaming|travel|hospitality"),
            ("Manufacturing", r"manufactur|industries|industrial|steel|chemical|machinery|motors|automotive|products\b|packaging|materials|construction|builders|engineering"),
            ("Media and entertainment", r"media|news|studios?|entertainment|broadcast|publishing|music|film"),
            ("Technology", r"software|technolog|systems|\bdata\b|cloud|digital|cyber|network|\btech\b|semiconductor|computing|labs\b|solutions|\bai\b|internet"),
            ("Professional services", r"\blaw\b|legal|attorney|accounting|\bcpa\b|consult|advisor|group llp|partners|staffing|services")]
_NAME_IND = [(k, re.compile(v, re.I)) for k, v in NAME_IND]


def infer_industry(text: str) -> str:
    """Industry from the words in a company name or headline. This is KRYPTIK's reading, and 'Other' when no word fits."""
    for k, rx in _NAME_IND:
        if rx.search(text or ""):
            return k
    return "Other"


def sic_industry(sic: str) -> str:
    """Industry from the SEC's own industry code for the filer."""
    try:
        n = int(str(sic)[:4]); d = n // 100
    except ValueError:
        return ""
    if 100 <= n < 1000: return "Agriculture"
    if d in (10, 12, 13, 14): return "Energy and utilities"
    if 15 <= d <= 17: return "Manufacturing"
    if d == 28 and n in (2833, 2834, 2835, 2836): return "Healthcare"
    if 3570 <= n <= 3579 or 3660 <= n <= 3679 or d == 38 or n == 3559: return "Technology"
    if 20 <= d <= 39: return "Manufacturing"
    if d == 48: return "Telecommunications"
    if 40 <= d <= 47: return "Transportation and logistics"
    if d == 49: return "Energy and utilities"
    if 50 <= d <= 59: return "Retail and e-commerce"
    if d == 65: return "Real estate"
    if 60 <= d <= 67: return "Financial services"
    if d == 73: return "Technology"
    if d == 78: return "Media and entertainment"
    if d == 80: return "Healthcare"
    if d == 82: return "Education"
    if d == 87: return "Professional services"
    if 90 <= d <= 99: return "Government"
    return "Other"


GROUP_BY = {"Advisories": "Governments", "Threat intel": "Security firms", "News": "News"}


def classify(item: dict, srcs: dict | None = None, actors: dict | None = None):
    """Return a report dict for a news item, or None when it is not an incident or has no country or no link."""
    title = str(item.get("t", ""))
    url = str(item.get("u", ""))
    text = f'{title} {item.get("x", "")}'
    ai_title = ai_used(title)
    if not url.startswith(("http://", "https://")) or HOWTO.search(title) or NONCYBER.search(title) or not (INCIDENT.search(title) or ai_title):
        return None
    if re.search(r"\bCVE-\d{4}-\d+", title, re.I) and not re.search(r"breach|ransomware|hacked|attack", title, re.I):
        return None
    if OPINION.search(title) and not STRONG.search(title):
        return None
    cos = [NAME2ISO[c] for c in (item.get("co") or []) if c in NAME2ISO][:2]
    if not cos:
        cos = geo_names(title)
    if not cos:
        cos = geo_extra(title)
    if not cos and item.get("s") in HOME:
        cos = [HOME[item["s"]]]
    kinds = [k for k, rx in KINDS if rx.search(text)]
    ai = ai_title or (bool(INCIDENT.search(title)) and ai_used(text))
    if ai:
        kinds.append("ai")
    name, group = (srcs or {}).get(item.get("s"), (item.get("sn") or item.get("s") or "", item.get("g") or ""))
    if group == "Advisories":
        st = ["ok", "Published by an agency"]
    elif CLAIM.search(title):
        st = ["cl", "Claim, not confirmed"]
    elif CONFIRM.search(title):
        st = ["ok", "Attack confirmed by the victim; the attackers' claim is unverified" if CLAIM.search(f"{title} {item.get('xl') or item.get('x', '')}") else "Confirmed by the victim, as reported"]
    elif group == "Threat intel":
        st = ["rp", "Reported by a security firm"]
    else:
        st = ["rp", "Reported by the press"]
    ind = (item.get("in") or [None])[0] or infer_industry(title)
    return {"id": hashlib.sha1(url.split("#")[0].rstrip("/").encode()).hexdigest()[:10], "t": title[:220], "u": url, "s": name,
            "by": GROUP_BY.get(group, "News"), "d": str(item.get("d", ""))[:19], "cc": cos, "ind": ind, "k": kinds, "st": st, "ai": ai, "x": re.sub(r"\s+", " ", str(item.get("xl") or item.get("x", "")))[:620], "c": [str(c) for c in (item.get("c") or [])][:6], "tl": sorted({m.group(0) for m in AI_TOOLS.finditer(text)})[:3],
            "act": [actors[a][0] for a in (item.get("a") or []) if actors and a in actors][:2], "ao": next((actors[a][1] for a in (item.get("a") or []) if actors and a in actors and actors[a][1]), "")}


def title_key(t: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(t).lower()).strip()[:60]


REGIONS = [("West Africa", r"West(?:ern)? Africa\w*|WAEMU|ECOWAS"), ("East Africa", r"East(?:ern)? Africa\w*"), ("Southeast Asia", r"South-?east Asia\w*|ASEAN"), ("Middle East", r"Middle East\w*|Gulf states|\bGCC\b"),
           ("Latin America", r"Latin America\w*"), ("Europe", r"European Union|\bEU\b|Europe\b"), ("Africa", r"\bAfrica\b")]


def country_from_article(text: str) -> str:
    """The country an article is about, only when one country clearly dominates its opening text."""
    counts: dict = {}
    for m in GEO_RX.finditer(text[:2500]):
        iso = NAME2ISO[m.group(1)]
        counts[iso] = counts.get(iso, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)
    if ranked and ranked[0][1] >= 2 and (len(ranked) == 1 or ranked[0][1] >= 2 * ranked[1][1]):
        return ranked[0][0]
    return ""


def region_of(text: str) -> str:
    for name, rx in REGIONS:
        if re.search(rx, text):
            return name
    return ""


def apply_articles(store: dict, root: Path, now: dt.datetime, budget: int = 240, cap: int = 140) -> int:
    """Fill each report from the article itself: a real excerpt, the publisher's link, and a country when the text is clear.
    New articles are read a few at a time each hour. What was learned is cached, so a report keeps it from then on."""
    import threading
    import concurrent.futures as cf
    import articles
    path = root / "data" / "threatmap_articles.json"
    cache = articles.load(path)
    now_ts = time.time()

    def fill(r, c):
        if c.get("x") and len(c["x"]) > len(r.get("x", "")):
            r["x"] = c["x"]
        if c.get("u"):
            r["u"] = c["u"]
        if not r.get("cc") and c.get("cc"):
            r["cc"], r["g"] = [c["cc"]], "a"
        if not r.get("cc") and c.get("rg"):
            r["rg"] = c["rg"]
        for k, rx in KINDS:
            if k not in r["k"] and rx.search(r["t"] + " " + r.get("x", "")):
                r["k"] = list(r["k"]) + [k]
        if r["st"][1].startswith("Confirmed by the victim") and CLAIM.search(r.get("x", "")):
            r["st"] = ["ok", "Attack confirmed by the victim; the attackers' claim is unverified"]

    for r in store.values():
        c = cache.get(r["id"])
        if c and c.get("ok"):
            fill(r, c)
    todo = [r for r in store.values() if (not r.get("cc") or len(r.get("x", "")) < 250) and not (cache.get(r["id"]) and now_ts - cache[r["id"]].get("t", 0) < (RETRY_DAYS_OK if cache[r["id"]].get("ok") else articles.RETRY_DAYS * 86400))]
    todo.sort(key=lambda r: r["d"], reverse=True)
    todo = todo[:cap]
    deadline = time.monotonic() + budget
    lock, state = threading.Lock(), {"last": 0.0, "blocked": False}

    def one(r):
        if time.monotonic() > deadline or state["blocked"]:
            return r, None
        try:
            if "news.google.com" in r["u"]:
                with lock:  # Google asks for about one request a second
                    wait = 1.1 - (time.monotonic() - state["last"])
                    if wait > 0:
                        time.sleep(wait)
                    state["last"] = time.monotonic()
                    real = articles.resolve_google(r["u"])
            else:
                real = r["u"]
            if not real:
                raise ValueError("link not resolved")
            if not articles.allowed(real):
                raise PermissionError("robots.txt")
            paras = articles.page_text(articles._get(real, 10))
            if not paras:
                raise ValueError("no text")
            text = " ".join(paras)
            return r, {"t": now_ts, "ok": True, "u": real, "x": articles.excerpt(paras), "cc": country_from_article(text) if not r.get("cc") else "", "rg": region_of(text[:2500])}
        except Exception as e:
            if "429" in str(e):
                state["blocked"] = True
                return r, None
            return r, {"t": now_ts, "ok": False}
    read = 0
    with cf.ThreadPoolExecutor(8) as ex:
        for r, c in ex.map(one, todo):
            if c is None:
                continue
            cache[r["id"]] = c
            if c["ok"]:
                fill(r, c)
                read += 1
    articles.save(path, cache)
    print("  threat map: read %d articles (%d cached)" % (read, sum(1 for v in cache.values() if v.get("ok"))))
    return read


RETRY_DAYS_OK = 20 * 86400


def dedupe(store: dict) -> dict:
    """One report per story. The same headline from several outlets keeps the best source: an agency first, then a confirmed report, then the earliest. The others are listed as also reported by."""
    groups: dict = {}
    for r in store.values():
        groups.setdefault(title_key(r["t"]), []).append(r)
    out = {}
    for rs in groups.values():
        rs.sort(key=lambda r: (r.get("by") != "Governments", (r.get("st") or ["", ""])[0] == "cl", str(r.get("d", ""))))
        best = dict(rs[0])
        best["al"] = [x["s"] for x in rs[1:] if x["s"] != best["s"]][:3]
        out[best["id"]] = best
    return out


def merge_history(old: dict, new_reports: list, now: dt.datetime) -> dict:
    """Keep reports for KEEP_DAYS so the 30 and 90 day views have something to show."""
    cutoff = (now - dt.timedelta(days=KEEP_DAYS)).strftime("%Y-%m-%dT%H:%M:%S")
    store = {k: v for k, v in (old or {}).items() if str(v.get("d", "")) >= cutoff}
    for r in new_reports:
        store[r["id"]] = r
    keep = sorted(store.values(), key=lambda r: r["d"], reverse=True)[:MAX_REPORTS]
    return {r["id"]: r for r in keep}


# ---------------- ransomware.live: counts only ----------------
def aggregate_ransom(victims: list, now: dt.datetime) -> dict:
    """Reduce the public victim list to counts. No names, sites or descriptions are kept."""
    def when(v):
        try:
            return dt.datetime.fromisoformat(str(v.get("discovered", "")).replace("Z", "+00:00"))
        except ValueError:
            return None
    rows = [(when(v), v) for v in victims if isinstance(v, dict)]
    rows = [(t, v) for t, v in rows if t]
    out = {"asof": now.date().isoformat(), "source": "Ransomware.live", "url": "https://www.ransomware.live/"}
    for days in (7, 30, 90, 180):
        sel = [v for t, v in rows if (now - t).days < days]
        out["n%d" % days] = len(sel)
        out["c%d" % days] = dict(Counter((v.get("country") or "??") for v in sel).most_common(90))
    sel90 = [v for t, v in rows if (now - t).days < 90]
    canon = {"energy and utilities": "Energy and utilities", "financial services": "Financial services", "government and defense": "Government", "professional services": "Professional services", "retail and e-commerce": "Retail and e-commerce", "transportation": "Transportation and logistics"}
    clean = lambda s: "Not stated" if str(s or "").lower() in ("", "not found", "unknown") else canon.get(str(s).lower().replace("&", "and"), str(s))
    out["sec90"] = dict(Counter(clean(v.get("activity")) for v in sel90).most_common(14))
    grp = lambda v: str(v.get("group") or v.get("group_name") or "")
    out["grp90"] = dict(Counter(grp(v) for v in sel90).most_common(12))
    pc = {}
    for cc in list(out["c90"])[:60]:
        x = [v for v in sel90 if (v.get("country") or "??") == cc]
        pc[cc] = {"sec": dict(Counter(clean(v.get("activity")) for v in x).most_common(5)), "grp": dict(Counter(grp(v) for v in x).most_common(4))}
    out["pc"] = pc
    days = Counter(t.date().isoformat() for t, v in rows if (now - t).days < 60)
    out["daily"] = [days.get((now - dt.timedelta(days=i)).date().isoformat(), 0) for i in range(59, -1, -1)]
    return out


def http(url: str, timeout: int = 60, limit: int = 40_000_000, headers: dict | None = None) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(limit)


def pro_victims(key: str, now: dt.datetime) -> list:
    """The last six calendar months from the Ransomware.live PRO API (free key, 6 calls a day, well inside 60 a minute)."""
    rows = []
    y, m = now.year, now.month
    for _ in range(6):
        raw = json.loads(http("https://api-pro.ransomware.live/victims/?year=%d&month=%02d" % (y, m), 90, headers={"X-API-KEY": key}))
        if isinstance(raw, dict):
            raw = next((raw[k] for k in ("victims", "data", "results") if isinstance(raw.get(k), list)), [])
        rows += [v for v in raw if isinstance(v, dict)]
        m -= 1
        if m == 0:
            y, m = y - 1, 12
        time.sleep(1.5)
    return rows


def ransom_counts(root: Path, now: dt.datetime) -> dict:
    """Refresh once a day with the personal API key, keep only counts, and reuse the last good counts otherwise.
    Terms: ransomware.live/t&c. Open-source use is free with attribution. Raw data must not be published, so no names are kept."""
    cache = root / "data" / "threatmap_ransom.json"
    try:
        old = json.loads(cache.read_text())
    except (OSError, ValueError):
        old = {}
    if old and old.get("pulled") and (now - dt.datetime.fromisoformat(old["pulled"])).total_seconds() < 20 * 3600:
        return old
    key = "".join(os.environ.get("RANSOMWARE_LIVE_API_KEY", "").split())
    if not key:
        print("  threat map: no ransomware.live key, using the last counts")
        return old
    try:
        data = aggregate_ransom(pro_victims(key, now), now)
        if not data.get("n180"):
            raise ValueError("empty answer")
        data["pulled"] = now.isoformat()
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(data, separators=(",", ":")))
        print("  threat map: ransomware counts refreshed (%d claims in 6 months)" % data["n180"])
        return data
    except Exception as e:  # keep the last good counts, say how old they are
        print("  threat map: ransomware counts not refreshed (%s)" % type(e).__name__)
        return old


def feodo() -> list:
    try:
        rows = json.loads(http("https://feodotracker.abuse.ch/downloads/ipblocklist.json", 30))
        return [{k: r.get(k) for k in ("ip_address", "port", "status", "as_name", "country", "first_seen", "last_online", "malware")} for r in rows if isinstance(r, dict)]
    except Exception as e:
        print("  threat map: Feodo not refreshed (%s)" % type(e).__name__)
        return []


def epss_top(kev_ids: set, root: Path) -> list:
    """The flaws FIRST gives the highest chance of exploitation that CISA has not listed yet, with NVD facts for each."""
    try:
        rows = sorted(json.loads(http("https://api.first.org/data/v1/epss?epss-gt=0.5&limit=500", 30))["data"], key=lambda r: -float(r["epss"]))
    except Exception as e:
        print("  threat map: EPSS not refreshed (%s)" % type(e).__name__)
        return []
    pick = [r for r in rows if r["cve"] not in kev_ids and float(r["epss"]) >= 0.5][:8]
    key = os.environ.get("NVD_API_KEY", "")
    out = []
    for r in pick:
        d = {"cve": r["cve"], "epss": float(r["epss"]), "pct": float(r["percentile"]), "date": r["date"]}
        try:
            req = urllib.request.Request("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + r["cve"], headers={"User-Agent": UA, **({"apiKey": key} if key else {})})
            v = json.loads(urllib.request.urlopen(req, timeout=30).read(2_000_000))["vulnerabilities"][0]["cve"]
            d["desc"] = next((x["value"] for x in v["descriptions"] if x["lang"] == "en"), "")[:900]
            m = v.get("metrics", {})
            for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
                if k in m:
                    d["cvss"] = [m[k][0]["cvssData"]["baseScore"], m[k][0]["cvssData"].get("vectorString")]
                    break
            d["cwe"] = [w["description"][0]["value"] for w in v.get("weaknesses", []) if w.get("description")][:3]
            d["refs"] = [x["url"] for x in v.get("references", [])][:6]
            d["pub"] = v.get("published")
            prods = []
            for cfg in v.get("configurations", []):
                for n in cfg.get("nodes", []):
                    for mt in n.get("cpeMatch", [])[:3]:
                        p = mt["criteria"].split(":")
                        prods.append(p[3] + " " + p[4])
            d["prod"] = list(dict.fromkeys(prods))[:3]
        except Exception:
            pass
        out.append(d)
        time.sleep(1 if key else 7)
    return out


def parse_ca_ag(html: str) -> list:
    """California Attorney General breach notices. Public records, names and dates only. We link to each notice and keep no letter text."""
    out = []
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", html, re.S):
        m = re.search(r'<a href="(https://oag\.ca\.gov/ecrime/databreach/reports/[^"]+)">(.*?)</a>', row, re.S)
        dates = re.findall(r"(\d{2})/(\d{2})/(\d{4})", re.sub(r"<[^>]+>", " ", row))
        if not m or not dates:
            continue
        name = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", m.group(2))).strip()
        mm, dd, yy = dates[-1]
        out.append({"id": hashlib.sha1(m.group(1).encode()).hexdigest()[:10], "t": name[:120] + " filed a data breach notice with the California Attorney General", "u": m.group(1),
                    "s": "California Attorney General", "by": "Governments", "d": "%s-%s-%sT00:00:00" % (yy, mm, dd), "cc": ["US"], "ind": infer_industry(name), "k": ["filing"],
                    "st": ["ok", "Filed with a regulator"], "ai": False})
    return out


def ca_ag() -> list:
    try:
        return parse_ca_ag(http("https://oag.ca.gov/privacy/databreach/list", 40, 3_000_000, {"Accept": "text/html"}).decode("utf-8", "ignore"))
    except Exception as e:
        print("  threat map: California AG list not refreshed (%s)" % type(e).__name__)
        return []


def parse_sec(data: dict) -> list:
    """SEC 8-K filings that carry Item 1.05, a company's own report of a material cyber incident. Link goes to the filing itself."""
    out, seen = [], set()
    for h in (data.get("hits") or {}).get("hits", []):
        s = h.get("_source") or {}
        if "1.05" not in (s.get("items") or []) or s.get("form") != "8-K":
            continue
        adsh, cik, fid = s.get("adsh", ""), (s.get("ciks") or [""])[0], str(h.get("_id", ""))
        if not adsh or not cik or adsh in seen or ":" not in fid:
            continue
        seen.add(adsh)
        name = re.sub(r"\s*\(.*$", "", (s.get("display_names") or ["A company"])[0]).strip().title()
        out.append({"id": hashlib.sha1(adsh.encode()).hexdigest()[:10], "t": name[:90] + " filed an SEC report of a material cyber incident (8-K, Item 1.05)",
                    "u": "https://www.sec.gov/Archives/edgar/data/%d/%s/%s" % (int(cik), adsh.replace("-", ""), fid.split(":", 1)[1]), "s": "U.S. Securities and Exchange Commission",
                    "by": "Governments", "d": str(s.get("file_date", ""))[:10] + "T00:00:00", "cc": ["US"], "ind": sic_industry((s.get("sics") or [""])[0]) or infer_industry(name), "k": ["filing"], "st": ["ok", "Filed with the SEC by the company"], "ai": False})
    return out


def sec_filings(now: dt.datetime) -> list:
    """Needs a contact address in the request header. It comes from PROJECT_CONTACT_EMAIL and is never written to a file."""
    contact = os.environ.get("PROJECT_CONTACT_EMAIL", "")
    if not contact:
        print("  threat map: no PROJECT_CONTACT_EMAIL, SEC filings skipped")
        return []
    start, end = (now - dt.timedelta(days=45)).date().isoformat(), now.date().isoformat()
    try:
        raw = http("https://efts.sec.gov/LATEST/search-index?q=%22Item%201.05%22&forms=8-K&dateRange=custom&startdt=" + start + "&enddt=" + end, 40, 5_000_000, {"User-Agent": "KRYPTIK " + contact})
        return parse_sec(json.loads(raw))
    except Exception as e:
        print("  threat map: SEC filings not refreshed (%s)" % type(e).__name__)
        return []


def radar_ddos(root: Path, now: dt.datetime) -> dict:
    """Share of DDoS attack traffic by target country, from Cloudflare Radar (CC BY-NC 4.0, needs the free token). Once a day, last good copy kept."""
    cache = root / "data" / "threatmap_radar.json"
    try:
        old = json.loads(cache.read_text())
    except (OSError, ValueError):
        old = {}
    if old.get("pulled") and (now - dt.datetime.fromisoformat(old["pulled"])).total_seconds() < 20 * 3600:
        return old
    token = "".join(os.environ.get("CLOUDFLARE_RADAR_TOKEN", "").split())  # a pasted secret can carry a line break
    if not token:
        print("  threat map: no Cloudflare token, DDoS layer uses the last copy")
        return old
    out = {"pulled": now.isoformat(), "source": "Cloudflare Radar", "url": "https://radar.cloudflare.com/", "w": {}}
    try:
        for rng in ("7d", "28d", "12w", "24w"):
            for layer in ("layer7", "layer3"):
                body = http("https://api.cloudflare.com/client/v4/radar/attacks/%s/top/locations/target?dateRange=%s&limit=60&format=json" % (layer, rng), 30, 2_000_000, {"Authorization": "Bearer " + token})
                try:
                    raw = json.loads(body)
                except ValueError:
                    raise RuntimeError("not JSON: " + body[:80].decode("utf-8", "ignore").replace(token, "[token]"))
                if not raw.get("success", True):
                    raise RuntimeError("Cloudflare said: " + json.dumps(raw.get("errors"))[:160].replace(token, "[token]"))
                res = raw.get("result") or {}
                rows = next((v for k, v in res.items() if k.startswith("top_") and isinstance(v, list)), [])
                for r in rows:
                    cc = str(r.get("targetCountryAlpha2") or "").upper()
                    if len(cc) == 2:
                        d = out["w"].setdefault(rng, {}).setdefault(cc, {"l7": 0.0, "l3": 0.0})
                        d["l7" if layer == "layer7" else "l3"] = round(float(r.get("value") or 0), 2)
                time.sleep(1)
        if not out["w"]:
            raise ValueError("empty answer")
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(out, separators=(",", ":")))
        print("  threat map: Cloudflare Radar refreshed (%d countries in 28 days)" % len(out["w"].get("28d", {})))
        return out
    except Exception as e:
        print("  threat map: Cloudflare Radar not refreshed (%s: %s)" % (type(e).__name__, str(e)[:200].replace(token, "[token]")))
        return old


def hibp(now: dt.datetime) -> list:
    """Have I Been Pwned breach list (CC BY 4.0, no key). The newest 24 added in the last 60 days."""
    try:
        rows = json.loads(http("https://haveibeenpwned.com/api/v3/breaches", 40, 8_000_000))
    except Exception as e:
        print("  threat map: HIBP not refreshed (%s)" % type(e).__name__)
        return []
    cut = (now - dt.timedelta(days=60)).strftime("%Y-%m-%d")
    rows = sorted((r for r in rows if str(r.get("AddedDate", ""))[:10] >= cut), key=lambda r: r["AddedDate"], reverse=True)[:24]
    return [{"n": str(r.get("Title", ""))[:80], "dom": str(r.get("Domain", ""))[:80], "added": str(r["AddedDate"])[:10], "count": int(r.get("PwnCount") or 0),
             "data": [str(x)[:40] for x in (r.get("DataClasses") or [])[:5]], "u": "https://haveibeenpwned.com/PwnedWebsites#" + str(r.get("Name", ""))} for r in rows]


def status_snapshot(now: dt.datetime) -> list:
    """Status and recent incident history of providers whose feeds a browser may not read directly. Taken once an hour and shown with its age."""
    out = []
    asof = now.isoformat(timespec="seconds")
    try:
        base = "https://www.cloudflarestatus.com"
        j = json.loads(http(base + "/api/v2/summary.json", 20, 3_000_000))
        ind = (j.get("status") or {}).get("indicator")
        inc = [{"t": i.get("name", ""), "since": i.get("created_at", "")} for i in (j.get("incidents") or [])]
        inc += [{"t": c["name"] + ": " + str(c.get("status", "")).replace("_", " "), "since": c.get("updated_at", "")} for c in (j.get("components") or []) if c.get("status") != "operational" and c.get("name")][:6]
        hist = []
        try:
            for i in (json.loads(http(base + "/api/v2/incidents.json", 20, 3_000_000)).get("incidents") or [])[:6]:
                hist.append({"t": i.get("name", ""), "st": i.get("status", ""), "start": i.get("created_at", ""), "end": i.get("resolved_at") or "",
                             "updates": [{"s": u.get("status", ""), "t": u.get("created_at", ""), "b": str(u.get("body", ""))[:600]} for u in reversed(i.get("incident_updates") or [])]})
        except Exception:
            pass
        out.append({"name": "Cloudflare", "page": base, "state": "ok" if ind == "none" and not inc else "warn" if ind in ("none", "minor") else "bad", "incidents": inc[:8], "history": hist, "asof": asof})
    except Exception:
        pass
    try:
        import news
        rows = news.parse_feed(http("https://rssfeed.azure.status.microsoft/en-us/status/feed/", 20, 500_000))
        hist = [{"t": r["title"], "st": "", "start": r["date"].isoformat() if r.get("date") else "", "end": "", "updates": [{"s": "", "t": r["date"].isoformat() if r.get("date") else "", "b": str(r.get("summary", ""))[:600]}]} for r in rows[:6]]
        inc = [{"t": h["t"], "since": h["start"]} for h in hist]
        out.append({"name": "Microsoft Azure", "page": "https://azure.status.microsoft", "state": "warn" if inc else "ok", "incidents": inc, "history": hist, "asof": asof})
    except Exception:
        pass
    return out


def radar_outages(now: dt.datetime) -> list:
    """Country level internet outages from Cloudflare Radar, with the cause Cloudflare records. Empty without the token."""
    token = "".join(os.environ.get("CLOUDFLARE_RADAR_TOKEN", "").split())
    if not token:
        return []
    try:
        raw = json.loads(http("https://api.cloudflare.com/client/v4/radar/annotations/outages?dateRange=7d&limit=30&format=json", 30, 3_000_000, {"Authorization": "Bearer " + token}))
        rows = (raw.get("result") or {}).get("annotations") or []
    except Exception:
        return []
    out = []
    for a in rows:
        out.append({"cc": (a.get("locations") or [""])[0] if a.get("locations") else "", "cause": str(a.get("outage", {}).get("outageCause", "")).replace("_", " ").title(), "type": str(a.get("outage", {}).get("outageType", "")).title(),
                    "start": a.get("startDate", ""), "end": a.get("endDate", ""), "desc": str(a.get("description", ""))[:200]})
    return out


def run(root: Path, news_items: list, kev_ids: set, srcs: dict | None = None, now: dt.datetime | None = None, actors_list: list | None = None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    hist_path = root / "data" / "threatmap_history.json"
    try:
        old = json.loads(hist_path.read_text())
    except (OSError, ValueError):
        old = {}
    if actors_list is None:
        try:
            actors_list = json.loads((root / "docs" / "data" / "actors.json").read_text())
        except (OSError, ValueError):
            actors_list = []
    actors = actor_origins(actors_list)
    marker = root / "data" / "threatmap_backfill.json"
    older = []
    if not marker.exists() or os.environ.get("THREATMAP_BACKFILL") == "1":
        try:
            import news
            older = backfill(root, actors_list, news.SOURCES)
            if len(older) > 200:
                marker.write_text(json.dumps({"done": now.isoformat(), "items": len(older)}))
        except Exception as e:
            print("  threat map: backfill failed (%s), will retry next hour" % type(e).__name__)
    extra = []
    if not older:
        try:
            extra = collect_extra(actors_list, 14, 60)
        except Exception as e:
            print("  threat map: extra feeds failed (%s)" % type(e).__name__)
    from feeds_extra import EXTRA
    srcs = dict(srcs or {}); srcs.update({x["id"]: (x["name"], x["group"]) for x in EXTRA})
    try:
        gnews = country_news()
    except Exception as e:
        gnews = []
        print("  threat map: country searches failed (%s)" % type(e).__name__)
    fresh = [r for r in (classify(i, srcs, actors) for i in list(news_items) + older + extra + gnews) if r] + ca_ag() + sec_filings(now)
    store = dedupe(merge_history(old, fresh, now))
    try:
        apply_articles(store, root, now)
    except Exception as e:
        print("  threat map: article reading skipped (%s)" % type(e).__name__)
    for r in store.values():
        r.setdefault("x", ""); r.setdefault("act", []); r.setdefault("ao", ""); r.setdefault("c", []); r.setdefault("tl", [])
        if r.get("ind") in (None, "", "Not named"):
            r["ind"] = infer_industry(r["t"].split(" filed ")[0] if " filed " in r["t"] else r["t"])
        if r.get("s") in ("California Attorney General", "U.S. Securities and Exchange Commission") and "filing" not in r["k"]:
            r["k"] = list(r["k"]) + ["filing"]
    hist_path.parent.mkdir(parents=True, exist_ok=True)
    hist_path.write_text(json.dumps(store, separators=(",", ":")))
    out = {"generated": now.isoformat(timespec="seconds"), "reports": sorted(store.values(), key=lambda r: r["d"], reverse=True),
           "ransom": ransom_counts(root, now), "ddos": radar_ddos(root, now), "status": status_snapshot(now), "outages": radar_outages(now),
           "advisories": [{"t": str(i.get("t", ""))[:160], "u": i["u"], "s": (srcs or {}).get(i.get("s"), ("", ""))[0], "d": str(i.get("d", ""))[:10]} for i in sorted(news_items, key=lambda i: str(i.get("d", "")), reverse=True)
                          if (srcs or {}).get(i.get("s"), ("", ""))[1] == "Advisories" and str(i.get("u", "")).startswith("https://") and str(i.get("d", ""))[:10] >= (now - dt.timedelta(days=7)).date().isoformat()][:12], "epss": epss_top(kev_ids, root),
           "sources": [{"n": "Ransomware.live", "u": "https://www.ransomware.live/", "every": "daily, counts only"}, {"n": "CISA Known Exploited Vulnerabilities", "u": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "every": "hourly"},
                       {"n": "FIRST EPSS", "u": "https://www.first.org/epss", "every": "hourly, scores are daily"},
                       {"n": "California Attorney General breach list", "u": "https://oag.ca.gov/privacy/databreach/list", "every": "hourly"},
                       {"n": "Cloudflare Radar (CC BY-NC 4.0)", "u": "https://radar.cloudflare.com/", "every": "daily"}, {"n": "SEC 8-K Item 1.05 filings", "u": "https://www.sec.gov/edgar/search/", "every": "hourly"}]}
    p = root / "docs" / "data" / "threatmap.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, separators=(",", ":")), encoding="utf-8")
    print("  threat map: %d reports (%d new), %d ransomware windows, %d flaws" % (len(store), len(fresh), len(out["ransom"].get("c90", {})), len(out["epss"])))
    return {"threatmap": "data/threatmap.json"}
