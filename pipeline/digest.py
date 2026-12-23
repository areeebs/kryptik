"""Daily email digest and RSS feeds. Standard library only."""
from __future__ import annotations

import datetime as dt
import email.utils
import json
from html import escape as h
from pathlib import Path
from xml.sax.saxutils import escape as x

SITE = "https://areeebs.github.io/kryptik/"
BAND_COL = {"critical": "#ff2e3f", "high": "#ff7a3d", "medium": "#e8b23a", "low": "#6aa2ff"}


def _src_names(news_sources):
    return {s["id"]: s["name"] for s in news_sources}


def _defang(u: str) -> str:
    return u.replace("http", "hxxp", 1).replace(".", "[.]")


def pick(news_items, kev, iocs, news_sources, actors, now):
    cut24 = (now - dt.timedelta(hours=26)).isoformat()
    names = _src_names(news_sources)
    stories = [n for n in news_items if n["d"] >= cut24] or news_items[:8]
    stories = sorted(stories, key=lambda n: (-(len(n.get("a", [])) + len(n.get("c", []))), n["d"]), reverse=False)[:0] or sorted(stories, key=lambda n: n["d"], reverse=True)
    stories = stories[:8]
    fresh = sorted((k for k in kev if k.get("days") is not None and k["days"] <= 2), key=lambda k: -k["prio"])[:8]
    if not fresh:
        fresh = sorted((k for k in kev if k.get("days") is not None), key=lambda k: (k["days"], -k["prio"]))[:5]
    hot = [i for i in iocs if i["b"] == "critical" and i["t"] in ("ip", "url")][:6]
    return names, stories, fresh, hot


def build_html(names, stories, fresh, hot, counts, now):
    date = now.strftime("%A %d %B %Y")
    def sec(title):
        return f'<tr><td style="padding:26px 28px 8px;font:700 13px Arial,sans-serif;letter-spacing:.12em;text-transform:uppercase;color:#ff2e3f">{h(title)}</td></tr>'
    rows = [f'<tr><td style="padding:30px 28px 6px;font:800 30px Arial Narrow,Arial,sans-serif;letter-spacing:.2em;color:#ffffff">KRYPTIK</td></tr>',
            f'<tr><td style="padding:0 28px 18px;font:15px Arial,sans-serif;color:#b9a9ae">Daily threat brief, {h(date)}</td></tr>',
            f'<tr><td style="padding:0 28px 6px;font:15px Arial,sans-serif;color:#e8dfe2">{counts[0]} stories in the last day, {counts[1]} newly exploited vulnerabilities this week.</td></tr>']
    if fresh:
        rows.append(sec("Newly exploited"))
        for k in fresh:
            tag = ' <span style="color:#ff2e3f">ransomware</span>' if k.get("ransom") else ""
            rows.append(f'<tr><td style="padding:8px 28px;font:15px Arial,sans-serif;color:#e8dfe2"><a href="{SITE}#/vulns/{h(k["id"])}" style="color:#ffffff;font-weight:700;text-decoration:none">{h(k["id"])}</a> {h(k.get("name") or k["product"])}<br><span style="color:#8f8087;font-size:13px">{h(k["vendor"])}, priority {k["prio"]}{tag}</span></td></tr>')
    if stories:
        rows.append(sec("Top stories"))
        for n in stories:
            tags = ", ".join((n.get("co") or []) + (n.get("in") or []))
            rows.append(f'<tr><td style="padding:8px 28px;font:15px Arial,sans-serif;color:#e8dfe2"><a href="{h(n["u"])}" style="color:#ffffff;font-weight:700;text-decoration:none">{h(n["t"])}</a><br><span style="color:#8f8087;font-size:13px">{h(names.get(n["s"], n["s"]))}{(", " + h(tags)) if tags else ""}</span></td></tr>')
    if hot:
        rows.append(sec("Hot indicators"))
        for i in hot:
            v = _defang(i["v"]) if i["t"] == "url" else i["v"]
            rows.append(f'<tr><td style="padding:6px 28px;font:14px Menlo,Consolas,monospace;color:#e8dfe2"><a href="{SITE}#/lookup/{h(i["v"])}" style="color:#ffffff;text-decoration:none">{h(v)}</a> <span style="color:{BAND_COL.get(i["b"], "#ccc")}">{h(i["b"])} {i["s"]}</span></td></tr>')
    rows.append(f'<tr><td style="padding:26px 28px 10px"><a href="{SITE}" style="display:inline-block;background:#d3182b;color:#fff;font:700 14px Arial,sans-serif;letter-spacing:.1em;text-transform:uppercase;padding:13px 22px;text-decoration:none">Open KRYPTIK</a></td></tr>')
    rows.append('<tr><td style="padding:18px 28px 30px;font:12px Arial,sans-serif;color:#6f6066">You get this because you subscribed. Built from public feeds. Unsubscribe any time with the link at the bottom of this email.</td></tr>')
    return ('<!doctype html><html><body style="margin:0;background:#060306"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#060306"><tr><td align="center">'
            '<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="width:100%;max-width:600px;background:#0d0609;border:1px solid #2a1218">' + "".join(rows) + "</table></td></tr></table></body></html>")


def build_text(names, stories, fresh, hot, counts, now):
    out = [f"KRYPTIK daily threat brief, {now.strftime('%A %d %B %Y')}", f"{counts[0]} stories in the last day, {counts[1]} newly exploited vulnerabilities this week.", ""]
    if fresh:
        out.append("NEWLY EXPLOITED")
        out += [f"- {k['id']} {k.get('name') or k['product']} ({k['vendor']}, priority {k['prio']})" for k in fresh]
        out.append("")
    if stories:
        out.append("TOP STORIES")
        out += [f"- {n['t']} ({names.get(n['s'], n['s'])})\n  {n['u']}" for n in stories]
        out.append("")
    if hot:
        out.append("HOT INDICATORS")
        out += [f"- {_defang(i['v']) if i['t'] == 'url' else i['v']}  {i['b']} {i['s']}" for i in hot]
        out.append("")
    out.append(f"Open KRYPTIK: {SITE}")
    return "\n".join(out)


def _rfc(d):
    try:
        return email.utils.format_datetime(dt.datetime.fromisoformat(d.replace("Z", "+00:00")))
    except Exception:  # noqa: BLE001
        return email.utils.format_datetime(dt.datetime.now(dt.timezone.utc))


def rss(title, link, desc, items, now):
    body = "".join(f"<item><title>{x(t)}</title><link>{x(u)}</link><guid isPermaLink=\"false\">{x(g)}</guid><pubDate>{_rfc(d)}</pubDate><description>{x(s)}</description></item>" for t, u, g, d, s in items)
    return ('<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>'
            f"<title>{x(title)}</title><link>{x(link)}</link><description>{x(desc)}</description><language>en</language>"
            f"<lastBuildDate>{email.utils.format_datetime(now)}</lastBuildDate>{body}</channel></rss>")


def write_all(out_root: Path, news_items, kev, iocs, news_sources, actors, now):
    feeds, exports = out_root / "feeds", out_root / "exports"
    feeds.mkdir(parents=True, exist_ok=True)
    exports.mkdir(parents=True, exist_ok=True)
    names, stories, fresh, hot = pick(news_items, kev, iocs, news_sources, actors, now)
    n24 = sum(1 for n in news_items if n["d"] >= (now - dt.timedelta(hours=24)).isoformat())
    f7 = sum(1 for k in kev if k.get("days") is not None and k["days"] <= 7)
    counts = (n24, f7)
    (exports / "digest.html").write_text(build_html(names, stories, fresh, hot, counts, now), encoding="utf-8")
    (exports / "digest.txt").write_text(build_text(names, stories, fresh, hot, counts, now), encoding="utf-8")
    items = [(n["t"], n["u"], n["id"], n["d"], f"{names.get(n['s'], n['s'])}. {n['x'][:300]}") for n in sorted(news_items, key=lambda n: n["d"], reverse=True)[:60]]
    (feeds / "news.xml").write_text(rss("KRYPTIK threat news", SITE, "Security news from public sources, newest first.", items, now), encoding="utf-8")
    kitems = [(f"{k['id']} {k.get('name') or k['product']}", f"{SITE}#/vulns/{k['id']}", k["id"], (k.get("added") or now.strftime("%Y-%m-%d")) + "T00:00:00+00:00",
               f"{k['vendor']} {k['product']}. Priority {k['prio']}." + (" Used in ransomware." if k.get("ransom") else "")) for k in sorted((k for k in kev if k.get("days") is not None), key=lambda k: k["days"])[:50]]
    (feeds / "exploited.xml").write_text(rss("KRYPTIK newly exploited vulnerabilities", SITE, "CISA known exploited vulnerabilities, newest first, with priority.", kitems, now), encoding="utf-8")
    plain = build_text(names, stories, fresh, hot, counts, now)
    (feeds / "daily.xml").write_text(rss("KRYPTIK daily brief", SITE, "One brief a day.", [(f"KRYPTIK brief {now.strftime('%d %B %Y')}", SITE, "brief-" + now.strftime("%Y%m%d"), now.isoformat(), plain)], now), encoding="utf-8")
    return {"digest_stories": len(stories), "digest_exploited": len(fresh)}
