"""Daily email digest, Patch Tuesday email and RSS feeds. Standard library only."""
from __future__ import annotations

import datetime as dt
import email.utils
from html import escape as h
from pathlib import Path
from xml.sax.saxutils import escape as x

SITE = "https://areeebs.github.io/kryptik/"
RED = "#d3182b"
INK = "#15090c"
GREY = "#6f6368"


# ---------- shared email shell ----------
FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif"
LINE = "#ece4e6"


DARK_RULES = (".kbg{background:#0b0508!important}.kcard{background:#150a0f!important}.kink{color:#f5ecef!important}"
              ".kgrey{color:#b9aab0!important}.kline{border-color:#2d1820!important}.kfoot{color:#8f8087!important}")


def _css(mode: str) -> str:
    """Light by default. 'auto' follows the reader's dark mode where the mail app supports it, 'dark' forces it."""
    base = ".kbg{background:#f4f1f2}.kcard{background:#ffffff}"
    if mode == "light":
        return f"<style>{base}</style>"
    if mode == "dark":
        return f"<style>{base}{DARK_RULES}</style>"
    return f"<style>{base}@media (prefers-color-scheme: dark){{{DARK_RULES}}}</style>"


def shell(heading: str, sub: str, rows: list[str], stats: list[tuple[str, str]] | None = None, mode: str = "auto") -> str:
    tiles = ""
    if stats:
        cells = "".join(
            f'<td align="center" class="kline" style="padding:14px 8px;border:1px solid {LINE};border-radius:10px">'
            f'<div class="kink" style="font:800 26px/1 {FONT};color:{INK}">{h(n)}</div>'
            f'<div class="kgrey" style="font:12px/1.4 {FONT};color:{GREY};padding-top:5px">{h(label)}</div></td>' for n, label in stats)
        tiles = f'<tr><td style="padding:4px 32px 8px"><table role="presentation" width="100%" cellpadding="0" cellspacing="8"><tr>{cells}</tr></table></td></tr>'
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><meta name="supported-color-schemes" content="light dark">' + _css(mode) + '</head>'
        '<body class="kbg" style="margin:0;padding:0;background:#f4f1f2">'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" class="kbg" style="background:#f4f1f2"><tr><td align="center" style="padding:28px 12px">'
        '<table role="presentation" width="620" cellpadding="0" cellspacing="0" class="kcard" style="width:100%;max-width:620px;background:#ffffff;border-radius:14px;overflow:hidden">'
        f'<tr><td style="background:{INK};padding:22px 32px"><span style="font:800 18px {FONT};letter-spacing:.34em;color:#ffffff">KRYPTIK</span>'
        f'<span style="float:right;font:12px {FONT};color:#b8a9ae;padding-top:4px">Threat intelligence</span></td></tr>'
        f'<tr><td style="height:4px;background:{RED};font-size:0;line-height:0">&nbsp;</td></tr>'
        f'<tr><td class="kink" style="padding:28px 32px 4px;font:800 28px/1.15 {FONT};color:{INK}">{h(heading)}</td></tr>'
        f'<tr><td class="kgrey" style="padding:2px 32px 16px;font:15px/1.55 {FONT};color:{GREY}">{sub}</td></tr>'
        + tiles + "".join(rows) +
        f'<tr><td style="padding:22px 32px 32px"><a href="{SITE}" style="display:inline-block;background:{RED};color:#ffffff;font:700 15px {FONT};padding:14px 28px;border-radius:999px;text-decoration:none">Open KRYPTIK</a></td></tr>'
        f'<tr><td class="kline kfoot" style="padding:18px 32px 26px;border-top:1px solid {LINE};font:12px/1.6 {FONT};color:#9a8e93">You are getting this because you subscribed. Built from public feeds; every story links to its publisher. <a href="{{ unsubscribe_url }}" style="color:#9a8e93;text-decoration:underline">Unsubscribe</a> at any time.</td></tr>'
        "</table></td></tr></table></body></html>"
    )


def section(title: str) -> str:
    return (f'<tr><td style="padding:24px 32px 8px;font:800 12px {FONT};letter-spacing:.14em;text-transform:uppercase;color:{RED}">{h(title)}</td></tr>')


def item(title: str, url: str, meta: str, badge: str = "", cta: str = "Read the source") -> str:
    return (f'<tr><td style="padding:0 32px 10px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" class="kline" style="border:1px solid {LINE};border-radius:10px"><tr><td style="padding:14px 16px">'
            f'<a href="{h(url)}" class="kink" style="font:700 16px/1.35 {FONT};color:{INK};text-decoration:none">{h(title)}</a>{badge}'
            f'<div class="kgrey" style="font:13px/1.5 {FONT};color:{GREY};padding-top:5px">{meta}</div>'
            f'<div style="padding-top:8px"><a href="{h(url)}" style="font:700 13px {FONT};color:{RED};text-decoration:none">{h(cta)} &rarr;</a></div>'
            "</td></tr></table></td></tr>")


def badge(text: str, colour: str = RED) -> str:
    return f' <span style="display:inline-block;background:{colour};color:#fff;font:700 11px Arial,sans-serif;padding:2px 7px;border-radius:6px;margin-left:6px;vertical-align:2px">{h(text)}</span>'


# ---------- daily brief ----------
def pick(news_items, kev, news_sources, now):
    cut = (now - dt.timedelta(hours=26)).isoformat()
    names = {s["id"]: s["name"] for s in news_sources}
    stories = [n for n in news_items if n["d"] >= cut] or list(news_items)
    stories = sorted(stories, key=lambda n: n["d"], reverse=True)[:8]
    fresh = sorted((k for k in kev if k.get("days") is not None and k["days"] <= 2), key=lambda k: -k["prio"])[:8]
    if not fresh:
        fresh = sorted((k for k in kev if k.get("days") is not None), key=lambda k: (k["days"], -k["prio"]))[:5]
    return names, stories, fresh


def brief_rows(names, stories, fresh):
    rows = []
    if fresh:
        rows.append(section("Newly exploited vulnerabilities"))
        for k in fresh:
            b = ""
            rows.append(item(f"{k['id']}  {k.get('name') or k['product']}", f"{SITE}#/vulns/{k['id']}",
                             f"{h(k['vendor'])}. Priority {k['prio']} out of 100", b, "See the fix plan"))
    if stories:
        rows.append(section("Top stories"))
        for n in stories:
            tags = ", ".join((n.get("co") or []) + (n.get("in") or []))
            rows.append(item(n["t"], n["u"], h(names.get(n["s"], n["s"])) + (f". {h(tags)}" if tags else "")))
    return rows


def build_html(names, stories, fresh, counts, now, mode="auto"):
    sub = f"{now.strftime('%A %d %B %Y')}. {counts[0]} stories in the last day and {counts[1]} newly exploited vulnerabilities this week."
    return shell("Your daily threat brief", h(sub), brief_rows(names, stories, fresh),
                 [(str(counts[0]), "stories in the last day"), (str(counts[1]), "newly exploited this week"), (str(len(fresh)), "listed below")], mode)


def build_text(names, stories, fresh, counts, now):
    out = [f"KRYPTIK daily threat brief, {now.strftime('%A %d %B %Y')}", f"{counts[0]} stories in the last day, {counts[1]} newly exploited vulnerabilities this week.", ""]
    if fresh:
        out.append("NEWLY EXPLOITED VULNERABILITIES")
        out += [f"- {k['id']} {k.get('name') or k['product']} ({k['vendor']}, priority {k['prio']})\n  {SITE}#/vulns/{k['id']}" for k in fresh]
        out.append("")
    if stories:
        out.append("TOP STORIES")
        out += [f"- {n['t']} ({names.get(n['s'], n['s'])})\n  {n['u']}" for n in stories]
        out.append("")
    out.append(f"Open KRYPTIK: {SITE}")
    return "\n".join(out)


def brief_fragment(names, stories, fresh):
    """Plain HTML for RSS readers."""
    out = []
    if fresh:
        out.append("<h3>Newly exploited vulnerabilities</h3><ul>" + "".join(
            f'<li><a href="{h(SITE)}#/vulns/{h(k["id"])}">{h(k["id"])}</a> {h(k.get("name") or k["product"])} ({h(k["vendor"])}, priority {k["prio"]})</li>' for k in fresh) + "</ul>")
    if stories:
        out.append("<h3>Top stories</h3><ul>" + "".join(
            f'<li><a href="{h(n["u"])}">{h(n["t"])}</a> <small>{h(names.get(n["s"], n["s"]))}</small></li>' for n in stories) + "</ul>")
    return "".join(out)


# ---------- RSS ----------
def _rfc(d):
    try:
        return email.utils.format_datetime(dt.datetime.fromisoformat(d.replace("Z", "+00:00")))
    except Exception:  # noqa: BLE001
        return email.utils.format_datetime(dt.datetime.now(dt.timezone.utc))


def _cdata(s: str) -> str:
    return "<![CDATA[" + s.replace("]]>", "]]&gt;") + "]]>"


def rss(title, link, desc, items, now):
    """items: (title, url, guid, iso date, html description)."""
    body = "".join(f"<item><title>{x(t)}</title><link>{x(u)}</link><guid isPermaLink=\"false\">{x(g)}</guid><pubDate>{_rfc(d)}</pubDate><description>{_cdata(s)}</description></item>" for t, u, g, d, s in items)
    return ('<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>'
            f"<title>{x(title)}</title><link>{x(link)}</link><description>{x(desc)}</description><language>en</language>"
            f"<lastBuildDate>{email.utils.format_datetime(now)}</lastBuildDate>{body}</channel></rss>")


def write_all(out_root: Path, news_items, kev, news_sources, now):
    feeds, exports = out_root / "feeds", out_root / "exports"
    feeds.mkdir(parents=True, exist_ok=True)
    exports.mkdir(parents=True, exist_ok=True)
    names, stories, fresh = pick(news_items, kev, news_sources, now)
    n24 = sum(1 for n in news_items if n["d"] >= (now - dt.timedelta(hours=24)).isoformat())
    f7 = sum(1 for k in kev if k.get("days") is not None and k["days"] <= 7)
    counts = (n24, f7)
    (exports / "digest.html").write_text(build_html(names, stories, fresh, counts, now), encoding="utf-8")
    (exports / "digest_light.html").write_text(build_html(names, stories, fresh, counts, now, "light"), encoding="utf-8")
    (exports / "digest_dark.html").write_text(build_html(names, stories, fresh, counts, now, "dark"), encoding="utf-8")
    (exports / "digest.txt").write_text(build_text(names, stories, fresh, counts, now), encoding="utf-8")
    items = [(n["t"], n["u"], n["id"], n["d"], f"<p>{h(n['x'][:300])}</p><p><small>{h(names.get(n['s'], n['s']))}</small></p>")
             for n in sorted(news_items, key=lambda n: n["d"], reverse=True)[:60]]
    (feeds / "news.xml").write_text(rss("KRYPTIK threat news", SITE, "Security news from public sources, newest first.", items, now), encoding="utf-8")
    kitems = [(f"{k['id']} {k.get('name') or k['product']}", f"{SITE}#/vulns/{k['id']}", k["id"], (k.get("added") or now.strftime("%Y-%m-%d")) + "T00:00:00+00:00",
               f"<p>{h(k['vendor'])} {h(k['product'])}. Priority {k['prio']} out of 100." + (" Used in ransomware." if k.get("ransom") else "") + "</p>")
              for k in sorted((k for k in kev if k.get("days") is not None), key=lambda k: k["days"])[:50]]
    (feeds / "exploited.xml").write_text(rss("KRYPTIK newly exploited vulnerabilities", SITE, "CISA known exploited vulnerabilities, newest first, with priority.", kitems, now), encoding="utf-8")
    daily = [(f"KRYPTIK brief, {now.strftime('%d %B %Y')}", SITE, "brief-" + now.strftime("%Y%m%d"), now.isoformat(), brief_fragment(names, stories, fresh))]
    (feeds / "daily.xml").write_text(rss("KRYPTIK daily brief", SITE, "One brief a day.", daily, now), encoding="utf-8")
    return {"digest_stories": len(stories), "digest_exploited": len(fresh)}
