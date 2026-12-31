"""Reads the news articles behind the reports, politely, so the map can show real detail.

Only the Python standard library. It identifies itself, obeys robots.txt, never retries a block, reads at most a few
hundred reports an hour, and keeps what it learns in a small cache. A page that refuses is marked and left alone for days.
It keeps a short excerpt (about 500 characters) with the source name and link, never the whole article.
"""
from __future__ import annotations

import html as _html
import json
import re
import time
import urllib.parse
import urllib.request
import urllib.robotparser
from pathlib import Path

UA = "Mozilla/5.0 (compatible; KRYPTIK/1.0; +https://github.com/areeebs/kryptik)"
RETRY_DAYS = 3
_robots: dict = {}


def _get(url: str, timeout: int = 10, limit: int = 300_000, data: bytes | None = None, headers: dict | None = None) -> bytes:
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, "Accept": "text/html,*/*", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        if "html" not in (r.headers.get("Content-Type") or "text/html").lower() and data is None:
            raise ValueError("not a web page")
        return r.read(limit)


def resolve_google(url: str) -> str:
    """The publisher address behind a Google News link, or empty when it cannot be found."""
    m = re.search(r"/articles/([^?/]+)", url)
    if "news.google.com" not in url or not m:
        return url
    gid = m.group(1)
    page = _get("https://news.google.com/rss/articles/" + gid, 12, 2_000_000).decode("utf-8", "ignore")
    sg, ts = re.search(r'data-n-a-sg="([^"]+)"', page), re.search(r'data-n-a-ts="([^"]+)"', page)
    if not (sg and ts):
        return ""
    inner = '["garturlreq",[["X","X",["X","X"],null,null,1,1,"US:en",null,1,null,null,null,null,null,0,1],"X","X",1,[1,1,1],1,1,null,0,0,null,0],"%s",%s,"%s"]' % (gid, ts.group(1), sg.group(1))
    body = urllib.parse.urlencode({"f.req": json.dumps([[["Fbv4je", inner, None, "generic"]]])}).encode()
    out = _get("https://news.google.com/_/DotsSplashUi/data/batchexecute", 12, 200_000, body, {"Content-Type": "application/x-www-form-urlencoded;charset=UTF-8"}).decode("utf-8", "ignore")
    found = re.search(r'\\"(https?:[^"\\]+)\\"', out)
    return found.group(1).replace("\\u003d", "=").replace("\\u0026", "&") if found else ""


def allowed(url: str) -> bool:
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https") or not p.netloc:
        return False
    rp = _robots.get(p.netloc)
    if rp is None:
        rp = urllib.robotparser.RobotFileParser()
        try:
            rp.parse(_get("%s://%s/robots.txt" % (p.scheme, p.netloc), 6, 100_000).decode("utf-8", "ignore").splitlines())
        except Exception:
            rp = None
        _robots[p.netloc] = rp if rp is not None else False
    r = _robots[p.netloc]
    return True if r is False else r.can_fetch("KRYPTIK", url)


def page_text(raw: bytes) -> list:
    """Paragraphs of the main text, without menus, scripts or footers."""
    s = raw.decode("utf-8", "ignore")
    s = re.sub(r"(?is)<(script|style|nav|header|footer|aside|form|noscript|svg)\b[^>]*>.*?</\1>", " ", s)
    art = re.search(r"(?is)<article\b[^>]*>(.*?)</article>", s)
    body = art.group(1) if art else s
    paras = []
    for m in re.finditer(r"(?is)<p\b[^>]*>(.*?)</p>", body):
        t = re.sub(r"\s+", " ", _html.unescape(re.sub(r"(?s)<[^>]+>", " ", m.group(1)))).strip()
        if len(t) >= 60 and not re.search(r"cookie|subscribe|newsletter|sign up|all rights reserved|javascript", t, re.I):
            paras.append(t)
    return paras


def excerpt(paras: list, limit: int = 520) -> str:
    out = ""
    for p in paras[:4]:
        if len(out) + len(p) > limit:
            out = (out + " " + p)[:limit].rsplit(" ", 1)[0].rstrip(",;:") + "…" if not out else out
            break
        out = (out + " " + p).strip()
    return out


def read(url: str) -> dict:
    """What one article says: a short excerpt and its text for country reading. Raises on any refusal."""
    real = resolve_google(url)
    if not real:
        raise ValueError("link not resolved")
    if not allowed(real):
        raise PermissionError("robots.txt")
    paras = page_text(_get(real, 10))
    if not paras:
        raise ValueError("no text")
    return {"real": real, "x": excerpt(paras), "text": " ".join(paras)[:3000]}


def load(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def save(path: Path, cache: dict, keep_days: int = 120) -> None:
    cut = time.time() - keep_days * 86400
    path.write_text(json.dumps({k: v for k, v in cache.items() if v.get("t", 0) > cut}, separators=(",", ":")))
