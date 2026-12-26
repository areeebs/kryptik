"""Username profile links that actually lead somewhere.

Source: the open WhatsMyName list (https://github.com/WebBreacher/WhatsMyName, CC BY-SA 4.0, Micah Hoffman and contributors).
Each site in that list comes with a username that is known to exist there. We open the profile address for that known username and keep
the site only if the page still loads. Sites whose profile address now gives "not found", is gone, or is a machine reply instead of a
page are dropped, so a link in KRYPTIK is not dead before anyone clicks it. A page can still say "no such user" for a name that does not
exist on that site, which is correct and cannot be checked from a browser. Big sites are also given their correct public profile address.
Writes docs/data/usernames.json. Standard library only. Slow (about a minute), so the build runs it about once a week.
"""
from __future__ import annotations

import concurrent.futures as cf
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request

WMN_URL = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"
# Sites that block scripts but work in a normal browser answer with these. They are kept.
KEEP_CODES = {401, 403, 405, 429, 999}
# The big sites, with the address a person would actually open. Shown first.
POPULAR = [
    ("LinkedIn", "business", "https://www.linkedin.com/in/{account}"),
    ("Facebook", "social", "https://www.facebook.com/{account}"),
    ("Instagram", "social", "https://www.instagram.com/{account}/"),
    ("X (Twitter)", "social", "https://x.com/{account}"),
    ("TikTok", "social", "https://www.tiktok.com/@{account}"),
    ("YouTube", "video", "https://www.youtube.com/@{account}"),
    ("Threads", "social", "https://www.threads.net/@{account}"),
    ("Reddit", "social", "https://www.reddit.com/user/{account}"),
    ("Snapchat", "social", "https://www.snapchat.com/add/{account}"),
    ("Telegram", "social", "https://t.me/{account}"),
    ("Pinterest", "social", "https://www.pinterest.com/{account}/"),
    ("Twitch", "gaming", "https://www.twitch.tv/{account}"),
    ("GitHub", "coding", "https://github.com/{account}"),
    ("GitLab", "coding", "https://gitlab.com/{account}"),
    ("Medium", "blog", "https://medium.com/@{account}"),
    ("Spotify", "music", "https://open.spotify.com/user/{account}"),
    ("Steam", "gaming", "https://steamcommunity.com/id/{account}"),
    ("Mastodon (mastodon.social)", "social", "https://mastodon.social/@{account}"),
    ("Bluesky", "social", "https://bsky.app/profile/{account}.bsky.social"),
]


def _fetch(url: str, timeout: int = 12):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"})
    try:
        r = urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context())
        return r.status, (r.headers.get("content-type") or "").split(";")[0].strip().lower()
    except urllib.error.HTTPError as e:
        return e.code, ((e.headers.get("content-type") if e.headers else "") or "").split(";")[0].strip().lower()
    except Exception:
        return 0, ""


def check(site: dict):
    """Return the kept record for one WhatsMyName site, or None when its profile address is dead."""
    pretty = site.get("uri_pretty")
    tpl = pretty or site.get("uri_check") or ""
    if "{account}" not in tpl or not tpl.startswith("http"):
        return None
    known = (site.get("known") or [""])[0]
    status, ctype = _fetch(tpl.replace("{account}", urllib.parse.quote(known)))
    if status in KEEP_CODES:
        ok = True
    elif 200 <= status < 400:
        ok = not (("json" in ctype or "xml" in ctype) and not pretty)
    else:
        ok = False
    if not ok:
        return None
    return {"n": str(site.get("name", "")), "c": str(site.get("cat", "misc")), "u": tpl}


def build(fetch_text, workers: int = 24) -> dict:
    sites = json.loads(fetch_text(WMN_URL))["sites"]
    with cf.ThreadPoolExecutor(workers) as ex:
        kept = [r for r in ex.map(check, sites) if r]
    popular_names = {p[0].lower() for p in POPULAR}
    rest = [r for r in kept if r["n"].lower() not in popular_names]
    rest.sort(key=lambda r: r["n"].lower())
    pop = [{"n": n, "c": c, "u": u, "p": 1} for n, c, u in POPULAR]
    return {"sites": pop + rest, "checked": len(sites), "kept": len(rest), "source": "WhatsMyName (CC BY-SA 4.0)"}
