"""Fails (so GitHub tells the owner) when the live site's data is stale or the five minute news job has stopped.
Reads only public files and the public workflow list. Run by .github/workflows/freshness.yml every 30 minutes."""
import datetime as dt
import json
import os
import sys
import urllib.request

SITE = os.environ.get("SITE", "https://areeebs.github.io/kryptik")
REPO = os.environ.get("REPO", "areeebs/kryptik")
LIMITS = {"news.json": 150, "summary.json": 150, "breaches.json": 150, "rules.json": 150, "threatmap.json": 150}  # minutes: the build runs hourly
NOW = dt.datetime.now(dt.timezone.utc)


def get(url, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": "KRYPTIK-freshness/1.0", **(headers or {})})
    return urllib.request.urlopen(req, timeout=30).read()


def age_min(iso):
    t = dt.datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    return (NOW - (t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc))).total_seconds() / 60


bad = []
for name, limit in LIMITS.items():
    try:
        d = json.loads(get("%s/data/%s" % (SITE, name)))
        stamp = d.get("generated") or d.get("updated")
        a = age_min(stamp)
        print("%-16s %5.0f min old (limit %d)" % (name, a, limit))
        if a > limit:
            bad.append("%s is %d minutes old" % (name, a))
    except Exception as e:
        bad.append("%s could not be read (%s)" % (name, type(e).__name__))
try:
    h = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"):
        h["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    runs = json.loads(get("https://api.github.com/repos/%s/actions/workflows/live-news.yml/runs?status=success&per_page=1" % REPO, h)).get("workflow_runs", [])
    a = age_min(runs[0]["created_at"]) if runs else 9999
    print("live news job     %5.0f min since the last good run (limit 30)" % a)
    if a > 30:
        bad.append("the five minute news job last succeeded %d minutes ago" % a)
except Exception as e:
    print("live news job: could not check (%s)" % type(e).__name__)
if bad:
    print("STALE: " + "; ".join(bad))
    sys.exit(1)
print("All data is fresh.")
