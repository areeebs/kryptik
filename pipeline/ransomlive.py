"""Ransomware.live totals (optional). Needs a free personal API key in RANSOMWARE_LIVE_API_KEY.

Terms (ransomware.live/t&c): non-commercial and open source use is allowed with attribution. Their raw data must not be
republished, so this module keeps only totals per group, sector and country. It never stores victim names.
Without a key, or if the service is down, it writes nothing and the build carries on.
Standard library only.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.request
from pathlib import Path

BASE = "https://api-pro.ransomware.live"
UA = "KRYPTIK/1.0 (+https://github.com/areeebs/kryptik)"


def get(path: str, key: str, timeout: int = 60):
    req = urllib.request.Request(BASE + path, headers={"User-Agent": UA, "X-API-KEY": key, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(20_000_000))


def tidy(summary: dict, groups: dict, updated: str) -> dict:
    """Keep only totals. Names are group, sector and country names, never victims."""
    def top(rows, n=8):
        return [{"name": str(r.get("name", ""))[:60], "count": int(r.get("count", 0))} for r in (rows or [])[:n] if isinstance(r, dict)]
    st = summary.get("stats") or {}
    by_group = {}
    for g in (groups.get("groups") or []):
        if isinstance(g, dict) and g.get("group") and int(g.get("victims") or 0) > 0:
            by_group[str(g["group"]).lower()] = int(g["victims"])
    by_group = dict(sorted(by_group.items(), key=lambda kv: -kv[1])[:150])
    return {
        "source": "Ransomware.live", "url": "https://www.ransomware.live/", "updated": updated,
        "victims": int(st.get("victims", 0)), "groups": int(st.get("groups", 0)),
        "last_listing": str(summary.get("last_update", ""))[:25],
        "months": [{"month": str(m.get("month")), "count": int(m.get("count", 0))} for m in (summary.get("months") or []) if isinstance(m, dict)],
        "top_groups": top(summary.get("groups")), "sectors": top(summary.get("sectors")), "countries": top(summary.get("countries")),
        "by_group": by_group,
    }


def placeholder(root: Path):
    """An empty file, so the page finds nothing to show and makes no failing request."""
    out = Path(root) / "docs" / "data" / "ransomware.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text('{"source":"Ransomware.live","months":[]}', encoding="utf-8")


def run(root: Path) -> dict:
    key = os.environ.get("RANSOMWARE_LIVE_API_KEY", "")
    if not key:
        print("  ransomware.live: no key set, skipped")
        placeholder(root)
        return {}
    import datetime as dt
    summary = get("/stats/summary?months=6", key)
    groups = get("/groups", key)
    data = tidy(summary, groups, dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"))
    if not data["months"]:
        print("  ransomware.live: no data came back, skipped")
        placeholder(root)
        return {}
    out = Path(root) / "docs" / "data" / "ransomware.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    print(f"  ransomware.live: {data['victims']} victims, {len(data['by_group'])} groups kept")
    return {"ransomware_groups": len(data["by_group"])}


def shape(x, depth=0):
    """A description of the data that holds no values, so it is safe to print in a public log."""
    if isinstance(x, dict):
        return {k: (shape(v, depth + 1) if depth < 2 else type(v).__name__) for k, v in list(x.items())[:30]}
    if isinstance(x, list):
        return [f"list of {len(x)}", shape(x[0], depth + 1) if x else None]
    return type(x).__name__


def probe():
    key = os.environ.get("RANSOMWARE_LIVE_API_KEY", "")
    if not key:
        print("no key set")
        return
    for path in ["/stats", "/stats/summary", "/groups", "/listsectors", "/victims/recent"]:
        try:
            d = get(path, key)
            print(f"{path}: ok", json.dumps(shape(d))[:1500])
            if path in ("/stats", "/stats/summary") and len(json.dumps(d)) < 1500:
                print("  values:", json.dumps(d)[:1500])
            if path == "/groups" and isinstance(d, list):
                print("  first group names:", [g.get("name") for g in d[:5] if isinstance(g, dict)])
        except Exception as e:  # noqa: BLE001
            print(f"{path}: failed", type(e).__name__, str(e)[:120])


if __name__ == "__main__":
    if "--probe" in sys.argv:
        probe()
