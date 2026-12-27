"""Quick news refresh. Runs every ten minutes, separate from the full build.

Reads the actor list the full build already deployed, pulls every news feed again and writes
live/news.json, which the workflow pushes to the `live` branch. The site polls that file, so new
stories show up without waiting for the three hourly rebuild. Standard library only.
"""
from __future__ import annotations

import datetime as dt
import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import news as newsmod  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ACTORS_URL = "https://areeebs.github.io/kryptik/data/actors.json"


def main():
    try:
        req = urllib.request.Request(ACTORS_URL, headers={"User-Agent": newsmod.UA})
        with urllib.request.urlopen(req, timeout=60) as r:
            actors = json.loads(r.read(20_000_000))
    except Exception as e:  # noqa: BLE001
        print(f"actors unavailable ({e}); matching without actors", file=sys.stderr)
        actors = []
    items, status = newsmod.collect(actors)
    if not items:
        sys.exit("no stories fetched, leaving the live file as it is")
    out = ROOT / "live"
    out.mkdir(exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
    (out / "news.json").write_text(json.dumps({"generated": now, "sources": status, "items": [{k: v for k, v in n.items() if k != "xl"} for n in items]}, separators=(",", ":")), encoding="utf-8")
    print(f"{len(items)} stories, {sum(1 for s in status if s['ok'])}/{len(status)} sources")


if __name__ == "__main__":
    main()
