"""Quick status refresh for providers a browser cannot read directly (Azure, Cloudflare).
Writes live/status.json, which the five minute workflow pushes to the `live` branch with the news. Standard library only."""
from __future__ import annotations

import datetime as dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import threatmap  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def main():
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    rows = threatmap.status_snapshot(now)
    if not rows:
        sys.exit("no status read, leaving the live file as it is")
    out = ROOT / "live"
    out.mkdir(exist_ok=True)
    (out / "status.json").write_text(json.dumps({"generated": now.isoformat(), "status": rows}, separators=(",", ":")), encoding="utf-8")
    print("%d providers" % len(rows))


if __name__ == "__main__":
    main()
