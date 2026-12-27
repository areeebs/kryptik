"""Checks the keys without printing them. Run in your own terminal, with the keys in the command:
  CLOUDFLARE_RADAR_TOKEN=... RANSOMWARE_LIVE_API_KEY=... python3 scripts/check_keys.py
It prints counts and field names only. No victim names, no keys."""
import datetime as dt, json, os, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pipeline"))
import threatmap as tm

now = dt.datetime.now(dt.timezone.utc)
root = Path(tempfile.mkdtemp())
if os.environ.get("CLOUDFLARE_RADAR_TOKEN"):
    d = tm.radar_ddos(root, now)
    w = d.get("w", {})
    print("Cloudflare Radar:", {k: len(v) for k, v in w.items()} or "no data (check the token has Radar read)")
else:
    print("Cloudflare Radar: set CLOUDFLARE_RADAR_TOKEN to test")
if os.environ.get("RANSOMWARE_LIVE_API_KEY"):
    import urllib.request, urllib.error
    raw = os.environ["RANSOMWARE_LIVE_API_KEY"]
    key = raw.strip()
    kinds = {"letters": sum(c.isalpha() for c in key), "digits": sum(c.isdigit() for c in key), "dashes/underscores": sum(c in "-_" for c in key), "other": sum(not (c.isalnum() or c in "-_") for c in key)}
    print("key check: length %d (after trimming %d stray characters), %s, non-ascii: %s" % (len(key), len(raw) - len(key), kinds, any(ord(c) > 127 for c in key)))
    base = "https://api-pro.ransomware.live"
    y, m = now.year, now.month
    for path in ("/v2/recentvictims", "/v2/victims/%d/%02d" % (y, m), "/v2/info", "/validate", "/stats/summary?months=1"):
        req = urllib.request.Request(base + path, headers={"User-Agent": tm.UA, "X-API-KEY": key, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                body = r.read(300000).decode("utf-8", "ignore")
                print("ransomware.live %-34s HTTP %s, %d bytes" % (path, r.status, len(body)))
                if path == "/validate":
                    print("  validate says:", body[:160].replace(key, "[key]"))
        except urllib.error.HTTPError as e:
            print("ransomware.live %-34s HTTP %s: %s" % (path, e.code, e.read(300).decode("utf-8", "ignore").replace(key, "[key]").replace("\n", " ")[:200]))
        except Exception as e:
            print("ransomware.live %-34s failed: %s" % (path, type(e).__name__))
else:
    print("ransomware.live: set RANSOMWARE_LIVE_API_KEY to test")
