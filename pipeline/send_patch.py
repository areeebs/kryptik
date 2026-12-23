"""Email the Patch Tuesday brief once per release, through Buttondown.

Does nothing without BUTTONDOWN_API_KEY. Remembers what it already sent in data/state.json (kept on the
data branch between runs), and only sends a release that is under four days old.
"""
import datetime as dt
import json
import os
import sys
import urllib.request
from pathlib import Path

root = Path(__file__).resolve().parent.parent
key = os.environ.get("BUTTONDOWN_API_KEY", "").strip()
if not key:
    print("no BUTTONDOWN_API_KEY, not sending")
    sys.exit(0)
try:
    pt = json.loads((root / "docs" / "data" / "patchtuesday.json").read_text(encoding="utf-8"))
except Exception:  # noqa: BLE001
    print("no Patch Tuesday data, not sending")
    sys.exit(0)
state_path = root / "data" / "state.json"
state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else {}
age = (dt.datetime.now(dt.timezone.utc).date() - dt.date.fromisoformat(pt["date"])).days
if state.get("patch_sent") == pt["release"] or age > 3:
    print("already sent or too old:", pt["release"], age, "days")
    sys.exit(0)
html = (root / "docs" / "exports" / "patch_tuesday.html").read_text(encoding="utf-8")
ne = len(pt["exploited"])
subject = f"Patch Tuesday {pt['release'].replace('-', ' ')}: {ne} zero-day{'s' if ne != 1 else ''} being exploited"
req = urllib.request.Request("https://api.buttondown.email/v1/emails", data=json.dumps({"subject": subject, "body": html, "status": "about_to_send"}).encode(),
                             headers={"Authorization": f"Token {key}", "Content-Type": "application/json"})
with urllib.request.urlopen(req, timeout=60) as r:
    print("sent", r.status)
state["patch_sent"] = pt["release"]
state_path.parent.mkdir(exist_ok=True)
state_path.write_text(json.dumps(state), encoding="utf-8")
