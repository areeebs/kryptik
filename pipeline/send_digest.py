"""Send the daily brief through Buttondown. Does nothing unless BUTTONDOWN_API_KEY is set.

Buttondown stores the subscriber list, runs the confirmation email and adds the unsubscribe link.
Runs from the scheduled build at about 06:00 UTC (set FORCE_DIGEST=1 to send now).
"""
import datetime as dt
import json
import os
import sys
import urllib.request
from pathlib import Path

key = os.environ.get("BUTTONDOWN_API_KEY", "").strip()
if not key:
    print("no BUTTONDOWN_API_KEY, not sending")
    sys.exit(0)
now = dt.datetime.now(dt.timezone.utc)
if not os.environ.get("FORCE_DIGEST") and not (os.environ.get("GITHUB_EVENT_NAME") == "schedule" and now.hour == 6):
    print("not the morning run, not sending")
    sys.exit(0)
html = (Path(__file__).resolve().parent.parent / "docs" / "exports" / "digest.html").read_text(encoding="utf-8")
body = {"subject": f"KRYPTIK brief, {now.strftime('%d %B %Y')}", "body": html, "status": "about_to_send"}
req = urllib.request.Request("https://api.buttondown.email/v1/emails", data=json.dumps(body).encode(),
                             headers={"Authorization": f"Token {key}", "Content-Type": "application/json"})
with urllib.request.urlopen(req, timeout=60) as r:
    print("sent", r.status)
