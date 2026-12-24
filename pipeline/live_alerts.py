"""Quick alert check. Runs with the live news job (about every five minutes).

Asks CISA for the newest entries on the Known Exploited Vulnerabilities list and Microsoft for the
newest Patch Tuesday release, and writes live/alerts.json. The page polls that file and shows a
notice when something it has not seen before appears. Standard library only.
"""
from __future__ import annotations

import datetime as dt
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UA = "KRYPTIK/1.0 (+https://github.com/areeebs/kryptik)"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MSRC_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"


def get(url: str, limit: int = 30_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read(limit))


def main():
    now = dt.datetime.now(dt.timezone.utc)
    out = {"generated": now.replace(microsecond=0).isoformat(), "kev": [], "patch": None}
    ok = False
    try:
        vulns = get(KEV_URL).get("vulnerabilities", [])
        cutoff = (now - dt.timedelta(days=4)).strftime("%Y-%m-%d")
        recent = sorted((v for v in vulns if str(v.get("dateAdded", "")) >= cutoff), key=lambda v: v.get("dateAdded", ""), reverse=True)[:30]
        out["kev"] = [{"id": v["cveID"], "vendor": v.get("vendorProject", ""), "product": v.get("product", ""),
                       "name": v.get("vulnerabilityName", ""), "added": v.get("dateAdded", ""),
                       "ransom": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"} for v in recent if v.get("cveID")]
        ok = True
    except Exception as e:  # noqa: BLE001
        print(f"CISA list unavailable: {e}", file=sys.stderr)
    try:
        ups = get(MSRC_URL, 5_000_000).get("value", [])
        sec = [u for u in ups if "Security Updates" in (u.get("DocumentTitle") or "") and u.get("InitialReleaseDate", "")[:19] <= now.strftime("%Y-%m-%dT%H:%M:%S")]
        if sec:
            u = max(sec, key=lambda x: x["InitialReleaseDate"])
            out["patch"] = {"id": u.get("ID", ""), "title": u.get("DocumentTitle", ""), "date": u["InitialReleaseDate"][:10]}
            ok = True
    except Exception as e:  # noqa: BLE001
        print(f"Microsoft list unavailable: {e}", file=sys.stderr)
    if not ok:
        sys.exit("nothing fetched, leaving the alerts file as it is")
    d = ROOT / "live"
    d.mkdir(exist_ok=True)
    (d / "alerts.json").write_text(json.dumps(out, separators=(",", ":")), encoding="utf-8")
    print(f"{len(out['kev'])} recent exploited, patch {out['patch'] and out['patch']['id']}")


if __name__ == "__main__":
    main()
