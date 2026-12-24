"""Microsoft Patch Tuesday: zero-days, disclosed bugs and what to do. Standard library only.

Reads Microsoft's public MSRC CVRF API (no key). Writes docs/data/patchtuesday.json, an email in
docs/exports/patch_tuesday.html and an RSS feed in docs/feeds/patchtuesday.xml.
"""
from __future__ import annotations

import datetime as dt
import json
import urllib.request
from html import escape as h
from pathlib import Path

import digest

API = "https://api.msrc.microsoft.com/cvrf/v3.0"
UA = "KRYPTIK/1.0 (+https://github.com/areeebs/kryptik)"
MSRC = "https://msrc.microsoft.com/update-guide/vulnerability/"


def _get(url: str, timeout: int = 90):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(60_000_000))


def latest_release(now: dt.datetime):
    ups = _get(f"{API}/updates")["value"]
    sec = [u for u in ups if "Security Updates" in (u.get("DocumentTitle") or "")
           and u["InitialReleaseDate"][:19] <= now.strftime("%Y-%m-%dT%H:%M:%S")]
    return max(sec, key=lambda u: u["InitialReleaseDate"]) if sec else None


def parse(doc, kev_by_id):
    out = {"exploited": [], "disclosed": [], "critical": 0, "total": len(doc.get("Vulnerability", []))}
    for v in doc.get("Vulnerability", []):
        ex = pd = False
        sev = impact = ""
        for t in v.get("Threats", []):
            val = (t.get("Description") or {}).get("Value") or ""
            if t.get("Type") == 1:
                ex = ex or "Exploited:Yes" in val
                pd = pd or "Publicly Disclosed:Yes" in val
            elif t.get("Type") == 3 and not sev:
                sev = val
            elif t.get("Type") == 0 and not impact:
                impact = val
        if sev == "Critical":
            out["critical"] += 1
        if not (ex or pd):
            continue
        rem = v.get("Remediations", [])
        fix = any(r.get("Type") == 2 for r in rem)
        mit = ""
        for r in rem:
            if r.get("Type") in (0, 1) and (r.get("Description") or {}).get("Value"):
                mit = r["Description"]["Value"][:400]
                break
        cvss = max([s.get("BaseScore", 0) for s in v.get("CVSSScoreSets", [])] or [0])
        k = kev_by_id.get(v["CVE"])
        rec = {"id": v["CVE"], "title": (v.get("Title") or {}).get("Value", ""), "severity": sev, "impact": impact,
               "cvss": cvss, "fix": fix, "mitigation": mit, "kev": bool(k),
               "steps": (k or {}).get("steps") or [], "url": MSRC + v["CVE"]}
        (out["exploited"] if ex else out["disclosed"]).append(rec)
    for lst in (out["exploited"], out["disclosed"]):
        lst.sort(key=lambda r: -r["cvss"])
    return out


GENERIC = [
    "Install this month's Microsoft update on the affected products. Start with internet facing and domain systems.",
    "If you cannot patch today, apply the mitigation or workaround Microsoft lists on the advisory and note the exception.",
    "Hunt for signs it was already used against you, using the technique hunts in KRYPTIK, and check the last 30 days of logs.",
    "Tell your team in plain words which systems are exposed and when each will be fixed.",
]
NOFIX = [
    "Microsoft lists no fix for this one in the release. Do not wait: reduce exposure now.",
    "Apply the workaround or mitigation on the advisory, or disable or block the affected feature or port where you can.",
    "Restrict who can reach the affected service, and turn on extra logging and alerts for it.",
    "Hunt for exploitation now and watch the advisory. A fix usually follows in an out of band update or next month.",
]


def run(root: Path, kev, now: dt.datetime):
    rel = latest_release(now)
    if not rel:
        return {}
    data = parse(_get(f"{API}/cvrf/{rel['ID']}"), {k["id"]: k for k in kev})
    data.update({"release": rel["ID"], "title": rel["DocumentTitle"], "date": rel["InitialReleaseDate"][:10],
                 "url": f"https://msrc.microsoft.com/update-guide/releaseNote/{rel['ID']}", "generated": now.isoformat()})
    (root / "docs" / "data").mkdir(parents=True, exist_ok=True)
    (root / "docs" / "data" / "patchtuesday.json").write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    write_outputs(root, data, now)
    return {"patch_release": rel["ID"], "patch_exploited": len(data["exploited"]), "patch_disclosed": len(data["disclosed"])}


def email_html(d, mode="auto"):
    rows = []
    ne, nd = len(d["exploited"]), len(d["disclosed"])
    sub = (f"{h(d['title'])}, released {h(d['date'])}. <b>{ne}</b> bug{'s' if ne != 1 else ''} already being exploited, "
           f"<b>{nd}</b> publicly disclosed, <b>{d['critical']}</b> rated Critical.")
    def block(title, items):
        if not items:
            return
        rows.append(digest.section(title))
        for r in items[:12]:
            b = digest.badge("Fix available", "#1f8a4c") if r["fix"] else digest.badge("No fix listed")
            steps = (NOFIX if not r["fix"] else GENERIC)[:3]
            meta = (f"{h(r['impact'] or 'Vulnerability')}. {h(r['severity'] or 'Unrated')}"
                    + (f", CVSS {r['cvss']}" if r["cvss"] else "") + (". On CISA's exploited list" if r["kev"] else "")
                    + "<br>What to do: " + " ".join(h(s) for s in steps[:2]))
            rows.append(digest.item(f"{r['id']}  {r['title']}", r["url"], meta, b))
    block("Exploited right now (zero-days)", d["exploited"])
    block("Publicly disclosed", d["disclosed"])
    if not d["exploited"] and not d["disclosed"]:
        rows.append('<tr><td class="kink" style="padding:10px 32px;font:15px Arial,sans-serif;color:#15090c">No bugs in this release are marked as exploited or publicly disclosed.</td></tr>')
    rows.append(f'<tr><td class="kink" style="padding:16px 32px 4px;font:14px/1.6 Arial,sans-serif;color:#15090c"><a href="{h(d["url"])}" style="color:#d3182b">Read the full Microsoft release notes</a></td></tr>')
    return digest.shell(f"Patch Tuesday, {d['title'].replace(' Security Updates', '')}", sub, rows, None, mode)


def write_outputs(root: Path, d, now):
    (root / "docs" / "exports").mkdir(parents=True, exist_ok=True)
    (root / "docs" / "feeds").mkdir(parents=True, exist_ok=True)
    (root / "docs" / "exports" / "patch_tuesday.html").write_text(email_html(d), encoding="utf-8")
    (root / "docs" / "exports" / "patch_tuesday_light.html").write_text(email_html(d, "light"), encoding="utf-8")
    (root / "docs" / "exports" / "patch_tuesday_dark.html").write_text(email_html(d, "dark"), encoding="utf-8")
    items = [(f"{r['id']} {r['title']}", r["url"], r["id"], d["date"] + "T08:00:00+00:00",
              f"<p>{'Exploited' if r in d['exploited'] else 'Publicly disclosed'}. {h(r['severity'])}. {'Fix available.' if r['fix'] else 'No fix listed.'}</p>")
             for r in d["exploited"] + d["disclosed"]]
    (root / "docs" / "feeds" / "patchtuesday.xml").write_text(
        digest.rss("KRYPTIK Patch Tuesday", digest.SITE + "#/patch", "Microsoft zero-days and disclosed bugs each Patch Tuesday.", items, now), encoding="utf-8")
