"""Scores and affected packages for exploited vulnerabilities.

For every CVE on the CISA list this adds the CVSS score and weakness types from the NVD (a US government database) and
the affected packages and fixed versions from the GitHub Advisory Database (CC BY 4.0). Results are cached in the state file,
so each run only asks about a limited number of new CVEs, newest first. NVD_API_KEY and the GitHub token are optional;
without them it still works, only slower. Standard library only.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

UA = "KRYPTIK/1.0 (+https://github.com/areeebs/kryptik)"
SKIP_CWE = {"NVD-CWE-Other", "NVD-CWE-noinfo"}


def _get(url: str, headers: dict, timeout: int = 40):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(5_000_000))


def parse_nvd(j: dict) -> dict:
    vs = (j or {}).get("vulnerabilities") or []
    if not vs:
        return {}
    c = vs[0].get("cve") or {}
    out = {}
    m = c.get("metrics") or {}
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        rows = m.get(key) or []
        if rows:
            rows = sorted(rows, key=lambda r: 0 if r.get("type") == "Primary" else 1)
            d = rows[0].get("cvssData") or {}
            if d.get("baseScore") is not None:
                out["cvss"] = {"s": d["baseScore"], "sev": str(d.get("baseSeverity") or rows[0].get("baseSeverity") or "").lower(),
                               "vec": str(d.get("vectorString") or "")[:120], "v": ver}
                break
    cwes = []
    for w in c.get("weaknesses") or []:
        for d in w.get("description") or []:
            v = str(d.get("value") or "")
            if v.startswith("CWE-") and v not in cwes and v not in SKIP_CWE:
                cwes.append(v)
    if cwes:
        out["cwe"] = cwes[:4]
    return out


def parse_gh(rows) -> dict:
    if not rows or not isinstance(rows, list):
        return {}
    a = rows[0]
    pk = []
    for v in (a.get("vulnerabilities") or [])[:12]:
        p = v.get("package") or {}
        if p.get("name"):
            pk.append({"e": str(p.get("ecosystem") or "")[:20], "n": str(p["name"])[:120],
                       "r": str(v.get("vulnerable_version_range") or "")[:80], "f": str(v.get("first_patched_version") or "")[:40]})
    out = {"gh": str(a.get("ghsa_id") or "")[:30]}
    if pk:
        out["pk"] = pk[:6]
    return out


def run(root: Path, kev: list, state: dict, now: dt.datetime, budget: int = 140, max_seconds: int = 420) -> dict:
    nvd_key = os.environ.get("NVD_API_KEY", "")
    gh_token = os.environ.get("GITHUB_TOKEN", "") or os.environ.get("GH_TOKEN", "")
    cache = state.setdefault("vulninfo", {})
    order = [k["id"] for k in sorted(kev, key=lambda k: str(k.get("added", "")), reverse=True) if k.get("id")]
    stale = (now - dt.timedelta(days=14)).isoformat()
    todo = [c for c in order if c not in cache or cache[c].get("t", "") < stale][:budget]
    started, nvd_ok, gh_ok, done = time.time(), True, True, 0
    nvd_pause = 0.7 if nvd_key else 6.5
    for cve in todo:
        if time.time() - started > max_seconds or not (nvd_ok or gh_ok):
            break
        rec = {"t": now.isoformat(timespec="seconds")}
        if nvd_ok:
            try:
                rec.update(parse_nvd(_get("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + cve, {"apiKey": nvd_key} if nvd_key else {})))
            except urllib.error.HTTPError as e:
                if e.code in (403, 429):
                    nvd_ok = False
                    print(f"  vulninfo: NVD said {e.code}, will retry next run")
            except Exception as e:  # noqa: BLE001
                print(f"  vulninfo: NVD failed for one CVE ({type(e).__name__})")
            time.sleep(nvd_pause)
        if gh_ok:
            try:
                rec.update(parse_gh(_get("https://api.github.com/advisories?cve_id=" + cve, {"Authorization": "Bearer " + gh_token} if gh_token else {})))
            except urllib.error.HTTPError as e:
                if e.code in (403, 429):
                    gh_ok = False
                    print(f"  vulninfo: GitHub said {e.code}, will retry next run")
            except Exception as e:  # noqa: BLE001
                print(f"  vulninfo: GitHub failed for one CVE ({type(e).__name__})")
        if len(rec) > 1 or nvd_ok or gh_ok:
            cache[cve] = rec
            done += 1
    ids = set(order)
    out = {c: {k: v for k, v in cache[c].items() if k != "t"} for c in order if c in cache and len(cache[c]) > 1}
    for c in [c for c in list(cache) if c not in ids]:
        del cache[c]
    path = Path(root) / "docs" / "data" / "vulninfo.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"updated": now.isoformat(timespec="seconds"), "items": out}, separators=(",", ":")), encoding="utf-8")
    print(f"  vulninfo: asked about {done} CVEs, {len(out)} of {len(order)} have details")
    return {"vulninfo": len(out)}
