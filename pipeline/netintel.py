"""Network intelligence lists: Tor exit nodes and the public IP ranges of big cloud providers.

Writes docs/data/netintel.json. Every source is optional: if one is down, the others still ship.
Standard library only.
"""
from __future__ import annotations

import datetime as dt
import json
import urllib.request
from pathlib import Path

UA = "KRYPTIK/1.0 (+https://github.com/areeebs/kryptik)"


def _get(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(30_000_000)


def tor_exits() -> list[str]:
    try:
        j = json.loads(_get("https://onionoo.torproject.org/summary?flag=Exit"))
        ips = {a.split(":")[0] for r in j.get("relays", []) if r.get("r") for a in r.get("a", []) if "[" not in a}
        if ips:
            return sorted(ips)
    except Exception as e:  # noqa: BLE001
        print(f"  tor onionoo failed: {e}")
    try:
        t = _get("https://check.torproject.org/torbulkexitlist").decode()
        return sorted({x.strip() for x in t.splitlines() if x.strip() and not x.startswith("#") and ":" not in x})
    except Exception as e:  # noqa: BLE001
        print(f"  tor bulk list failed: {e}")
    return []


def aws() -> list[list[str]]:
    try:
        j = json.loads(_get("https://ip-ranges.amazonaws.com/ip-ranges.json"))
        seen, out = set(), []
        for p in j["prefixes"]:
            if p["service"] == "AMAZON" and p["ip_prefix"] not in seen:
                seen.add(p["ip_prefix"])
                out.append([p["ip_prefix"], p["region"]])
        return out
    except Exception as e:  # noqa: BLE001
        print(f"  aws failed: {e}")
        return []


def gcp() -> list[list[str]]:
    try:
        j = json.loads(_get("https://www.gstatic.com/ipranges/cloud.json"))
        return [[p["ipv4Prefix"], p.get("scope", "")] for p in j["prefixes"] if "ipv4Prefix" in p]
    except Exception as e:  # noqa: BLE001
        print(f"  gcp failed: {e}")
        return []


def cloudflare() -> list[str]:
    try:
        return [x.strip() for x in _get("https://www.cloudflare.com/ips-v4").decode().splitlines() if x.strip()]
    except Exception as e:  # noqa: BLE001
        print(f"  cloudflare failed: {e}")
        return []


def run(root: Path) -> dict:
    data = {"tor": tor_exits(), "aws": aws(), "gcp": gcp(), "cf": cloudflare(), "updated": dt.datetime.now(dt.timezone.utc).isoformat()}
    out = root / "docs" / "data"
    out.mkdir(parents=True, exist_ok=True)
    (out / "netintel.json").write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    return {"tor_exits": len(data["tor"]), "aws_ranges": len(data["aws"]), "gcp_ranges": len(data["gcp"])}
