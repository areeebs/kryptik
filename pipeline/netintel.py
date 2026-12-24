"""Network intelligence lists: Tor exit nodes and the public IP ranges of big cloud providers.

Writes docs/data/netintel.json. Every source is optional: if one is down, the others still ship.
Standard library only.
"""
from __future__ import annotations

import csv
import datetime as dt
import io
import ipaddress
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


def icloud_relay() -> list[str]:
    """Apple publishes the egress ranges of iCloud Private Relay. IPv4 only, merged to keep the file small."""
    try:
        nets = []
        for row in csv.reader(io.StringIO(_get("https://mask-api.icloud.com/egress-ip-ranges.csv", 120).decode())):
            if row:
                try:
                    n = ipaddress.ip_network(row[0], strict=False)
                except ValueError:
                    continue
                if n.version == 4:
                    nets.append(n)
        return [str(n) for n in ipaddress.collapse_addresses(nets)]
    except Exception as e:  # noqa: BLE001
        print(f"  icloud relay failed: {e}")
        return []


def digitalocean() -> list[str]:
    try:
        out = set()
        for row in csv.reader(io.StringIO(_get("https://digitalocean.com/geo/google.csv").decode())):
            if row and ":" not in row[0]:
                out.add(row[0])
        return sorted(out)
    except Exception as e:  # noqa: BLE001
        print(f"  digitalocean failed: {e}")
        return []


def fastly() -> list[str]:
    try:
        return json.loads(_get("https://api.fastly.com/public-ip-list")).get("addresses", [])
    except Exception as e:  # noqa: BLE001
        print(f"  fastly failed: {e}")
        return []


def oracle() -> list[list[str]]:
    try:
        j = json.loads(_get("https://docs.oracle.com/iaas/tools/public_ip_ranges.json"))
        return [[c["cidr"], r["region"]] for r in j["regions"] for c in r["cidrs"]]
    except Exception as e:  # noqa: BLE001
        print(f"  oracle failed: {e}")
        return []


def run(root: Path) -> dict:
    data = {"tor": tor_exits(), "aws": aws(), "gcp": gcp(), "cf": cloudflare(), "icloud": icloud_relay(), "do": digitalocean(), "fastly": fastly(), "oracle": oracle(), "updated": dt.datetime.now(dt.timezone.utc).isoformat()}
    out = root / "docs" / "data"
    out.mkdir(parents=True, exist_ok=True)
    (out / "netintel.json").write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    return {"tor_exits": len(data["tor"]), "aws_ranges": len(data["aws"]), "gcp_ranges": len(data["gcp"]), "icloud_relay_ranges": len(data["icloud"]), "do_ranges": len(data["do"]), "oracle_ranges": len(data["oracle"])}
