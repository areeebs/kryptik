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
    try:  # last resort: a community copy of the exit list (MIT)
        t = _get("https://raw.githubusercontent.com/mthcht/awesome-lists/main/Lists/TOR/only_tor_exit_nodes_IP_list.csv").decode()
        return sorted({x.strip() for x in t.splitlines()[1:] if x.strip() and ":" not in x})
    except Exception as e:  # noqa: BLE001
        print(f"  tor community list failed: {e}")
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


MTHCHT = "https://raw.githubusercontent.com/mthcht/awesome-lists/main/Lists/"
# Provider server lists kept by mthcht/awesome-lists (MIT licence), collected from the providers' own server directories.
VPN_SOURCES = {
    "nord": ("VPN/NordVPN/nordvpn_ips_list.csv", ["src_ip"]),
    "mullvad": ("VPN/MullVad/mullvad_relay_servers_ips_list.csv", ["dest_ip"]),
    "proton": ("VPN/ProtonVPN/protonvpn_ip_list.csv", ["src_ip_entry", "src_ip_exit"]),
    "surfshark": ("VPN/SurfSharkVPN/surfshark_vpn_servers_domains_and_ips_list.csv", ["dest_ip"]),
}


def ipv4_column_values(text: str, columns: list[str]) -> list[str]:
    """Pulls the IPv4 addresses out of the named CSV columns and merges them into the smallest list of ranges."""
    nets = []
    for row in csv.DictReader(io.StringIO(text)):
        for c in columns:
            v = (row.get(c) or "").strip()
            try:
                n = ipaddress.ip_network(v, strict=False)
            except ValueError:
                continue
            if n.version == 4:
                nets.append(n)
    return [str(n) for n in ipaddress.collapse_addresses(nets)]


def pia_servers(text: str) -> list[str]:
    """Private Internet Access publishes its server list itself. Collect every IPv4 under an "ip" key."""
    found: list = []

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "ip" and isinstance(v, str):
                    found.append(v)
                else:
                    walk(v)
        elif isinstance(o, list):
            for x in o:
                walk(x)
    walk(json.loads(text[: text.rindex("}") + 1]))
    nets = []
    for v in found:
        try:
            n = ipaddress.ip_network(v, strict=False)
        except ValueError:
            continue
        if n.version == 4:
            nets.append(n)
    return [str(n) for n in ipaddress.collapse_addresses(nets)]


def vpn_providers() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name, (path, cols) in VPN_SOURCES.items():
        try:
            out[name] = ipv4_column_values(_get(MTHCHT + path).decode("utf-8", "replace"), cols)
        except Exception as e:  # noqa: BLE001
            print(f"  vpn {name} failed: {e}")
            out[name] = []
    try:
        out["pia"] = pia_servers(_get("https://serverlist.piaservers.net/vpninfo/servers/v6").decode("utf-8", "replace"))
    except Exception as e:  # noqa: BLE001
        print(f"  vpn pia failed: {e}")
        out["pia"] = []
    return out


def tor_guards() -> list[str]:
    try:
        return ipv4_column_values(_get(MTHCHT + "TOR/only_tor_guard_nodes_IP_list.csv").decode(), ["dest_ip"])
    except Exception as e:  # noqa: BLE001
        print(f"  tor guards failed: {e}")
        return []


def run(root: Path) -> dict:
    data = {"tor": tor_exits(), "aws": aws(), "gcp": gcp(), "cf": cloudflare(), "icloud": icloud_relay(), "do": digitalocean(), "fastly": fastly(), "oracle": oracle(), "vpn": vpn_providers(), "torguard": tor_guards(), "updated": dt.datetime.now(dt.timezone.utc).isoformat()}
    out = root / "docs" / "data"
    out.mkdir(parents=True, exist_ok=True)
    (out / "netintel.json").write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    return {"tor_exits": len(data["tor"]), "aws_ranges": len(data["aws"]), "gcp_ranges": len(data["gcp"]), "icloud_relay_ranges": len(data["icloud"]), "do_ranges": len(data["do"]), "oracle_ranges": len(data["oracle"]), "vpn_ranges": sum(len(v) for v in data["vpn"].values()), "tor_guard_ranges": len(data["torguard"])}
