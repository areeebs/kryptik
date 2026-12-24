"""Detection rule index from the open SigmaHQ repository.

Writes docs/data/sigma.json: one small record per rule (title, level, ATT&CK technique and CVE tags, log source, author and a link to the
rule on GitHub). The rule bodies are NOT copied; KRYPTIK links to the source. The rules are licensed under the Detection Rule License
(DRL) 1.1, which asks for credit to the rule authors, so the author is kept in every record.
Every source is optional: if GitHub is unreachable the previous file stays. Standard library only.
"""
from __future__ import annotations

import datetime as dt
import io
import json
import re
import tarfile
import urllib.request
from pathlib import Path

UA = "KRYPTIK/1.0 (+https://github.com/areeebs/kryptik)"
TAR = "https://codeload.github.com/SigmaHQ/sigma/tar.gz/refs/heads/master"
DIRS = ("rules/", "rules-emerging-threats/", "rules-threat-hunting/", "rules-dfir/", "rules-compliance/")
LEVELS = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _scalar(v: str) -> str:
    v = v.strip()
    if v[:1] not in "'\"":
        v = re.sub(r"\s+#.*$", "", v)  # a YAML comment after an unquoted value
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    return v.strip()


def parse_rule(text: str) -> dict | None:
    """Reads only the top level fields we index. Not a full YAML parser, by design (no dependencies)."""
    lines = text.splitlines()
    out: dict = {"tags": [], "ls": {}}
    i = 0
    while i < len(lines):
        ln = lines[i]
        m = re.match(r"^([a-z_]+):\s*(.*)$", ln)
        if not m:
            i += 1
            continue
        key, val = m.group(1), m.group(2).strip()
        if key in ("title", "id", "status", "level", "author", "date", "modified"):
            out[key] = _scalar(val)
        elif key == "description":
            if val in (">", "|", ">-", "|-", ">+", "|+"):
                buf = []
                while i + 1 < len(lines) and (lines[i + 1].startswith(" ") or not lines[i + 1].strip()):
                    i += 1
                    buf.append(lines[i].strip())
                out["description"] = " ".join(x for x in buf if x)
            else:
                out["description"] = _scalar(val)
        elif key == "tags":
            while i + 1 < len(lines) and re.match(r"^\s+-\s*", lines[i + 1]):
                i += 1
                out["tags"].append(_scalar(re.sub(r"^\s+-\s*", "", lines[i])))
        elif key == "logsource":
            while i + 1 < len(lines) and (lines[i + 1].startswith(" ") or not lines[i + 1].strip()):
                i += 1
                mm = re.match(r"^\s+(product|category|service):\s*(.+)$", lines[i])
                if mm:
                    out["ls"][mm.group(1)] = _scalar(mm.group(2))
        i += 1
    if not out.get("title") or not out.get("id"):
        return None
    return out


def compact(rule: dict, path: str) -> dict:
    techs, cves = [], []
    for t in rule["tags"]:
        m = re.match(r"^attack\.(t\d{4}(?:\.\d{3})?)$", t, re.I)
        if m:
            techs.append(m.group(1).upper())
        m = re.match(r"^cve\.(\d{4})[.-](\d{4,})$", t, re.I)
        if m:
            cves.append(f"CVE-{m.group(1)}-{m.group(2)}")
    ls = "/".join(rule["ls"].get(k, "") for k in ("product", "category", "service") if rule["ls"].get(k))
    return {"i": rule["id"], "t": rule["title"], "l": rule.get("level", ""), "s": rule.get("status", ""), "a": rule.get("author", "")[:80],
            "m": rule.get("modified") or rule.get("date", ""), "ls": ls, "te": sorted(set(techs)), "cv": sorted(set(cves)),
            "d": (rule.get("description", "") or "")[:180], "p": path}


def run(root: Path) -> dict:
    out = root / "docs" / "data" / "sigma.json"
    try:
        req = urllib.request.Request(TAR, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=120) as r:
            blob = r.read(60_000_000)
        rules = []
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
            for m in tf:
                if not m.isfile() or not m.name.endswith(".yml"):
                    continue
                rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
                if not rel.startswith(DIRS):
                    continue
                f = tf.extractfile(m)
                if not f:
                    continue
                r = parse_rule(f.read().decode("utf-8", "replace"))
                if r:
                    rules.append(compact(r, rel))
        if len(rules) < 500:
            raise RuntimeError(f"only {len(rules)} rules parsed, keeping the old file")
        rules.sort(key=lambda x: (-LEVELS.get(x["l"], 0), x["t"].lower()))
        data = {"source": "https://github.com/SigmaHQ/sigma", "license": "Detection Rule License 1.1", "base": "https://github.com/SigmaHQ/sigma/blob/master/",
                "updated": dt.datetime.now(dt.timezone.utc).isoformat(), "rules": rules}
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
        return {"sigma_rules": len(rules)}
    except Exception as e:  # noqa: BLE001
        print(f"  sigma failed: {e}")
        return {}
