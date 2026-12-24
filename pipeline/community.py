"""Index community detection rules by ATT&CK technique. Standard library only.

Only metadata is kept: title, level, platform and a link back to the rule. The
rules stay in their own repositories under their own licences:
SigmaHQ rules use the Detection Rule License 1.1, Azure Sentinel rules use MIT.
"""
from __future__ import annotations

import io
import re
import tarfile
import urllib.parse
from pathlib import Path

LEVEL_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
PER_TECHNIQUE = 20
TID = re.compile(r"^t\d{4}(?:\.\d{3})?$", re.I)


def scalar(text: str, key: str) -> str:
    m = re.search(rf"^{re.escape(key)}:[ \t]*(.+?)[ \t]*$", text, re.M)
    if not m:
        return ""
    v = m.group(1).strip()
    if v[:1] not in "'\"":
        v = re.sub(r"\s+#.*$", "", v)  # a YAML comment after an unquoted value
    if v in ("|", ">", "|-", ">-"):
        return ""
    return v.strip("'\"")


def list_items(text: str, key: str):
    m = re.search(rf"^{re.escape(key)}:[ \t]*(\[.*?\])?[ \t]*\n((?:[ \t]*-[ \t]*.*\n?|[ \t]*#.*\n?)*)", text, re.M)
    if not m:
        return []
    if m.group(1):
        return [x.strip().strip("'\"") for x in m.group(1).strip("[]").split(",") if x.strip()]
    return [re.sub(r"^[ \t]*-[ \t]*", "", ln).strip().strip("'\"") for ln in m.group(2).splitlines()
            if ln.strip().startswith("-")]


def logsource(text: str) -> str:
    m = re.search(r"^logsource:[ \t]*\n((?:[ \t]+.*\n?)+)", text, re.M)
    if not m:
        return ""
    parts = []
    for k in ("product", "category", "service"):
        mm = re.search(rf"^[ \t]+{k}:[ \t]*(\S+)", m.group(1), re.M)
        if mm:
            parts.append(mm.group(1).strip("'\""))
    return " / ".join(parts)


def parse_sigma(text: str, path: str):
    title = scalar(text, "title")
    if not title:
        return None
    tids = []
    for t in list_items(text, "tags"):
        t = t.lower()
        if t.startswith("attack.") and TID.match(t[7:]):
            tids.append(t[7:].upper())
    if not tids:
        return None
    return {
        "t": title[:140], "l": (scalar(text, "level") or "medium").lower(),
        "p": logsource(text)[:40], "u": "https://github.com/SigmaHQ/sigma/blob/master/" + urllib.parse.quote(path),
        "ids": sorted(set(tids)), "st": scalar(text, "status"),
    }


def parse_sentinel(text: str, relpath: str):
    name = scalar(text, "name")
    if not name:
        return None
    techs = [t.strip().upper() for t in list_items(text, "relevantTechniques")
             if re.match(r"^T\d{4}(\.\d{3})?$", t.strip(), re.I)]
    if not techs:
        return None
    desc = scalar(text, "description").lower()
    if "this file is moved" in desc or "as part of content migration" in desc:
        return None
    return {
        "t": name[:140], "l": (scalar(text, "severity") or "medium").lower(),
        "p": "Sentinel " + (scalar(text, "kind") or "Scheduled"),
        "u": "https://github.com/Azure/Azure-Sentinel/blob/master/" + urllib.parse.quote(relpath),
        "ids": sorted(set(techs)),
    }


def sigma_from_tarball(raw: bytes):
    rules = []
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        for m in tf:
            if not m.isfile() or not m.name.endswith((".yml", ".yaml")):
                continue
            rel = m.name.split("/", 1)[-1]
            if not rel.startswith("rules"):
                continue
            f = tf.extractfile(m)
            if not f:
                continue
            r = parse_sigma(f.read(200_000).decode("utf-8", "replace"), rel)
            if r:
                rules.append(r)
    return rules


def sentinel_from_dir(root: Path):
    rules = []
    for p in root.rglob("*.yaml"):
        rel = p.relative_to(root).as_posix()
        if rel.startswith(".git/"):
            continue
        if not (rel.startswith("Detections/") or "/Analytic Rules/" in rel):
            continue
        try:
            r = parse_sentinel(p.read_text("utf-8", "replace")[:200_000], rel)
        except OSError:
            continue
        if r:
            rules.append(r)
    return rules


def index(sigma_rules, sentinel_rules):
    """Group rules by technique. Returns (by_technique, totals)."""
    by = {}
    for kind, rules in (("sigma", sigma_rules), ("sentinel", sentinel_rules)):
        for r in rules:
            for tid in r["ids"]:
                slot = by.setdefault(tid, {"sigma": [], "sentinel": [], "sigma_n": 0, "sentinel_n": 0})
                slot[kind + "_n"] += 1
                slot[kind].append({"t": r["t"], "l": r["l"], "p": r["p"], "u": r["u"]})
    for slot in by.values():
        for kind in ("sigma", "sentinel"):
            slot[kind].sort(key=lambda x: (-LEVEL_RANK.get(x["l"], 1), x["t"]))
            slot[kind] = slot[kind][:PER_TECHNIQUE]
    totals = {"sigma_rules": len(sigma_rules), "sentinel_rules": len(sentinel_rules), "techniques": len(by)}
    return by, totals
