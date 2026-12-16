"""SCAN 0.0's official index: what the programs that refuse a browser say about a CVE.

SCAN 0.0 (https://github.com/offensiveadhd/scan0) runs ``scripts/collect.js`` each night in a
GitHub Action. It reads the feeds of official programs at their own addresses (ENISA's EUVD,
CISA's ICS advisories, NCSC-NL, BSI, CERT-FR, CERT/CC, Microsoft, Debian, Alpine, Arch, SUSE,
Go, curl and more; no aggregator, OSV.dev included) and publishes the result as the
repository's ``data`` branch:

    meta.json                    {format: 1, built, bucket: 100, cves, sources: [...]}
    cve/<year>/<n // 100>xx.json {"CVE-...": [entry, ...]}, a hundred ids to a file

An entry is ``{s: source key, id, u: url, d: date, v: severity, c: cvss, t: title,
f: [[where, fixed version], ...], x: {exploited, noPatch, alert, status}}`` with empty fields
left out. This module reads the same files the page reads, cleans them the way the page's
``slimIndex`` does, and never mixes them with the NVD's answer: a row carries them under
``official``, and the result says when the index was built.

``VULNLOOKUP_INDEX`` points at another copy: an https URL ending in ``/`` (a fork's data
branch), or a local directory written by ``node scripts/collect.js --out DIR``.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

DEFAULT_INDEX = "https://raw.githubusercontent.com/offensiveadhd/scan0/data/"
FORMAT = 1
BUCKET = 100
KIND_ORDER = {"government": 0, "vendor": 1, "distribution": 2, "project": 3}
SRC_KEY = re.compile(r"^[a-z][a-z0-9-]{1,30}$")
CVE_ID = re.compile(r"^CVE-(\d{4})-(\d{4,})$")
DAY = re.compile(r"^\d{4}-\d{2}-\d{2}")


def location() -> str:
    """The index's base: an https URL ending in '/', or a local directory."""
    loc = os.environ.get("VULNLOOKUP_INDEX", "").strip() or DEFAULT_INDEX
    if loc.startswith("https://"):
        return loc if loc.endswith("/") else loc + "/"
    if "://" in loc:
        raise ValueError(f"VULNLOOKUP_INDEX is neither an https URL nor a directory: {loc!r}")
    return str(Path(loc))


def is_local(loc: str) -> bool:
    return not loc.startswith("https://")


def shard(cve_id: str) -> str:
    """The file that holds this id, as SCAN 0.0 names it: cve/2021/442xx.json."""
    m = CVE_ID.match(cve_id.upper())
    return f"cve/{m.group(1)}/{int(m.group(2)) // BUCKET}xx.json" if m else ""


def read_local(loc: str, rel: str) -> Any:
    """A file of a local index; None when it is not there. Never leaves the directory."""
    root = Path(loc).resolve()
    p = (root / rel).resolve()
    if root not in p.parents:
        raise ValueError(f"refusing a path outside the index: {rel!r}")
    try:
        with p.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return None


# ---------------------------------------------------------------------- cleaning


def _line(v: Any, n: int) -> str:
    return " ".join(str(v).split())[:n] if isinstance(v, (str, int, float)) and not isinstance(v, bool) else ""


def _day(v: Any) -> str:
    s = _line(v, 40)
    return s[:10] if DAY.match(s) else ""


def _https(v: Any) -> str:
    s = _line(v, 400)
    return s if s.startswith("https://") else ""


def slim_meta(j: Any) -> dict[str, Any]:
    """meta.json, kept to what a reader needs; ``format`` 0 means not an index this reads."""
    m = j if isinstance(j, dict) else {}
    srcs = []
    for s in (m.get("sources") if isinstance(m.get("sources"), list) else [])[:120]:
        if not isinstance(s, dict):
            continue
        key, name = _line(s.get("key"), 32), _line(s.get("name"), 60)
        if SRC_KEY.match(key) and name:
            srcs.append(
                {
                    "key": key,
                    "name": name,
                    "kind": _line(s.get("kind"), 20),
                    "home": _https(s.get("home")),
                    "ok": s.get("ok") is True,
                    "fetched": _day(s.get("fetched")),
                    "cves": s["cves"] if isinstance(s.get("cves"), int) and s["cves"] > 0 else 0,
                }
            )
    cves = m.get("cves")
    return {
        "format": FORMAT if m.get("format") == FORMAT else 0,
        "built": _day(m.get("built")),
        "cves": cves if isinstance(cves, int) and cves > 0 else 0,
        "sources": srcs,
    }


def slim_entries(arr: Any) -> list[dict[str, Any]]:
    """One CVE's entries, as SCAN 0.0's slimIndex keeps them, with readable names."""
    out = []
    for e in (arr if isinstance(arr, list) else [])[:80]:
        if not isinstance(e, dict):
            continue
        src, ident = _line(e.get("s"), 32), _line(e.get("id"), 80)
        if not SRC_KEY.match(src) or not ident:
            continue
        x = e.get("x") if isinstance(e.get("x"), dict) else {}
        fixed = [
            {"where": _line(p[0], 80), "version": _line(p[1], 80)}
            for p in (e.get("f") if isinstance(e.get("f"), list) else [])
            if isinstance(p, list) and len(p) >= 2 and _line(p[0], 80)
        ][:10]
        c = e.get("c")
        row: dict[str, Any] = {
            "source": src,
            "id": ident,
            "url": _https(e.get("u")),
            "date": _day(e.get("d")),
            "severity": _line(e.get("v"), 20).lower(),
            "cvss": c if isinstance(c, (int, float)) and not isinstance(c, bool) and 0 < c <= 10 else None,
            "title": _line(e.get("t"), 160),
            "fixed": fixed,
            "exploited": True if x.get("exploited") is True else (_day(x.get("exploited")) or False),
            "no_patch": x.get("noPatch") is True,
            "alert": x.get("alert") is True,
            "status": _line(x.get("status"), 30),
        }
        out.append({k: v for k, v in row.items() if v not in ("", None, False, [])})
    return out


def named(entries: list[dict[str, Any]], meta: dict[str, Any]) -> list[dict[str, Any]]:
    """Each entry with its program's name and kind; governments first, then vendors,
    distributions and projects, in the order the index lists them; stable."""
    by = {s["key"]: (i, s) for i, s in enumerate(meta.get("sources") or [])}
    out = []
    for e in entries:
        i, s = by.get(e["source"], (len(by), {"name": e["source"], "kind": ""}))
        out.append(({**e, "name": s["name"], "kind": s.get("kind") or ""}, (KIND_ORDER.get(s.get("kind", ""), 9), i)))
    out.sort(key=lambda t: (t[1], t[0]["id"]))
    return [e for e, _ in out]
