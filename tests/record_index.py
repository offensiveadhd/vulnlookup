#!/usr/bin/env python3
"""Re-record tests/fixtures/index from SCAN 0.0's published index (development only; needs the
network).

    python tests/record_index.py

Writes the real meta.json and, for the four ids the tests use, their real entries, each in the
bucket file the collector would put it in (cve/<year>/<n // 100>xx.json), trimmed to those ids.
Re-recording may change which programs list an id; update test_index.py deliberately.
"""

from __future__ import annotations

import json
import pathlib
import urllib.request

BASE = "https://raw.githubusercontent.com/offensiveadhd/scan0/data/"
IDS = ["CVE-2021-41773", "CVE-2021-42013", "CVE-2021-44228", "CVE-2024-38475"]
OUT = pathlib.Path(__file__).resolve().parent / "fixtures" / "index"


def get(rel: str) -> object:
    with urllib.request.urlopen(BASE + rel, timeout=60) as r:  # noqa: S310 (a constant https URL)
        return json.load(r)


def main() -> None:
    meta = get("meta.json")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "meta.json").write_text(json.dumps(meta, indent=1) + "\n", "utf-8")
    shards: dict[str, list[str]] = {}
    for i in IDS:
        _, year, num = i.split("-")
        shards.setdefault(f"cve/{year}/{int(num) // 100}xx.json", []).append(i)
    for rel, ids in shards.items():
        d = get(rel)
        keep = {i: d[i] for i in ids if isinstance(d, dict) and i in d}
        p = OUT / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(keep, indent=1, ensure_ascii=False) + "\n", "utf-8")
        print(rel, {i: len(v) for i, v in keep.items()})
    print("built", meta["built"], "sources", len(meta["sources"]))


if __name__ == "__main__":
    main()
