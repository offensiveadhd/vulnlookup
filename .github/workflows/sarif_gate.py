"""Gate a CodeQL run on its SARIF, for a repository where code scanning cannot take the upload.

    python .github/workflows/sarif_gate.py <sarif-dir>

Every result becomes a workflow annotation on its file and line. The job fails on what GitHub's
code scanning check fails on by default: a security result of severity high or critical
(security-severity 7.0 or more), or any other result at level "error". Standard library only.
"""

import json
import sys
from pathlib import Path


def rules_of(run):
    rules = {}
    for comp in [run["tool"]["driver"], *run["tool"].get("extensions", [])]:
        for r in comp.get("rules", []):
            rules[r["id"]] = r
    return rules


def main(folder):
    failing, total = 0, 0
    files = sorted(Path(folder).glob("*.sarif"))
    if not files:
        print(f"::error::no SARIF in {folder}")
        return 1
    for f in files:
        for run in json.loads(f.read_text(encoding="utf-8")).get("runs", []):
            rules = rules_of(run)
            for res in run.get("results", []):
                total += 1
                rule = rules.get(res.get("ruleId"), {})
                props = rule.get("properties", {})
                sev = props.get("security-severity")
                level = res.get("level") or rule.get("defaultConfiguration", {}).get("level", "warning")
                bad = float(sev) >= 7.0 if sev is not None else level == "error"
                failing += bad
                loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
                path = loc.get("artifactLocation", {}).get("uri", "")
                line = loc.get("region", {}).get("startLine", 1)
                msg = res.get("message", {}).get("text", "").replace("\n", " ")
                kind = "error" if bad else "warning"
                tag = f"security-severity {sev}" if sev is not None else level
                print(f"::{kind} file={path},line={line}::{res.get('ruleId')} ({tag}): {msg}")
    print(f"{total} result(s), {failing} at the failing threshold")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "sarif"))
