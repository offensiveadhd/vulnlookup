"""Run one command exactly as shown and append it, with its real output, to session.json.

    python docs/demo/record.py 'vulnlookup cve CVE-2021-44228 --format brief --style terse'

The command runs in bash from the repository root, with ``vulnlookup`` defined as
``python skills/vulnlookup/scripts/vulnlookup.py``, against the live NVD, FIRST and CISA APIs
and a cache that starts empty for the session (``VULNLOOKUP_DEMO_CACHE``, default a fresh folder
under the system temp). Absolute paths are shortened before anything is saved: the repository
becomes '.', the temporary folder '%TEMP%', the home folder '~'. Standard library only.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CAST = HERE / "session.json"
PRELUDE = 'vulnlookup() { python skills/vulnlookup/scripts/vulnlookup.py "$@"; }; '


def bash():
    git_bash = Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Git" / "usr" / "bin" / "bash.exe"
    return str(git_bash) if os.name == "nt" and git_bash.exists() else shutil.which("bash")


def shorten(text):
    root, home, temp = str(ROOT), str(Path.home()), tempfile.gettempdir()
    for p in (root, root.replace("\\", "/")):
        text = text.replace(p + os.sep, "").replace(p + "/", "").replace(p, ".")
    for p in (temp, temp.replace("\\", "/")):
        text = text.replace(p, "%TEMP%")
    for p in (home, home.replace("\\", "/")):
        text = text.replace(p, "~")
    return re.sub(r"[ \t]+$", "", text, flags=re.M)


def main():
    cmd = sys.argv[1]
    cache = os.environ.get("VULNLOOKUP_DEMO_CACHE") or str(Path(tempfile.gettempdir()) / "vulnlookup-demo-cache")
    # unbuffered, one pipe: stderr and stdout interleave as they would in a terminal
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1", NO_COLOR="1", VULNLOOKUP_CACHE_DIR=cache)
    t0 = time.time()
    p = subprocess.run(
        [bash(), "-c", PRELUDE + cmd],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    secs = round(time.time() - t0, 1)
    out = shorten(p.stdout or "")
    print(out, f"\n[exit {p.returncode}, {secs} s]", sep="")
    cast = json.loads(CAST.read_text(encoding="utf-8")) if CAST.exists() else []
    cast.append(
        {
            "cmd": cmd,
            "out": out,
            "exit": p.returncode,
            "secs": secs,
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
    )
    CAST.write_text(json.dumps(cast, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
