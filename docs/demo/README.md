# The demo behind the README

`docs/media/session.svg` is one real session with vulnlookup against the live NVD, FIRST and
CISA APIs, recorded on 2026-11-27. This folder holds everything it was made from.

| File | What it is |
|---|---|
| [`session.json`](session.json) | The raw recording: each command, its complete output (stderr and stdout interleaved as a terminal shows them), exit code and wall time. |
| [`session.md`](session.md) | The same session as a readable transcript. |
| [`record.py`](record.py) | Runs one command from the repository root and appends it to `session.json`. |
| [`render.py`](render.py) | Turns `session.json` into `docs/media/session.svg` and `session.md`. |

## Record it again

From the repository root, with the network up. Move the old `session.json` away first; the
cache the recorder uses (`VULNLOOKUP_DEMO_CACHE`, default `%TEMP%/vulnlookup-demo-cache`)
should start empty, so delete it too:

```bash
python docs/demo/record.py 'vulnlookup cve CVE-2021-44228 --format brief --style terse'
python docs/demo/record.py 'vulnlookup cve CVE-2021-44228'
python docs/demo/record.py 'vulnlookup product "apache httpd 2.4.49" --format brief --sort epss --limit 6'
python docs/demo/record.py 'vulnlookup product "openssl 1.1.1u" --format brief --sort epss --limit 5'
python docs/demo/record.py 'vulnlookup product "log4j 2.99" --format brief'
python docs/demo/record.py 'vulnlookup resolve moveit'
python docs/demo/record.py 'vulnlookup product "apache httpd 2.4.49" --kev --recommend --style executive --format brief --scan0'
python docs/demo/render.py
```

`vulnlookup` is defined inside the recorder as `python skills/vulnlookup/scripts/vulnlookup.py`.
`render.py` picks lines by command index, so a new recording of the same seven commands in the
same order renders as is; anything else means editing its `SCREENS` table. A screen holds 27
rows; the script stops if one would overflow. Long prose lines wrap at a space; the rows of the
`moveit` candidate table are cut at the window edge with `…` (the transcript has them whole).
EPSS scores move daily, so a new recording differs in the third decimal.
