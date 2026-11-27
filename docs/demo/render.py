"""Render the recorded session (session.json) as an animated terminal SVG and a Markdown transcript.

    python docs/demo/render.py

Writes docs/media/session.svg and docs/demo/session.md. Every line shown is real output from
session.json; lines left out are replaced by a dim "... N lines" marker, blank lines are dropped,
and a line longer than the window wraps onto the next row, as a terminal would. Standard
library only.
"""

import html
import json
import re
import textwrap
from pathlib import Path

HERE = Path(__file__).resolve().parent
CAST = json.loads((HERE / "session.json").read_text(encoding="utf-8"))
SVG_OUT = HERE.parent / "media" / "session.svg"
MD_OUT = HERE / "session.md"

W, H = 1280, 720
X, Y0, LH, FS, CW = 36, 96, 22, 16, 9.92  # CW: generous monospace advance, for the typing clip
COLS = 120  # characters per row before a line wraps
TYPE_CPS, LINE_DT = 60.0, 0.035  # typing speed, delay between output lines
BG, INK, DIM, MUTED = "#0B0D10", "#D8DEE6", "#5A6068", "#8A94A2"
ORANGE, ACID, RED = "#FF6B1A", "#B8FF3C", "#FF6B6B"

KEV = (r"\bKEV\b", RED)
SCREENS = [
    {
        "step": "1/4  one CVE",
        "cmds": [
            {"i": 0, "color": [KEV]},
            {"i": 1, "color": [(r"^  KEV ", RED), (r"^  EPSS ", ORANGE), (r"^CVE-\d", INK), (r"^  \S", MUTED)]},
        ],
        "hold": 5.0,
    },
    {
        "step": "2/4  what hits this version",
        "cmds": [
            {"i": 2, "color": [KEV, (r"^Not counted", MUTED)]},
            {"i": 3, "color": [(r"fix 1\.1\.1z[ab]", ACID), (r"^Not counted", MUTED)]},
        ],
        "hold": 5.0,
    },
    {
        "step": "3/4  it will not guess",
        "cmds": [
            {"i": 4, "color": [(r"NOT in the NVD dictionary", ORANGE)]},
            {
                "i": 5,
                "keep": [r"^ambiguous", r"^\s+\d\.\d\d\s"],
                "elided": "the same candidates as JSON, on stdout",
                "cut": r"^\s+\d\.\d\d\s",  # the candidate table is wider than the window: cut, marked
                "color": [(r"^ambiguous", ORANGE), (r"^\s+1\.00", INK), (r"^\s+0\.", MUTED)],
            },
        ],
        "hold": 5.5,
    },
    {
        "step": "4/4  hand it on",
        "cmds": [
            {
                "i": 6,
                "color": [
                    (r"^open in SCAN 0\.0", ORANGE),
                    (r"^Act first|^  - |^\d+ CVE", INK),
                    (r"^Not counted|^Subject", MUTED),
                ],
            },
        ],
        "hold": 7.0,
    },
]


def wrap(line, cut=False):
    """A long line continues on the next rows, broken at a space; a table row is cut instead,
    with a marker, so its columns stay columns. The transcript has every line whole."""
    if len(line) <= COLS:
        return [line]
    if cut:
        return [line[: COLS - 1] + "…"]
    indent = line[: len(line) - len(line.lstrip())]
    return textwrap.wrap(line, COLS, initial_indent="", subsequent_indent=indent + "  ", break_on_hyphens=False) or [line]


def output_lines(cmd):
    """Real output of a cast entry, filtered: list of (text, colour), elisions marked."""
    lines = [ln.rstrip() for ln in CAST[cmd["i"]]["out"].splitlines()]
    lines = [ln for ln in lines if ln.strip()]
    keep, colors, out, skipped = cmd.get("keep"), cmd.get("color", []), [], 0

    def marker(n):
        note = f" ({cmd['elided']})" if cmd.get("elided") else ""
        return (f"⋯ {n} line{'s' if n > 1 else ''}{note}", DIM)

    for line in lines:
        if keep and not any(re.search(k, line) for k in keep):
            skipped += 1
            continue
        if skipped:
            out.append(marker(skipped))
            skipped = 0
        col = next((c for rx, c in colors if re.search(rx, line)), INK)
        out.extend((part, col) for part in wrap(line, bool(cmd.get("cut")) and bool(re.search(cmd["cut"], line))))
    if skipped:
        out.append(marker(skipped))
    return out


def esc(s):
    return html.escape(s, quote=False)


def k(t, total):
    return f"{t / total:.4f}".rstrip("0").rstrip(".") if 0 < t < total else ("0" if t <= 0 else "1")


# --- timeline -------------------------------------------------------------------------------
items, t = [], 0.0
spans = []
for si, sc in enumerate(SCREENS):
    start, row = t, 0
    t += 0.4
    for cmd in sc["cmds"]:
        shown = CAST[cmd["i"]]["cmd"]
        text = "$ " + shown
        dur = len(shown) / TYPE_CPS
        items.append({"kind": "cmd", "screen": si, "row": row, "text": text, "t0": t, "t1": t + dur})
        t += dur + 0.05
        row += 1
        t += 0.35
        for line, col in output_lines(cmd):
            items.append({"kind": "out", "screen": si, "row": row, "text": line, "col": col, "t0": t})
            t += LINE_DT
            row += 1
        t += 0.9
    t += sc["hold"]
    spans.append((start, t))
    assert row <= 27, f"screen {si + 1} has {row} rows; the window holds 27"
TOTAL = round(t, 2)


def visible(t_on, t_off):
    if t_off >= TOTAL:
        return (
            f'<animate attributeName="opacity" dur="{TOTAL}s" repeatCount="indefinite" calcMode="discrete" '
            f'values="0;1" keyTimes="0;{k(t_on, TOTAL)}"/>'
        )
    return (
        f'<animate attributeName="opacity" dur="{TOTAL}s" repeatCount="indefinite" calcMode="discrete" '
        f'values="0;1;0" keyTimes="0;{k(t_on, TOTAL)};{k(t_off, TOTAL)}"/>'
    )


# --- svg ------------------------------------------------------------------------------------
day = CAST[0]["at"][:10]
svg = [
    f'<svg xmlns="http://www.w3.org/2000/svg" xml:space="preserve" viewBox="0 0 {W} {H}" role="img" aria-labelledby="st sd">',
    '<title id="st">vulnlookup: a real session</title>',
    f'<desc id="sd">A real terminal session with vulnlookup against the live NVD, FIRST and CISA APIs, recorded on {day}. '
    "Log4Shell as one line, then in full: CVSS 10.0, EPSS 0.999, in KEV with ransomware use. Apache httpd 2.4.49: the "
    "six most likely to be exploited, two EXACT and four RANGE, and three COND records counted, not shown. OpenSSL "
    "1.1.1u: rows whose fix is 1.1.1za and 1.1.1zb. log4j 2.99: version not in the NVD dictionary, nothing invented. "
    "moveit: ambiguous, ranked candidates, exit 3. Then an executive summary of httpd 2.4.49's KEV entries with a "
    "link that opens the same query in SCAN 0.0.</desc>",
    '<style>text{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;'
    f"font-size:{FS}px;white-space:pre}}.u{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif}}</style>",
    '<defs><clipPath id="body"><rect x="20" y="58" width="1240" height="650"/></clipPath>',
]
for n, it in enumerate(i for i in items if i["kind"] == "cmd"):
    it["clip"] = f"c{n}"
    y = Y0 + it["row"] * LH
    full = len(it["text"]) * CW + 6
    svg.append(
        f'<clipPath id="c{n}"><rect x="{X}" y="{y - 17}" height="{LH}" width="0">'
        f'<animate attributeName="width" dur="{TOTAL}s" repeatCount="indefinite" '
        f'values="{2 * CW:.0f};{2 * CW:.0f};{full:.0f};{full:.0f}" '
        f'keyTimes="0;{k(it["t0"], TOTAL)};{k(it["t1"], TOTAL)};1"/></rect></clipPath>'
    )
svg.append("</defs>")
svg.append(
    f'<rect x="1" y="1" width="{W - 2}" height="{H - 2}" rx="24" fill="{BG}" stroke="#ffffff" stroke-opacity=".1" stroke-width="2"/>'
)
svg.append('<path d="M2 56H1278" stroke="#ffffff" stroke-opacity=".08" stroke-width="2"/>')
svg.append(
    '<circle cx="34" cy="29" r="7" fill="#2C333C"/><circle cx="58" cy="29" r="7" fill="#2C333C"/><circle cx="82" cy="29" r="7" fill="#2C333C"/>'
)
svg.append(
    f'<text class="u" x="640" y="35" font-size="17" fill="{MUTED}" text-anchor="middle">vulnlookup, a real session ({day})</text>'
)
for si, sc in enumerate(SCREENS):
    a, b = spans[si]
    svg.append(
        f'<text class="u" x="1248" y="35" font-size="17" font-weight="600" fill="{ORANGE}" text-anchor="end" opacity="0">'
        f"{esc(sc['step'])}{visible(a, b)}</text>"
    )
for si in range(len(SCREENS)):
    a, b = spans[si]
    svg.append(f'<g clip-path="url(#body)" opacity="0">{visible(a, b)}')
    for it in (i for i in items if i["screen"] == si):
        y = Y0 + it["row"] * LH
        if it["kind"] == "cmd":
            prompt, rest = it["text"][:2], it["text"][2:]
            svg.append(
                f'<text x="{X}" y="{y}" clip-path="url(#{it["clip"]})"><tspan fill="{ORANGE}">{esc(prompt)}</tspan>'
                f'<tspan fill="{INK}" font-weight="600">{esc(rest)}</tspan></text>'
            )
        else:
            style = ' font-style="italic"' if it["col"] == DIM else ""
            svg.append(
                f'<text x="{X}" y="{y}" fill="{it["col"]}"{style} opacity="0">{esc(it["text"])}{visible(it["t0"], TOTAL)}</text>'
            )
    svg.append("</g>")
svg.append("</svg>")
SVG_OUT.parent.mkdir(parents=True, exist_ok=True)
SVG_OUT.write_text("\n".join(svg) + "\n", encoding="utf-8", newline="\n")

# --- markdown transcript --------------------------------------------------------------------
md = [
    "# The recorded session, in full",
    "",
    "Every command behind [`docs/media/session.svg`](../media/session.svg), with its complete output, as recorded",
    f"on {day} against the live NVD, FIRST and CISA APIs, from the repository root, with `vulnlookup` defined as",
    "`python skills/vulnlookup/scripts/vulnlookup.py` and a cache that was empty before the first command.",
    "stderr and stdout are interleaved as a terminal shows them. Nothing is changed; the animation shows the",
    "same lines with some left out. EPSS scores move daily, so a run today prints other third decimals.",
    "",
]
for e in CAST:
    md += ["```console", f"$ {e['cmd']}", e["out"].rstrip("\n"), "```", "", f"<sub>exit {e['exit']}, {e['secs']} s</sub>", ""]
MD_OUT.write_text("\n".join(md), encoding="utf-8", newline="\n")
print(f"{SVG_OUT.name}: {TOTAL}s loop, {SVG_OUT.stat().st_size} bytes; {MD_OUT.name}: {len(CAST)} commands")
