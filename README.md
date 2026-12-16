<p align="center">
  <img src="docs/media/banner.svg" width="100%" alt="vulnlookup: it scans nothing, it asks. CVE, CPE, EPSS and KEV, for Claude Code, Hermes Agent and Codex. The query apache httpd 2.4.49 goes to the NVD and the records that come back are re-checked one by one: two EXACT, two RANGE, two COND that apply only on Windows and are counted, not shown; then EPSS scores and KEV flags land on the confirmed ones.">
</p>

<p align="center">
  <a href="https://github.com/offensiveadhd/vulnlookup/actions/workflows/tests.yml"><img src="https://github.com/offensiveadhd/vulnlookup/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Foffensiveadhd%2Fvulnlookup%2Fmain%2F.claude-plugin%2Fplugin.json&query=%24.version&label=version&color=FF6B1A" alt="version">
  <a href="https://agentskills.io"><img src="https://img.shields.io/badge/format-Agent%20Skills-FF6B1A" alt="format: Agent Skills"></a>
  <img src="https://img.shields.io/badge/runs%20in-Claude%20Code%20%C2%B7%20Hermes%20%C2%B7%20Codex-a66bff" alt="runs in Claude Code, Hermes Agent and Codex">
  <img src="https://img.shields.io/badge/python-3.10%2B%2C%20stdlib%20only-3776ab" alt="Python 3.10+, standard library only">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-B8FF3C" alt="License: MIT"></a>
</p>

<p align="center">
  <a href="#see-it-run">See it run</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#what-it-answers">What it answers</a> ·
  <a href="#why-it-does-not-lie">Why it does not lie</a> ·
  <a href="#install">Install</a> ·
  <a href="#use-it-without-an-agent">Without an agent</a> ·
  <a href="#open-it-in-scan-00">SCAN 0.0</a> ·
  <a href="#limits-honestly">Limits</a> ·
  <a href="skills/vulnlookup/SKILL.md">SKILL.md</a>
</p>

**A passive vulnerability lookup skill for AI agents. It scans nothing. It asks.**

Tell your agent what is running and it asks the NVD what is filed against that exact version,
re-checks every configuration node itself, scores the hits with EPSS, flags what CISA says is
exploited, classifies the exploit evidence in the references and drafts the remediation. The
model decides *what you asked*; a deterministic, dependency-free script does everything else,
so two identical questions get two identical answers and nothing is ever guessed.

One skill folder, installable into **Claude Code**, **Hermes Agent** and **OpenAI Codex**, and
into any agent that can run a shell command. It is the successor to
[SCAN 0.0](https://scan0.offensiveadhd.com), the browser version: the same engine, ported to
Python, under the same rule. Every false positive anyone finds becomes a test. With `--scan0`
it hands any result back to the browser as a link.

## See it run

<p align="center">
  <a href="docs/demo/session.md"><img src="docs/media/session.svg" width="800" alt="A real terminal session with vulnlookup in four screens, against the live APIs. One: CVE-2021-44228 as one line (10.0 critical, EPSS 0.999, KEV with ransomware use), then in full with the vector, the EPSS percentile and date, the KEV dates, the CWEs and the fixed versions per product. Two: apache httpd 2.4.49 sorted by EPSS, two EXACT and four RANGE rows with their fix versions and three COND records counted, not shown; openssl 1.1.1u with rows fixed in 1.1.1za and 1.1.1zb. Three: log4j 2.99 is not in the NVD dictionary, so nothing is invented; moveit is ambiguous, eight ranked candidates, exit 3. Four: an executive summary of httpd 2.4.49's three KEV entries, what to act on first, and a link that opens the same query in SCAN 0.0."></a>
</p>

One real session against the live NVD, FIRST and CISA APIs, recorded on 2026-11-27 from an
empty cache. Every line on screen is real output; a few are left out and marked, and long
lines wrap. Select the picture for the [full transcript](docs/demo/session.md). The recorder and
the renderer are in [docs/demo](docs/demo).

Three things the run shows. `openssl 1.1.1u` returns rows fixed in `1.1.1za` and `1.1.1zb`:
OpenSSL's patch letters run past `z`, and the comparator orders them as text. `log4j 2.99` is
not a version the NVD has heard of, so it says so and reports nothing instead of guessing. And
`moveit` matches eight products, so the script stops with the candidates and the agent asks you
which one you meant.

## How it works

<p align="center">
  <img src="docs/media/how-it-works.svg" width="100%" alt="You ask in plain words. SKILL.md turns that into one command. The script resolves the product through aliases.json and the NVD CPE dictionary to one CPE, or exits 3 with ranked candidates so the agent asks you. It asks the NVD, FIRST EPSS and CISA KEV, paced at 5 requests per 30 seconds and cached, then re-checks every configuration node locally. EXACT, RANGE and ANY are shown; COND, MAYBE and NVD-only are counted; PLATFORM is never shown. Rows are enriched with CVSS, EPSS, KEV, CWE, exploit evidence and fixes, and rendered as a table, JSON, Markdown or CSV, optionally with a link that opens the same query in SCAN 0.0. Only CVE ids, CPE strings and product keywords leave the machine.">
</p>

The model's only job is the first box: pick the command (SKILL.md §1) and, when the
dictionary is ambiguous, pick or ask (§3). Everything after it is the script, so the answer is
the same bytes every time. Only CVE ids, CPE strings and product keywords leave the machine.

<details>
<summary>The same pipeline, module by module</summary>

```mermaid
flowchart TD
    you["you: free text"] --> agent["agent<br/>classifies the request (SKILL.md §1) into one command"]
    agent --> cli["vulnlookup.py<br/>cve · cpe · product · resolve · bulk · kev · epss · index · key · cache"]
    cli --> resolve["vl/resolve.py<br/>aliases.json → NVD CPE dictionary → one CPE"]
    resolve -. "exit 3: ambiguous, ranked candidates; the agent picks from your wording or asks you" .-> agent
    resolve --> sources
    cli --> sources["vl/sources.py"]
    sources --> nvdcve["NVD CVE API<br/>virtualMatchString, paged"]
    sources --> nvdcpe["NVD CPE API<br/>cpeMatchString, paged"]
    sources --> epss["FIRST EPSS<br/>batched"]
    sources --> kev["CISA KEV<br/>daily feed"]
    http["vl/http.py<br/>pacing 5 or 50 per 30 s, shared on disk · backoff · https only, same-host redirects"] --- sources
    keystore["vl/keystore.py<br/>NVD_API_KEY → OS credential store → 0600 file"] -. "apiKey header, NVD only" .-> http
    nvdcve & nvdcpe & epss & kev --> cache["vl/cache.py<br/>cve 6 h · cpe 7 d · epss 24 h · kev 24 h"]
    cache --> cpe["vl/cpe.py<br/>parse · compare versions · walk configurations · verdict + bounds"]
    cpe --> enrich["vl/enrich.py<br/>CVSS, EPSS, KEV, CWE, refs · exploit evidence · remediation"]
    enrich --> render["vl/render.py<br/>table / json / md / csv / brief × terse / analyst / executive"]
    render --> agent
    render -. "--scan0" .-> scan0["vl/scan0.py<br/>a SCAN 0.0 link: the query and the filters it can show"]
    sources -. "--index" .-> index["vl/index.py<br/>SCAN 0.0's nightly index of 68 official programs, kept apart"]
```

</details>

## What it answers

| You say | The skill runs | You get |
|---|---|---|
| "what's CVE-2021-44228" | `cve CVE-2021-44228` | CVSS 10.0 with vector, EPSS 0.999 (percentile, date), KEV since 2021-12-10 with ransomware use, CWE, references with tags |
| "we run apache httpd 2.4.49, what hits us" | `product "apache httpd 2.4.49"` | 85 confirmed CVEs, each with the matched criteria and bounds (`EXACT [= 2.4.49]`, `RANGE [>= 2.4.7 < 2.4.52]`); 3 conditional records counted, 0 platform-only records shown |
| "…only the exploited ones, with a fix list" | `… --kev --poc --recommend` | the 3 KEV entries, exploit evidence (`exploited-in-the-wild`, Packet Storm, Exploit tags), fixed versions, patch and advisory links, the KEV deadline |
| "openssl CVEs 2019-2024 as markdown for the ticket" | `product openssl --years 2019-2024 --format md` | a Markdown table, published in those years only |
| "everything above httpd 2.0 that's in KEV" | `product "apache httpd" --version-from 2.0 --kev` | the KEV records whose vulnerable criteria reach 2.0 or later |
| "is log4j 2.99 affected" | `product "log4j 2.99"` | *version NOT in the NVD dictionary; typed as given* and whatever ranges still prove it. Nothing invented |
| "resolve gitlab" | `resolve gitlab` | one CPE when the alias table or an exact dictionary match settles it; otherwise exit 3 with ranked candidates and the agent asks you |
| "show me that in the browser" | `… --scan0` | the same answer, plus a link that opens the query in SCAN 0.0 |
| "what do Debian, EUVD, BSI say, which distro release fixes it" | `… --index` | per row, what the official programs in SCAN 0.0's nightly index say: their advisory ids, pages, severities and the fixed version per release |
| a file of 40 CVE ids, a file of CPEs, a file of `name version` lines | `cve --file`, `bulk --cpes`, `bulk --products` | one section per subject; ambiguous lines reported, not guessed |

Every row carries CVSS (4.0 / 3.1 / 3.0 / 2.0, whichever exists, with the vector), EPSS score
and percentile, KEV status (`dateAdded`, `dueDate`, `knownRansomwareCampaignUse`), CWE,
published / last-modified dates and the NVD references with their tags. Filters compose in one
command: `--min-cvss`, `--severity`, `--min-epss`, `--kev`, `--ransomware`, `--cwe`, `--years`,
`--version-from`, `--sort`, `--limit`. Output is `--format table|json|md|csv|brief` in
`--style terse|analyst|executive`, switchable from the chat ("make that executive").

## Why it does not lie

The NVD's own matcher answers *yes or no*. vulnlookup asks it, then re-evaluates every returned
record against the NVD's configuration tree locally, because *why* is the whole point:

| Verdict | Shown | Meaning |
|---|---|---|
| `EXACT` | yes | a vulnerable criteria names this exact version |
| `RANGE` | yes | inside a `versionStart…`/`versionEnd…` range the comparator can prove; the bounds are printed |
| `ANY` | yes | the criteria is `*` with no range: every version. Reported as such, not as "confirmed for yours" |
| `LISTED` | yes | the target had no version (none given, or a family such as `windows_10_1809` filed by build): named vulnerable, unchecked |
| `COND` | counted | matches, but the configuration is an `AND` with a platform you did not name ("when running on Windows"). `--on "windows 10"` resolves it |
| `MAYBE` | counted | the comparator will not guess: an unknown word (`4.av4`), a pre-release on a range boundary (`7.4.0 alpha1` vs `>= 7.4.0`), an update the record wants that you did not give |
| `PLATFORM` | never | your product appears only as `vulnerable: false`, the thing the real bug runs on. **This is where most CPE-based false positives come from** (CVE-2007-4723 names Apache httpd this way; a naive search reports it against every Apache) |
| `NVD-only` | counted | the NVD's matcher returned it and no node fits locally; counted so a disagreement can never hide a finding |

The version comparator is deterministic and documented
([references/cpe-matching.md](skills/vulnlookup/references/cpe-matching.md)): numbers
numerically, qualifier words by rank (`alpha < beta < rc < release < patch < sp < update`), one
or two letters glued to digits are a patch letter ordered as text (`1.0.2k > 1.0.2j`,
`1.1.1z < 1.1.1za < 1.1.1zb`) unless digits follow (`1.0a1` is alpha 1), and anything resting
on a word it does not know returns *uncertain*, which the caller turns into `MAYBE` rather than
a guess. Product names go through a 250-product alias table (every pair verified against the
NVD) and then the NVD CPE dictionary, and a single CPE is returned only for an exact, unrivalled
name match. Versions are looked up in the dictionary and used in the dictionary's spelling
(`u5` → `update_5`, a deprecated entry → its replacement); a version that is not there is kept
as typed and announced.

## Install

```bash
# Claude Code
claude plugin marketplace add offensiveadhd/vulnlookup
claude plugin install vulnlookup@vulnlookup
# or copy skills/vulnlookup into ~/.claude/skills/ (personal) or .claude/skills/ (project)

# Hermes Agent
hermes skills install offensiveadhd/vulnlookup/skills/vulnlookup --category security

# Codex
npx skills add offensiveadhd/vulnlookup -a codex -g

# all three at once, detected on the machine
git clone https://github.com/offensiveadhd/vulnlookup
bash vulnlookup/install.sh          # --link to symlink, --project for project-level folders
pwsh vulnlookup/install.ps1         # Windows
```

Then `/vulnlookup <question>` (Claude Code, Hermes), `$vulnlookup` (Codex), or just ask: the
skill triggers on CVE / CPE / EPSS / KEV wording. Other agents: see [AGENTS.md](AGENTS.md) for
the contract and a prompt block.

Requirements: Python 3.10 or newer. Nothing else: the scripts are standard library only.

## Use it without an agent

```bash
S=skills/vulnlookup/scripts/vulnlookup.py
python $S cve CVE-2021-44228
python $S product "apache httpd 2.4.49" --kev --poc --recommend
python $S product openssl --years 2019-2024 --severity HIGH --format md
python $S product "apache httpd" --version-from 2.0 --kev --style executive
python $S product "openssl 1.1.1u" --sort epss --limit 10 --scan0
python $S resolve "log4j 2.14.1"
python $S bulk --products skills/vulnlookup/assets/products.example.txt --format csv > out.csv
python $S kev --recent 20
python $S epss CVE-2021-44228 CVE-2021-41773
python $S --help
```

Exit codes: `0` done · `1` error · `2` usage · `3` ambiguous product (candidates printed) · `4`
nothing found · `5` offline and not cached. Input files may be UTF-8 (with or without a BOM) or
UTF-16, as PowerShell writes them; output is UTF-8 even through a Windows pipe.

### Speed and the key

The NVD allows 5 requests per rolling 30 s without a key and 50 with one. The script paces
itself and persists the window on disk so several processes share it, backs off on 403 / 429 /
503, batches EPSS 100 ids at a time and caches everything (KEV 24 h, EPSS 24 h, CPE dictionary
7 d, CVE results 6 h; `--ttl cve=1` overrides, `--offline` answers from the cache and says when
an answer is stale, `cache stats|clear|path`). A product query is one or two NVD requests; a
list of N CVE ids is N requests, because the API has no bulk id lookup.

A key (free, [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key))
is optional:

```bash
python $S key set            # reads the key from stdin; stored in Windows Credential Manager,
                             # macOS Keychain or the Secret Service; a 0600 file only as a last resort
python $S key status         # "present (…ab12, from credential-manager)"; never the key itself
python $S key clear
NVD_API_KEY=… python $S …    # the environment wins; CI and containers
```

The key is sent in the `apiKey` header to `services.nvd.nist.gov` and nowhere else (a redirect
is followed only to https on the same host), and never reaches the cache, the output or the
logs. Threat model in [SECURITY.md](SECURITY.md).

## Open it in SCAN 0.0

[SCAN 0.0](https://scan0.offensiveadhd.com) is the same engine in a browser tab: a sortable
table, verdict toggles, the matched criteria one click away, exports. `--scan0` adds a link per
subject that opens the same query there, so a terminal answer becomes something you can click,
share in a ticket or hand to someone without the skill:

```
$ vulnlookup product "apache httpd 2.4.49" --kev --severity HIGH --sort epss --scan0 --format brief --style terse
CVE-2021-41773  9.8 CRIT  EPSS 0.999  KEV+ransomware  EXACT
CVE-2021-42013  9.8 CRIT  EPSS 0.999  KEV+ransomware  EXACT

open in SCAN 0.0: https://scan0.offensiveadhd.com/#cpe=cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*&kev=1&sev=7&sort=-epss
```

The link puts the query in the URL hash, as SCAN 0.0 keeps its own links: the hash stays in the
browser and never reaches the host that serves the page, where a query string would land in
its logs. The parameters, in the order the page writes them:

| Parameter | From |
|---|---|
| `cve=CVE-…,CVE-…` | a `cve` query, up to 200 ids per link (SCAN 0.0's list limit) |
| `cpe=cpe:2.3:…` | a `cpe` query, or a `product` that resolved to exactly one CPE |
| `q=nginx%201.18.0` | a `product` the NVD files under several vendors: the typed text, which SCAN 0.0 resolves with the same alias table |
| `kev=1` | `--kev` (and `--ransomware`, the closest view there) |
| `sev=7` | `--severity` / `--min-cvss`, the stricter of the two |
| `epss=0.1` | `--min-epss` |
| `filter=CWE-79` | a single `--cwe` |
| `sort=-epss` | `--sort epss` / `cvss` (worst first) / `published`; the default `id` is left out |

`--years`, `--version-from`, `--limit` and a second `--cwe` have no counterpart there, so the
page may show more rows than the terminal did. A link that asks SCAN 0.0 for more than five
uncached CVEs shows the cost and waits for a click before it spends the reader's NVD budget.
The link is printed, never fetched or opened. JSON carries the links as a `scan0` list,
Markdown as `[Open in SCAN 0.0](…)`, CSV on stderr so stdout stays a clean CSV.
`VULNLOOKUP_SCAN0_URL` points them at your own copy (SCAN 0.0 is static HTML).

The other way round works too: a SCAN 0.0 JSON export is text with CVE ids in it, so
`vulnlookup cve --file scan0-export.json` reads it as it is.

### The official index

Many official programs refuse requests from a web page, so SCAN 0.0 reads them in a nightly
GitHub Action instead: `scripts/collect.js` fetches 68 programs' own feeds (ENISA's EUVD, CISA's
ICS advisories, NCSC-NL, BSI, CERT-FR, CERT/CC, Microsoft, Debian, Alpine, Arch, SUSE, Oracle
Linux, Go, curl and more; no aggregator, OSV.dev included) and publishes the result as the
repository's `data` branch. `--index` reads the same files the page reads:

```
$ vulnlookup cve CVE-2021-41773 --index --recommend
…
  official index (prebuilt; see the note):
    Debian  apache2
      fixed: bookworm 2.4.50-1; forky 2.4.50-1; trixie 2.4.50-1
      https://security-tracker.debian.org/tracker/CVE-2021-41773
    Arch Linux  AVG-2442  high
      fixed: apache 2.4.50-1
      https://security.archlinux.org/AVG-2442
…
note: 'official' entries: SCAN 0.0's index built 2026-12-15 from 68 official programs' own feeds; prebuilt, so up to a day old, and kept apart from the NVD
```

Every row gains an `official` list: the program, its own advisory id and page, the date,
severity and score it gives, the fixes it names per release or package, and its flags
(exploited since, no patch, alert). Entries are ordered governments, vendors, distributions,
projects, like the page. `--recommend` adds the fixes the issuers name; the table gains an
`Official` column (how many programs), CSV an `official` column. The index never changes a
verdict, a score or a count: it is kept apart from the NVD's answer, and the note says when it
was built and which programs failed their last read.

It costs one request for `meta.json` and one per hundred ids (the files are bucketed by id), to
`raw.githubusercontent.com` only, cached 6 h and 12 h; only rows that survive the filters and
`--limit` are looked up. If the index is down or offline and uncached, the NVD's answer stands
and a note says what is missing. `vulnlookup index` shows when it was built and the state of
every program; `vulnlookup index CVE-…` reads only the index, without asking the NVD.
`VULNLOOKUP_INDEX` points at a fork's data branch (an https URL) or at a local directory written
by `node scripts/collect.js --out DIR`.

<details>
<summary>The repository layout</summary>

```
skills/vulnlookup/
├── SKILL.md                 the skill: intent table, filters, styles, the ambiguity protocol, verdicts
├── scripts/vulnlookup.py    the entry point; vl/ the engine (above)
├── references/              aliases.json · api-notes.md · cpe-matching.md · output-styles.md
└── assets/                  example input files for bulk
tests/                       pytest, offline against recorded fixtures; test_live.py opt-in
docs/                        test-cases.md · security-audit.md · media/ (the pictures above) · demo/ (the recording)
AGENTS.md  SECURITY.md  CONTRIBUTING.md  install.sh  install.ps1  .claude-plugin/  .codex-plugin/
```

</details>

## Tests

```bash
python -m pip install pytest ruff
python -m pytest -q                       # 266 tests, offline, under a minute
python -m ruff check . && python -m ruff format --check .
python tests/check_skill.py               # the skill-format gate CI runs
VULNLOOKUP_LIVE=1 python -m pytest tests/test_live.py -q   # a dozen real requests
```

What is covered, prompt by prompt and case by case, is in [docs/test-cases.md](docs/test-cases.md):
every query kind, the ambiguity path, the no-false-positive range checks (Ragnarok/Apache,
OpenSSL letters up to `1.1.1zb`, pre-release boundaries, negated nodes, deprecated dictionary
entries), output determinism (run twice, diff; cached and uncached), the key-store paths, the
`--scan0` links and the `--index` reader, and [`tests/test_regressions.py`](tests/test_regressions.py): fourteen wrong
answers a review found on 2026-11-27, each pinned by a test before it was fixed. CI runs it on
Ubuntu and Windows with Python 3.10 to 3.13 and on macOS with 3.13 (advisory: GitHub's macOS
pool drops queued jobs, so that one cannot block a merge), plus ruff, the skill-format check
and CodeQL.

## Security

Three hosts (four with `--index`: SCAN 0.0's static index on `raw.githubusercontent.com`),
HTTPS GET only, nothing but CVE ids / CPE strings / product keywords in the query string, no shell, no string-built URLs, no dependencies, no code from the network, no writes
outside the cache and config directories. The key handling is described above. The full
self-audit with file references is [docs/security-audit.md](docs/security-audit.md); reporting
is in [SECURITY.md](SECURITY.md).

## Limits, honestly

- **The NVD is the source.** A CVE with no CPE data (`Awaiting Analysis`, `Received`,
  `Deferred`) is invisible to every CPE matcher including this one. The NVD's enrichment backlog
  since 2024 is real. A `cve` lookup by id still works for those.
- **`ANY` records are trusted as written.** When the NVD says every version, so does the tool,
  with the verdict `ANY` so you can weigh it.
- **The comparator is deterministic; the data is not.** When they disagree the disagreement is a
  counted row (`NVD-only`, `MAYBE`), not a silence.
- **EPSS is a probability, KEV is a list.** Neither is proof of exposure; `--poc` is evidence
  found in the references, never a verdict on exploitability, and says so in every output.
- **`--recommend` is a checklist from the record** (fixed versions implied by
  `versionEndExcluding`, Patch and Vendor Advisory links, the KEV deadline), not vendor guidance.
- **Platforms.** No platform given means `COND` stays `COND`. `--on "windows 10"` settles a
  record that names every version of the platform; a record that names a range of it needs the
  platform's version too (`--on "apache http server 2.2.0"`).
- **Rate limits are the NVD's.** A long list of CVE ids takes minutes unkeyed; the skill tells
  the model to say so first.

## License

MIT. Not affiliated with NIST, FIRST or CISA, which they would confirm. Part of the
[Offensive ADHD](https://github.com/offensiveadhd) lab.
