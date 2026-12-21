# Working with SCAN 0.0

SCAN 0.0 is the browser version of this skill: the same engine idea (ask the NVD, re-check every
CPE configuration locally, label false positives instead of deleting them), as one static page.

- Page: `https://scan0.offensiveadhd.com/` (`VULNLOOKUP_SCAN0_URL` points `--scan0` links
  elsewhere, e.g. a local copy).
- Repository: `https://github.com/offensiveadhd/scan0` (public, MIT). Branches: `main` (the page)
  and `data` (the nightly index, below).
- Machine-readable summary of the page: `llms.txt` at the repository root and on the site.

Use this file when the user asks about SCAN 0.0 itself, about the index, or for something the
script does not fetch.

## 1. What only the page has, and how to hand it off

The script asks the NVD, FIRST and CISA, plus the index with `--index`. When a row is opened, the
page also asks these sources live from the browser. The script does **not** fetch them:

| Second opinion in an opened row | Asked at |
|---|---|
| The CVE Program record of the issuing CNA, with CISA's Vulnrichment (SSVC: exploitation, automatable, technical impact) | `cveawg.mitre.org` |
| Red Hat's fixes for its own packages | `access.redhat.com` |
| Ubuntu's own CVE file | `raw.githubusercontent.com` (Canonical's repository) |
| Amazon Linux advisories | `explore.alas.aws.amazon.com` |
| AlmaLinux advisories | `raw.githubusercontent.com` (AlmaLinux's repository) |
| GitHub's advisory: affected packages and the first fixed version | `api.github.com` |
| CISA's own KEV catalog file (the script reads KEV from `www.cisa.gov`, same data) | `raw.githubusercontent.com` |

The page also accepts input the script does not:

- GitHub advisory ids (`GHSA-jfh8-c2jp-5v3q`, up to 10, alone or mixed with CVE ids).
- NVD searches with no product: `kev:1 last:30d`, `cwe:502 kev:1`, `"path traversal" last:14d`.
- A whole `Server:` header with several products, read in one go.

When the user wants any of those ("what does SSVC say", "Red Hat's fixed package", "which npm
version fixes it", a GHSA id), do not answer from memory and do not claim the script checked it.
Give a link instead, and say which part of the opened row holds the answer:

```
python $S cve CVE-2021-44228 --scan0          # prints the link; nothing is opened or fetched
```

For a GHSA id or a page-only query, build the link by hand: the page reads `#q=` exactly as
typed, URL-encoded with `%20` for spaces (`https://scan0.offensiveadhd.com/#q=GHSA-jfh8-c2jp-5v3q`).
View parameters: `kev=1`, `sev=<min CVSS>`, `epss=<min>`, `filter=<text>`, `sort=-epss`,
`mode=thorough`, and `live=1` (turns the index off). Keep parameters in the hash, never in a
query string: the hash does not reach the web host's logs.

The links are lists of CVE ids, so nothing about the user's target leaves the machine except
what the link holds. If the user's product or version is sensitive, say that the link names it.

## 2. The index: CI-collected, read by the page and by `--index`

68 official programs (governments and national CERTs, vendors, distributions, projects) refuse
requests from a web page, so the page cannot ask them. A GitHub Action in the scan0 repository,
`.github/workflows/index.yml`, runs `scripts/collect.js` every night at 03:17 UTC. It reads each
program's own feed (never an aggregator, OSV.dev included) and force-pushes the result as a
one-commit `data` branch:

```
meta.json                         {format: 1, built, bucket: 100, cves, sources: [...]}
cve/<year>/<n // 100>xx.json      {"CVE-…": [entry, …]}, a hundred ids to a file
state/<source>.json               what an incremental source has already read
```

An entry is `{s, id, u, d, v, c, t, f: [[where, fixed version]], x: {exploited, noPatch, …}}`.
`scripts/vl/index.py` reads the same files, cleans them the way the page does, and puts them
under each row's `official`. It never changes a verdict or a count.

Each program in `meta.json` carries `ok`, `fetched`, `error`, `warning` and `mode`:
`full` sources are replaced on every run, `incremental` ones grow run by run. When a source
fails, its earlier entries stay and `ok` is false.

### Is it fresh?

```
python $S index                    # build date, CVE count, which programs failed last night
python $S index CVE-2021-44228     # what the index holds for these ids, no NVD request
```

The build date in the output is the answer to "how old is it". The index is expected to be up
to a day old. Two days or more means the nightly run failed. Report that; do not trigger a run
yourself (next section).

### Three places to read it from

`VULNLOOKUP_INDEX` selects the copy:

| Value | When |
|---|---|
| unset | the published index, `https://raw.githubusercontent.com/offensiveadhd/scan0/data/` |
| another `https://…/` URL ending in `/` | a fork's own `data` branch |
| a local directory | an index built on this machine, or a checkout of the `data` branch |

A local directory needs no network for the index: the script reads `meta.json` and the shard
files and never leaves the directory.

Two ways to get a local copy:

```
git -C <scan0 clone> fetch origin data
git -C <scan0 clone> worktree add ../scan0-data origin/data     # the published index, as files
```

```
node scripts/collect.js --out <dir> --only debian,euvd --limit 20    # from the scan0 clone; a quick try
node scripts/collect.js --out <dir> --first                          # all 68, long look-back
```

The full collector reads every feed, takes a long time (the CI job allows 90 minutes), and needs
Node 20+, plus `bzip2` for Oracle Linux and `xz` for FreeBSD. `node scripts/collect.js --list`
names the sources and their keys. Use `--only` with a few keys unless the user asked for the
whole index.

## 3. The repository, for changes

The page is `index.html` (engine block + app block) plus `catalog.js` (typed product names →
NVD vendor:product pairs, endpoints, limits). There is no build step and no dependency. Before
trusting a change in the scan0 repo, run:

| Command | Checks |
|---|---|
| `node scripts/test-engine.js` | the engine: parser, version comparator, configuration walk; the FP/FN vectors |
| `node scripts/test-collect.js` | every collector reader against trimmed real feed records; offline |
| `node scripts/check.js index.html` | page structure, CSP hashes, no osv.dev address in the collector |
| `node scripts/verify-catalog.js --only=<typed form>` | a catalog entry against the live NVD dictionary |

After editing an inline `<script>` or `<style>`, run `node scripts/csp.js` to rewrite the CSP
hashes. A view change also means bumping the page's tour version.

To preview locally, serve the repository root over HTTP (`python -m http.server 8123 --bind
127.0.0.1`). On localhost the page reads `data/meta.json` from the served folder first, so a
`node scripts/collect.js --out data` run shows up in the page without publishing anything.

To add an official program to the index: a reader in `scripts/collect.js`, a trimmed record of
its real feed in `scripts/test-collect.js`, then `node scripts/collect.js --only <key> --limit 5`
against the live feed. Nothing in vulnlookup changes: it reads whatever `meta.json` lists.

### Actions that need the user's go-ahead

Running the `index` workflow by hand (`gh workflow run index -R offensiveadhd/scan0`, optionally
`-f first=true`), pushing to either branch, and opening issues or PRs on the scan0 repository are
outward-facing. Propose them; do not run them unasked.

## 4. When the script and the page disagree

They share the matching rules (`references/cpe-matching.md`) but are separate code. A row that is
`EXACT` here and `MAYBE` there, or the other way round, is a bug in one of them. Do not pick a
side in the answer. Report both verdicts, then record the case as a test before anyone fixes it:
a vector in scan0's `scripts/test-engine.js`, and a case in this repository's
`tests/test_regressions.py`.
