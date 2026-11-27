"""Regression vectors from the 2026-11-27 review. Each test names the wrong answer it pins down;
it was written before the fix and failed on the code it describes."""

from __future__ import annotations

import io
import json
import urllib.request

import pytest
from vl import cli, render
from vl import cpe as C
from vl import resolve as R
from vl.http import SafeRedirect

Q = C.QUALIFIERS
HTTPD = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"


def run(fetch, *args):
    out = io.StringIO()
    code = cli.main(list(args), out=out, fetch=fetch)
    return code, out.getvalue()


def cm(criteria, vulnerable=True, mid=None, **rng):
    d = {"criteria": criteria, "vulnerable": vulnerable, "matchCriteriaId": mid or criteria}
    d.update(rng)
    return d


def record(cid, *nodes, operator=None):
    cfg = {"nodes": [{"operator": "OR", "negate": False, "cpeMatch": list(n)} for n in nodes]}
    if operator:
        cfg["operator"] = operator
    return {"id": cid, "configurations": [cfg], "published": "2024-01-01T00:00:00", "descriptions": []}


# ---------------------------------------------------------------- 1. two-letter OpenSSL suffixes


@pytest.mark.parametrize(
    "a,b,want",
    [
        ("1.1.1u", "1.1.1za", -1),
        ("1.1.1za", "1.1.1zb", -1),
        ("1.1.1zb", "1.1.1za", 1),
        ("1.1.1z", "1.1.1za", -1),
        ("1.1.1za", "1.1.1za", 0),
        ("1.0.2zl", "1.0.2zk", 1),
    ],
)
def test_two_letter_patch_suffixes_are_ordered(a, b, want):
    c = C.vcmp(a, b, Q)
    assert (c.cmp, c.certain) == (want, True)


def test_openssl_1_1_1u_is_inside_a_range_ending_at_1_1_1za():
    tgt = C.parse_cpe("cpe:2.3:a:openssl:openssl:1.1.1u:*:*:*:*:*:*:*")
    m = cm("cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", versionStartIncluding="1.1.1", versionEndExcluding="1.1.1za")
    assert C.match_criteria(m, tgt).r == C.T


def test_exact_1_1_1za_does_not_match_1_1_1zb():
    tgt = C.parse_cpe("cpe:2.3:a:openssl:openssl:1.1.1zb:*:*:*:*:*:*:*")
    assert C.match_criteria(cm("cpe:2.3:a:openssl:openssl:1.1.1za:*:*:*:*:*:*:*"), tgt).r == C.F


# ---------------------------------------------------------------- 2. a trailing p or u is a patch letter


@pytest.mark.parametrize(
    "text,want",
    [
        ("openssl 1.1.1u", ("openssl", "1.1.1u", "*")),
        ("openssl 1.0.2p", ("openssl", "1.0.2p", "*")),
        ("openssl 1.0.1u", ("openssl", "1.0.1u", "*")),
        ("openssh 9.3p1", ("openssh", "9.3", "p1")),  # a number after it: the update field, as the NVD files it
        ("jdk 1.8.0u5", ("jdk", "1.8.0", "u5")),
    ],
)
def test_trailing_single_letter_stays_in_the_version(text, want):
    q = R.parse_product(text)
    assert (q.text, q.version, q.update) == want


# ---------------------------------------------------------------- 3. --on resolves COND


RAGNAROK = record(
    "CVE-2007-4723",
    [cm("cpe:2.3:a:ragnarok_online_control_panel_project:ragnarok_online_control_panel:4.3.4a:*:*:*:*:*:*:*")],
    [cm("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", vulnerable=False)],
    operator="AND",
)
PANEL = C.parse_cpe("cpe:2.3:a:ragnarok_online_control_panel_project:ragnarok_online_control_panel:4.3.4a:*:*:*:*:*:*:*")
APACHE_ANY = C.parse_cpe("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")


def test_on_without_a_version_confirms_a_platform_that_is_any_version():
    assert C.eval_cve(RAGNAROK, [PANEL]).verdict == "COND"
    assert C.eval_cve(RAGNAROK, [PANEL], platforms=[APACHE_ANY]).verdict == "EXACT"


def test_on_does_not_confirm_a_platform_range_it_cannot_check():
    rec = record(
        "CVE-X",
        [cm("cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*")],
        [cm("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", vulnerable=False, versionEndExcluding="2.2")],
        operator="AND",
    )
    widget = C.parse_cpe("cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*")
    assert C.eval_cve(rec, [widget], platforms=[APACHE_ANY]).verdict == "COND"


def test_a_vulnerable_platform_is_not_a_finding_for_the_subject():
    """The subject is only the thing the bug runs on; the platform named with --on is the one
    that is vulnerable. That is PLATFORM for the subject, never EXACT."""
    rec = record(
        "CVE-Y",
        [cm("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")],
        [cm("cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*", vulnerable=False)],
        operator="AND",
    )
    widget = C.parse_cpe("cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*")
    assert C.eval_cve(rec, [widget], platforms=[APACHE_ANY]).verdict == "PLATFORM"


# ---------------------------------------------------------------- 4. aliases that end in a number


@pytest.mark.parametrize(
    "text,pair",
    [
        ("windows 10", "o:microsoft:windows_10"),
        ("windows 11", "o:microsoft:windows_11"),
        ("windows server 2019", "o:microsoft:windows_server_2019"),
    ],
)
def test_alias_spelled_with_a_number_is_found(text, pair):
    res = R.resolve(R.parse_product(text), sources=None)
    assert res.status == "ok" and pair in res.pairs and not res.query.has_version


def test_alias_with_a_number_and_a_version_still_takes_the_version():
    res = R.resolve(R.parse_product("windows 10 1809"), sources=None)
    assert res.status == "ok" and res.query.version == "1809"


# ---------------------------------------------------------------- 5. family targets are LISTED, not MAYBE


class StubSources:
    def __init__(self, records):
        self.records = records
        self.stale = []
        self.notes = []

    def cves_matching(self, match_string, **_):
        return self.records

    def epss(self, ids):
        return {}

    def kev(self):
        return {"byId": {}}


def args(*extra):
    return cli.build_parser().parse_args(["product", "x", *extra])


def test_family_hit_is_listed():
    rec = record(
        "CVE-2024-21338",
        [cm("cpe:2.3:o:microsoft:windows_10_1809:*:*:*:*:*:*:*:*", versionEndExcluding="10.0.17763.5458")],
    )
    res = R.resolve(R.parse_product("windows 10 1809"), sources=None)
    out = cli.lookup_targets(res.targets(), [], "windows 10 1809", StubSources([rec]), args())
    assert [(r["id"], r["verdict"]) for r in out["rows"]] == [("CVE-2024-21338", "LISTED")]
    assert out["excluded"] == {}


# ---------------------------------------------------------------- 6. pre-releases with trailing zeros


@pytest.mark.parametrize(
    "a,b",
    [("1.0.0-rc1", "1.0"), ("7.4.0-alpha1", "7.4"), ("2.15.0-rc1", "2.15"), ("1.0.0.0-beta2", "1.0")],
)
def test_pre_release_below_the_short_release(a, b):
    assert C.vcmp(a, b, Q).cmp == -1 and C.vcmp(b, a, Q).cmp == 1


def test_alpha_against_7_4_and_7_4_0_agree():
    tgt = C.parse_cpe("cpe:2.3:a:php:php:7.4.0:alpha1:*:*:*:*:*:*")
    a = C.match_criteria(cm("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", versionStartIncluding="7.4", versionEndExcluding="7.4.5"), tgt)
    b = C.match_criteria(cm("cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", versionStartIncluding="7.4.0", versionEndExcluding="7.4.5"), tgt)
    assert a.r == b.r


# ---------------------------------------------------------------- 7. bonuses do not make a guess exact


def test_vendor_and_count_bonuses_do_not_turn_a_partial_match_into_ok():
    entries = (
        [
            {"cpeName": f"cpe:2.3:a:git_for_windows_project:git_for_windows:2.{i}:*:*:*:*:*:*:*", "title": "Git for Windows"}
            for i in range(1500)
        ]
        + [
            {"cpeName": f"cpe:2.3:a:windows_tools:windows_toolkit:1.{i}:*:*:*:*:*:*:*", "title": "Windows Toolkit"}
            for i in range(1500)
        ]
        + [{"cpeName": "cpe:2.3:a:acme:windows_backup:1.0:*:*:*:*:*:*:*", "title": "ACME Windows Backup"}]
    )
    q = R.Query("windows")
    cands = R.rank_groups(q, entries)
    assert cands[0].cpe == "a:git_for_windows_project:git_for_windows" and cands[0].confidence >= 0.95
    assert R.decide(q, cands).status == "ambiguous"


# ---------------------------------------------------------------- 8. the executive summary counts only confirmed rows


def test_executive_summary_with_unverified_rows(fetch):
    code, text = run(fetch, "product", "apache httpd 2.4.49", "--include-unverified", "--style", "executive", "--format", "brief")
    first = text.splitlines()[1]
    assert first.startswith("85 CVE(s) confirmed") and "3 more shown unverified" in first
    assert "Not counted (shown with --include-unverified)" not in text
    assert "Shown, not confirmed: COND 3" in text


# ---------------------------------------------------------------- 9. --limit must be positive


def test_negative_limit_is_a_usage_error(fetch, capsys):
    with pytest.raises(SystemExit) as e:  # argparse: exit 2 with the usage line
        run(fetch, "cve", "CVE-2021-44228", "--limit", "-1")
    assert e.value.code == 2 and "wants 0 or more" in capsys.readouterr().err


# ---------------------------------------------------------------- 10. --version-from keeps the counts whole


def test_version_floor_keeps_returned_equal_to_confirmed_plus_excluded(fetch):
    code, text = run(fetch, "product", "apache httpd", "--version-from", "2.0", "--format", "json")
    d = json.loads(text)
    assert d["nvd_returned"] == d["confirmed"] + sum(d["excluded"].values())
    assert d["below_floor"] > 0 and len(d["rows"]) <= d["confirmed"]


# ---------------------------------------------------------------- 11. --offline: KEV optional, stale said


def test_offline_without_a_cached_kev_still_answers(fetch, isolated_dirs):
    run(fetch, "cve", "CVE-2021-44228")
    for f in (isolated_dirs / "cache").rglob("*"):
        if f.is_file() and "kev" in str(f.relative_to(isolated_dirs / "cache")):
            f.unlink()
    code, text = run(fetch, "cve", "CVE-2021-44228", "--offline", "--format", "brief")
    assert code == 0 and text.startswith("CVE-2021-44228")
    assert "KEV feed not in the cache" in text


def test_offline_cve_says_the_answer_is_stale(fetch):
    run(fetch, "cve", "CVE-2021-44228")
    code, text = run(fetch, "cve", "CVE-2021-44228", "--offline", "--ttl", "cve=0", "--format", "brief")
    assert code == 0 and "stale" in text


# ---------------------------------------------------------------- 12. files from PowerShell


def test_cpe_file_with_a_utf8_bom(fetch, tmp_path):
    f = tmp_path / "cpes.txt"
    f.write_bytes(b"\xef\xbb\xbf" + HTTPD.encode() + b"\r\n")
    code, text = run(fetch, "cpe", "--file", str(f), "--format", "json")
    assert code == 0 and json.loads(text)["subjects"][0]["targets"] == [HTTPD]


def test_cve_file_in_utf16(fetch, tmp_path):
    f = tmp_path / "ids.txt"
    f.write_bytes("CVE-2021-44228\r\n".encode("utf-16"))
    code, text = run(fetch, "cve", "--file", str(f), "--format", "brief", "--style", "terse")
    assert code == 0 and text.startswith("CVE-2021-44228")


# ---------------------------------------------------------------- 13. a cp1252 stdout


def test_utf8_stdout_survives_a_cp1252_pipe():
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252")
    cli.utf8_stream(stream)
    stream.write(render.render_json({"rows": [], "d": "≤ 2.4.49"}, "analyst"))
    stream.flush()
    assert "≤".encode() in raw.getvalue()


# ---------------------------------------------------------------- 15. bounds read as people write them


def test_escaped_bounds_are_shown_unescaped():
    """The NVD keeps CPE escapes in range bounds (CVE-2021-44228's Cisco IM and Presence
    criteria end before ``11.5\\(1\\)``); the output shows 11.5(1)."""
    crit = "cpe:2.3:a:cisco:unified_communications_manager_im_and_presence_service:*:*:*:*:*:*:*:*"
    rec = record("CVE-Z", [cm(crit, versionStartIncluding="11.0", versionEndExcluding="11.5\\(1\\)")])
    from vl import enrich

    assert enrich.fixed_versions_by_product(rec) == [
        ("cisco:unified_communications_manager_im_and_presence_service", ["11.5(1)"])
    ]
    tgt = C.parse_cpe("cpe:2.3:a:cisco:unified_communications_manager_im_and_presence_service:11.0:*:*:*:*:*:*:*")
    assert C.fixed_versions(rec, tgt) == ["11.5(1)"]
    assert C.match_criteria(rec["configurations"][0]["nodes"][0]["cpeMatch"][0], tgt).bounds == [">= 11.0", "< 11.5(1)"]


# ---------------------------------------------------------------- 16. the analyst table of a CVE lookup


def test_cve_lookup_table_has_no_empty_matched_column_and_whole_cwe_ids(fetch):
    code, text = run(fetch, "cve", "CVE-2021-44228")
    header, _, row = text.splitlines()[:3]
    assert "Matched criteria" not in header and "Match" not in header.split()
    assert "CWE-20,CWE-400,+2" in row and "CWE-502,C " not in row


# ---------------------------------------------------------------- 14. redirects keep the key home


@pytest.mark.parametrize(
    "new,ok",
    [
        ("https://services.nvd.nist.gov/rest/json/cves/2.0?x=1", True),
        ("http://services.nvd.nist.gov/rest/json/cves/2.0", False),
        ("https://evil.example/collect", False),
    ],
)
def test_redirects_stay_on_https_and_the_same_host(new, ok):
    req = urllib.request.Request("https://services.nvd.nist.gov/rest/json/cves/2.0", headers={"apiKey": "k"})
    h = SafeRedirect()
    if ok:
        assert h.redirect_request(req, None, 302, "Found", {}, new) is not None
    else:
        with pytest.raises(urllib.error.HTTPError):
            h.redirect_request(req, None, 302, "Found", {}, new)
