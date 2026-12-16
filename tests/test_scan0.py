"""--scan0: links that open the same query in SCAN 0.0. The URL is built, printed, never fetched."""

from __future__ import annotations

import argparse
import io
import json

import pytest
from vl import cli, resolve, scan0

BASE = "https://scan0.offensiveadhd.com/"
HTTPD = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"


def ns(**kw):
    d = {"min_cvss": None, "severity": None, "min_epss": None, "kev": False, "ransomware": False, "cwe": None}
    d.update(kw)
    return argparse.Namespace(**d)


def run(fetch, *args):
    out = io.StringIO()
    code = cli.main(list(args), out=out, fetch=fetch)
    return code, out.getvalue()


# ---------------------------------------------------------------- the URL itself


def test_cve_link_is_one_list_up_to_200_ids():
    ids = [f"CVE-2021-{n}" for n in range(41770, 41777)]
    assert scan0.for_cves(ids, ns()) == [BASE + "#cve=" + ",".join(ids)]
    many = [f"CVE-2020-{n}" for n in range(10000, 10201)]  # 201: SCAN 0.0 reads 200 per link
    links = scan0.for_cves(many, ns())
    assert len(links) == 2 and links[0].count("CVE-") == 200 and links[1] == BASE + "#cve=CVE-2020-10200"


def test_links_use_the_hash_so_the_query_never_reaches_the_host():
    for u in scan0.for_text("apache httpd 2.4.49", ns()) + scan0.for_cves(["CVE-2021-44228"], ns()):
        assert "?" not in u and u.startswith(BASE + "#")


@pytest.mark.parametrize(
    "how, want", [("id", ""), ("cvss", "&sort=-cvss"), ("epss", "&sort=-epss"), ("published", "&sort=published")]
)
def test_sort_travels_in_the_page_spelling(how, want):
    assert scan0.for_text("x", ns(sort=how)) == [BASE + "#q=x" + want]


def test_view_parameters_in_the_order_the_page_writes_them():
    a = ns(kev=True, min_cvss=7, min_epss=0.2, cwe=["CWE-22"], sort="epss")
    assert scan0.for_text("x", a) == [BASE + "#q=x&kev=1&sev=7&epss=0.2&filter=CWE-22&sort=-epss"]


def test_cpe_link_keeps_colons_and_stars_readable():
    assert scan0.for_cpe(HTTPD, ns()) == [BASE + "#cpe=" + HTTPD]


def test_text_link_spaces_are_percent_20_and_specials_escaped():
    assert scan0.for_text("c++ lib 1.0 & co", ns()) == [BASE + "#q=c%2B%2B%20lib%201.0%20%26%20co"]


@pytest.mark.parametrize(
    "kw, want",
    [
        ({"kev": True}, "&kev=1"),
        ({"ransomware": True}, "&kev=1"),  # the closest view SCAN 0.0 has: KEV only
        ({"min_cvss": 7.5}, "&sev=7.5"),
        ({"severity": "HIGH"}, "&sev=7"),
        ({"severity": "LOW"}, "&sev=0.1"),
        ({"severity": "HIGH", "min_cvss": 9.1}, "&sev=9.1"),  # the stricter floor wins
        ({"min_cvss": 12}, "&sev=10"),
        ({"min_cvss": 0}, ""),
        ({"min_epss": 0.1}, "&epss=0.1"),
        ({"min_epss": 1.5}, ""),  # SCAN 0.0 would ignore it; say nothing rather than something wrong
        ({"cwe": ["cwe-79"]}, "&filter=CWE-79"),
        ({"cwe": ["CWE-79", "CWE-89"]}, ""),  # one text filter cannot say "either"
    ],
)
def test_view_parameters(kw, want):
    assert scan0.for_text("x", ns(**kw)) == [BASE + "#q=x" + want]


def test_base_url_from_the_environment(monkeypatch):
    monkeypatch.setenv("VULNLOOKUP_SCAN0_URL", "http://localhost:8077/?old=1#frag")
    assert scan0.for_text("x", ns()) == ["http://localhost:8077/#q=x"]
    monkeypatch.setenv("VULNLOOKUP_SCAN0_URL", "file:///etc/passwd")
    with pytest.raises(ValueError):
        scan0.for_text("x", ns())


def test_product_link_one_target_is_the_cpe_several_are_the_text():
    q = resolve.parse_product("apache httpd 2.4.49")
    one = resolve.Resolution("ok", q, ["a:apache:http_server"], "alias")
    assert cli.scan0_for_product(one, "apache httpd 2.4.49", ns()) == [BASE + "#cpe=" + HTTPD]
    q = resolve.parse_product("nginx 1.18.0")
    several = resolve.Resolution("ok", q, ["a:nginx:nginx", "a:f5:nginx", "a:igor_sysoev:nginx"], "alias")
    assert cli.scan0_for_product(several, "nginx 1.18.0", ns()) == [BASE + "#q=nginx%201.18.0"]


# ---------------------------------------------------------------- through the CLI


def test_off_by_default(fetch):
    code, text = run(fetch, "cve", "CVE-2021-44228", "--format", "json")
    assert "scan0" not in json.loads(text) and "SCAN 0.0" not in text


def test_cve_brief_prints_the_link_even_in_terse(fetch):
    code, text = run(fetch, "cve", "CVE-2021-44228", "--scan0", "--format", "brief", "--style", "terse")
    assert code == 0
    assert text.endswith("\nopen in SCAN 0.0: " + BASE + "#cve=CVE-2021-44228\n")


def test_product_json_carries_the_link_with_filters(fetch):
    code, text = run(fetch, "product", "apache httpd 2.4.49", "--kev", "--severity", "HIGH", "--scan0", "--format", "json")
    d = json.loads(text)
    assert code == 0 and [r["id"] for r in d["rows"]] == ["CVE-2021-41773", "CVE-2021-42013", "CVE-2024-38475"]
    assert d["scan0"] == [BASE + "#cpe=" + HTTPD + "&kev=1&sev=7"]


def test_markdown_link(fetch):
    code, text = run(fetch, "cve", "CVE-2021-44228", "--scan0", "--format", "md", "--style", "terse")
    assert text.rstrip().endswith("[Open in SCAN 0.0](" + BASE + "#cve=CVE-2021-44228)")


def test_csv_stays_pure_and_the_link_goes_to_stderr(fetch, capsys):
    code, text = run(fetch, "cve", "CVE-2021-44228", "--scan0", "--format", "csv")
    assert "SCAN 0.0" not in text and text.startswith("cve,")
    assert "open in SCAN 0.0: " + BASE + "#cve=CVE-2021-44228" in capsys.readouterr().err


def test_cpe_and_bulk_one_link_per_subject(fetch, tmp_path):
    code, text = run(fetch, "cpe", HTTPD, "--kev", "--scan0", "--format", "json")
    assert json.loads(text)["subjects"][0]["scan0"] == [BASE + "#cpe=" + HTTPD + "&kev=1"]
    f = tmp_path / "p.txt"
    f.write_text("apache httpd 2.4.49\nlog4j 2.14.1\n")
    code, text = run(fetch, "bulk", "--products", str(f), "--kev", "--scan0", "--format", "json")
    links = [s["scan0"] for s in json.loads(text)["subjects"]]
    assert links == [
        [BASE + "#cpe=" + HTTPD + "&kev=1"],
        [BASE + "#cpe=cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*&kev=1"],
    ]


def test_no_request_is_made_for_the_link(fetch):
    run(fetch, "cve", "CVE-2021-44228")
    before = list(fetch.calls)
    fetch.calls.clear()
    run(fetch, "cve", "CVE-2021-44228", "--scan0")
    assert not any("scan0" in u for u in fetch.calls) and len(fetch.calls) <= len(before)
