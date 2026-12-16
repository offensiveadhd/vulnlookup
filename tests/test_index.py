"""--index and `index`: SCAN 0.0's official index, read the way the page reads it.

tests/fixtures/index is a trimmed copy of the published data branch (tests/record_index.py):
the real meta.json and, for four CVE ids, their real entries. The same files are
served to the fake fetcher under the default URL, so the remote and the local path are tested
on identical bytes."""

from __future__ import annotations

import io
import json
import pathlib
from urllib.parse import urlsplit

import pytest
from conftest import FakeFetch
from vl import cli
from vl import index as IX

FIX = pathlib.Path(__file__).resolve().parent / "fixtures" / "index"
HTTPD = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"


def files() -> dict[str, object]:
    return {p.relative_to(FIX).as_posix(): json.loads(p.read_text("utf-8")) for p in FIX.rglob("*.json")}


@pytest.fixture
def ifetch(responses) -> FakeFetch:
    r = dict(responses)
    r.update({IX.DEFAULT_INDEX + rel: body for rel, body in files().items()})
    return FakeFetch(r)


def run(fetch, *args):
    out = io.StringIO()
    code = cli.main(list(args), out=out, fetch=fetch)
    return code, out.getvalue()


def index_calls(fetch) -> list[str]:
    return [u for u in fetch.calls if u.startswith(IX.DEFAULT_INDEX)]


# ---------------------------------------------------------------- the format


@pytest.mark.parametrize(
    "cve, want",
    [
        ("CVE-2021-44228", "cve/2021/442xx.json"),
        ("cve-2021-41773", "cve/2021/417xx.json"),
        ("CVE-1999-0001", "cve/1999/0xx.json"),
        ("CVE-2018-1000001", "cve/2018/10000xx.json"),
        ("CVE-2021-123", ""),
        ("GHSA-jfh8-c2jp-5v3q", ""),
    ],
)
def test_shard_names_match_the_collector(cve, want):
    assert IX.shard(cve) == want


def test_slim_entries_keeps_only_what_the_page_keeps():
    raw = [
        {
            "s": "euvd",
            "id": "EUVD-2021-1",
            "u": "https://euvd.enisa.europa.eu/x",
            "d": "2022-01-02T10:00:00Z",
            "c": 10,
            "x": {"exploited": "2021-12-10"},
        },
        {"s": "Bad Key", "id": "x"},  # not a source key
        {"s": "debian", "id": ""},  # no id
        {"s": "bsi", "id": "WID-SEC-1", "u": "http://plain.example/", "v": "HIGH", "c": 11, "x": {"noPatch": True}},
        {"s": "debian", "id": "apache2", "f": [["bookworm", "2.4.50-1"], ["", "1"], "junk"]},
        "junk",
    ]
    got = IX.slim_entries(raw)
    assert got == [
        {
            "source": "euvd",
            "id": "EUVD-2021-1",
            "url": "https://euvd.enisa.europa.eu/x",
            "date": "2022-01-02",
            "cvss": 10,
            "exploited": "2021-12-10",
        },
        {"source": "bsi", "id": "WID-SEC-1", "severity": "high", "no_patch": True},  # http dropped, cvss 11 dropped
        {"source": "debian", "id": "apache2", "fixed": [{"where": "bookworm", "version": "2.4.50-1"}]},
    ]


def test_meta_of_another_format_is_not_read():
    assert IX.slim_meta({"format": 2, "sources": []})["format"] == 0
    assert IX.slim_meta("nonsense")["format"] == 0
    m = IX.slim_meta(files()["meta.json"])
    assert m["format"] == 1 and m["built"] and len(m["sources"]) > 20


def test_named_orders_governments_first_then_vendors_distributions_projects():
    meta = IX.slim_meta(files()["meta.json"])
    entries = IX.slim_entries(files()["cve/2021/442xx.json"]["CVE-2021-44228"])
    kinds = [e["kind"] for e in IX.named(entries, meta)]
    rank = [IX.KIND_ORDER.get(k, 9) for k in kinds]
    assert rank == sorted(rank) and kinds[0] == "government"


# ---------------------------------------------------------------- through the CLI


def test_off_by_default_no_index_request(ifetch):
    code, text = run(ifetch, "cve", "CVE-2021-44228", "--format", "json")
    assert code == 0 and "official" not in json.loads(text)["rows"][0] and not index_calls(ifetch)


def test_cve_with_index_carries_official_entries_and_says_when_it_was_built(ifetch):
    code, text = run(ifetch, "cve", "CVE-2021-44228", "--index", "--format", "json")
    d = json.loads(text)
    off = d["rows"][0]["official"]
    assert code == 0 and len(off) >= 10
    assert {"cisa-ics", "cert-fr", "debian"} <= {e["source"] for e in off}
    assert all(e["url"].startswith("https://") for e in off if "url" in e)
    assert any("SCAN 0.0's index built 20" in n for n in d["notes"])
    # one meta.json and one shard, nothing else
    assert sorted(index_calls(ifetch)) == [IX.DEFAULT_INDEX + "cve/2021/442xx.json", IX.DEFAULT_INDEX + "meta.json"]


def test_index_is_read_only_for_rows_that_survive_the_filters(ifetch):
    code, text = run(ifetch, "product", "apache httpd 2.4.49", "--kev", "--index", "--limit", "1", "--format", "json")
    d = json.loads(text)
    assert code == 0 and [r["id"] for r in d["rows"]] == ["CVE-2021-41773"]
    assert IX.DEFAULT_INDEX + "cve/2021/417xx.json" in index_calls(ifetch)
    assert IX.DEFAULT_INDEX + "cve/2021/420xx.json" not in index_calls(ifetch)


def test_second_run_answers_from_the_cache(ifetch):
    run(ifetch, "cve", "CVE-2021-44228", "--index")
    ifetch.calls.clear()
    run(ifetch, "cve", "CVE-2021-44228", "--index")
    assert not index_calls(ifetch)


def test_a_missing_shard_is_nothing_filed_not_an_error(responses):
    r = dict(responses)
    r[IX.DEFAULT_INDEX + "meta.json"] = files()["meta.json"]
    f = FakeFetch(r, fail={IX.DEFAULT_INDEX + "cve/2021/442xx.json": 404})
    code, text = run(f, "cve", "CVE-2021-44228", "--index", "--format", "json")
    d = json.loads(text)
    assert code == 0 and "official" not in d["rows"][0]
    assert not any("could not be read" in n for n in d["notes"])


def test_index_down_the_nvd_answer_stands(responses, capsys):
    f = FakeFetch(dict(responses), fail={IX.DEFAULT_INDEX + "meta.json": 500})
    code, text = run(f, "cve", "CVE-2021-44228", "--index", "--format", "json")
    d = json.loads(text)
    assert code == 0 and d["rows"][0]["id"] == "CVE-2021-44228" and "official" not in d["rows"][0]
    assert any("official index could not be read" in n for n in d["notes"])


def test_offline_without_cache_notes_it(ifetch, monkeypatch):
    run(ifetch, "cve", "CVE-2021-44228")  # NVD answer cached, index not
    code, text = run(ifetch, "cve", "CVE-2021-44228", "--index", "--offline", "--format", "json")
    d = json.loads(text)
    assert code == 0 and any("not in the cache" in n for n in d["notes"])


def test_local_directory_from_collect_js(fetch, monkeypatch):
    monkeypatch.setenv("VULNLOOKUP_INDEX", str(FIX))
    code, text = run(fetch, "cve", "CVE-2021-41773", "--index", "--format", "json")
    d = json.loads(text)
    assert code == 0 and d["rows"][0]["official"][0]["source"]
    assert not index_calls(fetch)


def test_local_index_cannot_be_walked_out_of(tmp_path):
    with pytest.raises(ValueError):
        IX.read_local(str(tmp_path), "../outside.json")


def test_index_location_refuses_other_schemes(monkeypatch):
    monkeypatch.setenv("VULNLOOKUP_INDEX", "http://example.org/data/")
    with pytest.raises(ValueError):
        IX.location()
    monkeypatch.setenv("VULNLOOKUP_INDEX", "https://example.org/data")
    assert IX.location() == "https://example.org/data/"


def test_analyst_table_md_and_csv_show_it(ifetch):
    code, text = run(ifetch, "cve", "CVE-2021-41773", "--index")
    assert "Official" in text.splitlines()[0] and "official index (prebuilt" in text and "fixed: bookworm 2.4.50-1" in text
    code, text = run(ifetch, "cve", "CVE-2021-41773", "--index", "--format", "csv")
    head, row = text.splitlines()[:2]
    assert head.endswith(",official") and "debian:apache2" in row
    code, text = run(ifetch, "cve", "CVE-2021-41773", "--format", "csv")
    assert not text.splitlines()[0].endswith(",official")


def test_recommend_names_the_issuers_fixes(ifetch):
    code, text = run(ifetch, "cve", "CVE-2021-41773", "--index", "--recommend", "--format", "json")
    steps = json.loads(text)["rows"][0]["recommend"]
    assert any(s.startswith("Debian") and "bookworm 2.4.50-1" in s for s in steps)


def test_index_command_status_and_ids(ifetch):
    code, text = run(ifetch, "index")
    assert code == 0 and text.startswith("SCAN 0.0 official index at " + IX.DEFAULT_INDEX) and "EUVD" in text
    code, text = run(ifetch, "index", "CVE-2021-44228", "--format", "json")
    d = json.loads(text)
    assert code == 0 and d["index"]["built"] and d["official"]["CVE-2021-44228"]
    assert not [u for u in ifetch.calls if urlsplit(u).hostname == "services.nvd.nist.gov"]  # the index only


def test_scan0_export_feeds_back_in(ifetch, tmp_path):
    """A SCAN 0.0 JSON export is a file of text with CVE ids in it: `cve --file` reads it as is."""
    export = {
        "tool": "SCAN 0.0",
        "query": "apache httpd 2.4.49",
        "link": "https://scan0.offensiveadhd.com/#q=x",
        "results": [{"id": "CVE-2021-41773", "verdict": "EXACT"}, {"id": "CVE-2021-44228", "verdict": "LOOKUP"}],
    }
    f = tmp_path / "scan0-export.json"
    f.write_text(json.dumps(export), "utf-8")
    code, text = run(ifetch, "cve", "--file", str(f), "--format", "json")
    assert code == 0 and [r["id"] for r in json.loads(text)["rows"]] == ["CVE-2021-41773", "CVE-2021-44228"]
