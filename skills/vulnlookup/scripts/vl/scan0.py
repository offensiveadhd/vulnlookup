"""Links that open a result in SCAN 0.0, the browser version (https://scan0.offensiveadhd.com).

SCAN 0.0 reads GET parameters: ``q`` (free text), or ``cve`` / ``cpe`` / ``product`` +
``version``, plus the view: ``kev``, ``sev`` (minimum CVSS), ``epss`` (minimum score) and
``filter`` (its free-text row filter). It runs the query in the browser, against the same NVD,
and moves the parameters into the URL hash. This module only builds the URL; nothing is
fetched or opened. The query string reaches the host that serves the page, as any URL does.

``VULNLOOKUP_SCAN0_URL`` points the links at another copy of SCAN 0.0 (it is static HTML).
"""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

DEFAULT_BASE = "https://scan0.offensiveadhd.com/"
CVES_PER_LINK = 5  # SCAN 0.0 looks up five CVE ids per search
SEVERITY_FLOOR = {"LOW": 0.1, "MEDIUM": 4.0, "HIGH": 7.0, "CRITICAL": 9.0}


def base_url() -> str:
    url = os.environ.get("VULNLOOKUP_SCAN0_URL", "").strip() or DEFAULT_BASE
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.netloc:
        raise ValueError(f"VULNLOOKUP_SCAN0_URL is not an http(s) URL: {url!r}")
    return url.split("?", 1)[0].split("#", 1)[0]


def view_params(a: Any) -> dict[str, str]:
    """The filters SCAN 0.0 can show, from the CLI's own. The rest (--years, --ransomware,
    --version-from, --limit, more than one --cwe) have no counterpart there and stay out."""
    p: dict[str, str] = {}
    floors = []
    if getattr(a, "min_cvss", None) is not None and a.min_cvss > 0:
        floors.append(float(a.min_cvss))
    if getattr(a, "severity", None):
        floors.append(SEVERITY_FLOOR[a.severity])
    if floors:
        p["sev"] = _num(min(max(floors), 10.0))
    if getattr(a, "min_epss", None) is not None and 0 < a.min_epss <= 1:
        p["epss"] = _num(a.min_epss)
    if getattr(a, "kev", False) or getattr(a, "ransomware", False):
        p["kev"] = "1"
    cwes = getattr(a, "cwe", None) or []
    if len(cwes) == 1:
        p["filter"] = cwes[0].upper()
    return p


def _num(v: float) -> str:
    return f"{v:.4f}".rstrip("0").rstrip(".")


def _url(query: dict[str, str], view: dict[str, str]) -> str:
    # spaces as %20, not +; the CPE colons and asterisks and the comma between ids stay readable
    return base_url() + "?" + urlencode({**query, **view}, safe=":*,", quote_via=quote)


def for_cves(ids: list[str], a: Any) -> list[str]:
    view = view_params(a)
    return [_url({"cve": ",".join(ids[i : i + CVES_PER_LINK])}, view) for i in range(0, len(ids), CVES_PER_LINK)]


def for_cpe(cpe: str, a: Any) -> list[str]:
    return [_url({"cpe": cpe}, view_params(a))]


def for_text(text: str, a: Any) -> list[str]:
    return [_url({"q": text}, view_params(a))]
