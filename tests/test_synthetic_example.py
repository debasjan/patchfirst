"""The synthetic scan behind the README example: it must stay synthetic and keep its ranking."""

import re
from datetime import date
from pathlib import Path

from patchfirst.feeds.epss import EpssScore, EpssScores
from patchfirst.feeds.kev import KevCatalog, KevEntry
from patchfirst.parsers import parse_scan_report
from patchfirst.scoring import rank_findings

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_ms2_like.nessus"

# EPSS values as the public feed gave them on 2026-12-13, pinned here so the test needs no network.
EPSS = {
    "CVE-2012-1823": 0.99998,
    "CVE-2020-1938": 0.98636,
    "CVE-2011-2523": 0.97675,
    "CVE-2011-3192": 0.91842,
    "CVE-2014-3566": 0.99999,
    "CVE-2015-4000": 0.99722,
    "CVE-2015-0204": 0.94176,
    "CVE-2004-2687": 0.88195,
    "CVE-2010-2075": 0.83534,
    "CVE-2007-2447": 0.50829,
}
KEV = ("CVE-2012-1823", "CVE-2020-1938")


def _ranked():
    report = parse_scan_report(FIXTURE)
    kev = KevCatalog(entries={c: KevEntry(c, date(2022, 3, 1), False) for c in KEV})
    epss = EpssScores(scores={c: EpssScore(v, 0.9) for c, v in EPSS.items()})
    return report, rank_findings(report.findings, kev, epss, exposed_hosts=["192.0.2.50"])


def test_fixture_is_synthetic_and_dated_in_the_fixed_past():
    text = FIXTURE.read_text(encoding="utf-8")
    assert "SYNTHETIC SAMPLE, NOT A REAL SCAN" in text
    hosts = set(re.findall(r'<ReportHost name="([^"]+)"', text))
    assert hosts == {"192.0.2.50", "192.0.2.60"}  # RFC 5737 documentation addresses only
    report, _ = _ranked()
    assert report.scan_date == date(2026, 12, 7)


def test_fixture_has_the_three_tls_style_entries():
    report, _ = _ranked()
    cves = {cve for f in report.findings for cve in f.cves}
    assert {"CVE-2014-3566", "CVE-2015-4000", "CVE-2015-0204"} <= cves


def test_readme_example_order_the_backdoor_stays_above_the_tls_findings():
    _, ranked = _ranked()
    assert [(r.tier, r.cve, r.finding.host) for r in ranked[:9]] == [
        (1, "CVE-2012-1823", "192.0.2.50"),
        (1, "CVE-2020-1938", "192.0.2.50"),
        (2, "CVE-2012-1823", "192.0.2.60"),
        (3, "CVE-2011-2523", "192.0.2.50"),  # CVSS 9.8, EPSS 97.7%
        (3, "CVE-2011-3192", "192.0.2.50"),  # same EPSS bucket, lower CVSS
        (3, "CVE-2014-3566", "192.0.2.50"),  # EPSS 100% but CVSS 5.9
        (3, "CVE-2015-4000", "192.0.2.50"),
        (3, "CVE-2015-0204", "192.0.2.50"),
        (3, "CVE-2004-2687", "192.0.2.50"),  # bucket 8: after every bucket-9 finding
    ]
