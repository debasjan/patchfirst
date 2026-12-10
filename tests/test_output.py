import csv
import io
import json
from datetime import UTC, date, datetime

import pytest

from patchfirst.feeds.epss import EpssScores
from patchfirst.feeds.kev import KevCatalog
from patchfirst.models import Enriched, Finding
from patchfirst.output import Summary, clean, ports_label, render_table, to_csv, to_json


def T(*ports):
    """Plain TCP ports as (port, protocol) pairs."""
    return tuple((p, "tcp") for p in ports)


def _item(title="t", host="h", cves=("CVE-2020-0001",), ports=((80, "tcp"),), port=80):
    finding = Finding(
        host=host,
        port=port,
        protocol="tcp",
        scanner_id="1",
        title=title,
        cves=list(cves),
        cvss=5.0,
        scanner_severity="medium",
        source="nessus",
    )
    return Enriched(
        finding=finding,
        cve=cves[0] if cves else None,
        epss=0.5,
        epss_percentile=0.9,
        in_kev=True,
        kev_date_added=date(2021, 1, 1),
        kev_known_ransomware=False,
        exposed=False,
        score=2050.0,
        tier=2,
        reason="because",
        ports=ports,
    )


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@"])
def test_csv_neutralises_formula_injection(prefix):
    text = to_csv([_item(title=f'{prefix}HYPERLINK("http://x","y")')])
    assert f"'{prefix}HYPERLINK" in text
    assert f",{prefix}HYPERLINK" not in text


def test_csv_does_not_touch_numbers_or_normal_text():
    text = to_csv([_item(title="Normal title")])
    assert "Normal title" in text
    assert "'Normal" not in text


def testclean_strips_control_characters():
    assert clean("a\x1b[31mb\x07c\nd") == "a [31mb c d"


def test_summary_line():
    assert Summary(3214, 3214, 17, 10).line() == "3,214 findings → 17 in KEV → top 10 shown"
    assert Summary(10, 8, 2, 8).line() == "10 findings → 8 unique → 2 in KEV → top 8 shown"


def test_data_line_with_unknown_dates():
    from patchfirst.output import data_line

    line = data_line(KevCatalog(entries={}), EpssScores(scores={}))
    assert line == (
        "Data: CISA KEV (unknown date), EPSS by FIRST.org (unknown date) "
        "– see https://www.first.org/epss"
    )


# --- ports ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ports", "label"),
    [
        ((), ""),
        (T(443), "443"),
        (T(80, 443), "80, 443"),
        (T(80, 443, 8080), "80, 443 (+1)"),
        (T(80, 443, 8080, 8443), "80, 443 (+2)"),
        (((80, "tcp"), (443, "tcp"), (53, "udp")), "80, 443 (+1)"),
        (((80, "tcp"), (53, "udp")), "80, 53/udp"),
        (((53, "udp"), (53, "tcp")), "53/udp, 53"),
        (((161, "udp"),), "161/udp"),
        (((22, ""),), "22"),  # unknown protocol stays bare
    ],
)
def test_ports_label(ports, label):
    assert ports_label(ports) == label


def _csv_rows(text):
    return list(csv.DictReader(io.StringIO(text)))


def test_csv_shows_shortened_ports():
    (row,) = _csv_rows(to_csv([_item(ports=T(80, 443, 8080, 8443))]))
    assert row["ports"] == "80, 443 (+2)"
    assert "port" not in row


def test_json_has_the_full_port_list():
    summary = Summary(1, 1, 1, 1)
    text = to_json(
        [_item(ports=T(80, 443, 8080, 8443))],
        summary,
        KevCatalog(entries={}),
        EpssScores(scores={}),
        now=datetime(2026, 1, 1, tzinfo=UTC),
    )
    assert json.loads(text)["results"][0]["ports"] == [
        {"port": 80, "protocol": "tcp"},
        {"port": 443, "protocol": "tcp"},
        {"port": 8080, "protocol": "tcp"},
        {"port": 8443, "protocol": "tcp"},
    ]


def test_host_level_finding_has_no_ports():
    (row,) = _csv_rows(to_csv([_item(ports=(), port=0)]))
    assert row["ports"] == ""


def test_hand_built_result_falls_back_to_the_finding_port():
    # ports not filled in (empty tuple) but the finding itself has port 80
    item = _item(ports=())
    assert _csv_rows(to_csv([item]))[0]["ports"] == "80"


def test_table_host_cell_shows_shortened_ports():
    table = render_table([_item(host="web01", ports=T(80, 443, 8080, 8443))])
    assert list(table.columns[4].cells)[0].plain == "web01:80, 443 (+2)"
    table = render_table([_item(host="web01", ports=(), port=0)])
    assert list(table.columns[4].cells)[0].plain == "web01"


# --- summary notes ----------------------------------------------------------------------------


def test_summary_notes_report_hidden_findings():
    summary = Summary(200, 150, 4, 10, hidden_info=142, hidden_below_min=7, min_severity="high")
    assert summary.notes() == [
        "142 informational findings hidden (use --include-info)",
        "7 findings below --min-severity high hidden (KEV and high-EPSS findings are never hidden)",
    ]


def test_summary_notes_singular_and_empty():
    assert Summary(5, 5, 0, 5, hidden_info=1).notes() == [
        "1 informational finding hidden (use --include-info)"
    ]
    assert Summary(5, 5, 0, 5).notes() == []


def test_udp_is_shown_in_table_and_csv_and_kept_apart_in_json():
    item = _item(host="dns01", ports=((53, "tcp"), (53, "udp"), (80, "tcp")))
    (row,) = _csv_rows(to_csv([item]))
    assert row["ports"] == "53, 53/udp (+1)"
    item = _item(host="dns01", ports=((80, "tcp"), (53, "udp"), (53, "tcp")))
    (row,) = _csv_rows(to_csv([item]))
    assert row["ports"] == "80, 53/udp (+1)"
    assert "protocol" not in row  # carried by the ports now
    document = to_json(
        [item],
        Summary(1, 1, 1, 1),
        KevCatalog(entries={}),
        EpssScores(scores={}),
        now=datetime(2026, 1, 1, tzinfo=UTC),
    )
    ports = json.loads(document)["results"][0]["ports"]
    assert {"port": 53, "protocol": "udp"} in ports
    assert {"port": 53, "protocol": "tcp"} in ports


def test_attribution_line_and_sources_use_the_feed_dates():
    from patchfirst.output import attribution_line, data_line, feed_date, sources

    kev = KevCatalog(entries={}, date_released=datetime(2026, 12, 10, 14, 30, tzinfo=UTC))
    epss = EpssScores(scores={}, score_date=datetime(2026, 12, 9, tzinfo=UTC))
    assert data_line(kev, epss) == attribution_line("2026-12-10", "2026-12-09")
    assert feed_date(None) == "unknown date"
    kev_source, epss_source = sources(kev, epss)
    assert (kev_source["name"], kev_source["date"]) == ("CISA KEV", "2026-12-10")
    assert (epss_source["name"], epss_source["date"]) == ("EPSS (FIRST.org)", "2026-12-09")
    assert kev_source["url"].startswith("https://www.cisa.gov/")
    assert epss_source["url"] == "https://www.first.org/epss"
    assert kev_source["feed_url"].endswith(".json") and epss_source["feed_url"].endswith(".gz")
    assert sources(KevCatalog(entries={}), EpssScores(scores={}))[0]["date"] is None
