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


# --- narrow terminals: two lines per finding ---------------------------------------------------


def _render(renderable, width):
    from rich.console import Console

    console = Console(width=width, force_terminal=False, color_system=None, record=True)
    console.print(renderable)
    return console.export_text().splitlines()


def _narrow_item(
    host="192.0.2.10", title="Remote code execution in the thing", reason="Because.", **kw
):
    from patchfirst.models import Enriched, Finding

    finding = Finding(
        host=host,
        port=443,
        protocol="tcp",
        scanner_id="1",
        title=title,
        cves=["CVE-2020-0001"],
        cvss=9.8,
        scanner_severity="high",
        source="nessus",
    )
    return Enriched(
        finding=finding,
        cve="CVE-2020-0001",
        epss=0.5,
        epss_percentile=0.9,
        in_kev=True,
        kev_date_added=None,
        kev_known_ransomware=False,
        exposed=False,
        score=1.0,
        tier=2,
        reason=reason,
        occurrences=1,
        ports=((443, "tcp"),),
        **kw,
    )


@pytest.mark.parametrize(
    ("width", "narrow"),
    [(40, True), (80, True), (98, True), (99, True), (100, False), (101, False), (160, False)],
)
def test_render_results_picks_the_layout_by_width(width, narrow):
    # The edge matters: on Windows a redirected stream reports COLUMNS - 1, so COLUMNS=100 arrives
    # here as 99 (narrow) and COLUMNS=101 as 100 (the table).
    from patchfirst.output import NARROW_BELOW, NarrowList, render_results

    assert NARROW_BELOW == 100
    layout = render_results([_narrow_item()], width)
    assert isinstance(layout, NarrowList) is narrow


def test_narrow_list_has_the_facts_on_line_one_and_the_why_indented_below():
    from patchfirst.output import NarrowList

    lines = _render(NarrowList([_narrow_item(reason="In CISA KEV since 2021-12-10.")]), 80)
    first = next(line for line in lines if line.lstrip().startswith("1"))
    for part in ("2", "CVE-2020-0001", "192.0.2.10:443", "9.8", "50%", "yes", "Remote code"):
        assert part in first
    why = lines[lines.index(first) + 1]
    assert why.startswith("     In CISA KEV since 2021-12-10.")


def test_narrow_list_never_exceeds_the_width_and_cuts_long_titles_with_an_ellipsis():
    from patchfirst.output import NarrowList

    item = _narrow_item(title="A very long title " * 10, reason="word " * 40)
    lines = _render(NarrowList([item]), 80)
    assert max(len(line) for line in lines) <= 80
    assert any(line.endswith("…") for line in lines)
    assert sum(1 for line in lines if line.startswith("     word")) >= 2  # Why wraps, indented
    # Even on a very narrow terminal nothing is wider than the terminal.
    assert max(len(line) for line in _render(NarrowList([item]), 60)) <= 60


def test_narrow_list_keeps_the_address_whole_and_moves_the_title_down_when_squeezed():
    from patchfirst.output import NarrowList

    host = "a-very-long-host-name.internal.example.org"
    lines = _render(NarrowList([_narrow_item(host=host, title="Squeezed title text")]), 70)
    assert any(f"{host}:443" in line for line in lines)  # never split
    first = next(line for line in lines if line.lstrip().startswith("1"))
    assert "Squeezed" not in first
    assert any(line.strip() == "Squeezed title text" for line in lines)


def test_narrow_list_does_not_interpret_markup_or_control_characters():
    from patchfirst.output import NarrowList

    item = _narrow_item(title="[bold red]X[/bold red]\x1b[31m", reason="[link=http://x]y[/link]")
    text = "\n".join(_render(NarrowList([item]), 80))
    assert "[bold red]X[/bold red]" in text
    assert "[link=http://x]y[/link]" in text
    assert "\x1b" not in text


def test_summary_notes_report_hidden_findings():
    summary = Summary(200, 150, 4, 10, hidden_info=142, hidden_below_min=7, min_severity="high")
    assert summary.notes() == [
        "142 informational findings hidden (use --include-info)",
        "7 findings below --min-severity high hidden. Tier 1-3 findings are never hidden.",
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
