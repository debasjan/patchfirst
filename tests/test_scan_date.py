"""Where each scanner keeps the scan date, and what happens when it is missing or garbled."""

from datetime import date

import pytest

from patchfirst.parsers import parse_scan_report
from patchfirst.parsers.common import parse_ctime_date, parse_scan_date

NESSUS_HEAD = "<NessusClientData_v2><Report name='t'>"
NESSUS_TAIL = "</Report></NessusClientData_v2>"


def _nessus_host(name: str, host_end: str | None) -> str:
    tag = f'<tag name="HOST_END">{host_end}</tag>' if host_end is not None else ""
    return (
        f'<ReportHost name="{name}"><HostProperties>{tag}</HostProperties>'
        '<ReportItem port="22" protocol="tcp" severity="1" pluginID="1" pluginName="x"/>'
        "</ReportHost>"
    )


def _nessus(tmp_path, *hosts: str):
    path = tmp_path / "scan.nessus"
    path.write_text(NESSUS_HEAD + "".join(hosts) + NESSUS_TAIL, encoding="utf-8")
    return parse_scan_report(path)


def _openvas(tmp_path, report_body: str):
    path = tmp_path / "report.xml"
    path.write_text(
        f"<get_reports_response><report><report>{report_body}"
        '<results><result id="1"><host>192.0.2.1</host><port>22/tcp</port>'
        '<nvt oid="1.2.3"><name>x</name></nvt><severity>5.0</severity></result></results>'
        "</report></report></get_reports_response>",
        encoding="utf-8",
    )
    return parse_scan_report(path)


# --- Nessus ----------------------------------------------------------------------------------


def test_nessus_uses_the_oldest_host_end(tmp_path):
    report = _nessus(
        tmp_path,
        _nessus_host("a", "Wed Mar 23 15:07:52 2022"),
        _nessus_host("b", "Mon Mar 21 09:00:00 2022"),
        _nessus_host("c", "Thu Mar 24 01:00:00 2022"),
    )
    assert report.scan_date == date(2022, 3, 21)
    assert len(report.findings) == 3


def test_nessus_host_without_host_end_is_ignored_for_the_date(tmp_path):
    report = _nessus(
        tmp_path, _nessus_host("a", None), _nessus_host("b", "Wed Mar 23 15:07:52 2022")
    )
    assert report.scan_date == date(2022, 3, 23)


def test_nessus_without_any_host_end_is_unknown_not_a_crash(tmp_path):
    report = _nessus(tmp_path, _nessus_host("a", None))
    assert report.scan_date is None
    assert len(report.findings) == 1


@pytest.mark.parametrize("garbage", ["", "yesterday", "2022-03-23", "Wed Mar 99 15:07:52 2022"])
def test_nessus_garbled_host_end_is_unknown(tmp_path, garbage):
    assert _nessus(tmp_path, _nessus_host("a", garbage)).scan_date is None


def test_nessus_space_padded_day(tmp_path):
    # strftime("%d") is zero-padded but ctime() pads with a space: both occur in the wild.
    assert _nessus(tmp_path, _nessus_host("a", "Tue Mar  1 08:00:00 2022")).scan_date == date(
        2022, 3, 1
    )


# --- OpenVAS ---------------------------------------------------------------------------------


def test_openvas_prefers_scan_end(tmp_path):
    report = _openvas(
        tmp_path,
        "<timestamp>2026-12-12T11:12:15Z</timestamp>"
        "<scan_start>2026-12-11T23:00:00Z</scan_start>"
        "<scan_end>2026-12-12T12:02:51Z</scan_end>",
    )
    assert report.scan_date == date(2026, 12, 12)


def test_openvas_scan_end_wins_over_an_older_timestamp(tmp_path):
    report = _openvas(
        tmp_path,
        "<timestamp>2026-12-01T00:00:00Z</timestamp><scan_end>2026-12-12T12:00:00Z</scan_end>",
    )
    assert report.scan_date == date(2026, 12, 12)


@pytest.mark.parametrize("empty_scan_end", ["", "<scan_end></scan_end>", "<scan_end>x</scan_end>"])
def test_openvas_falls_back_to_timestamp(tmp_path, empty_scan_end):
    report = _openvas(tmp_path, f"<timestamp>2026-12-12T11:12:15Z</timestamp>{empty_scan_end}")
    assert report.scan_date == date(2026, 12, 12)


def test_openvas_without_any_date_is_unknown(tmp_path):
    report = _openvas(tmp_path, "")
    assert report.scan_date is None
    assert len(report.findings) == 1


def test_openvas_accepts_the_old_ctime_style_date(tmp_path):
    assert _openvas(tmp_path, "<scan_end>Fri Jun 14 12:34:56 2019</scan_end>").scan_date == date(
        2019, 6, 14
    )


def test_openvas_report_date_is_not_converted_to_another_zone(tmp_path):
    # 23:30 at UTC-5 is already the next day in UTC; the date is kept as the scanner wrote it.
    report = _openvas(tmp_path, "<scan_end>2026-12-12T23:30:00-05:00</scan_end>")
    assert report.scan_date == date(2026, 12, 12)


# --- helpers ---------------------------------------------------------------------------------


def test_ctime_parsing_does_not_depend_on_the_locale():
    assert parse_ctime_date("Sun Dec 13 00:00:00 2026") == date(2026, 12, 13)
    assert parse_ctime_date("Sun Xyz 13 00:00:00 2026") is None
    assert parse_ctime_date(None) is None


def test_parse_scan_date_formats():
    assert parse_scan_date("2026-12-12T11:12:42Z") == date(2026, 12, 12)
    assert parse_scan_date("2026-12-12") == date(2026, 12, 12)
    assert parse_scan_date("  ") is None
    assert parse_scan_date(None) is None
    assert parse_scan_date("not a date") is None
