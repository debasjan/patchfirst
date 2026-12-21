import csv
import gzip
import io
import json
import os
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from patchfirst import __version__, cli
from patchfirst.cli import app
from patchfirst.feeds import cache
from patchfirst.feeds.epss import EPSS_URL
from patchfirst.feeds.kev import KEV_URL
from patchfirst.models import FeedError

FIXTURES = Path(__file__).parent / "fixtures"
NESSUS = str(FIXTURES / "sample.nessus")
OPENVAS = str(FIXTURES / "sample_openvas.xml")
WIDE = {"COLUMNS": "220"}
DATA_LINE = (
    "Data: CISA KEV (2026-12-01), EPSS by FIRST.org (2026-12-09) – see https://www.first.org/epss"
)

runner = CliRunner()
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def fixed_now(monkeypatch):
    """Pin "today" so freshness output does not depend on when the tests run."""
    monkeypatch.setattr(cli, "_now", lambda: NOW)


@pytest.fixture
def cache_dir(tmp_path, monkeypatch):
    """An isolated cache directory, pre-filled with fresh fixture feeds."""
    directory = tmp_path / "cache"
    directory.mkdir()
    shutil.copy(FIXTURES / "kev_sample.json", directory / "kev.json")
    (directory / "epss.csv.gz").write_bytes(
        gzip.compress((FIXTURES / "epss_sample.csv").read_bytes())
    )
    for name in ("kev.json", "epss.csv.gz"):
        _age(directory / name, hours=2)  # downloaded two hours before NOW
    monkeypatch.setattr(cache, "default_cache_dir", lambda: directory)
    return directory


@pytest.fixture
def empty_cache_dir(tmp_path, monkeypatch):
    directory = tmp_path / "empty-cache"
    monkeypatch.setattr(cache, "default_cache_dir", lambda: directory)
    return directory


def _age(path: Path, hours: float) -> None:
    """Make a cache file look downloaded `hours` before NOW (the pinned clock, not the real one)."""
    stamp = (NOW - timedelta(hours=hours)).timestamp()
    os.utime(path, (stamp, stamp))


def _csv_rows(stdout: str) -> list[dict]:
    return list(csv.DictReader(io.StringIO(stdout)))


# --- basics ----------------------------------------------------------------------------------


def test_help_lists_commands():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("analyze", "update", "info"):
        assert command in result.output


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


# --- analyze: formats --------------------------------------------------------------------------


def test_analyze_csv(cache_dir, tmp_path):
    exposed = tmp_path / "hosts.txt"
    exposed.write_text("# internet-facing\n192.0.2.10  # app01\n\n", encoding="utf-8")
    result = runner.invoke(app, ["analyze", NESSUS, "--format", "csv", "--exposed", str(exposed)])
    assert result.exit_code == 0, result.output
    rows = _csv_rows(result.stdout)
    assert len(rows) == 8  # 13 scanner items: EternalBlue and BlueKeep deduplicated, 3 info hidden
    first = rows[0]
    assert (first["rank"], first["tier"], first["cve"]) == ("1", "1", "CVE-2021-44228")
    assert first["exposed"] == "true"
    assert first["in_kev"] == "true"
    assert first["kev_date_added"] == "2021-12-10"
    assert first["host"] == "192.0.2.10"
    assert first["ports"] == "8080"
    assert [r["tier"] for r in rows] == ["1", "2", "2", "2", "3", "3", "4", "4"]
    assert next(r for r in rows if r["cve"] == "CVE-2017-0144")["occurrences"] == "2"


def test_analyze_json(cache_dir):
    result = runner.invoke(app, ["analyze", NESSUS, "--format", "json", "--top", "3"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert len(data["results"]) == 3
    sources = data["summary"].pop("sources")
    freshness = data["summary"].pop("freshness")
    assert data["summary"] == {
        "raw_findings": 13,
        "unique_findings": 11,
        "in_kev": 4,
        "shown": 3,
        "hidden_info": 3,
        "hidden_below_min_severity": 0,
        "warnings": [],
    }
    # sample.nessus carries no HOST_END, so the scan date is unknown; "now" is NOW (2026-12-10).
    assert freshness["scan_date"] is None
    assert (freshness["epss_date"], freshness["kev_date"]) == ("2026-12-09", "2026-12-01")
    # Both feeds were downloaded today, so the old KEV catalog date is not a reason to warn.
    assert (freshness["epss_fetched"], freshness["kev_fetched"]) == ("2026-12-10", "2026-12-10")
    assert freshness["warnings"] == []
    assert sources == [
        {
            "name": "CISA KEV",
            "date": "2026-12-01",
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "feed_url": KEV_URL,
        },
        {
            "name": "EPSS (FIRST.org)",
            "date": "2026-12-09",
            "url": "https://www.first.org/epss",
            "feed_url": EPSS_URL,
        },
    ]
    assert data["feeds"]["kev"]["catalog_version"] == "2026.12.01"
    assert data["feeds"]["epss"]["model_version"] == "v2026.06.15"
    top = data["results"][0]
    assert top["cve"] == "CVE-2021-44228"
    assert top["all_cves"] == ["CVE-2021-44228"]
    assert top["ports"] == [{"port": 8080, "protocol": "tcp"}]
    assert top["tier"] == 2  # no --exposed file given, so not tier 1
    assert top["epss"] == pytest.approx(0.94444)


def test_analyze_table_has_summary_freshness_and_reason(cache_dir):
    result = runner.invoke(app, ["analyze", NESSUS], env=WIDE)
    assert result.exit_code == 0, result.output
    assert "13 findings → 11 unique → 4 in KEV → top 8 shown" in result.stdout
    assert "3 informational findings hidden (use --include-info)" in result.stdout
    assert DATA_LINE in result.stdout
    assert result.stdout.rstrip("\n").splitlines()[-1] == DATA_LINE  # under the table
    assert "CVE-2021-44228" in result.stdout
    assert "In CISA KEV since 2021-12-10" in result.stdout
    assert "192.0.2.10:8080" in result.stdout


# --- analyze: freshness and no-CVE warning -----------------------------------------------------

NO_CVE = (
    "No CVE references found in this report. EPSS/KEV prioritization is not possible; "
    "results are ordered by scanner severity only."
)


def _nessus_scan(tmp_path, host_end: str | None, cves: tuple[str, ...] = ("CVE-2021-44228",)):
    """A two-finding .nessus file (critical, then low) with an optional HOST_END and CVEs."""
    tag = f'<tag name="HOST_END">{host_end}</tag>' if host_end else ""
    cve_xml = "".join(f"<cve>{c}</cve>" for c in cves)
    path = tmp_path / "scan.nessus"
    path.write_text(
        '<NessusClientData_v2><Report name="t"><ReportHost name="192.0.2.50">'
        f"<HostProperties>{tag}</HostProperties>"
        '<ReportItem port="22" protocol="tcp" severity="1" pluginID="2" pluginName="Low thing"/>'
        '<ReportItem port="80" protocol="tcp" severity="4" pluginID="1" pluginName="Big thing">'
        f"{cve_xml}</ReportItem></ReportHost></Report></NessusClientData_v2>",
        encoding="utf-8",
    )
    return str(path)


def test_table_shows_scan_epss_and_kev_age_under_the_table(cache_dir, tmp_path):
    scan = _nessus_scan(tmp_path, "Fri Dec  4 10:00:00 2026")  # 6 days before NOW
    result = runner.invoke(app, ["analyze", scan], env=WIDE)
    assert result.exit_code == 0, result.output
    lines = result.stdout.rstrip("\n").splitlines()
    assert lines[-1] == DATA_LINE
    # The feeds' own dates are shown for information; they do not decide the warnings.
    assert lines[-4:-1] == [
        "Scan: 2026-12-04 (6 days ago)",
        "EPSS: fetched 2026-12-10 (today), scores for 2026-12-09",
        "KEV:  fetched 2026-12-10 (today), catalog released 2026-12-01",
    ]
    assert not any("data was fetched" in line for line in lines)


def test_old_scan_is_flagged_for_rescan_also_when_offline(cache_dir, tmp_path):
    scan = _nessus_scan(tmp_path, "Sat Oct 31 10:00:00 2026")  # 40 days before NOW
    result = runner.invoke(app, ["analyze", scan, "--offline"], env=WIDE)
    assert result.exit_code == 0, result.output
    assert "Scan is 40 days old (2026-10-31): rescan recommended." in result.stdout
    assert "data was fetched" not in result.stdout  # the cache itself is fresh


def test_unknown_scan_date_is_shown_and_does_not_fail(cache_dir, tmp_path):
    result = runner.invoke(app, ["analyze", _nessus_scan(tmp_path, None)], env=WIDE)
    assert result.exit_code == 0, result.output
    assert "Scan: unknown" in result.stdout


def test_json_freshness_block(cache_dir, tmp_path):
    scan = _nessus_scan(tmp_path, "Sat Oct 31 10:00:00 2026")
    result = runner.invoke(app, ["analyze", scan, "--format", "json"])
    assert result.exit_code == 0, result.output
    freshness = json.loads(result.stdout)["summary"]["freshness"]
    assert freshness["scan_date"] == "2026-10-31"
    assert (freshness["epss_date"], freshness["kev_date"]) == ("2026-12-09", "2026-12-01")
    assert freshness["warnings"][0].startswith("Scan is 40 days old")
    assert "rescan recommended" in freshness["warnings"][0]
    assert len(freshness["warnings"]) == 1  # the feeds are fresh: only the scan is flagged
    assert "Warning: Scan is 40 days old" in " ".join(result.stderr.split())  # stdout stays JSON


# --- analyze: feed age counts from the download, not from the feed's own date -------------------


def _monday(monkeypatch):
    monday = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
    monkeypatch.setattr(cli, "_now", lambda: monday)


def test_fresh_update_on_a_monday_does_not_warn_about_the_friday_catalog(
    empty_cache_dir, monkeypatch
):
    # The fixture catalog is dated 2026-12-01: far older than 2 days, but it was just downloaded.
    _monday(monkeypatch)
    _fake_download(monkeypatch)
    result = runner.invoke(app, ["analyze", NESSUS], env=WIDE)
    assert result.exit_code == 0, result.output
    lines = result.stdout.rstrip("\n").splitlines()
    assert "KEV:  fetched 2026-12-14 (today), catalog released 2026-12-01" in lines
    assert "EPSS: fetched 2026-12-14 (today), scores for 2026-12-09" in lines
    assert "data was fetched" not in result.stdout


def test_old_cache_warns_by_download_date(cache_dir):
    _age(cache_dir / "kev.json", hours=24 * 5)  # downloaded 2026-12-05
    result = runner.invoke(app, ["analyze", NESSUS, "--offline"], env=WIDE)
    assert result.exit_code == 0, result.output
    lines = result.stdout.rstrip("\n").splitlines()
    assert "KEV:  fetched 2026-12-05 (5 days ago), catalog released 2026-12-01" in lines
    assert any(line.startswith("KEV data was fetched 5 days ago (2026-12-05)") for line in lines)
    assert "EPSS data" not in result.stdout  # the other feed is fresh


def test_two_day_old_cache_is_still_fine_and_three_days_is_not(cache_dir):
    _age(cache_dir / "kev.json", hours=24 * 2)
    assert "data was fetched" not in runner.invoke(app, ["analyze", NESSUS, "--offline"]).stdout
    _age(cache_dir / "kev.json", hours=24 * 3)
    assert (
        "KEV data was fetched 3 days ago"
        in runner.invoke(app, ["analyze", NESSUS, "--offline"], env=WIDE).stdout
    )


def test_old_cache_json_has_the_download_dates_and_keeps_the_old_keys(cache_dir):
    _age(cache_dir / "epss.csv.gz", hours=24 * 4)
    result = runner.invoke(app, ["analyze", NESSUS, "--offline", "--format", "json"])
    assert result.exit_code == 0, result.output
    freshness = json.loads(result.stdout)["summary"]["freshness"]
    assert set(freshness) == {
        "scan_date",
        "epss_date",
        "kev_date",
        "epss_fetched",
        "kev_fetched",
        "warnings",
    }
    assert (freshness["epss_fetched"], freshness["kev_fetched"]) == ("2026-12-06", "2026-12-10")
    assert (freshness["epss_date"], freshness["kev_date"]) == ("2026-12-09", "2026-12-01")
    assert freshness["warnings"] == [
        "EPSS data was fetched 4 days ago (2026-12-06); run `patchfirst update` to refresh it."
    ]


def test_csv_has_no_freshness_columns_and_stays_clean(cache_dir, tmp_path):
    scan = _nessus_scan(tmp_path, "Sat Oct 31 10:00:00 2026")
    result = runner.invoke(app, ["analyze", scan, "--format", "csv"])
    assert result.exit_code == 0, result.output
    assert "freshness" not in result.stdout.splitlines()[0]
    assert "rescan recommended" not in result.stdout
    assert "rescan recommended" in " ".join(result.stderr.split())


def test_report_without_any_cve_gets_a_warning_but_the_same_ranking(cache_dir, tmp_path):
    scan = _nessus_scan(tmp_path, "Sat Dec  5 10:00:00 2026", cves=())
    table = runner.invoke(app, ["analyze", scan], env=WIDE)
    assert table.exit_code == 0, table.output
    lines = table.stdout.rstrip("\n").splitlines()
    warning_at = lines.index(NO_CVE)
    assert "Low thing" in "\n".join(lines[:warning_at])  # under the table, not above it
    assert lines[warning_at + 1].startswith("Scan:")  # and before the freshness lines

    rows = _csv_rows(runner.invoke(app, ["analyze", scan, "--format", "csv"]).stdout)
    assert [r["scanner_severity"] for r in rows] == ["critical", "low"]
    assert {r["cve"] for r in rows} == {""}
    # Tiers as before: a no-CVE finding the scanner rates critical is tier 3, the rest tier 4.
    assert [r["tier"] for r in rows] == ["3", "4"]

    data = json.loads(runner.invoke(app, ["analyze", scan, "--format", "json"]).stdout)
    assert data["summary"]["warnings"] == [NO_CVE]
    assert NO_CVE not in data["summary"]["freshness"]["warnings"]  # that list is about dates


def test_no_cve_warning_goes_to_stderr_for_csv_and_json(cache_dir, tmp_path):
    scan = _nessus_scan(tmp_path, None, cves=())
    for fmt in ("csv", "json"):
        result = runner.invoke(app, ["analyze", scan, "--format", fmt])
        assert f"Warning: {NO_CVE}" in " ".join(result.stderr.split())  # stderr wraps lines
        if fmt == "csv":
            assert NO_CVE not in result.stdout  # JSON carries it in summary.warnings instead


def test_report_with_a_cve_has_no_such_warning(cache_dir, tmp_path):
    scan = _nessus_scan(tmp_path, None)
    result = runner.invoke(app, ["analyze", scan], env=WIDE)
    assert NO_CVE not in result.stdout
    assert NO_CVE not in runner.invoke(app, ["analyze", scan, "--format", "json"]).stderr


def test_analyze_openvas_file(cache_dir):
    result = runner.invoke(app, ["analyze", OPENVAS, "--format", "csv"])
    assert result.exit_code == 0, result.output
    rows = _csv_rows(result.stdout)
    assert {r["source"] for r in rows} == {"openvas"}
    assert rows[0]["cve"] in {"CVE-2021-44228", "CVE-2019-0708", "CVE-2017-0144"}


def test_top_limits_rows(cache_dir):
    result = runner.invoke(app, ["analyze", NESSUS, "--format", "csv", "-n", "2"])
    assert len(_csv_rows(result.stdout)) == 2


def test_output_file_keeps_stdout_clean(cache_dir, tmp_path):
    target = tmp_path / "result.csv"
    result = runner.invoke(app, ["analyze", NESSUS, "-f", "csv", "-o", str(target)])
    assert result.exit_code == 0, result.output
    assert result.stdout == ""
    assert len(_csv_rows(target.read_text(encoding="utf-8"))) == 8


def test_table_output_file_is_plain_text(cache_dir, tmp_path):
    target = tmp_path / "result.txt"
    result = runner.invoke(app, ["analyze", NESSUS, "-o", str(target)])
    assert result.exit_code == 0, result.output
    text = target.read_text(encoding="utf-8")
    assert "CVE-2021-44228" in text
    assert "\x1b[" not in text


def test_output_must_not_overwrite_scan_file(cache_dir, tmp_path):
    scan = tmp_path / "scan.nessus"
    shutil.copy(NESSUS, scan)
    result = runner.invoke(app, ["analyze", str(scan), "-f", "csv", "-o", str(scan)])
    assert result.exit_code == 1
    assert "must not be the scan file" in result.output
    assert scan.read_bytes() == Path(NESSUS).read_bytes()


# --- analyze: feeds, warnings, errors ----------------------------------------


def test_offline_without_cache_points_to_update(empty_cache_dir):
    result = runner.invoke(app, ["analyze", NESSUS, "--offline", "-f", "csv"])
    assert result.exit_code == 1
    assert "patchfirst update" in result.output
    assert result.stdout == ""


def test_offline_with_stale_cache_warns_but_works(cache_dir):
    _age(cache_dir / "kev.json", hours=60)
    result = runner.invoke(app, ["analyze", NESSUS, "--offline", "-f", "csv"])
    assert result.exit_code == 0, result.output
    assert "KEV cache is 60h old" in result.stderr
    assert len(_csv_rows(result.stdout)) == 8  # stdout stays pure CSV


def test_unmatched_exposed_entries_are_reported(cache_dir, tmp_path):
    exposed = tmp_path / "hosts.txt"
    exposed.write_text("192.0.2.10\nweb.example.org\n", encoding="utf-8")
    result = runner.invoke(app, ["analyze", NESSUS, "-f", "csv", "--exposed", str(exposed)])
    assert result.exit_code == 0
    assert "1 entry in the exposed file did not match" in result.stderr
    assert "web.example.org" in result.stderr


def test_unreadable_scan_file_gives_clean_error(cache_dir, tmp_path):
    bad = tmp_path / "bad.nessus"
    bad.write_text("this is not xml", encoding="utf-8")
    result = runner.invoke(app, ["analyze", str(bad)])
    assert result.exit_code == 1
    assert "Malformed XML" in result.output
    assert "Traceback" not in result.output


def test_xxe_file_is_refused_cleanly(cache_dir, tmp_path):
    bad = tmp_path / "evil.nessus"
    bad.write_text(
        '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
        "<NessusClientData_v2>&e;</NessusClientData_v2>",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["analyze", str(bad)])
    assert result.exit_code == 1
    assert "unsafe XML" in result.output


def test_scan_without_findings_is_not_an_error(cache_dir, tmp_path):
    empty = tmp_path / "empty.nessus"
    empty.write_text("<NessusClientData_v2><Report/></NessusClientData_v2>", encoding="utf-8")
    result = runner.invoke(app, ["analyze", str(empty)])
    assert result.exit_code == 0
    assert "No findings" in result.output


def test_missing_scan_file_is_a_usage_error(cache_dir):
    result = runner.invoke(app, ["analyze", "no-such-file.nessus"])
    assert result.exit_code == 2


def test_scanner_text_is_not_interpreted_as_markup(cache_dir, tmp_path):
    scan = tmp_path / "evil.nessus"
    scan.write_text(
        "<NessusClientData_v2><Report><ReportHost name='h'>"
        "<ReportItem pluginID='1' port='1' protocol='tcp' severity='1' "
        "pluginName='[bold red]X[/bold red]'/>"
        "</ReportHost></Report></NessusClientData_v2>",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["analyze", str(scan)], env=WIDE)
    assert result.exit_code == 0, result.output
    assert "[bold red]X[/bold red]" in result.stdout  # shown literally, not interpreted


# --- update / info ----------------------------------------------------------


def _fake_download(monkeypatch, *, fail=()):
    kev = (FIXTURES / "kev_sample.json").read_bytes()
    epss = gzip.compress((FIXTURES / "epss_sample.csv").read_bytes())

    def download(url, *, client=None):
        if any(token in url for token in fail):
            raise FeedError(f"Download failed for {url}: HTTP 503")
        return kev if "cisa.gov" in url else epss

    monkeypatch.setattr(cache, "download", download)


def test_update_downloads_both_feeds(empty_cache_dir, monkeypatch):
    _fake_download(monkeypatch)
    result = runner.invoke(app, ["update"])
    assert result.exit_code == 0, result.output
    assert "KEV: updated" in result.output
    assert "4 entries" in result.output
    assert "EPSS: updated" in result.output
    assert (empty_cache_dir / "kev.json").exists()
    assert (empty_cache_dir / "epss.csv.gz").exists()


NOTICE = "Downloading EPSS and KEV feeds (~5 MB)..."


def test_first_run_announces_the_download_once_on_stderr(empty_cache_dir, monkeypatch):
    _fake_download(monkeypatch)
    result = runner.invoke(app, ["analyze", NESSUS, "-f", "json"])
    assert result.exit_code == 0, result.output
    assert result.stderr.count(NOTICE) == 1  # once, although two feeds are fetched
    assert NOTICE not in result.stdout
    assert json.loads(result.stdout)["results"]  # stdout is still clean JSON


def test_download_notice_does_not_touch_csv_on_stdout(empty_cache_dir, monkeypatch):
    _fake_download(monkeypatch)
    result = runner.invoke(app, ["analyze", NESSUS, "-f", "csv"])
    assert NOTICE in result.stderr
    assert result.stdout.startswith("rank,")


def test_no_download_notice_when_the_cache_is_fresh_or_offline(cache_dir):
    fresh = runner.invoke(app, ["analyze", NESSUS, "-f", "csv"])
    offline = runner.invoke(app, ["analyze", NESSUS, "-f", "csv", "--offline"])
    assert NOTICE not in fresh.stderr
    assert NOTICE not in offline.stderr


def test_update_announces_the_download_on_stderr(empty_cache_dir, monkeypatch):
    _fake_download(monkeypatch)
    result = runner.invoke(app, ["update"])
    assert result.stderr.count(NOTICE) == 1
    assert NOTICE not in result.stdout


def test_update_failure_exits_nonzero_even_with_old_cache(cache_dir, monkeypatch):
    _fake_download(monkeypatch, fail=("empiricalsecurity",))
    result = runner.invoke(app, ["update"])
    assert result.exit_code == 1
    assert "KEV: updated" in result.output
    assert "EPSS" in result.output
    assert "HTTP 503" in result.output


def test_info_without_cache(empty_cache_dir):
    result = runner.invoke(app, ["info"], env=WIDE)
    assert result.exit_code == 0
    assert "not cached" in result.output
    assert "patchfirst update" in result.output


def test_info_with_cache(cache_dir):
    _age(cache_dir / "epss.csv.gz", hours=40)
    result = runner.invoke(app, ["info"], env=WIDE)
    assert result.exit_code == 0, result.output
    assert "fresh" in result.output
    assert "stale" in result.output
    assert "2026.12.01" in result.output
    assert "v2026.06.15" in result.output


# --- --exposed matches IP and FQDN ----------------------------------------------------------------


@pytest.mark.parametrize("scan", [NESSUS, OPENVAS])
@pytest.mark.parametrize("entry", ["192.0.2.10", "app01.lab.example", "APP01.LAB.EXAMPLE."])
def test_exposed_matches_ip_or_fqdn(cache_dir, tmp_path, scan, entry):
    exposed = tmp_path / "hosts.txt"
    exposed.write_text(f"{entry}\n", encoding="utf-8")
    result = runner.invoke(app, ["analyze", scan, "-f", "csv", "--exposed", str(exposed)])
    assert result.exit_code == 0, result.output
    assert "did not match" not in result.stderr
    rows = _csv_rows(result.stdout)
    assert {r["host"] for r in rows if r["exposed"] == "true"} == {"192.0.2.10"}


def test_fqdn_that_matches_nothing_is_still_reported(cache_dir, tmp_path):
    exposed = tmp_path / "hosts.txt"
    exposed.write_text("app01.lab.example\nnope.lab.example\n", encoding="utf-8")
    result = runner.invoke(app, ["analyze", NESSUS, "-f", "csv", "--exposed", str(exposed)])
    assert "1 entry in the exposed file did not match" in result.stderr
    assert "nope.lab.example" in result.stderr
    assert "app01.lab.example" not in result.stderr


# --- informational findings and --min-severity ---------------------------------------------------


def _titles(result):
    return {r["title"] for r in _csv_rows(result.stdout)}


def test_info_findings_are_hidden_by_default_with_a_note(cache_dir):
    result = runner.invoke(app, ["analyze", NESSUS, "-f", "csv"])
    assert result.exit_code == 0, result.output
    titles = _titles(result)
    assert not titles & {"Nessus Scan Information", "OS Identification"}
    assert "3 informational findings hidden (use --include-info)" in result.stderr
    assert result.stdout.startswith("rank,")  # the note stays off stdout


def test_include_info_brings_them_back(cache_dir):
    result = runner.invoke(app, ["analyze", NESSUS, "-f", "csv", "--include-info", "--top", "100"])
    assert len(_csv_rows(result.stdout)) == 11
    assert {"Nessus Scan Information", "OS Identification"} <= _titles(result)
    assert "hidden" not in result.stderr


def test_openvas_log_results_are_hidden_by_default(cache_dir):
    hidden = runner.invoke(app, ["analyze", OPENVAS, "-f", "csv"])
    shown = runner.invoke(app, ["analyze", OPENVAS, "-f", "csv", "--include-info"])
    assert len(_csv_rows(shown.stdout)) - len(_csv_rows(hidden.stdout)) == 2
    assert "2 informational findings hidden" in hidden.stderr


def test_min_severity_hides_findings_below_it(cache_dir):
    result = runner.invoke(app, ["analyze", NESSUS, "-f", "csv", "--min-severity", "high"])
    assert result.exit_code == 0, result.output
    rows = _csv_rows(result.stdout)
    # tier 4 findings rated medium (SWEET32, self-signed certificate) are gone ...
    assert {r["scanner_severity"] for r in rows if r["tier"] == "4"} == set()
    # ... while tier 3 OpenSSH (rated medium, EPSS 12%) stays.
    assert "CVE-2023-38408" in {r["cve"] for r in rows}
    assert "2 findings below --min-severity high hidden" in result.stderr


def test_min_severity_never_hides_kev_even_with_an_info_label(cache_dir, tmp_path):
    scan = tmp_path / "kev-info.nessus"
    scan.write_text(
        "<NessusClientData_v2><Report><ReportHost name='h'>"
        "<ReportItem pluginID='1' port='80' protocol='tcp' severity='0' pluginName='Odd label'>"
        "<cve>CVE-2021-44228</cve></ReportItem>"
        "<ReportItem pluginID='2' port='0' protocol='tcp' severity='0' pluginName='Plain info'/>"
        "</ReportHost></Report></NessusClientData_v2>",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["analyze", str(scan), "-f", "csv", "--min-severity", "critical"])
    rows = _csv_rows(result.stdout)
    assert [r["title"] for r in rows] == ["Odd label"]
    assert rows[0]["in_kev"] == "true"
    assert "1 informational finding hidden" in result.stderr


def test_host_addresses_are_never_broken_on_an_80_column_terminal(cache_dir):
    result = runner.invoke(app, ["analyze", NESSUS, "--top", "10"], env={"COLUMNS": "80"})
    assert result.exit_code == 0, result.output
    lines = result.stdout.splitlines()
    assert max(len(line) for line in lines) <= 80
    # Every host:port part appears whole on one line; only the spaces between parts may wrap.
    for part in ("192.0.2.10:8080", "192.0.2.20:3389,", "3389/udp", "192.0.2.30:80"):
        assert any(part in line for line in lines), part
    # The columns before Why are all still there.
    header = next(line for line in lines if line.lstrip().startswith("#"))
    for column in ("CVE", "Title", "Host", "CVSS", "EPSS", "KEV"):
        assert column in header


def test_narrow_terminal_gets_two_lines_per_finding_and_wide_gets_the_table(cache_dir):
    narrow = runner.invoke(app, ["analyze", NESSUS, "--top", "3"], env={"COLUMNS": "80"})
    wide = runner.invoke(app, ["analyze", NESSUS, "--top", "3"], env={"COLUMNS": "140"})
    assert "In CISA KEV since" in narrow.stdout
    assert any(line.startswith("     In CISA KEV") for line in narrow.stdout.splitlines())
    assert "Tier" not in narrow.stdout  # no table header
    assert "Tier" in wide.stdout
    assert not any(line.startswith("     In CISA KEV") for line in wide.stdout.splitlines())


def test_output_file_always_uses_the_table_even_in_a_narrow_terminal(cache_dir, tmp_path):
    target = tmp_path / "out.txt"
    result = runner.invoke(
        app, ["analyze", NESSUS, "--top", "3", "--output", str(target)], env={"COLUMNS": "80"}
    )
    assert result.exit_code == 0, result.output
    assert "Tier" in target.read_text(encoding="utf-8")


def test_table_summary_lists_hidden_findings(cache_dir):
    result = runner.invoke(app, ["analyze", NESSUS], env=WIDE)
    assert "3 informational findings hidden (use --include-info)" in result.stdout


def test_table_summary_lists_findings_hidden_by_min_severity(cache_dir):
    result = runner.invoke(app, ["analyze", NESSUS, "--min-severity", "high"], env=WIDE)
    assert "2 findings below --min-severity high hidden" in result.stdout


def test_json_summary_counts_hidden_findings(cache_dir):
    result = runner.invoke(app, ["analyze", NESSUS, "-f", "json", "--min-severity", "high"])
    summary = json.loads(result.stdout)["summary"]
    assert (summary["hidden_info"], summary["hidden_below_min_severity"]) == (3, 2)


def test_invalid_min_severity_is_rejected(cache_dir):
    result = runner.invoke(app, ["analyze", NESSUS, "--min-severity", "info"])
    assert result.exit_code == 2


def test_tcp_and_udp_ports_of_one_cve_are_listed_separately(cache_dir, tmp_path):
    items = "".join(
        f"<ReportItem pluginID='{i}' port='{port}' protocol='{proto}' severity='3' "
        "pluginName='DNS flaw'><cve>CVE-2021-44228</cve></ReportItem>"
        for i, (port, proto) in enumerate([(53, "udp"), (53, "tcp"), (443, "tcp")], start=1)
    )
    scan = tmp_path / "dns.nessus"
    scan.write_text(
        "<NessusClientData_v2><Report><ReportHost name='dns01'>"
        f"{items}</ReportHost></Report></NessusClientData_v2>",
        encoding="utf-8",
    )
    csv_result = runner.invoke(app, ["analyze", str(scan), "-f", "csv"])
    (row,) = _csv_rows(csv_result.stdout)
    assert row["ports"] == "53, 443 (+1)"  # 53/udp is the hidden third entry
    assert row["occurrences"] == "3"
    json_result = runner.invoke(app, ["analyze", str(scan), "-f", "json"])
    ports = json.loads(json_result.stdout)["results"][0]["ports"]
    assert ports == [
        {"port": 53, "protocol": "tcp"},
        {"port": 443, "protocol": "tcp"},
        {"port": 53, "protocol": "udp"},
    ]
    table = runner.invoke(app, ["analyze", str(scan)], env=WIDE)
    assert "dns01:53, 443 (+1)" in table.stdout


# --- CIDR in the --exposed file ---------------------------------------------------------------


def test_exposed_file_accepts_cidr_networks(cache_dir, tmp_path):
    exposed = tmp_path / "hosts.txt"
    exposed.write_text("# dmz\n192.0.2.16/29\n", encoding="utf-8")  # .16-.23: only .20
    result = runner.invoke(app, ["analyze", NESSUS, "-f", "csv", "--exposed", str(exposed)])
    assert result.exit_code == 0, result.output
    assert "did not match" not in result.stderr
    flagged = {r["host"] for r in _csv_rows(result.stdout) if r["exposed"] == "true"}
    assert flagged == {"192.0.2.20"}  # .10 and .30 are outside the network


def test_exposed_mixed_file_with_bad_lines_warns_with_line_numbers_and_carries_on(
    cache_dir, tmp_path
):
    exposed = tmp_path / "hosts.txt"
    exposed.write_text(
        "192.0.2.30\n203.0.113.0/33\napp01.lab.example\nnot an ip: 999.1.1.1\n198.51.100.0/24\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["analyze", NESSUS, "-f", "csv", "--exposed", str(exposed)])
    assert result.exit_code == 0, result.output
    assert "hosts.txt line 2: '203.0.113.0/33' is not a valid" in result.stderr
    assert "line 4" in result.stderr
    flagged = {r["host"] for r in _csv_rows(result.stdout) if r["exposed"] == "true"}
    assert flagged == {"192.0.2.10", "192.0.2.30"}  # .10 via its FQDN, .30 by address
    # a network that contains no scanned host is reported like any other unmatched entry
    assert "198.51.100.0/24" in result.stderr
    assert "did not match any scanned host" in result.stderr


def test_exposed_ipv6_network_end_to_end(cache_dir, tmp_path):
    scan = tmp_path / "v6.nessus"
    scan.write_text(
        "<NessusClientData_v2><Report><ReportHost name='2001:db8::10'>"
        "<ReportItem pluginID='1' port='443' protocol='tcp' severity='3' pluginName='p'>"
        "<cve>CVE-2021-44228</cve></ReportItem></ReportHost></Report></NessusClientData_v2>",
        encoding="utf-8",
    )
    exposed = tmp_path / "hosts.txt"
    exposed.write_text("2001:DB8::/32\n", encoding="utf-8")
    result = runner.invoke(app, ["analyze", str(scan), "-f", "csv", "--exposed", str(exposed)])
    (row,) = _csv_rows(result.stdout)
    assert (row["exposed"], row["tier"]) == ("true", "1")
    assert "did not match" not in result.stderr


# --- attribution ---------------------------------------------------------------------------------


def test_csv_has_no_attribution_line_and_unchanged_columns(cache_dir):
    result = runner.invoke(app, ["analyze", NESSUS, "-f", "csv"])
    assert "Data:" not in result.stdout
    assert result.stdout.startswith("rank,tier,cve,all_cves,title,host,ports,cvss,")


def test_table_written_to_a_file_ends_with_the_attribution_line(cache_dir, tmp_path):
    target = tmp_path / "out.txt"
    result = runner.invoke(app, ["analyze", NESSUS, "-o", str(target)])
    assert result.exit_code == 0, result.output
    assert target.read_text(encoding="utf-8").rstrip("\n").splitlines()[-1] == DATA_LINE


def test_info_shows_the_attribution_line(cache_dir):
    result = runner.invoke(app, ["info"], env=WIDE)
    assert result.output.rstrip("\n").splitlines()[-1] == DATA_LINE


def test_info_attribution_line_without_a_cache(empty_cache_dir):
    result = runner.invoke(app, ["info"], env=WIDE)
    assert result.output.rstrip("\n").splitlines()[-1] == (
        "Data: CISA KEV (not cached), EPSS by FIRST.org (not cached) – see https://www.first.org/epss"
    )


# --- analyze: --group-by-fix -------------------------------------------------------------------

_GROUPED_SCAN = """<?xml version="1.0"?>
<NessusClientData_v2><Report name="t">
{hosts}
</Report></NessusClientData_v2>
"""


def _item_xml(plugin, name, cve, severity, solution):
    cve_xml = f"<cve>{cve}</cve>" if cve else ""
    sol_xml = f"<solution>{solution}</solution>" if solution is not None else ""
    return (
        f'<ReportItem port="80" protocol="tcp" severity="{severity}" pluginID="{plugin}" '
        f'pluginName="{name}">{cve_xml}{sol_xml}</ReportItem>'
    )


@pytest.fixture
def grouped_scan(tmp_path):
    """Log4Shell on two hosts (one fix, worded slightly differently), EternalBlue, a CVE and a
    no-CVE finding without remediation text, and a low-risk CVE with its own fix."""
    log4j = "Upgrade Log4j to 2.17.1 or later."
    host_a = "".join(
        [
            _item_xml(1, "Log4Shell", "CVE-2021-44228", 4, log4j),
            _item_xml(2, "EternalBlue", "CVE-2017-0144", 4, "Apply MS17-010."),
            _item_xml(3, "Default password", None, 4, "n/a"),
            _item_xml(4, "Old SSH", "CVE-2023-38408", 3, None),
        ]
    )
    host_b = _item_xml(1, "Log4Shell", "CVE-2021-44228", 4, "upgrade  log4j to 2.17.1 or later")
    path = tmp_path / "grouped.nessus"
    path.write_text(
        _GROUPED_SCAN.format(
            hosts=f'<ReportHost name="192.0.2.10">{host_a}</ReportHost>'
            f'<ReportHost name="192.0.2.11">{host_b}</ReportHost>'
        ),
        encoding="utf-8",
    )
    return str(path)


def test_group_by_fix_json(cache_dir, grouped_scan):
    result = runner.invoke(app, ["analyze", grouped_scan, "--group-by-fix", "--format", "json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert "results" not in data
    assert data["summary"]["fix_groups"] == 4
    fixes = data["fixes"]
    assert [f["rank"] for f in fixes] == [1, 2, 3, 4]
    log4j = fixes[0]
    assert log4j["fix"] == "Upgrade Log4j to 2.17.1 or later."
    assert log4j["hosts"] == ["192.0.2.10", "192.0.2.11"]
    assert log4j["finding_count"] == 2 and log4j["tier"] == 2
    # the groups come out most urgent first
    assert [f["tier"] for f in fixes] == sorted(f["tier"] for f in fixes)
    # the finding without a solution is its own group and says so
    assert [f["has_solution"] for f in fixes].count(False) == 2


def test_group_by_fix_csv_and_top_counts_fixes(cache_dir, grouped_scan):
    result = runner.invoke(
        app, ["analyze", grouped_scan, "--group-by-fix", "--format", "csv", "--top", "2"]
    )
    assert result.exit_code == 0, result.output
    rows = _csv_rows(result.stdout)
    assert len(rows) == 2
    assert rows[0]["host_count"] == "2"


def test_group_by_fix_table_summary_line_and_rows(cache_dir, grouped_scan):
    result = runner.invoke(app, ["analyze", grouped_scan, "--group-by-fix"], env=WIDE)
    assert result.exit_code == 0, result.output
    assert "5 findings → 4 fixes → 3 in KEV" in result.stdout
    assert "Upgrade Log4j to 2.17.1 or later." in result.stdout
    assert "(no remediation text) Default password" in result.stdout


def test_group_by_fix_table_works_on_a_narrow_terminal(cache_dir, grouped_scan):
    result = runner.invoke(app, ["analyze", grouped_scan, "--group-by-fix"], env={"COLUMNS": "70"})
    assert result.exit_code == 0, result.output
    assert "Log4j" in result.stdout


def test_without_the_flag_nothing_is_grouped(cache_dir, grouped_scan):
    result = runner.invoke(app, ["analyze", grouped_scan, "--format", "json"])
    data = json.loads(result.stdout)
    assert "fixes" not in data and "fix_groups" not in data["summary"]
    assert len(data["results"]) == 5  # Log4Shell on two hosts is two findings
    solutions = {r["host"]: r["solution"] for r in data["results"] if r["cve"] == "CVE-2021-44228"}
    assert solutions["192.0.2.10"] == "Upgrade Log4j to 2.17.1 or later."


def test_group_by_fix_to_file(cache_dir, grouped_scan, tmp_path):
    out = tmp_path / "fixes.csv"
    result = runner.invoke(
        app, ["analyze", grouped_scan, "--group-by-fix", "--format", "csv", "--output", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert out.read_text(encoding="utf-8").startswith("rank,tier,fix,")


def test_group_by_fix_table_shows_findings_and_hosts_per_fix(cache_dir, grouped_scan):
    result = runner.invoke(app, ["analyze", grouped_scan, "--group-by-fix"], env=WIDE)
    assert result.exit_code == 0, result.output
    assert "Findings" in result.stdout and "Hosts" in result.stdout
    log4j_row = next(line for line in result.stdout.splitlines() if "Upgrade Log4j" in line)
    # Log4Shell is two findings on two hosts: "2" findings, "2" hosts, "1" CVE
    tokens = log4j_row.split()
    after_fix = tokens[tokens.index("later.") + 1 :]
    assert after_fix[:3] == ["2", "2", "1"]  # findings, hosts, CVEs


def test_group_by_fix_json_and_csv_count_findings_and_hosts(cache_dir, grouped_scan):
    data = json.loads(
        runner.invoke(app, ["analyze", grouped_scan, "--group-by-fix", "--format", "json"]).stdout
    )
    assert (data["fixes"][0]["finding_count"], data["fixes"][0]["host_count"]) == (2, 2)
    rows = _csv_rows(
        runner.invoke(app, ["analyze", grouped_scan, "--group-by-fix", "--format", "csv"]).stdout
    )
    assert (rows[0]["finding_count"], rows[0]["host_count"]) == ("2", "2")
