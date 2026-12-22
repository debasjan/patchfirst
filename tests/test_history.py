"""The scan history: `patchfirst import`, `patchfirst scans` and the SQLite file behind them.

Synthetic data only (documentation addresses, *.lab.example). The feeds are the small fixtures;
"today" is pinned to 2026-12-10, one day after the fixture EPSS scores.
"""

import gzip
import os
import shutil
import sqlite3
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from patchfirst import cli, db
from patchfirst.cli import app
from patchfirst.feeds import cache
from patchfirst.freshness import scan_older_than_feeds
from patchfirst.models import Finding

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
runner = CliRunner()
WIDE = {"COLUMNS": "200"}


@pytest.fixture(autouse=True)
def fixed_now(monkeypatch):
    monkeypatch.setattr(cli, "_now", lambda: NOW)


@pytest.fixture
def cache_dir(tmp_path, monkeypatch):
    directory = tmp_path / "cache"
    directory.mkdir()
    shutil.copy(FIXTURES / "kev_sample.json", directory / "kev.json")
    (directory / "epss.csv.gz").write_bytes(
        gzip.compress((FIXTURES / "epss_sample.csv").read_bytes())
    )
    stamp = (NOW - timedelta(hours=2)).timestamp()
    for name in ("kev.json", "epss.csv.gz"):
        os.utime(directory / name, (stamp, stamp))
    monkeypatch.setattr(cache, "default_cache_dir", lambda: directory)
    return directory


def _scan(tmp_path, name, hosts, host_end="Wed Dec  9 10:00:00 2026"):
    """A .nessus file. hosts: {host: [(plugin_id, title, [cves], severity, solution), ...]}"""
    parts = []
    for host, items in hosts.items():
        body = "".join(
            f'<ReportItem port="80" protocol="tcp" severity="{severity}" pluginID="{plugin}" '
            f'pluginName="{title}">'
            + "".join(f"<cve>{c}</cve>" for c in cves)
            + (f"<solution>{solution}</solution>" if solution else "")
            + "</ReportItem>"
            for plugin, title, cves, severity, solution in items
        )
        tags = (
            f'<tag name="host-fqdn">{host.split("@")[0]}.lab.example</tag>' if "@" in host else ""
        )
        end = f'<tag name="HOST_END">{host_end}</tag>' if host_end else ""
        parts.append(
            f'<ReportHost name="{host.split("@")[-1]}"><HostProperties>{end}{tags}'
            f"</HostProperties>{body}</ReportHost>"
        )
    path = tmp_path / name
    path.write_text(
        '<NessusClientData_v2><Report name="t">'
        + "".join(parts)
        + "</Report></NessusClientData_v2>",
        encoding="utf-8",
    )
    return path


LOG4J = (1, "Log4Shell", ["CVE-2021-44228"], 4, "Upgrade Log4j.")
BLUEKEEP = (2, "BlueKeep", ["CVE-2019-0708"], 4, "Apply the patch.")
LOW = (3, "Low thing", [], 1, None)
TWO_CVES = (4, "Two CVEs", ["CVE-2021-44228", "CVE-2017-0144"], 4, "Upgrade it.")


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(db.database_path())
    conn.row_factory = sqlite3.Row
    return conn


def _import(path, *args):
    return runner.invoke(app, ["import", str(path), *args], env=WIDE)


# --- the database file ---------------------------------------------------------------------------


def test_database_lives_in_the_data_dir_from_the_environment(tmp_path):
    assert db.database_path() == tmp_path / "data" / "patchfirst.db"


def test_default_data_dir_is_the_platform_user_data_dir(monkeypatch):
    monkeypatch.delenv("PATCHFIRST_DATA_DIR")
    assert db.data_dir().name == "patchfirst"
    assert "cache" not in str(db.data_dir()).lower()


def test_new_database_has_the_schema_and_version(tmp_path):
    conn = db.open_database(tmp_path / "x" / "h.db")
    assert conn.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION
    assert len(db._MIGRATIONS) == db.SCHEMA_VERSION
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert {"scans", "hosts", "host_aliases", "scan_hosts", "observations"} <= tables


def test_reopening_keeps_the_data(tmp_path):
    path = tmp_path / "h.db"
    conn = db.open_database(path)
    conn.execute("INSERT INTO hosts (host_key) VALUES ('a')")
    conn.close()
    assert db.open_database(path).execute("SELECT count(*) FROM hosts").fetchone()[0] == 1


def test_a_newer_schema_is_refused(tmp_path):
    path = tmp_path / "h.db"
    sqlite3.connect(path).execute(
        f"PRAGMA user_version = {db.SCHEMA_VERSION + 1}"
    ).connection.close()
    with pytest.raises(db.DatabaseError, match="newer patchfirst"):
        db.open_database(path)


def test_a_foreign_sqlite_file_is_refused_and_left_alone(tmp_path):
    path = tmp_path / "other.db"
    other = sqlite3.connect(path)
    other.execute("CREATE TABLE notes (x)")
    other.commit()
    other.close()
    with pytest.raises(db.DatabaseError, match="not a patchfirst database"):
        db.open_database(path)
    assert sqlite3.connect(path).execute("PRAGMA user_version").fetchone()[0] == 0


def test_a_file_that_is_not_a_database_is_refused(tmp_path):
    path = tmp_path / "junk.db"
    path.write_bytes(b"this is not sqlite" * 100)
    with pytest.raises(db.DatabaseError):
        db.open_database(path)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_database_file_is_private_on_posix(tmp_path):
    path = tmp_path / "h.db"
    db.open_database(path)
    assert path.stat().st_mode & 0o777 == 0o600


def test_sha256_is_of_the_file_content(tmp_path):
    path = tmp_path / "f"
    path.write_bytes(b"abc")
    assert (
        db.file_sha256(path) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


# --- expand_by_cve -------------------------------------------------------------------------------


def _finding(cves, host="h1", scanner_id="1"):
    return Finding(
        host=host, port=80, protocol="tcp", scanner_id=scanner_id, title="t", cves=cves,
        cvss=7.0, scanner_severity="high", source="nessus",
    )  # fmt: skip


def test_expand_by_cve_gives_one_finding_per_cve():
    out = db.expand_by_cve(
        [_finding(["CVE-1", "CVE-2", "CVE-1"]), _finding([]), _finding(["CVE-3"])]
    )
    assert [f.cves for f in out] == [["CVE-1"], ["CVE-2"], [], ["CVE-3"]]


# --- import --------------------------------------------------------------------------------------


def test_import_stores_the_scan_hosts_and_observations(cache_dir, tmp_path):
    path = _scan(tmp_path, "a.nessus", {"web01@192.0.2.10": [LOG4J, LOW], "192.0.2.11": [BLUEKEEP]})
    result = _import(path)
    assert result.exit_code == 0, result.output
    assert "Imported scan #1: a.nessus (nessus), scan date 2026-12-09" in result.stdout
    assert "2 hosts (2 new), 3 findings → 3 observations" in result.stdout

    conn = _db()
    scan = conn.execute("SELECT * FROM scans").fetchone()
    assert (scan["source"], scan["file_name"], scan["scan_date"]) == (
        "nessus",
        "a.nessus",
        "2026-12-09",
    )
    assert (scan["host_count"], scan["finding_count"], scan["observation_count"]) == (2, 3, 3)
    assert scan["complete"] == 1 and scan["exposed_given"] == 0
    assert scan["imported_at"] == "2026-12-10T12:00:00+00:00"
    assert (scan["epss_date"], scan["kev_date"]) == ("2026-12-09", "2026-12-01")
    assert scan["epss_fetched"] == scan["kev_fetched"] == "2026-12-10"
    assert len(scan["sha256"]) == 64

    hosts = {r["host_key"] for r in conn.execute("SELECT host_key FROM hosts")}
    assert hosts == {"192.0.2.10", "192.0.2.11"}
    assert conn.execute("SELECT count(*) FROM scan_hosts").fetchone()[0] == 2
    aliases = [r["alias"] for r in conn.execute("SELECT alias FROM host_aliases")]
    assert aliases == ["web01.lab.example"]

    log4j = conn.execute("SELECT * FROM observations WHERE vuln_key = 'CVE-2021-44228'").fetchone()
    assert log4j["tier"] == 2 and log4j["in_kev"] == 1 and log4j["kev_date_added"] == "2021-12-10"
    assert log4j["epss"] == pytest.approx(0.94444) and log4j["cve"] == "CVE-2021-44228"
    assert log4j["solution"] == "Upgrade Log4j." and log4j["ports"] == '[[80, "tcp"]]'
    assert "In CISA KEV since 2021-12-10" in log4j["reason"]
    no_cve = conn.execute("SELECT * FROM observations WHERE cve IS NULL").fetchone()
    assert no_cve["vuln_key"] == "scanner:3:80/tcp" and no_cve["tier"] == 4


def test_import_reports_the_tiers(cache_dir, tmp_path):
    path = _scan(tmp_path, "a.nessus", {"192.0.2.10": [LOG4J, LOW]})
    assert "tier 2: 1, tier 4: 1" in _import(path).stdout


def test_exposed_hosts_are_stored_with_the_scan(cache_dir, tmp_path):
    path = _scan(tmp_path, "a.nessus", {"192.0.2.10": [LOG4J]})
    exposed = tmp_path / "exposed.txt"
    exposed.write_text("192.0.2.10\n", encoding="utf-8")
    assert _import(path, "--exposed", str(exposed)).exit_code == 0
    row = (
        _db()
        .execute("SELECT s.exposed_given, o.exposed, o.tier FROM scans s, observations o")
        .fetchone()
    )
    assert tuple(row) == (1, 1, 1)


def test_only_the_base_name_of_the_file_is_stored(cache_dir, tmp_path):
    nested = tmp_path / "secret-project" / "customer"
    nested.mkdir(parents=True)
    path = _scan(nested, "a.nessus", {"192.0.2.10": [LOG4J]})
    assert _import(path).exit_code == 0
    stored = _db().execute("SELECT file_name FROM scans").fetchone()[0]
    assert stored == "a.nessus"
    assert "secret-project" not in db.database_path().read_bytes().decode("latin-1")


def test_importing_the_same_file_twice_changes_nothing(cache_dir, tmp_path):
    path = _scan(tmp_path, "a.nessus", {"192.0.2.10": [LOG4J]})
    assert _import(path).exit_code == 0
    before = [tuple(r) for r in _db().execute("SELECT * FROM observations")]
    again = _import(path)
    assert again.exit_code == 0
    assert (
        "Already imported as scan #1 (a.nessus, imported 2026-12-10). Nothing changed."
        in again.stdout
    )
    assert _db().execute("SELECT count(*) FROM scans").fetchone()[0] == 1
    assert [tuple(r) for r in _db().execute("SELECT * FROM observations")] == before


def test_the_same_content_under_another_name_is_the_same_scan(cache_dir, tmp_path):
    path = _scan(tmp_path, "a.nessus", {"192.0.2.10": [LOG4J]})
    copy = tmp_path / "renamed.nessus"
    shutil.copy(path, copy)
    _import(path)
    assert "Already imported as scan #1" in _import(copy).stdout


def test_an_already_imported_file_needs_no_feeds(tmp_path):
    # No cache_dir fixture and --offline: the duplicate check happens before the feeds are read.
    path = _scan(tmp_path, "a.nessus", {"192.0.2.10": [LOG4J]})
    conn = db.open_database()
    conn.execute(
        "INSERT INTO scans (source, sha256, file_name, imported_at, tool_version, host_count, "
        "finding_count, observation_count) VALUES ('nessus', ?, 'a.nessus', "
        "'2026-12-01T00:00:00+00:00', '0', 1, 1, 1)",
        (db.file_sha256(path),),
    )
    conn.close()
    result = _import(path, "--offline")
    assert result.exit_code == 0 and "Already imported" in result.stdout


def test_a_second_scan_reuses_hosts_and_adds_aliases(cache_dir, tmp_path):
    first = _scan(tmp_path, "a.nessus", {"192.0.2.10": [LOG4J]})
    second = _scan(
        tmp_path, "b.nessus", {"web01@192.0.2.10": [LOG4J, BLUEKEEP], "192.0.2.12": [LOW]}
    )
    _import(first)
    result = _import(second)
    assert "2 hosts (1 new)" in result.stdout
    conn = _db()
    assert conn.execute("SELECT count(*) FROM hosts").fetchone()[0] == 2
    assert [r[0] for r in conn.execute("SELECT alias FROM host_aliases")] == ["web01.lab.example"]
    assert conn.execute("SELECT count(*) FROM scans").fetchone()[0] == 2


def test_host_names_are_compared_in_lower_case_without_a_trailing_dot(cache_dir, tmp_path):
    first = _scan(tmp_path, "a.nessus", {"Web01.Lab.Example": [LOG4J]})
    second = _scan(tmp_path, "b.nessus", {"web01.lab.example.": [LOG4J]})
    _import(first)
    _import(second)
    assert [r[0] for r in _db().execute("SELECT host_key FROM hosts")] == ["web01.lab.example"]


def test_one_observation_per_host_and_cve_even_with_several_plugins(cache_dir, tmp_path):
    again = (9, "Log4Shell, second plugin", ["CVE-2021-44228"], 4, "Other wording.")
    path = _scan(tmp_path, "a.nessus", {"192.0.2.10": [LOG4J, again]})
    result = _import(path)
    assert "2 findings → 1 observations" in result.stdout
    assert _db().execute("SELECT count(*) FROM observations").fetchone()[0] == 1


def test_a_finding_with_several_cves_is_stored_once_per_cve(cache_dir, tmp_path):
    path = _scan(tmp_path, "a.nessus", {"192.0.2.10": [TWO_CVES]})
    result = _import(path)
    assert "1 findings → 2 observations" in result.stdout
    keys = {r[0] for r in _db().execute("SELECT vuln_key FROM observations")}
    assert keys == {"CVE-2021-44228", "CVE-2017-0144"}


def test_incomplete_flag_is_stored(cache_dir, tmp_path):
    path = _scan(tmp_path, "a.nessus", {"192.0.2.10": [LOG4J]})
    result = _import(path, "--incomplete")
    assert "Marked as incomplete." in result.stdout
    assert _db().execute("SELECT complete FROM scans").fetchone()[0] == 0


def test_scans_lists_and_marks(cache_dir, tmp_path):
    path = _scan(tmp_path, "a.nessus", {"192.0.2.10": [LOG4J]})
    _import(path)
    listing = runner.invoke(app, ["scans"], env=WIDE)
    assert listing.exit_code == 0
    assert (
        "a.nessus" in listing.stdout and "2026-12-09" in listing.stdout and "yes" in listing.stdout
    )
    marked = runner.invoke(app, ["scans", "--mark-incomplete", "1"], env=WIDE)
    assert marked.exit_code == 0 and "no" in marked.stdout
    assert _db().execute("SELECT complete FROM scans").fetchone()[0] == 0
    runner.invoke(app, ["scans", "--mark-complete", "1"], env=WIDE)
    assert _db().execute("SELECT complete FROM scans").fetchone()[0] == 1


def test_scans_with_an_unknown_id_fails(cache_dir, tmp_path):
    _import(_scan(tmp_path, "a.nessus", {"192.0.2.10": [LOG4J]}))
    result = runner.invoke(app, ["scans", "--mark-incomplete", "7"])
    assert result.exit_code == 1 and "There is no scan #7." in result.output


def test_scans_without_a_history_says_so_and_creates_nothing():
    result = runner.invoke(app, ["scans"])
    assert result.exit_code == 0 and "No scans imported yet" in result.stdout
    assert not db.database_path().exists()


def test_info_reports_the_history_without_creating_it(cache_dir, tmp_path):
    before = runner.invoke(app, ["info"], env=WIDE)
    assert "(no scans imported yet)" in before.stdout
    assert not db.database_path().exists()
    _import(_scan(tmp_path, "a.nessus", {"192.0.2.10": [LOG4J]}))
    after = runner.invoke(app, ["info"], env=WIDE)
    assert "(1 scan)" in after.stdout


def test_a_failed_import_stores_nothing(cache_dir, tmp_path, monkeypatch):
    path = _scan(tmp_path, "a.nessus", {"192.0.2.10": [LOG4J]})

    def boom(*_args, **_kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(db, "_observation_row", boom)
    result = _import(path)
    assert result.exit_code == 1 and "Cannot write the history database" in result.output
    conn = _db()
    assert conn.execute("SELECT count(*) FROM scans").fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM hosts").fetchone()[0] == 0


def test_hostile_text_is_stored_as_text_and_cleaned(cache_dir, tmp_path):
    title = "x'); DROP TABLE scans;--" + "\x7fred" + "A" * 2000
    path = _scan(tmp_path, "a.nessus", {"192.0.2.10": [(1, title, [], 4, None)]})
    assert _import(path).exit_code == 0
    stored = _db().execute("SELECT title FROM observations").fetchone()[0]
    assert stored.startswith("x'); DROP TABLE scans;--")
    assert "\x7f" not in stored and len(stored) == db.MAX_TITLE_LEN
    assert _db().execute("SELECT count(*) FROM scans").fetchone()[0] == 1


def test_text_helper_replaces_control_characters_and_cuts():
    assert db._text("a\x1b[31mb\x00c", 100) == "a [31mb c"
    assert db._text("abcdef", 3) == "abc"


def test_a_scan_without_findings_is_a_note_and_stores_nothing(cache_dir, tmp_path):
    path = _scan(tmp_path, "empty.nessus", {})
    result = _import(path)
    assert result.exit_code == 0 and "nothing was stored" in result.output
    assert _db().execute("SELECT count(*) FROM scans").fetchone()[0] == 0


def test_a_file_that_is_not_a_scan_fails_cleanly(cache_dir, tmp_path):
    path = tmp_path / "junk.xml"
    path.write_text("<html/>", encoding="utf-8")
    result = _import(path)
    assert result.exit_code == 1 and "Error:" in result.output
    assert _db().execute("SELECT count(*) FROM scans").fetchone()[0] == 0


def test_offline_without_a_cache_fails_and_stores_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(cache, "default_cache_dir", lambda: tmp_path / "empty-cache")
    path = _scan(tmp_path, "a.nessus", {"192.0.2.10": [LOG4J]})
    result = _import(path, "--offline")
    assert result.exit_code == 1 and "patchfirst update" in result.output
    assert _db().execute("SELECT count(*) FROM scans").fetchone()[0] == 0


def test_an_unusable_database_is_a_clean_error(cache_dir, tmp_path):
    db.database_path().parent.mkdir(parents=True)
    db.database_path().write_bytes(b"not a database" * 50)
    result = _import(_scan(tmp_path, "a.nessus", {"192.0.2.10": [LOG4J]}))
    assert result.exit_code == 1 and "Cannot use the history database" in result.output


# --- warnings --------------------------------------------------------------------------------


def test_host_drop_warning_thresholds():
    previous = db.ScanRow(1, "nessus", "a", date(2026, 12, 1), NOW, 10, 5, 5, True, None, None)
    assert db.host_drop_warning(None, 1) is None
    assert db.host_drop_warning(previous, 7) is None  # exactly 70%
    text = db.host_drop_warning(previous, 6)
    assert text and "6 hosts" in text and "had 10" in text and "--mark-incomplete" in text
    small = db.ScanRow(2, "nessus", "a", None, NOW, 2, 1, 1, True, None, None)
    assert db.host_drop_warning(small, 0) is None  # too few hosts to say anything


def test_import_warns_when_the_host_count_drops(cache_dir, tmp_path):
    many = {f"192.0.2.{n}": [LOG4J] for n in range(10, 20)}
    _import(_scan(tmp_path, "big.nessus", many, host_end="Tue Dec  1 10:00:00 2026"))
    few = {f"192.0.2.{n}": [LOG4J] for n in range(10, 13)}
    result = _import(_scan(tmp_path, "small.nessus", few))
    assert result.exit_code == 0
    assert (
        "This scan has 3 hosts, the previous one (scan #1 of 2026-12-01) had 10." in result.output
    )


def test_no_drop_warning_against_an_incomplete_scan(cache_dir, tmp_path):
    many = {f"192.0.2.{n}": [LOG4J] for n in range(10, 20)}
    _import(
        _scan(tmp_path, "big.nessus", many, host_end="Tue Dec  1 10:00:00 2026"), "--incomplete"
    )
    few = {f"192.0.2.{n}": [LOG4J] for n in range(10, 13)}
    assert "previous one" not in _import(_scan(tmp_path, "small.nessus", few)).output


def test_previous_scan_is_chosen_by_scan_date(tmp_path):
    conn = db.open_database(tmp_path / "h.db")

    def add(sha, scan_date, complete=1):
        conn.execute(
            "INSERT INTO scans (source, sha256, file_name, scan_date, imported_at, tool_version, "
            "host_count, finding_count, observation_count, complete) "
            "VALUES ('nessus', ?, ?, ?, '2026-12-10T00:00:00+00:00', '0', 5, 1, 1, ?)",
            (sha, sha, scan_date, complete),
        )

    add("early", "2026-11-01")
    add("late", "2026-12-05")
    add("cut", "2026-12-08", complete=0)
    assert db.previous_complete_scan(conn, date(2026, 12, 9)).file_name == "late"
    assert db.previous_complete_scan(conn, date(2026, 11, 20)).file_name == "early"
    assert db.previous_complete_scan(conn, None).file_name == "late"  # newest complete import


def test_scan_much_older_than_the_feeds_warns():
    assert scan_older_than_feeds(date(2026, 11, 26), date(2026, 12, 10)) is None  # 14 days
    warning = scan_older_than_feeds(date(2026, 11, 25), date(2026, 12, 10))
    assert warning and "15 days older than the threat feeds" in warning.text
    assert "not those of the scan day" in warning.text
    assert scan_older_than_feeds(None, date(2026, 12, 10)) is None
    assert scan_older_than_feeds(date(2026, 11, 1), None) is None


def test_import_warns_about_an_old_scan_but_not_about_its_age_alone(cache_dir, tmp_path):
    old = _scan(
        tmp_path, "old.nessus", {"192.0.2.10": [LOG4J]}, host_end="Mon Sep  7 10:00:00 2026"
    )
    result = _import(old)
    assert result.exit_code == 0
    assert "days older than the threat feeds" in result.output
    assert "consider rescanning" not in result.output and "rescan recommended" not in result.output
    recent = _import(_scan(tmp_path, "new.nessus", {"192.0.2.10": [BLUEKEEP]}))
    assert "older than the threat feeds" not in recent.output


def test_import_warns_when_a_feed_is_stale(cache_dir, tmp_path):
    stamp = (NOW - timedelta(days=5)).timestamp()
    for name in ("kev.json", "epss.csv.gz"):
        os.utime(cache_dir / name, (stamp, stamp))
    result = _import(_scan(tmp_path, "a.nessus", {"192.0.2.10": [LOG4J]}), "--offline")
    assert result.exit_code == 0
    assert "EPSS data was fetched 5 days ago" in result.output
    assert "KEV data was fetched 5 days ago" in result.output
