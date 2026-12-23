"""`patchfirst diff`: statuses, tier-change reasons, exposure and incomplete-scan rules.

Synthetic data only. Scans are written straight into a temporary history database, so every field
(tier, EPSS, KEV, exposure) is under the test's control; no feed, file or network is involved.
"""

import json

import pytest
from typer.testing import CliRunner

from patchfirst import db, diff
from patchfirst.cli import app

runner = CliRunner()
WIDE = {"COLUMNS": "200"}

LOG4J = "CVE-2021-44228"
BLUEKEEP = "CVE-2019-0708"
ETERNAL = "CVE-2017-0144"
SHOCK = "CVE-2014-6271"


@pytest.fixture
def conn():
    connection = db.open_database()
    yield connection
    connection.close()


def add_scan(
    conn,
    scan_date="2026-12-07",
    *,
    source="nessus",
    complete=True,
    exposed_given=False,
    hosts=None,
    kev_date="2026-12-07",
):
    """hosts: {host: {vuln_key: {field overrides}}}. A host with {} is in the scan, clean."""
    n = conn.execute("SELECT count(*) FROM scans").fetchone()[0] + 1
    cursor = conn.execute(
        "INSERT INTO scans (source, sha256, file_name, scan_date, imported_at, tool_version, "
        "host_count, finding_count, observation_count, complete, exposed_given, epss_date, "
        "kev_date) VALUES (?, ?, 'x.nessus', ?, '2026-12-08T10:00:00', 't', 0, 0, 0, ?, ?, ?, ?)",
        (source, f"sha{n}", scan_date, int(complete), int(exposed_given), kev_date, kev_date),
    )
    scan_id = cursor.lastrowid
    for host, items in (hosts or {}).items():
        row = conn.execute("SELECT id FROM hosts WHERE host_key = ?", (host,)).fetchone()
        host_id = (
            row["id"]
            if row
            else conn.execute("INSERT INTO hosts (host_key) VALUES (?)", (host,)).lastrowid
        )
        conn.execute("INSERT INTO scan_hosts VALUES (?, ?)", (scan_id, host_id))
        for key, fields in items.items():
            values = {
                "tier": 4, "epss": 0.01, "in_kev": 0, "kev_date_added": None, "exposed": 0,
                "cvss": 5.0, "title": f"Title of {key}", "reason": "Reason text.",
                **fields,
            }  # fmt: skip
            conn.execute(
                "INSERT INTO observations (scan_id, host_id, vuln_key, cve, scanner_id, title, "
                "ports, cvss, scanner_severity, epss, in_kev, kev_date_added, "
                "kev_known_ransomware, exposed, tier, score, reason, solution, occurrences) "
                "VALUES (?, ?, ?, ?, 'p', ?, '[]', ?, 'high', ?, ?, ?, 0, ?, ?, 0, ?, '', 1)",
                (
                    scan_id, host_id, key, key if key.startswith("CVE") else None,
                    values["title"], values["cvss"], values["epss"], values["in_kev"],
                    values["kev_date_added"], values["exposed"], values["tier"], values["reason"],
                ),
            )  # fmt: skip
    return scan_id


def by_key(comparison, host, key):
    matches = [e for e in comparison.entries if e.host == host and e.vuln_key == key]
    assert len(matches) == 1, matches
    return matches[0]


H1, H2 = "192.0.2.10", "192.0.2.20"
KEV = {"tier": 2, "in_kev": 1, "kev_date_added": "2021-12-10", "epss": 0.97}


# --- statuses ----------------------------------------------------------------------------------


def test_new_finding_on_a_known_host(conn):
    add_scan(conn, hosts={H1: {BLUEKEEP: {}}})
    add_scan(conn, "2026-12-14", hosts={H1: {BLUEKEEP: {}, LOG4J: {"tier": 2}}})
    entry = by_key(diff.compare(conn), H1, LOG4J)
    assert entry.status == diff.NEW
    assert entry.tier_old is None and entry.tier_new == 2
    assert "First seen" in entry.why


def test_findings_on_a_new_host_are_new_host(conn):
    add_scan(conn, hosts={H1: {BLUEKEEP: {}}})
    add_scan(conn, "2026-12-14", hosts={H1: {BLUEKEEP: {}}, H2: {LOG4J: {"tier": 2}}})
    entry = by_key(diff.compare(conn), H2, LOG4J)
    assert entry.status == diff.NEW
    assert "New host" in entry.why


def test_returned_after_a_scan_without_it(conn):
    add_scan(conn, "2026-12-01", hosts={H1: {LOG4J: {}, BLUEKEEP: {}}})
    add_scan(conn, "2026-12-07", hosts={H1: {BLUEKEEP: {}}})
    add_scan(conn, "2026-12-14", hosts={H1: {LOG4J: {}, BLUEKEEP: {}}})
    entry = by_key(diff.compare(conn), H1, LOG4J)
    assert entry.status == diff.RETURNED


def test_not_returned_when_only_the_old_scan_had_it(conn):
    add_scan(conn, "2026-12-01", hosts={H1: {BLUEKEEP: {}}})
    add_scan(conn, "2026-12-07", hosts={H1: {BLUEKEEP: {}}})
    add_scan(conn, "2026-12-14", hosts={H1: {BLUEKEEP: {}, LOG4J: {}}})
    assert by_key(diff.compare(conn), H1, LOG4J).status == diff.NEW


def test_probably_fixed_when_the_host_was_scanned(conn):
    add_scan(conn, hosts={H1: {LOG4J: {}, BLUEKEEP: {}, ETERNAL: {}}})
    add_scan(conn, "2026-12-14", hosts={H1: {BLUEKEEP: {}, ETERNAL: {}}})
    entry = by_key(diff.compare(conn), H1, LOG4J)
    assert entry.status == diff.PROBABLY_FIXED
    assert entry.tier_new is None


def test_still_open_when_in_both(conn):
    add_scan(conn, hosts={H1: {LOG4J: {"tier": 2}}})
    add_scan(conn, "2026-12-14", hosts={H1: {LOG4J: {"tier": 2}}})
    entry = by_key(diff.compare(conn), H1, LOG4J)
    assert entry.status == diff.STILL_OPEN
    assert not entry.urgent and not entry.tier_changed


# --- not confirmed -----------------------------------------------------------------------------


def test_host_missing_from_the_new_scan_is_not_confirmed(conn):
    add_scan(conn, hosts={H1: {LOG4J: {}}, H2: {BLUEKEEP: {}}})
    add_scan(conn, "2026-12-14", hosts={H1: {LOG4J: {}}})
    entry = by_key(diff.compare(conn), H2, BLUEKEEP)
    assert entry.status == diff.NOT_CONFIRMED
    assert "host is not in scan" in entry.why


def test_incomplete_new_scan_confirms_nothing(conn):
    add_scan(conn, hosts={H1: {LOG4J: {}, BLUEKEEP: {}}})
    add_scan(conn, "2026-12-14", complete=False, hosts={H1: {BLUEKEEP: {}}})
    result = diff.compare(conn)
    entry = by_key(result, H1, LOG4J)
    assert entry.status == diff.NOT_CONFIRMED and "incomplete" in entry.why
    assert result.count(diff.PROBABLY_FIXED) == 0
    assert any("nothing is reported as probably fixed" in w for w in result.warnings)


def test_marking_a_scan_incomplete_later_changes_the_status(conn):
    add_scan(conn, hosts={H1: {LOG4J: {}, BLUEKEEP: {}}})
    new_id = add_scan(conn, "2026-12-14", hosts={H1: {BLUEKEEP: {}}})
    assert by_key(diff.compare(conn), H1, LOG4J).status == diff.PROBABLY_FIXED
    assert db.set_complete(conn, new_id, False)
    assert by_key(diff.compare(conn), H1, LOG4J).status == diff.NOT_CONFIRMED


def test_incomplete_old_scan_only_warns_and_caveats_new(conn):
    add_scan(conn, complete=False, hosts={H1: {BLUEKEEP: {}}})
    add_scan(conn, "2026-12-14", hosts={H1: {BLUEKEEP: {}, LOG4J: {}}})
    result = diff.compare(conn)
    entry = by_key(result, H1, LOG4J)
    assert entry.status == diff.NEW and "may not be new" in entry.why
    assert any("marked incomplete" in w for w in result.warnings)


def test_host_with_far_fewer_results_is_not_confirmed(conn):
    old = {f"CVE-2020-{n:04d}": {} for n in range(1, 11)}
    add_scan(conn, hosts={H1: old})
    add_scan(conn, "2026-12-14", hosts={H1: {"CVE-2020-0001": {}, "CVE-2020-0002": {}}})
    result = diff.compare(conn)
    entry = by_key(result, H1, "CVE-2020-0010")
    assert entry.status == diff.NOT_CONFIRMED and "credentials" in entry.why


def test_a_host_just_above_the_ratio_still_confirms_fixes(conn):
    add_scan(conn, hosts={H1: {f"CVE-2020-{n:04d}": {} for n in range(1, 5)}})
    add_scan(conn, "2026-12-14", hosts={H1: {"CVE-2020-0001": {}, "CVE-2020-0002": {}}})
    assert by_key(diff.compare(conn), H1, "CVE-2020-0004").status == diff.PROBABLY_FIXED


def test_different_scanners_never_confirm_a_fix(conn):
    add_scan(conn, source="nessus", hosts={H1: {LOG4J: {}, BLUEKEEP: {}}})
    add_scan(conn, "2026-12-14", source="openvas", hosts={H1: {BLUEKEEP: {}}})
    result = diff.compare(conn)
    assert by_key(result, H1, LOG4J).status == diff.NOT_CONFIRMED
    assert any("different scanners" in w for w in result.warnings)


def test_finding_without_a_cve_is_matched_within_a_scanner(conn):
    key = "scanner:1234:80/tcp"
    add_scan(conn, hosts={H1: {key: {}, BLUEKEEP: {}}})
    add_scan(conn, "2026-12-14", hosts={H1: {BLUEKEEP: {}}})
    entry = by_key(diff.compare(conn), H1, key)
    assert entry.status == diff.PROBABLY_FIXED and entry.cve is None


# --- tier changes and their reasons ------------------------------------------------------------


def test_added_to_kev_is_urgent_with_a_reason(conn):
    add_scan(conn, hosts={H1: {SHOCK: {"tier": 4, "epss": 0.08}}})
    add_scan(conn, "2026-12-14", hosts={H1: {SHOCK: {**KEV, "epss": 0.94}}})
    result = diff.compare(conn)
    entry = by_key(result, H1, SHOCK)
    assert entry.urgent and entry.tier_changed and (entry.tier_old, entry.tier_new) == (4, 2)
    assert "Added to CISA KEV on 2021-12-10" in entry.why
    assert "EPSS 8% → 94%" in entry.why
    assert result.urgent == 1


def test_epss_jump_over_the_threshold_is_urgent(conn):
    add_scan(conn, hosts={H1: {BLUEKEEP: {"tier": 4, "epss": 0.03}}})
    add_scan(conn, "2026-12-14", hosts={H1: {BLUEKEEP: {"tier": 3, "epss": 0.31}}})
    entry = by_key(diff.compare(conn), H1, BLUEKEEP)
    assert entry.urgent and entry.why == "EPSS 3% → 31%."


def test_epss_change_without_a_tier_change_is_not_a_tier_change(conn):
    add_scan(conn, hosts={H1: {BLUEKEEP: {"tier": 3, "epss": 0.20}}})
    add_scan(conn, "2026-12-14", hosts={H1: {BLUEKEEP: {"tier": 3, "epss": 0.35}}})
    entry = by_key(diff.compare(conn), H1, BLUEKEEP)
    assert not entry.tier_changed and not entry.urgent


def test_better_tier_is_a_change_but_not_urgent(conn):
    add_scan(conn, hosts={H1: {LOG4J: {"tier": 3, "epss": 0.5, "cvss": 9.0}}})
    add_scan(conn, "2026-12-14", hosts={H1: {LOG4J: {"tier": 4, "epss": 0.05, "cvss": 9.0}}})
    entry = by_key(diff.compare(conn), H1, LOG4J)
    assert entry.tier_changed and not entry.urgent
    assert "EPSS 50% → 5%" in entry.why


def test_leaving_kev_is_explained(conn):
    add_scan(conn, hosts={H1: {LOG4J: {**KEV}}})
    add_scan(conn, "2026-12-14", hosts={H1: {LOG4J: {"tier": 4, "epss": 0.97}}})
    assert "No longer in CISA KEV" in by_key(diff.compare(conn), H1, LOG4J).why


def test_unexplained_tier_change_says_so(conn):
    add_scan(conn, hosts={H1: {LOG4J: {"tier": 4}}})
    add_scan(conn, "2026-12-14", hosts={H1: {LOG4J: {"tier": 3}}})
    assert "cause is not visible" in by_key(diff.compare(conn), H1, LOG4J).why


def test_cvss_change_is_a_reason(conn):
    add_scan(conn, hosts={H1: {LOG4J: {"tier": 4, "cvss": 3.0}}})
    add_scan(conn, "2026-12-14", hosts={H1: {LOG4J: {"tier": 3, "cvss": 7.5}}})
    assert "CVSS 3.0 → 7.5" in by_key(diff.compare(conn), H1, LOG4J).why


# --- exposure ----------------------------------------------------------------------------------


def test_exposure_only_change_is_hidden_when_one_scan_lacks_exposed(conn):
    add_scan(conn, exposed_given=False, hosts={H1: {LOG4J: {**KEV}}})
    add_scan(
        conn,
        "2026-12-14",
        exposed_given=True,
        hosts={H1: {LOG4J: {**KEV, "tier": 1, "exposed": 1}}},
    )
    result = diff.compare(conn)
    entry = by_key(result, H1, LOG4J)
    assert not entry.tier_changed and not entry.urgent
    assert result.hidden_exposure_changes == 1
    assert any("Only scan #2 was imported with --exposed" in w for w in result.warnings)


def test_exposure_hidden_in_the_other_direction_too(conn):
    add_scan(conn, exposed_given=True, hosts={H1: {LOG4J: {**KEV, "tier": 1, "exposed": 1}}})
    add_scan(conn, "2026-12-14", exposed_given=False, hosts={H1: {LOG4J: {**KEV}}})
    result = diff.compare(conn)
    assert result.hidden_exposure_changes == 1
    assert any("Only scan #1 was imported with --exposed" in w for w in result.warnings)


def test_real_change_is_kept_when_exposure_is_not_comparable(conn):
    add_scan(conn, exposed_given=False, hosts={H1: {SHOCK: {"tier": 4}}})
    add_scan(
        conn,
        "2026-12-14",
        exposed_given=True,
        hosts={H1: {SHOCK: {**KEV, "tier": 1, "exposed": 1}}},
    )
    entry = by_key(diff.compare(conn), H1, SHOCK)
    assert entry.urgent and "KEV" in entry.why
    assert "internet-facing" not in entry.why


def test_exposure_is_a_reason_when_both_scans_have_exposed(conn):
    add_scan(conn, exposed_given=True, hosts={H1: {LOG4J: {**KEV}}})
    add_scan(
        conn,
        "2026-12-14",
        exposed_given=True,
        hosts={H1: {LOG4J: {**KEV, "tier": 1, "exposed": 1}}},
    )
    result = diff.compare(conn)
    entry = by_key(result, H1, LOG4J)
    assert entry.urgent and "now marked internet-facing" in entry.why
    assert not result.warnings


# --- choosing the scans ------------------------------------------------------------------------


def test_defaults_are_the_two_latest_by_scan_date(conn):
    add_scan(conn, "2026-12-14", hosts={H1: {}})
    add_scan(conn, "2026-12-01", hosts={H1: {}})  # imported last, but the oldest
    add_scan(conn, "2026-12-07", hosts={H1: {}})
    result = diff.compare(conn)
    assert (result.old.id, result.new.id) == (3, 1)


def test_explicit_ids_and_swapped_order(conn):
    add_scan(conn, "2026-12-01", hosts={H1: {}})
    add_scan(conn, "2026-12-07", hosts={H1: {}})
    add_scan(conn, "2026-12-14", hosts={H1: {}})
    result = diff.compare(conn, old_id=1, new_id=2)
    assert (result.old.id, result.new.id) == (1, 2)
    swapped = diff.compare(conn, old_id=3, new_id=1)
    assert (swapped.old.id, swapped.new.id) == (1, 3)
    assert any("order was swapped" in w for w in swapped.warnings)
    assert diff.compare(conn, new_id=2).old.id == 1
    assert diff.compare(conn, old_id=2).new.id == 3


def test_errors(conn):
    with pytest.raises(diff.DiffError, match="at least two"):
        diff.compare(conn)
    add_scan(conn, hosts={H1: {}})
    with pytest.raises(diff.DiffError, match="at least two"):
        diff.compare(conn)
    add_scan(conn, "2026-12-14", hosts={H1: {}})
    with pytest.raises(diff.DiffError, match="no scan #9"):
        diff.compare(conn, old_id=9)
    with pytest.raises(diff.DiffError, match="same scan"):
        diff.compare(conn, old_id=1, new_id=1)
    with pytest.raises(diff.DiffError, match="before #1"):
        diff.compare(conn, new_id=1)
    with pytest.raises(diff.DiffError, match="after #2"):
        diff.compare(conn, old_id=2)


def test_unknown_dates_warn(conn):
    add_scan(conn, None, hosts={H1: {}})
    add_scan(conn, "2026-12-14", hosts={H1: {}})
    assert any("no date" in w for w in diff.compare(conn).warnings)


def test_aliases_are_not_merged(conn):
    add_scan(conn, hosts={H1: {LOG4J: {}}})
    add_scan(conn, "2026-12-14", hosts={"web.lab.example": {LOG4J: {}}})
    result = diff.compare(conn)
    assert by_key(result, H1, LOG4J).status == diff.NOT_CONFIRMED
    assert by_key(result, "web.lab.example", LOG4J).status == diff.NEW


# --- command and output ------------------------------------------------------------------------


@pytest.fixture
def two_scans(conn):
    add_scan(
        conn,
        hosts={
            H1: {
                SHOCK: {"tier": 4, "epss": 0.08},
                LOG4J: {**KEV},
                BLUEKEEP: {"tier": 3, "epss": 0.3},
            },
            H2: {ETERNAL: {"tier": 4}},
        },
    )
    add_scan(
        conn,
        "2026-12-14",
        hosts={
            H1: {
                SHOCK: {**KEV, "epss": 0.94},
                LOG4J: {**KEV},
                "CVE-2020-1472": {"tier": 3, "epss": 0.5},
            },
            H2: {"CVE-2015-0001": {"tier": 4}},
        },
    )


def run(*args):
    return runner.invoke(app, ["diff", *args], env=WIDE)


def test_table_output(two_scans):
    result = run()
    assert result.exit_code == 0, result.output
    out = result.output
    assert "scan #1" in out and "scan #2" in out
    assert "Became urgent (1)" in out and "Added to CISA KEV" in out
    assert "New (1)" in out and "CVE-2020-1472" in out
    assert "Probably fixed (1)" in out and "CVE-2019-0708" in out
    assert "Still open: 2" in out
    assert "CVE-2015-0001" not in out  # tier 4 is hidden without --all
    assert "findings compared → 1 became urgent, 2 new" in out


def test_all_lists_tier_4_and_still_open(two_scans):
    out = run("--all").output
    assert "CVE-2015-0001" in out and "Still open (1)" in out


def test_json_output(two_scans):
    result = runner.invoke(app, ["diff", "--format", "json"])
    document = json.loads(result.stdout)
    assert document["summary"]["became_urgent"] == 1
    assert document["summary"]["probably_fixed"] == 2
    assert document["old"]["id"] == 1 and document["new"]["complete"] is True
    statuses = {e["vuln_key"]: e["status"] for e in document["entries"]}
    assert statuses["CVE-2020-1472"] == "new"
    assert "CVE-2015-0001" not in statuses
    assert document["warnings"] == []


def test_csv_output_neutralises_formulas(conn):
    add_scan(conn, hosts={H1: {LOG4J: {}, BLUEKEEP: {}}})
    add_scan(
        conn,
        "2026-12-14",
        hosts={H1: {BLUEKEEP: {}, "CVE-2020-1472": {"tier": 2, "title": "=HYPERLINK(1)"}}},
    )
    result = runner.invoke(app, ["diff", "--format", "csv"])
    lines = result.stdout.splitlines()
    assert lines[0].startswith("status,urgent,host,cve")
    assert any("'=HYPERLINK(1)" in line for line in lines)


def test_output_file(two_scans, tmp_path):
    target = tmp_path / "diff.txt"
    result = runner.invoke(app, ["diff", "--output", str(target)])
    assert result.exit_code == 0
    assert "Became urgent (1)" in target.read_text(encoding="utf-8")


def test_hostile_text_cannot_inject_markup_or_escapes(conn):
    title = "[bold red]x[/] \x1b[31mred"
    add_scan(conn, hosts={H1: {BLUEKEEP: {}}})
    add_scan(conn, "2026-12-14", hosts={H1: {BLUEKEEP: {}, LOG4J: {"tier": 2, "title": title}}})
    out = run().output
    assert "[bold red]x[/]" in out
    assert "\x1b" not in out


def test_warnings_go_to_stderr_for_json(conn):
    add_scan(conn, exposed_given=True, hosts={H1: {LOG4J: {}}})
    add_scan(conn, "2026-12-14", hosts={H1: {LOG4J: {}}})
    result = runner.invoke(app, ["diff", "--format", "json"])
    assert "Only scan #1" in result.stderr
    assert json.loads(result.stdout)["warnings"]


def test_command_errors(conn, tmp_path):
    assert run("--old", "5").exit_code == 1  # nothing to compare yet
    add_scan(conn, hosts={H1: {}})
    add_scan(conn, "2026-12-14", hosts={H1: {}})
    result = run("--old", "7")
    assert result.exit_code == 1 and "no scan #7" in result.output


def test_no_history_file_is_not_created(tmp_path):
    result = run()
    assert result.exit_code == 1 and "No scans imported yet" in result.output
    assert not db.database_path().exists()


def test_diff_changes_nothing(two_scans, conn):
    def dump():
        return list(conn.iterdump())

    before = dump()
    assert run().exit_code == 0 and run("--all").exit_code == 0
    assert dump() == before


def test_diff_makes_no_network_calls(two_scans, monkeypatch):
    import httpx

    def boom(*args, **kwargs):
        raise AssertionError("diff must not touch the network")

    monkeypatch.setattr(httpx.Client, "send", boom)
    assert run().exit_code == 0


def test_unusable_database_is_reported(tmp_path, monkeypatch):
    monkeypatch.setenv(db.DATA_DIR_ENV, str(tmp_path / "bad"))
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / db.DB_NAME).write_bytes(b"not a database at all, just text" * 10)
    result = run()
    assert result.exit_code == 1 and "history database" in result.output
