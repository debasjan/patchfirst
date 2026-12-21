"""Grouping findings by the fix the scanner recommends (--group-by-fix)."""

import csv
import io
import json

import pytest

from patchfirst.grouping import group_by_fix, solution_key
from patchfirst.models import Enriched, Finding
from patchfirst.output import FIX_CSV_COLUMNS, clean, render_fix_table, to_fix_csv
from patchfirst.parsers import parse_scan_report
from patchfirst.parsers.common import MAX_SOLUTION_LEN, clean_solution

NESSUS_TEMPLATE = """<?xml version="1.0"?>
<NessusClientData_v2><Report name="t">
<ReportHost name="192.0.2.10"><HostProperties><tag name="host-ip">192.0.2.10</tag></HostProperties>
{items}
</ReportHost></Report></NessusClientData_v2>
"""


def _nessus(tmp_path, solution_xml: str):
    path = tmp_path / "s.nessus"
    item = (
        '<ReportItem port="80" protocol="tcp" severity="3" pluginID="1" pluginName="P">'
        f"{solution_xml}</ReportItem>"
    )
    path.write_text(NESSUS_TEMPLATE.format(items=item), encoding="utf-8")
    return path


def _item(
    solution="",
    host="h1",
    cve="CVE-2020-0001",
    tier=2,
    epss=0.5,
    cvss=7.0,
    in_kev=True,
    title="t",
    scanner_id="1",
):
    finding = Finding(
        host=host,
        port=80,
        protocol="tcp",
        scanner_id=scanner_id,
        title=title,
        cves=[cve] if cve else [],
        cvss=cvss,
        scanner_severity="high",
        source="nessus",
        solution=solution,
    )
    return Enriched(
        finding=finding,
        cve=cve,
        epss=epss,
        epss_percentile=0.9,
        in_kev=in_kev,
        kev_date_added=None,
        kev_known_ransomware=False,
        exposed=False,
        score=5000.0 - tier,
        tier=tier,
        reason="because",
    )


# --- parsers -----------------------------------------------------------------------------------


def test_nessus_parser_reads_the_solution(tmp_path):
    path = _nessus(tmp_path, "<solution>Upgrade to 2.4.58 or later.</solution>")
    assert parse_scan_report(path).findings[0].solution == "Upgrade to 2.4.58 or later."


def test_nessus_item_without_solution_has_an_empty_one(tmp_path):
    assert parse_scan_report(_nessus(tmp_path, "")).findings[0].solution == ""


def test_openvas_parser_reads_nvt_solution():
    from pathlib import Path

    report = parse_scan_report(Path(__file__).parent / "fixtures" / "sample_openvas.xml")
    assert "Synthetic solution." in {f.solution for f in report.findings}


def test_long_solution_is_cut(tmp_path):
    path = _nessus(tmp_path, f"<solution>{'x' * 5000}</solution>")
    assert len(parse_scan_report(path).findings[0].solution) == MAX_SOLUTION_LEN


def test_control_characters_in_a_solution_become_spaces():
    assert clean_solution("a\x1b[31mred\x00b") == "a [31mred b"
    assert clean_solution(None) == ""


# --- the key -----------------------------------------------------------------------------------


@pytest.mark.parametrize("text", ["", "  ", "n/a", "N/A", "None", "not available", "-", "Unknown."])
def test_no_usable_text_has_no_key(text):
    assert solution_key(text) is None


def test_key_ignores_case_whitespace_and_final_full_stop():
    a = solution_key("Upgrade  Apache\nto 2.4.58 or later.")
    assert a == solution_key("upgrade apache to 2.4.58 or later")
    assert a is not None


def test_key_keeps_different_versions_apart():
    assert solution_key("Upgrade to 2.4.58.") != solution_key("Upgrade to 2.4.59.")


# --- grouping ----------------------------------------------------------------------------------


def test_same_fix_on_two_hosts_is_one_group():
    ranked = [_item("Upgrade Samba.", host="a"), _item("upgrade samba", host="b")]
    groups = group_by_fix(ranked)
    assert len(groups) == 1
    assert groups[0].hosts == ("a", "b")
    assert groups[0].solution == "Upgrade Samba."  # the first wording is shown


def test_different_fixes_are_separate_groups():
    groups = group_by_fix([_item("Upgrade Samba."), _item("Upgrade PHP.")])
    assert len(groups) == 2


def test_findings_without_a_solution_are_never_merged():
    ranked = [_item("", host="a"), _item("n/a", host="b"), _item("", host="a", cve="CVE-2020-0002")]
    groups = group_by_fix(ranked)
    assert len(groups) == 3
    assert all(g.key is None and len(g.items) == 1 for g in groups)


def test_group_tier_is_the_best_tier_and_order_follows_the_best_finding():
    ranked = [
        _item("Fix A.", tier=1),
        _item("Fix B.", tier=2),
        _item("Fix A.", tier=4, host="b"),
        _item("Fix C.", tier=4),
    ]
    groups = group_by_fix(ranked)
    assert [g.solution for g in groups] == ["Fix A.", "Fix B.", "Fix C."]
    assert [g.tier for g in groups] == [1, 2, 4]
    assert len(groups[0].items) == 2


def test_group_totals():
    ranked = [
        _item("Fix.", cve="CVE-2020-0001", epss=0.9, cvss=9.8, in_kev=True, host="a"),
        _item("Fix.", cve="CVE-2020-0002", epss=0.2, cvss=5.0, in_kev=False, host="a"),
        _item("Fix.", cve="CVE-2020-0001", epss=0.9, cvss=9.8, in_kev=True, host="b"),
    ]
    (group,) = group_by_fix(ranked)
    assert group.hosts == ("a", "b")
    assert group.cves == ("CVE-2020-0001", "CVE-2020-0002")
    assert (group.in_kev, group.max_epss, group.max_cvss) == (2, 0.9, 9.8)


def test_group_without_scores_has_none():
    (group,) = group_by_fix([_item("Fix.", epss=None, cvss=None, cve=None, in_kev=False)])
    assert group.max_epss is None and group.max_cvss is None


def test_empty_input_gives_no_groups():
    assert group_by_fix([]) == []


# --- output ------------------------------------------------------------------------------------


def _rows(text):
    return list(csv.DictReader(io.StringIO(text)))


def test_fix_csv_has_one_row_per_group_and_the_fixed_columns():
    groups = group_by_fix([_item("Fix.", host="a"), _item("Fix.", host="b"), _item("", host="c")])
    text = to_fix_csv(groups)
    assert text.splitlines()[0] == ",".join(FIX_CSV_COLUMNS)
    rows = _rows(text)
    assert len(rows) == 2
    assert (rows[0]["fix"], rows[0]["host_count"], rows[0]["hosts"]) == ("Fix.", "2", "a; b")
    assert rows[0]["has_solution"] == "true"
    assert (rows[1]["fix"], rows[1]["has_solution"]) == ("", "false")


def test_fix_csv_neutralises_formulas():
    groups = group_by_fix([_item('=HYPERLINK("http://x")', title="@cmd")])
    row = _rows(to_fix_csv(groups))[0]
    assert row["fix"].startswith("'=")
    assert row["worst_title"] == "'@cmd"


def test_fix_table_shows_the_fix_and_the_title_when_there_is_none():
    groups = group_by_fix([_item("Upgrade Samba."), _item("", title="Default password")])
    from rich.console import Console

    console = Console(width=120, record=True, file=io.StringIO())
    console.print(render_fix_table(groups))
    text = console.export_text()
    assert "Upgrade Samba." in text
    assert "(no remediation text) Default password" in text


def test_fix_table_cuts_long_text_and_strips_control_characters():
    from rich.console import Console

    groups = group_by_fix([_item("A" * 400 + "\x1b[31m")])
    console = Console(width=100, record=True, file=io.StringIO())
    console.print(render_fix_table(groups))
    text = console.export_text()
    assert "…" in text
    assert "\x1b" not in text
    assert clean("a\x1b") == "a "


def test_json_group_record_is_complete():
    from patchfirst.output import _fix_record

    record = _fix_record(1, group_by_fix([_item("Fix.", host="a"), _item("Fix.", host="b")])[0])
    assert record["fix"] == "Fix." and record["has_solution"] is True
    assert record["hosts"] == ["a", "b"] and record["finding_count"] == 2
    assert [f["host"] for f in record["findings"]] == ["a", "b"]
    assert json.dumps(record)  # serialisable
    assert record["worst_cve"] == "CVE-2020-0001"
