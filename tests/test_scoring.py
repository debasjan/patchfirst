from datetime import date
from pathlib import Path

import pytest

from patchfirst.feeds.epss import EpssScore, EpssScores, parse_epss
from patchfirst.feeds.kev import KevCatalog, KevEntry, parse_kev
from patchfirst.models import Finding
from patchfirst.parsers import parse_scan
from patchfirst.scoring import Thresholds, _epss_bucket, rank_findings

FIXTURES = Path(__file__).parent / "fixtures"


def _kev(*entries):
    return KevCatalog(entries={e.cve: e for e in entries})


def _kev_entry(cve, added=date(2021, 12, 10), ransomware=False):
    return KevEntry(cve=cve, date_added=added, known_ransomware=ransomware)


def _epss(**scores):
    # _epss(CVE_2020_0001=0.5) -> {"CVE-2020-0001": EpssScore(0.5, 0.9)}
    return EpssScores(scores={k.replace("_", "-"): EpssScore(v, 0.9) for k, v in scores.items()})


def _finding(
    cves=(), host="10.0.0.1", port=80, cvss=None, severity="medium", sid="1", protocol="tcp"
):
    return Finding(
        host=host,
        port=port,
        protocol=protocol,
        scanner_id=sid,
        title="t",
        cves=list(cves),
        cvss=cvss,
        scanner_severity=severity,
        source="nessus",
    )


# --- tiers -------------------------------------------------------------------------------


def test_tier_assignment():
    findings = [
        _finding(["CVE-2020-0001"], host="exposed"),  # KEV + exposed
        _finding(["CVE-2020-0001"], host="internal"),  # KEV
        _finding(["CVE-2020-0002"], host="internal"),  # EPSS above threshold
        _finding(["CVE-2020-0003"], host="internal"),  # low EPSS
        _finding([], host="internal"),  # no CVE
    ]
    kev = _kev(_kev_entry("CVE-2020-0001"))
    epss = _epss(CVE_2020_0002=0.30, CVE_2020_0003=0.01)
    result = rank_findings(findings, kev, epss, exposed_hosts=["exposed"])
    assert [(r.finding.host, r.cve, r.tier) for r in result] == [
        ("exposed", "CVE-2020-0001", 1),
        ("internal", "CVE-2020-0001", 2),
        ("internal", "CVE-2020-0002", 3),
        ("internal", "CVE-2020-0003", 4),
        ("internal", None, 4),
    ]


def test_epss_threshold_is_inclusive_and_configurable():
    findings = [_finding(["CVE-2020-0002"])]
    epss = _epss(CVE_2020_0002=0.10)
    assert rank_findings(findings, _kev(), epss)[0].tier == 3
    assert rank_findings(findings, _kev(), epss, thresholds=Thresholds(epss_tier3=0.5))[0].tier == 4


# --- tier 3 needs the scanner's agreement (CVSS gate) -------------------------------------


def _tier(finding, kev=None, epss=0.9, exposed=()):
    scores = _epss(CVE_2020_0002=epss)
    (r,) = rank_findings([finding], kev or _kev(), scores, exposed)
    return r


def test_high_epss_but_cvss_zero_is_tier_4_with_an_explanation():
    r = _tier(_finding(["CVE-2020-0002"], cvss=0.0, severity="low"), epss=0.294)
    assert r.tier == 4
    assert r.reason == (
        "Not in CISA KEV, EPSS 29%, but the scanner rates it low (often a generic CVE)."
    )


def test_the_held_back_reason_still_mentions_exposure_and_worst_cve():
    finding = _finding(["CVE-2020-0002", "CVE-2020-0009"], cvss=1.0, host="h")
    (r,) = rank_findings([finding], _kev(), _epss(CVE_2020_0002=0.5), ["h"])
    assert r.tier == 4
    assert "EPSS 50%, but the scanner rates it low (often a generic CVE)" in r.reason
    assert "host marked internet-facing" in r.reason
    assert r.reason.endswith("Worst of 2 CVEs (CVE-2020-0002).")


def test_cvss_gate_is_inclusive_at_4_0():
    assert _tier(_finding(["CVE-2020-0002"], cvss=4.0, severity="low")).tier == 3
    assert _tier(_finding(["CVE-2020-0002"], cvss=3.9, severity="medium")).tier == 4


def test_cvss_decides_when_present_even_if_the_label_disagrees():
    # The numeric score wins over the label in both directions.
    assert _tier(_finding(["CVE-2020-0002"], cvss=2.0, severity="critical")).tier == 4
    assert _tier(_finding(["CVE-2020-0002"], cvss=6.0, severity="low")).tier == 3


@pytest.mark.parametrize(
    ("severity", "tier"),
    [("info", 4), ("low", 4), ("medium", 3), ("high", 3), ("critical", 3)],
)
def test_without_a_cvss_score_the_scanner_severity_decides(severity, tier):
    assert _tier(_finding(["CVE-2020-0002"], cvss=None, severity=severity)).tier == tier


def test_kev_ignores_the_gate_and_the_severity():
    kev = _kev(_kev_entry("CVE-2020-0002"))
    low = _finding(["CVE-2020-0002"], cvss=0.0, severity="low", host="h")
    assert _tier(low, kev=kev).tier == 2
    assert _tier(low, kev=kev, exposed=["h"]).tier == 1
    assert "In CISA KEV" in _tier(low, kev=kev).reason


def test_epss_below_the_threshold_keeps_the_old_reason_regardless_of_the_gate():
    r = _tier(_finding(["CVE-2020-0002"], cvss=1.0), epss=0.004)
    assert r.tier == 4
    assert r.reason == "Not in CISA KEV, EPSS 0.4% (below the 10% threshold)."


def test_merged_findings_use_the_highest_cvss():
    findings = [
        _finding(["CVE-2020-0002"], cvss=0.0, severity="low", sid="a"),
        _finding(["CVE-2020-0002"], cvss=7.5, severity="high", sid="b"),
    ]
    (r,) = rank_findings(findings, _kev(), _epss(CVE_2020_0002=0.5))
    assert r.tier == 3


def test_cvss_gate_is_configurable():
    finding = _finding(["CVE-2020-0002"], cvss=2.0)
    strict = Thresholds(min_cvss_tier3=7.0)
    loose = Thresholds(min_cvss_tier3=0.0)
    scores = _epss(CVE_2020_0002=0.5)
    assert (
        rank_findings([_finding(["CVE-2020-0002"], cvss=5.0)], _kev(), scores, (), strict)[0].tier
        == 4
    )
    assert rank_findings([finding], _kev(), scores, (), loose)[0].tier == 3
    no_score = _finding(["CVE-2020-0002"], cvss=None, severity="low")
    relaxed = Thresholds(no_cvss_tier3_severity="low")
    assert rank_findings([no_score], _kev(), scores, (), relaxed)[0].tier == 3


def test_critical_without_cve_is_still_tier_3_and_unaffected_by_the_gate():
    r = _tier(_finding([], cvss=0.0, severity="critical"))
    assert (r.tier, r.cve) == (3, None)


def test_a_held_back_finding_ranks_below_every_tier_3_finding():
    findings = [
        _finding(["CVE-2020-0002"], host="generic", cvss=0.0, severity="low"),
        _finding(["CVE-2020-0003"], host="real", cvss=7.5, severity="high"),
    ]
    epss = _epss(CVE_2020_0002=0.99, CVE_2020_0003=0.15)
    result = rank_findings(findings, _kev(), epss)
    assert [(r.finding.host, r.tier) for r in result] == [("real", 3), ("generic", 4)]


def test_exposure_does_not_promote_non_kev():
    (r,) = rank_findings(
        [_finding(["CVE-2020-0003"])], _kev(), _epss(CVE_2020_0003=0.01), ["10.0.0.1"]
    )
    assert r.tier == 4
    assert r.exposed


def test_exposed_hosts_match_case_insensitively_and_ignore_whitespace():
    findings = [_finding(["CVE-2020-0001"], host="Web01.Example")]
    (r,) = rank_findings(findings, _kev(_kev_entry("CVE-2020-0001")), _epss(), [" web01.example "])
    assert r.tier == 1


# --- ordering inside a tier ---------------------------------------------------------------


def test_sorted_by_epss_then_cvss_then_exposure():
    kev = _kev(*(_kev_entry(f"CVE-2020-000{i}") for i in range(1, 5)))
    epss = _epss(CVE_2020_0001=0.5, CVE_2020_0002=0.9, CVE_2020_0003=0.5, CVE_2020_0004=0.5)
    findings = [
        _finding(["CVE-2020-0001"], host="a", cvss=5.0),
        _finding(["CVE-2020-0002"], host="b", cvss=1.0),  # highest EPSS wins regardless of CVSS
        _finding(["CVE-2020-0003"], host="c", cvss=9.0),  # same EPSS as a, higher CVSS
        _finding(["CVE-2020-0004"], host="d", cvss=5.0),  # same EPSS and CVSS as a
    ]
    result = rank_findings(findings, kev, epss)
    assert [r.finding.host for r in result] == ["b", "c", "a", "d"]


def _hosts_by_rank(findings, **epss):
    return [r.finding.host for r in rank_findings(findings, _kev(), _epss(**epss))]


def test_tier_3_sorts_by_epss_bucket_then_cvss_then_raw_epss():
    findings = [
        _finding(["CVE-2020-0001"], host="old-protocol", cvss=5.9),  # 99.9%: bucket 9
        _finding(["CVE-2020-0002"], host="backdoor", cvss=9.8),  # 97.7%: bucket 9, higher CVSS
        _finding(["CVE-2020-0003"], host="same-bucket-same-cvss-lower", cvss=5.9),  # 91%
        _finding(["CVE-2020-0004"], host="lower-bucket", cvss=9.9),  # 88%: bucket 8
        _finding(["CVE-2020-0005"], host="bucket-5", cvss=4.0),  # 50.8%
    ]
    order = _hosts_by_rank(
        findings,
        CVE_2020_0001=0.99999,
        CVE_2020_0002=0.977,
        CVE_2020_0003=0.91,
        CVE_2020_0004=0.88,
        CVE_2020_0005=0.508,
    )
    # Within bucket 9: CVSS 9.8 first, then the two 5.9s by raw EPSS. A lower bucket never wins.
    assert order == [
        "backdoor",
        "old-protocol",
        "same-bucket-same-cvss-lower",
        "lower-bucket",
        "bucket-5",
    ]


@pytest.mark.parametrize(
    ("epss", "bucket"),
    [
        (None, -1),
        (0.0, 0),
        (0.099, 0),
        (0.10, 1),
        (0.1999, 1),
        (0.2, 2),
        (0.3, 3),  # float noise must not push 30% into bucket 2
        (0.7, 7),
        (0.899999, 8),
        (0.9, 9),
        (0.99999, 9),
        (1.0, 9),  # a perfect score shares the top bucket
    ],
)
def test_epss_bucket_rounds_down_to_ten_percentage_points(epss, bucket):
    assert _epss_bucket(epss) == bucket


def test_bucket_edges_decide_between_otherwise_equal_findings():
    findings = [
        _finding(["CVE-2020-0001"], host="just-below", cvss=9.0),  # 29.9%: bucket 2
        _finding(["CVE-2020-0002"], host="at-edge", cvss=4.0),  # 30%: bucket 3, wins on bucket
    ]
    assert _hosts_by_rank(findings, CVE_2020_0001=0.299, CVE_2020_0002=0.3) == [
        "at-edge",
        "just-below",
    ]


def test_tier_3_critical_without_cve_still_comes_last():
    findings = [
        _finding([], host="crit", severity="critical", cvss=10.0),
        _finding(["CVE-2020-0001"], host="barely", cvss=4.0),  # EPSS 10%: lowest tier 3 bucket
    ]
    assert _hosts_by_rank(findings, CVE_2020_0001=0.10) == ["barely", "crit"]


def test_tiers_1_2_and_4_still_sort_by_raw_epss_before_cvss():
    # In tier 3 a lower CVSS loses to a higher one inside a bucket; the other tiers are unchanged
    # and put the higher EPSS first whatever the CVSS.
    kev = _kev(_kev_entry("CVE-2020-0001"), _kev_entry("CVE-2020-0002"))
    epss = _epss(CVE_2020_0001=0.95, CVE_2020_0002=0.91, CVE_2020_0003=0.09, CVE_2020_0004=0.05)
    findings = [
        _finding(["CVE-2020-0002"], host="kev-b", cvss=9.8),
        _finding(["CVE-2020-0001"], host="kev-a", cvss=5.0),
        _finding(["CVE-2020-0004"], host="low-b", cvss=9.0),
        _finding(["CVE-2020-0003"], host="low-a", cvss=2.0),
    ]
    result = rank_findings(findings, kev, epss, exposed_hosts=["kev-a", "kev-b"])
    assert [(r.finding.host, r.tier) for r in result] == [
        ("kev-a", 1),
        ("kev-b", 1),
        ("low-a", 4),
        ("low-b", 4),
    ]
    result = rank_findings(findings, kev, epss)
    assert [(r.finding.host, r.tier) for r in result] == [
        ("kev-a", 2),
        ("kev-b", 2),
        ("low-a", 4),
        ("low-b", 4),
    ]


def test_ordering_does_not_change_the_score_or_the_tier():
    findings = [_finding(["CVE-2020-0001"], cvss=9.8), _finding(["CVE-2020-0002"], cvss=5.9)]
    result = rank_findings(findings, _kev(), _epss(CVE_2020_0001=0.977, CVE_2020_0002=0.99999))
    assert [r.tier for r in result] == [3, 3]
    # The score field is unchanged: (5 - tier) * 1000 + EPSS in percent.
    assert sorted(r.score for r in result) == [2097.7, 2099.999]


def test_no_cve_findings_rank_by_severity_after_cve_findings_in_tier_4():
    findings = [
        _finding([], host="info", severity="info"),
        _finding([], host="high", severity="high"),
        _finding(["CVE-2020-0003"], host="cve", cvss=2.0),
        _finding([], host="med", severity="medium"),
    ]
    result = rank_findings(findings, _kev(), _epss(CVE_2020_0003=0.001))
    assert [r.finding.host for r in result] == ["cve", "high", "med", "info"]
    assert {r.tier for r in result} == {4}


def test_critical_finding_without_cve_is_tier_3():
    findings = [
        _finding([], host="info", severity="info"),
        _finding([], host="crit", severity="critical", cvss=10.0),
        _finding([], host="high", severity="high"),
        _finding(["CVE-2020-0003"], host="low-epss", cvss=2.0),
    ]
    result = rank_findings(findings, _kev(), _epss(CVE_2020_0003=0.001))
    assert [(r.finding.host, r.tier) for r in result] == [
        ("crit", 3),
        ("low-epss", 4),
        ("high", 4),
        ("info", 4),
    ]
    assert result[0].reason == (
        "No CVE, but the scanner rates it critical (e.g. unsupported OS or default credentials)."
    )
    assert result[0].epss is None


def test_critical_without_cve_ranks_after_cves_above_the_epss_threshold():
    findings = [
        _finding([], host="crit", severity="critical", cvss=10.0),
        _finding(["CVE-2020-0002"], host="epss", cvss=5.0),
    ]
    result = rank_findings(findings, _kev(), _epss(CVE_2020_0002=0.10))
    assert [(r.finding.host, r.tier) for r in result] == [("epss", 3), ("crit", 3)]


def test_critical_without_cve_never_outranks_kev():
    findings = [
        _finding([], host="crit", severity="critical"),
        _finding(["CVE-2020-0001"], host="kev"),
    ]
    result = rank_findings(findings, _kev(_kev_entry("CVE-2020-0001")), _epss())
    assert [(r.finding.host, r.tier) for r in result] == [("kev", 2), ("crit", 3)]


def test_critical_without_cve_reason_mentions_exposure():
    (r,) = rank_findings(
        [_finding([], host="web", severity="critical")], _kev(), _epss(), exposed_hosts=["web"]
    )
    assert r.reason == (
        "No CVE, but the scanner rates it critical (e.g. unsupported OS or default credentials), "
        "host marked internet-facing."
    )


def test_no_cve_severity_threshold_is_configurable():
    finding = _finding([], severity="high")
    (r,) = rank_findings(
        [finding], _kev(), _epss(), thresholds=Thresholds(no_cve_tier3_severity="high")
    )
    assert r.tier == 3
    (r,) = rank_findings([finding], _kev(), _epss())
    assert r.tier == 4


# --- worst CVE ------------------------------------------------------------------------------


def test_worst_cve_prefers_kev_over_higher_epss():
    finding = _finding(["CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003"])
    kev = _kev(_kev_entry("CVE-2020-0003"))
    epss = _epss(CVE_2020_0001=0.2, CVE_2020_0002=0.9, CVE_2020_0003=0.0001)
    (r,) = rank_findings([finding], kev, epss)
    assert r.cve == "CVE-2020-0003"
    assert r.tier == 2
    assert r.finding.cves == ["CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003"]  # all listed
    assert "Worst of 3 CVEs (CVE-2020-0003)" in r.reason


def test_worst_cve_by_epss_when_none_in_kev():
    finding = _finding(["CVE-2020-0001", "CVE-2020-0002"])
    (r,) = rank_findings([finding], _kev(), _epss(CVE_2020_0001=0.2, CVE_2020_0002=0.4))
    assert (r.cve, r.tier, r.epss) == ("CVE-2020-0002", 3, 0.4)


def test_cve_without_epss_data_is_kept_and_explained():
    (r,) = rank_findings([_finding(["CVE-2030-0001"])], _kev(), _epss())
    assert (r.tier, r.epss) == (4, None)
    assert "no EPSS score available" in r.reason


# --- deduplication ----------------------------------------------------------------------------


def test_same_cve_on_same_host_from_two_plugins_is_merged():
    findings = [
        _finding(["CVE-2020-0001"], sid="a", cvss=8.0, severity="high"),
        _finding(["CVE-2020-0001", "CVE-2020-0009"], sid="b", cvss=9.0, severity="critical"),
    ]
    kev = _kev(_kev_entry("CVE-2020-0001"))
    (r,) = rank_findings(findings, kev, _epss())
    assert r.occurrences == 2
    assert r.finding.scanner_id == "a"  # first one wins the descriptive fields
    assert r.finding.cves == ["CVE-2020-0001", "CVE-2020-0009"]
    assert r.finding.cvss == 9.0
    assert r.finding.scanner_severity == "critical"


def test_same_cve_on_different_hosts_is_not_merged():
    findings = [_finding(["CVE-2020-0001"], host="a"), _finding(["CVE-2020-0001"], host="b")]
    assert len(rank_findings(findings, _kev(), _epss())) == 2


def test_same_cve_on_different_ports_is_merged():
    findings = [_finding(["CVE-2020-0001"], port=8080), _finding(["CVE-2020-0001"], port=8443)]
    (r,) = rank_findings(findings, _kev(), _epss())
    assert r.occurrences == 2
    assert r.ports == ((8080, "tcp"), (8443, "tcp"))


def test_merged_ports_are_distinct_sorted_and_skip_host_level():
    ports = [443, 80, 0, 443, 8080]
    findings = [_finding(["CVE-2020-0001"], port=p) for p in ports]
    (r,) = rank_findings(findings, _kev(), _epss())
    assert r.occurrences == 5
    assert r.ports == ((80, "tcp"), (443, "tcp"), (8080, "tcp"))


def test_single_and_host_level_findings_ports():
    (a, b) = rank_findings(
        [_finding(["CVE-2020-0001"], host="a", port=22), _finding([], host="b", port=0)],
        _kev(),
        _epss(),
    )
    assert {a.finding.host: a.ports, b.finding.host: b.ports} == {"a": ((22, "tcp"),), "b": ()}


def test_no_cve_findings_merge_only_when_identical_source_item():
    findings = [
        _finding([], sid="x", port=1),
        _finding([], sid="x", port=1),  # exact duplicate
        _finding([], sid="x", port=2),  # different port
        _finding([], sid="y", port=1),  # different plugin
    ]
    assert len(rank_findings(findings, _kev(), _epss())) == 3


# --- reasons ----------------------------------------------------------------------------------


def test_reason_for_exposed_kev_finding_matches_spec_example():
    kev = _kev(_kev_entry("CVE-2021-44228", date(2021, 12, 10)))
    (r,) = rank_findings(
        [_finding(["CVE-2021-44228"])], kev, _epss(CVE_2021_44228=0.97), ["10.0.0.1"]
    )
    assert r.reason == "In CISA KEV since 2021-12-10, EPSS 97%, host marked internet-facing."


def test_reason_mentions_ransomware_and_thresholds():
    kev = _kev(_kev_entry("CVE-2020-0001", ransomware=True))
    (r,) = rank_findings([_finding(["CVE-2020-0001"])], kev, _epss(CVE_2020_0001=0.5))
    assert r.reason == "In CISA KEV since 2021-12-10 (known ransomware use), EPSS 50%."
    assert r.kev_known_ransomware

    (r,) = rank_findings([_finding(["CVE-2020-0002"])], _kev(), _epss(CVE_2020_0002=0.12))
    assert r.reason == "Not in CISA KEV, EPSS 12% (at or above the 10% threshold)."

    (r,) = rank_findings([_finding(["CVE-2020-0003"])], _kev(), _epss(CVE_2020_0003=0.004))
    assert r.reason == "Not in CISA KEV, EPSS 0.4% (below the 10% threshold)."


def test_reason_for_no_cve():
    (r,) = rank_findings([_finding([], severity="high")], _kev(), _epss())
    assert r.reason == "No CVE, ranked by scanner severity (high)."
    assert r.cve is None


@pytest.mark.parametrize(
    ("value", "text"),
    [(0.97, "97%"), (0.01, "1%"), (0.004, "0.4%"), (0.00001, "<0.1%"), (0.0, "0.0%")],
)
def test_percent_formatting(value, text):
    from patchfirst.scoring import _percent

    assert _percent(value) == text


# --- end to end on the fixtures ------------------------------------------------------------------


@pytest.fixture(scope="module")
def fixture_ranking():
    findings = parse_scan(FIXTURES / "sample.nessus")
    kev = parse_kev((FIXTURES / "kev_sample.json").read_bytes())
    epss = parse_epss((FIXTURES / "epss_sample.csv").read_bytes())
    return rank_findings(findings, kev, epss, exposed_hosts=["192.0.2.10"])


def test_fixture_ranking_order(fixture_ranking):
    assert [(r.tier, r.cve, r.finding.host) for r in fixture_ranking] == [
        (1, "CVE-2021-44228", "192.0.2.10"),  # Log4Shell: KEV + exposed
        (2, "CVE-2019-0708", "192.0.2.20"),  # BlueKeep      EPSS 94.43%
        (2, "CVE-2017-0144", "192.0.2.20"),  # EternalBlue   EPSS 94.35%
        (2, "CVE-2014-6271", "192.0.2.30"),  # Shellshock    EPSS 94.2%
        (3, "CVE-2023-38408", "192.0.2.10"),  # OpenSSH, worst of two CVEs, EPSS 12%
        (3, None, "192.0.2.20"),  # unsupported OS: no CVE, critical -> tier 3, after real EPSS
        (4, "CVE-2016-2183", "192.0.2.30"),  # SWEET32       EPSS 0.4%
        (4, None, "192.0.2.10"),  # self-signed certificate (medium)
        (4, None, "192.0.2.10"),  # FQDN resolution (info)
        (4, None, "192.0.2.20"),  # Nessus Scan Information (info)
        (4, None, "192.0.2.30"),  # OS Identification (info)
    ]


def test_fixture_dedup_and_details(fixture_ranking):
    assert len(fixture_ranking) == 11  # 12 scanner items, EternalBlue reported twice
    eternal = next(r for r in fixture_ranking if r.cve == "CVE-2017-0144")
    assert eternal.occurrences == 2
    assert eternal.kev_known_ransomware
    assert eternal.kev_date_added == date(2021, 11, 3)
    log4j = fixture_ranking[0]
    assert log4j.reason == (
        "In CISA KEV since 2021-12-10 (known ransomware use), EPSS 94%, "
        "host marked internet-facing."
    )
    assert log4j.score > fixture_ranking[1].score


# --- exposed matching ---------------------------------------------------------------------------


def _with_aliases(finding, *aliases):
    from dataclasses import replace

    return replace(finding, aliases=tuple(aliases))


@pytest.mark.parametrize(
    "entry", ["192.0.2.10", "app01.lab.example", "APP01.Lab.Example.", "  app01.lab.example  "]
)
def test_exposed_matches_any_name_of_the_host(entry):
    finding = _with_aliases(
        _finding(["CVE-2020-0001"], host="192.0.2.10"), "app01.lab.example", "192.0.2.10"
    )
    (r,) = rank_findings([finding], _kev(_kev_entry("CVE-2020-0001")), _epss(), [entry])
    assert r.exposed
    assert r.tier == 1


def test_exposed_by_report_host_name_still_works_for_fqdn_named_hosts():
    finding = _with_aliases(_finding(["CVE-2020-0001"], host="app01.lab.example"), "192.0.2.10")
    for entry in ("app01.lab.example", "192.0.2.10"):
        (r,) = rank_findings([finding], _kev(), _epss(), [entry])
        assert r.exposed, entry


def test_exposed_does_not_match_other_hosts():
    finding = _with_aliases(_finding(["CVE-2020-0001"], host="192.0.2.10"), "app01.lab.example")
    (r,) = rank_findings([finding], _kev(), _epss(), ["192.0.2.11", "app02.lab.example"])
    assert not r.exposed


def test_exposed_matches_a_merged_finding_by_alias():
    findings = [
        _with_aliases(_finding(["CVE-2020-0001"], port=80, host="h"), "h.example"),
        _with_aliases(_finding(["CVE-2020-0001"], port=81, host="h"), "h.example"),
    ]
    (r,) = rank_findings(findings, _kev(), _epss(), ["h.example"])
    assert r.exposed and r.occurrences == 2


# --- hiding informational / low-severity findings ---------------------------------------------


def _filter(findings, kev=None, epss=None, **kwargs):
    from patchfirst.scoring import filter_by_severity

    ranked = rank_findings(findings, kev or _kev(), epss or _epss())
    return filter_by_severity(ranked, **kwargs)


def _hosts(result):
    return {r.finding.host for r in result.kept}


def test_info_is_hidden_by_default_and_counted():
    findings = [
        _finding([], host="info1", severity="info"),
        _finding([], host="info2", severity="info"),
        _finding([], host="low", severity="low"),
        _finding(["CVE-2020-0003"], host="cve", severity="medium", cvss=5.0),
    ]
    result = _filter(findings, epss=_epss(CVE_2020_0003=0.001))
    assert _hosts(result) == {"low", "cve"}
    assert (result.hidden_info, result.hidden_below_min) == (2, 0)


def test_include_info_keeps_everything():
    findings = [
        _finding([], host="info", severity="info"),
        _finding([], host="low", severity="low"),
    ]
    result = _filter(findings, include_info=True)
    assert _hosts(result) == {"info", "low"}
    assert (result.hidden_info, result.hidden_below_min) == (0, 0)


def test_min_severity_hides_lower_labels_in_tier_4():
    findings = [
        _finding([], host="info", severity="info"),
        _finding([], host="low", severity="low"),
        _finding([], host="medium", severity="medium"),
        _finding([], host="high", severity="high"),
    ]
    result = _filter(findings, min_severity="high")
    assert _hosts(result) == {"high"}
    assert (result.hidden_info, result.hidden_below_min) == (1, 2)


def test_min_severity_with_include_info_counts_info_as_below_minimum():
    findings = [
        _finding([], host="info", severity="info"),
        _finding([], host="low", severity="low"),
    ]
    result = _filter(findings, include_info=True, min_severity="low")
    assert _hosts(result) == {"low"}
    assert (result.hidden_info, result.hidden_below_min) == (0, 1)


def test_kev_is_never_filtered_whatever_the_scanner_label():
    findings = [
        _finding(["CVE-2020-0001"], host="kev-info", severity="info"),
        _finding(["CVE-2020-0001"], host="kev-low", severity="low"),
    ]
    result = _filter(findings, kev=_kev(_kev_entry("CVE-2020-0001")), min_severity="critical")
    assert _hosts(result) == {"kev-info", "kev-low"}
    assert (result.hidden_info, result.hidden_below_min) == (0, 0)


@pytest.mark.parametrize("min_severity", [None, "high", "critical"])
def test_kev_with_an_info_label_stays_visible_at_every_setting(min_severity):
    findings = [_finding(["CVE-2020-0001"], host="kev-info", severity="info", cvss=None)]
    result = _filter(findings, kev=_kev(_kev_entry("CVE-2020-0001")), min_severity=min_severity)
    assert _hosts(result) == {"kev-info"}
    assert (result.hidden_info, result.hidden_below_min) == (0, 0)


@pytest.mark.parametrize("min_severity", [None, "high", "critical"])
def test_high_epss_with_cvss_4_and_an_info_label_stays_visible(min_severity):
    # EPSS >= 0.10 and CVSS >= 4.0 is tier 3, so the scanner's "info" label cannot hide it.
    findings = [_finding(["CVE-2020-0002"], host="epss-info", severity="info", cvss=4.0)]
    result = _filter(findings, epss=_epss(CVE_2020_0002=0.10), min_severity=min_severity)
    assert _hosts(result) == {"epss-info"}
    assert (result.hidden_info, result.hidden_below_min) == (0, 0)


def test_high_epss_is_never_filtered_but_low_epss_is():
    # A high EPSS the scanner agrees on (CVSS >= 4.0) stays whatever --min-severity says.
    findings = [
        _finding(["CVE-2020-0002"], host="epss", severity="medium", cvss=5.0),
        _finding(["CVE-2020-0003"], host="quiet", severity="medium", cvss=5.0),
    ]
    epss = _epss(CVE_2020_0002=0.50, CVE_2020_0003=0.001)
    result = _filter(findings, epss=epss, min_severity="critical")
    assert _hosts(result) == {"epss"}
    assert result.hidden_below_min == 1


def test_high_epss_on_a_low_rated_finding_is_tier_4_and_can_be_hidden():
    # A deliberate change: the scanner calling it low now outweighs EPSS, filters included.
    findings = [_finding(["CVE-2020-0002"], host="generic", severity="low", cvss=2.0)]
    result = _filter(findings, epss=_epss(CVE_2020_0002=0.50), min_severity="medium")
    assert result.kept == []
    assert result.hidden_below_min == 1
    kept = _filter(findings, epss=_epss(CVE_2020_0002=0.50))  # without a cut-off it is listed
    assert [r.tier for r in kept.kept] == [4]


def test_critical_without_cve_passes_every_cutoff():
    result = _filter([_finding([], host="crit", severity="critical")], min_severity="critical")
    assert _hosts(result) == {"crit"}


def test_filter_keeps_the_ranking_order():
    findings = [
        _finding([], host="b", severity="medium"),
        _finding(["CVE-2020-0001"], host="kev", severity="info"),
        _finding([], host="a", severity="high"),
    ]
    result = _filter(findings, kev=_kev(_kev_entry("CVE-2020-0001")))
    assert [r.finding.host for r in result.kept] == ["kev", "a", "b"]


def test_tcp_and_udp_on_the_same_port_stay_separate_but_the_cve_still_merges():
    findings = [
        _finding(["CVE-2020-0001"], port=53, protocol="udp"),
        _finding(["CVE-2020-0001"], port=53, protocol="tcp"),
        _finding(["CVE-2020-0001"], port=443, protocol="tcp"),
        _finding(["CVE-2020-0001"], port=161, protocol="udp"),
        _finding(["CVE-2020-0001"], port=53, protocol="tcp"),  # duplicate
    ]
    (r,) = rank_findings(findings, _kev(), _epss())
    assert r.occurrences == 5
    # TCP first, then the other protocols, each by port number
    assert r.ports == ((53, "tcp"), (443, "tcp"), (53, "udp"), (161, "udp"))


def test_no_cve_findings_on_tcp_and_udp_are_not_merged():
    findings = [
        _finding([], sid="x", port=53, protocol="tcp"),
        _finding([], sid="x", port=53, protocol="udp"),
    ]
    assert len(rank_findings(findings, _kev(), _epss())) == 2


def test_exposed_cidr_makes_a_kev_finding_tier_1():
    finding = _finding(["CVE-2020-0001"], host="192.0.2.10")
    (r,) = rank_findings([finding], _kev(_kev_entry("CVE-2020-0001")), _epss(), ["192.0.2.0/24"])
    assert (r.exposed, r.tier) == (True, 1)
    (r,) = rank_findings([finding], _kev(_kev_entry("CVE-2020-0001")), _epss(), ["198.51.100.0/24"])
    assert (r.exposed, r.tier) == (False, 2)


def test_exposed_cidr_matches_through_an_ip_alias_of_an_fqdn_host():
    finding = _with_aliases(_finding(["CVE-2020-0001"], host="web01.lab.example"), "203.0.113.20")
    (r,) = rank_findings([finding], _kev(), _epss(), ["203.0.113.0/24"])
    assert r.exposed


def test_exposed_ipv6_network():
    finding = _finding(["CVE-2020-0001"], host="2001:db8::10")
    (r,) = rank_findings([finding], _kev(), _epss(), ["2001:db8::/32"])
    assert r.exposed
