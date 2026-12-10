from pathlib import Path

import pytest

from patchfirst.models import ScanParseError
from patchfirst.parsers import detect_format, parse_scan
from patchfirst.parsers.nessus import parse_nessus
from patchfirst.parsers.openvas import parse_openvas

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def nessus_findings():
    return parse_nessus(FIXTURES / "sample.nessus")


def _find(findings, scanner_id):
    return next(f for f in findings if f.scanner_id == scanner_id)


def test_nessus_counts(nessus_findings):
    # Parser reports every item; deduplication happens later in the pipeline.
    assert len(nessus_findings) == 13
    assert {f.source for f in nessus_findings} == {"nessus"}
    assert {f.host for f in nessus_findings} == {"192.0.2.10", "192.0.2.20", "192.0.2.30"}


def test_nessus_log4shell_fields(nessus_findings):
    f = _find(nessus_findings, "900001")
    assert f.host == "192.0.2.10"
    assert (f.port, f.protocol) == (8080, "tcp")
    assert f.cves == ["CVE-2021-44228"]
    assert f.cvss == 10.0  # CVSS v3 preferred over v2 (9.3)
    assert f.scanner_severity == "critical"
    assert "Log4Shell" in f.title


def test_nessus_multiple_cves_in_one_item(nessus_findings):
    assert _find(nessus_findings, "900002").cves == ["CVE-2023-38408", "CVE-2023-48795"]


def test_nessus_item_without_cve_is_kept(nessus_findings):
    f = _find(nessus_findings, "900003")
    assert f.cves == []
    assert f.cvss is None
    assert f.scanner_severity == "medium"


def test_nessus_falls_back_to_cvss_v2(nessus_findings):
    assert _find(nessus_findings, "900006").cvss == 9.3  # only cvss_base_score present


def test_nessus_informational_item(nessus_findings):
    f = _find(nessus_findings, "900004")
    assert f.scanner_severity == "info"
    assert f.port == 0


def test_nessus_same_cve_from_two_plugins_is_not_merged_by_parser(nessus_findings):
    eternal = [f for f in nessus_findings if f.cves == ["CVE-2017-0144"]]
    assert {f.scanner_id for f in eternal} == {"900005", "900006"}


def _write(tmp_path, text):
    path = tmp_path / "scan.nessus"
    path.write_text(text, encoding="utf-8")
    return path


def test_nessus_malformed_xml(tmp_path):
    with pytest.raises(ScanParseError, match="Malformed"):
        parse_nessus(_write(tmp_path, "<NessusClientData_v2><Report>"))


def test_nessus_empty_file(tmp_path):
    with pytest.raises(ScanParseError):
        parse_nessus(_write(tmp_path, ""))


def test_nessus_wrong_root(tmp_path):
    with pytest.raises(ScanParseError, match="Not a Nessus"):
        parse_nessus(_write(tmp_path, "<html></html>"))


def test_nessus_rejects_external_entity(tmp_path):
    xxe = (
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE NessusClientData_v2 [<!ENTITY x SYSTEM "file:///etc/passwd">]>\n'
        "<NessusClientData_v2><Report><ReportHost name='h'>"
        "<ReportItem pluginID='1' pluginName='&x;' port='1' protocol='tcp' severity='1'/>"
        "</ReportHost></Report></NessusClientData_v2>"
    )
    with pytest.raises(ScanParseError, match="unsafe"):
        parse_nessus(_write(tmp_path, xxe))


def test_nessus_rejects_entity_expansion(tmp_path):
    bomb = (
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE NessusClientData_v2 [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>\n'
        "<NessusClientData_v2>&b;</NessusClientData_v2>"
    )
    with pytest.raises(ScanParseError, match="unsafe"):
        parse_nessus(_write(tmp_path, bomb))


def test_nessus_tolerates_bad_values(tmp_path):
    xml = (
        "<NessusClientData_v2><Report><ReportHost name='h1'>"
        "<ReportItem pluginID='1' pluginName='x' port='abc' protocol='TCP' severity='9'>"
        "<cve>not-a-cve</cve><cve>cve-2020-1234</cve><cve>CVE-2020-1234</cve>"
        "<cvss3_base_score>99</cvss3_base_score><cvss_base_score>5.5</cvss_base_score>"
        "</ReportItem>"
        "<ReportItem pluginName='no plugin id'/>"
        "</ReportHost></Report></NessusClientData_v2>"
    )
    (f,) = parse_nessus(_write(tmp_path, xml))
    assert f.port == 0
    assert f.protocol == "tcp"
    assert f.scanner_severity == "info"
    assert f.cves == ["CVE-2020-1234"]  # invalid dropped, case normalised, deduplicated
    assert f.cvss == 5.5  # out-of-range v3 ignored


# --- OpenVAS ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def openvas_findings():
    return parse_openvas(FIXTURES / "sample_openvas.xml")


def _by_oid(findings, suffix):
    return next(f for f in findings if f.scanner_id.endswith(suffix))


def test_openvas_counts(openvas_findings):
    assert len(openvas_findings) == 9
    assert {f.source for f in openvas_findings} == {"openvas"}
    assert {f.host for f in openvas_findings} == {"192.0.2.10", "192.0.2.20", "192.0.2.30"}


def test_openvas_log4shell_fields(openvas_findings):
    f = _by_oid(openvas_findings, ".990001")
    assert f.host == "192.0.2.10"
    assert (f.port, f.protocol) == (8080, "tcp")
    assert f.cves == ["CVE-2021-44228"]  # the url ref is ignored
    assert f.cvss == 10.0
    assert f.scanner_severity == "critical"
    assert "Log4Shell" in f.title


def test_openvas_multiple_cves(openvas_findings):
    assert _by_oid(openvas_findings, ".990002").cves == ["CVE-2017-0144", "CVE-2017-0145"]


def test_openvas_result_without_cve_is_kept(openvas_findings):
    f = _by_oid(openvas_findings, ".990006")
    assert f.cves == []
    assert f.cvss == 2.6
    assert f.scanner_severity == "low"
    assert (f.port, f.protocol) == (0, "tcp")  # general/tcp


def test_openvas_severity_bands(openvas_findings):
    assert _by_oid(openvas_findings, ".990002").scanner_severity == "critical"  # 9.3
    assert _by_oid(openvas_findings, ".990005").scanner_severity == "medium"  # 5.0


def _openvas_xml(result_body, root="get_reports_response"):
    return (
        f"<{root}><report><report><results><result>{result_body}</result>"
        f"</results></report></report></{root}>"
    )


def test_openvas_old_style_port_and_threat_fallback(tmp_path):
    body = (
        "<name>x</name><host>h1</host><port>microsoft-ds (445/tcp)</port>"
        "<nvt oid='1.2.3'><refs/></nvt><threat>Medium</threat><severity>-1</severity>"
    )
    (f,) = parse_openvas(_write(tmp_path, _openvas_xml(body)))
    assert (f.port, f.protocol) == (445, "tcp")
    assert f.scanner_severity == "medium"  # score -1 invalid, threat text used
    assert f.cvss is None


def test_openvas_cvss_falls_back_to_result_severity(tmp_path):
    body = "<host>h1</host><port>80/tcp</port><nvt oid='1.2.3'/><severity>6.5</severity>"
    (f,) = parse_openvas(_write(tmp_path, _openvas_xml(body)))
    assert f.cvss == 6.5


def test_openvas_title_prefers_nvt_name(tmp_path):
    # Seen in a real-world sample whose result/name had been replaced by a hash.
    body = (
        "<name>467e39e554a</name><host>h1</host><port>80/tcp</port>"
        "<nvt oid='1.2.3'><name>The rexec service is running</name></nvt>"
    )
    (f,) = parse_openvas(_write(tmp_path, _openvas_xml(body)))
    assert f.title == "The rexec service is running"
    body = "<name>Only here</name><host>h1</host><port>80/tcp</port><nvt oid='1.2.3'/>"
    (f,) = parse_openvas(_write(tmp_path, _openvas_xml(body)))
    assert f.title == "Only here"


def test_openvas_log_result_is_informational(tmp_path):
    body = (
        "<host>h1</host><port>general/tcp</port><nvt oid='1.2.3'><cvss_base>0.0</cvss_base></nvt>"
        "<threat>Log</threat><severity>0.0</severity>"
    )
    (f,) = parse_openvas(_write(tmp_path, _openvas_xml(body)))
    assert f.scanner_severity == "info"
    assert f.cvss == 0.0


def test_openvas_ignores_results_quoted_inside_notes_and_overrides(tmp_path):
    # Real reports can embed <result id=".."/> stubs (no host/nvt) inside <note>/<override>.
    xml = (
        "<get_reports_response><report><report>"
        "<notes><note><result id='r1'/></note></notes>"
        "<results><result><host>h1</host><port>80/tcp</port><nvt oid='1.2.3'/></result></results>"
        "</report></report></get_reports_response>"
    )
    assert len(parse_openvas(_write(tmp_path, xml))) == 1


def test_openvas_skips_result_without_oid_or_host(tmp_path):
    body = "<host>h1</host><port>80/tcp</port><nvt/>"
    assert parse_openvas(_write(tmp_path, _openvas_xml(body))) == []
    body = "<port>80/tcp</port><nvt oid='1.2.3'/>"
    assert parse_openvas(_write(tmp_path, _openvas_xml(body))) == []


def test_openvas_rejects_external_entity(tmp_path):
    xxe = (
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE get_reports_response [<!ENTITY x SYSTEM "file:///etc/passwd">]>\n'
        "<get_reports_response>&x;</get_reports_response>"
    )
    with pytest.raises(ScanParseError, match="unsafe"):
        parse_openvas(_write(tmp_path, xxe))


def test_openvas_wrong_root_and_malformed(tmp_path):
    with pytest.raises(ScanParseError, match="Not an OpenVAS"):
        parse_openvas(_write(tmp_path, "<NessusClientData_v2/>"))
    with pytest.raises(ScanParseError, match="Malformed"):
        parse_openvas(_write(tmp_path, "<report><results>"))


# --- Format detection ------------------------------------------------------------------


def test_detect_format_by_content():
    assert detect_format(FIXTURES / "sample.nessus") == "nessus"
    assert detect_format(FIXTURES / "sample_openvas.xml") == "openvas"


def test_detect_format_ignores_extension(tmp_path):
    nessus_as_txt = tmp_path / "export.txt"
    nessus_as_txt.write_bytes((FIXTURES / "sample.nessus").read_bytes())
    openvas_as_nessus = tmp_path / "actually_openvas.nessus"
    openvas_as_nessus.write_bytes((FIXTURES / "sample_openvas.xml").read_bytes())
    assert detect_format(nessus_as_txt) == "nessus"
    assert detect_format(openvas_as_nessus) == "openvas"


def test_detect_format_report_root(tmp_path):
    assert detect_format(_write(tmp_path, "<report><results/></report>")) == "openvas"


def test_detect_format_unknown_and_unsafe(tmp_path):
    with pytest.raises(ScanParseError, match="Unrecognised"):
        detect_format(_write(tmp_path, "<html><body/></html>"))
    with pytest.raises(ScanParseError, match="Malformed"):
        detect_format(_write(tmp_path, "not xml at all"))
    with pytest.raises(ScanParseError):
        detect_format(_write(tmp_path, ""))
    bomb = '<!DOCTYPE r [<!ENTITY a "aaaa">]><r>&a;</r>'
    with pytest.raises(ScanParseError, match="unsafe"):
        detect_format(_write(tmp_path, bomb))


def test_parse_scan_dispatches_on_content():
    assert {f.source for f in parse_scan(FIXTURES / "sample.nessus")} == {"nessus"}
    assert {f.source for f in parse_scan(FIXTURES / "sample_openvas.xml")} == {"openvas"}


# --- host aliases (used to match --exposed) -------------------------------------------------


def test_nessus_aliases_come_from_host_properties(nessus_findings):
    # The report host is the IP; host-ip is the same value and is not repeated.
    assert nessus_findings[0].host == "192.0.2.10"
    assert nessus_findings[0].aliases == ("app01.lab.example",)
    assert nessus_findings[0].host_names() == {"192.0.2.10", "app01.lab.example"}


def test_nessus_host_named_by_fqdn_gets_the_ip_as_alias(tmp_path):
    xml = (
        "<NessusClientData_v2><Report><ReportHost name='App01.Lab.Example'>"
        "<HostProperties><tag name='host-ip'> 192.0.2.10 </tag>"
        "<tag name='host-fqdn'>app01.lab.example</tag><tag name='netbios-name'>APP01</tag>"
        "<tag name='operating-system'>x</tag></HostProperties>"
        "<ReportItem pluginID='1' port='22' protocol='tcp' severity='1' pluginName='p'/>"
        "</ReportHost></Report></NessusClientData_v2>"
    )
    (f,) = parse_nessus(_write(tmp_path, xml))
    assert f.host == "App01.Lab.Example"
    assert f.aliases == ("192.0.2.10", "app01.lab.example")
    assert f.host_names() == {"app01.lab.example", "192.0.2.10"}  # normalised, no NetBIOS


def test_nessus_host_without_properties_has_no_aliases(tmp_path):
    xml = (
        "<NessusClientData_v2><Report><ReportHost name='h'>"
        "<ReportItem pluginID='1' port='22' protocol='tcp' severity='1' pluginName='p'/>"
        "</ReportHost></Report></NessusClientData_v2>"
    )
    (f,) = parse_nessus(_write(tmp_path, xml))
    assert f.aliases == ()
    assert f.host_names() == {"h"}


def test_openvas_hostname_is_an_alias(openvas_findings):
    f = _by_oid(openvas_findings, ".990001")
    assert f.host == "192.0.2.10"
    assert f.aliases == ("app01.lab.example",)


def test_openvas_without_hostname_has_no_aliases(tmp_path):
    body = "<host>h1<asset/><hostname></hostname></host><port>80/tcp</port><nvt oid='1.2.3'/>"
    (f,) = parse_openvas(_write(tmp_path, _openvas_xml(body)))
    assert f.aliases == ()


def test_host_names_normalises_case_whitespace_and_trailing_dot():
    from patchfirst.models import Finding

    f = Finding("  Web01.Example.ORG. ", 0, "", "1", "t", aliases=("192.0.2.1", ""))
    assert f.host_names() == {"web01.example.org", "192.0.2.1"}
