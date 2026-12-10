"""Sanity checks that guard the fixtures themselves (well-formed, synthetic only)."""

import json
import re
from pathlib import Path

import defusedxml.ElementTree as ET

FIXTURES = Path(__file__).parent / "fixtures"
# Standalone dotted quads only: not part of a longer dotted number such as an OID.
IP_RE = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")


def test_xml_fixtures_are_well_formed():
    nessus = ET.parse(FIXTURES / "sample.nessus").getroot()
    assert nessus.tag == "NessusClientData_v2"
    openvas = ET.parse(FIXTURES / "sample_openvas.xml").getroot()
    assert openvas.tag == "get_reports_response"


def test_kev_fixture_is_well_formed():
    kev = json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8"))
    assert kev["count"] == len(kev["vulnerabilities"])


def test_only_documentation_ips_are_used():
    # Guard against real addresses sneaking into fixtures (RFC 5737: 192.0.2.0/24).
    for path in FIXTURES.iterdir():
        for ip in IP_RE.findall(path.read_text(encoding="utf-8")):
            assert ip.startswith("192.0.2."), f"{path.name}: unexpected IP {ip}"
