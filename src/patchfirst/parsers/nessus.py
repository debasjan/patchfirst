"""Parser for Nessus v2 (.nessus) reports.

The file is streamed host by host to keep memory flat on big exports. See
parsers.common.stream_xml for how untrusted XML is handled.
"""

from datetime import date
from pathlib import Path
from xml.etree.ElementTree import Element

from patchfirst.models import Finding, ScanParseError, ScanReport
from patchfirst.parsers.common import (
    clean_cves,
    clean_solution,
    parse_ctime_date,
    stream_xml,
    to_int,
    to_score,
)

ROOT_TAG = "NessusClientData_v2"

# Nessus <ReportItem severity="0..4">
_SEVERITY = {"0": "info", "1": "low", "2": "medium", "3": "high", "4": "critical"}


def parse_nessus(path: Path) -> list[Finding]:
    """Parse a .nessus file into findings (see parse_nessus_report for the scan date)."""
    return parse_nessus_report(path).findings


def parse_nessus_report(path: Path) -> ScanReport:
    """Parse a .nessus file into findings plus the scan date.

    Raises ScanParseError for malformed or unsafe XML or a wrong root element.
    Individual items without a host name or pluginID are skipped.
    """
    findings: list[Finding] = []
    scan_date: date | None = None
    first = True
    for event, elem in stream_xml(path):
        if event == "start":
            if first:
                first = False
                if elem.tag != ROOT_TAG:
                    raise ScanParseError(f"Not a Nessus v2 report (root element <{elem.tag}>).")
        elif elem.tag == "ReportHost":
            findings.extend(_parse_host(elem))
            # Hosts are scanned at different times; the oldest finish is the honest "as of" date.
            host_end = _host_end(elem)
            if host_end is not None and (scan_date is None or host_end < scan_date):
                scan_date = host_end
            elem.clear()  # free the host subtree
    return ScanReport(findings, scan_date)


def _host_end(host: Element) -> date | None:
    """HOST_END of a host: a naive local-time stamp such as "Wed Mar 23 15:07:52 2022"."""
    for tag in host.iterfind("HostProperties/tag"):
        if tag.get("name") == "HOST_END":
            return parse_ctime_date(tag.text)
    return None


def _parse_host(host: Element) -> list[Finding]:
    name = (host.get("name") or "").strip()
    if not name:
        return []
    aliases = _host_aliases(host, name)
    findings = []
    for item in host.iterfind("ReportItem"):
        plugin_id = (item.get("pluginID") or "").strip()
        if not plugin_id:
            continue
        findings.append(
            Finding(
                host=name,
                port=to_int(item.get("port")),
                protocol=(item.get("protocol") or "").lower(),
                scanner_id=plugin_id,
                title=(item.get("pluginName") or "").strip(),
                cves=clean_cves(node.text for node in item.iterfind("cve")),
                cvss=_parse_cvss(item),
                scanner_severity=_SEVERITY.get((item.get("severity") or "").strip(), "info"),
                source="nessus",
                aliases=aliases,
                solution=clean_solution(item.findtext("solution")),
            )
        )
    return findings


# HostProperties tags that carry another name for the host. `name` on ReportHost is whatever the
# scanner was given as target (often an FQDN or NetBIOS name), so the IP and FQDN live here.
_ALIAS_TAGS = frozenset({"host-ip", "host-fqdn"})


def _host_aliases(host: Element, name: str) -> tuple[str, ...]:
    values = []
    for tag in host.iterfind("HostProperties/tag"):
        value = (tag.text or "").strip()
        if tag.get("name") in _ALIAS_TAGS and value and value != name and value not in values:
            values.append(value)
    return tuple(values)


def _parse_cvss(item: Element) -> float | None:
    # Prefer CVSS v3; fall back to v2. Nessus gives one score per item, not per CVE.
    for tag in ("cvss3_base_score", "cvss_base_score"):
        score = to_score(item.findtext(tag))
        if score is not None:
            return score
    return None
