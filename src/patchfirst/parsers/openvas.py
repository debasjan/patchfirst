"""Parser for OpenVAS / Greenbone XML reports (GMP `get_reports` output).

Layout handled: <get_reports_response> or <report> as root, results at
report/report/results/result (the exact nesting does not matter: every <result> is read).
"""

import re
from datetime import date
from pathlib import Path
from xml.etree.ElementTree import Element

from patchfirst.models import Finding, ScanParseError, ScanReport
from patchfirst.parsers.common import (
    clean_cves,
    clean_solution,
    parse_scan_date,
    stream_xml,
    to_score,
)

ROOT_TAGS = frozenset({"get_reports_response", "report"})

# "445/tcp", "general/tcp", and the older "microsoft-ds (445/tcp)" form.
_PORT_RE = re.compile(r"(\d+|general)/([A-Za-z0-9_-]+)")
_THREAT = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "log": "info",
    "false positive": "info",
}


def parse_openvas(path: Path) -> list[Finding]:
    """Parse an OpenVAS/Greenbone XML report into findings (see parse_openvas_report)."""
    return parse_openvas_report(path).findings


def parse_openvas_report(path: Path) -> ScanReport:
    """Parse an OpenVAS/Greenbone XML report into findings plus the scan date.

    The scan date is <scan_end>; when that is missing or empty (a scan still running) the
    report's <timestamp> is used. Raises ScanParseError for malformed or unsafe XML or a wrong
    root element. Results without a host or an NVT oid are skipped.
    """
    findings: list[Finding] = []
    scan_end: date | None = None
    timestamp: date | None = None
    first = True
    for event, elem in stream_xml(path):
        if event == "start":
            if first:
                first = False
                if elem.tag not in ROOT_TAGS:
                    raise ScanParseError(f"Not an OpenVAS report (root element <{elem.tag}>).")
        elif elem.tag == "result":
            finding = _parse_result(elem)
            if finding is not None:
                findings.append(finding)
            elem.clear()
        elif elem.tag == "scan_end":
            scan_end = _oldest(scan_end, parse_scan_date(elem.text))
        elif elem.tag == "timestamp":
            timestamp = _oldest(timestamp, parse_scan_date(elem.text))
    return ScanReport(findings, scan_end or timestamp)


def _oldest(current: date | None, new: date | None) -> date | None:
    # A file with several reports is dated by its oldest one, the conservative choice.
    if new is None:
        return current
    return new if current is None or new < current else current


def _parse_result(result: Element) -> Finding | None:
    # <host>192.0.2.10<asset .../><hostname>..</hostname></host>: the address is the text node.
    host = (result.findtext("host") or "").strip()
    nvt = result.find("nvt")
    oid = ((nvt.get("oid") if nvt is not None else None) or "").strip()
    if not host or not oid:
        return None

    port, protocol = _parse_port(result.findtext("port"))
    result_score = to_score(result.findtext("severity"))
    # The NVT's own base score is what the scanner thinks the vulnerability is worth;
    # the result severity is the fallback when an NVT carries none.
    cvss = to_score(nvt.findtext("cvss_base"))
    if cvss is None:
        cvss = result_score
    hostname = (result.findtext("host/hostname") or "").strip()
    cves = clean_cves(
        ref.get("id")
        for ref in nvt.iterfind("refs/ref")
        if (ref.get("type") or "").lower() == "cve"
    )
    return Finding(
        host=host,
        port=port,
        protocol=protocol,
        scanner_id=oid,
        # nvt/name is the canonical test name; result/name normally equals it, but exports
        # that were post-processed (e.g. anonymised) can carry something else there.
        title=(nvt.findtext("name") or result.findtext("name") or "").strip(),
        cves=cves,
        cvss=cvss,
        scanner_severity=_severity_label(result_score, result.findtext("threat")),
        source="openvas",
        # The address is the host text; the hostname (if the scanner resolved one) is an alias.
        aliases=(hostname,) if hostname and hostname != host else (),
        # <nvt><solution type="VendorFix|Workaround|Mitigation|WillNotFix|...">text</solution>
        solution=clean_solution(nvt.findtext("solution")),
    )


def _parse_port(text: str | None) -> tuple[int, str]:
    match = _PORT_RE.search(text or "")
    if match is None:
        return 0, ""
    number, protocol = match.groups()
    return (int(number) if number.isdigit() else 0), protocol.lower()


def _severity_label(score: float | None, threat: str | None) -> str:
    # Prefer the numeric score (standard CVSS v3 bands) so labels line up with Nessus;
    # fall back to the threat text when the score is missing or invalid (e.g. -1).
    if score is not None:
        if score == 0:
            return "info"
        if score < 4.0:
            return "low"
        if score < 7.0:
            return "medium"
        if score < 9.0:
            return "high"
        return "critical"
    return _THREAT.get((threat or "").strip().lower(), "info")
