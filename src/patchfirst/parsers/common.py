"""Helpers shared by the scanner parsers."""

import re
import unicodedata
from collections.abc import Iterable, Iterator
from datetime import date, datetime
from pathlib import Path
from xml.etree.ElementTree import Element

import defusedxml.ElementTree as ET
from defusedxml import DefusedXmlException

from patchfirst.models import ScanParseError

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def stream_xml(path: Path) -> Iterator[tuple[str, Element]]:
    """Yield ("start" | "end", element) events from an untrusted XML file.

    DTDs and entities are rejected (XXE / entity expansion). Any XML problem is raised as
    ScanParseError. A missing or unreadable file still raises OSError for the caller.
    """
    try:
        with open(path, "rb") as fh:
            yield from ET.iterparse(fh, events=("start", "end"), forbid_dtd=True)
    except ET.ParseError as exc:
        raise ScanParseError(f"Malformed XML: {exc}") from exc
    except DefusedXmlException as exc:
        raise ScanParseError(f"Refusing to parse file with unsafe XML construct: {exc}") from exc


MAX_SOLUTION_LEN = 1000


def clean_solution(value: str | None) -> str:
    """Remediation text from a scan: control characters become spaces, ends trimmed, length capped.

    The text is untrusted. It is only ever shown or compared, never interpreted.
    """
    text = "".join(" " if unicodedata.category(ch) == "Cc" else ch for ch in value or "")
    return text.strip()[:MAX_SOLUTION_LEN]


def clean_cves(values: Iterable[str | None]) -> list[str]:
    """Normalise to upper case, drop anything that is not a CVE id, keep order, deduplicate."""
    cves: list[str] = []
    for value in values:
        cve = (value or "").strip().upper()
        if _CVE_RE.match(cve) and cve not in cves:
            cves.append(cve)
    return cves


_MONTHS = {
    name: number
    for number, name in enumerate(
        ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1
    )
}
# "Wed Mar 23 15:07:52 2022" (strftime "%a %b %d %H:%M:%S %Y"; the day may be space-padded).
_CTIME_RE = re.compile(r"^[A-Za-z]{3}\s+([A-Za-z]{3})\s+(\d{1,2})\s+\d{1,2}:\d{2}:\d{2}\s+(\d{4})$")


def parse_ctime_date(value: str | None) -> date | None:
    """The date of a "Wed Mar 23 15:07:52 2022" stamp, or None if it does not look like one.

    Parsed by hand instead of strptime: %a and %b follow the machine's locale, which would
    break on a non-English system. The time of day and any zone are ignored.
    """
    match = _CTIME_RE.match((value or "").strip())
    if match is None:
        return None
    month = _MONTHS.get(match.group(1).lower())
    if month is None:
        return None
    try:
        return date(int(match.group(3)), month, int(match.group(2)))
    except ValueError:
        return None


def parse_scan_date(value: str | None) -> date | None:
    """The calendar date of a scanner timestamp (ISO 8601 or ctime style), or None.

    Only the date is kept, as written: a "Z" or "+02:00" suffix is not converted.
    """
    text = (value or "").strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text).date()
    except ValueError:
        return parse_ctime_date(text)


def to_int(value: str | None) -> int:
    try:
        return int(value) if value is not None else 0
    except ValueError:
        return 0


def to_score(value: str | None) -> float | None:
    """Parse a CVSS-style score; None if missing, not a number or outside 0-10."""
    try:
        score = float(value) if value is not None else None
    except ValueError:
        return None
    return score if score is not None and 0.0 <= score <= 10.0 else None
