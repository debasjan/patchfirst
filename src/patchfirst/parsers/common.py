"""Helpers shared by the scanner parsers."""

import re
from collections.abc import Iterable, Iterator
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


def clean_cves(values: Iterable[str | None]) -> list[str]:
    """Normalise to upper case, drop anything that is not a CVE id, keep order, deduplicate."""
    cves: list[str] = []
    for value in values:
        cve = (value or "").strip().upper()
        if _CVE_RE.match(cve) and cve not in cves:
            cves.append(cve)
    return cves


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
