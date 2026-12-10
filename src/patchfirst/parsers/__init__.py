"""Scanner file parsers and format auto-detection (by content, never by extension)."""

from contextlib import closing
from pathlib import Path

from patchfirst.models import Finding, ScanParseError, Source
from patchfirst.parsers.common import stream_xml
from patchfirst.parsers.nessus import ROOT_TAG as NESSUS_ROOT
from patchfirst.parsers.nessus import parse_nessus
from patchfirst.parsers.openvas import ROOT_TAGS as OPENVAS_ROOTS
from patchfirst.parsers.openvas import parse_openvas

__all__ = ["detect_format", "parse_nessus", "parse_openvas", "parse_scan"]


def detect_format(path: Path) -> Source:
    """Identify the scanner format from the XML root element only (cheap, streaming)."""
    with closing(stream_xml(path)) as events:
        for event, elem in events:
            if event != "start":
                continue
            if elem.tag == NESSUS_ROOT:
                return "nessus"
            if elem.tag in OPENVAS_ROOTS:
                return "openvas"
            raise ScanParseError(
                f"Unrecognised scan format (root element <{elem.tag}>). "
                "Supported: Nessus v2 (.nessus) and OpenVAS/Greenbone XML."
            )
    raise ScanParseError("Empty file.")


def parse_scan(path: Path) -> list[Finding]:
    """Detect the format of a scan file and parse it."""
    if detect_format(path) == "nessus":
        return parse_nessus(path)
    return parse_openvas(path)
