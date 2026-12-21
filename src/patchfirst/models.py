"""Core data model shared by parsers, scoring and output."""

from dataclasses import dataclass, field
from datetime import date
from typing import Literal

Source = Literal["nessus", "openvas"]

# Scanner severities are normalised to these labels so both scanners compare equally.
SEVERITY_LEVELS = ("info", "low", "medium", "high", "critical")


class ScanParseError(Exception):
    """The input file is not a usable scan report (malformed, hostile or wrong format)."""


class FeedError(Exception):
    """A public feed (EPSS, KEV) could not be downloaded, read or understood."""


def normalize_host(name: str) -> str:
    """Canonical form for comparing host names and IPs: trimmed, lower case, no trailing dot."""
    return name.strip().lower().rstrip(".")


@dataclass(frozen=True, slots=True)
class Finding:
    """One scanner result, normalised across scanners."""

    host: str
    port: int  # 0 means "host-level" (no specific port)
    protocol: str
    scanner_id: str  # Nessus pluginID / OpenVAS NVT oid
    title: str
    cves: list[str] = field(default_factory=list)
    cvss: float | None = None
    scanner_severity: str = "info"  # one of SEVERITY_LEVELS
    source: Source = "nessus"
    # Other names this host has in the scan (IP address, FQDN), used to match --exposed entries.
    aliases: tuple[str, ...] = ()
    # The scanner's remediation text ("" when it gives none), capped at MAX_SOLUTION_LEN.
    solution: str = ""

    def host_names(self) -> frozenset[str]:
        """Every normalised name or address the scan knows this host by, `host` included."""
        return frozenset(n for n in map(normalize_host, (self.host, *self.aliases)) if n)


@dataclass(frozen=True, slots=True)
class ScanReport:
    """A parsed scan file: its findings and when the scan finished (None if the file omits it)."""

    findings: list[Finding]
    # A calendar date only, exactly as the scanner wrote it: no time zone is guessed (Nessus
    # writes local time without a zone), so it can be off by a day against UTC.
    scan_date: date | None = None


@dataclass(frozen=True, slots=True)
class Enriched:
    """A (possibly merged) finding plus threat intelligence and its priority."""

    finding: Finding
    cve: str | None  # the worst CVE of the finding; None if the scanner gave no CVE
    epss: float | None
    epss_percentile: float | None
    in_kev: bool
    kev_date_added: date | None
    kev_known_ransomware: bool
    exposed: bool
    score: float  # higher = more urgent; see scoring.py
    tier: int  # 1 (patch first) .. 4
    reason: str
    occurrences: int = 1  # how many raw scanner findings were merged into this one
    # Every distinct (port, protocol) of the merged findings: TCP first, then by number.
    # Host-level entries (port 0) are left out; 53/tcp and 53/udp stay separate.
    ports: tuple[tuple[int, str], ...] = ()
