"""Prioritisation: tiers first, then EPSS / CVSS / exposure inside a tier.

Tiers (decided by the finding's *worst* CVE):
  1  in CISA KEV and the host is internet-facing
  2  in CISA KEV
  3  EPSS at or above the threshold (default 10%) *and* a CVSS of at least 4.0 (or, without a
     CVSS score, a scanner severity of at least medium), or no CVE but scanner severity "critical"
  4  everything else

KEV is never gated: a KEV finding is tier 1/2 whatever the scanner calls it. EPSS is different:
generic CVEs (ICMP timestamps, say) can carry a high EPSS while the scanner rates them low, and
they should not crowd out real problems, so a high EPSS alone does not make tier 3.

Findings without a CVE have no KEV/EPSS data, yet some of the worst problems (unsupported OS,
default credentials, open shares) never get a CVE, so a critical one is not buried in tier 4.
Inside tiers 1, 2 and 4 results are sorted by EPSS, then CVSS. Tier 3 sorts by EPSS bucket (EPSS
rounded down to 10 percentage points), then CVSS, then the raw EPSS, so that a 97.7% backdoor with
CVSS 9.8 is not placed below a 99.9% protocol-version finding with CVSS 5.9.
Every result carries a human-readable `reason`. All tunable numbers live in Thresholds.
"""

from collections.abc import Collection
from dataclasses import dataclass, replace

from patchfirst.exposure import ExposedHosts
from patchfirst.feeds.epss import EpssScore, EpssScores
from patchfirst.feeds.kev import KevCatalog, KevEntry
from patchfirst.models import SEVERITY_LEVELS, Enriched, Finding


@dataclass(frozen=True)
class Thresholds:
    """Everything tunable about the scoring, in one place."""

    epss_tier3: float = 0.10  # EPSS at or above this puts a non-KEV finding in tier 3 ...
    min_cvss_tier3: float = 4.0  # ... provided its CVSS is at least this (inclusive) ...
    # ... or, when the scan gives no CVSS score at all, its scanner severity is at least this.
    no_cvss_tier3_severity: str = "medium"
    # A finding without any CVE at or above this scanner severity also goes to tier 3.
    no_cve_tier3_severity: str = "critical"


TIER_EXPOSED_KEV = 1
TIER_KEV = 2
TIER_EPSS = 3
TIER_OTHER = 4

_TIER_BASE = 1000  # score = (5 - tier) * 1000 + EPSS in percent, so tiers never overlap


def rank_findings(
    findings: list[Finding],
    kev: KevCatalog,
    epss: EpssScores,
    exposed_hosts: ExposedHosts | Collection[str] = (),
    thresholds: Thresholds = Thresholds(),  # noqa: B008
) -> list[Enriched]:
    """Merge duplicates, enrich with KEV/EPSS, and return findings most urgent first.

    Duplicates: findings on the same host whose worst CVE is the same are merged into one
    (CVE lists are combined). Findings without a CVE merge only if host, port, protocol and
    scanner id all match.
    """
    exposed = (
        exposed_hosts
        if isinstance(exposed_hosts, ExposedHosts)
        else ExposedHosts.from_entries(exposed_hosts)
    )
    merged: dict[tuple, tuple[Finding, str | None, int, set[tuple[int, str]]]] = {}
    for finding in findings:
        worst = _worst_cve(finding.cves, kev, epss)
        if worst is not None:
            key = (finding.host.lower(), worst)
        else:
            key = (finding.host.lower(), finding.port, finding.protocol, finding.scanner_id)
        if key in merged:
            first, first_worst, count, ports = merged[key]
            ports.add((finding.port, finding.protocol))
            merged[key] = (_merge(first, finding), first_worst, count + 1, ports)
        else:
            merged[key] = (finding, worst, 1, {(finding.port, finding.protocol)})

    results = [
        _enrich(
            finding,
            worst,
            count,
            tuple(sorted((p for p in ports if p[0]), key=_port_order)),
            kev,
            epss,
            exposed.matches(finding.host_names()),
            thresholds,
        )
        for finding, worst, count, ports in merged.values()
    ]
    results.sort(key=_sort_key)
    return results


@dataclass(frozen=True, slots=True)
class FilterResult:
    kept: list[Enriched]
    hidden_info: int  # informational findings hidden because --include-info was not given
    hidden_below_min: int  # findings hidden by --min-severity


def filter_by_severity(
    results: list[Enriched], *, include_info: bool = False, min_severity: str | None = None
) -> FilterResult:
    """Hide informational findings (unless include_info) and those below min_severity.

    Only tier 4 can be hidden. Anything in KEV (tiers 1-2) always stays, whatever label the
    scanner gave it: exploitation data outranks the scanner's own opinion. So does tier 3: a high
    EPSS that the scanner also rates medium or worse, and critical findings without a CVE. A high
    EPSS on something the scanner rates low is tier 4 and can be hidden like any other.
    """
    cutoff = max(
        _severity_rank(min_severity) if min_severity else 0,
        0 if include_info else _severity_rank("low"),
    )
    kept: list[Enriched] = []
    hidden_info = hidden_below_min = 0
    for item in results:
        severity = item.finding.scanner_severity
        if item.tier < TIER_OTHER or _severity_rank(severity) >= cutoff:
            kept.append(item)
        elif severity == "info" and not include_info:
            hidden_info += 1
        else:
            hidden_below_min += 1
    return FilterResult(kept, hidden_info, hidden_below_min)


def _port_order(port: tuple[int, str]) -> tuple[bool, int, str]:
    # TCP first (the common case), then other protocols; each by port number.
    number, protocol = port
    return (protocol not in ("", "tcp"), number, protocol)


def _worst_cve(cves: list[str], kev: KevCatalog, epss: EpssScores) -> str | None:
    """The CVE that decides the finding's rank: KEV first, then highest EPSS (first wins ties)."""
    if not cves:
        return None

    def badness(cve: str) -> tuple[bool, float]:
        score = epss.get(cve)
        return (cve in kev, score.epss if score else -1.0)

    return max(cves, key=badness)


def _merge(first: Finding, other: Finding) -> Finding:
    cves = list(dict.fromkeys([*first.cves, *other.cves]))
    scores = [s for s in (first.cvss, other.cvss) if s is not None]
    severity = max(first.scanner_severity, other.scanner_severity, key=_severity_rank)
    return replace(
        first,
        cves=cves,
        cvss=max(scores) if scores else None,
        scanner_severity=severity,
        # Plugins that report the same CVE can word the fix differently; the first text wins.
        solution=first.solution or other.solution,
    )


def _severity_rank(label: str) -> int:
    return SEVERITY_LEVELS.index(label) if label in SEVERITY_LEVELS else 0


def _passes_cvss_gate(finding: Finding, thresholds: Thresholds) -> bool:
    """Does the scanner agree that this is more than a low-risk finding? (tier 3 via EPSS only)"""
    if finding.cvss is not None:
        return finding.cvss >= thresholds.min_cvss_tier3
    return _severity_rank(finding.scanner_severity) >= _severity_rank(
        thresholds.no_cvss_tier3_severity
    )


def _epss_held_back(
    finding: Finding,
    kev_entry: KevEntry | None,
    epss_score: EpssScore | None,
    thresholds: Thresholds,
) -> bool:
    """High EPSS, not in KEV, but the scanner rates the finding low: tier 4 instead of 3."""
    return (
        kev_entry is None
        and epss_score is not None
        and epss_score.epss >= thresholds.epss_tier3
        and not _passes_cvss_gate(finding, thresholds)
    )


def _is_critical_without_cve(finding: Finding, thresholds: Thresholds) -> bool:
    return _severity_rank(finding.scanner_severity) >= _severity_rank(
        thresholds.no_cve_tier3_severity
    )


def _enrich(
    finding: Finding,
    cve: str | None,
    occurrences: int,
    ports: tuple[tuple[int, str], ...],
    kev: KevCatalog,
    epss: EpssScores,
    exposed: bool,
    thresholds: Thresholds,
) -> Enriched:
    kev_entry = kev.get(cve) if cve else None
    epss_score = epss.get(cve) if cve else None
    in_kev = kev_entry is not None

    if in_kev and exposed:
        tier = TIER_EXPOSED_KEV
    elif in_kev:
        tier = TIER_KEV
    elif (
        epss_score is not None
        and epss_score.epss >= thresholds.epss_tier3
        and _passes_cvss_gate(finding, thresholds)
    ):
        tier = TIER_EPSS
    elif cve is None and _is_critical_without_cve(finding, thresholds):
        tier = TIER_EPSS  # tier 3; sorts after CVEs with a real EPSS score (score has no EPSS part)
    else:
        tier = TIER_OTHER

    score = (5 - tier) * _TIER_BASE + (epss_score.epss * 100 if epss_score else 0.0)
    return Enriched(
        finding=finding,
        cve=cve,
        epss=epss_score.epss if epss_score else None,
        epss_percentile=epss_score.percentile if epss_score else None,
        in_kev=in_kev,
        kev_date_added=kev_entry.date_added if kev_entry else None,
        kev_known_ransomware=kev_entry.known_ransomware if kev_entry else False,
        exposed=exposed,
        score=round(score, 3),
        tier=tier,
        reason=_reason(finding, cve, kev_entry, epss_score, exposed, thresholds),
        occurrences=occurrences,
        ports=ports,
    )


def _epss_bucket(epss: float | None) -> int:
    """EPSS rounded down to 10 percentage points: 0.97 -> 9, 0.5 -> 5. -1 when there is no score.

    Computed on whole percent so that 0.3 lands in bucket 3 whatever float noise says.
    """
    if epss is None:
        return -1
    return min(int(round(epss * 100, 6) // 10), 9)


def _sort_key(item: Enriched) -> tuple:
    # Most urgent first: tier, then EPSS, CVSS, exposure, scanner severity.
    # Host and CVE make the order fully deterministic.
    cvss = -(item.finding.cvss if item.finding.cvss is not None else -1.0)
    if item.tier == TIER_EPSS:
        # Tier 3 is the long middle of the list, where EPSS values like 99.9% and 97.7% are
        # statistical noise next to a CVSS 9.8 vs 5.9. So: EPSS bucket, then CVSS, then raw EPSS.
        # No-CVE criticals have no EPSS (bucket -1) and still come last.
        lead = (-_epss_bucket(item.epss), cvss, -(item.epss or 0.0))
    else:
        lead = (-item.score, cvss, 0.0)
    return (
        item.tier,
        *lead,
        not item.exposed,
        -_severity_rank(item.finding.scanner_severity),
        item.finding.host,
        item.cve or "",
    )


def _percent(value: float) -> str:
    if value >= 0.01:
        return f"{value * 100:.0f}%"
    pct = f"{value * 100:.1f}%"
    return "<0.1%" if pct == "0.0%" and value > 0 else pct


def _reason(
    finding: Finding,
    cve: str | None,
    kev_entry: KevEntry | None,
    epss_score: EpssScore | None,
    exposed: bool,
    thresholds: Thresholds,
) -> str:
    if cve is None:
        if _is_critical_without_cve(finding, thresholds):
            parts = [
                f"No CVE, but the scanner rates it {finding.scanner_severity} "
                "(e.g. unsupported OS or default credentials)"
            ]
        else:
            parts = [f"No CVE, ranked by scanner severity ({finding.scanner_severity})"]
        if exposed:
            parts.append("host marked internet-facing")
        return ", ".join(parts) + "."

    parts = []
    if kev_entry is not None:
        since = f" since {kev_entry.date_added.isoformat()}" if kev_entry.date_added else ""
        ransomware = " (known ransomware use)" if kev_entry.known_ransomware else ""
        parts.append(f"In CISA KEV{since}{ransomware}")
    else:
        parts.append("Not in CISA KEV")

    if epss_score is None:
        parts.append("no EPSS score available")
    elif _epss_held_back(finding, kev_entry, epss_score, thresholds):
        parts.append(
            f"EPSS {_percent(epss_score.epss)}, but the scanner rates it low (often a generic CVE)"
        )
    else:
        text = f"EPSS {_percent(epss_score.epss)}"
        if kev_entry is None:
            limit = _percent(thresholds.epss_tier3)
            relation = "at or above" if epss_score.epss >= thresholds.epss_tier3 else "below"
            text += f" ({relation} the {limit} threshold)"
        parts.append(text)

    if exposed:
        parts.append("host marked internet-facing")
    reason = ", ".join(parts) + "."
    if len(finding.cves) > 1:
        reason += f" Worst of {len(finding.cves)} CVEs ({cve})."
    return reason
