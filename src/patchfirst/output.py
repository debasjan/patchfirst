"""Rendering of ranked results: rich table, CSV, JSON.

Scanner output is untrusted text. Before it reaches a terminal or a spreadsheet, control
characters are stripped (no terminal escape sequences), the rich table never interprets
markup in it, and CSV cells that a spreadsheet could take for a formula are neutralised.
"""

import csv
import io
import json
import textwrap
import unicodedata
from dataclasses import dataclass
from datetime import UTC, date, datetime

from rich import box
from rich.table import Table
from rich.text import Text

from patchfirst.feeds.epss import EPSS_URL, EpssScores
from patchfirst.feeds.kev import KEV_URL, KevCatalog
from patchfirst.freshness import Freshness, FreshnessLine, assess, to_date
from patchfirst.grouping import FixGroup
from patchfirst.models import Enriched, Finding

CSV_COLUMNS = (
    "rank",
    "tier",
    "cve",
    "all_cves",
    "title",
    "host",
    "ports",
    "cvss",
    "epss",
    "epss_percentile",
    "in_kev",
    "kev_date_added",
    "kev_known_ransomware",
    "exposed",
    "scanner_severity",
    "scanner_id",
    "source",
    "occurrences",
    "score",
    "reason",
)
_TEXT_COLUMNS = frozenset({"cve", "all_cves", "title", "host", "scanner_id", "reason"})
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


@dataclass(frozen=True, slots=True)
class Summary:
    raw_findings: int  # as reported by the scanner
    unique_findings: int  # after merging duplicates
    in_kev: int  # among the unique findings
    shown: int
    hidden_info: int = 0
    hidden_below_min: int = 0
    min_severity: str | None = None
    warnings: tuple[str, ...] = ()  # about the report as a whole; they never change the ranking
    fix_groups: int | None = None  # set with --group-by-fix: how many distinct fixes there are

    def line(self) -> str:
        parts = [f"{self.raw_findings:,} findings"]
        if self.unique_findings != self.raw_findings:
            parts.append(f"{self.unique_findings:,} unique")
        if self.fix_groups is not None:
            parts.append(f"{self.fix_groups:,} fixes")
        parts.append(f"{self.in_kev:,} in KEV")
        parts.append(f"top {self.shown:,} shown")
        return " → ".join(parts)

    def notes(self) -> list[str]:
        """What was filtered out, so the user is never left wondering where findings went."""
        notes = []
        if self.hidden_info:
            n = self.hidden_info
            notes.append(
                f"{n:,} informational finding{'s' if n != 1 else ''} hidden (use --include-info)"
            )
        if self.hidden_below_min:
            n = self.hidden_below_min
            notes.append(
                f"{n:,} finding{'s' if n != 1 else ''} below --min-severity "
                f"{self.min_severity} hidden. Tier 1-3 findings are never hidden."
            )
        return notes


def summarize(
    raw_findings: int,
    results: list[Enriched],
    shown: int,
    hidden_info: int = 0,
    hidden_below_min: int = 0,
    min_severity: str | None = None,
    warnings: tuple[str, ...] = (),
    fix_groups: int | None = None,
) -> Summary:
    """`results` are the findings that passed the filters; hidden ones are only counted."""
    return Summary(
        raw_findings=raw_findings,
        unique_findings=len(results) + hidden_info + hidden_below_min,
        in_kev=sum(1 for r in results if r.in_kev),
        shown=shown,
        hidden_info=hidden_info,
        hidden_below_min=hidden_below_min,
        min_severity=min_severity,
        warnings=warnings,
        fix_groups=fix_groups,
    )


NO_CVE_WARNING = (
    "No CVE references found in this report. EPSS/KEV prioritization is not possible; "
    "results are ordered by scanner severity only."
)


def report_warnings(findings: list[Finding]) -> tuple[str, ...]:
    """Warnings about the scan file as a whole. Tiers and sorting are not affected by them."""
    if findings and not any(f.cves for f in findings):
        return (NO_CVE_WARNING,)
    return ()


# Where each source is credited. The page URLs are the human-readable ones; feed_url is the file
# PatchFirst actually downloads.
KEV_PAGE_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
EPSS_PAGE_URL = "https://www.first.org/epss"


def feed_date(value: datetime | None) -> str:
    """The date of a feed as shown to the user, or "unknown date"."""
    return value.date().isoformat() if value else "unknown date"


def attribution_line(kev_date: str, epss_date: str) -> str:
    """One line crediting both data sources; the dates say how fresh the data is."""
    return f"Data: CISA KEV ({kev_date}), EPSS by FIRST.org ({epss_date}) – see {EPSS_PAGE_URL}"


def data_line(kev: KevCatalog, epss: EpssScores) -> str:
    return attribution_line(feed_date(kev.date_released), feed_date(epss.score_date))


def sources(kev: KevCatalog, epss: EpssScores) -> list[dict]:
    return [
        {
            "name": "CISA KEV",
            "date": _iso_date(kev.date_released),
            "url": KEV_PAGE_URL,
            "feed_url": KEV_URL,
        },
        {
            "name": "EPSS (FIRST.org)",
            "date": _iso_date(epss.score_date),
            "url": EPSS_PAGE_URL,
            "feed_url": EPSS_URL,
        },
    ]


def feed_metadata(kev: KevCatalog, epss: EpssScores) -> dict:
    return {
        "kev": {
            "catalog_version": kev.catalog_version,
            "date_released": _iso(kev.date_released),
            "entries": len(kev),
            "fetched_at": _iso(kev.fetched_at),
            "stale": kev.stale,
        },
        "epss": {
            "model_version": epss.model_version,
            "score_date": _iso(epss.score_date),
            "fetched_at": _iso(epss.fetched_at),
            "stale": epss.stale,
        },
    }


# --- table ---------------------------------------------------------------------------------


def render_table(results: list[Enriched]) -> Table:
    # SIMPLE_HEAD has no vertical rules, so the table fits a 120-column terminal.
    table = Table(box=box.SIMPLE_HEAD, header_style="bold", pad_edge=False, collapse_padding=True)
    table.add_column("#", justify="right", no_wrap=True)
    table.add_column("Tier", justify="right", no_wrap=True)
    table.add_column("CVE", no_wrap=True)
    table.add_column("Title", overflow="fold", min_width=10)
    # Host may wrap between its parts ("10.0.0.1:80," / "443/udp") but a part is never broken in the
    # middle: the column is at least as wide as its longest part. Title and Why give way instead.
    host_labels = [clean(_host_label(item)) for item in results]
    longest_part = max((len(part) for label in host_labels for part in label.split()), default=4)
    table.add_column("Host", min_width=max(4, longest_part), overflow="ellipsis")
    table.add_column("CVSS", justify="right", no_wrap=True)
    table.add_column("EPSS", justify="right", no_wrap=True)
    table.add_column("KEV", no_wrap=True)
    table.add_column("Why", overflow="fold", min_width=8)
    for rank, item in enumerate(results, start=1):
        f = item.finding
        table.add_row(
            str(rank),
            Text(str(item.tier), style="bold red" if item.tier <= 2 else ""),
            Text(_cve_label(item)),
            Text(clean(f.title)),
            Text(host_labels[rank - 1]),
            Text("-" if f.cvss is None else f"{f.cvss:.1f}"),
            Text("-" if item.epss is None else _percent(item.epss)),
            Text(_kev_label(item), style="bold red" if item.in_kev else ""),
            Text(clean(item.reason)),
        )
    return table


NO_SOLUTION_LABEL = "(no remediation text)"
_FIX_TEXT_LIMIT = 160  # the table shows the start of long remediation text; CSV/JSON have it all


def render_fix_table(groups: list[FixGroup]) -> Table:
    """One row per fix. Works at any width: the long columns fold instead of the layout changing."""
    table = Table(box=box.SIMPLE_HEAD, header_style="bold", pad_edge=False, collapse_padding=True)
    table.add_column("#", justify="right", no_wrap=True)
    table.add_column("Tier", justify="right", no_wrap=True)
    table.add_column("Fix", overflow="fold", min_width=16)
    table.add_column("Findings", justify="right", no_wrap=True)
    table.add_column("Hosts", justify="right", no_wrap=True)
    table.add_column("CVEs", justify="right", no_wrap=True)
    table.add_column("KEV", justify="right", no_wrap=True)
    table.add_column("EPSS", justify="right", no_wrap=True)
    table.add_column("Worst finding", overflow="fold", min_width=12)
    for rank, group in enumerate(groups, start=1):
        best = group.best
        table.add_row(
            str(rank),
            Text(str(group.tier), style="bold red" if group.tier <= 2 else ""),
            Text(_fix_label(group)),
            str(len(group.items)),
            str(len(group.hosts)),
            str(len(group.cves)),
            Text(
                str(group.in_kev) if group.in_kev else "-", style="bold red" if group.in_kev else ""
            ),
            Text("-" if group.max_epss is None else _percent(group.max_epss)),
            Text(clean(f"{_cve_label(best)}: {best.finding.title}")),
        )
    return table


def _fix_label(group: FixGroup) -> str:
    if group.key is None:
        return f"{NO_SOLUTION_LABEL} {clean(group.best.finding.title)}"
    text = clean(group.solution)
    return text if len(text) <= _FIX_TEXT_LIMIT else text[: _FIX_TEXT_LIMIT - 1] + "…"


NARROW_BELOW = 100  # terminals narrower than this get the two-line layout instead of the table
_NARROW_INDENT = 5  # the Why lines are indented under the rank and tier
_MIN_TITLE = 12  # a title squeezed below this moves to its own line


class NarrowList:
    """Two lines per finding, for terminals too narrow for the full table.

    Line 1: rank, tier, CVE, host(:ports), CVSS, EPSS, KEV, then the title (cut with an ellipsis
    when it does not fit; CSV and JSON have the full text). Line 2 and on: the Why text, indented.
    Nothing from the scan is interpreted as markup, and an address is never split.
    """

    def __init__(self, results: list[Enriched]) -> None:
        self.results = results

    def __rich_console__(self, console, options):
        width = options.max_width
        cves = [_cve_label(item) for item in self.results]
        hosts = [clean(_host_label(item)) for item in self.results]
        cve_w = max([3, *map(len, cves)])
        host_w = max([4, *map(len, hosts)])
        fixed = f" #  T  {'CVE':<{cve_w}}  {'Host':<{host_w}}  CVSS  EPSS  KEV  "
        yield Text(f"{fixed}Title"[:width], style="bold")
        yield Text("─" * min(width, len(fixed) + 5), style="dim")
        for rank, (item, cve, host) in enumerate(zip(self.results, cves, hosts, strict=True), 1):
            f = item.finding
            cvss = "-" if f.cvss is None else f"{f.cvss:.1f}"
            epss = "-" if item.epss is None else _percent(item.epss)
            line = Text(f"{rank:>2}  ")
            line.append(str(item.tier), style="bold red" if item.tier <= 2 else "")
            line.append(f"  {cve:<{cve_w}}  {host:<{host_w}}  {cvss:>4}  {epss:>4}  ")
            line.append(f"{_kev_label(item):<3}", style="bold red" if item.in_kev else "")
            line.append("  ")
            title = clean(f.title)
            room = width - len(line.plain)
            if room >= _MIN_TITLE:
                shown = title if len(title) <= room else title[: room - 1] + "…"
                line.append(shown, style="bold")
                title_line = None
            else:  # a very long host leaves no room: the title gets a line of its own
                title_line = title
            yield line
            indent = " " * _NARROW_INDENT
            if title_line is not None:
                for part in textwrap.wrap(
                    title_line, width - _NARROW_INDENT, break_long_words=False
                ):
                    yield Text(indent + part, style="bold")
            for part in textwrap.wrap(
                clean(item.reason), width - _NARROW_INDENT, break_long_words=False
            ):
                yield Text(indent + part, style="dim")


def render_results(results: list[Enriched], width: int):
    """The full table on a wide terminal, the two-line list on a narrow one."""
    return NarrowList(results) if width < NARROW_BELOW else render_table(results)


LEVEL_STYLE = {None: "dim", "warning": "yellow", "critical": "bold red"}


def freshness_text(freshness: Freshness) -> list[Text]:
    """The three Scan / EPSS / KEV lines, then one line per warning, coloured by severity."""
    lines = [_freshness_line(line) for line in freshness.lines]
    lines += [Text(w.text, style=LEVEL_STYLE[w.level]) for w in freshness.warnings]
    return lines


def _freshness_line(line: FreshnessLine) -> Text:
    return Text(f"{line.label + ':':<6}{line.text}", style=LEVEL_STYLE[line.level])


def _cve_label(item: Enriched) -> str:
    if item.cve is None:
        return "no CVE"
    extra = len(item.finding.cves) - 1
    return f"{item.cve} (+{extra})" if extra > 0 else item.cve


def _host_label(item: Enriched) -> str:
    # One folding column (no separate Ports column) keeps the table within 120 columns.
    ports = ports_label(_ports(item))
    return f"{item.finding.host}:{ports}" if ports else item.finding.host


def _ports(item: Enriched) -> tuple[tuple[int, str], ...]:
    # rank_findings always fills item.ports; the fallback covers hand-built results.
    f = item.finding
    return item.ports or (((f.port, f.protocol),) if f.port else ())


def _port_text(port: int, protocol: str) -> str:
    """TCP is the default and stays bare; anything else gets its protocol: 53/udp."""
    return str(port) if protocol in ("", "tcp") else f"{port}/{clean(protocol)}"


def ports_label(ports: tuple[tuple[int, str], ...], shown: int = 2) -> str:
    """The first few ports, then how many more: "80, 443, 53/udp (+2)". "" for none."""
    label = ", ".join(_port_text(p, proto) for p, proto in ports[:shown])
    return f"{label} (+{len(ports) - shown})" if len(ports) > shown else label


def _kev_label(item: Enriched) -> str:
    # Ransomware use is spelled out in the reason text and in the CSV/JSON fields.
    return "yes" if item.in_kev else "-"


def _percent(value: float) -> str:
    return f"{value * 100:.0f}%" if value >= 0.01 else f"{value * 100:.1f}%"


# --- CSV / JSON --------------------------------------------------------------------------------


def to_csv(results: list[Enriched]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for rank, item in enumerate(results, start=1):
        record = _record(rank, item)
        record["ports"] = ports_label(_ports(item))  # shortened here, the full list is in JSON
        writer.writerow([_csv_cell(col, record[col]) for col in CSV_COLUMNS])
    return buffer.getvalue()


FIX_CSV_COLUMNS = (
    "rank",
    "tier",
    "fix",
    "has_solution",
    "host_count",
    "hosts",
    "finding_count",
    "cves",
    "worst_cve",
    "worst_title",
    "max_cvss",
    "max_epss",
    "in_kev_count",
    "reason",
)
_FIX_TEXT_COLUMNS = frozenset({"fix", "hosts", "cves", "worst_cve", "worst_title", "reason"})


def to_fix_csv(groups: list[FixGroup]) -> str:
    """One row per fix (--group-by-fix). Same CSV rules as to_csv, lists joined with "; "."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(FIX_CSV_COLUMNS)
    for rank, group in enumerate(groups, start=1):
        record = _fix_record(rank, group)
        row = {
            **record,
            "host_count": len(group.hosts),
            "finding_count": len(group.items),
            "in_kev_count": group.in_kev,
        }
        writer.writerow([_csv_cell(col, row[col], _FIX_TEXT_COLUMNS) for col in FIX_CSV_COLUMNS])
    return buffer.getvalue()


def to_json(
    results: list[Enriched],
    summary: Summary,
    kev: KevCatalog,
    epss: EpssScores,
    now: datetime | None = None,
    freshness: Freshness | None = None,
    groups: list[FixGroup] | None = None,
) -> str:
    """The JSON document. With `groups` (--group-by-fix) it lists "fixes" instead of "results"."""
    now = now or datetime.now(UTC)
    if freshness is None:  # no scan date known: the feed dates are still reported
        freshness = assess(
            None,
            to_date(epss.score_date),
            to_date(kev.date_released),
            now,
            epss_fetched=to_date(epss.fetched_at),
            kev_fetched=to_date(kev.fetched_at),
        )
    document = {
        "generated_at": _iso(now),
        "summary": {
            "raw_findings": summary.raw_findings,
            "unique_findings": summary.unique_findings,
            "in_kev": summary.in_kev,
            "shown": summary.shown,
            "hidden_info": summary.hidden_info,
            "hidden_below_min_severity": summary.hidden_below_min,
            "warnings": list(summary.warnings),
            "freshness": {
                "scan_date": _iso_day(freshness.scan_date),
                "epss_date": _iso_day(freshness.epss_date),
                "kev_date": _iso_day(freshness.kev_date),
                "epss_fetched": _iso_day(freshness.epss_fetched),
                "kev_fetched": _iso_day(freshness.kev_fetched),
                "warnings": [w.text for w in freshness.warnings],
            },
            "sources": sources(kev, epss),
        },
        "feeds": feed_metadata(kev, epss),
    }
    if groups is None:
        document["results"] = [_record(rank, item) for rank, item in enumerate(results, start=1)]
    else:
        document["summary"]["fix_groups"] = summary.fix_groups
        document["fixes"] = [_fix_record(rank, group) for rank, group in enumerate(groups, 1)]
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def _fix_record(rank: int, group: FixGroup) -> dict:
    best = group.best
    return {
        "rank": rank,
        "tier": group.tier,
        "fix": clean(group.solution) if group.key is not None else None,
        "has_solution": group.key is not None,
        "host_count": len(group.hosts),
        "hosts": [clean(h) for h in group.hosts],
        "finding_count": len(group.items),
        "cves": [clean(c) for c in group.cves],
        "worst_cve": best.cve,
        "worst_title": clean(best.finding.title),
        "max_cvss": group.max_cvss,
        "max_epss": group.max_epss,
        "in_kev_count": group.in_kev,
        "reason": clean(best.reason),
        "findings": [_record(n, item) for n, item in enumerate(group.items, start=1)],
    }


def _record(rank: int, item: Enriched) -> dict:
    f = item.finding
    return {
        "rank": rank,
        "tier": item.tier,
        "cve": item.cve,
        "all_cves": [clean(c) for c in f.cves],
        "title": clean(f.title),
        "host": clean(f.host),
        "ports": [{"port": p, "protocol": clean(proto)} for p, proto in _ports(item)],
        "cvss": f.cvss,
        "epss": item.epss,
        "epss_percentile": item.epss_percentile,
        "in_kev": item.in_kev,
        "kev_date_added": item.kev_date_added.isoformat() if item.kev_date_added else None,
        "kev_known_ransomware": item.kev_known_ransomware,
        "exposed": item.exposed,
        "scanner_severity": f.scanner_severity,
        "scanner_id": clean(f.scanner_id),
        "source": f.source,
        "solution": clean(f.solution) or None,
        "occurrences": item.occurrences,
        "score": item.score,
        "reason": clean(item.reason),
    }


def _csv_cell(column: str, value: object, text_columns: frozenset[str] = _TEXT_COLUMNS) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        value = "; ".join(value)
    text = str(value)
    if column in text_columns and text.startswith(_FORMULA_PREFIXES):
        return "'" + text  # keep spreadsheets from evaluating scanner-supplied text
    return text


def clean(text: str) -> str:
    """Replace control characters (incl. terminal escape sequences) with spaces."""
    return "".join(" " if unicodedata.category(ch) == "Cc" else ch for ch in text)


def _iso_day(value: date | None) -> str | None:
    return value.isoformat() if value else None


def _iso_date(value: datetime | None) -> str | None:
    return value.date().isoformat() if value else None


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None
