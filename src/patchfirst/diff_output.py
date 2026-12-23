"""Table, JSON and CSV for `patchfirst diff`.

Text from scans (host names, titles) comes out of the database as data: control characters are
removed, the rich table never interprets markup in it, CSV formulas are neutralised.
"""

import csv
import io
import json

from rich import box
from rich.table import Table
from rich.text import Text

from patchfirst.diff import (
    NEW,
    NOT_CONFIRMED,
    PROBABLY_FIXED,
    RETURNED,
    SHOWN_TIER,
    STATUSES,
    STILL_OPEN,
    Comparison,
    Entry,
)
from patchfirst.output import _csv_cell

CSV_COLUMNS = (
    "status",
    "urgent",
    "host",
    "cve",
    "vuln_key",
    "title",
    "tier_old",
    "tier_new",
    "why",
)
_TEXT_COLUMNS = frozenset({"host", "cve", "vuln_key", "title", "why"})

# (heading, which entries); the first section that matches wins, so each entry is shown once.
SECTIONS = (
    ("Became urgent", lambda e: e.urgent),
    ("New", lambda e: e.status == NEW),
    ("Returned", lambda e: e.status == RETURNED),
    ("Tier changed", lambda e: e.status == STILL_OPEN and e.tier_changed),
    ("Probably fixed", lambda e: e.status == PROBABLY_FIXED),
    ("Not confirmed", lambda e: e.status == NOT_CONFIRMED),
    ("Still open", lambda e: e.status == STILL_OPEN),
)
_ALWAYS_SHOWN = {
    "Became urgent",
    "New",
    "Returned",
    "Tier changed",
    "Probably fixed",
    "Not confirmed",
}


def _sections(comparison: Comparison, show_all: bool) -> list[tuple[str, list[Entry]]]:
    """The entries to show, by section. Tier 4 and plain "still open" only with --all."""
    out = []
    for heading, belongs in SECTIONS:
        if heading not in _ALWAYS_SHOWN and not show_all:
            continue
        taken = [e for e in comparison.entries if belongs(e) and _section_of(e) == heading]
        if not show_all:
            taken = [e for e in taken if e.best_tier <= SHOWN_TIER]
        taken.sort(key=lambda e: (e.best_tier, e.host, e.vuln_key))
        out.append((heading, taken))
    return out


def _section_of(entry: Entry) -> str:
    return next(heading for heading, belongs in SECTIONS if belongs(entry))


def summary_line(comparison: Comparison) -> str:
    parts = [f"{comparison.urgent:,} became urgent"]
    for status in (NEW, RETURNED, PROBABLY_FIXED, NOT_CONFIRMED, STILL_OPEN):
        parts.append(f"{comparison.count(status):,} {status}")
    return f"{comparison.compared:,} findings compared → " + ", ".join(parts)


def _scan_text(scan, given: bool) -> str:
    when = scan.scan_date.isoformat() if scan.scan_date else "date unknown"
    state = "complete" if scan.complete else "INCOMPLETE"
    return f"scan #{scan.id} ({when}, {scan.source}, {state})"


def header_lines(comparison: Comparison) -> list[Text]:
    old, new = comparison.old, comparison.new

    def feed(a, b):
        return f"{a.isoformat() if a else 'unknown'} → {b.isoformat() if b else 'unknown'}"

    lines = [
        Text(
            f"{_scan_text(old, comparison.old_exposed_given)} → "
            f"{_scan_text(new, comparison.new_exposed_given)}",
            style="bold",
        ),
        Text(
            f"Imported {old.imported_at:%Y-%m-%d} / {new.imported_at:%Y-%m-%d}. Feeds at import: "
            f"KEV {feed(old.kev_date, new.kev_date)}, EPSS {feed(old.epss_date, new.epss_date)}.",
            style="dim",
        ),
    ]
    lines.extend(Text(f"Warning: {w}", style="yellow") for w in comparison.warnings)
    if comparison.hidden_exposure_changes:
        n = comparison.hidden_exposure_changes
        lines.append(
            Text(
                f"{n:,} tier change{'s' if n != 1 else ''} caused only by exposure not shown.",
                style="yellow",
            )
        )
    return lines


def _tier_text(entry: Entry) -> str:
    if entry.tier_old is None:
        return f"→ {entry.tier_new}"
    if entry.tier_new is None:
        return str(entry.tier_old)
    if entry.tier_old == entry.tier_new:
        return str(entry.tier_new)
    return f"{entry.tier_old} → {entry.tier_new}"


def _table(entries: list[Entry]) -> Table:
    table = Table(header_style="bold", box=box.SIMPLE_HEAD)
    table.add_column("Host", no_wrap=True)
    table.add_column("CVE", no_wrap=True)
    table.add_column("Title", overflow="fold")
    table.add_column("Tier", no_wrap=True)
    table.add_column("Why", overflow="fold")
    for entry in entries:
        table.add_row(
            Text(entry.host),
            Text(entry.cve or "no CVE"),
            Text(entry.title),
            Text(_tier_text(entry)),
            Text(entry.why),
        )
    return table


def render(comparison: Comparison, show_all: bool) -> list:
    """Everything the table format prints, as rich renderables."""
    out: list = [*header_lines(comparison), Text(summary_line(comparison), style="bold")]
    for heading, entries in _sections(comparison, show_all):
        out.append(Text(f"\n{heading} ({len(entries)})", style="bold"))
        if entries:
            out.append(_table(entries))
    if not show_all:
        still = comparison.count(STILL_OPEN)
        out.append(Text(f"\nStill open: {still:,} (--all lists them, and tier 4)", style="dim"))
    return out


def _visible(comparison: Comparison, show_all: bool) -> list[Entry]:
    return [e for _, entries in _sections(comparison, show_all) for e in entries]


def _record(entry: Entry) -> dict:
    return {
        "status": entry.status,
        "urgent": entry.urgent,
        "host": entry.host,
        "cve": entry.cve,
        "vuln_key": entry.vuln_key,
        "title": entry.title,
        "tier_old": entry.tier_old,
        "tier_new": entry.tier_new,
        "why": entry.why,
    }


def _scan_record(scan, given: bool) -> dict:
    return {
        "id": scan.id,
        "source": scan.source,
        "scan_date": scan.scan_date.isoformat() if scan.scan_date else None,
        "imported_at": scan.imported_at.isoformat(timespec="seconds"),
        "complete": scan.complete,
        "exposed_given": given,
        "epss_date": scan.epss_date.isoformat() if scan.epss_date else None,
        "kev_date": scan.kev_date.isoformat() if scan.kev_date else None,
    }


def to_json(comparison: Comparison, show_all: bool) -> str:
    summary = {
        "compared": comparison.compared,
        "became_urgent": comparison.urgent,
        "hidden_exposure_changes": comparison.hidden_exposure_changes,
        **{status.replace(" ", "_"): comparison.count(status) for status in STATUSES},
    }
    document = {
        "old": _scan_record(comparison.old, comparison.old_exposed_given),
        "new": _scan_record(comparison.new, comparison.new_exposed_given),
        "summary": summary,
        "warnings": list(comparison.warnings),
        "entries": [_record(e) for e in _visible(comparison, show_all)],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def to_csv(comparison: Comparison, show_all: bool) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for entry in _visible(comparison, show_all):
        record = _record(entry)
        writer.writerow([_csv_cell(col, record[col], _TEXT_COLUMNS) for col in CSV_COLUMNS])
    return buffer.getvalue()
