"""Command-line interface."""

import sqlite3
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from patchfirst import __version__, db, diff_output, output
from patchfirst import diff as diff_module
from patchfirst.exposure import ExposedHosts, parse_exposed_text
from patchfirst.feeds import epss as epss_feed
from patchfirst.feeds import kev as kev_feed
from patchfirst.feeds.cache import cached_file, default_cache_dir
from patchfirst.feeds.epss import EpssScores, load_epss
from patchfirst.feeds.kev import KevCatalog, load_kev
from patchfirst.freshness import Freshness, assess, scan_older_than_feeds, to_date
from patchfirst.grouping import FixGroup, group_by_fix
from patchfirst.models import FeedError, ScanParseError, normalize_host
from patchfirst.parsers import parse_scan_report
from patchfirst.scoring import filter_by_severity, rank_findings

app = typer.Typer(
    help="Rank vulnerability scanner findings by real-world exploitation risk.",
    no_args_is_help=True,
    add_completion=False,
)

console = Console()
err_console = Console(stderr=True)

DOWNLOAD_NOTICE = "Downloading EPSS and KEV feeds (~5 MB)..."


class MinSeverity(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class OutputFormat(StrEnum):
    table = "table"
    csv = "csv"
    json = "json"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"patchfirst {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """Rank vulnerability scanner findings by real-world exploitation risk."""
    # Output contains arrows and scanner-supplied text; never crash on a legacy code page.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


@app.command()
def analyze(
    scanfile: Annotated[
        Path,
        typer.Argument(
            exists=True,
            dir_okay=False,
            readable=True,
            help="Nessus (.nessus) or OpenVAS XML report.",
        ),
    ],
    top: Annotated[int, typer.Option("--top", "-n", min=1, help="How many findings to show.")] = 10,
    exposed: Annotated[
        Path | None,
        typer.Option(
            "--exposed",
            exists=True,
            dir_okay=False,
            readable=True,
            help="Text file with one internet-facing host name, IP or CIDR network per line "
            "(# starts a comment).",
        ),
    ] = None,
    include_info: Annotated[
        bool,
        typer.Option(
            "--include-info",
            help="Also list informational findings (hidden by default).",
        ),
    ] = False,
    min_severity: Annotated[
        MinSeverity | None,
        typer.Option(
            "--min-severity",
            help="Hide findings the scanner rates below this level. "
            "Tier 1-3 findings are never hidden.",
        ),
    ] = None,
    group_by_fix_flag: Annotated[
        bool,
        typer.Option(
            "--group-by-fix",
            help="One row per fix (the scanner's remediation text) instead of per finding. "
            "--top then counts fixes. Findings without remediation text stay separate.",
        ),
    ] = False,
    fmt: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.table,
    out: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the result to this file.")
    ] = None,
    offline: Annotated[
        bool, typer.Option("--offline", help="Use cached EPSS/KEV data only; never download.")
    ] = False,
) -> None:
    """Analyze a scan file and show what to patch first."""
    if out is not None and out.resolve() == scanfile.resolve():
        _fail("--output must not be the scan file itself.")

    try:
        report = parse_scan_report(scanfile)
    except ScanParseError as exc:
        _fail(f"{scanfile.name}: {exc}")
    except OSError as exc:
        _fail(f"Cannot read {scanfile}: {exc}")
    findings = report.findings
    if not findings:
        _fail(f"No findings found in {scanfile.name}.", code=0)

    exposed_hosts = _read_exposed(exposed) if exposed else ExposedHosts()

    cves = {cve for f in findings for cve in f.cves}
    with err_console.status("Loading threat feeds..."):
        kev, epss = _load_feeds(offline=offline, only=cves)

    results = rank_findings(findings, kev, epss, exposed_hosts)
    filtered = filter_by_severity(
        results,
        include_info=include_info,
        min_severity=min_severity.value if min_severity else None,
    )
    # --group-by-fix: --top counts fixes, not findings, and every finding of a shown fix is kept.
    all_groups = group_by_fix(filtered.kept) if group_by_fix_flag else None
    groups = all_groups[:top] if all_groups is not None else None
    shown = filtered.kept[:top] if groups is None else [i for g in groups for i in g.items]
    summary = output.summarize(
        len(findings),
        filtered.kept,
        len(groups) if groups is not None else len(shown),
        hidden_info=filtered.hidden_info,
        hidden_below_min=filtered.hidden_below_min,
        min_severity=min_severity.value if min_severity else None,
        warnings=output.report_warnings(findings),
        fix_groups=len(all_groups) if all_groups is not None else None,
    )
    now = _now()
    freshness = assess(
        report.scan_date,
        to_date(epss.score_date),
        to_date(kev.date_released),
        now,
        epss_fetched=to_date(epss.fetched_at),
        kev_fetched=to_date(kev.fetched_at),
    )

    for warning in (kev.warning, epss.warning):
        if warning:
            err_console.print(Text(f"Warning: {warning}", style="yellow"))
    _warn_unmatched_exposed(exposed_hosts, findings)
    if fmt is not OutputFormat.table:
        # The table prints its own notes and warnings; CSV and JSON keep stdout clean, so the
        # same messages go to stderr.
        for note in summary.notes():
            err_console.print(Text(f"Note: {note}."))
        for text in summary.warnings:
            err_console.print(Text(f"Warning: {text}", style="yellow"))
        for w in freshness.warnings:
            err_console.print(Text(f"Warning: {w.text}", style=output.LEVEL_STYLE[w.level]))

    if fmt is OutputFormat.csv:
        _emit(output.to_csv(shown) if groups is None else output.to_fix_csv(groups), out)
    elif fmt is OutputFormat.json:
        _emit(output.to_json(shown, summary, kev, epss, now, freshness, groups), out)
    else:
        _emit_table(shown, summary, kev, epss, out, freshness, groups)


@app.command("import")
def import_(
    scanfile: Annotated[
        Path,
        typer.Argument(
            exists=True,
            dir_okay=False,
            readable=True,
            help="Nessus (.nessus) or OpenVAS XML report.",
        ),
    ],
    exposed: Annotated[
        Path | None,
        typer.Option(
            "--exposed",
            exists=True,
            dir_okay=False,
            readable=True,
            help="Text file with one internet-facing host name, IP or CIDR network per line "
            "(# starts a comment).",
        ),
    ] = None,
    incomplete: Annotated[
        bool,
        typer.Option(
            "--incomplete",
            help="Mark this scan as incomplete (cut short, or only part of the network), so it "
            "is never used to conclude that a finding was fixed.",
        ),
    ] = False,
    offline: Annotated[
        bool, typer.Option("--offline", help="Use cached EPSS/KEV data only; never download.")
    ] = False,
) -> None:
    """Store a scan in the local history, so that later scans can be compared with it."""
    try:
        sha256 = db.file_sha256(scanfile)
    except OSError as exc:
        _fail(f"Cannot read {scanfile}: {exc}")
    conn = _open_database()
    try:
        existing = db.find_scan(conn, sha256)
        if existing is not None:
            console.print(
                Text(
                    f"Already imported as scan #{existing.id} ({output.clean(existing.file_name)}, "
                    f"imported {existing.imported_at.date().isoformat()}). Nothing changed."
                )
            )
            return
        _import_new_scan(conn, scanfile, sha256, exposed, incomplete, offline)
    except sqlite3.Error as exc:
        _fail(f"Cannot write the history database: {exc}")
    finally:
        conn.close()


def _import_new_scan(
    conn: sqlite3.Connection,
    scanfile: Path,
    sha256: str,
    exposed: Path | None,
    incomplete: bool,
    offline: bool,
) -> None:
    try:
        report = parse_scan_report(scanfile)
    except ScanParseError as exc:
        _fail(f"{scanfile.name}: {exc}")
    except OSError as exc:
        _fail(f"Cannot read {scanfile}: {exc}")
    findings = report.findings
    if not findings:
        _fail(f"No findings found in {scanfile.name}; nothing was stored.", code=0)

    exposed_hosts = _read_exposed(exposed) if exposed else ExposedHosts()
    # One entry per (host, CVE): see db.expand_by_cve.
    expanded = db.expand_by_cve(findings)
    cves = {cve for f in expanded for cve in f.cves}
    with err_console.status("Loading threat feeds..."):
        kev, epss = _load_feeds(offline=offline, only=cves)
    results = rank_findings(expanded, kev, epss, exposed_hosts)

    now = _now()
    epss_date, kev_date = to_date(epss.score_date), to_date(kev.date_released)
    epss_fetched, kev_fetched = to_date(epss.fetched_at), to_date(kev.fetched_at)
    # The scan's own age is not a warning here (old scans are what a history is for); the feeds
    # are, because the stored tiers come from them.
    feed_freshness = assess(
        None, epss_date, kev_date, now, epss_fetched=epss_fetched, kev_fetched=kev_fetched
    )
    for warning in (kev.warning, epss.warning):
        if warning:
            err_console.print(Text(f"Warning: {warning}", style="yellow"))
    for w in feed_freshness.warnings:
        err_console.print(Text(f"Warning: {w.text}", style=output.LEVEL_STYLE[w.level]))
    gap = scan_older_than_feeds(report.scan_date, epss_date or epss_fetched or kev_date)
    if gap is not None:
        err_console.print(Text(f"Warning: {gap.text}", style="yellow"))
    _warn_unmatched_exposed(exposed_hosts, findings)
    for text in output.report_warnings(findings):
        err_console.print(Text(f"Warning: {text}", style="yellow"))

    host_count = len({normalize_host(f.host) for f in findings})
    drop = db.host_drop_warning(db.previous_complete_scan(conn, report.scan_date), host_count)
    if drop:
        err_console.print(Text(f"Warning: {drop}", style="yellow"))

    result = db.import_scan(
        conn,
        source=findings[0].source,
        sha256=sha256,
        file_name=scanfile.name,
        scan_date=report.scan_date,
        imported_at=now,
        findings=findings,
        results=results,
        complete=not incomplete,
        exposed_given=exposed is not None,
        epss_date=epss_date,
        epss_fetched=epss_fetched,
        kev_date=kev_date,
        kev_fetched=kev_fetched,
    )
    scan = result.scan
    console.print(
        Text(
            f"Imported scan #{scan.id}: {output.clean(scan.file_name)} ({scan.source}), "
            f"scan date {scan.scan_date.isoformat() if scan.scan_date else 'unknown'}",
            style="bold",
        )
    )
    tiers = ", ".join(f"tier {t}: {n}" for t, n in sorted(result.tier_counts.items()))
    console.print(
        Text(
            f"{scan.host_count} hosts ({result.new_hosts} new), {scan.finding_count} findings "
            f"→ {scan.observation_count} observations ({tiers})"
        )
    )
    console.print(
        Text(
            f"Feeds as of this import: EPSS scores for {output.feed_date(epss.score_date)}, "
            f"KEV catalog released {output.feed_date(kev.date_released)}"
        )
    )
    if incomplete:
        console.print(Text("Marked as incomplete."))
    console.print(
        Text(f"History: {db.database_path()} ({len(db.list_scans(conn))} scans)", style="dim")
    )


@app.command()
def scans(
    mark_incomplete: Annotated[
        int | None,
        typer.Option(
            "--mark-incomplete",
            metavar="ID",
            help="Mark this scan as incomplete (it is then never used to conclude that a "
            "finding was fixed).",
        ),
    ] = None,
    mark_complete: Annotated[
        int | None,
        typer.Option("--mark-complete", metavar="ID", help="Undo --mark-incomplete for this scan."),
    ] = None,
) -> None:
    """List the scans in the local history."""
    path = db.database_path()
    if not path.exists():
        console.print(Text("No scans imported yet. Run `patchfirst import <scanfile>`."))
        return
    conn = _open_database()
    try:
        for scan_id, value in ((mark_incomplete, False), (mark_complete, True)):
            if scan_id is not None and not db.set_complete(conn, scan_id, value):
                _fail(f"There is no scan #{scan_id}.")
        rows = db.list_scans(conn)
    except sqlite3.Error as exc:
        _fail(f"Cannot use the history database: {exc}")
    finally:
        conn.close()
    table = Table(header_style="bold")
    table.add_column("#", no_wrap=True)
    table.add_column("Source", no_wrap=True)
    table.add_column("File", overflow="fold")  # the only column that may wrap
    for column in ("Scan date", "Imported", "Hosts", "Obs.", "Complete"):
        table.add_column(column, no_wrap=True)
    for row in rows:
        table.add_row(
            str(row.id),
            row.source,
            Text(output.clean(row.file_name)),
            row.scan_date.isoformat() if row.scan_date else "unknown",
            row.imported_at.strftime("%Y-%m-%d"),
            str(row.host_count),
            str(row.observation_count),
            "yes" if row.complete else Text("no", style="yellow"),
        )
    console.print(table)
    console.print(Text(f"History: {path}", style="dim"))


@app.command("diff")
def diff_(
    old: Annotated[
        int | None,
        typer.Option("--old", metavar="ID", help="The older scan (default: the one before --new)."),
    ] = None,
    new: Annotated[
        int | None,
        typer.Option("--new", metavar="ID", help="The newer scan (default: the latest)."),
    ] = None,
    show_all: Annotated[
        bool, typer.Option("--all", help="Also list tier 4 and findings that are still open.")
    ] = False,
    fmt: Annotated[OutputFormat, typer.Option("--format", help="Output format.")] = (
        OutputFormat.table
    ),
    out: Annotated[
        Path | None, typer.Option("--output", help="Write to this file instead of stdout.")
    ] = None,
) -> None:
    """Compare two imported scans: what is new, returned, probably fixed or now urgent."""
    if not db.database_path().exists():
        _fail("No scans imported yet. Run `patchfirst import <scanfile>` first.")
    conn = _open_database()
    try:
        comparison = diff_module.compare(conn, old, new)
    except diff_module.DiffError as exc:
        _fail(str(exc))
    except sqlite3.Error as exc:
        _fail(f"Cannot use the history database: {exc}")
    finally:
        conn.close()

    if fmt is OutputFormat.json:
        _emit(diff_output.to_json(comparison, show_all), out)
    elif fmt is OutputFormat.csv:
        _emit(diff_output.to_csv(comparison, show_all), out)
    if fmt is not OutputFormat.table:
        for line in diff_output.header_lines(comparison)[2:]:
            err_console.print(line)
        return
    renderables = diff_output.render(comparison, show_all)
    if out is None:
        for item in renderables:
            console.print(item)
        return
    file_console = Console(
        width=160, color_system=None, force_terminal=False, record=True, file=_Null()
    )
    for item in renderables:
        file_console.print(item)
    _write_file(out, file_console.export_text())


@app.command()
def update() -> None:
    """Refresh the EPSS and CISA KEV cache."""
    failed = False
    notify = _download_notice()
    with err_console.status("Downloading feeds..."):
        for label, loader in (
            ("KEV", lambda: load_kev(force=True, on_download=notify)),
            # only=() skips holding all rows
            ("EPSS", lambda: load_epss(only=(), force=True, on_download=notify)),
        ):
            try:
                feed = loader()
            except FeedError as exc:
                err_console.print(Text(f"{label}: update failed: {exc}", style="red"))
                failed = True
                continue
            if feed.stale:  # a refresh that fell back to old data is still a failed refresh
                err_console.print(Text(f"{label}: {feed.warning}", style="red"))
                failed = True
                continue
            console.print(Text(f"{label}: updated. {_feed_description(feed)}"))
    if failed:
        raise typer.Exit(1)


@app.command()
def info() -> None:
    """Show cache status and feed dates."""
    console.print(Text(f"Cache directory: {default_cache_dir()}"))
    console.print(Text(_history_status()))
    table = Table(header_style="bold")
    for column in ("Feed", "Status", "Downloaded (UTC)", "Data"):
        table.add_column(column)
    dates: dict[str, str] = {}  # what the attribution line says about each feed
    for label, name, loader in (
        ("CISA KEV", kev_feed.CACHE_NAME, lambda: load_kev(offline=True, now=_now())),
        ("EPSS", epss_feed.CACHE_NAME, lambda: load_epss(only=(), offline=True, now=_now())),
    ):
        entry = cached_file(name)
        if entry is None:
            dates[label] = "not cached"
            table.add_row(label, Text("not cached", style="yellow"), "-", "run `patchfirst update`")
            continue
        try:
            feed = loader()
        except FeedError as exc:
            dates[label] = "unreadable"
            table.add_row(label, Text("unreadable", style="red"), "-", Text(str(exc)))
            continue
        dates[label] = output.feed_date(
            feed.date_released if isinstance(feed, KevCatalog) else feed.score_date
        )
        status = (
            Text("stale (>24h)", style="yellow") if feed.stale else Text("fresh", style="green")
        )
        table.add_row(
            label,
            status,
            entry.fetched_at.strftime("%Y-%m-%d %H:%M"),
            Text(_feed_description(feed)),
        )
    console.print(table)
    console.print(Text(output.attribution_line(dates["CISA KEV"], dates["EPSS"]), style="dim"))


def _history_status() -> str:
    """One line about the scan history; never creates the database."""
    path = db.database_path()
    if not path.exists():
        return f"History: {path} (no scans imported yet)"
    try:
        conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        try:
            count = conn.execute("SELECT count(*) FROM scans").fetchone()[0]
        finally:
            conn.close()
    except sqlite3.Error:
        return f"History: {path} (cannot be read as a patchfirst database)"
    return f"History: {path} ({count} scan{'s' if count != 1 else ''})"


# --- helpers ---------------------------------------------------------------------------------


def _fail(message: str, code: int = 1) -> NoReturn:
    err_console.print(
        Text(f"{'Error' if code else 'Note'}: {message}", style="red" if code else "")
    )
    raise typer.Exit(code)


def _open_database() -> sqlite3.Connection:
    try:
        return db.open_database()
    except db.DatabaseError as exc:
        _fail(str(exc))


def _download_notice() -> Callable[[], None]:
    """A callback that says once, on stderr, that feeds are being downloaded.

    The spinner is invisible when output is piped or not a terminal, and a first run can take
    several seconds, so this is a plain line. It goes to stderr, never into JSON/CSV on stdout.
    """
    shown = False

    def notify() -> None:
        nonlocal shown
        if not shown:
            shown = True
            err_console.print(Text(DOWNLOAD_NOTICE))

    return notify


def _load_feeds(*, offline: bool, only: set[str]) -> tuple[KevCatalog, EpssScores]:
    notify = _download_notice()
    now = _now()  # one clock for the cache and for the freshness lines
    try:
        return (
            load_kev(offline=offline, on_download=notify, now=now),
            load_epss(only=only, offline=offline, on_download=notify, now=now),
        )
    except FeedError as exc:
        _fail(str(exc))


def _feed_description(feed: KevCatalog | EpssScores) -> str:
    if isinstance(feed, KevCatalog):
        released = f", released {feed.date_released.date()}" if feed.date_released else ""
        return f"Catalog {feed.catalog_version or '?'}{released}, {len(feed):,} entries."
    scored = f" for {feed.score_date.date()}" if feed.score_date else ""
    return f"Scores{scored}, model {feed.model_version or '?'}."


def _read_exposed(path: Path) -> ExposedHosts:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        _fail(f"Cannot read exposed-hosts file {path.name}: {exc}")
    hosts, invalid = parse_exposed_text(text)
    for number, entry in invalid:
        shown = output.clean(entry)[:60]
        err_console.print(
            Text(
                f"Warning: {path.name} line {number}: {shown!r} is not a valid IP address, "
                "network (CIDR) or host name; ignored.",
                style="yellow",
            )
        )
    return hosts


def _warn_unmatched_exposed(exposed_hosts: ExposedHosts, findings: list) -> None:
    scanned = {name for f in findings for name in f.host_names()}
    unmatched = exposed_hosts.unmatched(scanned)
    if not unmatched:
        return
    shown = ", ".join(unmatched[:5]) + (
        f" (+{len(unmatched) - 5} more)" if len(unmatched) > 5 else ""
    )
    err_console.print(
        Text(
            f"Warning: {len(unmatched)} entr{'y' if len(unmatched) == 1 else 'ies'} in the exposed "
            f"file did not match any scanned host: {shown}. Entries must be an IP, a network "
            "containing a scanned IP, or a host name or FQDN the scan reports for the host.",
            style="yellow",
        )
    )


def _emit(text: str, out: Path | None) -> None:
    if out is None:
        sys.stdout.write(text)
        return
    _write_file(out, text)


def _emit_table(
    shown: list,
    summary: output.Summary,
    kev: KevCatalog,
    epss: EpssScores,
    out: Path | None,
    freshness: Freshness,
    groups: list[FixGroup] | None = None,
) -> None:
    header = [
        Text(summary.line(), style="bold"),
        *(Text(note, style="yellow") for note in summary.notes()),
    ]
    # A file is always written at 160 columns, so only the terminal can get the narrow layout.
    if groups is not None:
        table = output.render_fix_table(groups)
    else:
        table = output.render_results(shown, 160 if out is not None else console.width)
    # Under the table: warnings about the report, how old the data is, then the source credit.
    footer = [
        *(Text(text, style="yellow") for text in summary.warnings),
        *output.freshness_text(freshness),
        Text(output.data_line(kev, epss), style="dim"),
    ]
    if out is None:
        for line in header:
            console.print(line)
        console.print(table)
        for line in footer:
            console.print(line)
        return
    file_console = Console(
        width=160, color_system=None, force_terminal=False, record=True, file=_Null()
    )
    for line in header:
        file_console.print(line)
    file_console.print(table)
    for line in footer:
        file_console.print(line)
    _write_file(out, file_console.export_text())


def _now() -> datetime:
    """The current time; tests replace this to pin the date."""
    return datetime.now(UTC)


def _write_file(path: Path, text: str) -> None:
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        _fail(f"Cannot write {path}: {exc}")
    err_console.print(Text(f"Wrote {path}"))


class _Null:
    """File-like sink so a recording Console does not also print."""

    def write(self, _text: str) -> int:
        return 0

    def flush(self) -> None:
        pass
