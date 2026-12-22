"""The local history: every imported scan, stored in one SQLite file.

Why a database at all: to see what changed between two scans (phase 3) the earlier scan has to
be kept. Each import stores, per host and per vulnerability, what the scanner reported *and* what
the threat feeds said on the day of the import (EPSS, KEV, tier). The feeds cannot be asked
"what did you say on the scan day", so the import date is the only honest date to record.

The file lives in the OS user-data directory ($PATCHFIRST_DATA_DIR overrides it). It holds host
names and vulnerabilities of the user's own network, so it stays local and is never uploaded;
only the scan file's *base name* is stored, never its path.

Everything here is standard-library `sqlite3`; queries use bound parameters only. The schema is
versioned with `PRAGMA user_version`; a database written by a newer patchfirst is refused instead
of being half understood.
"""

import hashlib
import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import date, datetime
from pathlib import Path

import platformdirs

from patchfirst import __version__
from patchfirst.models import Enriched, Finding, normalize_host

DATA_DIR_ENV = "PATCHFIRST_DATA_DIR"
DB_NAME = "patchfirst.db"
SCHEMA_VERSION = 1

# Warn when an import has clearly fewer hosts than the previous complete scan: that is how a
# scan that was cut short (a crashed scanner, a blocked network range) usually looks.
HOST_DROP_RATIO = 0.7  # fewer than 70% of the previous host count
HOST_DROP_MIN_PREVIOUS = 3  # ... and only when the previous scan had at least this many hosts

# Stored text comes from the scan file, which is untrusted: control characters are replaced and
# very long values are cut, so a hostile file cannot bloat the database.
MAX_TITLE_LEN = 500
MAX_REASON_LEN = 1000
MAX_NAME_LEN = 255


class DatabaseError(Exception):
    """The history database cannot be opened, is not ours, or is newer than this version."""


_SCHEMA_V1 = """
CREATE TABLE scans (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,                 -- "nessus" or "openvas"
    sha256 TEXT NOT NULL UNIQUE,          -- of the file: importing it twice changes nothing
    file_name TEXT NOT NULL,              -- base name only
    scan_date TEXT,                       -- calendar date from the file, NULL when it has none
    imported_at TEXT NOT NULL,            -- UTC, ISO 8601
    tool_version TEXT NOT NULL,
    host_count INTEGER NOT NULL,
    finding_count INTEGER NOT NULL,       -- raw scanner results in the file
    observation_count INTEGER NOT NULL,   -- rows in `observations` for this scan
    complete INTEGER NOT NULL DEFAULT 1 CHECK (complete IN (0, 1)),
    exposed_given INTEGER NOT NULL DEFAULT 0 CHECK (exposed_given IN (0, 1)),
    epss_date TEXT, epss_fetched TEXT,    -- the feeds as they were at import time
    kev_date TEXT, kev_fetched TEXT
);
CREATE TABLE hosts (
    id INTEGER PRIMARY KEY,
    host_key TEXT NOT NULL UNIQUE         -- lower-case host name or IP, as the scan names it
);
CREATE TABLE host_aliases (
    host_id INTEGER NOT NULL REFERENCES hosts(id),
    alias TEXT NOT NULL,
    PRIMARY KEY (host_id, alias)
);
CREATE TABLE scan_hosts (
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    host_id INTEGER NOT NULL REFERENCES hosts(id),
    PRIMARY KEY (scan_id, host_id)
);
CREATE TABLE observations (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    host_id INTEGER NOT NULL REFERENCES hosts(id),
    vuln_key TEXT NOT NULL,               -- "CVE-2021-44228", or "scanner:<id>:<port>/<proto>"
    cve TEXT,
    scanner_id TEXT NOT NULL,
    title TEXT NOT NULL,
    ports TEXT NOT NULL,                  -- JSON: [[port, "tcp"], ...]
    cvss REAL,
    scanner_severity TEXT NOT NULL,
    epss REAL, epss_percentile REAL,
    in_kev INTEGER NOT NULL, kev_date_added TEXT, kev_known_ransomware INTEGER NOT NULL,
    exposed INTEGER NOT NULL,
    tier INTEGER NOT NULL, score REAL NOT NULL, reason TEXT NOT NULL,
    solution TEXT NOT NULL,
    occurrences INTEGER NOT NULL,
    UNIQUE (scan_id, host_id, vuln_key)
);
CREATE INDEX observations_host_vuln ON observations (host_id, vuln_key);
"""

# MIGRATIONS[n] upgrades a database from version n to n + 1.
_MIGRATIONS = (_SCHEMA_V1,)  # a test checks that this has SCHEMA_VERSION entries


def data_dir() -> Path:
    """$PATCHFIRST_DATA_DIR if set, otherwise the OS user-data directory."""
    override = os.environ.get(DATA_DIR_ENV, "").strip()
    if override:
        return Path(override).expanduser()
    return Path(platformdirs.user_data_dir("patchfirst", appauthor=False))


def database_path() -> Path:
    return data_dir() / DB_NAME


@contextmanager
def _transaction(conn: sqlite3.Connection) -> Iterator[None]:
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")


def open_database(path: Path | None = None) -> sqlite3.Connection:
    """Open the history database, creating or upgrading it. Raises DatabaseError."""
    path = path or database_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        new_file = not path.exists()
        # isolation_level=None: autocommit, transactions are explicit (see _transaction).
        conn = sqlite3.connect(path, isolation_level=None)
        if new_file and os.name != "nt":
            os.chmod(path, 0o600)  # host names and findings of the user's network
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        _migrate(conn)
    except (sqlite3.Error, OSError) as exc:
        raise DatabaseError(f"Cannot use the history database {path}: {exc}") from exc
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version > SCHEMA_VERSION:
        raise sqlite3.DatabaseError(
            f"it was written by a newer patchfirst (schema {version}, this one knows "
            f"{SCHEMA_VERSION}); upgrade patchfirst"
        )
    if version == 0 and conn.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]:
        raise sqlite3.DatabaseError("it is a SQLite file, but not a patchfirst database")
    for current in range(version, SCHEMA_VERSION):
        with _transaction(conn):
            for statement in _split(_MIGRATIONS[current]):
                conn.execute(statement)
            conn.execute(f"PRAGMA user_version = {current + 1}")  # an int, not user input


def _split(script: str) -> list[str]:
    return [part.strip() for part in script.split(";") if part.strip()]


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


# --- what is stored ----------------------------------------------------------------------------


def expand_by_cve(findings: list[Finding]) -> list[Finding]:
    """One finding per CVE, so that history is kept per (host, CVE).

    A scanner result that lists several CVEs would otherwise be stored under its "worst" CVE,
    and that can change from one day to the next as EPSS moves, which would look like one
    vulnerability disappearing and another appearing. Findings without a CVE stay as they are.
    """
    out: list[Finding] = []
    for finding in findings:
        if len(finding.cves) > 1:
            out.extend(replace(finding, cves=[cve]) for cve in dict.fromkeys(finding.cves))
        else:
            out.append(finding)
    return out


def vuln_key(item: Enriched) -> str:
    if item.cve:
        return item.cve.upper()
    f = item.finding
    return f"scanner:{f.scanner_id}:{f.port}/{f.protocol or 'tcp'}"


@dataclass(frozen=True, slots=True)
class ScanRow:
    id: int
    source: str
    file_name: str
    scan_date: date | None
    imported_at: datetime
    host_count: int
    finding_count: int
    observation_count: int
    complete: bool
    epss_date: date | None
    kev_date: date | None


@dataclass(frozen=True, slots=True)
class ImportResult:
    scan: ScanRow
    new_hosts: int
    tier_counts: dict[int, int]  # tier -> observations
    merged_duplicates: int  # observations dropped because host name and vulnerability collided


def _scan_row(row: sqlite3.Row) -> ScanRow:
    return ScanRow(
        id=row["id"],
        source=row["source"],
        file_name=row["file_name"],
        scan_date=date.fromisoformat(row["scan_date"]) if row["scan_date"] else None,
        imported_at=datetime.fromisoformat(row["imported_at"]),
        host_count=row["host_count"],
        finding_count=row["finding_count"],
        observation_count=row["observation_count"],
        complete=bool(row["complete"]),
        epss_date=date.fromisoformat(row["epss_date"]) if row["epss_date"] else None,
        kev_date=date.fromisoformat(row["kev_date"]) if row["kev_date"] else None,
    )


def find_scan(conn: sqlite3.Connection, sha256: str) -> ScanRow | None:
    row = conn.execute("SELECT * FROM scans WHERE sha256 = ?", (sha256,)).fetchone()
    return _scan_row(row) if row else None


def list_scans(conn: sqlite3.Connection) -> list[ScanRow]:
    rows = conn.execute("SELECT * FROM scans ORDER BY id").fetchall()
    return [_scan_row(r) for r in rows]


def set_complete(conn: sqlite3.Connection, scan_id: int, complete: bool) -> bool:
    """Mark a scan complete or incomplete; False when there is no such scan."""
    cursor = conn.execute("UPDATE scans SET complete = ? WHERE id = ?", (int(complete), scan_id))
    return cursor.rowcount == 1


def previous_complete_scan(conn: sqlite3.Connection, scan_date: date | None) -> ScanRow | None:
    """The complete scan to compare a new import with: the latest one not newer than it.

    By scan date when both are known (so importing an old scan late still compares it with the
    scan before it), otherwise the most recently imported complete scan.
    """
    if scan_date is not None:
        row = conn.execute(
            "SELECT * FROM scans WHERE complete = 1 AND scan_date IS NOT NULL "
            "AND scan_date <= ? ORDER BY scan_date DESC, id DESC LIMIT 1",
            (scan_date.isoformat(),),
        ).fetchone()
        if row:
            return _scan_row(row)
    row = conn.execute("SELECT * FROM scans WHERE complete = 1 ORDER BY id DESC LIMIT 1").fetchone()
    return _scan_row(row) if row else None


def host_drop_warning(previous: ScanRow | None, host_count: int) -> str | None:
    """A sentence when this import has clearly fewer hosts than the previous complete scan."""
    if previous is None or previous.host_count < HOST_DROP_MIN_PREVIOUS:
        return None
    if host_count >= previous.host_count * HOST_DROP_RATIO:
        return None
    when = f" of {previous.scan_date.isoformat()}" if previous.scan_date else ""
    return (
        f"This scan has {host_count} hosts, the previous one (scan #{previous.id}{when}) had "
        f"{previous.host_count}. If it was cut short, mark it with `patchfirst scans "
        f"--mark-incomplete <id>` so that it is not used to conclude that findings are fixed."
    )


def _text(value: str, limit: int) -> str:
    cleaned = "".join(" " if ch < " " or ch == "\x7f" else ch for ch in value)
    return cleaned[:limit]


def import_scan(
    conn: sqlite3.Connection,
    *,
    source: str,
    sha256: str,
    file_name: str,
    scan_date: date | None,
    imported_at: datetime,
    findings: list[Finding],
    results: list[Enriched],
    complete: bool,
    exposed_given: bool,
    epss_date: date | None,
    epss_fetched: date | None,
    kev_date: date | None,
    kev_fetched: date | None,
) -> ImportResult:
    """Store one scan with all its observations, atomically.

    `findings` are the raw scanner results (host and alias bookkeeping, counts), `results` the
    ranked, enriched list built from `expand_by_cve(findings)`.
    """
    aliases: dict[str, set[str]] = {}
    for finding in findings:
        key = normalize_host(finding.host)
        names = aliases.setdefault(key, set())
        names.update(n for n in finding.host_names() if n != key)

    # Rows are unique per (host, vulnerability); `results` is ranked, so the most urgent wins.
    rows: dict[tuple[str, str], Enriched] = {}
    for item in results:
        rows.setdefault((normalize_host(item.finding.host), vuln_key(item)), item)
    merged = len(results) - len(rows)

    tier_counts: dict[int, int] = {}
    for item in rows.values():
        tier_counts[item.tier] = tier_counts.get(item.tier, 0) + 1

    with _transaction(conn):
        cursor = conn.execute(
            "INSERT INTO scans (source, sha256, file_name, scan_date, imported_at, tool_version, "
            "host_count, finding_count, observation_count, complete, exposed_given, "
            "epss_date, epss_fetched, kev_date, kev_fetched) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                source,
                sha256,
                _text(file_name, MAX_NAME_LEN),
                scan_date.isoformat() if scan_date else None,
                imported_at.isoformat(timespec="seconds"),
                __version__,
                len(aliases),
                len(findings),
                len(rows),
                int(complete),
                int(exposed_given),
                _iso(epss_date),
                _iso(epss_fetched),
                _iso(kev_date),
                _iso(kev_fetched),
            ),
        )
        scan_id = cursor.lastrowid
        host_ids: dict[str, int] = {}
        new_hosts = 0
        for key, names in aliases.items():
            host_key = _text(key, MAX_NAME_LEN)
            row = conn.execute("SELECT id FROM hosts WHERE host_key = ?", (host_key,)).fetchone()
            if row is None:
                host_id = conn.execute(
                    "INSERT INTO hosts (host_key) VALUES (?)", (host_key,)
                ).lastrowid
                new_hosts += 1
            else:
                host_id = row["id"]
            host_ids[key] = host_id
            conn.execute(
                "INSERT INTO scan_hosts (scan_id, host_id) VALUES (?, ?)", (scan_id, host_id)
            )
            conn.executemany(
                "INSERT OR IGNORE INTO host_aliases (host_id, alias) VALUES (?, ?)",
                [(host_id, _text(n, MAX_NAME_LEN)) for n in sorted(names)],
            )
        conn.executemany(
            "INSERT INTO observations (scan_id, host_id, vuln_key, cve, scanner_id, title, ports, "
            "cvss, scanner_severity, epss, epss_percentile, in_kev, kev_date_added, "
            "kev_known_ransomware, exposed, tier, score, reason, solution, occurrences) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                _observation_row(scan_id, host_ids[host], key, item)
                for (host, key), item in rows.items()
            ],
        )
    scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return ImportResult(_scan_row(scan), new_hosts, tier_counts, merged)


def _observation_row(scan_id: int, host_id: int, key: str, item: Enriched) -> tuple:
    f = item.finding
    return (
        scan_id,
        host_id,
        _text(key, MAX_NAME_LEN),
        item.cve.upper() if item.cve else None,
        _text(f.scanner_id, MAX_NAME_LEN),
        _text(f.title, MAX_TITLE_LEN),
        json.dumps([list(p) for p in item.ports]),
        f.cvss,
        f.scanner_severity,
        item.epss,
        item.epss_percentile,
        int(item.in_kev),
        _iso(item.kev_date_added),
        int(item.kev_known_ransomware),
        int(item.exposed),
        item.tier,
        item.score,
        _text(item.reason, MAX_REASON_LEN),
        f.solution,  # already cleaned and capped by the parsers
        item.occurrences,
    )


def _iso(value: date | None) -> str | None:
    return value.isoformat() if value else None
