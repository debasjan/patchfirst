"""Compare two scans from the local history (`patchfirst diff`).

Everything is read from the database; nothing is written and nothing is downloaded. Findings are
matched by (host, vulnerability key). The one rule that shapes the module: a finding that is
missing from the newer scan is only "probably fixed" when the scan could have seen it. Otherwise
it is "not confirmed", with the reason.
"""

import sqlite3
from collections import Counter
from dataclasses import dataclass
from datetime import date

from patchfirst import db
from patchfirst.output import _percent, clean

# Thresholds in one place, like the scoring ones.
FEWER_RESULTS_RATIO = 0.5  # a host that reports under half its old results may have lost its
# credentials: what vanished from it is "not confirmed", not "probably fixed"
EPSS_SHOWN_DELTA = 0.01  # an EPSS change smaller than one percentage point is not a reason
SHOWN_TIER = 3  # tiers worse than this (4) are hidden unless --all

NEW = "new"
RETURNED = "returned"
PROBABLY_FIXED = "probably fixed"
NOT_CONFIRMED = "not confirmed"
STILL_OPEN = "still open"  # in both scans; says nothing about a fix
STATUSES = (NEW, RETURNED, PROBABLY_FIXED, NOT_CONFIRMED, STILL_OPEN)


class DiffError(Exception):
    """The two scans cannot be chosen or compared (a message for the user)."""


@dataclass(frozen=True, slots=True)
class Entry:
    status: str
    host: str
    vuln_key: str
    cve: str | None
    title: str
    tier_old: int | None  # None when the finding is not in the old scan
    tier_new: int | None  # None when the finding is not in the new scan
    urgent: bool  # became urgent: only for findings in both scans
    why: str

    @property
    def tier_changed(self) -> bool:
        return (
            self.tier_old is not None
            and self.tier_new is not None
            and (self.tier_old != self.tier_new)
        )

    @property
    def best_tier(self) -> int:
        tiers = [t for t in (self.tier_old, self.tier_new) if t is not None]
        return min(tiers)


@dataclass(frozen=True, slots=True)
class Comparison:
    old: db.ScanRow
    new: db.ScanRow
    old_exposed_given: bool
    new_exposed_given: bool
    entries: list[Entry]
    compared: int  # distinct (host, vulnerability) pairs in either scan
    hidden_exposure_changes: int  # tier changes caused only by --exposed in one of the scans
    warnings: tuple[str, ...]

    def count(self, status: str) -> int:
        return sum(1 for e in self.entries if e.status == status)

    @property
    def urgent(self) -> int:
        return sum(1 for e in self.entries if e.urgent)


def _order(scan: db.ScanRow) -> tuple[date, int]:
    """Chronological order: by scan date, the import order for equal or unknown dates."""
    return (scan.scan_date or date.min, scan.id)


def _choose(
    scans: list[db.ScanRow], old_id: int | None, new_id: int | None
) -> tuple[db.ScanRow, db.ScanRow, list[str]]:
    by_id = {s.id: s for s in scans}
    for wanted in (old_id, new_id):
        if wanted is not None and wanted not in by_id:
            raise DiffError(f"There is no scan #{wanted}. `patchfirst scans` lists them.")
    ordered = sorted(scans, key=_order)
    if old_id is not None and old_id == new_id:
        raise DiffError("--old and --new are the same scan.")
    if old_id is None and new_id is None:
        if len(ordered) < 2:
            raise DiffError(
                "Need at least two imported scans to compare "
                f"({len(ordered)} in the history). Use `patchfirst import <scanfile>`."
            )
        return ordered[-2], ordered[-1], []
    if old_id is None:
        new = by_id[new_id]
        earlier = [s for s in ordered if _order(s) < _order(new)]
        if not earlier:
            raise DiffError(f"There is no scan before #{new.id} to compare it with.")
        return earlier[-1], new, []
    if new_id is None:
        old = by_id[old_id]
        later = [s for s in ordered if _order(s) > _order(old)]
        if not later:
            raise DiffError(f"There is no scan after #{old.id} to compare it with.")
        return old, later[-1], []
    old, new = by_id[old_id], by_id[new_id]
    if _order(old) > _order(new):
        return new, old, [f"Scan #{old.id} is newer than scan #{new.id}; the order was swapped."]
    return old, new, []


def _observations(conn: sqlite3.Connection, scan_id: int) -> dict[tuple[int, str], sqlite3.Row]:
    rows = conn.execute(
        "SELECT o.host_id, h.host_key, o.vuln_key, o.cve, o.title, o.tier, o.epss, o.in_kev, "
        "o.kev_date_added, o.exposed, o.cvss, o.reason "
        "FROM observations o JOIN hosts h ON h.id = o.host_id WHERE o.scan_id = ?",
        (scan_id,),
    )
    return {(r["host_id"], r["vuln_key"]): r for r in rows}


def _hosts(conn: sqlite3.Connection, scan_id: int) -> set[int]:
    rows = conn.execute("SELECT host_id FROM scan_hosts WHERE scan_id = ?", (scan_id,))
    return {r["host_id"] for r in rows}


def _exposed_given(conn: sqlite3.Connection, scan_id: int) -> bool:
    row = conn.execute("SELECT exposed_given FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return bool(row["exposed_given"])


def compare(
    conn: sqlite3.Connection, old_id: int | None = None, new_id: int | None = None
) -> Comparison:
    """Compare two scans of the history. Raises DiffError, or sqlite3.Error for a broken file."""
    scans = db.list_scans(conn)
    old, new, warnings = _choose(scans, old_id, new_id)
    old_given, new_given = _exposed_given(conn, old.id), _exposed_given(conn, new.id)

    if old.scan_date is None or new.scan_date is None:
        warnings.append("A scan has no date in its file, so the order of the scans is a guess.")
    if old.source != new.source:
        warnings.append(
            f"The scans come from different scanners ({old.source}, {new.source}): findings "
            "without a CVE cannot be matched, and nothing is reported as probably fixed."
        )
    if not old.complete:
        warnings.append(
            f"Scan #{old.id} is marked incomplete: some findings reported as new may not be."
        )
    if not new.complete:
        warnings.append(
            f"Scan #{new.id} is marked incomplete: nothing is reported as probably fixed."
        )
    if old_given != new_given:
        only = old if old_given else new
        warnings.append(
            f"Only scan #{only.id} was imported with --exposed, so tier changes caused only by "
            "exposure are not shown."
        )

    old_obs, new_obs = _observations(conn, old.id), _observations(conn, new.id)
    old_hosts, new_hosts = _hosts(conn, old.id), _hosts(conn, new.id)
    old_counts = Counter(host for host, _ in old_obs)
    new_counts = Counter(host for host, _ in new_obs)
    earlier: set[tuple[int, str]] = set()
    for scan in scans:
        if _order(scan) < _order(old):
            earlier.update(tuple(r) for r in _pairs(conn, scan.id))

    entries: list[Entry] = []
    hidden = 0
    for key in sorted(new_obs.keys() - old_obs.keys()):
        entries.append(_added(new_obs[key], key, old, key[0] in old_hosts, key in earlier))
    for key in sorted(old_obs.keys() - new_obs.keys()):
        reason = _not_seen_reason(
            key[0],
            old,
            new,
            new_hosts,
            old_counts,
            new_counts,
            same_source=old.source == new.source,
        )
        if reason is None:
            entries.append(
                _gone(
                    old_obs[key],
                    PROBABLY_FIXED,
                    f"Not reported in scan #{new.id}; the host was scanned.",
                )
            )
        else:
            entries.append(_gone(old_obs[key], NOT_CONFIRMED, reason))
    for key in sorted(old_obs.keys() & new_obs.keys()):
        entry, was_hidden = _kept(old_obs[key], new_obs[key], old_given, new_given)
        entries.append(entry)
        hidden += was_hidden
    compared = len(old_obs.keys() | new_obs.keys())
    return Comparison(old, new, old_given, new_given, entries, compared, hidden, tuple(warnings))


def _pairs(conn: sqlite3.Connection, scan_id: int) -> list[tuple[int, str]]:
    rows = conn.execute("SELECT host_id, vuln_key FROM observations WHERE scan_id = ?", (scan_id,))
    return [(r["host_id"], r["vuln_key"]) for r in rows]


def _added(
    row: sqlite3.Row, key: tuple[int, str], old: db.ScanRow, host_in_old: bool, seen_before: bool
) -> Entry:
    if seen_before:
        status, note = RETURNED, f"Not in scan #{old.id}, but seen in an earlier scan."
    elif not host_in_old:
        status, note = NEW, f"New host: it was not in scan #{old.id}."
    else:
        status, note = NEW, "First seen in this scan."
        if not old.complete:
            note += f" Scan #{old.id} was incomplete, so it may not be new."
    why = f"{note} {clean(row['reason'])}"
    return Entry(
        status, clean(row["host_key"]), key[1], row["cve"], clean(row["title"]),
        None, row["tier"], False, why,
    )  # fmt: skip


def _not_seen_reason(
    host_id: int,
    old: db.ScanRow,
    new: db.ScanRow,
    new_hosts: set[int],
    old_counts: Counter,
    new_counts: Counter,
    *,
    same_source: bool,
) -> str | None:
    """Why a finding missing from the new scan is not proof of a fix; None when it is."""
    if host_id not in new_hosts or new_counts[host_id] == 0:
        return f"The host is not in scan #{new.id}."
    if not new.complete:
        return f"Scan #{new.id} is marked incomplete."
    if not same_source:
        return f"The scans come from different scanners ({old.source}, {new.source})."
    if new_counts[host_id] < old_counts[host_id] * FEWER_RESULTS_RATIO:
        return (
            f"The host reported {new_counts[host_id]} results, against {old_counts[host_id]} "
            "before; the scan may have lost its credentials."
        )
    return None


def _gone(row: sqlite3.Row, status: str, why: str) -> Entry:
    return Entry(
        status, clean(row["host_key"]), row["vuln_key"], row["cve"], clean(row["title"]),
        row["tier"], None, False, why,
    )  # fmt: skip


def _kept(
    old: sqlite3.Row, new: sqlite3.Row, old_given: bool, new_given: bool
) -> tuple[Entry, int]:
    """A finding in both scans: still open, and maybe a different tier. Returns (entry, hidden)."""
    comparable = old_given == new_given  # exposure means the same thing in both scans
    # Without comparable exposure, tiers 1 and 2 (the same KEV finding, exposed or not) are one.
    old_tier, new_tier = (old["tier"], new["tier"]) if comparable else (
        _no_exposure(old["tier"]), _no_exposure(new["tier"])
    )  # fmt: skip
    changed = old_tier != new_tier
    hidden = int(not changed and old["tier"] != new["tier"])
    urgent = changed and new_tier < old_tier and new_tier <= SHOWN_TIER
    if changed:
        why = _tier_reasons(old, new, comparable)
    else:
        why = "Still open."
    # With exposure not comparable, show the tier as it was stored but do not claim a change
    # that is only exposure.
    t_old, t_new = old["tier"], new["tier"]
    if hidden:
        t_old = t_new
    return (
        Entry(
            STILL_OPEN, clean(new["host_key"]), new["vuln_key"], new["cve"], clean(new["title"]),
            t_old, t_new, urgent, why,
        ),
        hidden,
    )  # fmt: skip


def _no_exposure(tier: int) -> int:
    return 2 if tier == 1 else tier


def _tier_reasons(old: sqlite3.Row, new: sqlite3.Row, comparable: bool) -> str:
    reasons = []
    if not old["in_kev"] and new["in_kev"]:
        added = f" on {new['kev_date_added']}" if new["kev_date_added"] else ""
        reasons.append(f"added to CISA KEV{added}")
    elif old["in_kev"] and not new["in_kev"]:
        reasons.append("no longer in CISA KEV")
    old_epss, new_epss = old["epss"], new["epss"]
    if (
        old_epss is not None
        and new_epss is not None
        and abs(new_epss - old_epss) >= (EPSS_SHOWN_DELTA)
    ):
        reasons.append(f"EPSS {_percent(old_epss)} → {_percent(new_epss)}")
    if comparable and old["exposed"] != new["exposed"]:
        reasons.append(
            "host now marked internet-facing"
            if new["exposed"]
            else "host no longer marked internet-facing"
        )
    if old["cvss"] != new["cvss"] and old["cvss"] is not None and new["cvss"] is not None:
        reasons.append(f"CVSS {old['cvss']:.1f} → {new['cvss']:.1f}")
    if not reasons:
        return "Tier changed; the cause is not visible in the stored data."
    text = "; ".join(reasons)
    return text[0].upper() + text[1:] + "."
