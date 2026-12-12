"""How fresh the data behind a ranking is: the scan itself and the two threat feeds.

Everything is compared as calendar dates (days), never hours: scanners write local time
without a zone, so anything finer would only be false precision. `now` is injectable so the
rules can be tested with fixed dates.
"""

from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Literal

# The thresholds live here, in one place.
FEED_WARN_DAYS = 2  # a feed older than this gets a yellow warning
SCAN_WARN_DAYS = 7  # a scan older than this gets a yellow warning
SCAN_CRITICAL_DAYS = 30  # ... and one older than this a red one: rescan
# Naive scanner timestamps may be a day ahead of UTC without being wrong.
FUTURE_TOLERANCE_DAYS = 1

Level = Literal["warning", "critical"]


@dataclass(frozen=True, slots=True)
class FreshnessLine:
    """One of the three lines under the table: "Scan: 2026-12-12 (today)"."""

    label: str
    text: str
    level: Level | None = None  # None: nothing to warn about


@dataclass(frozen=True, slots=True)
class FreshnessWarning:
    level: Level
    text: str


@dataclass(frozen=True, slots=True)
class Freshness:
    scan_date: date | None
    epss_date: date | None
    kev_date: date | None
    lines: tuple[FreshnessLine, ...]
    warnings: tuple[FreshnessWarning, ...]


def to_date(value: datetime | None) -> date | None:
    """The calendar date of a feed timestamp (they are UTC), or None when the feed has none."""
    return value.date() if value else None


def assess(
    scan_date: date | None,
    epss_date: date | None,
    kev_date: date | None,
    now: datetime | None = None,
) -> Freshness:
    """Age of the scan and of both feeds, with the warnings the thresholds call for."""
    today = (now or datetime.now(UTC)).date()
    warnings: list[FreshnessWarning] = []
    lines = [
        _scan_line(scan_date, today, warnings),
        _feed_line("EPSS", epss_date, today, warnings),
        _feed_line("KEV", kev_date, today, warnings),
    ]
    return Freshness(scan_date, epss_date, kev_date, tuple(lines), tuple(warnings))


def _scan_line(
    scan_date: date | None, today: date, warnings: list[FreshnessWarning]
) -> FreshnessLine:
    if scan_date is None:
        return FreshnessLine("Scan", "unknown")
    age = (today - scan_date).days
    text = f"{scan_date.isoformat()} ({_age(age)})"
    if scan_date > today + timedelta(days=FUTURE_TOLERANCE_DAYS):
        warning = FreshnessWarning(
            "warning",
            f"Scan date {scan_date.isoformat()} is in the future; check the scanner's clock.",
        )
    elif age > SCAN_CRITICAL_DAYS:
        warning = FreshnessWarning(
            "critical",
            f"Scan is {age} days old ({scan_date.isoformat()}): rescan recommended.",
        )
    elif age > SCAN_WARN_DAYS:
        warning = FreshnessWarning(
            "warning", f"Scan is {age} days old ({scan_date.isoformat()}); consider rescanning."
        )
    else:
        return FreshnessLine("Scan", text)
    warnings.append(warning)
    return FreshnessLine("Scan", text, warning.level)


def _feed_line(
    label: str, feed_date: date | None, today: date, warnings: list[FreshnessWarning]
) -> FreshnessLine:
    if feed_date is None:
        return FreshnessLine(label, "unknown")
    age = (today - feed_date).days
    text = f"{feed_date.isoformat()} ({_age(age)})"
    if age <= FEED_WARN_DAYS:
        return FreshnessLine(label, text)
    warnings.append(
        FreshnessWarning(
            "warning",
            f"{label} data is {age} days old ({feed_date.isoformat()}); "
            "run `patchfirst update` to refresh it.",
        )
    )
    return FreshnessLine(label, text, "warning")


def _age(days: int) -> str:
    if days < 0:
        return f"{-days} day{'s' if days != -1 else ''} in the future"
    if days == 0:
        return "today"
    return f"{days} day{'s' if days != 1 else ''} ago"
