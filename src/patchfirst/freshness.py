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
IMPORT_SCAN_OLDER_THAN_FEEDS_DAYS = 14  # `import`: a scan this much older than the feeds warns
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
    epss_fetched: date | None = None  # when the cached copy was downloaded
    kev_fetched: date | None = None


def scan_older_than_feeds(
    scan_date: date | None, feed_date: date | None
) -> FreshnessWarning | None:
    """For `import`: the scan is much older than the feed data its tiers are computed from.

    The feeds cannot be asked what they said on the scan day, so an import records today's EPSS
    and KEV values. That is right for "what is urgent now" but not for "what was urgent then".
    """
    if scan_date is None or feed_date is None:
        return None
    gap = (feed_date - scan_date).days
    if gap <= IMPORT_SCAN_OLDER_THAN_FEEDS_DAYS:
        return None
    return FreshnessWarning(
        "warning",
        f"The scan ({scan_date.isoformat()}) is {gap} days older than the threat feeds "
        f"({feed_date.isoformat()}). Tiers are stored with the feed values from this import, "
        "not those of the scan day.",
    )


def to_date(value: datetime | None) -> date | None:
    """The calendar date of a feed timestamp (they are UTC), or None when the feed has none."""
    return value.date() if value else None


def assess(
    scan_date: date | None,
    epss_date: date | None,
    kev_date: date | None,
    now: datetime | None = None,
    *,
    epss_fetched: date | None = None,
    kev_fetched: date | None = None,
) -> Freshness:
    """Age of the scan and of both feeds, with the warnings the thresholds call for.

    A feed is as old as its *download*, not as its own date: CISA publishes the KEV catalog on
    weekdays only, so on a Monday a copy fetched minutes ago still says "released Friday". The
    feed's own date is shown for information. A copy without a known download time is judged
    by the feed's own date instead.
    """
    today = (now or datetime.now(UTC)).date()
    warnings: list[FreshnessWarning] = []
    lines = [
        _scan_line(scan_date, today, warnings),
        _feed_line("EPSS", epss_date, epss_fetched, "scores for", today, warnings),
        _feed_line("KEV", kev_date, kev_fetched, "catalog released", today, warnings),
    ]
    return Freshness(
        scan_date, epss_date, kev_date, tuple(lines), tuple(warnings), epss_fetched, kev_fetched
    )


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
    label: str,
    feed_date: date | None,
    fetched: date | None,
    dated: str,
    today: date,
    warnings: list[FreshnessWarning],
) -> FreshnessLine:
    if fetched is None:  # no download time on record: the feed's own date is all there is
        if feed_date is None:
            return FreshnessLine(label, "unknown")
        age = (today - feed_date).days
        text = f"{feed_date.isoformat()} ({_age(age)})"
        what = f"{label} data is {age} days old ({feed_date.isoformat()})"
    else:
        age = (today - fetched).days
        text = f"fetched {fetched.isoformat()} ({_age(age)})"
        if feed_date is not None:
            text += f", {dated} {feed_date.isoformat()}"
        what = f"{label} data was fetched {age} days ago ({fetched.isoformat()})"
    if age <= FEED_WARN_DAYS:
        return FreshnessLine(label, text)
    warnings.append(FreshnessWarning("warning", f"{what}; run `patchfirst update` to refresh it."))
    return FreshnessLine(label, text, "warning")


def _age(days: int) -> str:
    if days < 0:
        return f"{-days} day{'s' if days != -1 else ''} in the future"
    if days == 0:
        return "today"
    return f"{days} day{'s' if days != 1 else ''} ago"
