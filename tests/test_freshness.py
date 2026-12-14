from datetime import UTC, date, datetime

import pytest

from patchfirst.freshness import assess

NOW = datetime(2026, 12, 10, 23, 59, tzinfo=UTC)  # late in the day: only the date may matter
TODAY = date(2026, 12, 10)


def _days_ago(n: int) -> date:
    return date.fromordinal(TODAY.toordinal() - n)


def _scan_warning(scan: date | None):
    result = assess(scan, TODAY, TODAY, NOW)
    scan_warnings = [w for w in result.warnings if "Scan" in w.text]
    return scan_warnings[0] if scan_warnings else None


def test_fresh_everything_has_no_warnings():
    result = assess(TODAY, TODAY, _days_ago(1), NOW)
    assert result.warnings == ()
    assert [line.text for line in result.lines] == [
        "2026-12-10 (today)",
        "2026-12-10 (today)",
        "2026-12-09 (1 day ago)",
    ]
    assert [line.label for line in result.lines] == ["Scan", "EPSS", "KEV"]


def test_comparison_is_by_date_not_by_hours():
    # 23:59 today vs a scan "yesterday" is one day, however few hours that is.
    assert assess(_days_ago(1), TODAY, TODAY, NOW).lines[0].text == "2026-12-09 (1 day ago)"
    early = datetime(2026, 12, 10, 0, 1, tzinfo=UTC)
    assert assess(_days_ago(7), TODAY, TODAY, early).warnings == ()


@pytest.mark.parametrize(
    ("age", "level"),
    [(7, None), (8, "warning"), (30, "warning"), (31, "critical"), (400, "critical")],
)
def test_scan_age_thresholds(age, level):
    warning = _scan_warning(_days_ago(age))
    assert (warning.level if warning else None) == level


def test_old_scan_recommends_a_rescan():
    assert "rescan recommended" in _scan_warning(_days_ago(31)).text
    assert "rescan recommended" not in _scan_warning(_days_ago(8)).text


@pytest.mark.parametrize(("age", "warns"), [(2, False), (3, True)])
def test_feed_age_threshold_is_two_days(age, warns):
    for kwargs in ({"epss_date": _days_ago(age)}, {"kev_date": _days_ago(age)}):
        args = {"scan_date": TODAY, "epss_date": TODAY, "kev_date": TODAY, **kwargs}
        assert bool(assess(now=NOW, **args).warnings) is warns


def test_feed_warning_names_the_feed_and_the_fix():
    result = assess(TODAY, _days_ago(5), TODAY, NOW)
    (warning,) = result.warnings
    assert warning.level == "warning"
    assert warning.text.startswith("EPSS data is 5 days old (2026-12-05)")
    assert "patchfirst update" in warning.text
    assert result.lines[1].level == "warning"
    assert result.lines[0].level is None


def test_feed_age_counts_from_the_download_not_from_the_feed_date():
    # Monday, minutes after a download: the catalog says Friday, the feed is not stale.
    monday = datetime(2026, 12, 14, 8, 35, tzinfo=UTC)
    friday, today = date(2026, 12, 11), monday.date()
    result = assess(
        today, date(2026, 12, 13), friday, monday, epss_fetched=today, kev_fetched=today
    )
    assert result.warnings == ()
    assert result.lines[1].text == "fetched 2026-12-14 (today), scores for 2026-12-13"
    assert result.lines[2].text == "fetched 2026-12-14 (today), catalog released 2026-12-11"
    assert (result.epss_fetched, result.kev_fetched) == (today, today)


@pytest.mark.parametrize(("age", "warns"), [(2, False), (3, True)])
def test_download_age_threshold_is_two_days(age, warns):
    result = assess(TODAY, TODAY, TODAY, NOW, kev_fetched=_days_ago(age), epss_fetched=TODAY)
    assert bool(result.warnings) is warns


def test_a_fresh_feed_date_does_not_hide_an_old_download():
    # The cache file is five days old even though the data inside claims to be from today.
    result = assess(TODAY, TODAY, TODAY, NOW, epss_fetched=_days_ago(5), kev_fetched=TODAY)
    (warning,) = result.warnings
    assert warning.text == (
        "EPSS data was fetched 5 days ago (2026-12-05); run `patchfirst update` to refresh it."
    )
    assert result.lines[1].level == "warning" and result.lines[2].level is None


def test_download_date_is_shown_even_when_the_feed_has_no_date():
    result = assess(None, None, None, NOW, kev_fetched=TODAY)
    assert result.lines[2].text == "fetched 2026-12-10 (today)"
    assert result.lines[1].text == "unknown"


def test_unknown_dates_are_shown_as_unknown_without_crashing():
    result = assess(None, None, None, NOW)
    assert [line.text for line in result.lines] == ["unknown"] * 3
    assert result.warnings == ()


def test_scan_date_in_the_future_gets_its_own_warning():
    result = assess(date(2026, 12, 20), TODAY, TODAY, NOW)
    (warning,) = result.warnings
    assert "in the future" in warning.text and "2026-12-20" in warning.text
    assert "old" not in warning.text
    assert result.lines[0].text == "2026-12-20 (10 days in the future)"


def test_one_day_ahead_is_tolerated_for_naive_local_time():
    # A scanner east of UTC finishing after midnight local time is already "tomorrow".
    assert assess(date(2026, 12, 11), TODAY, TODAY, NOW).warnings == ()
    assert assess(date(2026, 12, 12), TODAY, TODAY, NOW).warnings != ()


def test_now_defaults_to_the_real_clock():
    today = datetime.now(UTC).date()
    assert assess(today, today, today).warnings == ()
