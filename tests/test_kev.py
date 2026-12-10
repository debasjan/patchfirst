import os
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from patchfirst.feeds import cache
from patchfirst.feeds.kev import CACHE_NAME, KEV_URL, load_kev, parse_kev
from patchfirst.models import FeedError

FIXTURE = Path(__file__).parent / "fixtures" / "kev_sample.json"
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def _ok(request):
    return httpx.Response(200, content=FIXTURE.read_bytes())


def _must_not_be_called(request):
    raise AssertionError("network used unexpectedly")


def _seed_cache(tmp_path, age=timedelta(hours=1), content=None):
    path = tmp_path / CACHE_NAME
    path.write_bytes(FIXTURE.read_bytes() if content is None else content.encode())
    stamp = (NOW - age).timestamp()
    os.utime(path, (stamp, stamp))
    return path


# --- parsing ---------------------------------------------------------------------------


def test_parse_fixture():
    catalog = parse_kev(FIXTURE.read_bytes())
    assert len(catalog) == 4
    assert catalog.catalog_version == "2026.12.01"
    assert catalog.date_released == datetime(2026, 12, 1, 14, 0, tzinfo=UTC)
    log4j = catalog.get("CVE-2021-44228")
    assert log4j.date_added == date(2021, 12, 10)
    assert log4j.known_ransomware is True
    assert catalog.get("CVE-2014-6271").known_ransomware is False


def test_lookup_is_case_insensitive_and_misses_cleanly():
    catalog = parse_kev(FIXTURE.read_bytes())
    assert "cve-2021-44228" in catalog
    assert " CVE-2017-0144 " in catalog
    assert "CVE-1999-0001" not in catalog
    assert catalog.get("CVE-1999-0001") is None


def test_parse_real_feed_shape_with_extra_fields():
    raw = (
        '{"catalogVersion":"x","dateReleased":"2026-12-10T15:32:03.5045Z","count":1,'
        '"vulnerabilities":[{"cveID":"CVE-2026-1234","dateAdded":"2026-12-10",'
        '"knownRansomwareCampaignUse":"Unknown","forensicTriage":"Yes","cwes":["CWE-639"]}]}'
    )
    catalog = parse_kev(raw)
    assert catalog.date_released.year == 2026
    assert catalog.get("CVE-2026-1234").known_ransomware is False


def test_parse_skips_bad_entries_and_dates():
    raw = (
        '{"vulnerabilities":["junk",{"nocve":1},'
        '{"cveID":"CVE-2020-0001","dateAdded":"not-a-date"}]}'
    )
    catalog = parse_kev(raw)
    assert len(catalog) == 1
    assert catalog.get("CVE-2020-0001").date_added is None


@pytest.mark.parametrize("raw", ["not json", "[]", '{"vulnerabilities": 3}', b"\xff\xfe"])
def test_parse_rejects_garbage(raw):
    with pytest.raises(FeedError):
        parse_kev(raw)


# --- load_kev: cache behaviour -----------------------------------------------------------


def test_fresh_cache_is_used_without_network(tmp_path):
    _seed_cache(tmp_path, age=timedelta(hours=2))
    catalog = load_kev(cache_dir=tmp_path, client=_client(_must_not_be_called), now=NOW)
    assert len(catalog) == 4
    assert not catalog.stale
    assert catalog.warning is None
    assert catalog.fetched_at == NOW - timedelta(hours=2)


def test_no_cache_downloads_and_stores(tmp_path):
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return _ok(request)

    catalog = load_kev(cache_dir=tmp_path, client=_client(handler), now=NOW)
    assert seen == [KEV_URL]
    assert len(catalog) == 4
    assert (tmp_path / CACHE_NAME).read_bytes() == FIXTURE.read_bytes()
    assert not list(tmp_path.glob("*.tmp"))


def test_stale_cache_triggers_refresh(tmp_path):
    _seed_cache(tmp_path, age=timedelta(hours=30), content='{"vulnerabilities": []}')
    catalog = load_kev(cache_dir=tmp_path, client=_client(_ok), now=NOW)
    assert len(catalog) == 4
    assert not catalog.stale


def test_force_refreshes_even_if_fresh(tmp_path):
    _seed_cache(tmp_path, age=timedelta(minutes=5), content='{"vulnerabilities": []}')
    catalog = load_kev(force=True, cache_dir=tmp_path, client=_client(_ok), now=NOW)
    assert len(catalog) == 4


def test_offline_uses_cache_and_never_touches_network(tmp_path):
    _seed_cache(tmp_path, age=timedelta(hours=1))
    catalog = load_kev(
        offline=True, cache_dir=tmp_path, client=_client(_must_not_be_called), now=NOW
    )
    assert len(catalog) == 4
    assert not catalog.stale


def test_offline_with_stale_cache_warns(tmp_path):
    _seed_cache(tmp_path, age=timedelta(hours=50))
    catalog = load_kev(offline=True, cache_dir=tmp_path, now=NOW)
    assert catalog.stale
    assert "50h old" in catalog.warning
    assert len(catalog) == 4


def test_offline_without_cache_fails(tmp_path):
    with pytest.raises(FeedError, match="patchfirst update"):
        load_kev(offline=True, cache_dir=tmp_path, now=NOW)


def test_download_failure_falls_back_to_stale_cache(tmp_path):
    _seed_cache(tmp_path, age=timedelta(hours=30))
    client = _client(lambda request: httpx.Response(404))
    catalog = load_kev(cache_dir=tmp_path, client=client, now=NOW)
    assert catalog.stale
    assert "HTTP 404" in catalog.warning
    assert len(catalog) == 4


def test_download_failure_without_cache_raises(tmp_path):
    client = _client(lambda request: httpx.Response(404))
    with pytest.raises(FeedError, match="HTTP 404"):
        load_kev(cache_dir=tmp_path, client=client, now=NOW)


def test_invalid_download_does_not_replace_good_cache(tmp_path):
    path = _seed_cache(tmp_path, age=timedelta(hours=30))
    client = _client(lambda request: httpx.Response(200, content=b"<html>captive portal</html>"))
    catalog = load_kev(cache_dir=tmp_path, client=client, now=NOW)
    assert catalog.stale
    assert path.read_bytes() == FIXTURE.read_bytes()


# --- download(): retries -----------------------------------------------------------------


def test_download_retries_server_errors_then_succeeds():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(503) if len(calls) < 3 else httpx.Response(200, content=b"ok")

    assert cache.download("https://example.test/x", client=_client(handler)) == b"ok"
    assert len(calls) == 3


def test_download_gives_up_after_max_attempts():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(500)

    with pytest.raises(FeedError, match="3 attempts"):
        cache.download("https://example.test/x", client=_client(handler))
    assert len(calls) == cache.ATTEMPTS


def test_download_retries_connection_errors():
    calls = []

    def handler(request):
        calls.append(1)
        if len(calls) == 1:
            raise httpx.ConnectError("boom")
        return httpx.Response(200, content=b"ok")

    assert cache.download("https://example.test/x", client=_client(handler)) == b"ok"


def test_download_does_not_retry_client_errors():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(403)

    with pytest.raises(FeedError, match="HTTP 403"):
        cache.download("https://example.test/x", client=_client(handler))
    assert len(calls) == 1
