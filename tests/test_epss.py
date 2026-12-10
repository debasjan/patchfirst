import gzip
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from patchfirst.feeds import epss
from patchfirst.feeds.epss import CACHE_NAME, EPSS_URL, load_epss, parse_epss
from patchfirst.models import FeedError

CSV = (Path(__file__).parent / "fixtures" / "epss_sample.csv").read_bytes()
GZ = gzip.compress(CSV)
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def _ok(request):
    return httpx.Response(200, content=GZ)


# --- parsing ---------------------------------------------------------------------------


def test_parse_gzip_and_plain_csv_are_equivalent():
    assert parse_epss(GZ).scores == parse_epss(CSV).scores


def test_parse_fixture():
    result = parse_epss(GZ)
    assert len(result) == 7
    assert result.model_version == "v2026.06.15"
    assert result.score_date == datetime(2026, 12, 9, 12, 0, 21, tzinfo=UTC)
    log4j = result.get("CVE-2021-44228")
    assert log4j.epss == pytest.approx(0.94444)
    assert log4j.percentile == pytest.approx(0.9996)
    assert result.get(" cve-2016-2183 ").epss == pytest.approx(0.004)
    assert "CVE-1999-0001" not in result


def test_parse_only_filters_rows():
    result = parse_epss(GZ, only=["cve-2021-44228", "CVE-2014-6271", "CVE-0000-0000"])
    assert set(result.scores) == {"CVE-2021-44228", "CVE-2014-6271"}
    assert result.model_version == "v2026.06.15"  # metadata survives filtering


def test_parse_tolerates_bom_blank_lines_and_bad_rows():
    raw = (
        "﻿#model_version:v1\n\ncve,epss,percentile\n"
        "CVE-2020-0001,0.5,0.6\n"
        "CVE-2020-0002,abc,0.6\n"  # not a number
        "CVE-2020-0003,1.5,0.6\n"  # out of range
        "CVE-2020-0004,0.5\n"  # missing column
        "CVE-2020-0005,0.1,0.2,extra\n"  # extra column
    ).encode()
    result = parse_epss(raw)
    assert set(result.scores) == {"CVE-2020-0001"}
    assert result.score_date is None


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"#only a comment\n",
        b"cve,score,rank\nCVE-2020-0001,0.5,0.5\n",  # format changed: refuse, do not guess
        b"<html>captive portal</html>",
        b"\xff\xfe\x00bad",
        gzip.compress(b"cve,epss,percentile\n")[:-8],  # truncated gzip
        b"\x1f\x8bnot really gzip",
    ],
)
def test_parse_rejects_garbage(raw):
    with pytest.raises(FeedError):
        parse_epss(raw)


def test_parse_refuses_gzip_bomb(monkeypatch):
    monkeypatch.setattr(epss, "MAX_DECOMPRESSED_BYTES", 100)
    bomb = gzip.compress(b"cve,epss,percentile\n" + b"CVE-2020-0001,0.5,0.5\n" * 50)
    with pytest.raises(FeedError, match="unexpectedly large"):
        parse_epss(bomb)


# --- load_epss -----------------------------------------------------------------------------


def test_load_downloads_then_serves_from_cache(tmp_path):
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return _ok(request)

    first = load_epss(cache_dir=tmp_path, client=_client(handler), now=NOW)
    assert len(first) == 7
    assert (tmp_path / CACHE_NAME).read_bytes() == GZ

    def must_not_be_called(request):
        raise AssertionError("network used unexpectedly")

    second = load_epss(cache_dir=tmp_path, client=_client(must_not_be_called), now=NOW)
    assert len(second) == 7
    assert seen == [EPSS_URL]
    assert not second.stale


def test_load_only_keeps_requested_cves(tmp_path):
    result = load_epss(only=["CVE-2021-44228"], cache_dir=tmp_path, client=_client(_ok), now=NOW)
    assert set(result.scores) == {"CVE-2021-44228"}
    assert (tmp_path / CACHE_NAME).read_bytes() == GZ  # cache keeps the full file


def test_offline_stale_cache_warns(tmp_path):
    path = tmp_path / CACHE_NAME
    path.write_bytes(GZ)
    stamp = (NOW - timedelta(hours=72)).timestamp()
    os.utime(path, (stamp, stamp))
    result = load_epss(offline=True, cache_dir=tmp_path, now=NOW)
    assert result.stale
    assert "72h old" in result.warning
    assert len(result) == 7


def test_failed_refresh_keeps_good_cache(tmp_path):
    path = tmp_path / CACHE_NAME
    path.write_bytes(GZ)
    stamp = (NOW - timedelta(hours=30)).timestamp()
    os.utime(path, (stamp, stamp))
    client = _client(lambda request: httpx.Response(200, content=b"<html>login</html>"))
    result = load_epss(cache_dir=tmp_path, client=client, now=NOW)
    assert result.stale
    assert "Using cached EPSS data" in result.warning
    assert path.read_bytes() == GZ
