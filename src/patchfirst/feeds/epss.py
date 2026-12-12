"""EPSS scores (FIRST.org): daily bulk file, cache, lookup.

We use the daily bulk CSV, not the per-CVE API: FIRST says the API is for lookups, not for
keeping a local copy, and one ~3 MB download per day is far gentler on their servers than
querying per scan. Source and format verified on 2026-12-10:

  https://epss.empiricalsecurity.com/epss_scores-current.csv.gz   (the URL redirects)

  #model_version:v2026.06.15,score_date:2026-12-10T12:00:21Z
  cve,epss,percentile
  CVE-1999-0001,0.04753,0.92221
"""

import gzip
import zlib
from collections.abc import Callable, Collection
from dataclasses import dataclass, replace
from datetime import datetime
from io import BytesIO
from pathlib import Path
from typing import NamedTuple

import httpx

from patchfirst.feeds.cache import load_through_cache
from patchfirst.models import FeedError

EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
CACHE_NAME = "epss.csv.gz"
MAX_DECOMPRESSED_BYTES = 100 * 1024 * 1024  # real file is ~12 MB; guards against gzip bombs
_HEADER = ("cve", "epss", "percentile")


class EpssScore(NamedTuple):
    epss: float  # probability of exploitation in the next 30 days, 0..1
    percentile: float  # share of all scored CVEs with a score at or below this one


@dataclass(frozen=True)
class EpssScores:
    scores: dict[str, EpssScore]
    model_version: str | None = None
    score_date: datetime | None = None  # the date the scores were computed for
    fetched_at: datetime | None = None  # when this copy was downloaded
    stale: bool = False
    warning: str | None = None

    def get(self, cve: str) -> EpssScore | None:
        return self.scores.get(cve.strip().upper())

    def __contains__(self, cve: object) -> bool:
        return isinstance(cve, str) and self.get(cve) is not None

    def __len__(self) -> int:
        return len(self.scores)


def parse_epss(
    raw: bytes,
    fetched_at: datetime | None = None,
    only: Collection[str] | None = None,
) -> EpssScores:
    """Parse the bulk file (gzipped or already-decompressed CSV).

    only: keep just these CVEs, to save memory (the full file has ~300k rows).
    Raises FeedError if the file is not in the expected format.
    """
    text = _decode(raw)
    wanted = {c.strip().upper() for c in only} if only is not None else None

    meta: dict[str, str] = {}
    scores: dict[str, EpssScore] = {}
    header_seen = False
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):  # "#model_version:v...,score_date:2026-12-10T12:00:21Z"
            for part in line[1:].split(","):
                key, _, value = part.partition(":")  # the date value contains colons itself
                meta[key.strip()] = value.strip()
            continue
        if not header_seen:
            if tuple(c.strip().lower() for c in line.split(",")) != _HEADER:
                raise FeedError(f"EPSS file has an unexpected header: {line[:80]!r}")
            header_seen = True
            continue
        cells = line.split(",")
        if len(cells) != 3:
            continue
        cve = cells[0].strip().upper()
        if wanted is not None and cve not in wanted:
            continue
        try:
            epss, percentile = float(cells[1]), float(cells[2])
        except ValueError:
            continue
        if 0.0 <= epss <= 1.0 and 0.0 <= percentile <= 1.0:
            scores[cve] = EpssScore(epss, percentile)

    if not header_seen:
        raise FeedError("EPSS file has no header row.")
    return EpssScores(
        scores=scores,
        model_version=meta.get("model_version"),
        score_date=_parse_datetime(meta.get("score_date")),
        fetched_at=fetched_at,
    )


def load_epss(
    *,
    only: Collection[str] | None = None,
    offline: bool = False,
    force: bool = False,
    cache_dir: Path | None = None,
    client: httpx.Client | None = None,
    now: datetime | None = None,
    on_download: Callable[[], None] | None = None,
) -> EpssScores:
    """Return EPSS scores (cache-first; see load_through_cache for the rules)."""
    loaded = load_through_cache(
        name=CACHE_NAME,
        url=EPSS_URL,
        label="EPSS",
        parse=lambda raw, fetched_at: parse_epss(raw, fetched_at, only),
        offline=offline,
        force=force,
        cache_dir=cache_dir,
        client=client,
        now=now,
        on_download=on_download,
    )
    return replace(loaded.value, stale=loaded.stale, warning=loaded.warning)


def _decode(raw: bytes) -> str:
    # httpx transparently undoes Content-Encoding, so the bytes may already be plain CSV.
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.GzipFile(fileobj=BytesIO(raw)).read(MAX_DECOMPRESSED_BYTES + 1)
        except (OSError, EOFError, zlib.error) as exc:
            raise FeedError(f"EPSS file is not valid gzip: {exc}") from exc
        if len(raw) > MAX_DECOMPRESSED_BYTES:
            raise FeedError("EPSS file is unexpectedly large when decompressed; refusing it.")
    try:
        return raw.decode("utf-8-sig")  # tolerate a BOM
    except UnicodeDecodeError as exc:
        raise FeedError("EPSS file is not valid UTF-8 text.") from exc


def _parse_datetime(value: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(value) if value else None
    except ValueError:
        return None
