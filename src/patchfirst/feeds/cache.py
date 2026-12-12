"""Local cache and polite downloading for the public feeds.

Cached files live in the OS cache dir (platformdirs). A file's mtime is its fetch time;
nothing else is stored. Feeds are refreshed at most once per CACHE_TTL.
"""

import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import platformdirs

from patchfirst import __version__
from patchfirst.models import FeedError

CACHE_TTL = timedelta(hours=24)

TIMEOUT = httpx.Timeout(30.0, connect=10.0)
ATTEMPTS = 3
RETRY_DELAY = 2.0  # seconds, doubled after each failed attempt
RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024  # sanity cap, far above any real feed


@dataclass(frozen=True, slots=True)
class CachedFile:
    path: Path
    fetched_at: datetime  # timezone-aware, UTC

    def is_fresh(self, now: datetime) -> bool:
        return now - self.fetched_at < CACHE_TTL


CACHE_DIR_ENV = "PATCHFIRST_CACHE_DIR"


def default_cache_dir() -> Path:
    """The cache directory: $PATCHFIRST_CACHE_DIR if set, otherwise the OS cache location."""
    override = os.environ.get(CACHE_DIR_ENV, "").strip()
    if override:
        return Path(override).expanduser()
    # appauthor=False avoids a redundant "patchfirst/patchfirst" folder on Windows.
    return Path(platformdirs.user_cache_dir("patchfirst", appauthor=False))


def cached_file(name: str, cache_dir: Path | None = None) -> CachedFile | None:
    path = (cache_dir or default_cache_dir()) / name
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return None
    return CachedFile(path, datetime.fromtimestamp(mtime, tz=UTC))


def write_cache(name: str, data: bytes, cache_dir: Path | None = None) -> CachedFile:
    """Write atomically so an interrupted run never leaves a half-written cache file."""
    directory = cache_dir or default_cache_dir()
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)
    return CachedFile(path, datetime.fromtimestamp(path.stat().st_mtime, tz=UTC))


@dataclass(frozen=True, slots=True)
class Loaded[T]:
    value: T
    stale: bool = False  # data older than CACHE_TTL, or a refresh failed
    warning: str | None = None  # human-readable reason, for the CLI to show


def load_through_cache[T](
    *,
    name: str,
    url: str,
    label: str,
    parse: Callable[[bytes, datetime], T],
    offline: bool = False,
    force: bool = False,
    cache_dir: Path | None = None,
    client: httpx.Client | None = None,
    now: datetime | None = None,
    on_download: Callable[[], None] | None = None,
) -> Loaded[T]:
    """Return a parsed feed, using the cache while it is fresh.

    offline: never touch the network; a stale cache is returned with a warning.
    force:   always try to download (used by `update`).
    on_download: called just before a download starts, so the CLI can tell the user.
    If the download or its validation fails and a cache exists, the cached copy is
    returned with a warning. A downloaded file is parsed *before* it replaces the cache.
    `parse(raw, fetched_at)` must raise FeedError on bad input.
    """
    now = now or datetime.now(UTC)
    cached = cached_file(name, cache_dir)

    def from_cache(entry: CachedFile) -> Loaded[T]:
        try:
            raw = entry.path.read_bytes()
        except OSError as exc:
            raise FeedError(f"Cannot read {label} cache: {exc}") from exc
        value = parse(raw, entry.fetched_at)
        if entry.is_fresh(now):
            return Loaded(value)
        age_hours = int((now - entry.fetched_at).total_seconds() // 3600)
        warning = f"{label} cache is {age_hours}h old (older than 24h). Run `patchfirst update`."
        return Loaded(value, stale=True, warning=warning)

    if offline:
        if cached is None:
            raise FeedError(f"No {label} cache found. Run `patchfirst update` while online first.")
        return from_cache(cached)
    if cached is not None and cached.is_fresh(now) and not force:
        return from_cache(cached)

    if on_download is not None:
        on_download()
    try:
        raw = download(url, client=client)
        value = parse(raw, now)
    except FeedError as exc:
        if cached is None:
            raise
        return Loaded(from_cache(cached).value, True, f"{exc} Using cached {label} data instead.")
    try:
        write_cache(name, raw, cache_dir)
    except OSError as exc:  # a read-only cache dir must not break the analysis itself
        return Loaded(value, False, f"Could not write {label} cache: {exc}")
    return Loaded(value)


def download(url: str, *, client: httpx.Client | None = None) -> bytes:
    """GET a URL with timeouts and retries (network errors, 429 and 5xx). Raises FeedError."""
    own_client = client is None
    if client is None:
        client = httpx.Client(
            timeout=TIMEOUT,
            follow_redirects=True,
            headers={"User-Agent": f"patchfirst/{__version__}"},
        )
    last_error = "unknown error"
    try:
        for attempt in range(ATTEMPTS):
            if attempt:
                time.sleep(RETRY_DELAY * 2 ** (attempt - 1))
            try:
                response = client.get(url)
                if response.status_code in RETRY_STATUS:
                    last_error = f"HTTP {response.status_code}"
                    continue
                response.raise_for_status()
            except httpx.HTTPStatusError as exc:  # other 4xx/3xx: retrying will not help
                raise FeedError(
                    f"Download failed for {url}: HTTP {exc.response.status_code}"
                ) from exc
            except httpx.TransportError as exc:  # timeouts, DNS, connection resets
                last_error = f"{type(exc).__name__}: {exc}"
                continue
            if len(response.content) > MAX_DOWNLOAD_BYTES:
                raise FeedError(f"Download from {url} is unexpectedly large; refusing it.")
            return response.content
    finally:
        if own_client:
            client.close()
    raise FeedError(f"Download failed for {url} after {ATTEMPTS} attempts ({last_error}).")
