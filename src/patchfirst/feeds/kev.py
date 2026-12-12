"""CISA Known Exploited Vulnerabilities (KEV) feed: download, cache, lookup.

Feed URL and JSON layout verified against cisa.gov on 2026-12-10. The data is CC0 1.0.
Top level: catalogVersion, dateReleased, count, vulnerabilities[]. Each entry has cveID,
dateAdded (YYYY-MM-DD), knownRansomwareCampaignUse ("Known" / "Unknown"), and more fields
we do not need.
"""

import json
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import date, datetime
from pathlib import Path

import httpx

from patchfirst.feeds.cache import load_through_cache
from patchfirst.models import FeedError

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE_NAME = "kev.json"


@dataclass(frozen=True, slots=True)
class KevEntry:
    cve: str
    date_added: date | None
    known_ransomware: bool


@dataclass(frozen=True)
class KevCatalog:
    entries: dict[str, KevEntry]
    catalog_version: str | None = None
    date_released: datetime | None = None
    fetched_at: datetime | None = None  # when this copy was downloaded
    stale: bool = False  # cache older than the TTL, or a refresh failed
    warning: str | None = None  # why, for the CLI to show

    def get(self, cve: str) -> KevEntry | None:
        return self.entries.get(cve.strip().upper())

    def __contains__(self, cve: object) -> bool:
        return isinstance(cve, str) and self.get(cve) is not None

    def __len__(self) -> int:
        return len(self.entries)


def parse_kev(raw: bytes | str, fetched_at: datetime | None = None) -> KevCatalog:
    """Parse the KEV JSON. Raises FeedError if it is not a KEV-shaped document."""
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise FeedError(f"KEV feed is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise FeedError("KEV feed has an unexpected structure (no 'vulnerabilities' list).")

    entries: dict[str, KevEntry] = {}
    for item in data["vulnerabilities"]:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cveID") or "").strip().upper()
        if not cve:
            continue
        entries[cve] = KevEntry(
            cve=cve,
            date_added=_parse_date(item.get("dateAdded")),
            known_ransomware=str(item.get("knownRansomwareCampaignUse", "")).lower() == "known",
        )
    version = data.get("catalogVersion")
    return KevCatalog(
        entries=entries,
        catalog_version=version if isinstance(version, str) else None,
        date_released=_parse_datetime(data.get("dateReleased")),
        fetched_at=fetched_at,
    )


def load_kev(
    *,
    offline: bool = False,
    force: bool = False,
    cache_dir: Path | None = None,
    client: httpx.Client | None = None,
    now: datetime | None = None,
    on_download: Callable[[], None] | None = None,
) -> KevCatalog:
    """Return the KEV catalog (cache-first; see load_through_cache for the rules)."""
    loaded = load_through_cache(
        name=CACHE_NAME,
        url=KEV_URL,
        label="KEV",
        parse=parse_kev,
        offline=offline,
        force=force,
        cache_dir=cache_dir,
        client=client,
        now=now,
        on_download=on_download,
    )
    return replace(loaded.value, stale=loaded.stale, warning=loaded.warning)


def _parse_date(value: object) -> date | None:
    try:
        return date.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None


def _parse_datetime(value: object) -> datetime | None:
    try:
        return datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None
