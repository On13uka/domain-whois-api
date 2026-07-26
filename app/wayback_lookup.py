"""First-seen-online via Internet Archive Wayback Machine CDX API.

Returns the earliest archived snapshot of a domain. Useful for KYC/anti-fraud
("is this domain freshly spun up?") and pairs with domain age.

Two endpoints considered:
- Availability API: archive.org/wayback/available?url=  -> closest snapshot.
- CDX API: web.archive.org/cdx/search/cdx?url=&limit=1&from=1990&output=json
  -> earliest capture row (what we use).

The CDX API returns rows like:
  ["example.com","19960101000000","http://example.com","text/html","200",
   "ABCDEFG","12345"]

We use the timestamp (column 1, YYYYMMDDhhmmss) to compute first_seen_online.

Caching: 30-day TTL (archives don't change retroactively often). Best-effort:
no SLA from IA, occasional 503s. Never raises - on failure returns None.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any

import httpx

logger = logging.getLogger("domain-whois.wayback")

CDX_URL = (
    "https://web.archive.org/cdx/search/cdx"
    "?url={url}&limit=1&output=json&from=1990&fl=timestamp,original"
)
WAYBACK_TIMEOUT = 10.0
CACHE_TTL = 30 * 24 * 60 * 60  # 30 days
CACHE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
    "wayback-cache",
)


def _cache_path(domain: str) -> str:
    h = hashlib.sha256(domain.lower().encode("ascii", "ignore")).hexdigest()
    return os.path.join(CACHE_DIR, f"{h}.json")


def _load_cached(domain: str) -> dict[str, Any] | None:
    path = _cache_path(domain)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            payload = json.load(f)
    except (ValueError, OSError):
        return None
    cached_at = payload.get("cached_at")
    if not cached_at:
        return None
    try:
        age = time.time() - float(cached_at)
    except (TypeError, ValueError):
        return None
    if age > CACHE_TTL:
        return None
    return payload.get("data")


def _save_cache(domain: str, data: dict[str, Any]) -> None:
    try:
        os.makedirs(CACHE_DIR, exist_ok=True)
        payload = {"cached_at": time.time(), "data": data}
        with open(_cache_path(domain), "w", encoding="utf-8") as f:
            json.dump(payload, f)
    except OSError as e:
        logger.warning("wayback cache write failed for %s: %s", domain, e)


def _parse_cdx_timestamp(ts: str) -> str | None:
    """Convert a CDX 'YYYYMMDDhhmmss' timestamp to ISO 8601."""
    if not ts or len(ts) < 14 or not ts.isdigit():
        return None
    try:
        dt = datetime.strptime(ts[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
        return dt.isoformat()
    except ValueError:
        return None


def fetch_first_seen_online(domain: str) -> dict[str, Any] | None:
    """Return the earliest Wayback snapshot for a domain.

    Returns:
        {
          "timestamp": iso,
          "snapshot_url": "https://web.archive.org/web/<ts>/<url>",
          "source": "Wayback Machine (Internet Archive)",
          "fetched_at": iso,
        }
    or None on failure / no snapshot. Never raises.
    """
    cached = _load_cached(domain)
    if cached is not None:
        return cached

    url = CDX_URL.format(url=domain)
    try:
        with httpx.Client(timeout=WAYBACK_TIMEOUT, follow_redirects=True) as client:
            r = client.get(url)
    except httpx.RequestError as e:
        logger.info("wayback request error for %s: %s", domain, e)
        return None
    if r.status_code != 200:
        logger.info("wayback returned %s for %s", r.status_code, domain)
        return None
    try:
        payload = r.json()
    except ValueError:
        return None
    # CDX JSON returns [["timestamp","original"], [<ts>, <url>]] when there is
    # a match, or just the header row when empty.
    if not isinstance(payload, list) or len(payload) < 2:
        return None
    row = payload[1]
    if not isinstance(row, list) or len(row) < 1:
        return None
    ts = row[0]
    original = row[1] if len(row) > 1 else domain
    iso = _parse_cdx_timestamp(ts)
    if not iso:
        return None
    snapshot_url = f"https://web.archive.org/web/{ts}/{original}"
    data = {
        "timestamp": iso,
        "snapshot_url": snapshot_url,
        "source": "Wayback Machine (Internet Archive)",
        "fetched_at": datetime.now(timezone.utc).isoformat(),
    }
    _save_cache(domain, data)
    return data