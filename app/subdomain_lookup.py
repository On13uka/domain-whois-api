"""Subdomain discovery via multiple free sources with fallback.

Primary: crt.sh Certificate Transparency logs (free, no key).
Fallback 1: HackerTarget hostsearch API (free, 2000 req/day, no key).
Fallback 2: RapidDNS subdomain scrape (free, no key, HTML scrape).

All sources are queried in parallel (first-3-wins pattern) and results
are merged + deduped. This eliminates the single-point-of-failure when
crt.sh is slow or down.

Design notes:
- crt.sh can be slow (3-15s) and occasionally 502/503. Hard 15s timeout.
- HackerTarget is fast (~1-3s) but has a daily rate limit.
- RapidDNS is HTML-scraped (no JSON API) and can be slow.
- Results cached to disk per-domain with a 24h TTL.
- Wildcards (`*.example.com`) are stripped; only subdomains of the queried
  apex are kept.
- On all-sources-fail: return None + error code so the caller can degrade
  gracefully (subdomains: null, subdomains_error: "all_sources_failed").
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
from datetime import datetime, timezone
from typing import Any

import httpx

logger = logging.getLogger("domain-whois.subdomains")

CRT_SH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
CRT_SH_TIMEOUT = 15.0
HACKERTARGET_URL = "https://api.hackertarget.com/hostsearch/?q={domain}"
HACKERTARGET_TIMEOUT = 10.0
RAPIDDNS_URL = "https://rapiddns.io/subdomain/{domain}?full=1#result"
RAPIDDNS_TIMEOUT = 10.0
SUBDOMAIN_CACHE_TTL = 24 * 60 * 60  # 24 hours
CACHE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
    "subdomains-cache",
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
    if age > SUBDOMAIN_CACHE_TTL:
        return None
    return payload.get("data")


def _save_cache(domain: str, data: dict[str, Any]) -> None:
    try:
        os.makedirs(CACHE_DIR, exist_ok=True)
        payload = {"cached_at": time.time(), "data": data}
        with open(_cache_path(domain), "w", encoding="utf-8") as f:
            json.dump(payload, f)
    except OSError as e:
        logger.warning("subdomain cache write failed for %s: %s", domain, e)


def _parse_crt_sh(payload: list[dict[str, Any]], domain: str) -> list[str]:
    """Extract unique, valid subdomains from a crt.sh JSON payload.

    crt.sh records carry `common_name` and `name_value`. The latter is a
    newline-separated list of SANs. We strip wildcards, lower-case, and keep
    only names that are strict subdomains of the queried apex.
    """
    apex = domain.lower().rstrip(".")
    suffix = "." + apex
    found: set[str] = set()

    def consider(name: str) -> None:
        n = name.strip().lower().rstrip(".")
        if not n:
            return
        if n.startswith("*."):
            n = n[2:]
        if n == apex:
            return
        if n.endswith(suffix):
            found.add(n)

    for rec in payload or []:
        if not isinstance(rec, dict):
            continue
        for field in ("name_value", "common_name"):
            val = rec.get(field)
            if not val:
                continue
            if isinstance(val, str):
                for line in val.splitlines():
                    consider(line)

    return sorted(found)


def _parse_hackertarget(text: str, domain: str) -> list[str]:
    """Parse HackerTarget hostsearch output (CSV: hostname,ip)."""
    apex = domain.lower().rstrip(".")
    suffix = "." + apex
    found: set[str] = set()
    for line in text.splitlines():
        parts = line.split(",")
        if not parts:
            continue
        n = parts[0].strip().lower().rstrip(".")
        if not n or n == apex:
            continue
        if n.endswith(suffix):
            found.add(n)
    return sorted(found)


def _parse_rapiddns(html: str, domain: str) -> list[str]:
    """Parse RapidDNS HTML output (scrape subdomain links)."""
    apex = domain.lower().rstrip(".")
    suffix = "." + apex
    found: set[str] = set()
    # RapidDNS renders subdomains in <a> tags or table cells. Extract all
    # text that looks like a subdomain of the queried apex.
    for match in re.finditer(r"[a-zA-Z0-9._-]+\." + re.escape(apex), html):
        n = match.group(0).strip().lower().rstrip(".")
        if n and n != apex and n.endswith(suffix):
            found.add(n)
    return sorted(found)


def _fetch_crt_sh(domain: str) -> tuple[list[str], str | None]:
    """Fetch from crt.sh. Returns (subdomains, error_or_None)."""
    url = CRT_SH_URL.format(domain=domain)
    try:
        with httpx.Client(timeout=CRT_SH_TIMEOUT, follow_redirects=True) as client:
            r = client.get(url, headers={"Accept": "application/json"})
    except httpx.TimeoutException:
        return [], "crt_sh_timeout"
    except httpx.RequestError:
        return [], "crt_sh_unreachable"
    if r.status_code != 200:
        return [], f"crt_sh_http_{r.status_code}"
    try:
        payload = r.json()
    except ValueError:
        return [], "crt_sh_parse_error"
    if not isinstance(payload, list):
        return [], "crt_sh_unexpected_shape"
    return _parse_crt_sh(payload, domain), None


def _fetch_hackertarget(domain: str) -> tuple[list[str], str | None]:
    """Fetch from HackerTarget. Returns (subdomains, error_or_None)."""
    url = HACKERTARGET_URL.format(domain=domain)
    try:
        with httpx.Client(timeout=HACKERTARGET_TIMEOUT, follow_redirects=True) as client:
            r = client.get(url)
    except httpx.TimeoutException:
        return [], "hackertarget_timeout"
    except httpx.RequestError:
        return [], "hackertarget_unreachable"
    if r.status_code != 200:
        return [], f"hackertarget_http_{r.status_code}"
    # HackerTarget returns plain text: "sub1.example.com,1.2.3.4\n..."
    # Error responses start with "API count exceeded" or "error".
    text = r.text.strip()
    if text.startswith("API count exceeded") or text.startswith("error"):
        return [], "hackertarget_rate_limited"
    return _parse_hackertarget(text, domain), None


def _fetch_rapiddns(domain: str) -> tuple[list[str], str | None]:
    """Fetch from RapidDNS. Returns (subdomains, error_or_None)."""
    url = RAPIDDNS_URL.format(domain=domain)
    try:
        with httpx.Client(timeout=RAPIDDNS_TIMEOUT, follow_redirects=True) as client:
            r = client.get(url, headers={"User-Agent": "DomainWHOISAPI/2.3"})
    except httpx.TimeoutException:
        return [], "rapiddns_timeout"
    except httpx.RequestError:
        return [], "rapiddns_unreachable"
    if r.status_code != 200:
        return [], f"rapiddns_http_{r.status_code}"
    return _parse_rapiddns(r.text, domain), None


def fetch_subdomains(domain: str) -> dict[str, Any]:
    """Fetch subdomains for a domain from multiple sources with fallback.

    Queries crt.sh, HackerTarget, and RapidDNS in parallel, merges results,
    and dedupes. Returns a dict shaped for direct inclusion in the API
    response:
        {
          "count": int,
          "list": [...],
          "sources": ["crt.sh", "HackerTarget", "RapidDNS"],
          "fetched_at": iso,
        }

    On all-sources-fail returns {"error": "all_sources_failed"} so the
    caller can surface `subdomains: null` + `subdomains_error`.
    """
    cached = _load_cached(domain)
    if cached is not None:
        return cached

    from concurrent.futures import ThreadPoolExecutor, as_completed

    sources_used: list[str] = []
    errors: list[str] = []
    all_subs: set[str] = set()

    fetchers = {
        "crt.sh": _fetch_crt_sh,
        "HackerTarget": _fetch_hackertarget,
        "RapidDNS": _fetch_rapiddns,
    }

    with ThreadPoolExecutor(max_workers=3) as executor:
        futures = {
            executor.submit(fn, domain): name
            for name, fn in fetchers.items()
        }
        for fut in as_completed(futures, timeout=20.0):
            source_name = futures[fut]
            try:
                subs, err = fut.result()
            except Exception as e:
                errors.append(f"{source_name}: {e}")
                continue
            if err:
                errors.append(f"{source_name}: {err}")
                continue
            if subs:
                sources_used.append(source_name)
                all_subs.update(subs)

    if not all_subs and errors:
        return {"error": "all_sources_failed", "details": errors}

    subs_list = sorted(all_subs)
    data: dict[str, Any] = {
        "count": len(subs_list),
        "list": subs_list,
        "sources": sources_used or ["crt.sh (Certificate Transparency)"],
        "fetched_at": datetime.now(timezone.utc).isoformat(),
    }
    if errors:
        data["source_errors"] = errors
    _save_cache(domain, data)
    return data