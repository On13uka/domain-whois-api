"""Subdomain discovery via crt.sh Certificate Transparency logs.

Free, no API key. crt.sh indexes every certificate issued by a public CA
(RFC 6962 CT logs), so every TLS-visible subdomain shows up here.

Endpoint: https://crt.sh/?q=%.{domain}&output=json
Returns: array of cert records with `common_name` and `name_value`
        (name_value may contain multiple newline-separated SANs).

Design notes:
- crt.sh can be slow (3-15s) and occasionally 502/503. Hard 15s timeout.
- Results cached to disk per-domain with a 24h TTL (CT logs update often
  but not minute-to-minute).
- Wildcards (`*.example.com`) are stripped; only subdomains of the queried
  apex are kept.
- On timeout or error: return None + error code so the caller can degrade
  gracefully (subdomains: null, subdomains_error: "crt_sh_timeout").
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

logger = logging.getLogger("domain-whois.subdomains")

CRT_SH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
CRT_SH_TIMEOUT = 15.0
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
        # Only keep subdomains of the apex (not the apex itself, not unrelated).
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


def fetch_subdomains(domain: str) -> dict[str, Any]:
    """Fetch subdomains for a domain via crt.sh CT logs.

    Returns a dict shaped for direct inclusion in the API response:
        {
          "count": int,
          "list": [...],
          "source": "crt.sh (Certificate Transparency)",
          "fetched_at": iso,
        }

    On timeout or fetch failure returns {"error": "<code>"} so the caller
    can surface `subdomains: null` + `subdomains_error`.
    """
    cached = _load_cached(domain)
    if cached is not None:
        return cached

    url = CRT_SH_URL.format(domain=domain)
    try:
        with httpx.Client(timeout=CRT_SH_TIMEOUT, follow_redirects=True) as client:
            r = client.get(url, headers={"Accept": "application/json"})
    except httpx.TimeoutException:
        logger.info("crt.sh timeout for %s", domain)
        return {"error": "crt_sh_timeout"}
    except httpx.RequestError as e:
        logger.warning("crt.sh request error for %s: %s", domain, e)
        return {"error": "crt_sh_unreachable"}
    if r.status_code != 200:
        logger.info("crt.sh returned %s for %s", r.status_code, domain)
        return {"error": f"crt_sh_http_{r.status_code}"}
    try:
        payload = r.json()
    except ValueError:
        return {"error": "crt_sh_parse_error"}
    if not isinstance(payload, list):
        return {"error": "crt_sh_unexpected_shape"}

    subs = _parse_crt_sh(payload, domain)
    data: dict[str, Any] = {
        "count": len(subs),
        "list": subs,
        "source": "crt.sh (Certificate Transparency)",
        "fetched_at": datetime.now(timezone.utc).isoformat(),
    }
    _save_cache(domain, data)
    return data