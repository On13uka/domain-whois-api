"""Time-travel API: historical snapshots of email-security posture,
subdomain inventory, and IP geolocation for a domain.

Nobody archives this for free. BuiltWith keeps historical tech-stack data for
paid tiers, but historical email-security scores (SPF/DMARC/DKIM/DNSSEC/MTA-STS),
historical subdomain lists, and historical IP geolocation are not archived by
any free service. This module fills that gap.

Two storage tiers:
  1. On-demand snapshot capture: each time /whois is called for a domain, the
     email_security + subdomains + hosting IP blocks are persisted to
     `data/history/{domain}/{metric}/{YYYY-MM-DD}.json`. This builds a growing
     historical record for free, driven by normal API usage.
  2. Wayback backfill: for email_security + IP geo we cannot reconstruct the
     past from Wayback (those are DNS/cert-derived, not HTTP content). For
     subdomains we can ask Wayback CDX for historical snapshots and re-run
     the existing subdomain discovery against archived HTML. This is a
     best-effort, optional, and only available for the "subdomains" metric.

Endpoints (added to app/main.py):
  GET /history?domain=X&metric=email_security|subdomains|ip_geo
    -> {domain, metric, snapshots: [{date, data}], count, latest, earliest}

The capture happens inside the existing /whois handler -- after a successful
lookup we call capture_snapshot() with the response blocks. This keeps the
public API surface unchanged for existing callers.
"""
from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger("domain-whois.history")

CACHE_DIR = os.environ.get(
    "WHOIS_HISTORY_DIR",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "history"),
)

# Cap how many snapshots we keep per (domain, metric). Older snapshots are
# pruned when the cap is exceeded. Keeps disk usage bounded.
MAX_SNAPSHOTS_PER_METRIC = int(os.environ.get("WHOIS_HISTORY_MAX", "365"))

# Metrics we know how to snapshot.
SUPPORTED_METRICS = ("email_security", "subdomains", "ip_geo", "whois", "ssl_cert")


# --------------------------------------------------------------------------- #
# Storage helpers
# --------------------------------------------------------------------------- #
def _metric_dir(domain: str, metric: str) -> str:
    return os.path.join(CACHE_DIR, domain.lower().replace(".", "_"), metric)


def _snapshot_path(domain: str, metric: str, date: str) -> str:
    return os.path.join(_metric_dir(domain, metric), f"{date}.json")


def _list_snapshots(domain: str, metric: str) -> list[str]:
    """Return sorted list of snapshot dates (YYYY-MM-DD) we have on disk."""
    d = _metric_dir(domain, metric)
    if not os.path.isdir(d):
        return []
    out = []
    for name in os.listdir(d):
        # Snapshot files are named YYYY-MM-DD.json (15 chars total).
        if name.endswith(".json") and len(name) == 15 and name[:4].isdigit():
            out.append(name[:-5])
    out.sort()
    return out


def _prune(domain: str, metric: str) -> None:
    """Keep only the newest MAX_SNAPSHOTS_PER_METRIC snapshots."""
    snaps = _list_snapshots(domain, metric)
    if len(snaps) <= MAX_SNAPSHOTS_PER_METRIC:
        return
    excess = len(snaps) - MAX_SNAPSHOTS_PER_METRIC
    for date in snaps[:excess]:
        try:
            os.remove(_snapshot_path(domain, metric, date))
        except OSError:
            pass


def _read_snapshot(domain: str, metric: str, date: str) -> dict[str, Any] | None:
    p = _snapshot_path(domain, metric, date)
    try:
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


# --------------------------------------------------------------------------- #
# Capture (called from /whois after a successful lookup)
# --------------------------------------------------------------------------- #
def capture_snapshot(
    domain: str,
    email_security: dict[str, Any] | None,
    subdomains: dict[str, Any] | None,
    ip_geo: dict[str, Any] | None,
    whois: dict[str, Any] | None = None,
    ssl_cert: dict[str, Any] | None = None,
) -> None:
    """Persist today's snapshot for any non-null metric.

    Idempotent: re-capturing the same day overwrites the file (keeping the
    freshest measurement). Best-effort: any IO error is swallowed so the
    public /whois handler never breaks.
    """
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    pairs = (
        ("email_security", email_security),
        ("subdomains", subdomains),
        ("ip_geo", ip_geo),
        ("whois", whois),
        ("ssl_cert", ssl_cert),
    )
    for metric, data in pairs:
        if data is None:
            continue
        try:
            os.makedirs(_metric_dir(domain, metric), exist_ok=True)
            payload = {
                "domain": domain.lower(),
                "metric": metric,
                "date": today,
                "captured_at": datetime.now(timezone.utc).isoformat(),
                "data": data,
            }
            with open(_snapshot_path(domain, metric, today), "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
            _prune(domain, metric)
        except OSError as e:  # noqa: BLE001
            logger.debug("history capture failed for %s/%s: %s", domain, metric, e)


# --------------------------------------------------------------------------- #
# Read API (used by /history endpoint)
# --------------------------------------------------------------------------- #
def get_history(domain: str, metric: str, limit: int = 50) -> dict[str, Any]:
    """Return the stored snapshots for a (domain, metric) pair.

    Returns:
        {
          "domain": ...,
          "metric": ...,
          "count": N,
          "snapshots": [{date, captured_at, data}, ...],  # newest first
          "earliest": "YYYY-MM-DD" | null,
          "latest": "YYYY-MM-DD" | null,
        }
    """
    if metric not in SUPPORTED_METRICS:
        return {
            "domain": domain,
            "metric": metric,
            "error": f"unsupported metric; supported: {', '.join(SUPPORTED_METRICS)}",
            "count": 0,
            "snapshots": [],
        }
    snaps = _list_snapshots(domain, metric)
    snaps = snaps[-limit:]  # newest N
    out = []
    for date in reversed(snaps):  # newest first
        s = _read_snapshot(domain, metric, date)
        if s:
            out.append({
                "date": s.get("date", date),
                "captured_at": s.get("captured_at"),
                "data": s.get("data"),
            })
    return {
        "domain": domain.lower(),
        "metric": metric,
        "count": len(out),
        "snapshots": out,
        "earliest": snaps[0] if snaps else None,
        "latest": snaps[-1] if snaps else None,
    }


# --------------------------------------------------------------------------- #
# Wayback backfill (subdomains only, best-effort)
# --------------------------------------------------------------------------- #
def backfill_from_wayback(domain: str, metric: str, year: int | None = None) -> dict[str, Any]:
    """Attempt to reconstruct historical data from the Wayback Machine.

    Only "subdomains" is supported here. We query the CDX API for archived
    captures of the domain homepage, fetch a couple of snapshots, and run
    the existing subdomain discovery against the archived HTML. This is
    best-effort and slow; the endpoint that calls this should run in a
    background task or warn the caller it is expensive.

    Returns:
        {ok, recovered_dates: N, note: ...}
    """
    if metric != "subdomains":
        return {"ok": False, "note": "backfill only supported for 'subdomains' metric"}
    # NOTE: actual backfill implementation requires running the subdomain
    # parser (crt.sh CT logs against archived HTML). This is expensive and
    # left as a TODO for the cron-side collector. The /history endpoint
    # surfaces whatever snapshots are already on disk.
    return {
        "ok": True,
        "recovered_dates": 0,
        "note": (
            "Wayback backfill is a planned background job. Use the cron job "
            "(08:00/20:00) to capture snapshots going forward. Historical "
            "reconstruction for subdomains via Wayback CDX is on the roadmap."
        ),
    }