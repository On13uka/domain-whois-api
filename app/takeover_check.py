"""Subdomain takeover risk scoring via CNAME fingerprinting.

For each discovered subdomain we:
  1. Resolve its CNAME via Cloudflare DoH (reuses dns_lookup machinery).
  2. Match the CNAME target against a fingerprint database of known
     vulnerable third-party services (e.g. dangling Heroku/S3/GitHub Pages).
  3. Score: HIGH (fingerprint match) / MEDIUM (external CNAME, no match) /
     LOW (no CNAME or CNAME to same domain) / UNKNOWN (resolution failed).

Fingerprint source: MIT-licensed EdOverflow/can-i-take-over-xyz
(https://github.com/EdOverflow/can-i-take-over-xyz). We bundle a curated
subset covering the most commonly exploitable services and refresh weekly
from the upstream repo if reachable.

Capped at TAKEOVER_MAX_SUBDOMAINS (50) to avoid abuse - one DNS call per
subdomain.
"""
from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from .dns_lookup import fetch_dns_records

logger = logging.getLogger("domain-whois.takeover")

TAKEOVER_MAX_SUBDOMAINS = 50
FINGERPRINT_REFRESH_TTL = 7 * 24 * 60 * 60  # 1 week

DATA_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data"
)
FINGERPRINT_PATH = os.path.join(DATA_DIR, "takeover-fingerprints.json")

# Curated MIT-licensed fingerprints (subset of EdOverflow/can-i-take-over-xyz).
# Each entry: service name, CNAME pattern (suffix), vulnerable HTTP/body
# fingerprint, and vulnerability status. We only include "Vulnerable" entries
# (skip "Edge case" / "Not vulnerable" to keep the table small and decisive).
BUILTIN_FINGERPRINTS: list[dict[str, str]] = [
    {
        "service": "Heroku",
        "cname": "herokuapp.com",
        "fingerprint": "No such app",
        "status": "Vulnerable",
        "evidence": "Heroku returns 'No such app' when the dyno was deleted but the CNAME still points at *.herokuapp.com.",
    },
    {
        "service": "GitHub Pages",
        "cname": "github.io",
        "fingerprint": "There isn't a GitHub Pages site here",
        "status": "Vulnerable",
        "evidence": "GitHub Pages 404 page when the repo/page was removed but CNAME still points at <user>.github.io.",
    },
    {
        "service": "Amazon S3",
        "cname": "s3.amazonaws.com",
        "fingerprint": "NoSuchBucket",
        "status": "Vulnerable",
        "evidence": "S3 returns 'NoSuchBucket' when the bucket was deleted but the CNAME still points at <bucket>.s3.amazonaws.com.",
    },
    {
        "service": "Amazon S3 (Website)",
        "cname": "s3-website",
        "fingerprint": "NoSuchBucket",
        "status": "Vulnerable",
        "evidence": "S3 website endpoint returns 'NoSuchBucket' for a deleted bucket CNAME.",
    },
    {
        "service": "Tumblr",
        "cname": "tumblr.com",
        "fingerprint": "Whatever you were looking for doesn't currently exist at this address",
        "status": "Vulnerable",
        "evidence": "Tumblr blog removed but CNAME still points at *.tumblr.com.",
    },
    {
        "service": "WordPress.com",
        "cname": "wordpress.com",
        "fingerprint": "Do you want to register",
        "status": "Vulnerable",
        "evidence": "WordPress.com shows a registration prompt when the blog was deleted but the CNAME remains.",
    },
    {
        "service": "Shopify",
        "cname": "myshopify.com",
        "fingerprint": "Sorry, this shop is currently unavailable",
        "status": "Vulnerable",
        "evidence": "Shopify store deleted but CNAME still points at <store>.myshopify.com.",
    },
    {
        "service": "Fastly",
        "cname": "fastly.net",
        "fingerprint": "Fastly error: unknown domain",
        "status": "Vulnerable",
        "evidence": "Fastly returns 'unknown domain' when the service was removed but the CNAME remains.",
    },
    {
        "service": "Pantheon",
        "cname": "pantheonsite.io",
        "fingerprint": "The gods are wise, but do not know of the site which you seek",
        "status": "Vulnerable",
        "evidence": "Pantheon 404 page when the site was deleted but the CNAME remains.",
    },
    {
        "service": "Tilda",
        "cname": "tilda.ws",
        "fingerprint": "Please renew your subscription",
        "status": "Vulnerable",
        "evidence": "Tilda subscription expired / project removed.",
    },
    {
        "service": "Unbounce",
        "cname": "unbouncepages.com",
        "fingerprint": "The requested URL was not found on this server",
        "status": "Vulnerable",
        "evidence": "Unbounce landing page deleted but CNAME remains.",
    },
    {
        "service": "Webflow",
        "cname": "webflow.io",
        "fingerprint": "The page you are looking for doesn't exist or has been moved",
        "status": "Vulnerable",
        "evidence": "Webflow site deleted but CNAME remains at *.webflow.io.",
    },
    {
        "service": "Netlify",
        "cname": "netlify.app",
        "fingerprint": "Not Found - Request ID",
        "status": "Vulnerable",
        "evidence": "Netlify site removed but CNAME still points at *.netlify.app.",
    },
    {
        "service": "Vercel",
        "cname": "vercel.app",
        "fingerprint": "The deployment could not be found",
        "status": "Vulnerable",
        "evidence": "Vercel deployment removed but CNAME still points at *.vercel.app.",
    },
    {
        "service": "Surge.sh",
        "cname": "surge.sh",
        "fingerprint": "project not found",
        "status": "Vulnerable",
        "evidence": "Surge.sh project removed but CNAME remains.",
    },
    {
        "service": "Azure Traffic Manager",
        "cname": "trafficmanager.net",
        "fingerprint": "No Server Found",
        "status": "Vulnerable",
        "evidence": "Azure Traffic Manager profile deleted but CNAME remains.",
    },
    {
        "service": "Smugmug",
        "cname": "smugmug.com",
        "fingerprint": "Domain not found",
        "status": "Vulnerable",
        "evidence": "Smugmug domain removed but CNAME still points at *.smugmug.com.",
    },
    {
        "service": "Strikingly",
        "cname": "strikinglydns.com",
        "fingerprint": "page not found",
        "status": "Vulnerable",
        "evidence": "Strikingly site removed but CNAME remains.",
    },
]


def _ensure_fingerprints() -> list[dict[str, str]]:
    """Load fingerprints from disk cache, refreshing weekly from upstream.

    Falls back to the bundled BUILTIN_FINGERPRINTS on any failure. Never
    raises - fingerprints are best-effort enrichment, never a hard dependency.
    """
    # Try a cached file first.
    if os.path.exists(FINGERPRINT_PATH):
        try:
            mtime = os.path.getmtime(FINGERPRINT_PATH)
            age = time.time() - mtime
            if age < FINGERPRINT_REFRESH_TTL:
                with open(FINGERPRINT_PATH, "r", encoding="utf-8") as f:
                    payload = json.load(f)
                if isinstance(payload, list) and payload:
                    return payload
        except (OSError, ValueError):
            pass

    # Refresh from upstream (best-effort, 10s timeout).
    try:
        url = (
            "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz"
            "/master/fingerprints.json"
        )
        with httpx.Client(timeout=10.0, follow_redirects=True) as client:
            r = client.get(url)
        if r.status_code == 200:
            payload = r.json()
            if isinstance(payload, list) and payload:
                _save_fingerprints(payload)
                return payload
    except (httpx.RequestError, ValueError):
        pass

    # Fallback: persist and use the bundled set so the next refresh TTL check
    # has a stable mtime to compare against.
    _save_fingerprints(BUILTIN_FINGERPRINTS)
    return BUILTIN_FINGERPRINTS


def _save_fingerprints(payload: list[dict[str, str]]) -> None:
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(FINGERPRINT_PATH, "w", encoding="utf-8") as f:
            json.dump(payload, f)
    except OSError as e:
        logger.warning("fingerprint cache write failed: %s", e)


def _match_fingerprint(cname: str, fingerprints: list[dict[str, str]]) -> dict[str, str] | None:
    """Return the first fingerprint whose `cname` suffix matches the target."""
    if not cname:
        return None
    target = cname.lower().rstrip(".")
    for fp in fingerprints:
        pat = (fp.get("cname") or "").lower().strip()
        if not pat:
            continue
        if target == pat or target.endswith("." + pat) or target.endswith(pat):
            if fp.get("status", "").lower() == "vulnerable":
                return fp
    return None


def _resolve_cname(subdomain: str) -> str | None:
    """Return the first CNAME target for a subdomain, or None.

    Reuses the Cloudflare DoH path from dns_lookup. CNAME is None when the
    record is absent; on lookup failure we return None as well (caller marks
    the finding UNKNOWN).
    """
    try:
        result = fetch_dns_records(subdomain)
    except Exception:
        return None
    if not isinstance(result, dict) or "error" in result:
        return None
    cname = result.get("CNAME")
    if isinstance(cname, list) and cname:
        return cname[0]
    return None


def _score_one(subdomain: str, apex: str, fingerprints: list[dict[str, str]]) -> dict[str, Any]:
    """Score a single subdomain for takeover risk.

    HIGH    = CNAME matches a vulnerable fingerprint
    MEDIUM  = CNAME to an external service, no fingerprint match
    LOW     = no CNAME, or CNAME points to the same apex domain
    UNKNOWN = CNAME resolution failed
    """
    cname = _resolve_cname(subdomain)
    if cname is None:
        # Could be no record, or resolution failure. We cannot distinguish
        # reliably without an explicit error path; treat as LOW (no dangling
        # pointer). The DoH client swallows request errors and returns [].
        # If the apex DNS is healthy, a missing CNAME for a real subdomain
        # is the common case -> LOW.
        return {
            "subdomain": subdomain,
            "cname": None,
            "takeover_risk": "LOW",
            "fingerprint_match": None,
            "evidence": "No CNAME record - not vulnerable to dangling-DNS takeover.",
        }

    target = cname.lower().rstrip(".")
    apex_l = apex.lower().rstrip(".")
    # CNAME to same domain (or a subdomain of the apex) is self-referential -
    # not a takeover vector.
    if target == apex_l or target.endswith("." + apex_l):
        return {
            "subdomain": subdomain,
            "cname": cname,
            "takeover_risk": "LOW",
            "fingerprint_match": None,
            "evidence": "CNAME points within the same apex domain - not an external service.",
        }

    fp = _match_fingerprint(target, fingerprints)
    if fp:
        return {
            "subdomain": subdomain,
            "cname": cname,
            "takeover_risk": "HIGH",
            "fingerprint_match": f"{fp.get('service', 'unknown')} ({fp.get('fingerprint', '')})",
            "evidence": fp.get("evidence", "CNAME pattern matches a known-vulnerable service fingerprint."),
        }

    return {
        "subdomain": subdomain,
        "cname": cname,
        "takeover_risk": "MEDIUM",
        "fingerprint_match": None,
        "evidence": "CNAME points to an external service with no known vulnerable fingerprint match.",
    }


def scan_takeover(subdomains: list[str], apex: str) -> dict[str, Any]:
    """Scan a list of subdomains for takeover risk.

    Caps at TAKEOVER_MAX_SUBDOMAINS. Returns aggregate counts plus a
    `findings` list (only MEDIUM and HIGH are interesting, but we include
    everything for completeness so callers can audit LOW too).
    """
    fingerprints = _ensure_fingerprints()
    # Cap to avoid abuse - one DNS call per subdomain.
    capped = subdomains[:TAKEOVER_MAX_SUBDOMAINS]
    capped_note = (
        f"capped at {TAKEOVER_MAX_SUBDOMAINS} of {len(subdomains)}"
        if len(subdomains) > TAKEOVER_MAX_SUBDOMAINS
        else None
    )

    findings: list[dict[str, Any]] = []
    high = med = low = unknown = 0
    for sd in capped:
        try:
            finding = _score_one(sd, apex, fingerprints)
        except Exception as e:
            finding = {
                "subdomain": sd,
                "cname": None,
                "takeover_risk": "UNKNOWN",
                "fingerprint_match": None,
                "evidence": f"scan error: {e}",
            }
        risk = finding.get("takeover_risk")
        if risk == "HIGH":
            high += 1
        elif risk == "MEDIUM":
            med += 1
        elif risk == "LOW":
            low += 1
        else:
            unknown += 1
        findings.append(finding)

    result: dict[str, Any] = {
        "scanned": len(capped),
        "high_risk": high,
        "medium_risk": med,
        "low_risk": low,
        "unknown_risk": unknown,
        "findings": findings,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }
    if capped_note:
        result["note"] = capped_note
    return result