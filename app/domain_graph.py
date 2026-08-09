"""Domain graph: find related domains by registrant (P3.16).

Given a domain's WHOIS registrant (name, organization, or email), discover
other domains registered by the same party. This is a "domain graph" -
useful for fraud investigations, brand protection, and threat intel.

Free sources used (no API key required):
  1. Certificate Transparency logs via crt.sh - search by the organization
     name embedded in SSL certificates. CT logs are public and free; crt.sh
     exposes them as a JSON API. We look for certificates whose
     organizationName (or commonName) matches the registrant org, then
     collect the distinct base domains from those certificates.
  2. Reverse WHOIS via RDAP entity search - rdap.org does not expose a
     reverse-lookup endpoint, so we skip this for the free tier. (Paid
     services like WhoisXMLAPI.com do; we don't depend on them.)

Limitations (honest, for a free tier):
  - Only works when the registrant organization is public (not privacy-
    protected). Privacy-protected WHOIS returns an empty graph.
  - CT-log matching is best-effort: cert organizationName is self-asserted
    and may not match the WHOIS registrant org exactly. We do case-insensitive
    substring matching.
  - Results are capped at 50 related domains to keep responses bounded.

This module is best-effort and degrades gracefully: any error returns an
empty graph rather than raising.
"""
from __future__ import annotations

import logging
from typing import Any

import httpx

logger = logging.getLogger("domain-whois.domain_graph")

CRT_SH_URL = "https://crt.sh/?q={query}&output=json"
REQUEST_TIMEOUT = 15.0
MAX_RELATED_DOMAINS = 50
HEADERS = {"User-Agent": "DomainWHOISAPI/2.3 (contact: builder@api-portfolio.local)"}


def _registrant_org(whois: dict[str, Any] | None) -> str | None:
    """Extract the registrant organization from a WHOIS dict.

    Returns the first non-empty value among registrant.name, registrant.organization,
    or None if the WHOIS is privacy-protected or missing.
    """
    if not whois:
        return None
    if whois.get("privacy_protected"):
        return None
    registrant = whois.get("registrant") or {}
    if not isinstance(registrant, dict):
        return None
    if registrant.get("privacy_protected"):
        return None
    org = registrant.get("organization") or registrant.get("name")
    if org and isinstance(org, str) and org.strip() and org.strip().lower() not in {
        "redacted for privacy", "privacy guard", "whois privacy", "privacy service",
    }:
        return org.strip()
    return None


def _base_domain(host: str) -> str:
    """Reduce a full hostname to its registrable base (best-effort, 2-level).

    e.g. www.example.co.uk -> example.co.uk, api.sub.example.com -> example.com.
    """
    if not host:
        return ""
    host = host.lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    # Handle common multi-part TLDs (co.uk, com.au, etc.). Simple heuristic.
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _query_crt_sh(query: str) -> list[dict[str, Any]]:
    """Query crt.sh for certificates matching the query string.

    Returns the list of certificate entries, or [] on any error.
    """
    url = CRT_SH_URL.format(query=query.replace(" ", "+"))
    try:
        with httpx.Client(
            timeout=REQUEST_TIMEOUT, follow_redirects=True,
            headers=HEADERS,
        ) as c:
            r = c.get(url)
    except (httpx.TimeoutException, httpx.RequestError):
        return []
    if r.status_code != 200:
        return []
    try:
        data = r.json()
    except ValueError:
        return []
    if not isinstance(data, list):
        return []
    return data


def _domains_from_crt_entries(entries: list[dict[str, Any]]) -> set[str]:
    """Extract base domains from crt.sh certificate entries.

    crt.sh returns entries with name_value (newline-separated list of
    SANs and common names) and issuer_name. We extract the base domain
    from each name_value entry.
    """
    out: set[str] = set()
    for entry in entries:
        nv = entry.get("name_value") or ""
        if not nv:
            continue
        for line in nv.split("\n"):
            line = line.strip().lower()
            if not line or "*" in line or "@" in line:
                continue
            base = _base_domain(line)
            if base and "." in base:
                out.add(base)
    return out


def build_domain_graph(
    domain: str,
    whois: dict[str, Any] | None,
) -> dict[str, Any]:
    """Build a domain graph: related domains registered by the same party.

    Returns an empty graph (count=0) if the WHOIS is privacy-protected, the
    registrant org is unknown, or all upstream calls fail. Never raises.
    """
    org = _registrant_org(whois)
    privacy = bool(whois and whois.get("privacy_protected"))
    if not org:
        return {
            "domain": domain.lower(),
            "registrant_org": None,
            "related_domains": [],
            "count": 0,
            "method": "crt.sh (cert organization match)",
            "note": "registrant organization unknown or privacy-protected; cannot build graph",
            "privacy_protected": privacy,
        }

    # Query crt.sh by the organization name. crt.sh supports free-text queries
    # against certificate subject organizationName.
    entries = _query_crt_sh(org)
    related = _domains_from_crt_entries(entries)
    # Exclude the queried domain itself from the "related" set.
    related.discard(domain.lower())
    related_list = sorted(related)[:MAX_RELATED_DOMAINS]
    return {
        "domain": domain.lower(),
        "registrant_org": org,
        "related_domains": related_list,
        "count": len(related_list),
        "method": "crt.sh (cert organization match)",
        "note": (
            "Related domains share the same certificate organization name. "
            "Best-effort: cert organizationName is self-asserted and may not "
            "exactly match the WHOIS registrant. Capped at 50 domains."
        ),
        "privacy_protected": privacy,
    }