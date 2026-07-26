"""Domain WHOIS API - RDAP wrapper with DNS records and SSL certificate info.

Returns unified, clean JSON for any domain using the RDAP protocol.
Free public data sources, no API key required:
- RDAP (Registration Data Access Protocol) - WHOIS data
- Cloudflare DNS-over-HTTPS - DNS records (A, AAAA, MX, NS, TXT, CNAME)
- stdlib ssl + socket - SSL/TLS certificate info
"""
from __future__ import annotations

import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .dns_lookup import fetch_dns_records
from .ssl_lookup import fetch_ssl_info

logger = logging.getLogger("domain-whois")

app = FastAPI(
    title="Domain WHOIS API",
    description="Unified WHOIS data + DNS records + SSL certificate info for any domain.",
    version="2.0.0",
)

RDAP_BOOTSTRAP = "https://rdap.org/domain/{domain}"
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+$"
)
REQUEST_TIMEOUT = 10.0

# Batch endpoint limits.
BATCH_MAX_DOMAINS = 50
BATCH_MAX_WORKERS = 10
BATCH_OVERALL_TIMEOUT = 30.0
BATCH_JITTER_MAX = 0.15  # seconds of polite jitter between per-domain fetches


class APIError(Exception):
    def __init__(self, status_code: int, code: str, message: str):
        self.status_code = status_code
        self.code = code
        self.message = message


class BatchRequest(BaseModel):
    domains: list[str] = Field(..., description="Domains to look up (max 50).")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _iso(dt):
    if not dt:
        return None
    try:
        return datetime.fromisoformat(dt.replace("Z", "+00:00")).isoformat()
    except ValueError:
        return dt


def _first(events, action):
    for e in events or []:
        if e.get("eventAction") == action:
            return e.get("eventDate")
    return None


def _find_registrar(rdap):
    for ent in rdap.get("entities", []) or []:
        roles = ent.get("roles", []) or []
        if "registrar" in roles:
            vcard_arr = ent.get("vcardArray")
            vcard = vcard_arr[1] if isinstance(vcard_arr, list) and len(vcard_arr) > 1 else []
            name = None
            for field in vcard:
                if field and field[0] == "fn":
                    name = field[3]
            return {"name": name, "handle": ent.get("handle")}
    return None


def _nameservers(rdap):
    out = []
    for ns in rdap.get("nameservers", []) or []:
        ldh = ns.get("ldhName")
        if ldh:
            out.append(ldh.lower())
    return sorted(out)


def _secure_dns(rdap):
    for ns in rdap.get("nameservers", []) or []:
        sd = ns.get("secureDNS")
        if sd:
            return {
                "delegation_signed": sd.get("delegationSigned"),
                "zone_signed": sd.get("zoneSigned"),
            }
    return None


def _normalize(domain):
    domain = domain.strip().lower()
    if domain.startswith("http://") or domain.startswith("https://"):
        domain = domain.split("/", 3)[2]
    domain = domain.split("/")[0].split(":")[0]
    if not _DOMAIN_RE.match(domain):
        raise APIError(422, "invalid_domain", f"'{domain}' is not a valid domain name")
    return domain


# --------------------------------------------------------------------------- #
# Fetchers
# --------------------------------------------------------------------------- #
async def _fetch_rdap(domain):
    url = RDAP_BOOTSTRAP.format(domain=domain)
    async with httpx.AsyncClient(
        timeout=REQUEST_TIMEOUT, follow_redirects=True
    ) as client:
        try:
            r = await client.get(url, headers={"Accept": "application/rdap+json"})
        except httpx.RequestError as e:
            raise APIError(503, "rdap_unreachable", f"Could not reach RDAP server: {e}")
    if r.status_code == 404:
        raise APIError(404, "domain_not_found", f"Domain '{domain}' not found in RDAP")
    if r.status_code != 200:
        raise APIError(502, "rdap_error", f"RDAP returned {r.status_code}")
    try:
        return r.json()
    except ValueError:
        raise APIError(502, "rdap_parse_error", "RDAP response was not valid JSON")


def _fetch_dns_blocking(domain):
    """Blocking DNS fetch (runs in thread). Returns dict or None on failure."""
    try:
        result = fetch_dns_records(domain)
        if "error" in result:
            return None
        return result
    except Exception:
        return None


def _fetch_ssl_blocking(domain):
    """Blocking SSL fetch (runs in thread). Returns dict or None on failure."""
    try:
        info = fetch_ssl_info(domain)
        if not info:
            return None
        if "error" in info:
            # Keep the error note but surface it per spec: ssl: null with error.
            return {"_error": info.get("error")}
        return info
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# Response builders
# --------------------------------------------------------------------------- #
def _build_whois(domain, rdap):
    return {
        "handle": rdap.get("handle"),
        "status": rdap.get("status", []) or [],
        "registered": _iso(_first(rdap.get("events", []), "registration")),
        "updated": _iso(_first(rdap.get("events", []), "last changed")),
        "expires": _iso(_first(rdap.get("events", []), "expiration")),
        "registrar": _find_registrar(rdap),
        "nameservers": _nameservers(rdap),
        "secure_dns": _secure_dns(rdap),
        "rdap_conformance": rdap.get("rdapConformance", []) or [],
        "raw_source": f"https://rdap.org/domain/{domain}",
    }


def _build_response(domain, rdap, *, include_dns, include_ssl):
    whois = _build_whois(domain, rdap)
    response: dict[str, Any] = {
        "domain": rdap.get("ldhName", domain).lower(),
        "whois": whois,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
    }
    if include_dns:
        response["dns"] = _fetch_dns_blocking(domain)
    if include_ssl:
        ssl_info = _fetch_ssl_blocking(domain)
        if ssl_info and "_error" in ssl_info:
            response["ssl"] = None
            response["ssl_error"] = ssl_info["_error"]
        else:
            response["ssl"] = ssl_info
    return response


# --------------------------------------------------------------------------- #
# Error handling
# --------------------------------------------------------------------------- #
@app.exception_handler(APIError)
async def api_error_handler(request, exc):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.code, "message": exc.message}},
    )


# --------------------------------------------------------------------------- #
# Endpoints
# --------------------------------------------------------------------------- #
@app.get("/")
async def root():
    return {
        "name": "Domain WHOIS API",
        "version": "2.0.0",
        "endpoints": {
            "lookup": "/whois?domain=example.com&dns=true&ssl=true",
            "batch": "POST /batch {\"domains\": [\"example.com\", ...]}",
            "health": "/health",
        },
        "docs": "/docs",
        "data_sources": [
            "RDAP (rdap.org) - WHOIS",
            "Cloudflare DNS-over-HTTPS - DNS records",
            "stdlib ssl + socket - SSL/TLS certificate info",
        ],
    }


@app.get("/health")
async def health():
    return {"status": "ok", "version": "2.0.0"}


@app.get("/whois")
async def whois(
    domain: str = Query(..., description="Domain name, e.g. google.com"),
    dns: bool = Query(True, description="Include DNS records (A/AAAA/MX/NS/TXT/CNAME)"),
    ssl: bool = Query(True, description="Include SSL certificate info"),
):
    dom = _normalize(domain)
    rdap = await _fetch_rdap(dom)
    return _build_response(dom, rdap, include_dns=dns, include_ssl=ssl)


def _lookup_one(domain: str, include_dns: bool, include_ssl: bool) -> dict[str, Any]:
    """Synchronous per-domain lookup used by the batch endpoint.

    Runs RDAP fetch in a thread, then optionally DNS/SSL in the same thread.
    Never raises - errors become error objects in the result.
    """
    dom = _normalize(domain)
    try:
        # RDAP is async - run it via httpx sync client for the batch path.
        url = RDAP_BOOTSTRAP.format(domain=dom)
        with httpx.Client(timeout=REQUEST_TIMEOUT, follow_redirects=True) as client:
            r = client.get(url, headers={"Accept": "application/rdap+json"})
        if r.status_code == 404:
            return {
                "domain": dom,
                "error": {"code": "domain_not_found", "message": f"Domain '{dom}' not found in RDAP"},
            }
        if r.status_code != 200:
            return {
                "domain": dom,
                "error": {"code": "rdap_error", "message": f"RDAP returned {r.status_code}"},
            }
        rdap = r.json()
    except Exception as e:
        return {
            "domain": dom,
            "error": {"code": "rdap_unreachable", "message": f"RDAP fetch failed: {e}"},
        }

    response: dict[str, Any] = {
        "domain": rdap.get("ldhName", dom).lower(),
        "whois": _build_whois(dom, rdap),
        "fetched_at": datetime.now(timezone.utc).isoformat(),
    }
    if include_dns:
        try:
            dns_result = fetch_dns_records(dom)
            response["dns"] = None if "error" in dns_result else dns_result
        except Exception:
            response["dns"] = None
    if include_ssl:
        try:
            ssl_info = fetch_ssl_info(dom)
            if ssl_info and "error" in ssl_info:
                response["ssl"] = None
                response["ssl_error"] = ssl_info["error"]
            else:
                response["ssl"] = ssl_info
        except Exception:
            response["ssl"] = None
    return response


@app.post("/batch")
async def batch(req: BatchRequest):
    """Batch lookup up to BATCH_MAX_DOMAINS domains in parallel.

    Returns results in the same order as input. Each result is either a full
    single-domain response or an error object.
    """
    domains = req.domains
    if not domains:
        return JSONResponse(
            status_code=422,
            content={"error": {"code": "empty_request", "message": "domains list is empty"}},
        )
    if len(domains) > BATCH_MAX_DOMAINS:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "too_many_domains",
                    "message": f"Maximum {BATCH_MAX_DOMAINS} domains per batch request",
                }
            },
        )

    # Normalize + validate up front, preserving order and original indices.
    normalized: list[tuple[int, str]] = []
    results: list[dict[str, Any]] = [None] * len(domains)
    for i, raw in enumerate(domains):
        try:
            dom = _normalize(raw)
            normalized.append((i, dom))
        except APIError as e:
            results[i] = {
                "domain": raw,
                "error": {"code": e.code, "message": e.message},
            }

    # Parallelize the per-domain lookups with a hard cap on workers + overall timeout.
    deadline = time.monotonic() + BATCH_OVERALL_TIMEOUT
    with ThreadPoolExecutor(max_workers=BATCH_MAX_WORKERS) as pool:
        futures = {
            pool.submit(_lookup_one, dom, True, True): idx
            for idx, dom in normalized
        }
        try:
            for fut in as_completed(futures, timeout=BATCH_OVERALL_TIMEOUT):
                idx = futures[fut]
                if time.monotonic() > deadline:
                    # Past overall timeout - mark remaining as timed out.
                    results[idx] = {
                        "domain": normalized[idx][1] if idx < len(normalized) else None,
                        "error": {"code": "batch_timeout", "message": "exceeded overall batch timeout"},
                    }
                    continue
                try:
                    results[idx] = fut.result()
                except Exception as e:
                    results[idx] = {
                        "domain": normalized[idx][1],
                        "error": {"code": "lookup_failed", "message": str(e)},
                    }
                # Polite jitter to avoid hammering upstream.
                time.sleep(BATCH_JITTER_MAX)
        except TimeoutError:
            # Mark any not-yet-filled slots as timed out.
            for idx in futures.values():
                if results[idx] is None:
                    results[idx] = {
                        "domain": normalized[idx][1],
                        "error": {"code": "batch_timeout", "message": "exceeded overall batch timeout"},
                    }

    return {"results": results}