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
from fastapi import Body, FastAPI, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .dns_lookup import fetch_dns_records
from .ssl_lookup import fetch_ssl_info
from .subdomain_lookup import fetch_subdomains
from .takeover_check import scan_takeover, TAKEOVER_MAX_SUBDOMAINS
from .wayback_lookup import fetch_first_seen_online
from .email_security import fetch_email_security, EMAIL_SECURITY_OVERALL_TIMEOUT
from . import domain_graph as _domain_graph
from . import history as _history
from . import headers
from . import idempotency
from . import watchers as _watchers

logger = logging.getLogger("domain-whois")

VERSION = "2.3.0"

app = FastAPI(
    title="Domain WHOIS API",
    description=(
        "Unified WHOIS data + DNS records + SSL certificate info + subdomain "
        "discovery + takeover risk scoring + email-security posture score "
        "(SPF/DMARC/DKIM/DNSSEC/MTA-STS) + fused 0-100 threat score for any domain."
    ),
    version=VERSION,
)

# v1.4: Idempotency key middleware for POST endpoints.
app.middleware("http")(idempotency.idempotency_middleware)
app.middleware("http")(headers.headers_middleware)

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


def _find_registrant(rdap):
    """Extract registrant info from RDAP entities, detecting GDPR redaction.

    Returns {"name": str|None, "email": str|None, "phone": str|None,
             "country": str|None, "privacy_protected": bool}.

    GDPR-redacted RDAP responses either omit the registrant entity entirely,
    or include it with placeholder values like "REDACTED FOR PRIVACY",
    "StatutoryMasking", "REDACTED - VISIT WWW.ICANN.ORG", etc. We detect
    these patterns and set privacy_protected=True so the caller knows the
    registrant data is not available (not an error, just privacy).
    """
    result = {
        "name": None,
        "email": None,
        "phone": None,
        "country": None,
        "privacy_protected": False,
    }
    # Find the registrant entity (role = "registrant" or "administrative").
    registrant_ent = None
    for ent in rdap.get("entities", []) or []:
        roles = ent.get("roles", []) or []
        if "registrant" in roles or "administrative" in roles:
            registrant_ent = ent
            break
    if not registrant_ent:
        # No registrant entity at all — likely GDPR-redacted.
        result["privacy_protected"] = True
        return result

    # Parse vCard for name, email, phone, country.
    vcard_arr = registrant_ent.get("vcardArray")
    vcard = vcard_arr[1] if isinstance(vcard_arr, list) and len(vcard_arr) > 1 else []
    for field in vcard:
        if not field or len(field) < 4:
            continue
        key = field[0]
        val = field[3]
        if key == "fn":
            result["name"] = val
        elif key == "email":
            result["email"] = val
        elif key == "tel":
            result["phone"] = val
        elif key == "adr":
            # adr value is a structured array; country is typically the
            # last element (index 6 in the vCard adr spec).
            if isinstance(val, list) and len(val) >= 7:
                result["country"] = val[6] or (val[3] if len(val) > 3 else None)

    # Detect GDPR redaction patterns in the extracted values.
    redaction_patterns = [
        "redacted for privacy",
        "redacted",
        "statutorymasking",
        "privacy guard",
        "whois privacy",
        "domains by proxy",
        "perfect privacy",
        "withheld for privacy",
        "visit www.icann.org",
        "data protected",
        "not disclosed",
        "redacted for privacy - visit",
    ]
    all_values = " ".join(
        str(v or "").lower() for v in [result["name"], result["email"], result["country"]]
    )
    for pattern in redaction_patterns:
        if pattern in all_values:
            result["privacy_protected"] = True
            break

    return result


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


def _domain_age(registered_iso: str | None) -> dict[str, int | float | None] | None:
    """Compute domain age from an RDAP registration date.

    Returns {"domain_age_days": int, "domain_age_years": float} or None if the
    registration date is missing or unparseable. `domain_age_years` is a float
    to two decimals (e.g. 30.92) - convenient for display and filtering.
    """
    if not registered_iso:
        return None
    try:
        dt = datetime.fromisoformat(registered_iso.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    delta = datetime.now(timezone.utc) - dt
    if delta.total_seconds() < 0:
        return None
    days = delta.days
    years = round(days / 365.25, 2)
    return {"domain_age_days": days, "domain_age_years": years}


def _fetch_subdomains_blocking(domain: str) -> dict | None:
    """Blocking subdomain fetch (runs in thread). Returns dict or None."""
    try:
        return fetch_subdomains(domain)
    except Exception as e:
        logger.warning("subdomain fetch failed for %s: %s", domain, e)
        return {"error": f"subdomain_fetch_failed: {e}"}


def _fetch_first_seen_blocking(domain: str) -> dict | None:
    """Blocking Wayback first-seen fetch (runs in thread)."""
    try:
        return fetch_first_seen_online(domain)
    except Exception as e:
        logger.warning("wayback fetch failed for %s: %s", domain, e)
        return None


def _fetch_email_security_blocking(domain: str) -> dict | None:
    """Blocking email-security scan (runs in thread). Best-effort."""
    try:
        return fetch_email_security(domain)
    except Exception as e:
        logger.warning("email_security scan failed for %s: %s", domain, e)
        return None


def _run_takeover_blocking(subdomains: list[str], apex: str) -> dict | None:
    """Blocking takeover scan (runs in thread)."""
    try:
        return scan_takeover(subdomains, apex)
    except Exception as e:
        logger.warning("takeover scan failed for %s: %s", apex, e)
        return None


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
    registered = _iso(_first(rdap.get("events", []), "registration"))
    registrant = _find_registrant(rdap)
    return {
        "handle": rdap.get("handle"),
        "status": rdap.get("status", []) or [],
        "registered": registered,
        "updated": _iso(_first(rdap.get("events", []), "last changed")),
        "expires": _iso(_first(rdap.get("events", []), "expiration")),
        "domain_age": _domain_age(registered),
        "registrar": _find_registrar(rdap),
        "registrant": registrant,
        "privacy_protected": registrant.get("privacy_protected", False),
        "nameservers": _nameservers(rdap),
        "secure_dns": _secure_dns(rdap),
        "rdap_conformance": rdap.get("rdapConformance", []) or [],
        "raw_source": f"https://rdap.org/domain/{domain}",
    }


def _fetch_subdomains_blocking(domain: str) -> dict[str, Any] | None:
    """Blocking subdomain fetch (runs in thread). Returns dict or None."""
    try:
        result = fetch_subdomains(domain)
    except Exception as e:
        logger.warning("subdomain fetch failed for %s: %s", domain, e)
        return None
    if isinstance(result, dict) and "error" in result:
        return {"_error": result["error"]}
    return result


def _fetch_wayback_blocking(domain: str) -> dict[str, Any] | None:
    """Blocking Wayback first-seen fetch (runs in thread). Best-effort."""
    try:
        return fetch_first_seen_online(domain)
    except Exception as e:
        logger.info("wayback fetch failed for %s: %s", domain, e)
        return None


def _build_response(
    domain,
    rdap,
    *,
    include_dns,
    include_ssl,
    include_subdomains=False,
    include_takeover=False,
    include_wayback=True,
    include_email_security=False,
    include_graph=False,
):
    whois = _build_whois(domain, rdap)
    # Compose threat explanation from available signals.
    threat_parts: list[str] = []
    domain_age = whois.get("domain_age") or {}
    age_days = domain_age.get("domain_age_days") if isinstance(domain_age, dict) else None
    if age_days is not None and age_days < 30:
        threat_parts.append(f"new domain ({age_days}d old)")
    if whois.get("privacy_protected"):
        threat_parts.append("WHOIS privacy protected")
    response: dict[str, Any] = {
        "domain": rdap.get("ldhName", domain).lower(),
        "whois": whois,
        "threat_explanation": "; ".join(threat_parts) if threat_parts else "no significant threat indicators",
        "provenance": {
            "whois": {"source": "RDAP (rdap.org)", "confidence": 0.95},
            "dns": {"source": "Cloudflare DNS-over-HTTPS", "confidence": 0.99},
            "ssl": {"source": "stdlib ssl + socket", "confidence": 0.95},
            "subdomains": {"source": "crt.sh + HackerTarget + RapidDNS", "confidence": 0.85},
        },
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "version": VERSION,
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
    if include_email_security:
        es = _fetch_email_security_blocking(domain)
        response["email_security"] = es
    if include_subdomains:
        subs = _fetch_subdomains_blocking(domain)
        if subs is None:
            response["subdomains"] = None
            response["subdomains_error"] = "subdomain_fetch_failed"
        elif isinstance(subs, dict) and "_error" in subs:
            response["subdomains"] = None
            response["subdomains_error"] = subs["_error"]
        else:
            sub_data = subs or {"count": 0, "list": []}
            if include_takeover and sub_data.get("list"):
                try:
                    sub_data["takeover_scan"] = scan_takeover(
                        sub_data["list"], domain
                    )
                except Exception as e:
                    logger.warning("takeover scan failed for %s: %s", domain, e)
                    sub_data["takeover_scan"] = {"error": f"takeover_scan_failed: {e}"}
            elif include_takeover:
                sub_data["takeover_scan"] = {
                    "scanned": 0,
                    "high_risk": 0,
                    "medium_risk": 0,
                    "low_risk": 0,
                    "unknown_risk": 0,
                    "findings": [],
                    "note": "no subdomains to scan",
                }
            response["subdomains"] = sub_data
    if include_wayback:
        response["first_seen_online"] = _fetch_wayback_blocking(domain)
    # v2.3: Threat score fusion - unified 0-100 score from all gathered signals.
    # Pure function over the already-fetched whois/ssl/subdomains/email_security
    # dicts, so it adds no latency. Included in every response (additive field).
    try:
        from . import threat_score
        response["threat_score"] = threat_score.compute_threat_score(
            whois=whois,
            ssl=response.get("ssl"),
            ssl_error=response.get("ssl_error"),
            subdomains=response.get("subdomains"),
            email_security=response.get("email_security"),
        )
    except Exception as e:
        logger.debug("threat score computation failed for %s: %s", domain, e)
    # v2.3: Domain graph - related domains by registrant org (opt-in, slow).
    # Uses crt.sh CT-log search by certificate organizationName. Degrades to
    # an empty graph when the registrant is privacy-protected or unknown.
    if include_graph:
        try:
            response["domain_graph"] = _domain_graph.build_domain_graph(
                response.get("domain") or domain, whois,
            )
        except Exception as e:
            logger.debug("domain graph build failed for %s: %s", domain, e)
    # Time-travel capture: persist today's snapshot for any non-null metric.
    # Best-effort: runs in a background thread (asyncio.to_thread) so it never
    # blocks the response. Builds a growing historical record for /history.
    try:
        import asyncio as _aio
        ip_geo = None  # IP geo is fetched by ip-geolocation-api, not here.
        _aio.get_event_loop().run_in_executor(
            None,
            _history.capture_snapshot,
            response.get("domain") or domain,
            response.get("email_security"),
            response.get("subdomains"),
            ip_geo,
            response.get("whois"),
            response.get("ssl"),
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("history capture failed for %s: %s", domain, e)
    return response


# --------------------------------------------------------------------------- #
# Error handling
# --------------------------------------------------------------------------- #
@app.exception_handler(APIError)
async def api_error_handler(request, exc):
    import uuid as _uuid
    request_id = request.headers.get("x-request-id") or str(_uuid.uuid4())
    retry_after = 60 if exc.status_code == 429 else None
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": exc.code,
                "message": exc.message,
                "retry_after": retry_after,
                "docs_url": "https://github.com/On13uka/domain-whois-api#readme",
                "request_id": request_id,
            }
        },
        headers={"X-Request-Id": request_id},
    )


# --------------------------------------------------------------------------- #
# Endpoints
# --------------------------------------------------------------------------- #
@app.get("/")
async def root():
    return {
        "name": "Domain WHOIS API",
        "version": VERSION,
        "endpoints": {
            "lookup": "/whois?domain=example.com&dns=true&ssl=true&subdomains=true&takeover=true&email_security=true",
            "batch": "POST /batch {\"domains\": [\"example.com\", ...]}",
            "health": "/health",
        },
        "docs": "/docs",
        "data_sources": [
            "RDAP (rdap.org) - WHOIS",
            "Cloudflare DNS-over-HTTPS - DNS records",
            "stdlib ssl + socket - SSL/TLS certificate info",
            "crt.sh - subdomain discovery (Certificate Transparency logs)",
            "EdOverflow/can-i-take-over-xyz (MIT) - takeover fingerprints",
            "Internet Archive Wayback Machine - first seen online",
            "Cloudflare DNS-over-HTTPS - email security (SPF/DMARC/DKIM/DNSSEC/MTA-STS)",
        ],
    }


@app.get("/health")
async def health():
    return {"status": "ok", "version": VERSION}


@app.get("/whois")
async def whois(
    domain: str = Query(..., description="Domain name, e.g. google.com"),
    dns: bool = Query(True, description="Include DNS records (A/AAAA/MX/NS/TXT/CNAME)"),
    ssl: bool = Query(True, description="Include SSL certificate info"),
    subdomains: bool = Query(
        False,
        description="Include subdomain discovery via crt.sh CT logs (slow, ~3-5s, opt-in)",
    ),
    takeover: bool = Query(
        False,
        description=(
            "Run takeover risk scoring on discovered subdomains (requires "
            "subdomains=true; expensive - one DNS call per subdomain, capped "
            f"at {TAKEOVER_MAX_SUBDOMAINS})"
        ),
    ),
    email_security: bool = Query(
        False,
        description=(
            "Run email-security posture scan (SPF/DMARC/DKIM/DNSSEC/MTA-STS) "
            "and return a 0-100 composite score. Opt-in - requires extra DNS "
            f"queries (up to ~8, ~{int(EMAIL_SECURITY_OVERALL_TIMEOUT)}s cap). "
            "Not available in /batch."
        ),
    ),
    graph: bool = Query(
        False,
        description=(
            "Build a domain graph: find related domains registered by the "
            "same organization (via crt.sh CT-log search by cert organization). "
            "Opt-in - slow (~3-15s). Returns empty graph if WHOIS is "
            "privacy-protected."
        ),
    ),
):
    dom = _normalize(domain)
    rdap = await _fetch_rdap(dom)
    return _build_response(
        dom,
        rdap,
        include_dns=dns,
        include_ssl=ssl,
        include_subdomains=subdomains,
        include_takeover=takeover,
        include_email_security=email_security,
        include_graph=graph,
    )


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
                "status": "error",
                "error": {"code": "domain_not_found", "message": f"Domain '{dom}' not found in RDAP"},
            }
        if r.status_code != 200:
            return {
                "domain": dom,
                "status": "error",
                "error": {"code": "rdap_error", "message": f"RDAP returned {r.status_code}"},
            }
        rdap = r.json()
    except Exception as e:
        return {
            "domain": dom,
            "status": "error",
            "error": {"code": "rdap_unreachable", "message": f"RDAP fetch failed: {e}"},
        }

    response: dict[str, Any] = {
        "domain": rdap.get("ldhName", dom).lower(),
        "whois": _build_whois(dom, rdap),
        "status": "ok",
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "version": VERSION,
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
                "status": "error",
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
                        "status": "error",
                        "error": {"code": "batch_timeout", "message": "exceeded overall batch timeout"},
                    }
                    continue
                try:
                    results[idx] = fut.result()
                except Exception as e:
                    results[idx] = {
                        "domain": normalized[idx][1],
                        "status": "error",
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

    return {"results": results, "version": VERSION}


# --------------------------------------------------------------------------- #
# Time-travel endpoint: historical snapshots of email_security / subdomains /
# ip_geo for a domain. Snapshots are captured by _build_response on each /whois
# call (see history.py). This endpoint just reads them back.
# --------------------------------------------------------------------------- #
@app.get("/history")
async def history(
    domain: str = Query(..., description="Domain to look up history for, e.g. example.com"),
    metric: str = Query(
        ...,
        description="Which metric to retrieve history for: email_security | subdomains | ip_geo | whois | ssl_cert",
    ),
    limit: int = Query(50, description="Maximum number of snapshots to return (newest first)", ge=1, le=365),
):
    """Return historical snapshots for a domain + metric pair."""
    try:
        dom = _normalize(domain)
    except Exception as e:  # noqa: BLE001
        return JSONResponse(status_code=422, content={"error": {"code": "invalid_domain", "message": str(e)}})
    result = _history.get_history(dom, metric, limit=limit)
    if "error" in result:
        return JSONResponse(status_code=422, content={"error": {"code": "invalid_metric", "message": result["error"]}})
    return result


# --------------------------------------------------------------------------- #
# Domain graph endpoint: related domains by registrant org (P3.16).
# --------------------------------------------------------------------------- #
@app.get("/graph")
async def graph(
    domain: str = Query(
        ...,
        description=(
            "Domain to build a registrant graph for, e.g. 'google.com'. "
            "Returns related domains that share the same certificate "
            "organization name (via crt.sh CT-log search). Returns an empty "
            "graph when the WHOIS registrant is privacy-protected."
        ),
    ),
):
    """Return the domain graph: related domains registered by the same party."""
    try:
        dom = _normalize(domain)
    except Exception as e:  # noqa: BLE001
        return JSONResponse(status_code=422, content={"error": {"code": "invalid_domain", "message": str(e)}})
    rdap = await _fetch_rdap(dom)
    whois = _build_whois(dom, rdap)
    return _domain_graph.build_domain_graph(dom, whois)


# --------------------------------------------------------------------------- #
# v2.3: Domain + SSL expiry watchers (P5.3)
# --------------------------------------------------------------------------- #

@app.post("/watch")
async def register_watcher(payload: dict[str, Any] = Body(...)):
    """Register a domain for expiry monitoring. When the domain or SSL
    certificate is expiring within 30 days, the API POSTs a webhook payload.

    Body: {"domain": "example.com", "webhook_url": "https://...", "webhook_secret": "..."}
    """
    domain = (payload.get("domain") or "").strip().lower()
    if not domain:
        return JSONResponse(status_code=422, content={"error": {"code": "invalid_domain", "message": "a domain is required"}})
    return _watchers.register(domain, payload.get("webhook_url"), payload.get("webhook_secret"))


@app.get("/watch/{watcher_id}")
async def get_watcher(watcher_id: str):
    """Get the status and history of a domain watcher."""
    w = _watchers.get(watcher_id)
    if not w:
        return JSONResponse(status_code=404, content={"error": {"code": "not_found", "message": "watcher not found"}})
    return w


@app.delete("/watch/{watcher_id}")
async def delete_watcher(watcher_id: str):
    """Cancel a domain watcher."""
    if _watchers.delete(watcher_id):
        return {"deleted": True, "watcher_id": watcher_id}
    return JSONResponse(status_code=404, content={"error": {"code": "not_found", "message": "watcher not found"}})


@app.get("/watchers")
async def list_watchers():
    """List all registered watchers (admin endpoint)."""
    return {"watchers": _watchers.list_all()}


@app.post("/watch/run")
async def run_watchers():
    """Run the watcher check cycle. Cron-callable.

    For each registered watcher, fetches WHOIS + SSL and fires a webhook if
    an expiry is approaching (within 30 days) or changed.
    """
    def _sync_whois(domain: str):
        """Blocking WHOIS fetch for the watcher cycle."""
        url = RDAP_BOOTSTRAP.format(domain=domain)
        try:
            with httpx.Client(timeout=REQUEST_TIMEOUT, follow_redirects=True) as c:
                r = c.get(url, headers={"Accept": "application/rdap+json"})
            if r.status_code != 200:
                return {}
            return _build_whois(domain, r.json())
        except Exception:
            return {}

    def _sync_ssl(domain: str):
        """Blocking SSL fetch for the watcher cycle."""
        try:
            return _fetch_ssl_blocking(domain) or {}
        except Exception:
            return {}

    return _watchers.run_check_cycle(_sync_whois, _sync_ssl)