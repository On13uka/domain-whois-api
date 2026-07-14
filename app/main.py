"""Domain WHOIS API - RDAP wrapper.

Returns unified, clean JSON for any domain using the RDAP protocol.
Free public data source, no API key required.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse

app = FastAPI(
    title="Domain WHOIS API",
    description="Unified WHOIS data for any domain via RDAP.",
    version="1.0.0",
)

RDAP_BOOTSTRAP = "https://rdap.org/domain/{domain}"
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+$")
REQUEST_TIMEOUT = 10.0


class APIError(Exception):
    def __init__(self, status_code: int, code: str, message: str):
        self.status_code = status_code
        self.code = code
        self.message = message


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
            return {"delegation_signed": sd.get("delegationSigned"), "zone_signed": sd.get("zoneSigned")}
    return None


def _normalize(domain):
    domain = domain.strip().lower()
    if domain.startswith("http://") or domain.startswith("https://"):
        domain = domain.split("/", 3)[2]
    domain = domain.split("/")[0].split(":")[0]
    if not _DOMAIN_RE.match(domain):
        raise APIError(422, "invalid_domain", f"'{domain}' is not a valid domain name")
    return domain


async def _fetch_rdap(domain):
    url = RDAP_BOOTSTRAP.format(domain=domain)
    async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT, follow_redirects=True) as client:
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


def _build_response(domain, rdap):
    return {
        "domain": rdap.get("ldhName", domain).lower(),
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
        "fetched_at": datetime.now(timezone.utc).isoformat(),
    }


@app.exception_handler(APIError)
async def api_error_handler(request, exc):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.code, "message": exc.message}},
    )


@app.get("/")
async def root():
    return {
        "name": "Domain WHOIS API",
        "version": "1.0.0",
        "endpoints": {"lookup": "/whois?domain=example.com", "health": "/health"},
        "docs": "/docs",
    }


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/whois")
async def whois(domain: str = Query(..., description="Domain name, e.g. google.com")):
    dom = _normalize(domain)
    rdap = await _fetch_rdap(dom)
    return _build_response(dom, rdap)
