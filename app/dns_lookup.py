"""DNS records lookup via Cloudflare DNS-over-HTTPS (JSON wire format).

Free, no API key, pure HTTP. Uses httpx (already a project dependency).
Returns A, AAAA, MX, NS, TXT, CNAME records.

Reference: https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/
"""
from __future__ import annotations

import logging
from typing import Any

import httpx

logger = logging.getLogger("domain-whois.dns")

DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"
DOH_TIMEOUT = 8.0
DOH_HEADERS = {"Accept": "application/dns-json"}

# DNS record type numbers (RFC 1035 et al.)
_TYPE_A = 1
_TYPE_NS = 2
_TYPE_CNAME = 5
_TYPE_MX = 15
_TYPE_TXT = 16
_TYPE_AAAA = 28
_TYPE_DNSKEY = 48  # RFC 4034 - DNSSEC key record

_QUERY_TYPES = [
    ("A", _TYPE_A),
    ("AAAA", _TYPE_AAAA),
    ("MX", _TYPE_MX),
    ("NS", _TYPE_NS),
    ("TXT", _TYPE_TXT),
    ("CNAME", _TYPE_CNAME),
]

# DNS response status codes (RCODE)
_RCODE_NOERROR = 0
_RCODE_NXDOMAIN = 3


def _strip_trailing_dot(value: str) -> str:
    if value.endswith(".") and len(value) > 1:
        return value[:-1]
    return value


def _parse_mx(data: str) -> dict[str, Any]:
    # Format: "10 mail.example.com." (priority, then exchange)
    parts = data.strip().split(None, 1)
    if len(parts) != 2:
        return {"priority": None, "exchange": _strip_trailing_dot(data.strip())}
    try:
        priority = int(parts[0])
    except ValueError:
        priority = None
    exchange = _strip_trailing_dot(parts[1])
    return {"priority": priority, "exchange": exchange}


def _parse_txt(data: str) -> str:
    # DoH returns TXT as a quoted character-string, e.g. "\"v=spf1 ...\"".
    val = data
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        val = val[1:-1]
    # Unescape embedded quotes/backslashes per RFC 1035 character-string.
    val = val.replace('\\"', '"').replace("\\\\", "\\")
    return val


def _query_one(client: httpx.Client, domain: str, type_num: int) -> list[dict[str, Any]]:
    try:
        r = client.get(
            DOH_ENDPOINT,
            params={"name": domain, "type": type_num},
            headers=DOH_HEADERS,
        )
    except httpx.RequestError:
        return []
    if r.status_code != 200:
        return []
    try:
        payload = r.json()
    except ValueError:
        return []
    if payload.get("Status", _RCODE_NOERROR) == _RCODE_NXDOMAIN:
        return []
    answers = payload.get("Answer") or []
    out: list[dict[str, Any]] = []
    for ans in answers:
        if ans.get("type") != type_num:
            continue
        raw = ans.get("data", "")
        if type_num == _TYPE_MX:
            out.append(_parse_mx(raw))
        elif type_num == _TYPE_TXT:
            txt = _parse_txt(raw)
            if txt:
                out.append(txt)
        else:
            cleaned = _strip_trailing_dot(raw.strip())
            if cleaned:
                out.append(cleaned)
    return out


def fetch_dns_records(
    domain: str,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Fetch A/AAAA/MX/NS/TXT/CNAME for a domain via Cloudflare DoH.

    Returns a dict with record-type keys. On total failure returns
    {"error": "..."} so the caller can set dns: null.
    """
    own_client = client is None
    if own_client:
        client = httpx.Client(timeout=DOH_TIMEOUT, follow_redirects=True)
    try:
        result: dict[str, Any] = {}
        for name, type_num in _QUERY_TYPES:
            try:
                records = _query_one(client, domain, type_num)
            except Exception:
                records = []
            result[name] = records if records else (None if name == "CNAME" else [])
        # CNAME is None when absent (per spec), others are [].
        return result
    except Exception as e:
        logger.warning("dns lookup failed for %s: %s", domain, e)
        return {"error": f"dns_lookup_failed: {e}"}
    finally:
        if own_client:
            client.close()


# --------------------------------------------------------------------------- #
# Email-security helpers (SPF / DMARC / DKIM / DNSSEC / MTA-STS)
# --------------------------------------------------------------------------- #
# These are best-effort DNS probes used by app/email_security.py. Each helper
# degrades gracefully: a network/parse failure returns a sentinel (None or
# False) rather than raising, so the caller can score that check as 0 without
# crashing the whole email-security scan.
EMAIL_SECURITY_QUERY_TIMEOUT = 10.0  # per DNS query
EMAIL_SECURITY_OVERALL_TIMEOUT = 30.0  # hard cap for all 5 checks


def query_txt_record(
    domain: str,
    client: httpx.Client | None = None,
) -> str | None:
    """Return the first TXT record string for `domain`, or None if absent.

    Used for SPF (root), DMARC (_dmarc.<domain>), MTA-STS (_mta-sts.<domain>).
    On any failure (network, parse, NXDOMAIN) returns None - callers treat
    None as "record not present" and score 0.
    """
    own_client = client is None
    if own_client:
        client = httpx.Client(timeout=EMAIL_SECURITY_QUERY_TIMEOUT, follow_redirects=True)
    try:
        try:
            records = _query_one(client, domain, _TYPE_TXT)
        except Exception:
            return None
        return records[0] if records else None
    finally:
        if own_client:
            client.close()


def query_dnskey_present(
    domain: str,
    client: httpx.Client | None = None,
) -> bool:
    """Return True if `domain` publishes a DNSKEY record (DNSSEC signed).

    Presence of any DNSKEY answer is treated as DNSSEC enabled. We do not
    validate the chain - this is a posture signal, not a validator.
    """
    own_client = client is None
    if own_client:
        client = httpx.Client(timeout=EMAIL_SECURITY_QUERY_TIMEOUT, follow_redirects=True)
    try:
        try:
            r = client.get(
                DOH_ENDPOINT,
                params={"name": domain, "type": _TYPE_DNSKEY},
                headers=DOH_HEADERS,
            )
        except httpx.RequestError:
            return False
        if r.status_code != 200:
            return False
        try:
            payload = r.json()
        except ValueError:
            return False
        if payload.get("Status", _RCODE_NOERROR) == _RCODE_NXDOMAIN:
            return False
        answers = payload.get("Answer") or []
        return any(ans.get("type") == _TYPE_DNSKEY for ans in answers)
    finally:
        if own_client:
            client.close()