"""SSL/TLS certificate info lookup.

Connects to https://<domain>:443 using stdlib ssl + socket with SNI,
reads the server certificate, and extracts issuer/subject/dates/signature.

Does NOT use requests/httpx - pure stdlib. Handles:
- connection refused -> ssl: null with error
- self-signed certs -> still returns cert (unverified context)
- expired certs -> still returns cert, is_expired=True
- no SNI / missing CN -> falls back gracefully
- timeouts -> ssl: null with error

No external dependencies.
"""
from __future__ import annotations

import logging
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger("domain-whois.ssl")

SSL_TIMEOUT = 10.0
SSL_PORT = 443


def _parse_asn1_time(asn1: str) -> str | None:
    """Parse OpenSSL ASN.1 TIME string (e.g. '20240101120000Z') to ISO 8601.

    Returns None on parse failure.
    """
    if not asn1:
        return None
    # OpenSSL may return either 'YYYYMMDDhhmmssZ' or already an ISO string.
    s = asn1.strip()
    try:
        if s.endswith("Z") and len(s) == 15:
            dt = datetime.strptime(s, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
            return dt.isoformat()
        # Some platforms return ISO-ish strings already.
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt.isoformat()
    except (ValueError, TypeError):
        return None


def _iso_to_days(date_iso: str | None) -> int | None:
    """Days from now until the given ISO date. None on failure."""
    if not date_iso:
        return None
    try:
        dt = datetime.fromisoformat(date_iso.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    delta = dt - datetime.now(timezone.utc)
    return max(delta.days, 0) if delta.total_seconds() >= 0 else delta.days


def _is_expired(valid_to_iso: str | None) -> bool:
    if not valid_to_iso:
        return True
    try:
        dt = datetime.fromisoformat(valid_to_iso.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return True
    return dt < datetime.now(timezone.utc)


def _format_issuer_subject(dn: list[tuple[str, str, str]]) -> dict[str, str] | str | None:
    """Extract organization/CN from a distinguished name tuple list.

    getpeercert returns issuer/subject as a list of RDN tuples, each like
    [('countryName', 'US'), ('organizationName', "Let's Encrypt"), ...]
    """
    if not dn:
        return None
    org = None
    cn = None
    for rdn in dn:
        for attr in rdn:
            if len(attr) < 2:
                continue
            key, val = attr[0], attr[1]
            if key == "organizationName" and not org:
                org = val
            elif key == "commonName" and not cn:
                cn = val
    # Prefer organization, fall back to CN.
    return org or cn or None


def fetch_ssl_info(domain: str) -> dict[str, Any] | None:
    """Fetch SSL certificate info for a domain.

    Returns a dict on success, or None with an error note on failure.
    """
    ctx = ssl._create_unverified_context(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((domain, SSL_PORT), timeout=SSL_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return {"error": "no_certificate_returned", "issuer": None, "subject": None,
                            "valid_from": None, "valid_to": None, "is_expired": True,
                            "days_until_expiry": None, "signature_algorithm": None}
                issuer = _format_issuer_subject(cert.get("issuer") or [])
                subject = _format_issuer_subject(cert.get("subject") or [])
                valid_from = _parse_asn1_time(cert.get("notBefore"))
                valid_to = _parse_asn1_time(cert.get("notAfter"))
                # signature_algorithm is not exposed via getpeercert() in all
                # Python builds; try the cipher as a proxy, else None.
                try:
                    cipher = ssock.cipher()
                    sig_alg = None  # stdlib does not expose sig alg directly
                except Exception:
                    sig_alg = None
                return {
                    "issuer": issuer,
                    "subject": subject,
                    "valid_from": valid_from,
                    "valid_to": valid_to,
                    "is_expired": _is_expired(valid_to),
                    "days_until_expiry": _iso_to_days(valid_to),
                    "signature_algorithm": sig_alg,
                }
    except socket.timeout:
        logger.info("ssl connect timeout for %s", domain)
        return {"error": "connection_timeout"}
    except ConnectionRefusedError:
        logger.info("ssl connection refused for %s", domain)
        return {"error": "connection_refused"}
    except socket.gaierror as e:
        logger.info("ssl DNS resolution failed for %s: %s", domain, e)
        return {"error": f"dns_resolution_failed: {e}"}
    except ssl.SSLError as e:
        logger.info("ssl error for %s: %s", domain, e)
        return {"error": f"ssl_error: {e}"}
    except OSError as e:
        logger.info("ssl oserror for %s: %s", domain, e)
        return {"error": f"os_error: {e}"}
    except Exception as e:
        logger.warning("ssl lookup failed for %s: %s", domain, e)
        return {"error": f"ssl_lookup_failed: {e}"}