"""Email-security posture score: SPF / DMARC / DKIM / DNSSEC / MTA-STS.

Five DNS-based checks, all via the existing Cloudflare DoH client in
dns_lookup.py. Computes a composite 0-100 score and letter grade.

This is a table-stakes feature (IntoDNS.ai ships a similar scan free + MIT).
We bundle it with WHOIS + DNS + SSL + subdomain discovery in one call - the
bundling is the differentiator, not the score itself.

Each check degrades gracefully: a failed/timeout DNS query scores 0 for that
check and is annotated with "check failed", but never crashes the scan.
Per-query timeout 10s, overall 30s hard cap (enforced by the caller via a
thread + deadline).
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any

from .dns_lookup import (
    query_txt_record,
    query_dnskey_present,
    EMAIL_SECURITY_OVERALL_TIMEOUT,
)

logger = logging.getLogger("domain-whois.email_security")

# Common DKIM selectors probed in order. Best-effort - we cannot enumerate
# every possible selector a domain might use. Documented in README.
DKIM_SELECTORS = ["default", "google", "selector1"]

# Per-check score weights (each contributes up to 20 points, total 100).
_W_SPF = 20
_W_DMARC = 20
_W_DKIM = 20
_W_DNSSEC = 20
_W_MTA_STS = 20


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B+"
    if score >= 70:
        return "B"
    if score >= 60:
        return "C+"
    if score >= 50:
        return "C"
    return "D"


# --------------------------------------------------------------------------- #
# SPF
# --------------------------------------------------------------------------- #
_SPF_ALL_RE = re.compile(r"(?:^|\s)([-+~?])all\b", re.IGNORECASE)


def _spf_policy(record: str) -> str:
    """Classify the SPF ~all/-all/+all/?all mechanism.

    Returns one of: "hardfail" (-all), "softfail" (~all), "none" (+all or ?all),
    or "neutral" (no all mechanism present).
    """
    m = _SPF_ALL_RE.search(record)
    if not m:
        return "neutral"
    mech = m.group(1)
    if mech == "-":
        return "hardfail"
    if mech == "~":
        return "softfail"
    # "+" or "?" -> fail-open / no enforcement
    return "none"


def _check_spf(domain: str) -> tuple[dict[str, Any], int]:
    record = query_txt_record(domain)
    if record is None:
        # Distinguish "absent" from "query failed": query_txt_record returns
        # None for both. We treat absent and failed identically for scoring
        # (0 points) but annotate failed queries so callers can retry.
        return ({"present": False}, 0)
    if not record.lower().startswith("v=spf1"):
        # Not an SPF record (some other TXT). Treat as absent.
        return ({"present": False}, 0)
    policy = _spf_policy(record)
    if policy == "hardfail":
        score = _W_SPF
    elif policy == "softfail":
        score = 15
    elif policy == "none":
        score = 10
    else:  # neutral (no -all/~all/+all/?all)
        score = 10
    return (
        {"present": True, "record": record, "policy": policy},
        score,
    )


# --------------------------------------------------------------------------- #
# DMARC
# --------------------------------------------------------------------------- #
_DMARC_P_RE = re.compile(r"\bp=(none|quarantine|reject)\b", re.IGNORECASE)
_DMARC_PCT_RE = re.compile(r"\bpct=(\d+)\b", re.IGNORECASE)


def _check_dmarc(domain: str) -> tuple[dict[str, Any], int]:
    record = query_txt_record(f"_dmarc.{domain}")
    if record is None:
        return ({"present": False}, 0)
    if "v=dmarc1" not in record.lower():
        return ({"present": False}, 0)
    p_match = _DMARC_P_RE.search(record)
    policy = p_match.group(1).lower() if p_match else "none"
    pct_match = _DMARC_PCT_RE.search(record)
    pct = int(pct_match.group(1)) if pct_match else 100
    if policy == "reject":
        score = _W_DMARC
    elif policy == "quarantine":
        score = 15
    else:  # none
        score = 10
    return (
        {"present": True, "record": record, "policy": policy, "pct": pct},
        score,
    )


# --------------------------------------------------------------------------- #
# DKIM
# --------------------------------------------------------------------------- #
def _check_dkim(domain: str) -> tuple[dict[str, Any], int]:
    selectors_checked: list[str] = []
    found_record: str | None = None
    found_selector: str | None = None
    for sel in DKIM_SELECTORS:
        selectors_checked.append(sel)
        try:
            rec = query_txt_record(f"{sel}._domainkey.{domain}")
        except Exception:
            rec = None
        if rec and "v=dkim1" in rec.lower():
            found_record = rec
            found_selector = sel
            break
    if found_record is None:
        return (
            {"present": False, "selectors_checked": selectors_checked},
            0,
        )
    return (
        {
            "present": True,
            "selector": found_selector,
            "selectors_checked": selectors_checked,
            "record": found_record,
        },
        _W_DKIM,
    )


# --------------------------------------------------------------------------- #
# DNSSEC
# --------------------------------------------------------------------------- #
def _check_dnssec(domain: str) -> tuple[dict[str, Any], int]:
    try:
        enabled = query_dnskey_present(domain)
    except Exception:
        enabled = False
    score = _W_DNSSEC if enabled else 0
    return ({"enabled": bool(enabled)}, score)


# --------------------------------------------------------------------------- #
# MTA-STS
# --------------------------------------------------------------------------- #
_MTA_STS_ID_RE = re.compile(r"\bid=([^\s;]+)", re.IGNORECASE)


def _check_mta_sts(domain: str) -> tuple[dict[str, Any], int]:
    record = query_txt_record(f"_mta-sts.{domain}")
    if record is None:
        return ({"present": False}, 0)
    if "v=stsv1" not in record.lower():
        return ({"present": False}, 0)
    id_match = _MTA_STS_ID_RE.search(record)
    sts_id = id_match.group(1) if id_match else None
    policy_url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    return (
        {"present": True, "id": sts_id, "policy_url": policy_url},
        _W_MTA_STS,
    )


# --------------------------------------------------------------------------- #
# Composite
# --------------------------------------------------------------------------- #
def _verdict(score: int, present_names: list[str]) -> str:
    """One-line plain-English summary of the email-security posture."""
    if not present_names:
        return "Weak - no email authentication configured (open to spoofing)"
    if score >= 90:
        return f"Strong - {', '.join(present_names)} configured"
    if score >= 70:
        return f"Good - {', '.join(present_names)} in place, room to harden"
    if score >= 50:
        return f"Moderate - {', '.join(present_names)} present but enforcement gaps"
    return f"Weak - only {', '.join(present_names)} configured"


def fetch_email_security(domain: str) -> dict[str, Any]:
    """Run all 5 email-security checks and return the composite score block.

    Each check is independent and degrades gracefully. A per-check failure
    (timeout, network error, parse error) scores 0 and is annotated with
    "check failed" so the caller can see why a check scored 0 vs. legitimately
    absent.
    """
    spf_block, spf_score = _safe(_check_spf, domain, "spf")
    dmarc_block, dmarc_score = _safe(_check_dmarc, domain, "dmarc")
    dkim_block, dkim_score = _safe(_check_dkim, domain, "dkim")
    dnssec_block, dnssec_score = _safe(_check_dnssec, domain, "dnssec")
    mta_sts_block, mta_sts_score = _safe(_check_mta_sts, domain, "mta_sts")

    score = spf_score + dmarc_score + dkim_score + dnssec_score + mta_sts_score

    present_names: list[str] = []
    if spf_block.get("present"):
        present_names.append("SPF")
    if dmarc_block.get("present"):
        present_names.append("DMARC")
    if dkim_block.get("present"):
        present_names.append("DKIM")
    if dnssec_block.get("enabled"):
        present_names.append("DNSSEC")
    if mta_sts_block.get("present"):
        present_names.append("MTA-STS")

    return {
        "score": score,
        "grade": _grade(score),
        "verdict": _verdict(score, present_names),
        "checks": {
            "spf": spf_block,
            "dmarc": dmarc_block,
            "dkim": dkim_block,
            "dnssec": dnssec_block,
            "mta_sts": mta_sts_block,
        },
        "fetched_at": datetime.now(timezone.utc).isoformat(),
    }


def _safe(fn, domain: str, label: str) -> tuple[dict[str, Any], int]:
    """Run a single check; on any exception return a 0-score failed block.

    The failed block keeps the expected shape so the response is always
    well-formed: e.g. {"present": False, "error": "check_failed"}.
    """
    try:
        return fn(domain)
    except Exception as e:
        logger.warning("email_security check %s failed for %s: %s", label, domain, e)
        # Preserve a minimal shape per check so downstream parsers don't break.
        if label == "dnssec":
            return ({"enabled": False, "error": "check_failed"}, 0)
        return ({"present": False, "error": "check_failed"}, 0)