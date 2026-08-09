"""Domain threat score fusion - unified 0-100 score for domain-whois-api.

Combines multiple free signals already gathered by the WHOIS endpoint into a
single 0-100 threat score where 100 = maximum threat. Pure function: no
network, no I/O, deterministic. The caller passes already-fetched signal dicts
and we return a score + breakdown.

Signals (each contributes 0..N points, capped at 100):
  - domain age           : new domains are riskier (<30d, <90d, <1y bands)
  - WHOIS privacy        : privacy-protected registrant adds modest risk
  - SSL posture          : missing/expired/self-signed/weak cert adds risk
  - subdomain takeover   : high/medium-risk takeover findings add risk
  - email security       : missing SPF/DMARC/DKIM/DNSSEC adds risk

This is a heuristic risk score, not a verdict. The caller still emits the
free-text `threat_explanation` for explainability; this score is the
numeric companion that downstream dashboards/comparisons can sort on.
"""
from __future__ import annotations

from typing import Any

# Weight per signal (sums to 100). Tunable, but keep the sum at 100 so the
# 0-100 scale stays meaningful without renormalisation.
WEIGHTS = {
    "domain_age": 25,
    "whois_privacy": 10,
    "ssl_posture": 25,
    "takeover": 25,
    "email_security": 15,
}


def _domain_age_score(whois: dict[str, Any] | None) -> tuple[int, str]:
    """0..25 points. Newer = riskier. Returns (points, reason)."""
    if not whois:
        return 0, "whois unavailable"
    age = whois.get("domain_age") or {}
    days = age.get("domain_age_days") if isinstance(age, dict) else None
    if days is None:
        return 0, "domain age unknown"
    if days < 30:
        return 25, f"very new domain ({days}d)"
    if days < 90:
        return 18, f"new domain ({days}d)"
    if days < 365:
        return 10, f"young domain ({days}d)"
    if days < 365 * 3:
        return 4, f"established domain ({days}d)"
    return 0, f"mature domain ({days}d)"


def _whois_privacy_score(whois: dict[str, Any] | None) -> tuple[int, str]:
    """0..10 points. Privacy-protected registrant is a mild risk signal."""
    if not whois:
        return 0, "whois unavailable"
    if whois.get("privacy_protected"):
        return 10, "WHOIS privacy protected"
    return 0, "registrant public"


def _ssl_score(ssl_info: dict[str, Any] | None, ssl_error: str | None = None) -> tuple[int, str]:
    """0..25 points. Missing/expired/weak cert adds risk."""
    if ssl_error or ssl_info is None:
        return 25, "SSL cert unavailable"
    # Self-signed certs are a strong threat signal.
    if ssl_info.get("self_signed") or ssl_info.get("issuer", {}).get("organization") == "":
        return 20, "self-signed or unknown issuer"
    # Expired cert.
    if ssl_info.get("expired"):
        return 20, "SSL cert expired"
    # Weak signature / small key.
    key_bits = ssl_info.get("key_size") or 0
    if isinstance(key_bits, (int, float)) and key_bits < 2048:
        return 15, f"weak SSL key ({key_bits} bits)"
    # Valid, strong cert: low risk.
    return 0, "valid SSL cert"


def _takeover_score(subdomains: dict[str, Any] | None) -> tuple[int, str]:
    """0..25 points. High-risk takeover findings add the most."""
    if not subdomains:
        return 0, "no subdomain data"
    scan = subdomains.get("takeover_scan") or {}
    if scan.get("error"):
        return 0, f"takeover scan failed: {scan['error']}"
    high = int(scan.get("high_risk", 0) or 0)
    med = int(scan.get("medium_risk", 0) or 0)
    if high >= 3:
        return 25, f"{high} high-risk takeover findings"
    if high >= 1:
        return 20, f"{high} high-risk takeover findings"
    if med >= 3:
        return 15, f"{med} medium-risk takeover findings"
    if med >= 1:
        return 8, f"{med} medium-risk takeover findings"
    return 0, "no takeover findings"


def _email_security_score(email_security: dict[str, Any] | None) -> tuple[int, str]:
    """0..15 points. Missing SPF/DMARC/DKIM/DNSSEC adds risk."""
    if not email_security or "error" in (email_security or {}):
        return 15, "email security posture unavailable"
    score = 0
    missing = []
    if not email_security.get("spf"):
        score += 5
        missing.append("SPF")
    if not email_security.get("dmarc"):
        score += 4
        missing.append("DMARC")
    if not email_security.get("dkim"):
        score += 3
        missing.append("DKIM")
    if not email_security.get("dnssec"):
        score += 3
        missing.append("DNSSEC")
    if score == 0:
        return 0, "full email-security posture"
    return min(score, 15), f"missing {', '.join(missing)}"


def compute_threat_score(
    whois: dict[str, Any] | None = None,
    ssl: dict[str, Any] | None = None,
    ssl_error: str | None = None,
    subdomains: dict[str, Any] | None = None,
    email_security: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute a unified 0-100 domain threat score.

    Returns:
        {
          "score": int,            # 0..100 (100 = max threat)
          "grade": "A".."F",       # A=<20, B=20-39, C=40-59, D=60-79, F=80+
          "signals": {
            "domain_age": {"points": int, "max": int, "reason": str},
            ...
          },
          "top_drivers": [str, ...],  # signal names contributing the most points
          "version": "1.0",
        }

    Pure and deterministic: same inputs always produce the same score.
    """
    signals: dict[str, dict[str, Any]] = {}
    total = 0

    pts, reason = _domain_age_score(whois)
    signals["domain_age"] = {"points": pts, "max": WEIGHTS["domain_age"], "reason": reason}
    total += pts

    pts, reason = _whois_privacy_score(whois)
    signals["whois_privacy"] = {"points": pts, "max": WEIGHTS["whois_privacy"], "reason": reason}
    total += pts

    pts, reason = _ssl_score(ssl, ssl_error)
    signals["ssl_posture"] = {"points": pts, "max": WEIGHTS["ssl_posture"], "reason": reason}
    total += pts

    pts, reason = _takeover_score(subdomains)
    signals["takeover"] = {"points": pts, "max": WEIGHTS["takeover"], "reason": reason}
    total += pts

    pts, reason = _email_security_score(email_security)
    signals["email_security"] = {"points": pts, "max": WEIGHTS["email_security"], "reason": reason}
    total += pts

    total = min(total, 100)
    if total < 20:
        grade = "A"
    elif total < 40:
        grade = "B"
    elif total < 60:
        grade = "C"
    elif total < 80:
        grade = "D"
    else:
        grade = "F"

    top_drivers = sorted(
        [k for k, v in signals.items() if v["points"] > 0],
        key=lambda k: signals[k]["points"],
        reverse=True,
    )

    return {
        "score": total,
        "grade": grade,
        "signals": signals,
        "top_drivers": top_drivers,
        "version": "1.0",
    }