"""Pytest tests for Domain WHOIS API v2.3.0: threat score fusion (P3.14).

Pure-function tests, no network. Run with: pytest -q
"""
from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app import threat_score  # noqa: E402


# ---------------------------------------------------------------------------
# compute_threat_score
# ---------------------------------------------------------------------------

def test_threat_score_zero_for_clean_domain():
    """Mature domain, public WHOIS, valid SSL, no takeover, full email security -> 0 (grade A)."""
    whois = {"domain_age": {"domain_age_days": 3650}, "privacy_protected": False}
    ssl = {"self_signed": False, "expired": False, "key_size": 4096, "issuer": {"organization": "Let's Encrypt"}}
    subdomains = {"takeover_scan": {"high_risk": 0, "medium_risk": 0}}
    email_security = {"spf": True, "dmarc": True, "dkim": True, "dnssec": True}
    result = threat_score.compute_threat_score(
        whois=whois, ssl=ssl, subdomains=subdomains, email_security=email_security,
    )
    assert result["score"] == 0
    assert result["grade"] == "A"
    assert result["top_drivers"] == []


def test_threat_score_max_for_new_malicious_domain():
    """New domain + privacy + no SSL + takeover + no email sec -> high score (grade F)."""
    whois = {"domain_age": {"domain_age_days": 5}, "privacy_protected": True}
    subdomains = {"takeover_scan": {"high_risk": 5, "medium_risk": 2}}
    email_security = {"spf": False, "dmarc": False, "dkim": False, "dnssec": False}
    result = threat_score.compute_threat_score(
        whois=whois, ssl=None, ssl_error="connection refused",
        subdomains=subdomains, email_security=email_security,
    )
    assert result["score"] >= 80
    assert result["grade"] == "F"
    assert "domain_age" in result["top_drivers"]
    assert "takeover" in result["top_drivers"]


def test_threat_score_caps_at_100():
    """Score can't exceed 100 even if every signal maxes out."""
    whois = {"domain_age": {"domain_age_days": 1}, "privacy_protected": True}
    subdomains = {"takeover_scan": {"high_risk": 10, "medium_risk": 5}}
    email_security = {"spf": False, "dmarc": False, "dkim": False, "dnssec": False}
    # ssl=None + ssl_error -> 25 (max for ssl_posture)
    result = threat_score.compute_threat_score(
        whois=whois, ssl=None, ssl_error="conn refused",
        subdomains=subdomains, email_security=email_security,
    )
    assert result["score"] <= 100
    assert result["score"] == 100


def test_threat_score_domain_age_bands():
    """Domain age scoring bands: <30d=25, <90d=18, <1y=10, <3y=4, mature=0."""
    base = {"privacy_protected": False}
    ssl = {"self_signed": False, "expired": False, "key_size": 4096, "issuer": {"organization": "LE"}}

    whois = {**base, "domain_age": {"domain_age_days": 15}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl)
    assert r["signals"]["domain_age"]["points"] == 25

    whois = {**base, "domain_age": {"domain_age_days": 60}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl)
    assert r["signals"]["domain_age"]["points"] == 18

    whois = {**base, "domain_age": {"domain_age_days": 200}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl)
    assert r["signals"]["domain_age"]["points"] == 10

    whois = {**base, "domain_age": {"domain_age_days": 1000}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl)
    assert r["signals"]["domain_age"]["points"] == 4

    whois = {**base, "domain_age": {"domain_age_days": 5000}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl)
    assert r["signals"]["domain_age"]["points"] == 0


def test_threat_score_ssl_signals():
    """SSL scoring: unavailable=25, self-signed=20, expired=20, weak key=15, valid=0."""
    whois = {"domain_age": {"domain_age_days": 5000}, "privacy_protected": False}

    r = threat_score.compute_threat_score(whois=whois, ssl=None, ssl_error="conn refused")
    assert r["signals"]["ssl_posture"]["points"] == 25

    ssl = {"self_signed": True, "expired": False, "key_size": 4096, "issuer": {"organization": ""}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl)
    assert r["signals"]["ssl_posture"]["points"] == 20

    ssl = {"self_signed": False, "expired": True, "key_size": 4096, "issuer": {"organization": "LE"}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl)
    assert r["signals"]["ssl_posture"]["points"] == 20

    ssl = {"self_signed": False, "expired": False, "key_size": 1024, "issuer": {"organization": "LE"}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl)
    assert r["signals"]["ssl_posture"]["points"] == 15

    ssl = {"self_signed": False, "expired": False, "key_size": 4096, "issuer": {"organization": "LE"}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl)
    assert r["signals"]["ssl_posture"]["points"] == 0


def test_threat_score_takeover_signals():
    """Takeover scoring: 3+ high=25, 1-2 high=20, 3+ med=15, 1-2 med=8, none=0."""
    whois = {"domain_age": {"domain_age_days": 5000}, "privacy_protected": False}
    ssl = {"self_signed": False, "expired": False, "key_size": 4096, "issuer": {"organization": "LE"}}

    subs = {"takeover_scan": {"high_risk": 4, "medium_risk": 0}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl, subdomains=subs)
    assert r["signals"]["takeover"]["points"] == 25

    subs = {"takeover_scan": {"high_risk": 1, "medium_risk": 0}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl, subdomains=subs)
    assert r["signals"]["takeover"]["points"] == 20

    subs = {"takeover_scan": {"high_risk": 0, "medium_risk": 5}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl, subdomains=subs)
    assert r["signals"]["takeover"]["points"] == 15

    subs = {"takeover_scan": {"high_risk": 0, "medium_risk": 1}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl, subdomains=subs)
    assert r["signals"]["takeover"]["points"] == 8

    subs = {"takeover_scan": {"high_risk": 0, "medium_risk": 0}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl, subdomains=subs)
    assert r["signals"]["takeover"]["points"] == 0


def test_threat_score_email_security_signals():
    """Email security: missing SPF=5, DMARC=4, DKIM=3, DNSSEC=3, all missing=15."""
    whois = {"domain_age": {"domain_age_days": 5000}, "privacy_protected": False}
    ssl = {"self_signed": False, "expired": False, "key_size": 4096, "issuer": {"organization": "LE"}}

    es = {"spf": True, "dmarc": True, "dkim": True, "dnssec": True}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl, email_security=es)
    assert r["signals"]["email_security"]["points"] == 0

    es = {"spf": False, "dmarc": False, "dkim": False, "dnssec": False}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl, email_security=es)
    assert r["signals"]["email_security"]["points"] == 15

    es = {"spf": True, "dmarc": False, "dkim": True, "dnssec": False}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl, email_security=es)
    assert r["signals"]["email_security"]["points"] == 7


def test_threat_score_email_security_unavailable():
    """Missing email_security dict -> max 15 points."""
    whois = {"domain_age": {"domain_age_days": 5000}, "privacy_protected": False}
    ssl = {"self_signed": False, "expired": False, "key_size": 4096, "issuer": {"organization": "LE"}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl, email_security=None)
    assert r["signals"]["email_security"]["points"] == 15


def test_threat_score_signals_sum_to_max():
    """Each signal's max field sums to 100 (keeps the 0-100 scale meaningful)."""
    total_max = sum(threat_score.WEIGHTS.values())
    assert total_max == 100


def test_threat_score_grades_bands():
    """Grade bands: A<20, B 20-39, C 40-59, D 60-79, F 80+."""
    base_ssl = {"self_signed": False, "expired": False, "key_size": 4096, "issuer": {"organization": "LE"}}
    base_es = {"spf": True, "dmarc": True, "dkim": True, "dnssec": True}

    whois = {"domain_age": {"domain_age_days": 5000}, "privacy_protected": False}
    r = threat_score.compute_threat_score(whois=whois, ssl=base_ssl, email_security=base_es)
    assert r["grade"] == "A"

    whois = {"domain_age": {"domain_age_days": 200}, "privacy_protected": True}
    r = threat_score.compute_threat_score(whois=whois, ssl=base_ssl, email_security=base_es)
    assert r["grade"] == "B"
    assert 20 <= r["score"] < 40

    ssl = {"self_signed": False, "expired": False, "key_size": 1024, "issuer": {"organization": "LE"}}
    es_partial = {"spf": False, "dmarc": False, "dkim": True, "dnssec": True}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl, email_security=es_partial)
    assert r["grade"] == "C"
    assert 40 <= r["score"] < 60

    subs = {"takeover_scan": {"high_risk": 3, "medium_risk": 0}}
    r = threat_score.compute_threat_score(whois=whois, ssl=ssl, subdomains=subs, email_security=es_partial)
    assert r["grade"] == "D"
    assert 60 <= r["score"] < 80

    es = {"spf": False, "dmarc": False, "dkim": False, "dnssec": False}
    # SSL unreachable (max 25) + takeover (max 25) + all-missing email sec (15)
    # + young domain (10) + privacy (10) = 85 -> F
    r = threat_score.compute_threat_score(whois=whois, ssl=None, ssl_error="conn refused", subdomains=subs, email_security=es)
    assert r["grade"] == "F"
    assert r["score"] >= 80


def test_threat_score_deterministic():
    """Same inputs always produce the same score."""
    whois = {"domain_age": {"domain_age_days": 60}, "privacy_protected": True}
    ssl = {"self_signed": True, "expired": False, "key_size": 4096, "issuer": {"organization": ""}}
    es = {"spf": False, "dmarc": True, "dkim": True, "dnssec": False}
    r1 = threat_score.compute_threat_score(whois=whois, ssl=ssl, email_security=es)
    r2 = threat_score.compute_threat_score(whois=whois, ssl=ssl, email_security=es)
    assert r1 == r2


def test_threat_score_empty_inputs():
    """All-None inputs -> score reflects unavailable SSL (25) + email sec (15) = 40.

    Missing data is treated as max-risk for those signals, not zero: a domain
    with no reachable SSL and no email-security posture is riskier than one
    with valid ones. Domain age/privacy/takeover with no whois data -> 0.
    Never raises.
    """
    result = threat_score.compute_threat_score()
    assert result["score"] == 40
    assert result["grade"] == "C"
    assert set(result["signals"].keys()) == {
        "domain_age", "whois_privacy", "ssl_posture", "takeover", "email_security",
    }
    assert result["signals"]["ssl_posture"]["points"] == 25
    assert result["signals"]["email_security"]["points"] == 15
    assert result["signals"]["domain_age"]["points"] == 0


def test_threat_score_top_drivers_sorted_by_points():
    """top_drivers lists signal names sorted by points descending."""
    whois = {"domain_age": {"domain_age_days": 5}, "privacy_protected": True}
    ssl = {"self_signed": False, "expired": False, "key_size": 4096, "issuer": {"organization": "LE"}}
    es = {"spf": True, "dmarc": True, "dkim": True, "dnssec": True}
    result = threat_score.compute_threat_score(whois=whois, ssl=ssl, email_security=es)
    assert result["top_drivers"][0] == "domain_age"
    assert result["top_drivers"][1] == "whois_privacy"