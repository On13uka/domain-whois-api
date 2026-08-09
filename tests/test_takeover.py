"""Pytest tests for Domain WHOIS API: takeover_check (P3.17 verification).

Verifies real-time CNAME resolution + fingerprint matching logic with mocked
DoH. Run with: pytest -q
"""
from __future__ import annotations

import os
import sys
from unittest.mock import patch

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app import takeover_check  # noqa: E402


# ---------------------------------------------------------------------------
# _match_fingerprint
# ---------------------------------------------------------------------------

def test_match_fingerprint_high_risk_match():
    """CNAME matching a vulnerable fingerprint service -> match returned."""
    fp = takeover_check.BUILTIN_FINGERPRINTS[0]  # Heroku
    result = takeover_check._match_fingerprint("shop.example.herokuapp.com", [fp])
    assert result is not None
    assert result["service"] == "Heroku"


def test_match_fingerprint_exact_match():
    """Exact CNAME == fingerprint cname -> match."""
    fp = {"service": "Test", "cname": "example.com", "fingerprint": "x", "status": "Vulnerable"}
    assert takeover_check._match_fingerprint("example.com", [fp]) is not None


def test_match_fingerprint_suffix_match():
    """CNAME ending in .{fingerprint cname} -> match."""
    fp = {"service": "Test", "cname": "herokuapp.com", "fingerprint": "x", "status": "Vulnerable"}
    assert takeover_check._match_fingerprint("shop.herokuapp.com", [fp]) is not None


def test_match_fingerprint_no_match_for_unknown_service():
    """CNAME to a service not in fingerprint DB -> None."""
    fps = takeover_check.BUILTIN_FINGERPRINTS
    assert takeover_check._match_fingerprint("something.unknownservice.io", fps) is None


def test_match_fingerprint_skips_non_vulnerable():
    """Fingerprints with status != Vulnerable are skipped."""
    fps = [{"service": "Safe", "cname": "herokuapp.com", "fingerprint": "x", "status": "Not vulnerable"}]
    assert takeover_check._match_fingerprint("shop.herokuapp.com", fps) is None


def test_match_fingerprint_empty_cname():
    assert takeover_check._match_fingerprint("", takeover_check.BUILTIN_FINGERPRINTS) is None


# ---------------------------------------------------------------------------
# _resolve_cname (mocked DoH)
# ---------------------------------------------------------------------------

def test_resolve_cname_returns_target_when_present():
    """DoH returns CNAME list -> first element returned."""
    with patch("app.takeover_check.fetch_dns_records", return_value={"CNAME": ["target.example.com"]}):
        assert takeover_check._resolve_cname("sub.example.com") == "target.example.com"


def test_resolve_cname_returns_none_when_no_cname():
    """DoH returns dict without CNAME -> None."""
    with patch("app.takeover_check.fetch_dns_records", return_value={"A": ["1.2.3.4"]}):
        assert takeover_check._resolve_cname("sub.example.com") is None


def test_resolve_cname_returns_none_on_error():
    """DoH raises -> None, never propagates."""
    with patch("app.takeover_check.fetch_dns_records", side_effect=Exception("DoH down")):
        assert takeover_check._resolve_cname("sub.example.com") is None


def test_resolve_cname_returns_none_when_error_key_present():
    """DoH returns {"error": ...} -> None."""
    with patch("app.takeover_check.fetch_dns_records", return_value={"error": "nxdomain"}):
        assert takeover_check._resolve_cname("sub.example.com") is None


# ---------------------------------------------------------------------------
# _score_one (real-time resolution + scoring)
# ---------------------------------------------------------------------------

def test_score_one_high_risk_when_fingerprint_match():
    """CNAME matching Heroku fingerprint -> HIGH risk, real-time resolution verified."""
    with patch("app.takeover_check._resolve_cname", return_value="shop.example.herokuapp.com"):
        result = takeover_check._score_one("shop.example.com", "example.com", takeover_check.BUILTIN_FINGERPRINTS)
    assert result["takeover_risk"] == "HIGH"
    assert "Heroku" in result["fingerprint_match"]
    assert result["cname"] == "shop.example.herokuapp.com"


def test_score_one_low_risk_when_no_cname():
    """No CNAME record -> LOW risk."""
    with patch("app.takeover_check._resolve_cname", return_value=None):
        result = takeover_check._score_one("sub.example.com", "example.com", takeover_check.BUILTIN_FINGERPRINTS)
    assert result["takeover_risk"] == "LOW"
    assert result["cname"] is None


def test_score_one_low_risk_when_cname_to_same_apex():
    """CNAME points to same apex domain -> LOW risk (self-referential)."""
    with patch("app.takeover_check._resolve_cname", return_value="cdn.example.com"):
        result = takeover_check._score_one("www.example.com", "example.com", takeover_check.BUILTIN_FINGERPRINTS)
    assert result["takeover_risk"] == "LOW"


def test_score_one_medium_risk_when_external_cname_no_match():
    """CNAME to external service not in fingerprint DB -> MEDIUM risk."""
    with patch("app.takeover_check._resolve_cname", return_value="something.unknowncdn.io"):
        result = takeover_check._score_one("sub.example.com", "example.com", takeover_check.BUILTIN_FINGERPRINTS)
    assert result["takeover_risk"] == "MEDIUM"
    assert result["fingerprint_match"] is None


# ---------------------------------------------------------------------------
# scan_takeover (aggregate)
# ---------------------------------------------------------------------------

def test_scan_takeover_aggregates_counts():
    """scan_takeover returns correct high/medium/low/unknown counts."""
    subdomains = ["a.example.com", "b.example.com", "c.example.com", "d.example.com"]
    cname_map = {
        "a.example.com": "shop.herokuapp.com",      # HIGH
        "b.example.com": "cdn.example.com",         # LOW (same apex)
        "c.example.com": "unknown.cdn.io",          # MEDIUM
        "d.example.com": None,                      # LOW (no cname)
    }

    def fake_resolve(sd, *args, **kwargs):
        return cname_map.get(sd)

    with patch("app.takeover_check._resolve_cname", side_effect=fake_resolve), \
         patch("app.takeover_check._ensure_fingerprints", return_value=takeover_check.BUILTIN_FINGERPRINTS):
        result = takeover_check.scan_takeover(subdomains, "example.com")
    assert result["scanned"] == 4
    assert result["high_risk"] == 1
    assert result["medium_risk"] == 1
    assert result["low_risk"] == 2
    assert result["unknown_risk"] == 0
    assert len(result["findings"]) == 4
    assert "scanned_at" in result


def test_scan_takeover_caps_at_max():
    """More than TAKEOVER_MAX_SUBDOMAINS -> capped + note."""
    subdomains = [f"sub{i}.example.com" for i in range(takeover_check.TAKEOVER_MAX_SUBDOMAINS + 10)]
    with patch("app.takeover_check._resolve_cname", return_value=None), \
         patch("app.takeover_check._ensure_fingerprints", return_value=takeover_check.BUILTIN_FINGERPRINTS):
        result = takeover_check.scan_takeover(subdomains, "example.com")
    assert result["scanned"] == takeover_check.TAKEOVER_MAX_SUBDOMAINS
    assert "note" in result
    assert "capped" in result["note"]


def test_scan_takeover_handles_score_exception():
    """If _score_one raises, the finding is marked UNKNOWN and scan continues."""
    subdomains = ["good.example.com", "bad.example.com"]

    def fake_resolve(sd, *args, **kwargs):
        if sd == "bad.example.com":
            raise Exception("DNS timeout")
        return None

    with patch("app.takeover_check._resolve_cname", side_effect=fake_resolve), \
         patch("app.takeover_check._ensure_fingerprints", return_value=takeover_check.BUILTIN_FINGERPRINTS):
        result = takeover_check.scan_takeover(subdomains, "example.com")
    assert result["scanned"] == 2
    assert result["unknown_risk"] == 1
    bad_finding = next(f for f in result["findings"] if f["subdomain"] == "bad.example.com")
    assert bad_finding["takeover_risk"] == "UNKNOWN"
    assert "scan error" in bad_finding["evidence"]


def test_scan_takeover_empty_input():
    """Empty subdomain list -> all-zero counts."""
    with patch("app.takeover_check._ensure_fingerprints", return_value=takeover_check.BUILTIN_FINGERPRINTS):
        result = takeover_check.scan_takeover([], "example.com")
    assert result["scanned"] == 0
    assert result["high_risk"] == 0
    assert result["findings"] == []


# ---------------------------------------------------------------------------
# BUILTIN_FINGERPRINTS sanity
# ---------------------------------------------------------------------------

def test_builtin_fingerprints_all_vulnerable_status():
    """All bundled fingerprints must be marked Vulnerable (curated subset)."""
    for fp in takeover_check.BUILTIN_FINGERPRINTS:
        assert fp["status"] == "Vulnerable", f"{fp.get('service')} not Vulnerable"


def test_builtin_fingerprints_have_required_fields():
    """Each fingerprint has service, cname, fingerprint, status, evidence."""
    for fp in takeover_check.BUILTIN_FINGERPRINTS:
        assert "service" in fp
        assert "cname" in fp
        assert "fingerprint" in fp
        assert "status" in fp
        assert "evidence" in fp