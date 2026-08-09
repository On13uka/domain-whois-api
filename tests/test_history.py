"""Tests for app.history: snapshot capture + retrieval."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))

import history


@pytest.fixture
def tmp_history_dir(monkeypatch):
    with tempfile.TemporaryDirectory() as d:
        monkeypatch.setattr(history, "CACHE_DIR", d)
        yield d


def test_capture_and_retrieve_email_security(tmp_history_dir):
    history.capture_snapshot(
        "example.com",
        email_security={"grade": "B+", "score": 85},
        subdomains=None,
        ip_geo=None,
    )
    result = history.get_history("example.com", "email_security")
    assert result["count"] == 1
    assert result["snapshots"][0]["data"]["grade"] == "B+"
    assert result["earliest"] == result["latest"]  # only one snapshot


def test_capture_skips_none_metrics(tmp_history_dir):
    history.capture_snapshot("x.com", email_security=None, subdomains=None, ip_geo=None)
    # Nothing should be written.
    result = history.get_history("x.com", "email_security")
    assert result["count"] == 0


def test_capture_overwrites_same_day(tmp_history_dir):
    history.capture_snapshot("a.com", email_security={"grade": "C"}, subdomains=None, ip_geo=None)
    history.capture_snapshot("a.com", email_security={"grade": "B"}, subdomains=None, ip_geo=None)
    result = history.get_history("a.com", "email_security")
    assert result["count"] == 1  # same day -> overwritten, not duplicated
    assert result["snapshots"][0]["data"]["grade"] == "B"


def test_unsupported_metric_returns_error(tmp_history_dir):
    result = history.get_history("x.com", "nonexistent_metric")
    assert "error" in result


def test_limit_caps_snapshots(tmp_history_dir):
    # Write 5 fake snapshots by monkeypatching the date.
    import history as h
    orig_capture = h.capture_snapshot
    dates = ["2026-01-01", "2026-01-02", "2026-01-03", "2026-01-04", "2026-01-05"]
    for d in dates:
        # Manually write a snapshot file.
        import os, json
        mdir = os.path.join(tmp_history_dir, "example_com".replace(".", "_"), "email_security")
        os.makedirs(mdir, exist_ok=True)
        with open(os.path.join(mdir, f"{d}.json"), "w", encoding="utf-8") as f:
            json.dump({"date": d, "captured_at": d, "data": {"grade": "A"}}, f)
    result = history.get_history("example.com", "email_security", limit=3)
    assert result["count"] == 3
    # Newest first
    assert result["snapshots"][0]["date"] == "2026-01-05"


def test_backfill_from_wayback_subdomains_returns_planned_note(tmp_history_dir):
    result = history.backfill_from_wayback("x.com", "subdomains")
    assert result["ok"] is True
    assert "planned" in result["note"].lower()


def test_backfill_from_wayback_other_metric_not_supported(tmp_history_dir):
    result = history.backfill_from_wayback("x.com", "email_security")
    assert result["ok"] is False


def test_capture_and_retrieve_whois(tmp_history_dir):
    """v2.3: whois metric snapshot capture + retrieval (P3.15)."""
    whois_data = {
        "handle": "ABC123",
        "status": ["active"],
        "registered": "2020-01-01T00:00:00Z",
        "registrar": "Example Registrar",
        "privacy_protected": False,
        "domain_age": {"domain_age_days": 2000, "domain_age_years": 5},
    }
    history.capture_snapshot(
        "example.com",
        email_security=None,
        subdomains=None,
        ip_geo=None,
        whois=whois_data,
    )
    result = history.get_history("example.com", "whois")
    assert result["count"] == 1
    assert result["metric"] == "whois"
    assert result["snapshots"][0]["data"]["handle"] == "ABC123"
    assert result["snapshots"][0]["data"]["privacy_protected"] is False
    assert result["earliest"] == result["latest"]


def test_whois_metric_in_supported_metrics():
    """whois is now in SUPPORTED_METRICS (P3.15)."""
    assert "whois" in history.SUPPORTED_METRICS


def test_capture_skips_whois_when_none(tmp_history_dir):
    """whois=None -> no snapshot written for whois metric."""
    history.capture_snapshot(
        "x.com",
        email_security={"grade": "A"},
        subdomains=None,
        ip_geo=None,
        whois=None,
    )
    result = history.get_history("x.com", "whois")
    assert result["count"] == 0


def test_unsupported_metric_still_rejected(tmp_history_dir):
    """Metrics outside SUPPORTED_METRICS still return error (regression check)."""
    result = history.get_history("x.com", "dns_records")
    assert "error" in result
    assert "whois" in result["error"]  # whois now listed in supported metrics


def test_ssl_cert_in_supported_metrics():
    """ssl_cert is now in SUPPORTED_METRICS (P4.11)."""
    assert "ssl_cert" in history.SUPPORTED_METRICS


def test_capture_and_retrieve_ssl_cert(tmp_history_dir):
    """v2.3: ssl_cert metric snapshot capture + retrieval (P4.11)."""
    ssl_data = {
        "issuer": {"organization": "Let's Encrypt"},
        "valid_from": "2026-01-01T00:00:00Z",
        "valid_to": "2026-04-01T00:00:00Z",
        "serial_number": "ABC123",
        "fingerprint": "sha256:deadbeef",
    }
    history.capture_snapshot(
        "example.com",
        email_security=None,
        subdomains=None,
        ip_geo=None,
        whois=None,
        ssl_cert=ssl_data,
    )
    result = history.get_history("example.com", "ssl_cert")
    assert result["count"] == 1
    assert result["metric"] == "ssl_cert"
    assert result["snapshots"][0]["data"]["serial_number"] == "ABC123"
    assert result["snapshots"][0]["data"]["issuer"]["organization"] == "Let's Encrypt"


def test_capture_skips_ssl_cert_when_none(tmp_history_dir):
    """ssl_cert=None -> no snapshot written for ssl_cert metric."""
    history.capture_snapshot(
        "x.com",
        email_security={"grade": "A"},
        subdomains=None,
        ip_geo=None,
        whois=None,
        ssl_cert=None,
    )
    result = history.get_history("x.com", "ssl_cert")
    assert result["count"] == 0


def test_capture_overwrites_same_day_ssl_cert(tmp_history_dir):
    """Re-capturing ssl_cert same day overwrites, not duplicates."""
    history.capture_snapshot("a.com", email_security=None, subdomains=None, ip_geo=None, ssl_cert={"serial": "v1"})
    history.capture_snapshot("a.com", email_security=None, subdomains=None, ip_geo=None, ssl_cert={"serial": "v2"})
    result = history.get_history("a.com", "ssl_cert")
    assert result["count"] == 1
    assert result["snapshots"][0]["data"]["serial"] == "v2"