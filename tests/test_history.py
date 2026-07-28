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