"""Pytest tests for Domain WHOIS API: watchers (P5.3).

Tests register/get/delete + check cycle with mocked fetchers.
Run with: pytest -q
"""
from __future__ import annotations

import os
import sys
import tempfile
from unittest.mock import patch

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app import watchers  # noqa: E402


@pytest.fixture
def tmp_watchers_dir(monkeypatch):
    with tempfile.TemporaryDirectory() as d:
        monkeypatch.setattr(watchers, "CACHE_DIR", d)
        monkeypatch.setattr(watchers, "WATCHERS_PATH", os.path.join(d, "watchers.json"))
        yield d


def test_register_returns_watcher_with_id(tmp_watchers_dir):
    w = watchers.register("example.com")
    assert w["watcher_id"].startswith("wt_")
    assert w["domain"] == "example.com"
    assert w["last_check"] is None


def test_register_normalizes_domain(tmp_watchers_dir):
    w = watchers.register("  EXAMPLE.COM  ")
    assert w["domain"] == "example.com"


def test_register_with_webhook(tmp_watchers_dir):
    w = watchers.register("x.com", "https://hook.url", "secret")
    assert w["webhook_url"] == "https://hook.url"


def test_get_returns_registered(tmp_watchers_dir):
    w = watchers.register("x.com")
    assert watchers.get(w["watcher_id"]) is not None


def test_get_returns_none_for_unknown(tmp_watchers_dir):
    assert watchers.get("wt_nonexistent") is None


def test_delete_removes_watcher(tmp_watchers_dir):
    w = watchers.register("x.com")
    assert watchers.delete(w["watcher_id"]) is True
    assert watchers.get(w["watcher_id"]) is None


def test_delete_returns_false_for_unknown(tmp_watchers_dir):
    assert watchers.delete("wt_nonexistent") is False


def test_list_all_returns_all(tmp_watchers_dir):
    watchers.register("a.com")
    watchers.register("b.com")
    assert len(watchers.list_all()) == 2


# ---------------------------------------------------------------------------
# _days_until
# ---------------------------------------------------------------------------

def test_days_until_future_date():
    from datetime import datetime, timezone, timedelta
    future = (datetime.now(timezone.utc) + timedelta(days=50)).isoformat()
    days = watchers._days_until(future)
    assert days is not None
    assert 49 <= days <= 50


def test_days_until_past_date():
    from datetime import datetime, timezone, timedelta
    past = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
    days = watchers._days_until(past)
    assert days is not None
    assert -11 <= days <= -9


def test_days_until_none():
    assert watchers._days_until(None) is None


def test_days_until_invalid():
    assert watchers._days_until("not a date") is None


# ---------------------------------------------------------------------------
# run_check_cycle
# ---------------------------------------------------------------------------

def test_run_check_cycle_no_warning_when_far_from_expiry(tmp_watchers_dir):
    from datetime import datetime, timezone, timedelta
    watchers.register("x.com")
    future = (datetime.now(timezone.utc) + timedelta(days=365)).isoformat()
    whois_fn = lambda d: {"expires": future}
    ssl_fn = lambda d: {"valid_to": future}
    result = watchers.run_check_cycle(whois_fn, ssl_fn)
    assert result["checked"] == 1
    assert result["warnings"] == 0


def test_run_check_cycle_warns_on_domain_expiry(tmp_watchers_dir):
    from datetime import datetime, timezone, timedelta
    watchers.register("x.com", "https://hook.url")
    soon = (datetime.now(timezone.utc) + timedelta(days=10)).isoformat()
    whois_fn = lambda d: {"expires": soon}
    ssl_fn = lambda d: {}
    with patch("app.watchers._deliver_webhook", return_value={"delivered": True, "status": 200}):
        result = watchers.run_check_cycle(whois_fn, ssl_fn)
    assert result["warnings"] == 1
    assert result["webhooks_delivered"] == 1


def test_run_check_cycle_warns_on_ssl_expiry(tmp_watchers_dir):
    from datetime import datetime, timezone, timedelta
    watchers.register("x.com", "https://hook.url")
    soon = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
    whois_fn = lambda d: {}
    ssl_fn = lambda d: {"valid_to": soon}
    with patch("app.watchers._deliver_webhook", return_value={"delivered": True, "status": 200}):
        result = watchers.run_check_cycle(whois_fn, ssl_fn)
    assert result["warnings"] == 1


def test_run_check_cycle_warns_on_both(tmp_watchers_dir):
    from datetime import datetime, timezone, timedelta
    watchers.register("x.com", "https://hook.url")
    soon = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
    whois_fn = lambda d: {"expires": soon}
    ssl_fn = lambda d: {"valid_to": soon}
    with patch("app.watchers._deliver_webhook", return_value={"delivered": True, "status": 200}):
        result = watchers.run_check_cycle(whois_fn, ssl_fn)
    assert result["warnings"] == 2  # both domain + SSL


def test_run_check_cycle_no_webhook_when_not_configured(tmp_watchers_dir):
    from datetime import datetime, timezone, timedelta
    watchers.register("x.com")  # no webhook
    soon = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
    whois_fn = lambda d: {"expires": soon}
    ssl_fn = lambda d: {}
    with patch("app.watchers._deliver_webhook") as mock_wh:
        result = watchers.run_check_cycle(whois_fn, ssl_fn)
    assert result["warnings"] == 1
    assert result["webhooks_delivered"] == 0
    assert not mock_wh.called


def test_run_check_cycle_empty_watchers(tmp_watchers_dir):
    result = watchers.run_check_cycle(lambda d: {}, lambda d: {})
    assert result["checked"] == 0


def test_run_check_cycle_handles_fetch_errors(tmp_watchers_dir):
    watchers.register("x.com")
    whois_fn = lambda d: (_ for _ in ()).throw(Exception("WHOIS down"))
    ssl_fn = lambda d: (_ for _ in ()).throw(Exception("SSL down"))
    result = watchers.run_check_cycle(whois_fn, ssl_fn)
    assert result["checked"] == 1
    assert result["warnings"] == 0  # no data -> no warnings


def test_run_check_cycle_history_bounded(tmp_watchers_dir):
    watchers.register("x.com")
    whois_fn = lambda d: {}
    ssl_fn = lambda d: {}
    for _ in range(55):
        watchers.run_check_cycle(whois_fn, ssl_fn)
    w = watchers.list_all()[0]
    assert len(w["history"]) <= 50