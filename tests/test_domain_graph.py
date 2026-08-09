"""Pytest tests for Domain WHOIS API v2.3.0: domain graph (P3.16).

Pure-function tests + mocked crt.sh. Run with: pytest -q
"""
from __future__ import annotations

import os
import sys
from unittest.mock import patch

import httpx
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app import domain_graph  # noqa: E402


class FakeResponse:
    def __init__(self, status_code: int = 200, json_data=None):
        self.status_code = status_code
        self._json = json_data

    def json(self):
        if self._json is None:
            raise ValueError("no json")
        return self._json


# ---------------------------------------------------------------------------
# _registrant_org
# ---------------------------------------------------------------------------

def test_registrant_org_extracted_when_public():
    whois = {"registrant": {"organization": "Google LLC", "privacy_protected": False}}
    assert domain_graph._registrant_org(whois) == "Google LLC"


def test_registrant_org_uses_name_when_no_org():
    whois = {"registrant": {"name": "John Doe", "privacy_protected": False}}
    assert domain_graph._registrant_org(whois) == "John Doe"


def test_registrant_org_none_when_privacy_protected():
    whois = {"privacy_protected": True, "registrant": {"organization": "Google LLC"}}
    assert domain_graph._registrant_org(whois) is None


def test_registrant_org_none_when_redacted():
    whois = {"registrant": {"organization": "Redacted for privacy", "privacy_protected": False}}
    assert domain_graph._registrant_org(whois) is None


def test_registrant_org_none_when_missing():
    whois = {"privacy_protected": False}
    assert domain_graph._registrant_org(whois) is None


def test_registrant_org_none_when_whois_none():
    assert domain_graph._registrant_org(None) is None


# ---------------------------------------------------------------------------
# _base_domain
# ---------------------------------------------------------------------------

def test_base_domain_simple():
    assert domain_graph._base_domain("example.com") == "example.com"


def test_base_domain_strips_subdomain():
    assert domain_graph._base_domain("api.sub.example.com") == "example.com"


def test_base_domain_handles_www():
    assert domain_graph._base_domain("www.example.com") == "example.com"


def test_base_domain_handles_multi_part_tld():
    assert domain_graph._base_domain("www.example.co.uk") == "example.co.uk"


def test_base_domain_empty():
    assert domain_graph._base_domain("") == ""


# ---------------------------------------------------------------------------
# _domains_from_crt_entries
# ---------------------------------------------------------------------------

def test_domains_from_crt_entries_extracts_base_domains():
    entries = [
        {"name_value": "www.google.com\ngoogle.com"},
        {"name_value": "api.google.com"},
        {"name_value": "*.google.com"},  # wildcard - skipped
        {"name_value": "admin@microsoft.com"},  # email - skipped, microsoft.com NOT extracted
        {"name_value": "youtube.com"},
    ]
    result = domain_graph._domains_from_crt_entries(entries)
    assert "google.com" in result
    assert "youtube.com" in result
    # microsoft.com is skipped because the only entry is an email address
    assert "microsoft.com" not in result


def test_domains_from_crt_entries_dedupes():
    entries = [
        {"name_value": "a.com\nwww.a.com\napi.a.com"},
        {"name_value": "a.com"},
    ]
    result = domain_graph._domains_from_crt_entries(entries)
    assert result == {"a.com"}


def test_domains_from_crt_entries_empty():
    assert domain_graph._domains_from_crt_entries([]) == set()


# ---------------------------------------------------------------------------
# build_domain_graph
# ---------------------------------------------------------------------------

def test_build_graph_returns_empty_when_privacy_protected():
    whois = {"privacy_protected": True, "registrant": {"organization": "X"}}
    result = domain_graph.build_domain_graph("example.com", whois)
    assert result["count"] == 0
    assert result["related_domains"] == []
    assert result["privacy_protected"] is True
    assert "privacy" in result["note"].lower()


def test_build_graph_returns_empty_when_no_org():
    result = domain_graph.build_domain_graph("example.com", None)
    assert result["count"] == 0
    assert result["registrant_org"] is None


def test_build_graph_excludes_queried_domain():
    """The queried domain should not appear in its own related_domains list."""
    whois = {"privacy_protected": False, "registrant": {"organization": "Google LLC"}}
    crt_entries = [
        {"name_value": "google.com\nwww.google.com"},
        {"name_value": "youtube.com\nvideo.youtube.com"},
    ]
    fake = FakeResponse(200, crt_entries)
    with patch("app.domain_graph.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.get.return_value = fake
        result = domain_graph.build_domain_graph("google.com", whois)
    assert result["count"] > 0
    assert "google.com" not in result["related_domains"]
    assert "youtube.com" in result["related_domains"]


def test_build_graph_capped_at_max():
    """Related domains list is capped at MAX_RELATED_DOMAINS."""
    whois = {"privacy_protected": False, "registrant": {"organization": "BigCorp"}}
    # Generate 60 distinct domains.
    crt_entries = [{"name_value": f"site{i}.example{i}.com"} for i in range(60)]
    fake = FakeResponse(200, crt_entries)
    with patch("app.domain_graph.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.get.return_value = fake
        result = domain_graph.build_domain_graph("bigcorp.com", whois)
    assert len(result["related_domains"]) <= domain_graph.MAX_RELATED_DOMAINS
    assert result["count"] == len(result["related_domains"])


def test_build_graph_returns_empty_on_http_error():
    whois = {"privacy_protected": False, "registrant": {"organization": "X Corp"}}
    fake = FakeResponse(500, None)
    with patch("app.domain_graph.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.get.return_value = fake
        result = domain_graph.build_domain_graph("x.com", whois)
    assert result["count"] == 0
    assert result["related_domains"] == []


def test_build_graph_returns_empty_on_request_exception():
    whois = {"privacy_protected": False, "registrant": {"organization": "X Corp"}}
    with patch("app.domain_graph.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.get.side_effect = httpx.RequestError("network down")
        result = domain_graph.build_domain_graph("x.com", whois)
    assert result["count"] == 0
    assert result["related_domains"] == []


def test_build_graph_includes_registrant_org_in_response():
    whois = {"privacy_protected": False, "registrant": {"organization": "Google LLC"}}
    fake = FakeResponse(200, [])
    with patch("app.domain_graph.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.get.return_value = fake
        result = domain_graph.build_domain_graph("google.com", whois)
    assert result["registrant_org"] == "Google LLC"
    assert result["domain"] == "google.com"
    assert result["method"] == "crt.sh (cert organization match)"


def test_build_graph_query_uses_org_name():
    """crt.sh query should contain the registrant org name."""
    whois = {"privacy_protected": False, "registrant": {"organization": "Google LLC"}}
    fake = FakeResponse(200, [])
    with patch("app.domain_graph.httpx.Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value.__enter__.return_value
        mock_client.get.return_value = fake
        domain_graph.build_domain_graph("google.com", whois)
    called_url = mock_client.get.call_args[0][0]
    assert "Google+LLC" in called_url or "Google%20LLC" in called_url