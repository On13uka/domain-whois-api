"""Pytest tests for Domain WHOIS API v2.

All external calls are mocked - no network access required.
Covers:
1. Known domain with A/MX + valid SSL (example.com)
2. Domain with no SSL (connection refused)
3. Batch endpoint with 3 domains (mocked per-domain fetch)
4. DNS lookup for a CNAME record
5. Batch endpoint rejects >50 domains (hard cap)
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from app.main import app, BATCH_MAX_DOMAINS
from app import main as main_module


@pytest.fixture
def client():
    return TestClient(app)


# --------------------------------------------------------------------------- #
# Sample RDAP / DoH / SSL fixtures
# --------------------------------------------------------------------------- #
RDAP_EXAMPLE_COM = {
    "ldhName": "EXAMPLE.COM",
    "handle": "2336799_DOMAIN_COM-VRSN",
    "status": ["client transfer prohibited", "server delete prohibited"],
    "events": [
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2024-09-10T09:45:04Z"},
    ],
    "entities": [
        {
            "roles": ["registrar"],
            "handle": "292",
            "vcardArray": ["vcard", [["fn", {}, "text", "MarkMonitor Inc."]]],
        }
    ],
    "nameservers": [
        {"ldhName": "A.IANA-SERVERS.NET"},
        {"ldhName": "B.IANA-SERVERS.NET"},
    ],
    "rdapConformance": ["rdap_level_0"],
}


RDAP_GOOGLE_COM = {
    "ldhName": "GOOGLE.COM",
    "handle": "2138514_DOMAIN_COM-VRSN",
    "status": ["client transfer prohibited"],
    "events": [
        {"eventAction": "registration", "eventDate": "1997-09-15T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2028-09-14T04:00:00Z"},
    ],
    "entities": [
        {
            "roles": ["registrar"],
            "handle": "292",
            "vcardArray": ["vcard", [["fn", {}, "text", "MarkMonitor Inc."]]],
        }
    ],
    "nameservers": [{"ldhName": "NS1.GOOGLE.COM"}],
    "rdapConformance": ["rdap_level_0"],
}


RDAP_CLOUDFLARE_COM = {
    "ldhName": "CLOUDFLARE.COM",
    "handle": "12345_DOMAIN_COM-VRSN",
    "status": ["client transfer prohibited"],
    "events": [
        {"eventAction": "registration", "eventDate": "2010-02-17T00:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-02-17T00:00:00Z"},
    ],
    "entities": [
        {
            "roles": ["registrar"],
            "handle": "299",
            "vcardArray": ["vcard", [["fn", {}, "text", "Cloudflare, Inc."]]],
        }
    ],
    "nameservers": [{"ldhName": "NS1.CLOUDFLARE.COM"}],
    "rdapConformance": ["rdap_level_0"],
}


def doh_answer(type_num: int, name: str, data: str) -> dict:
    return {"name": f"{name}.", "type": type_num, "TTL": 300, "data": data}


def doh_response(*answers) -> dict:
    return {"Status": 0, "Answer": list(answers)}


# Valid (non-expired) cert fixture.
_NOW = datetime.now(timezone.utc)
_VALID_TO = _NOW + timedelta(days=45)
_VALID_FROM = _NOW - timedelta(days=90)
_VALID_CERT = {
    "issuer": ((("organizationName", "Let's Encrypt"),),),
    "subject": ((("commonName", "example.com"),),),
    "notBefore": _VALID_FROM.strftime("%Y%m%d%H%M%SZ"),
    "notAfter": _VALID_TO.strftime("%Y%m%d%H%M%SZ"),
}


class FakeSocket:
    """Minimal socket stand-in for SSL tests."""

    def __init__(self, cert=None, fail=None):
        self._cert = cert
        self._fail = fail

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def wrap_socket(self, server_hostname=None):
        if self._fail:
            raise self._fail
        peer = MagicMock()
        peer.getpeercert.return_value = self._cert
        peer.cipher.return_value = ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)
        return peer


# --------------------------------------------------------------------------- #
# Patch helpers - patch at the function boundary, not the HTTP client.
# --------------------------------------------------------------------------- #
def make_dns_map_fetcher(dns_map):
    """Return a replacement for dns_lookup.fetch_dns_records that reads from dns_map."""
    def _fetch(domain):
        dom = domain.lower()
        entries = dns_map.get(dom, {})
        out = {}
        # type numbers -> names
        type_names = {1: "A", 28: "AAAA", 15: "MX", 2: "NS", 16: "TXT", 5: "CNAME"}
        for type_num, answers in entries.items():
            name = type_names[type_num]
            if name == "MX":
                out[name] = []
                for a in answers:
                    parts = a["data"].strip().split(None, 1)
                    if len(parts) == 2:
                        try:
                            pri = int(parts[0])
                        except ValueError:
                            pri = None
                        ex = parts[1].rstrip(".")
                        out[name].append({"priority": pri, "exchange": ex})
                    else:
                        out[name].append({"priority": None, "exchange": parts[0].rstrip(".")})
            elif name == "TXT":
                out[name] = []
                for a in answers:
                    v = a["data"]
                    if v.startswith('"') and v.endswith('"'):
                        v = v[1:-1]
                    if v:
                        out[name].append(v)
            else:
                out[name] = [a["data"].rstrip(".") for a in answers if a["data"]]
        # Fill missing types with defaults. CNAME is None when absent (per spec),
        # a list of strings when present (consistent with other record types).
        for name in ["A", "AAAA", "MX", "NS", "TXT"]:
            out.setdefault(name, [])
        if "CNAME" not in out:
            out["CNAME"] = None
        elif out["CNAME"] == []:
            out["CNAME"] = None
        return out
    return _fetch


def make_ssl_fetcher(ssl_map, ssl_errors=None):
    """Return a replacement for ssl_lookup.fetch_ssl_info.

    Mirrors the real fetch_ssl_info contract: returns a dict with an "error"
    key on failure (does NOT raise), so _fetch_ssl_blocking can surface it.
    """
    ssl_errors = ssl_errors or {}
    def _fetch(domain):
        dom = domain.lower()
        if dom in ssl_errors:
            # Real fetch_ssl_info catches ConnectionRefusedError and returns
            # {"error": "connection_refused"} - mirror that here.
            err = ssl_errors[dom]
            if isinstance(err, ConnectionRefusedError):
                return {"error": "connection_refused"}
            if isinstance(err, TimeoutError):
                return {"error": "connection_timeout"}
            return {"error": f"os_error: {err}"}
        cert = ssl_map.get(dom)
        if cert is None:
            return {"error": "connection_refused"}
        from app.ssl_lookup import _parse_asn1_time, _is_expired, _iso_to_days, _format_issuer_subject
        vf = _parse_asn1_time(cert.get("notBefore"))
        vt = _parse_asn1_time(cert.get("notAfter"))
        return {
            "issuer": _format_issuer_subject(cert.get("issuer") or []),
            "subject": _format_issuer_subject(cert.get("subject") or []),
            "valid_from": vf,
            "valid_to": vt,
            "is_expired": _is_expired(vt),
            "days_until_expiry": _iso_to_days(vt),
            "signature_algorithm": None,
        }
    return _fetch


# --------------------------------------------------------------------------- #
# Tests
# --------------------------------------------------------------------------- #
def test_known_domain_with_dns_and_ssl(client):
    """Test 1: example.com has A/MX records and a valid SSL cert."""
    rdap_map = {"example.com": RDAP_EXAMPLE_COM}
    dns_map = {
        "example.com": {
            1: [doh_answer(1, "example.com", "93.184.216.34")],        # A
            28: [doh_answer(28, "example.com", "2606:2800:220:1::1")], # AAAA
            15: [doh_answer(15, "example.com", "10 mail.example.com.")],  # MX
            2: [doh_answer(2, "example.com", "a.iana-servers.net.")],   # NS
            16: [doh_answer(16, "example.com", '"v=spf1 -all"')],      # TXT
            5: [],                                                       # CNAME none
        }
    }
    ssl_map = {"example.com": _VALID_CERT}

    async def fake_rdap(domain):
        return rdap_map[domain.lower()]

    with patch("app.main._fetch_rdap", side_effect=fake_rdap), \
         patch("app.main.fetch_dns_records", side_effect=make_dns_map_fetcher(dns_map)), \
         patch("app.main.fetch_ssl_info", side_effect=make_ssl_fetcher(ssl_map)):
        r = client.get("/whois", params={"domain": "example.com", "dns": "true", "ssl": "true"})
        assert r.status_code == 200, r.text
        body = r.json()
        # New additive shape.
        assert body["domain"] == "example.com"
        assert "whois" in body
        assert body["whois"]["registrar"]["name"] == "MarkMonitor Inc."
        assert "dns" in body and body["dns"] is not None
        assert "93.184.216.34" in body["dns"]["A"]
        assert body["dns"]["MX"] == [{"priority": 10, "exchange": "mail.example.com"}]
        assert body["dns"]["CNAME"] is None  # no CNAME for example.com
        assert "v=spf1 -all" in body["dns"]["TXT"]
        assert "ssl" in body and body["ssl"] is not None
        assert body["ssl"]["issuer"] == "Let's Encrypt"
        assert body["ssl"]["subject"] == "example.com"
        assert body["ssl"]["is_expired"] is False
        assert body["ssl"]["days_until_expiry"] >= 44
        assert "fetched_at" in body


def test_domain_with_no_ssl(client):
    """Test 2: domain with no HTTPS (connection refused) -> ssl: null + error note."""
    rdap_map = {"nohttps.example": RDAP_EXAMPLE_COM}
    dns_map = {"nohttps.example": {1: [doh_answer(1, "nohttps.example", "10.0.0.1")]}}

    async def fake_rdap(domain):
        return rdap_map[domain.lower()]

    with patch("app.main._fetch_rdap", side_effect=fake_rdap), \
         patch("app.main.fetch_dns_records", side_effect=make_dns_map_fetcher(dns_map)), \
         patch("app.main.fetch_ssl_info", side_effect=make_ssl_fetcher({}, ssl_errors={"nohttps.example": ConnectionRefusedError("refused")})):
        r = client.get("/whois", params={"domain": "nohttps.example", "ssl": "true", "dns": "false"})
        assert r.status_code == 200, r.text
        body = r.json()
        # Domain comes from RDAP ldhName (fixture has EXAMPLE.COM -> example.com).
        assert body["domain"] == "example.com"
        assert body["ssl"] is None
        assert body.get("ssl_error") == "connection_refused"
        # whois still present.
        assert body["whois"]["registrar"]["name"] == "MarkMonitor Inc."


def test_batch_endpoint_three_domains(client):
    """Test 3: POST /batch with 3 domains returns results in order."""
    rdap_map = {
        "example.com": RDAP_EXAMPLE_COM,
        "google.com": RDAP_GOOGLE_COM,
        "cloudflare.com": RDAP_CLOUDFLARE_COM,
    }
    dns_map = {
        "example.com": {1: [doh_answer(1, "example.com", "93.184.216.34")]},
        "google.com": {1: [doh_answer(1, "google.com", "142.250.190.46")]},
        "cloudflare.com": {1: [doh_answer(1, "cloudflare.com", "104.16.132.229")]},
    }
    ssl_map = {d: _VALID_CERT for d in rdap_map}

    # Batch uses _lookup_one which calls the sync httpx.Client. Patch the helper
    # functions that _lookup_one delegates to.
    dns_fetcher = make_dns_map_fetcher(dns_map)
    ssl_fetcher = make_ssl_fetcher(ssl_map)

    def fake_sync_rdap_get(url, headers=None, **kw):
        # Mimic the sync httpx.Client().get() return for the batch path.
        dom = url.rsplit("/", 1)[-1].lower()
        rdap = rdap_map.get(dom)
        resp = MagicMock()
        if rdap is None:
            resp.status_code = 404
            resp.json.return_value = {}
        else:
            resp.status_code = 200
            resp.json.return_value = rdap
        return resp

    with patch("app.main.httpx.Client") as client_cls, \
         patch("app.main.fetch_dns_records", side_effect=dns_fetcher), \
         patch("app.main.fetch_ssl_info", side_effect=ssl_fetcher):
        inst = MagicMock()
        inst.get = MagicMock(side_effect=fake_sync_rdap_get)
        inst.__enter__.return_value = inst
        inst.__exit__.return_value = False
        client_cls.return_value = inst

        r = client.post("/batch", json={"domains": ["example.com", "google.com", "cloudflare.com"]})
        assert r.status_code == 200, r.text
        body = r.json()
        assert "results" in body
        assert len(body["results"]) == 3
        # Order preserved.
        assert body["results"][0]["domain"] == "example.com"
        assert body["results"][1]["domain"] == "google.com"
        assert body["results"][2]["domain"] == "cloudflare.com"
        # Each has whois + dns + ssl.
        for res in body["results"]:
            assert "whois" in res
            assert "dns" in res
            assert "ssl" in res
            assert res["ssl"]["issuer"] == "Let's Encrypt"
        # Spot-check one registrar.
        assert body["results"][2]["whois"]["registrar"]["name"] == "Cloudflare, Inc."


def test_dns_lookup_with_cname(client):
    """Test 4: DNS lookup for a domain with a CNAME record."""
    rdap_map = {"www.example.com": RDAP_EXAMPLE_COM}
    dns_map = {
        "www.example.com": {
            1: [],  # no A directly
            5: [doh_answer(5, "www.example.com", "example.com.")],  # CNAME -> example.com
        }
    }
    ssl_map = {"www.example.com": _VALID_CERT}

    async def fake_rdap(domain):
        return rdap_map[domain.lower()]

    with patch("app.main._fetch_rdap", side_effect=fake_rdap), \
         patch("app.main.fetch_dns_records", side_effect=make_dns_map_fetcher(dns_map)), \
         patch("app.main.fetch_ssl_info", side_effect=make_ssl_fetcher(ssl_map)):
        r = client.get("/whois", params={"domain": "www.example.com", "dns": "true", "ssl": "false"})
        assert r.status_code == 200, r.text
        body = r.json()
        # CNAME is a list of strings when present (None when absent).
        assert body["dns"]["CNAME"] == ["example.com"]
        assert body["dns"]["A"] == []
        # ssl=false -> no ssl key in response (additive only when requested).
        assert "ssl" not in body


def test_batch_rejects_too_many_domains(client):
    """Test 5: POST /batch with > BATCH_MAX_DOMAINS returns 422."""
    domains = [f"d{i}.example.com" for i in range(BATCH_MAX_DOMAINS + 1)]
    r = client.post("/batch", json={"domains": domains})
    assert r.status_code == 422
    body = r.json()
    assert body["error"]["code"] == "too_many_domains"
    assert "50" in body["error"]["message"]


def test_health(client):
    """Sanity: health endpoint reports version 2.1.0."""
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert r.json()["version"] == "2.1.0"


# --------------------------------------------------------------------------- #
# v2.1.0 - subdomain discovery + takeover risk + domain age + first seen online
# --------------------------------------------------------------------------- #
# crt.sh fixture: two records, the second with newline-separated SANs.
CRT_SH_FIXTURE = [
    {
        "issuer_ca_id": 1,
        "issuer_name": "Let's Encrypt",
        "common_name": "www.example.com",
        "name_value": "www.example.com",
        "id": 100,
        "entry_timestamp": "2026-01-01T00:00:00Z",
        "not_before": "2026-01-01T00:00:00",
        "not_after": "2026-04-01T00:00:00",
        "serial_number": "ABC",
    },
    {
        "issuer_ca_id": 1,
        "issuer_name": "Let's Encrypt",
        "common_name": "api.example.com",
        "name_value": "api.example.com\nstaging.example.com\n*.example.com",
        "id": 101,
        "entry_timestamp": "2026-02-01T00:00:00Z",
        "not_before": "2026-02-01T00:00:00",
        "not_after": "2026-05-01T00:00:00",
        "serial_number": "DEF",
    },
]

# Wayback CDX fixture: header row + one earliest capture.
WAYBACK_CDX_FIXTURE = [
    ["timestamp", "original"],
    ["19950815000000", "example.com"],
]


def _crt_sh_response(payload, status_code=200):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = payload
    return resp


def _patch_crt_sh(monkeypatch, payload=None, status_code=200, error=None):
    """Patch fetch_subdomains at the app.main import boundary.

    Going through the httpx.Client layer is fragile because subdomain_lookup
    and wayback_lookup share the same httpx module object, so patching
    httpx.Client for one clobbers the other. Instead we replace the function
    directly with one that returns the canned result.
    """
    import app.main as main_mod
    import app.subdomain_lookup as sub

    if error is not None:
        # Map common httpx exception classes to error codes the way
        # fetch_subdomains would return.
        err_name = type(error).__name__
        code = {"TimeoutException": "crt_sh_timeout"}.get(err_name, "crt_sh_unreachable")
        def fake_fetch(domain):
            return {"error": code}
        monkeypatch.setattr(main_mod, "fetch_subdomains", fake_fetch)
        return

    def fake_fetch(domain):
        data = sub._parse_crt_sh(payload or [], domain)
        return {
            "count": len(data),
            "list": data,
            "source": "crt.sh (Certificate Transparency)",
            "fetched_at": "2026-01-01T00:00:00+00:00",
        }
    monkeypatch.setattr(main_mod, "fetch_subdomains", fake_fetch)


class _FakeClientCtx:
    """A stand-in for httpx.Client(...) context manager with a patched .get."""

    def __init__(self, get):
        self._get = get

    def __call__(self, *a, **kw):
        inst = MagicMock()
        inst.get = MagicMock(side_effect=self._get)
        inst.__enter__.return_value = inst
        inst.__exit__.return_value = False
        return inst


def _patch_wayback(monkeypatch, payload=None, status_code=200, error=None):
    """Patch fetch_first_seen_online at the app.main import boundary."""
    import app.main as main_mod
    import app.wayback_lookup as wb

    if payload is None or status_code != 200:
        monkeypatch.setattr(main_mod, "fetch_first_seen_online", lambda domain: None)
        return

    iso = wb._parse_cdx_timestamp(payload[1][0])
    original = payload[1][1] if len(payload[1]) > 1 else "example.com"
    ts = payload[1][0]
    data = {
        "timestamp": iso,
        "snapshot_url": f"https://web.archive.org/web/{ts}/{original}",
        "source": "Wayback Machine (Internet Archive)",
        "fetched_at": "2026-01-01T00:00:00+00:00",
    }
    monkeypatch.setattr(main_mod, "fetch_first_seen_online", lambda domain: data)


def _patch_takeover_fingerprints(monkeypatch, fingerprints=None):
    """Force takeover_check to use the bundled builtin fingerprints (no network)."""
    import app.takeover_check as tc

    if fingerprints is None:
        fingerprints = tc.BUILTIN_FINGERPRINTS
    monkeypatch.setattr(tc, "_ensure_fingerprints", lambda: fingerprints)


def _patch_cname_resolver(monkeypatch, cname_map, error_set=None):
    """Patch fetch_dns_records inside takeover_check to return canned CNAMEs."""
    import app.takeover_check as tc

    error_set = error_set or set()

    def fake_fetch(subdomain):
        sd = subdomain.lower()
        if sd in error_set:
            return {"error": "dns_lookup_failed"}
        target = cname_map.get(sd)
        if target is None:
            return {"A": [], "CNAME": None}
        return {"A": [], "CNAME": [target]}

    monkeypatch.setattr(tc, "fetch_dns_records", fake_fetch)


def test_subdomains_via_crt_sh(client, monkeypatch):
    """crt.sh returns a deduplicated list of subdomains."""
    _patch_crt_sh(monkeypatch, payload=CRT_SH_FIXTURE)
    # Suppress wayback network call for this test.
    _patch_wayback(monkeypatch, payload=None, status_code=503)

    async def fake_rdap(domain):
        return RDAP_EXAMPLE_COM

    with patch("app.main._fetch_rdap", side_effect=fake_rdap), \
         patch("app.main.fetch_dns_records", side_effect=make_dns_map_fetcher({})), \
         patch("app.main.fetch_ssl_info", side_effect=make_ssl_fetcher({})):
        r = client.get(
            "/whois",
            params={"domain": "example.com", "dns": "false", "ssl": "false", "subdomains": "true"},
        )
    assert r.status_code == 200, r.text
    body = r.json()
    assert "subdomains" in body
    subs = body["subdomains"]
    assert subs["count"] == 3
    # Wildcard *.example.com is stripped; apex example.com excluded.
    assert set(subs["list"]) == {"api.example.com", "staging.example.com", "www.example.com"}
    assert subs["source"] == "crt.sh (Certificate Transparency)"
    assert "fetched_at" in subs


def test_subdomains_crt_sh_empty(client, monkeypatch):
    """crt.sh returns an empty array (no certs) -> count 0, list []."""
    _patch_crt_sh(monkeypatch, payload=[])
    _patch_wayback(monkeypatch, payload=None, status_code=503)

    async def fake_rdap(domain):
        return RDAP_EXAMPLE_COM

    with patch("app.main._fetch_rdap", side_effect=fake_rdap), \
         patch("app.main.fetch_dns_records", side_effect=make_dns_map_fetcher({})), \
         patch("app.main.fetch_ssl_info", side_effect=make_ssl_fetcher({})):
        r = client.get(
            "/whois",
            params={"domain": "nocerts.example", "dns": "false", "ssl": "false", "subdomains": "true"},
        )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["subdomains"]["count"] == 0
    assert body["subdomains"]["list"] == []


def test_subdomains_crt_sh_timeout(client, monkeypatch):
    """crt.sh timeout -> subdomains: null + subdomains_error: crt_sh_timeout."""
    import httpx as _httpx
    _patch_crt_sh(monkeypatch, error=_httpx.TimeoutException("timed out"))
    _patch_wayback(monkeypatch, payload=None, status_code=503)

    async def fake_rdap(domain):
        return RDAP_EXAMPLE_COM

    with patch("app.main._fetch_rdap", side_effect=fake_rdap), \
         patch("app.main.fetch_dns_records", side_effect=make_dns_map_fetcher({})), \
         patch("app.main.fetch_ssl_info", side_effect=make_ssl_fetcher({})):
        r = client.get(
            "/whois",
            params={"domain": "slow.example", "dns": "false", "ssl": "false", "subdomains": "true"},
        )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["subdomains"] is None
    assert body["subdomains_error"] == "crt_sh_timeout"


def test_takeover_high_risk_heroku(client, monkeypatch):
    """Subdomain with CNAME to *.herokuapp.com -> HIGH takeover_risk."""
    _patch_crt_sh(monkeypatch, payload=[
        {"common_name": "blog.example.com", "name_value": "blog.example.com"},
    ])
    _patch_wayback(monkeypatch, payload=None, status_code=503)
    _patch_takeover_fingerprints(monkeypatch)
    _patch_cname_resolver(monkeypatch, {"blog.example.com": "ghost-1234.herokuapp.com"})

    async def fake_rdap(domain):
        return RDAP_EXAMPLE_COM

    with patch("app.main._fetch_rdap", side_effect=fake_rdap), \
         patch("app.main.fetch_dns_records", side_effect=make_dns_map_fetcher({})), \
         patch("app.main.fetch_ssl_info", side_effect=make_ssl_fetcher({})):
        r = client.get(
            "/whois",
            params={
                "domain": "example.com",
                "dns": "false",
                "ssl": "false",
                "subdomains": "true",
                "takeover": "true",
            },
        )
    assert r.status_code == 200, r.text
    body = r.json()
    scan = body["subdomains"]["takeover_scan"]
    assert scan["scanned"] == 1
    assert scan["high_risk"] == 1
    finding = scan["findings"][0]
    assert finding["subdomain"] == "blog.example.com"
    assert finding["cname"] == "ghost-1234.herokuapp.com"
    assert finding["takeover_risk"] == "HIGH"
    assert "heroku" in finding["fingerprint_match"].lower()


def test_takeover_low_risk_no_cname(client, monkeypatch):
    """Subdomain with no CNAME record -> LOW takeover_risk."""
    _patch_crt_sh(monkeypatch, payload=[
        {"common_name": "www.example.com", "name_value": "www.example.com"},
    ])
    _patch_wayback(monkeypatch, payload=None, status_code=503)
    _patch_takeover_fingerprints(monkeypatch)
    _patch_cname_resolver(monkeypatch, {})  # no CNAME for www.example.com

    async def fake_rdap(domain):
        return RDAP_EXAMPLE_COM

    with patch("app.main._fetch_rdap", side_effect=fake_rdap), \
         patch("app.main.fetch_dns_records", side_effect=make_dns_map_fetcher({})), \
         patch("app.main.fetch_ssl_info", side_effect=make_ssl_fetcher({})):
        r = client.get(
            "/whois",
            params={
                "domain": "example.com",
                "dns": "false",
                "ssl": "false",
                "subdomains": "true",
                "takeover": "true",
            },
        )
    assert r.status_code == 200, r.text
    body = r.json()
    scan = body["subdomains"]["takeover_scan"]
    assert scan["low_risk"] == 1
    assert scan["high_risk"] == 0
    finding = scan["findings"][0]
    assert finding["takeover_risk"] == "LOW"
    assert finding["cname"] is None


def test_domain_age_from_rdap(client, monkeypatch):
    """domain_age is computed from the RDAP registered date and always present."""
    _patch_wayback(monkeypatch, payload=None, status_code=503)

    async def fake_rdap(domain):
        return RDAP_EXAMPLE_COM  # registered 1995-08-14

    with patch("app.main._fetch_rdap", side_effect=fake_rdap), \
         patch("app.main.fetch_dns_records", side_effect=make_dns_map_fetcher({})), \
         patch("app.main.fetch_ssl_info", side_effect=make_ssl_fetcher({})):
        r = client.get("/whois", params={"domain": "example.com", "dns": "false", "ssl": "false"})
    assert r.status_code == 200, r.text
    body = r.json()
    age = body["whois"]["domain_age"]
    assert age is not None
    # Registered 1995-08-14 -> ~30+ years as of 2026.
    assert age["domain_age_years"] >= 30
    assert age["domain_age_days"] >= 30 * 365
    assert age["domain_age_days"] < 40 * 365


def test_first_seen_online_via_wayback(client, monkeypatch):
    """Wayback CDX returns earliest snapshot; first_seen_online populated."""
    _patch_wayback(monkeypatch, payload=WAYBACK_CDX_FIXTURE)

    async def fake_rdap(domain):
        return RDAP_EXAMPLE_COM

    with patch("app.main._fetch_rdap", side_effect=fake_rdap), \
         patch("app.main.fetch_dns_records", side_effect=make_dns_map_fetcher({})), \
         patch("app.main.fetch_ssl_info", side_effect=make_ssl_fetcher({})):
        r = client.get("/whois", params={"domain": "example.com", "dns": "false", "ssl": "false"})
    assert r.status_code == 200, r.text
    body = r.json()
    fso = body["first_seen_online"]
    assert fso is not None
    assert fso["timestamp"].startswith("1995-08-15")
    assert "web.archive.org" in fso["snapshot_url"]
    assert fso["source"] == "Wayback Machine (Internet Archive)"


def test_first_seen_online_none_when_unreachable(client, monkeypatch):
    """Wayback 503 -> first_seen_online: null (graceful degradation)."""
    _patch_wayback(monkeypatch, payload=None, status_code=503)

    async def fake_rdap(domain):
        return RDAP_EXAMPLE_COM

    with patch("app.main._fetch_rdap", side_effect=fake_rdap), \
         patch("app.main.fetch_dns_records", side_effect=make_dns_map_fetcher({})), \
         patch("app.main.fetch_ssl_info", side_effect=make_ssl_fetcher({})):
        r = client.get("/whois", params={"domain": "example.com", "dns": "false", "ssl": "false"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["first_seen_online"] is None


def test_takeover_caps_at_50(monkeypatch):
    """scan_takeover caps the scanned list at TAKEOVER_MAX_SUBDOMAINS."""
    from app.takeover_check import scan_takeover, TAKEOVER_MAX_SUBDOMAINS

    subs = [f"sub{i}.example.com" for i in range(60)]
    _patch_takeover_fingerprints(monkeypatch)
    _patch_cname_resolver(monkeypatch, {})  # all LOW

    result = scan_takeover(subs, "example.com")
    assert result["scanned"] == TAKEOVER_MAX_SUBDOMAINS
    assert "capped at 50" in result["note"]