[![RapidAPI](https://img.shields.io/badge/RapidAPI-Live-brightgreen)](https://rapidapi.com/On13uka/api/domain-whois2)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.13-blue)](https://python.org)
[![Version](https://img.shields.io/badge/version-2.0.0-purple)](#)

# Domain WHOIS API

Unified domain intelligence: **WHOIS + DNS records + SSL certificate info** for any domain. Three free public data sources, no API key required.

## What's new in v2.0.0

- **DNS records** (A, AAAA, MX, NS, TXT, CNAME) via Cloudflare DNS-over-HTTPS
- **SSL certificate info** (issuer, subject, validity, expiry, signature) via stdlib `ssl` + `socket`
- **Batch lookup** endpoint — up to 50 domains in one request, parallelized
- Additive response shape: existing WHOIS fields preserved under `whois`

## Data sources

All data sources are free and require no API key:

| Source | What it provides | How |
|---|---|---|
| RDAP (`rdap.org`) | WHOIS: registration, expiration, registrar, nameservers, status | RFC 7483 bootstrap → authoritative registry |
| Cloudflare DNS-over-HTTPS | DNS records: A, AAAA, MX, NS, TXT, CNAME | JSON wire format at `cloudflare-dns.com/dns-query` |
| Python stdlib `ssl` + `socket` | SSL/TLS certificate: issuer, subject, validity, signature | SNI connection to `https://<domain>:443` |

## Endpoints

### GET /whois?domain=example.com&dns=true&ssl=true

Returns WHOIS data (under `whois`), optional DNS records, and optional SSL certificate info.

**Query params:**

| Param | Type | Default | Description |
|---|---|---|---|
| `domain` | string | required | Domain name, e.g. `google.com` |
| `dns` | bool | `true` | Include DNS records (A/AAAA/MX/NS/TXT/CNAME) |
| `ssl` | bool | `true` | Include SSL certificate info |

**Example:**

```bash
curl "https://your-app.onrender.com/whois?domain=example.com&dns=true&ssl=true"
```

**Response (v2 additive shape):**

```json
{
  "domain": "example.com",
  "whois": {
    "handle": "2336799_DOMAIN_COM-VRSN",
    "status": ["client transfer prohibited", "server delete prohibited"],
    "registered": "1995-08-14T04:00:00+00:00",
    "updated": "2024-09-10T09:45:04+00:00",
    "expires": "2027-08-13T04:00:00+00:00",
    "registrar": {"name": "MarkMonitor Inc.", "handle": "292"},
    "nameservers": ["a.iana-servers.net", "b.iana-servers.net"],
    "secure_dns": null,
    "rdap_conformance": ["rdap_level_0"],
    "raw_source": "https://rdap.org/domain/example.com"
  },
  "dns": {
    "A": ["93.184.216.34"],
    "AAAA": ["2606:2800:220:1::1"],
    "MX": [{"priority": 10, "exchange": "mail.example.com"}],
    "NS": ["a.iana-servers.net", "b.iana-servers.net"],
    "TXT": ["v=spf1 -all"],
    "CNAME": null
  },
  "ssl": {
    "issuer": "Let's Encrypt",
    "subject": "example.com",
    "valid_from": "2026-06-01T00:00:00+00:00",
    "valid_to": "2026-09-01T00:00:00+00:00",
    "is_expired": false,
    "days_until_expiry": 45,
    "signature_algorithm": null
  },
  "fetched_at": "2026-07-26T15:00:00+00:00"
}
```

**Notes on `dns`:**
- `CNAME` is `null` when the domain has no CNAME record, otherwise a list of targets.
- Each record type is a list (empty list = no records of that type).
- `MX` entries are objects with `priority` and `exchange`.

**Notes on `ssl`:**
- `ssl` is `null` with a companion `ssl_error` field when port 443 is unreachable, the connection times out, or the cert cannot be read.
- Self-signed and expired certs are still returned (with `is_expired: true`); we use an unverified context so we never reject a cert.
- `signature_algorithm` may be `null` — Python's stdlib `getpeercert()` does not expose it on all builds.

### POST /batch

Batch lookup up to **50 domains** in a single request. Results are returned in the same order as input, parallelized with a thread pool (10 workers) and a 30s overall timeout.

**Request body:**

```json
{
  "domains": ["example.com", "google.com", "cloudflare.com"]
}
```

**Example:**

```bash
curl -X POST "https://your-app.onrender.com/batch" \
  -H "Content-Type: application/json" \
  -d '{"domains": ["example.com", "google.com", "cloudflare.com"]}'
```

**Response:**

```json
{
  "results": [
    {
      "domain": "example.com",
      "whois": {"registrar": {"name": "MarkMonitor Inc."}, "...": "..."},
      "dns": {"A": ["93.184.216.34"], "...": "..."},
      "ssl": {"issuer": "Let's Encrypt", "...": "..."},
      "fetched_at": "2026-07-26T15:00:00+00:00"
    },
    {
      "domain": "google.com",
      "whois": {"...": "..."},
      "dns": {"...": "..."},
      "ssl": {"...": "..."},
      "fetched_at": "2026-07-26T15:00:00+00:00"
    },
    {
      "domain": "cloudflare.com",
      "whois": {"...": "..."},
      "dns": {"...": "..."},
      "ssl": {"...": "..."},
      "fetched_at": "2026-07-26T15:00:00+00:00"
    }
  ]
}
```

**Per-domain errors** are surfaced in-place without failing the whole batch:

```json
{
  "results": [
    {"domain": "valid.com", "whois": {...}, "dns": {...}, "ssl": {...}},
    {"domain": "invalid..domain", "error": {"code": "invalid_domain", "message": "..."}},
    {"domain": "missing.com", "error": {"code": "domain_not_found", "message": "..."}}
  ]
}
```

**Limits:**
- Max 50 domains per request (hard cap, returns 422 if exceeded).
- 10 concurrent workers.
- 30s overall timeout per batch — long-running domains are marked `batch_timeout`.

> **Deployment note:** On serverless platforms with per-function timeouts (e.g. Vercel), the batch endpoint may hit the function timeout limit before the 30s batch timeout. On Render's free web service tier this is not an issue. If deploying to Vercel, set `maxDuration` to at least 30s for the batch route, or reduce `BATCH_MAX_DOMAINS` in production.

### GET /health

Returns `{"status": "ok", "version": "2.0.0"}`.

### Errors

| Code | HTTP | Meaning |
|---|---|---|
| `invalid_domain` | 422 | Domain format invalid |
| `domain_not_found` | 404 | Domain not in RDAP |
| `rdap_unreachable` | 503 | RDAP server unreachable |
| `rdap_error` | 502 | RDAP returned error |
| `too_many_domains` | 422 | Batch request exceeded 50-domain cap |
| `empty_request` | 422 | Batch request had empty domains list |
| `batch_timeout` | 200 (per-result) | A batch domain exceeded the overall timeout |

## Local development

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # macOS/Linux
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8123
```

Run tests (no network required — all external calls are mocked):

```bash
pytest tests/ -v
```

## Deployment (Render)

1. Push to GitHub
2. Create new Web Service on render.com
3. Connect repo, Render auto-detects `render.yaml`
4. Free tier: 750 hours/month, 15-min sleep on idle

`render.yaml` is preconfigured. The batch endpoint's 30s timeout fits comfortably within Render's request timeout.

## Available on RapidAPI

**Live API:** https://rapidapi.com/On13uka/api/domain-whois2

Subscribe and get instant API key. Free tier: 100 requests/month.

## Other APIs in the Portfolio

- [Domain WHOIS](https://github.com/On13uka/domain-whois-api)
- [Company Info](https://github.com/On13uka/company-info-api)
- [Email Validator](https://github.com/On13uka/email-validator-api)
- [IP Geolocation](https://github.com/On13uka/ip-geolocation-api)
- [Sanctions Screener](https://github.com/On13uka/sanctions-screener-api)

All APIs available on RapidAPI: https://rapidapi.com/user/On13uka