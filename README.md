[![RapidAPI](https://img.shields.io/badge/RapidAPI-Live-brightgreen)](https://rapidapi.com/On13uka/api/domain-whois2)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.13-blue)](https://python.org)

# Domain WHOIS API

Unified WHOIS data for any domain via RDAP protocol. Free public data source, no API key required.

## Endpoints

### GET /whois?domain=example.com

Returns unified WHOIS data: registration date, expiration, status, registrar, nameservers, secure DNS.

**Example:**

```bash
curl "https://your-app.onrender.com/whois?domain=google.com"
```

**Response:**

```json
{
  "domain": "google.com",
  "handle": "2138514_DOMAIN_COM-VRSN",
  "status": ["client transfer prohibited", "server delete prohibited"],
  "registered": "1997-09-15T04:00:00+00:00",
  "updated": "2019-09-09T15:39:04+00:00",
  "expires": "2028-09-14T04:00:00+00:00",
  "registrar": {"name": "MarkMonitor Inc.", "handle": "292"},
  "nameservers": ["ns1.google.com", "ns2.google.com", "ns3.google.com", "ns4.google.com"],
  "secure_dns": null,
  "raw_source": "https://rdap.org/domain/google.com",
  "fetched_at": "2026-07-14T14:05:29.946981+00:00"
}
```

### GET /health

Returns `{"status": "ok"}`.

### Errors

| Code | HTTP | Meaning |
|---|---|---|
| invalid_domain | 422 | Domain format invalid |
| domain_not_found | 404 | Domain not in RDAP |
| rdap_unreachable | 503 | RDAP server unreachable |
| rdap_error | 502 | RDAP returned error |

## Local development

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8123
```

## Deployment (Render)

1. Push to GitHub
2. Create new Web Service on render.com
3. Connect repo, Render auto-detects `render.yaml`
4. Free tier: 750 hours/month, 15-min sleep on idle

## Data source

RDAP (Registration Data Access Protocol) is the modern replacement for WHOIS, standardized in RFC 7483. Bootstrap via `rdap.org` redirects to the authoritative registry server for each TLD.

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