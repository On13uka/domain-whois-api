[![RapidAPI](https://img.shields.io/badge/RapidAPI-Live-brightgreen)](https://rapidapi.com/On13uka/api/domain-whois2)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.13-blue)](https://python.org)
[![Version](https://img.shields.io/badge/version-2.2.0-purple)](#)

# Domain WHOIS API

Unified domain intelligence: **WHOIS + DNS records + SSL certificate info + subdomain discovery + takeover risk scoring + email-security posture score** for any domain. Seven free public data sources, no API key required.

> **Killer differentiator:** No other free WHOIS API offers subdomain takeover risk scoring. Built on free Certificate Transparency logs (crt.sh) + CNAME fingerprinting against the MIT-licensed [EdOverflow/can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) fingerprint database. Targets the bug-bounty / security / recon segment.

> **Email-security posture score:** SPF / DMARC / DKIM / DNSSEC / MTA-STS in one scan, scored 0-100 with a letter grade. This is **table-stakes** (IntoDNS.ai ships a similar scan free + MIT) - we don't claim it as unique. **The differentiator is bundling**: we give you WHOIS + DNS + SSL + subdomains + takeover risk + email-security score in a single call, where IntoDNS gives you the email slice alone.

## What's new in v2.2.0

- **Email-security posture score** (SPF / DMARC / DKIM / DNSSEC / MTA-STS) - opt-in via `email_security=true`. Returns a 0-100 composite score, letter grade (A-D), one-line plain-English verdict, and per-check details. ~5 DNS queries, 10s per-query timeout, 30s overall cap. Each check degrades gracefully (a failed query scores 0 and is marked `check_failed`, never crashes the scan). Not included in `/batch` (too many DNS queries for the batch timeout).
- Additive response shape: every existing v2.0.0 / v2.1.0 field is preserved

## What was new in v2.1.0

- **Subdomain discovery** via crt.sh Certificate Transparency logs (opt-in, `subdomains=true`)
- **Subdomain takeover risk scoring** — HIGH / MEDIUM / LOW / UNKNOWN per subdomain, CNAME-fingerprint based (opt-in, `takeover=true`, capped at 50 subdomains)
- **Domain age** (`domain_age_days`, `domain_age_years`) computed from the existing RDAP registration date — always on, free
- **First seen online** via the Internet Archive Wayback Machine CDX API — always on, best-effort
- Additive response shape: every existing v2.0.0 field is preserved

## What was new in v2.0.0

- **DNS records** (A, AAAA, MX, NS, TXT, CNAME) via Cloudflare DNS-over-HTTPS
- **SSL certificate info** (issuer, subject, validity, expiry, signature) via stdlib `ssl` + `socket`
- **Batch lookup** endpoint — up to 50 domains in one request, parallelized
- Additive response shape: existing WHOIS fields preserved under `whois`

## Data sources

All data sources are free and require no API key:

| Source | What it provides | How |
|---|---|---|
| RDAP (`rdap.org`) | WHOIS: registration, expiration, registrar, nameservers, status | RFC 7483 bootstrap -> authoritative registry |
| Cloudflare DNS-over-HTTPS | DNS records: A, AAAA, MX, NS, TXT, CNAME | JSON wire format at `cloudflare-dns.com/dns-query` |
| Python stdlib `ssl` + `socket` | SSL/TLS certificate: issuer, subject, validity, signature | SNI connection to `https://<domain>:443` |
| **crt.sh** (Sectigo) | **Subdomain discovery** from public Certificate Transparency logs | `crt.sh/?q=%.{domain}&output=json` (RFC 6962 CT data, free, no key) |
| **EdOverflow/can-i-take-over-xyz** (MIT) | **Takeover fingerprints** for dangling-CNAME detection (Heroku, GitHub Pages, S3, etc.) | Bundled + refreshed weekly from the upstream repo |
| **Internet Archive Wayback Machine** | **First seen online** (earliest archived snapshot) | CDX API `web.archive.org/cdx/search/cdx` |
| **Cloudflare DNS-over-HTTPS** (TXT + DNSKEY) | **Email-security posture** signals: SPF, DMARC, DKIM, DNSSEC, MTA-STS | Same `cloudflare-dns.com/dns-query` endpoint, extra TXT/DNSKEY queries |
| **Cloudflare DNS-over-HTTPS** (TXT + DNSKEY) | **Email-security posture** signals: SPF, DMARC, DKIM, DNSSEC, MTA-STS | Same `cloudflare-dns.com/dns-query` endpoint, extra TXT/DNSKEY queries |
| **Cloudflare DNS-over-HTTPS** (TXT + DNSKEY) | **Email-security posture** signals: SPF, DMARC, DKIM, DNSSEC, MTA-STS | Same `cloudflare-dns.com/dns-query` endpoint, extra TXT/DNSKEY queries |
| **Cloudflare DNS-over-HTTPS** (TXT + DNSKEY) | **Email-security posture** signals: SPF, DMARC, DKIM, DNSSEC, MTA-STS | Same `cloudflare-dns.com/dns-query` endpoint, extra TXT/DNSKEY queries |
| **Cloudflare DNS-over-HTTPS** (TXT + DNSKEY) | **Email-security posture** signals: SPF, DMARC, DKIM, DNSSEC, MTA-STS | Same `cloudflare-dns.com/dns-query` endpoint, extra TXT/DNSKEY queries |

### Attribution

- **crt.sh** is operated by Sectigo and indexes public Certificate Transparency logs (RFC 6962). The underlying CT data is public by design; crt.sh is credited as the indexing service.
- **EdOverflow/can-i-take-over-xyz** is MIT-licensed. The fingerprint database is bundled in this repo and refreshed weekly from upstream. See `LICENSE` terms at the upstream repo.
- **Internet Archive** Wayback Machine is a 501(c)(3) nonprofit public service; first-seen-online is best-effort with no SLA.

## Endpoints

### GET /whois?domain=example.com&dns=true&ssl=true&subdomains=true&takeover=true

Returns WHOIS data (under `whois`), optional DNS records, optional SSL certificate info, optional subdomain discovery + takeover scan, and always-on domain age + first-seen-online.

**Query params:**

| Param | Type | Default | Description |
|---|---|---|---|
| `domain` | string | required | Domain name, e.g. `google.com` |
| `dns` | bool | `true` | Include DNS records (A/AAAA/MX/NS/TXT/CNAME) |
| `ssl` | bool | `true` | Include SSL certificate info |
| `subdomains` | bool | `false` | Include subdomain discovery via crt.sh CT logs (slow, ~3-5s, opt-in) |
| `takeover` | bool | `false` | Run takeover risk scoring on discovered subdomains (requires `subdomains=true`; expensive - one DNS call per subdomain, capped at 50) |
| `email_security` | bool | `false` | Run email-security posture scan (SPF/DMARC/DKIM/DNSSEC/MTA-STS) and return a 0-100 score with letter grade. Opt-in - requires ~5 extra DNS queries (10s per-query timeout, 30s overall cap). Not available in `/batch` |

**Example:**

```bash
curl "https://your-app.onrender.com/whois?domain=example.com&dns=true&ssl=true&subdomains=true&takeover=true&email_security=true"
```

**Response (v2.1.0 additive shape):**

```json
{
  "domain": "example.com",
  "whois": {
    "handle": "2336799_DOMAIN_COM-VRSN",
    "status": ["client transfer prohibited", "server delete prohibited"],
    "registered": "1995-08-14T04:00:00+00:00",
    "updated": "2024-09-10T09:45:04+00:00",
    "expires": "2027-08-13T04:00:00+00:00",
    "domain_age": {"domain_age_days": 11304, "domain_age_years": 30.95},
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
  "subdomains": {
    "count": 3,
    "list": ["api.example.com", "staging.example.com", "www.example.com"],
    "source": "crt.sh (Certificate Transparency)",
    "fetched_at": "2026-07-26T15:00:00+00:00",
    "takeover_scan": {
      "scanned": 3,
      "high_risk": 1,
      "medium_risk": 1,
      "low_risk": 1,
      "unknown_risk": 0,
      "findings": [
        {
          "subdomain": "blog.example.com",
          "cname": "ghost-1234.herokuapp.com",
          "takeover_risk": "HIGH",
          "fingerprint_match": "Heroku (No such app)",
          "evidence": "Heroku returns 'No such app' when the dyno was deleted but the CNAME still points at *.herokuapp.com."
        },
        {
          "subdomain": "api.example.com",
          "cname": "example.cloudfront.net",
          "takeover_risk": "MEDIUM",
          "fingerprint_match": null,
          "evidence": "CNAME points to an external service with no known vulnerable fingerprint match."
        },
        {
          "subdomain": "www.example.com",
          "cname": null,
          "takeover_risk": "LOW",
          "fingerprint_match": null,
          "evidence": "No CNAME record - not vulnerable to dangling-DNS takeover."
        }
      ],
      "scanned_at": "2026-07-26T15:00:00+00:00"
    }
  },
  "first_seen_online": {
    "timestamp": "1995-08-15T00:00:00+00:00",
    "snapshot_url": "https://web.archive.org/web/19950815000000/example.com",
    "source": "Wayback Machine (Internet Archive)",
    "fetched_at": "2026-07-26T15:00:00+00:00"
  },
  "email_security": {
    "score": 80,
    "grade": "B+",
    "verdict": "Good - SPF, DMARC, DKIM, DNSSEC in place, room to harden",
    "checks": {
      "spf": {"present": true, "record": "v=spf1 ip4:1.2.3.4 -all", "policy": "hardfail"},
      "dmarc": {"present": true, "record": "v=DMARC1; p=reject; pct=100", "policy": "reject", "pct": 100},
      "dkim": {"present": true, "selector": "default", "selectors_checked": ["default", "google", "selector1"], "record": "v=DKIM1; k=rsa; p=MIGfMA0..."},
      "dnssec": {"enabled": true},
      "mta_sts": {"present": false}
    },
    "fetched_at": "2026-07-26T15:00:00+00:00"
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
- `signature_algorithm` may be `null` - Python's stdlib `getpeercert()` does not expose it on all builds.

**Notes on `whois.domain_age`:**
- Always present (when RDAP returns a registration date). Computed from `whois.registered`.
- `domain_age_years` is a float rounded to 2 decimals (e.g. `30.95`).
- Returns `null` if RDAP has no registration date or it is unparseable.

**Notes on `subdomains` (opt-in, `subdomains=true`):**
- Sourced from crt.sh Certificate Transparency logs. ~3-5s typical, 15s hard timeout.
- Wildcards (`*.example.com`) are stripped; only strict subdomains of the queried apex are returned.
- Cached to disk per-domain with a 24h TTL.
- On timeout: `subdomains: null` with `subdomains_error: "crt_sh_timeout"`.
- On empty result (no certs): `count: 0, list: []`.

**Notes on `subdomains.takeover_scan` (opt-in, `takeover=true`, requires `subdomains=true`):**
- Scans each discovered subdomain's CNAME against the EdOverflow/can-i-take-over-xyz fingerprint DB.
- Scores: `HIGH` (CNAME matches a vulnerable fingerprint) / `MEDIUM` (external CNAME, no match) / `LOW` (no CNAME or CNAME to same apex) / `UNKNOWN` (resolution failed).
- Capped at **50 subdomains** to avoid abuse (one DNS call per subdomain). If the cap is hit, `note: "capped at 50 of N"` is included.
- Fingerprints are bundled (MIT) and refreshed weekly from upstream if reachable.
- `findings` includes every scanned subdomain (LOW included) for full auditability.

**Notes on `first_seen_online` (always on, best-effort):**
- Earliest snapshot from the Wayback Machine CDX API.
- `null` when the domain has never been archived or the Archive is unreachable.
- Cached for 30 days. No SLA from the Internet Archive - treat as best-effort.

**Notes on `email_security` (opt-in, `email_security=true`):**
- Runs 5 DNS checks via Cloudflare DoH: SPF (root TXT), DMARC (`_dmarc.<domain>` TXT), DKIM (probes `default._domainkey`, `google._domainkey`, `selector1._domainkey` TXT), DNSSEC (DNSKEY record), MTA-STS (`_mta-sts.<domain>` TXT).
- **Composite score 0-100**, each check contributes up to 20 points:
  - **SPF** present: +20 (`hardfail` / `-all`), +15 (`softfail` / `~all`), +10 (`none` / `+all` / `?all` or no `all` mechanism)
  - **DMARC** present: +20 (`p=reject`), +15 (`p=quarantine`), +10 (`p=none`)
  - **DKIM** present (any probed selector): +20
  - **DNSSEC** enabled (DNSKEY published): +20
  - **MTA-STS** present (`v=STSv1` TXT): +20
- **Grade scale:** 90-100 = A, 80-89 = B+, 70-79 = B, 60-69 = C+, 50-59 = C, <50 = D
- **Verdict:** one-line plain-English summary (e.g. "Strong - SPF, DMARC, DKIM, DNSSEC, MTA-STS configured").
- **Graceful degradation:** if one DNS query fails (timeout, network error), that check scores 0 and is annotated with `"error": "check_failed"` - the scan never crashes. The other checks still complete.
- **Timeouts:** 10s per DNS query, 30s overall hard cap.
- **DKIM selectors are best-effort.** We probe 3 common selectors (`default`, `google`, `selector1`). A domain may use a custom selector we don't probe - in that case `dkim.present` will be `false` even though DKIM is configured. We cannot enumerate every possible selector; this is a known limitation documented here.
- **Not included in `/batch`** - too many DNS queries for the 30s batch timeout.
- **Table-stakes, not a differentiator.** IntoDNS.ai ships a similar email-security scan free + MIT-licensed. We don't claim uniqueness. The differentiator is **bundling**: WHOIS + DNS + SSL + subdomains + takeover risk + email-security score in one call, where IntoDNS gives you the email slice alone.

### POST /batch

Batch lookup up to **50 domains** in a single request. Results are returned in the same order as input, parallelized with a thread pool (10 workers) and a 30s overall timeout. Batch responses include `whois` (with `domain_age`), `dns`, and `ssl` per domain; subdomain/takeover/wayback/email_security are not included in batch results (they are slow and would blow the batch timeout).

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
      "whois": {"registrar": {"name": "MarkMonitor Inc."}, "domain_age": {"domain_age_days": 11304, "domain_age_years": 30.95}, "...": "..."},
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
- 30s overall timeout per batch - long-running domains are marked `batch_timeout`.

> **Deployment note:** On serverless platforms with per-function timeouts (e.g. Vercel), the batch endpoint may hit the function timeout limit before the 30s batch timeout. On Render's free web service tier this is not an issue. If deploying to Vercel, set `maxDuration` to at least 30s for the batch route, or reduce `BATCH_MAX_DOMAINS` in production.

### GET /health

Returns `{"status": "ok", "version": "2.1.0"}`.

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
| `crt_sh_timeout` | 200 (subdomains_error) | crt.sh did not respond within 15s |
| `crt_sh_unreachable` | 200 (subdomains_error) | crt.sh network error |
| `crt_sh_http_<code>` | 200 (subdomains_error) | crt.sh returned non-200 |

## Caching

| Data | TTL | Location |
|---|---|---|
| RDAP / DNS / SSL | none (per-request) | - |
| Subdomains (crt.sh) | 24 hours | `data/subdomains-cache/<sha256>.json` |
| Takeover fingerprints | 7 days | `data/takeover-fingerprints.json` |
| First seen online (Wayback) | 30 days | `data/wayback-cache/<sha256>.json` |

## Local development

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # macOS/Linux
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8123
```

Run tests (no network required - all external calls are mocked):

```bash
pytest tests/ -v
```

## Deployment (Render)

1. Push to GitHub
2. Create new Web Service on render.com
3. Connect repo, Render auto-detects `render.yaml`
4. Free tier: 750 hours/month, 15-min sleep on idle

`render.yaml` is preconfigured. The batch endpoint's 30s timeout fits comfortably within Render's request timeout. The `/whois` endpoint with `subdomains=true&takeover=true` can take up to ~20s on a domain with 50 subdomains - also within Render's free-tier request timeout. Adding `email_security=true` adds up to ~5 more DNS queries (10s per-query, 30s overall cap) - still within Render's free-tier request timeout. With `email_security=true` the scan adds up to ~30s of DNS queries (5 checks, 10s per-query timeout) - within Render's free-tier request timeout but expect ~2-5s typical when DNS is responsive.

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