# Changelog

All notable changes to the Domain WHOIS API are documented here.

## v2.3.0 (2026-08-09)

### Added
- Fused 0-100 threat score: threat_score field in every /whois response (5 signals: domain_age, whois_privacy, ssl_posture, takeover, email_security)
- Domain graph by registrant: GET /graph?domain=X finds related domains via crt.sh CT-log search
- Historical WHOIS timeline: /history?metric=whois (whois snapshots captured alongside email_security/subdomains)
- Historical SSL cert timeline: /history?metric=ssl_cert
- Subdomain discovery via crt.sh + HackerTarget + RapidDNS (multi-source parallel)
- Subdomain takeover risk scoring (MIT-licensed fingerprints, real DNS CNAME resolution)
- Email-security posture score (SPF/DMARC/DKIM/DNSSEC/MTA-STS)
- Wayback Machine first-seen-online lookup
- Idempotency key middleware, API versioning, rate limit + caching headers, X-Powered-By
- Circuit breaker on upstream calls

### Changed
- /whois now accepts ?graph=true for domain graph
- /history supports whois and ssl_cert metrics (in addition to email_security, subdomains, ip_geo)
- GDPR-redacted WHOIS handled: privacy_protected flag + registrant extraction

## v2.0.0

### Added
- Initial release: RDAP-based WHOIS, DNS records, SSL certificate info