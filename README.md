# TrustAudit

**Live Website Privacy, TLS/SSL, HTTP Security Header & Tracker Compliance Auditor** built in **Java 8** (Spring Boot 2.7, Jsoup, H2) with **n8n** drift automation, embeddable SVG trust badges, and SaaS API key metering.

## Key Features
- **Live TLS & X.509 Inspector (Java 8 `HttpsURLConnection` + `SSLSocketFactory`):** Inspects negotiated TLS protocol (`TLSv1.3`/`TLSv1.2`), cipher suite, certificate issuer, SANs, and days remaining until expiry.
- **Security Header & CORS Grader:** Audits HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options` / `frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`, and header leakage (`X-Powered-By`, wildcard+credentials CORS).
- **Third-Party Tracker & Privacy Analyzer:** Detects 29+ analytics, advertising pixel, session-replay, CRM, and consent-management scripts, inspects `Set-Cookie` flags (`Secure`, `HttpOnly`, `SameSite`), mixed content (`http://`), Subresource Integrity (`SRI`), Privacy Policy links, `robots.txt`, and `/.well-known/security.txt`.
- **Tailored One-Click Remediation Generator:** Generates copy-paste hardening configs for **Nginx**, **Apache**, **Cloudflare Workers**, and **Java 8 Spring Security**.
- **Embeddable SVG Badges & Executive HTML Reports:** Dynamic `/badge/{domain}.svg` trust badges and standalone printable compliance reports.
- **SSRF Protection:** Blocks loopback, RFC1918 private networks, CGNAT (`100.64.0.0/10`), cloud metadata (`169.254.169.254`), and unsafe schemes across initial URLs and redirects.
- **Continuous Watchlist & n8n Automation:** Baseline diff engine + outbound webhook dispatcher + ready-to-import workflows under `n8n/`.
- **API Key Tiers & Daily Quota Metering:** Built-in Free (`25/day`) and Pro (`1000/day`) API key issuance and `X-API-Key` enforcement.

## Running Locally (Java 8 + Maven)
```bash
mvn test
mvn spring-boot:run
```
Open `http://localhost:8080`.

## Running with Docker
```bash
docker build -t trustaudit .
docker run -p 8080:8080 trustaudit
```

## n8n Workflows
Import either workflow from `n8n/`:
1. `n8n/scheduled-compliance-monitor.json` — Daily schedule calling `POST /api/v1/watches/run-due?force=true` and extracting alerted domains.
2. `n8n/realtime-drift-webhook-router.json` — Webhook receiver routing critical (`score < 70`) vs warning alerts.
