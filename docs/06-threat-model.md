# 06 — Threat Model (STRIDE) of the Product

Scope: the RG+ Security Posture Agent itself (web/BFF, MCP, Functions, data stores, LLM, external sources). Controls reference the workspace ST011 baseline.

## Trust boundaries
1. Browser ↔ Web (internet, TLS)
2. Agent/CLI ↔ Web `/mcp`, `/api` (internet, bearer)
3. Web/Functions ↔ Azure PaaS (MI, TLS)
4. Functions ↔ external advisory sources (untrusted content)
5. Web ↔ GitHub / ADO / ARM (user- or app-scoped tokens)
6. Backend ↔ SDC LLM Gateway (Siemens-internal, TLS, API key from Key Vault; advisory text + finding metadata only)

## Threats and mitigations

| # | STRIDE | Threat | Mitigation | ST011 baseline |
|---|--------|--------|-----------|----------------|
| T1 | Spoofing | Forged session / stolen cookie | `__Host-` cookie, Secure+HttpOnly+SameSite, server-side session, short TTL, rotation on login | Secure cookies, framework auth |
| T2 | Spoofing | Agent presents token for another audience | Validate `aud = api://rgsec`, `iss` per tenant, signature via JWKS, `roles`/`scp` | Server-side authN |
| T3 | Tampering | SQL injection via filters | SQLAlchemy bound parameters only; allowlisted sort/filter fields | Parameterised statements |
| T4 | Tampering | Zip-slip / symlink in scanned archive overwrites files | Normalised path prefix check, no symlinks, size caps, isolated temp dir | Path traversal prevention |
| T5 | Tampering | Path traversal in localhost source | `SCAN_LOCAL_ROOT` allowlist, `realpath` check, dev-only | Path traversal prevention |
| T6 | Repudiation | User denies having triggered a scan or confirmed a ticket | Append-only `audit_event` with actor oid, trace id | Security event logging |
| T7 | Info disclosure | Cross-tenant data leak | RLS FORCE on all tables, non-owner app role, isolation tests | Deny by default |
| T8 | Info disclosure | User sees RGs they lack Reader on | ARM-as-user scope, `rg_ids` RLS, no product-identity listing | Server-side authZ |
| T9 | Info disclosure | Tokens or secrets in logs/DB/UI | Session-only tokens, redaction processor, token-absence test, gitleaks | No secrets in logs |
| T10 | Info disclosure | Customer code sent to LLM / retained | Snippets off by default, ephemeral staging, 160-char masked snippets | Protect sensitive data |
| T11 | Info disclosure | Verbose errors | problem+json without internals; correlation id | No leaky errors |
| T12 | Elevation | Prompt injection in advisory text makes the copilot act | Untrusted labelling, read-only tool set, deterministic drafts, human confirm, citation validator | No hidden functionality |
| T13 | Elevation | Viewer triggers scan/ingest via MCP | Role check in the shared service layer (not only the router) | Server-side authZ |
| T14 | DoS | Huge repo or zip bomb | Compression-ratio and size caps, file count limit, worker concurrency 1, timeouts | Secure defaults |
| T15 | DoS | Ingest/scan flooding, LLM cost abuse | Rate limits per tenant/user, LLM budget, queue backpressure | Secure defaults |
| T16 | Tampering | Malicious dependency in the product (supply chain) | Pinned + hashed lockfiles, trusted registries, pip-audit/npm audit, SBOM, signed image | Vetted dependencies |
| T17 | Spoofing | SSRF via user-supplied repo URL | Host allowlist (`github.com`, `dev.azure.com`, `*.visualstudio.com`); no arbitrary URL fetch | Input allowlists |
| T18 | Tampering | XSS via advisory titles or file names | React escaping, no `dangerouslySetInnerHTML`, strict CSP | Output encoding |
| T19 | Tampering / Spoofing | Poisoned or spoofed advisory-source data (THN, CISA KEV, GitHub advisories) injects links, markup or fake ids | Fixed source hosts in code (only the THN feed URL is configurable; no user-supplied fetch URLs); TLS with certificate validation; sources allowlisted (`thn`, `kev`, `ghsa`); defusedxml for RSS; HTML stripped and lengths capped; CVE/CWE/GHSA ids allowlist-validated; KEV/GHSA advisory links built from validated ids, never taken from the payload; GitHub token only in the `Authorization` header (never in URLs or logs) | Input validation, TLS, secrets protection |
| T20 | DoS | One advisory source unavailable or rate-limited (e.g. NVD 429) blocks or stalls ingest | Per-source isolation (`source_stats.sources.<name>.status`), retries with backoff honouring `Retry-After`, client-side NVD pacing, NVD skipped for the rest of a run after 3 consecutive failures, 24 h CVE cache, bounded windows (KEV 30 days, GHSA 7 days / 100 items); NVD API key from Key Vault, sent only as a header | Secure defaults, secrets protection |
