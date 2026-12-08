# 05 — Launch Coverage and Backlog

## 1. Launch requirements (brief section 9A) — coverage status at end of event (planned)

Legend: ✅ closed in the hackathon build · 🟡 partially closed (gap recorded) · ⏭ deferred (in backlog)

| Area | Requirement | Status | How / remaining gap |
|------|-------------|--------|---------------------|
| Identity and access | Entra sign-in, role-filtered data, Viewer/Scanner/Admin, no stored user tokens | ✅ | BFF + MSAL, ARM-as-user RG scope, RLS. Token cache encrypted in Redis with session TTL (session-only) |
| Multi-tenancy | tenant id on every record, no cross-tenant read | ✅ | `tenant_id` + RLS FORCE + isolation tests. 🟡 Per-tenant encryption keys → backlog B-07 |
| Secrets | Key Vault, none in repo/logs/UI | ✅ | MI everywhere, KV refs, gitleaks gate, log redaction |
| Data sources and licensing | THN headline/short summary/link with attribution; open sources for CVE facts | 🟡 | Advisory sources: THN RSS, CISA KEV (public domain), GitHub reviewed advisories (CC-BY-4.0), each with per-source attribution; enrichment from NVD/KEV/OSV/GHSA. THN can be disabled via `RGSEC_INGEST_SOURCES`. **Commercial-use check of THN terms pending legal** (B-01) |
| Reliability | Idempotent, retried, monitored ingest; failure visible | ✅ | run_key idempotency, Functions retry, alert, dashboard banner |
| Performance | Scan < 10 min; graph < 2 s | 🟡 | Measured on sample + synthetic data. Real mid-size RG+ repo benchmark pending (B-09) |
| Observability | Structured logs, metrics, audit trail | ✅ | OTel → App Insights, `audit_event` append-only |
| Testing | Unit tests for rules/matching; regression on seeded repo in CI | ✅ | Precision/recall gate |
| Deployment | IaC + container; one command | ✅ | Terraform + `deploy.ps1`; ADO pipeline |
| Protecting scanned code | Not kept, snippets truncated, passes own scan | ✅ | Ephemeral blob + temp dir, 160-char masked snippets, self-scan gate |
| LLM use | Minimum context, no code without approval, log model/prompt/cost | ✅ | LLM gateway, `allow_code_snippets_to_llm` default off, `llm_call` table |
| Licences and IP | List third-party licences; IP terms | 🟡 | `THIRD_PARTY_LICENSES.md` generated. IP terms are an organiser action (B-02) |

## 2. Backlog before first customer release

Priority: P1 = blocker for first customer, P2 = needed within first quarter, P3 = later.

| ID | Item | Priority | Rationale |
|----|------|----------|-----------|
| B-01 | Legal sign-off on The Hacker News commercial use. If refused, set `RGSEC_INGEST_SOURCES=["kev","ghsa"]` (already supported) and add licensed news feeds | P1 | Licensing (9A) |
| B-02 | Finalise IP ownership and ST011 sharing approval. Replace TBD ST011 ids in `st011-map.yaml` | P1 | Standards alignment |
| B-03 | Private endpoints + VNet integration for Postgres, Redis, Storage, Key Vault. Disable public network access | P1 | Network isolation |
| B-04 | Penetration test and threat-model review by the security owner | P1 | Launch gate |
| B-05 | Admin UI: service principal scopes, retention, LLM settings, suppression approval workflow | P1 | Operability |
| B-06 | Background ARM inventory refresh with a customer-consented read-only identity (Lighthouse / per-tenant SP) instead of on-login refresh only | P2 | Freshness of system inventory |
| B-07 | Per-tenant data encryption keys (CMK) and data export/delete (GDPR) | P2 | Enterprise multi-tenancy |
| B-08 | Move workers to a separate plan or Container Apps Jobs. Scale-out per tenant. Fair-share queueing | P2 | Isolation of web vs scan load |
| B-09 | Performance benchmark on the largest RG+ repos. Tune incremental scanning, Semgrep jobs | P2 | Performance targets |
| B-10 | Reachability analysis (is the vulnerable function called?) to raise match precision | P2 | Detection quality |
| B-11 | Alias dictionary curation workflow (LLM-suggested aliases need human approval) | P2 | Matching quality |
| B-12 | Real-time push (SSE/WebSocket) for zero-day matches; Teams/Slack digest GA | P2 | Time to insight |
| B-13 | GitHub App marketplace listing; worker-side fetch with installation tokens | P2 | Large repo support |
| B-14 | Graph store adapter for Neo4j/Cosmos Gremlin if traversal needs exceed CTE limits (ADR-001 revisit trigger) | P3 | Scalability |
| B-15 | Auto-draft pull requests for dependency bumps (Renovate-style), human-confirmed | P3 | Remediation speed |
| B-16 | Additional ecosystems (Rust, PHP, Ruby, C/C++ via conan/vcpkg) and IaC scanners (Bicep, Helm) | P3 | Coverage |
| B-17 | SPDX export alongside CycloneDX. VEX statements for not_affected verdicts | P3 | Supply-chain transparency |
| B-18 | DR plan: geo-redundant backups, multi-region failover runbook, RPO/RTO definition | P2 | Reliability |
| B-19 | Accessibility audit (WCAG 2.2 AA) and localisation | P3 | Usability |
| B-20 | Named product owner, support model, SLAs, on-call runbooks | P1 | Organisational readiness |
| B-21 | GHSA source pagination (follow `Link` cursors beyond one page of 100) and optional GHSA `malware` advisories; NVD recent-CVE feed as an optional source | P2 | Intelligence coverage |
