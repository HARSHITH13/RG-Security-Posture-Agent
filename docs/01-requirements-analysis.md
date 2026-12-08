# 01 — Requirements Analysis

## 1. Problem in one sentence

RG+ has no single live view of its security exposure. The product continuously scans RG+ code and Azure estate, correlates it with daily vulnerability reports (The Hacker News, CISA KEV and GitHub advisories, enriched from open CVE sources), shows the result as a permission-aware heatmap and relationship graph, and answers questions through a grounded chat copilot and an MCP server.

**Success criterion (brief section 2):** an engineer opens one screen and, in under one minute, sees (a) the weakest areas, (b) which of today's advisories touch RG+, and (c) a remediation plan from chat.

## 2. Stakeholders and personas

| Persona | Goal | Typical role |
|---------|------|--------------|
| Security lead (e.g. "Sarah") | Posture across all RG+ RGs, today's zero-days, most violated ST011 rules | Viewer (+ Reader on many RGs) |
| Engineer / tech lead (e.g. "Dev") | Findings in own module, remediation steps, draft ticket | Viewer / Scanner (+ Reader on own RG) |
| Platform admin | Onboard tenant, manage service identities, retention, LLM settings | Admin |
| Pipeline / other AI agent | Check exposure, blast radius, trigger scan | Service identity or OBO via MCP |
| Judge / auditor | Evidence of scans, ingest, audit trail | Viewer |

## 3. Functional requirements

IDs are referenced throughout the design and the test plan.

### 3.1 Heatmap and dashboard (brief section 3.1, section 5)
| ID | Requirement |
|----|-------------|
| FR-HM-1 | Heatmap rows = 4 areas (APP, DEP, CFG, THREAT); columns = RG+ modules/services in the user's scope. The CFG key comes from the brief but is shown as **SECRETS/CRYPTO** ("Secrets, crypto & misconfiguration") because it covers hard-coded credentials (OWASP A07), weak crypto/TLS (A02) and insecure defaults (A05), not only config files |
| FR-HM-2 | Each cell has status Compliant / At risk / Gap (and N/A when no data) plus a numeric score |
| FR-HM-3 | Clicking a cell drills down to the underlying findings or matches |
| FR-DB-1 | Posture score + readiness status (Healthy / Watch / At risk) |
| FR-DB-2 | KPI cards: open findings, advisories today, zero-day matches, components tracked |
| FR-DB-3 | Open findings table sortable/filterable by severity and area |
| FR-DB-4 | Daily feed with OWASP + zero-day tags, attribution and link-out (no full article) |
| FR-DB-5 | Component ↔ advisory matches table (component, version, module, advisory, confidence, reason) |
| FR-DB-6 | Controls: choose source (local / GitHub / Azure DevOps), run scan, trigger ingest (role-gated) |
| FR-DB-7 | OWASP coverage and "most violated ST011 rules" charts (brief section 4) |
| FR-DB-8 | Ingest health banner: failed or stale ingest visible on dashboard (9A Reliability) |

### 3.2 Vulnerability intelligence (brief section 3.2)
| ID | Requirement |
|----|-------------|
| FR-IN-1 | Daily pull from the advisory sources (configurable via `RGSEC_INGEST_SOURCES`, default all three): The Hacker News RSS (news), the CISA KEV catalogue (entries added in the last 30 days) and GitHub-reviewed security advisories (GHSA, last 7 days, npm/PyPI/Maven/NuGet/Go only); manual trigger via `POST /api/ingest`. One unavailable source does not fail the run |
| FR-IN-2 | Never re-store a seen item (idempotent on canonical URL / GUID). A KEV/GHSA entry whose CVEs are all already covered by another advisory (e.g. a THN report) is dropped as a cross-source duplicate |
| FR-IN-3 | Store URL, title, summary, published, first_seen, CVE ids, OWASP 2021 category, zero-day/actively-exploited flag, severity, affected products |
| FR-IN-4 | Classification by rules then LLM; explicit handling for reports without a CVE |
| FR-IN-5 | Respect the source: feed only, conditional GET, cache, low rate |
| FR-IN-6 | Enrich CVE facts from NVD, CISA KEV, OSV, GitHub Advisories (enrichment, not replacement). NVD is enrichment-only (not an advisory source) |

### 3.3 Inventory and matching (brief section 3.3)
| ID | Requirement |
|----|-------------|
| FR-MA-1 | Inventory from manifests/lockfiles, runtimes, databases, web servers, CI tools, Azure resources, and a manual inventory file |
| FR-MA-2 | Each match shows component, version, report, confidence, reason |
| FR-MA-3 | Re-match automatically after each ingest without rescanning code |
| FR-MA-4 | Version-aware: use fixed version from report/enrichment to decide affected / not affected |
| FR-MA-5 | Zero-day matches are visible immediately (KPI + heatmap + notification) |

### 3.4 Chat copilot (brief section 3.4)
| ID | Requirement |
|----|-------------|
| FR-CH-1 | Side panel with context chip, slash commands, action buttons (template style) |
| FR-CH-2 | Answers only from stored scan results and reports; cites rule ids, files, report links |
| FR-CH-3 | Slash commands `/summarize-posture`, `/top-risks`, `/todays-advisories`, `/draft-ticket` |
| FR-CH-4 | Remediation plans as numbered steps with suggested owners |
| FR-CH-5 | Read-only by default; write actions are drafts that need human confirmation |
| FR-CH-6 | Separates "Confirmed in code" from "Advisory match: verify version" |

### 3.5 Code sources (brief section 3.5)
| ID | Requirement |
|----|-------------|
| FR-SRC-1 | Localhost folder |
| FR-SRC-2 | GitHub repo (URL or owner/repo), public or private |
| FR-SRC-3 | Azure DevOps repo in the RG+ dev project |
| FR-SRC-4 | Tokens never stored, logged or shown in the UI |

### 3.6 Onboarding and access (brief section 3.6)
| ID | Requirement |
|----|-------------|
| FR-ID-1 | Entra ID sign-in, OIDC auth code + PKCE; no manual tenant/subscription id entry |
| FR-ID-2 | List subscriptions/RGs the signed-in user can read, by calling ARM as the user |
| FR-ID-3 | User selects RGs; product reads resources (App Service, Functions, SQL, AKS, VMs, Storage…) with runtime/version |
| FR-ID-4 | User links a code source to the chosen RGs; first scan runs; dashboard opens scoped |
| FR-ID-5 | All data (RG list, graph, findings, chat) filtered by user's Azure role assignments |
| FR-ID-6 | App roles: Viewer (read), Scanner (scan, ingest), Admin (administration) |
| FR-ID-7 | Azure DevOps repos listed via the same Entra sign-in; GitHub via GitHub App/OAuth |
| FR-ID-8 | User tokens in session only; server secrets in Key Vault |
| FR-ID-9 | Tenant id on every record |

### 3.7 Relationship graph (brief section 3.7)
| ID | Requirement |
|----|-------------|
| FR-GR-1 | One graph with the 14 relationship types in the brief |
| FR-GR-2 | Blast radius of an advisory/CVE: every RG, repo, module affected |
| FR-GR-3 | Attack path: internet-facing resource → vulnerable component → data store with a finding |
| FR-GR-4 | Who to notify (Team owns repo/RG) |
| FR-GR-5 | Edges carry confidence, version evidence, source, first_seen, last_seen; history retained |
| FR-GR-6 | Incremental updates after each scan and ingest |
| FR-GR-7 | Every query permission-filtered |
| FR-GR-8 | Relationships view: focus on advisory / RG / component, show neighbours and paths |

### 3.8 MCP (brief section 3.8)
| ID | Requirement |
|----|-------------|
| FR-MCP-1 | Tools: get_posture_summary, get_heatmap, list_findings, list_advisories, check_exposure, get_blast_radius, scan_source, draft_remediation |
| FR-MCP-2 | Read tools for authenticated agents; scan_source/ingest need Scanner |
| FR-MCP-3 | OBO for user-delegated agents; service identity with fixed roles for pipelines |
| FR-MCP-4 | Advisory text returned labelled as untrusted data |
| FR-MCP-5 | Every call logged with caller identity |
| FR-MCP-6 | Transports: stdio (local) and streamable HTTP (remote) |

### 3.9 Standards (brief section 4)
| ID | Requirement |
|----|-------------|
| FR-ST-1 | Each finding maps to an ST011 rule id and OWASP 2021 category |
| FR-ST-2 | Dashboard shows most violated ST011 rules |

## 4. Non-functional requirements (brief section 9A + workspace ST011 baseline)

| ID | Area | Requirement | Target / acceptance |
|----|------|-------------|---------------------|
| NFR-SEC-1 | Identity | Entra sign-in, app roles, no stored user tokens | Token absent in DB, logs, graph (automated grep test) |
| NFR-SEC-2 | Multi-tenancy | Tenant id on every row; cross-tenant read impossible | Postgres RLS + negative tests |
| NFR-SEC-3 | Secrets | Key Vault only; none in repo, logs, UI | gitleaks in CI, log redaction filter |
| NFR-SEC-4 | Input validation | Allowlist validation server-side; parameterized SQL; path normalisation | Product passes its own scan |
| NFR-SEC-5 | Transport | TLS 1.2+ everywhere; certificate validation on | `https_only`, min TLS in IaC |
| NFR-SEC-6 | Cookies | `Secure`, `HttpOnly`, `SameSite=Lax`; no sensitive data in URLs | Security headers test |
| NFR-REL-1 | Ingest | Idempotent, retried (exp. backoff), monitored; failure visible on dashboard | `ingest_run` status + alert |
| NFR-PERF-1 | Scan | Mid-size repo (≈200k LOC, ≈5k files) < 10 min | Timed in CI on sample repo |
| NFR-PERF-2 | Graph | Graph queries p95 < 2 s | Depth-limited CTE, indexes, perf test |
| NFR-PERF-3 | Dashboard | First meaningful paint of overview < 3 s | One aggregated `/api/overview` call |
| NFR-OBS-1 | Observability | Structured logs, metrics, traces; audit trail of who scanned/queried/asked | App Insights + `audit_event` table |
| NFR-TST-1 | Testing | Unit tests for rules and matching; regression against seeded sample repo in CI | Precision/recall gate |
| NFR-DEP-1 | Deployment | Terraform + container image; one-command deploy | `./deploy.ps1` / `make deploy` |
| NFR-DATA-1 | Scanned code | Not kept longer than needed; snippets truncated; secrets masked | Work dir deleted after scan; snippet ≤ 160 chars |
| NFR-LLM-1 | LLM | Minimum context; no customer code to model without tenant approval; log model, prompt version, cost | `llm_call` table |
| NFR-LIC-1 | Licences | List third-party licences; respect Hacker News terms (headline, short summary, link, attribution) | `THIRD_PARTY_LICENSES.md`, SBOM |
| NFR-USA-1 | Usability | One-minute time to insight; accessible (keyboard, aria), dark/light | Usability walkthrough in demo |

## 5. Traceability to judging criteria

| Criterion (weight) | Requirements that score it | Design lever |
|--------------------|---------------------------|--------------|
| Detection quality (15%) | FR-HM-*, FR-ST-*, NFR-TST-1 | Own rule pack with positive/negative fixtures, context-aware severity, suppressions, precision/recall gate |
| Vuln intel and matching (15%) | FR-IN-*, FR-MA-* | Multi-source enrichment, purl/CPE normalisation, `univers` version ranges, deterministic reasons |
| Graph model (15%) | FR-GR-* | Typed nodes/edges with evidence + temporal validity; blast-radius and attack-path queries |
| Access and onboarding (10%) | FR-ID-* | BFF + MSAL, ARM-as-user, RLS on allowed RG set |
| Dashboard and usability (15%) | FR-DB-*, FR-HM-*, FR-GR-8 | Template layout preserved, drill-down everywhere, graph focus view |
| Chat copilot and MCP (10%) | FR-CH-*, FR-MCP-* | Shared tool layer for chat and MCP, citation validator, draft-then-confirm |
| Engineering and launch readiness (15%) | NFR-* | Terraform, ADO pipeline lint stage, App Insights, Key Vault, RLS tests |
| Innovation (5%) | — | Posture trend, KEV + EPSS prioritisation, CycloneDX SBOM export, "what changed since yesterday", Teams digest |

## 6. Domain model derived from the brief

```
Tenant ─contains→ Subscription ─contains→ ResourceGroup ─contains→ AzureResource ─runs/uses→ Component
Repository ─linked_to→ ResourceGroup        Repository ─contains→ Module ─depends_on→ Component
Module ─has→ Finding ─violates→ ST011Rule   Finding ─maps_to→ OwaspCategory
Advisory ─affects→ Component (confidence, reason)   Advisory ─identifies→ CVE   Advisory ─classified_as→ OwaspCategory
Team ─owns→ Repository | ResourceGroup
```

Derived entities that the brief implies but does not name: `ScanRun`, `IngestRun`, `CodeSource`, `Suppression`, `Draft` (ticket/PR), `AuditEvent`, `LlmCall`, `PostureSnapshot` (trend).

## 7. Key observations from the starter template

- Layout: purple nav rail | main column | "Ask Claude" chat panel. Keep it; rename the panel to "Ask Copilot" (we use the Siemens SDC LLM Gateway).
- The template's `loadData()` already defines the JSON shapes for `/api/overview`, `/api/findings`, `/api/matches`, `/api/advisories`, `/api/graph`, `/api/me`, `/api/resource-groups`, `/api/onboard`. We keep these shapes so the template and our React rebuild agree.
- The template assumes "Tokens stay on the server as environment variables". The brief (section 3.6) requires session-only user tokens and Key Vault server secrets. **The design follows the brief.**
- Graph rendering uses 4 columns (advisory | component | module/resource | repo/RG/finding). Our `/api/graph` returns nodes with `type` and edges with `rel` plus evidence, so this layout still works. Paths are highlighted server-side.
- Template ST011 mappings (e.g. debug mode → ST011-1025) are placeholders. Mapping is configuration (`rules/st011-map.yaml`) and must be confirmed against the real ST011 list.

## 8. Assumptions

| # | Assumption |
|---|------------|
| A1 | Organisers provide an Entra tenant, app registration rights, sandbox subscription with 4–6 RGs, three test users with different Reader assignments |
| A2 | The seeded sample repo includes flaws in all four areas and a manual inventory file |
| A3 | Only the ST011 rule-id list may be shared. Rule texts are summarised internally |
| A4 | An SDC LLM Gateway API key is available to the team and the gateway is reachable from the App Service egress |
| A5 | "Module" = a top-level deployable unit in a repo (detected from manifests, or declared in `.rgsec.yaml`) |
| A6 | Recorded fixtures for all advisory sources (THN feed, KEV catalogue, GHSA page) and enrichment APIs are available as offline fallback |

## 9. Open questions (to raise with organisers)

1. Is commercial use of The Hacker News RSS permitted? (Licensing: link-out + attribution only until confirmed. CISA KEV is US-government public data and GHSA is CC-BY-4.0, so the product keeps working with THN disabled via `RGSEC_INGEST_SOURCES`.)
2. Official ST011 rule-id list and short titles. Confirm template ids (3010, 3020, 5010, 8025, 2025, 1040).
3. Is code-snippet sharing with the SDC LLM Gateway acceptable per tenant? (Default: off. Current approval: advisory text + finding metadata only.)
4. Ticketing target for confirmed drafts: Azure Boards (default) or GitHub Issues?
5. Is a GitHub App installable on the organiser's GitHub org, or only PAT/OAuth?
