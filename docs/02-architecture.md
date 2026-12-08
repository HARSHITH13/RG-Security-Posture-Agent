# 02 — Architecture

## 1. One-page sketch

```mermaid
flowchart LR
  subgraph Users
    U[Engineer / Security lead<br/>Browser]
    AG[Other AI agent<br/>MCP client]
    CLI[rgsec CLI<br/>localhost scan + stdio MCP]
  end

  subgraph Entra[Microsoft Entra ID]
    OIDC[OIDC + PKCE<br/>App roles: Viewer/Scanner/Admin]
  end

  subgraph Azure[Azure — product RG]
    subgraph ASP[App Service Plan Linux P1v3]
      WEB[Web App container<br/>FastAPI: SPA + /api + /mcp + /auth<br/>BFF session, OBO]
      FN[Function App container<br/>ingest timer · scan worker · matcher · graph updater · retention]
    end
    PG[(PostgreSQL Flexible<br/>relational + graph tables<br/>Row-Level Security)]
    RD[(Azure Cache for Redis<br/>server-side sessions, TTL)]
    ST[(Storage<br/>queues + ephemeral code blobs, 1-day lifecycle)]
    KV[Key Vault<br/>GitHub App key, ADO service PAT, session key, LLM API key]
    AI[App Insights + Log Analytics]
    ACR[Container Registry]
  end

  subgraph External[External sources — read-only]
    THN[The Hacker News RSS<br/>advisory source]
    NVD[NVD API<br/>enrichment]
    KEV[CISA KEV<br/>advisory source + enrichment]
    OSV[OSV.dev<br/>enrichment]
    GHSA[GitHub Advisories<br/>advisory source + enrichment]
    GH[GitHub repos]
    ADO[Azure DevOps repos + Boards]
    ARM[Azure Resource Manager<br/>as signed-in user]
    LLMGW[SDC LLM Gateway<br/>OpenAI-compatible, API key]
  end

  U -- HTTPS cookie --> WEB
  AG -- HTTPS bearer --> WEB
  CLI -- HTTPS bearer --> WEB
  WEB <--> OIDC
  WEB --> ARM
  WEB --> GH & ADO
  WEB --> PG & RD & ST & LLMGW
  ST -- queue --> FN
  FN --> PG & LLMGW
  FN --> THN & NVD & KEV & OSV & GHSA
  WEB & FN --> AI
  WEB & FN -. MI .-> KV
```

**Core idea:** one backend, one shared **tool layer** (posture, findings, advisories, exposure, blast radius, scan, draft). The REST API, the chat copilot and the MCP server all call that layer, so they share one permission check, one audit trail and one way of producing results.

## 2. Architectural principles

1. **Access follows the user.** The product never widens access. Every read is filtered by `tenant_id` and the caller's allowed RG set, which comes from ARM as that user. Postgres RLS enforces this as defence in depth.
2. **Deterministic first, LLM second.** Detection, matching, scoring and graph queries are deterministic and testable. The LLM classifies public advisory text and writes chat answers from retrieved facts. It never decides on its own whether something is affected.
3. **Evidence everywhere.** Each finding, match and edge carries `source`, `confidence`, `evidence` and `first_seen`/`last_seen`.
4. **Incremental by design.** Ingest → re-match only new advisories. Scan → re-match only changed inventory. Graph upserts with temporal validity.
5. **Ephemeral customer code.** Code is fetched, scanned and deleted. Only file path, line, rule and a truncated, masked snippet are kept.
6. **Secure defaults (ST011).** Deny by default, server-side authorisation, parameterised SQL, Key Vault for secrets, no secrets in logs, TLS everywhere.

## 3. System context (C4 L1)

| Actor / system | Interaction | Trust |
|----------------|-------------|-------|
| Browser user | Dashboard, chat, onboarding | Authenticated (Entra) |
| AI agent / pipeline | MCP over streamable HTTP (OBO or service principal) | Authenticated (Entra bearer) |
| Developer laptop | `rgsec` CLI: local scan, uploads results; stdio MCP | Authenticated (device code / az login) |
| Entra ID | OIDC, app roles, OBO | Trusted IdP |
| ARM | Subscriptions, RGs, resources as the user | Trusted, user-scoped |
| GitHub / Azure DevOps | Repo archive fetch; Boards work item on confirmed draft | Trusted, token-scoped |
| THN, KEV, GHSA (advisory sources); NVD, OSV (enrichment) | Advisory and CVE data | **Untrusted content** |
| SDC LLM Gateway | Classification + answer composition | Siemens-internal, API key (Key Vault). Advisory text and finding metadata only, no code |

## 4. Containers (C4 L2)

| Container | Tech | Responsibilities | Scales by |
|-----------|------|------------------|-----------|
| **Web App** (`rgsec-web`) | FastAPI + Uvicorn/Gunicorn, React build served as static files, MCP SDK (streamable HTTP mounted at `/mcp`) | Auth (BFF), session, REST API, chat orchestration, MCP server, onboarding, ARM inventory, repo fetch → blob, enqueue jobs, drafts | App Service instances (stateless; session in Redis) |
| **Function App** (`rgsec-func`) | Azure Functions Python v2 model, same container image base | `ingest_daily` (timer 05:30 UTC + queue for manual trigger), `scan_worker` (queue), `match_worker` (queue), `graph_updater` (queue), `retention_purge` (timer), `digest` (timer, bonus) | Queue length; dedicated plan, no timeout cap |
| **PostgreSQL Flexible** | PG 16, Entra auth (MI), `pg_trgm`, RLS | System of record: tenants, inventory, findings, advisories, matches, graph nodes/edges, runs, audit, drafts | Vertical; read replica later |
| **Redis** | Azure Cache for Redis (TLS only) | Encrypted server-side session (user tokens, allowed-RG cache), rate-limit counters. TTL = session lifetime | — |
| **Storage** | Queues: `scan-jobs`, `match-jobs`, `graph-jobs`, `ingest-jobs`. Blob: `code-staging` (lifecycle delete 1 day; deleted explicitly after scan) | Decoupling and ephemeral code staging | — |
| **Key Vault** | RBAC mode | GitHub App private key, ADO service PAT (optional fallback), session encryption key, Entra client credential (certificate), SDC LLM Gateway API key | — |
| **SDC LLM Gateway** (external) | OpenAI-compatible `/v1/chat/completions`; `LLM_CLASSIFY_MODEL` (default `gpt-5-mini`), `LLM_CHAT_MODEL` (default `gpt-5.4`) | Structured classification; grounded answer composition | Gateway rate limits |
| **App Insights / Log Analytics** | OpenTelemetry distro | Logs, traces, metrics, alerts, workbook | — |

## 5. Components inside the backend (C4 L3)

```mermaid
flowchart TB
  subgraph Edge[Interfaces]
    REST[REST routers /api/*]
    AUTH[Auth router /auth/*<br/>MSAL confidential client, PKCE]
    MCP[MCP server /mcp + stdio]
    CHAT[Chat orchestrator]
  end
  subgraph Core[Shared tool layer — app/services]
    CTX[RequestContext<br/>tenant, principal, roles, allowed_rgs]
    POS[PostureService]
    FND[FindingService]
    ADV[AdvisoryService]
    EXP[ExposureService check_exposure]
    GRA[GraphService blast_radius / attack_path / notify]
    SCN[ScanService enqueue + source connectors]
    DRF[DraftService draft → confirm]
    AUD[AuditService]
  end
  subgraph Engines[Engines — pure, unit-tested]
    SE[Scanner engine<br/>rule pack, Semgrep OSS, gitleaks, manifest parsers]
    INV[Inventory builder<br/>manifests, ARM, manual file → purl/CPE]
    ING[Ingest pipeline<br/>fetch → dedupe → extract → enrich → classify]
    MAT[Matcher<br/>purl/CPE + version ranges → confidence + reason]
    SCO[Scoring<br/>cell status, posture, readiness]
  end
  subgraph Adapters
    ARMA[ARM client as user]
    GHA[GitHub adapter]
    ADOA[ADO adapter]
    FEED[Source clients THN RSS / KEV / GHSA<br/>+ NVD/KEV/OSV enrichment]
    LLM[LLM gateway<br/>prompt registry, cost log, redaction]
    REPO[(Repositories / SQLAlchemy + RLS session)]
  end
  REST & MCP & CHAT --> CTX --> POS & FND & ADV & EXP & GRA & SCN & DRF
  CHAT --> LLM
  POS & FND & ADV & EXP & GRA & DRF --> REPO
  SCN --> GHA & ADOA
  SE & INV & ING & MAT & SCO --> REPO
  ING --> FEED & LLM
  AUTH --> ARMA
  Core --> AUD
```

## 6. Key runtime flows

### 6.1 Sign-in and onboarding (FR-ID-*)

```mermaid
sequenceDiagram
  autonumber
  participant B as Browser (SPA)
  participant W as Web (BFF)
  participant E as Entra ID
  participant A as ARM
  participant R as Redis
  B->>W: GET /auth/login
  W->>E: authorize (code + PKCE, scopes: openid profile offline_access, ARM user_impersonation)
  E-->>B: redirect /auth/callback?code
  B->>W: /auth/callback
  W->>E: redeem code (client cert from Key Vault)
  W->>R: store encrypted token cache under session id (TTL 8h)
  W-->>B: Set-Cookie sid (Secure, HttpOnly, SameSite=Lax)
  B->>W: GET /api/me → {name, upn, roles, tenant}
  B->>W: GET /api/resource-groups
  W->>A: list subscriptions + RGs (user token)
  A-->>W: only RGs user can read
  W->>R: cache allowed_rgs (10 min)
  B->>W: POST /api/onboard {rgs, kind, ref, branch}
  W->>W: verify every rg ∈ allowed_rgs, role ≥ Scanner
  W->>A: list resources in RGs (+ runtime/version props)
  W->>W: upsert inventory + graph (tenant, sub, rg, resources)
  W->>W: create code_source, link repo→rgs, enqueue first scan
  W-->>B: 202 {scan_id}
```

### 6.2 Scan (FR-SRC-*, FR-HM-*)

1. `POST /api/scan {kind, ref, branch}` → validate (allowlisted host patterns, owner/repo regex, branch regex) → check Scanner role and that the source is linked to an allowed RG.
2. **Fetch inside the web process using the session token** (token never leaves the process):
   - Azure DevOps: Entra token for ADO resource (`499b84ac-…/.default`) from the session → Git Items API `$format=zip`.
   - GitHub: GitHub App installation token (key in Key Vault) or user OAuth token from session → `GET /repos/{o}/{r}/zipball/{ref}`.
   - Localhost: not fetched by the server. The `rgsec` CLI scans locally with the same engine and uploads **results only** (`POST /api/scan-results`). In local dev mode the server may read a folder under an allowlisted root (`SCAN_LOCAL_ROOT`) after path normalisation.
3. Archive is streamed into `code-staging/{tenant}/{scan_id}.zip` (encrypted at rest, lifecycle 1 day). Message `{tenant_id, scan_id, blob}` goes on `scan-jobs`. No token is included.
4. `scan_worker` extracts to a temp dir (zip-slip guarded, size/file-count caps), runs the analyzers in parallel (process pool) and persists the results, then **deletes the blob and the temp dir in `finally`**.
5. Inventory delta → `match-jobs`; findings and modules → `graph-jobs`. Posture snapshot recorded.

### 6.3 Daily ingest and incremental match (FR-IN-*, FR-MA-*)

```mermaid
sequenceDiagram
  participant T as Timer 05:30 UTC / POST /api/ingest
  participant F as ingest_daily
  participant S as Sources
  participant DB as Postgres
  participant L as SDC LLM Gateway
  participant M as match_worker
  T->>F: start (ingest_run row: running, idempotency key = date)
  F->>S: GET THN RSS (If-None-Match / If-Modified-Since)
  F->>S: GET CISA KEV catalogue (entries added in last 30 days)
  F->>S: GET GitHub reviewed advisories (published in last 7 days)
  F->>S: enrich CVEs (NVD, KEV, OSV, GHSA) — cached 24 h
  F->>F: cross-source dedupe by CVE (THN > KEV > GHSA)
  F->>DB: insert new advisories ON CONFLICT (url_hash) DO NOTHING
  F->>F: rules classifier (OWASP, zero-day, severity, products)
  F->>L: LLM classifier for unresolved fields (headline + summary only)
  F->>DB: update advisory, graph nodes Advisory/CVE/OWASP
  F->>M: enqueue new advisory ids
  M->>DB: match new advisories × all tenant inventories
  M->>DB: upsert matches + Advisory-affects-Component edges
  M-->>DB: zero-day match → notification + KPI
  F->>DB: ingest_run: succeeded / failed (+ error class)
```

Retries: Functions retry policy (exponential, 5 attempts) plus a per-source circuit breaker. Each source is isolated: one failing source is recorded in `ingest_run.source_stats.sources.<name>.status = failed` while the others continue; the run fails only if every enabled source fails. A failed run sets `ingest_run.status = failed`, which `/api/overview` exposes as `ingest_health` for the dashboard banner. An App Insights alert also fires.

### 6.4 Chat (FR-CH-*)

```
question → intent router (slash command → fixed tool plan | free text → LLM function-calling over read-only tools)
         → tools run with the user's RequestContext (RLS-filtered)
         → evidence bundle (ids, files, links; advisory text wrapped as untrusted data)
         → LLM composes answer (prompt vN), JSON with sections confirmed[] / advisory_matches[] / plan[] / citations[]
         → citation validator drops any id not present in the evidence bundle
         → response + audit_event + llm_call (model, prompt_version, tokens, cost)
```

### 6.5 MCP

- **Remote:** `/mcp` streamable HTTP. Bearer token audience `api://rgsec`. Delegated tokens (agent acting for a user) go through **OBO** to ARM to compute allowed RGs. App-only tokens (pipelines) map to a `service_principal_scope` row that an Admin manages, with a fixed RG list and roles.
- **Local:** `rgsec mcp --stdio` proxies tool calls to the remote API with the developer's own token (device code / `az login`). `scan_source` with a local path runs the scanner locally.
- Same tool layer, same audit, same RLS.

## 7. Security architecture

| Control | Implementation |
|---------|----------------|
| Authentication | MSAL Python confidential client (certificate credential in Key Vault), auth code + PKCE, `state` + `nonce`, BFF so the browser never holds tokens |
| Session | Opaque `sid` cookie (`Secure; HttpOnly; SameSite=Lax; __Host-` prefix). Server-side session in Redis, AES-GCM encrypted with a Key Vault key, idle timeout 30 min, absolute timeout 8 h |
| CSRF | SameSite plus a double-submit token header on state-changing requests |
| Authorisation | App roles from the `roles` claim (Viewer/Scanner/Admin). Data scope = ARM-readable RGs. Both checked server-side in a FastAPI dependency |
| Tenant isolation | `tenant_id` column on every table. RLS policies `USING (tenant_id = current_setting('app.tenant_id')::uuid)`. App DB role is not table owner and has no `BYPASSRLS` |
| RG scoping | Per-transaction `SET LOCAL app.allowed_rgs = '{…}'`. Scoped tables carry `rg_ids uuid[]`. RLS adds `rg_ids && allowed_rgs` |
| Secrets | Key Vault references in App Settings. Managed Identity for Postgres, Storage, Redis (Entra), Key Vault. The SDC LLM Gateway API key is a Key Vault reference. No connection-string secrets |
| Logging hygiene | Structlog JSON. Redaction processor for tokens, `Authorization`, `ghp_`, `pat`, JWT patterns. No request bodies of `/auth/*` |
| Untrusted content | Advisory text is HTML-stripped, length-capped and stored as data. Rendered escaped. Sent to the LLM inside delimited `<untrusted_advisory>` blocks with a system instruction to ignore embedded instructions. Write tools are not exposed to the LLM |
| Write actions | Only `create_draft`. Confirmation is a separate authenticated POST by a human with Scanner role, plus a CSRF token |
| Code handling | Zip-slip and symlink guards, max archive 500 MB / 50k files, scanner runs with no network egress beyond needed |
| Supply chain | Pinned deps with hashes (`uv lock` / `pip-compile --generate-hashes`), `package-lock.json`, Dependabot/Renovate, image signed, SBOM published |
| Network | HTTPS only, TLS 1.2+, FTPS disabled, Postgres/KV/Storage firewalls (private endpoints in backlog) |
| Headers | CSP (`default-src 'self'`; no inline script), HSTS, X-Content-Type-Options, frame-ancestors none, Referrer-Policy |

## 8. Deployment topology

```
rg-rgsec-<env>
├── asp-rgsec (Linux P1v3)  ── app-rgsec-web (container, MI)  ── func-rgsec (container, MI)
├── acr-rgsec              ── image rgsec:<git-sha> (web and func targets of one Dockerfile)
├── psql-rgsec (Flexible, Entra-only auth, PG16, B2s→GP)
├── redis-rgsec (Basic C0 dev / Standard C1 prod, TLS)
├── strgsec (queues + code-staging with lifecycle rule)
├── kv-rgsec (RBAC; includes llm-api-key for the external SDC LLM Gateway)
├── log-rgsec + appi-rgsec (+ alerts, workbook)
└── Entra app registration (azuread provider): redirect URIs, app roles, API scope, ARM/ADO delegated permissions
```

**One-command deploy:** `./scripts/deploy.ps1 -Env dev` (or `make deploy ENV=dev`). It runs `terraform apply`, then `az acr build`, then `alembic upgrade` (run as a one-off container) and an app restart. The Azure DevOps pipeline runs the same steps after the mandated lint stage.

## 9. Quality attribute tactics

| Attribute | Tactic |
|-----------|--------|
| Scan < 10 min | Parallel analyzers. Skip vendored/generated/binary files. Incremental: file hash cache per repo, so only changed files are re-scanned on later scans |
| Graph < 2 s | Depth-limited recursive CTE (≤ 6 hops), composite indexes `(tenant_id, src_id, rel)` and `(tenant_id, dst_id, rel)`, GIN on `rg_ids`, materialised `component_exposure` view refreshed after match |
| Reliability | Queue-based workers with poison queues. Idempotency keys (`ingest_run.run_key`, `scan_run.id`). Outbox for graph updates |
| Observability | OTel traces from web → queue → function (traceparent in message). Custom metrics. Workbook for ingest/scan health |
| Cost | One plan for web and functions. A small model (`gpt-5-mini`) for classification. Cache enrichment for 24 h. Postgres Burstable tier in dev |
| Maintainability | Hexagonal layout (engines pure, adapters isolated). Rule pack as data. OpenAPI-first contract shared with the SPA via generated TS types |
