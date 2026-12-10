# RG+ Security Posture Agent

Scans RG+ code for ST011 / OWASP issues, builds a component inventory, ingests daily vulnerability advisories (The
Hacker News RSS, CISA KEV, GitHub reviewed advisories; CVE enrichment from NVD / OSV / CISA KEV), matches advisories
to the inventory and scores posture per module.
Design: [docs/](docs/README.md).

**Status: Phases 0–2 done (Demo 2), Phase 3 in progress.** Engines, Postgres with RLS, CLI, regression gate, REST API
(dev auth stub), live Siemens iX dashboard, queue workers, chat copilot and the relationship graph (graph updater,
blast radius, attack paths, who-to-notify) are in place. Entra sign-in, ARM onboarding and MCP are next
([implementation plan](docs/04-implementation-plan.md)).

## Layout

| Path | Contents |
|------|----------|
| `backend/app/engines/scanner` | safe extractor, module discovery, analyzers (Semgrep rule pack, secrets, config/IaC, manifests), orchestrator |
| `backend/app/engines/inventory` | manifest/lockfile parsers (npm, PyPI, Maven, NuGet, Go, Docker, CI, manual inventory), purl utils |
| `backend/app/engines/ingest` | advisory sources (THN RSS, CISA KEV, GHSA), dedupe incl. cross-source by CVE, CVE extraction, NVD/OSV/KEV enrichment, rule classifier |
| `backend/app/engines/matching` | candidate index, `univers` version ranges, confidence ladder, deterministic reasons |
| `backend/app/engines/scoring` | heatmap cells, posture score, readiness (`backend/config/scoring.yaml`) |
| `backend/app/db` | Alembic migrations (001 schema, RLS, roles; 002 graph indexes), RLS-scoped sessions, repositories |
| `backend/app/services` | use cases shared by API, CLI and workers (jobs, chat, drafts, graph updater, GraphService) |
| `backend/rules` | rule catalog, Semgrep rules, ST011 / OWASP-CWE maps, aliases, EOL runtimes |
| `backend/fixtures` | recorded THN feed, KEV catalogue, GHSA advisories page + NVD / OSV snapshots (fixture mode) |
| `samples/sample-repo` | synthetic, intentionally vulnerable repo (fake credentials) used by the regression gate |
| `frontend` | React + Siemens iX dashboard ([frontend/README.md](frontend/README.md)) |
| `terraform_prj` | Terraform skeleton, OPA policy (`policies/main.rego`) |

## Local setup (≈ 10 min)

Prerequisites: Python 3.12, [uv](https://docs.astral.sh/uv/), Docker Desktop, Semgrep (`uv tool install semgrep`,
or Docker is used automatically), Node 20+.

```powershell
# 1. Local secrets (never committed; .env is gitignored). Generates a random local Postgres password.
$b = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
"RGSEC_PG_OWNER_PASSWORD=$(([Convert]::ToBase64String($b)) -replace '[+/=]','x')" | Set-Content -Encoding ascii .env
"RGSEC_PG_PORT=55432" | Add-Content -Encoding ascii .env   # use 5432 if that port is free

# 2. Postgres, Redis, Azurite
docker compose up -d

# 3. Backend
cd backend
uv sync
uv run rgsec db upgrade                       # migrations + rules / OWASP / ST011 reference data
```

## Demo 1

```powershell
cd backend
uv run rgsec ingest --fixture                  # 9 feed items -> 8 advisories (1 duplicate), enriched + classified
uv run rgsec scan ..\samples\sample-repo       # 44 findings, 21 components, matches computed
uv run rgsec posture                           # score, readiness, heatmap for rg-local
uv run rgsec posture --rg rg-other             # different RG scope -> no rows (RLS)
uv run rgsec scan ..\samples\sample-repo       # incremental re-scan: unchanged files carried forward
uv run rgsec scan <path> --no-db               # engines only, no database
```

Live ingest (`uv run rgsec ingest`) pulls three advisory sources over HTTPS: the THN RSS feed, CISA KEV entries added in
the last 30 days and GitHub reviewed advisories published in the last 7 days (npm, PyPI, Maven, NuGet, Go). CVEs are
enriched from NVD, OSV and CISA KEV. Choose sources with `RGSEC_INGEST_SOURCES='["thn","kev","ghsa"]'` and tune the
windows with `RGSEC_KEV_LOOKBACK_DAYS` / `RGSEC_GHSA_LOOKBACK_DAYS`; `RGSEC_GITHUB_TOKEN` (optional) raises the GitHub
rate limit. A KEV/GHSA entry whose CVEs already have an advisory (e.g. a THN report) is skipped as a cross-source
duplicate, and one failing source does not fail the run (see `stats.sources` in `/api/ingest/runs`). Ingest runs
are idempotent per run key (default: the UTC date).

NVD allows only 5 requests / 30 s without an API key, so NVD lookups are paced (≈6.5 s each) and CVE facts are reused
for 24 h (`RGSEC_CVE_CACHE_HOURS`). Optional but recommended: request a free key at
<https://nvd.nist.gov/developers/request-an-api-key> and set `RGSEC_NVD_API_KEY=<key>` in `.env` (never commit it;
Key Vault in Azure) for ≈10× faster first runs. After 3 consecutive NVD failures the run continues without NVD
(`stats.enrichment.nvd_disabled`); those CVEs are retried on the next run.

Frontend (mock data): `cd frontend; npm install; npm run dev:mock`.

## Demo 2: API + live dashboard (Phase 2)

```powershell
# Local-only dev settings (appended to the gitignored .env). The dev auth stub is one fixed local user and is
# refused unless RGSEC_ENVIRONMENT=dev. Without it every /api call returns 401 (Entra sign-in arrives in Phase 3).
@"
RGSEC_ENVIRONMENT=dev
RGSEC_AUTH_MODE=dev
RGSEC_SCAN_LOCAL_ROOT=$((Resolve-Path samples).Path)
RGSEC_INGEST_FIXTURE_MODE=true
"@ | Add-Content -Encoding ascii .env

cd backend; uv run uvicorn app.main:app --port 8000      # API on http://localhost:8000 (/healthz, /api/openapi.json)
cd frontend; npm run dev                                 # SPA on http://localhost:5173, proxies /api to :8000
```

In the dashboard use **Scan** with kind `local` and ref `sample-repo` (paths must stay inside
`RGSEC_SCAN_LOCAL_ROOT`), then **Ingest**. Manual ingest is limited to one run per 15 minutes.

API contract: `uv run rgsec openapi` writes `backend/openapi.json`; `npm run gen:api` regenerates
`frontend/src/api/schema.gen.ts`. A unit test fails when the committed contract drifts from the code.

### Copilot chat (SDC LLM Gateway)

Add `RGSEC_LLM_API_KEY=<key>` to `.env` (never commit it; Key Vault in Azure). Optional: `RGSEC_LLM_CLASSIFY_MODEL`
(default `gpt-5-mini`), `RGSEC_LLM_CHAT_MODEL` (default `gpt-5.4`). Without a key the product still works: slash
commands are deterministic, free text falls back to the rule-based top-risks answer, and advisories keep their rule
classification. Every LLM call is logged in `llm_call` (model, prompt version, tokens, estimated cost; never the prompt
text) and stops at the monthly budget in `backend/config/llm.yaml`.

Chat commands: `/summarize-posture`, `/top-risks`, `/zero-days`, `/todays-advisories`, `/findings [APP|DEP|CFG|module]`,
`/draft-ticket`. Answers cite only ids returned by the tools; anything else is dropped by the citation validator.
**Create draft ticket** saves a draft; **Create ticket** (Scanner role) sends it to Azure Boards when
`RGSEC_ADO_ORG`, `RGSEC_ADO_PROJECT` and `RGSEC_ADO_PAT` are set, otherwise it records a `stub-ado:` reference.

### Remote sources

Scan kind `github` accepts `owner/repo` or `https://github.com/owner/repo` (public repos need no token;
`RGSEC_GITHUB_TOKEN` for private ones). Kind `azure` accepts `https://dev.azure.com/org/project/_git/repo` and uses
`RGSEC_ADO_PAT` (Code: Read). Only github.com / dev.azure.com hosts are fetched; the archive is streamed to a temp
directory, size-capped, scanned and deleted. Code is never stored.

### Queue workers (Azure Functions)

By default jobs run in-process. To run them through Storage queues and the Functions workers (as in Azure):

```powershell
Copy-Item backend\functions\local.settings.example.json backend\functions\local.settings.json   # gitignored
cd backend\functions; ..\.venv\Scripts\Activate.ps1; func start                                    # needs Azurite
# API in queue mode (second terminal)
cd backend; $env:RGSEC_DISPATCH_MODE='queue'; $env:RGSEC_STORAGE_CONNECTION='UseDevelopmentStorage=true'
uv run uvicorn app.main:app --port 8000
```

Workers: `scan_worker` (`scan-jobs`), `ingest_worker` (`ingest-jobs`), `match_worker` (`match-jobs`) and the
`ingest_daily` timer (05:30 UTC). Queue messages carry ids only and are validated strictly; failed messages are
retried 3 times, then moved to the poison queue. In Azure the API and workers use `RGSEC_STORAGE_ACCOUNT_URL` with
Managed Identity instead of a connection string.

### Relationship graph (Phase 3.5 / 3.6)

Every match job (after each scan and ingest) rebuilds the tenant graph (`graph_node` / `graph_edge`) from the
relational tables: `contains`, `linked_to`, `depends_on`, `runs_or_uses`, `has`, `violates`, `maps_to`, `affects`,
`identifies`, `classified_as`, `owns`. Disappeared nodes and edges get `valid_to` instead of being deleted, so
`GET /api/graph?at=<timestamp>` shows history. Rebuild by hand with `uv run rgsec graph`.

| Endpoint | Purpose |
|----------|---------|
| `GET /api/graph?focus=advisory:<id>\|cve:<CVE>\|component:<purl@version>\|rg:<arm id>&depth=2&at=` | overview, or the neighbourhood of a focus node (≤ `limit` nodes, `truncated` counts the rest) |
| `GET /api/graph/blast-radius?advisory=<id>` or `?cve=<CVE>` | affected components, modules, repos, resources, RGs, owning teams, paths with edge evidence |
| `GET /api/graph/attack-paths?rg=<id>` | internet-facing resource running a vulnerable component, with a data store in the same RG |

Owners come from the `ownership` table, the RG tag `owner` and the `owner` of manual inventory entries. Manual
inventory entries (`rgplus-inventory.yaml`) also accept `internet_facing: true` and `data_store: true|false`
(databases and caches such as PostgreSQL or Redis default to data stores). Azure resources from ARM onboarding
(Phase 3.4) will carry these flags automatically.

## Tests and gates

```powershell
cd backend
uv run pytest                 # unit + rule fixtures + RLS integration (needs compose Postgres) + regression gate
uv run ruff check app tests
uv run mypy app
```

- **Rule fixtures**: every Semgrep rule has ≥ 2 positive and ≥ 2 negative annotated fixtures (`tests/rules/fixtures`).
- **Regression gate**: `tests/regression/expected.yaml` holds the ground truth for the sample repo and fixture feed,
  written from the seeding intent. Gate: precision ≥ 0.85, recall ≥ 0.80 (`RGSEC_MIN_PRECISION`, `RGSEC_MIN_RECALL`).
- **Isolation**: `tests/integration/test_rls.py` checks RG scoping, cross-tenant reads/writes, missing-context deny,
  append-only audit and the role grants.
- **Graph**: `tests/integration/test_graph.py` covers attack paths, blast radius with owners, RG / tenant scoping,
  idempotent refresh and history (`at=`).
- **Self-scan**: the product scans itself with 0 open high/critical findings; intentional test data is suppressed
  inline (`rgsec:ignore <RULE> <reason>`) and recorded as `suppressed`.

## Security notes (ST011 baseline)

- Postgres access uses parameterised SQL only; every transaction runs as a least-privilege role (`rgsec_app` /
  `rgsec_ingest`) with `FORCE ROW LEVEL SECURITY` on tenant + RG. Missing context returns no rows.
- Snippets are masked for secrets and truncated to 160 characters; scanned code is not retained (archives are
  extracted to a temp dir with zip-slip / symlink / size / member-count guards and deleted).
- Feed XML is parsed with `defusedxml`; summaries are stripped of HTML and truncated to 600 characters with
  attribution. External HTTP uses TLS verification, timeouts and retries.
- Logs pass through a redaction processor (authorization, cookies, tokens, passwords, JWT / GitHub token patterns).
- Production credentials come from Managed Identity / Key Vault; the local `.env` is for development only.

## Deploy (skeleton)

```powershell
./scripts/deploy.ps1 -Env dev -SubscriptionId <subscription-guid>   # needs az login + terraform
```

Creates the resource group, Log Analytics, Application Insights and Key Vault. App Service, Functions, PostgreSQL,
Redis, Storage and the Entra app follow in Phase 3/4. The LLM is the external SDC LLM Gateway (API key in Key Vault).
