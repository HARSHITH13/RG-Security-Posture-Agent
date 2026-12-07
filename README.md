# RG+ Security Posture Agent

Scans RG+ code for ST011 / OWASP issues, builds a component inventory, ingests daily security news (The Hacker
News + NVD / OSV / CISA KEV), matches advisories to the inventory and scores posture per module.
Design: [docs/](docs/README.md).

**Status: Phase 0 + Phase 1 (Demo 1).** The core engines, Postgres schema with RLS, CLI, regression gate, the
Terraform skeleton and the Siemens iX frontend (mock mode) are in place. The REST API, auth, graph and MCP come in
Phases 2–3 ([implementation plan](docs/04-implementation-plan.md)).

## Layout

| Path | Contents |
|------|----------|
| `backend/app/engines/scanner` | safe extractor, module discovery, analyzers (Semgrep rule pack, secrets, config/IaC, manifests), orchestrator |
| `backend/app/engines/inventory` | manifest/lockfile parsers (npm, PyPI, Maven, NuGet, Go, Docker, CI, manual inventory), purl utils |
| `backend/app/engines/ingest` | feed fetch/dedupe, CVE extraction, NVD/OSV/KEV enrichment, rule classifier |
| `backend/app/engines/matching` | candidate index, `univers` version ranges, confidence ladder, deterministic reasons |
| `backend/app/engines/scoring` | heatmap cells, posture score, readiness (`backend/config/scoring.yaml`) |
| `backend/app/db` | Alembic migration 001 (schema, RLS, roles), RLS-scoped sessions, repositories |
| `backend/rules` | rule catalog, Semgrep rules, ST011 / OWASP-CWE maps, aliases, EOL runtimes |
| `backend/fixtures` | recorded THN feed + NVD / OSV / KEV snapshots (fixture mode) |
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

Live ingest (`uv run rgsec ingest`) calls the THN RSS feed, NVD, OSV and CISA KEV over HTTPS. Ingest runs are
idempotent per run key (default: the UTC date).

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
