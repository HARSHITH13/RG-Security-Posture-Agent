# 04 — Implementation Plan

## 1. Repository layout

```
rgsec/
├── README.md                         # setup in < 10 min (local mock → local full → Azure)
├── THIRD_PARTY_LICENSES.md           # generated (pip-licenses, license-checker)
├── .gitleaks.toml                    # extends default; allowlists ${var.*}, @Microsoft.KeyVault(
├── .rgsec.yaml                       # self-scan config (the product passes its own scan)
├── Dockerfile                        # multi-stage: base → web (SPA build + API) | func
├── Makefile / scripts/deploy.ps1     # one-command deploy
├── backend/
│   ├── pyproject.toml, uv.lock       # pinned + hashes
│   ├── app/
│   │   ├── main.py                   # FastAPI app, security headers, routers, MCP mount
│   │   ├── auth/                     # msal_flow.py, session.py (Redis, AES-GCM), deps.py (RequestContext, roles)
│   │   ├── api/                      # overview, findings, advisories, matches, scan, ingest, chat, graph, onboard, drafts, me
│   │   ├── mcp/                      # server.py (FastMCP tools), stdio.py
│   │   ├── services/                 # shared tool layer (posture, findings, advisories, exposure, graph, scan, drafts, audit)
│   │   ├── engines/
│   │   │   ├── scanner/              # orchestrator, extract.py (zip-slip guard), modules.py, analyzers/{semgrep,secrets,config,manifests}
│   │   │   ├── inventory/            # parsers/*, arm_mapper.py, manual_inventory.py, purl/cpe utils
│   │   │   ├── ingest/               # feed.py (THN RSS), sources.py (KEV + GHSA sources), pipeline.py (multi-source + cross-source dedupe), enrich.py (NVD/KEV/OSV), transport.py, classify_rules.py, classify_llm.py
│   │   │   ├── matching/             # candidates.py, versions.py (univers), matcher.py, reasons.py
│   │   │   └── scoring/              # cells.py, posture.py
│   │   ├── adapters/                 # arm.py, github.py, ado.py, blob.py, queue.py, llm/gateway.py
│   │   ├── db/                       # models.py, rls.py (SET LOCAL), repositories/*, migrations/ (alembic)
│   │   └── observability/            # otel.py, logging.py (redaction), audit.py
│   ├── functions/                    # function_app.py: ingest_daily, ingest_manual, scan_worker, match_worker, graph_updater, retention_purge, digest
│   ├── rules/                        # semgrep/*.yaml, config_rules.yaml, st011-map.yaml, owasp-cwe-map.yaml, aliases.yaml
│   ├── prompts/                      # classify_advisory/v1.md(+schema.json), chat_answer/v1.md, extract_products/v1.md
│   ├── config/scoring.yaml
│   └── tests/
│       ├── unit/                     # rules (fixtures per rule), matching, versions, classification, scoring, redaction
│       ├── integration/              # API + Postgres (testcontainers), RLS isolation, graph queries, MCP contract
│       ├── regression/               # seeded sample repo → golden findings/matches; precision/recall gate
│       ├── perf/                     # graph p95 on synthetic 500k edges; scan time on mid-size repo
│       └── fixtures/                 # thn feed xml, kev catalogue + ghsa advisories page, nvd/osv json snapshots, sample inventories
├── cli/                              # rgsec CLI (scan local, upload, mcp --stdio) — reuses backend engines
├── frontend/
│   ├── package.json, package-lock.json
│   ├── src/{api (generated types), components, features/{overview,heatmap,findings,matches,graph,feed,chat,onboarding}, mocks (MSW sample data)}
│   └── tests/ (vitest + Playwright smoke)
├── terraform_prj/                    # IaC (path mandated by lint-pipeline instructions)
│   ├── main.tf, variables.tf, outputs.tf, providers.tf (azurerm, azuread)
│   ├── modules/{app_service, functions, postgres, redis, storage, keyvault, monitoring, entra_app}   # no LLM module: SDC LLM Gateway is an external service
│   ├── policies/main.rego            # OPA/Conftest
│   └── sentinel/{sentinel.hcl, main.sentinel}
├── pipelines/
│   ├── azure-pipelines.yml           # stages: lint → test → build → deploy(dev) → smoke
│   └── templates/
│       ├── stages/lint-stage.yml     # per .github/instructions/lint-pipeline.instructions.md
│       └── scripts/{sfera-st011-checks.sh, owasp-top10-checks.sh, gitleaks-scan.sh, conftest-policy-check.sh}
└── docs/                             # this design pack, ADRs, architecture sketch, backlog, demo evidence
```

## 2. Team and workstreams (4–5 people)

| Workstream | Owner profile | Scope |
|------------|---------------|-------|
| WS1 Platform and identity | Backend + OAuth/OIDC | FastAPI skeleton, BFF auth, sessions, RequestContext, RLS, ARM inventory, onboarding, MCP auth/OBO, Terraform, pipeline |
| WS2 Scanner and inventory | Security engineer | Rule pack + fixtures, scanner orchestrator, secrets/config/manifest analyzers, module discovery, inventory normalisation, severity logic |
| WS3 Intelligence and matching | Data/AI | Feed ingest, enrichment clients, rule + LLM classifiers, matcher, versions, reasons, graph updater, blast radius / attack path |
| WS4 Frontend | Frontend | React rebuild of template, onboarding wizard, relationships view, chat panel, mock mode |
| WS5 Copilot and quality (shared/5th) | AI + QA | LLM gateway, chat orchestrator, citation validator, drafts, regression/perf tests, demo script, evidence |

## 3. Phased plan (36–48 h)

The brief notes that the launch track needs 36–48 h, or two phases with graph and Entra work second. The plan keeps a **demoable product at the end of every phase**.

### Phase 0 — Foundations (H0–H3)
| # | Task | WS | Output |
|---|------|----|--------|
| 0.1 | Repo scaffold, pre-commit (ruff, mypy, gitleaks), uv lock, package-lock | 1 | Builds locally |
| 0.2 | OpenAPI contract v0 from section 3 of 03-detailed-design.md. Generate TS types | 1,4 | `openapi.json` frozen for the template shapes |
| 0.3 | Postgres schema + Alembic migration 001 + RLS policies + roles (`rgsec_owner`, `rgsec_app`, `rgsec_ingest`) | 1 | `docker compose up` (pg, redis, azurite) |
| 0.4 | Load sample repo + THN fixture feed. Write the ground-truth file `tests/regression/expected.yaml` from the organisers' seeded issue list | 5 | Regression baseline |
| 0.5 | Spikes (1 h, time-boxed): MCP streamable HTTP on App Service; MSAL OBO to ARM; `univers` range eval for npm/pypi/maven | 1,3 | Go/no-go notes |
| 0.6 | Terraform skeleton + `deploy.ps1` against sandbox (empty app) | 1 | Infra lives early: no surprises at H40 |

**Exit:** local stack up, contract agreed, the empty app deploys to Azure.

### Phase 1 — Core engines, no auth (H3–H14)
| # | Task | WS | Depends |
|---|------|----|---------|
| 1.1 | Safe extractor + module discovery + file classifier | 2 | 0.1 |
| 1.2 | Rule pack v1 (22 rules, see section 5.2 of 03-detailed-design.md) with fixtures and unit tests | 2 | 1.1 |
| 1.3 | Secrets analyzer (gitleaks + entropy/placeholder filter) + snippet masking | 2 | 1.1 |
| 1.4 | Manifest/lockfile parsers → component_use (npm, pypi, maven, nuget, go, docker, CI) + DEP rules | 2 | 1.1 |
| 1.5 | Scan orchestrator (parallel), fingerprinting, persist, incremental cache | 2 | 1.2–1.4, 0.3 |
| 1.6 | Feed fetch + dedupe + CVE extraction + ingest_run tracking (fixture mode) | 3 | 0.3 |
| 1.7 | Enrichment clients NVD/KEV/OSV (+ cached fixtures for tests) | 3 | 1.6 |
| 1.7a | Additional advisory sources: CISA KEV (recent entries) and GitHub reviewed advisories (GHSA) as primary sources, per-source isolation and stats, cross-source CVE dedupe, recorded fixtures | 3 | 1.7 |
| 1.8 | Rule classifier (CWE→OWASP, keywords, KEV, CVSS) + no-CVE path | 3 | 1.7 |
| 1.9 | Matcher (candidates, univers ranges, confidence ladder, reasons) + unit tests | 3 | 1.4, 1.7 |
| 1.10 | Scoring (cells, posture, readiness) from config | 3 | 1.5, 1.9 |
| 1.11 | React shell from template: rail, KPIs, heatmap + drill, findings, matches, feed (MSW mock) | 4 | 0.2 |

**Exit (Demo 1):** `rgsec scan ./sample-repo` + `rgsec ingest --fixture` produce findings, advisories and matches in the DB. The regression test runs in CI with a first precision/recall number.

**Status (2026-12-07):** Phase 0 and Phase 1 are done (commit `484bd98`; 65 backend tests, ruff, mypy, frontend build and vitest are green). These Phase 0 items carry over:

| Carry-over | Closed by |
|------------|-----------|
| 0.2 `openapi.json` not generated yet. SPA types in `frontend/src/api/types.ts` are hand-written | 2.1: export `openapi.json` from FastAPI, generate the TS types from it |
| 0.5 Spike go/no-go notes not written | Before Phase 3 (`docs/spikes.md`) |
| 0.6 Sandbox deploy of the empty app not verified | Early in Phase 2: run `scripts/deploy.ps1` against the sandbox |

**Status (2026-12-07, later):** Phase 2 tasks 2.1–2.8 are implemented and verified locally (Demo 2): REST API with the
dev auth stub, live SPA, Storage-queue dispatch with Functions workers (`scan_worker`, `ingest_worker`, `match_worker`,
`ingest_daily`), GitHub / Azure DevOps archive fetch, SDC LLM Gateway + LLM classifier, chat with citation validator
and human-confirmed drafts (Azure Boards via PAT, stub when not configured). Deviations from the plan:

- 2.3: the worker fetches the repository archive itself into a temp directory and deletes it after the scan. There
  is no blob staging, so customer code never lands in storage.
- 2.8: Azure Boards uses a PAT until Phase 3 provides the user's delegated token. CSRF on confirm is an interim
  custom-header check until the Phase 3 session-bound token.
- Still open: 0.5 spike notes, 0.6 sandbox deploy.

**Status (2026-12-09):** Phase 3 tasks 3.5 and 3.6 are implemented and verified locally (124 backend tests incl.
`tests/integration/test_graph.py`, frontend vitest/build green). The graph updater runs at the end of every match job
(`app/services/graph_updater.py`, migration 0002) and `GraphService` (`app/services/graph_service.py`) serves
`/api/graph` (focus, depth, `at=`), `/api/graph/blast-radius` and `/api/graph/attack-paths`; the Relationships page
traces in impact direction and shows who to notify. Deviations from the design:

- 3.6: walks are breadth-first in Python, one indexed query per level, driven by `traversal_rule` (same semantics as
  the recursive CTE in 03-detailed-design section 2.3, but with a global visited set instead of per-path arrays, so hub
  nodes cannot blow up path enumeration).
- 3.6: until ARM onboarding (3.4) fills `azure_resource`, resources come from the manual inventory
  (`internet_facing`, `data_store` keys). Attack paths need an internet-facing resource, so the sample repo has none.
- 3.5: CODEOWNERS ownership is not parsed yet (ownership table, RG `owner` tag and inventory `owner` are).
- 3.6: the p95 < 2 s perf test on a synthetic 50k-node tenant is not written yet.
- Next: 3.7 graph UI extras (focus picker, time slider), then 3.1–3.4 once the Entra tenant is available, and 3.9 MCP.

### Phase 2 — API, dashboard and copilot (H14–H24)
| # | Task | WS | Depends |
|---|------|----|---------|
| 2.1 | REST endpoints (overview, findings, advisories, matches, scan, ingest, scans/{id}) with a dev-only stub `RequestContext`. Export `openapi.json` and generate SPA types | 1 | Phase 1 |
| 2.2 | Queue + Functions: scan_worker, ingest_daily/manual, match_worker. Local via Azurite + Functions Core Tools | 1,3 | 2.1 |
| 2.3 | GitHub + ADO fetch adapters (PAT/App for now), blob staging, cleanup | 1 | 2.2 |
| 2.4 | Wire SPA to live API. Source bar, scan/ingest buttons, ingest health banner | 4 | 2.1 |
| 2.5 | LLM gateway for the **SDC LLM Gateway** (OpenAI-compatible `/v1/chat/completions`, API key from Key Vault/`.env`, prompt registry, llm_call log, budget, rule fallback when unconfigured) + LLM classifier v1. See "LLM provider" below | 5 | 0.3 |
| 2.6 | Chat orchestrator: slash commands (deterministic) → free text (function calling) → citation validator → sections | 5 | 2.1, 2.5 |
| 2.7 | Chat panel UI (context chip, slash, plan card, confirmed vs advisory split, draft button) | 4 | 2.6 |
| 2.8 | Drafts (create, confirm dialog). Confirm → ADO work item (stubbed if no Boards access) | 5 | 2.6 |

**Exit (Demo 2): the full original brief works locally.** One screen, insight in under a minute, chat remediation plan.

#### LLM provider: SDC LLM Gateway (replaces Azure OpenAI)

The product uses the Siemens SDC LLM Gateway (`https://llm.sdc.siemens.cloud`, product page `https://sdc.siemens.cloud/products/sdc-llm-gateway`) instead of an Azure OpenAI deployment. See ADR-004.

| Item | Value |
|------|-------|
| API | OpenAI-compatible: `POST {LLM_BASE_URL}/v1/chat/completions`, tool/function calling and JSON output supported. Called with `httpx` (TLS verified, timeouts, retries), no vendor SDK needed |
| Auth | API key as `Authorization: Bearer`. `LLM_API_KEY` comes from Key Vault in Azure and from `.env` locally. Never logged, never committed |
| Models (config) | `LLM_CLASSIFY_MODEL` default `gpt-5-mini`; `LLM_CHAT_MODEL` default `gpt-5.4`. Both must appear in the gateway catalogue (`GET /v1/models`) |
| Data sent | Advisory title + summary and finding/match metadata (ids, rule, severity, path, versions). **No customer code**: `allow_code_snippets_to_llm` stays off |
| No key configured | Rule-only classification and templated slash-command answers (the product still works) |
| Still to confirm | (1) API key issued for the team; (2) gateway reachable from App Service egress (verify with the 0.6 deploy); (3) rate limits / cost per model for the `llm_call` cost estimate |

### Phase 3 — Launch track: identity, graph, MCP (H24–H36)
| # | Task | WS | Depends |
|---|------|----|---------|
| 3.1 | Entra app registration (Terraform `azuread`): app roles, redirect URIs, API scope, delegated ARM/ADO permissions | 1 | 0.6 |
| 3.2 | BFF auth: login/callback/logout, MSAL cache in Redis (encrypted), cookie flags, CSRF | 1 | 3.1 |
| 3.3 | RequestContext from session/bearer. Role gates. ARM RG listing as user. `SET LOCAL` RLS vars. Replace dev stub | 1 | 3.2 |
| 3.4 | Onboarding: `/api/resource-groups`, `/api/onboard`, ARM resource inventory mapper (App Service, Functions, SQL, PG, AKS, VM, Storage, Redis) | 1,2 | 3.3 |
| 3.5 | Graph updater: node/edge upsert with temporal validity, `rg_ids` propagation, ownership (tags, CODEOWNERS, manual) | 3 | Phase 1 |
| 3.6 | GraphService: focus view, blast radius, attack path, who-to-notify + perf test | 3 | 3.5 |
| 3.7 | Relationships view (focus picker, path highlight, edge evidence tooltips, time slider = bonus) | 4 | 3.6 |
| 3.8 | Onboarding wizard + sign-in screen + scope chip (live) | 4 | 3.4 |
| 3.9 | MCP server: 8 tools on the shared services, untrusted labelling, audit. Bearer validation. OBO. service_scope. stdio CLI | 5,1 | 3.3, 3.6 |
| 3.10 | Second-agent demo client (small Python script using `mcp` client SDK) calling check_exposure + get_blast_radius | 5 | 3.9 |

**Exit (Demo 3):** two users see different RG lists. The graph answers blast radius and attack path. A second agent calls MCP.

### Phase 4 — Launch readiness (H36–H44)
| # | Task | WS |
|---|------|----|
| 4.1 | Terraform complete (all modules, MI role assignments, KV refs, diagnostics, alerts). `deploy.ps1` from scratch in a clean subscription | 1 |
| 4.2 | ADO pipeline: lint stage per instructions (ST011 IaC, OWASP, gitleaks, Conftest), then test (unit, integration, regression gate), build + sign image + SBOM, deploy dev, smoke | 1 |
| 4.3 | Observability: OTel, redaction tests, audit coverage, workbook, alerts | 5 |
| 4.4 | Security hardening: headers/CSP, rate limits, problem+json errors, **self-scan of the product = 0 high/critical** | 2 |
| 4.5 | Tenant isolation tests (2 tenants, RLS bypass attempts), token-absence test (grep DB dump + logs for JWT patterns) | 5 |
| 4.6 | Retention purge, code-staging lifecycle, snippet limits verified | 2 |
| 4.7 | Real scan of the organisers' sample repo + one live day of ingest in Azure (evidence screenshots/exports) | 3 |

### Phase 5 — Bonus and demo (H44–H48)
| # | Task |
|---|------|
| 5.1 | Bonus (pick by remaining time): posture trend, CycloneDX SBOM export, KEV/EPSS prioritisation badge, Teams digest of new zero-day matches, "what changed since yesterday" |
| 5.2 | Docs: README (< 10 min setup), architecture sketch export, ADRs final, backlog, licence list |
| 5.3 | Demo recording (≤ 5 min), see section 6 of this plan |

### Critical path
`0.3 schema → 1.4 inventory → 1.9 matcher → 3.5 graph updater → 3.6 graph queries → 3.9 MCP`, plus `3.1 Entra app → 3.2 BFF → 3.3 RLS context`. Entra and graph work start early as spikes (0.5) because the organisers' tenant setup is outside the team's control.

## 4. Test strategy

| Level | What | Tooling | Gate |
|-------|------|---------|------|
| Unit: rules | Each rule: ≥ 2 positive, ≥ 2 negative fixtures. Severity adjustments | pytest, Semgrep `--test` | 100 % rules covered |
| Unit: matching | Version ranges per ecosystem (npm semver, PEP 440, Maven, NuGet), fixed-version logic, confidence ladder, reason text, no-CVE path | pytest + parametrised tables | All pass |
| Unit: ingest | Dedupe idempotency (ingest same feed twice → 0 new), canonical URL, CVE regex, classifier tables, LLM schema fallback, KEV window/GHSA range parsing, cross-source dedupe, one failing source does not fail the run | pytest, recorded fixtures | All pass |
| Unit: scoring | Cell status boundaries, posture cap with zero-day | pytest | All pass |
| Integration | API + Postgres (testcontainers) + Azurite. RLS: tenant A cannot read B (direct SQL with wrong `app.tenant_id` returns 0 rows). RG filter. Role gates (Viewer cannot POST /scan) | pytest + httpx | All pass |
| Graph | Blast radius / attack path on a fixture graph (golden output). Perf p95 < 2 s on synthetic data | pytest-benchmark | p95 < 2 s |
| Regression | Seeded sample repo + THN fixture feed → expected findings/matches (KEV/GHSA sources are covered by unit tests) | pytest | **precision ≥ 0.85, recall ≥ 0.80** (raised as rules mature) |
| Contract | OpenAPI schema test (schemathesis). MCP tool schemas snapshot | schemathesis, pytest | No breaking diffs |
| Security | Self-scan (rgsec on itself), gitleaks, pip-audit/npm audit, token-absence test, header checks | pipeline | 0 high/critical |
| E2E smoke | Playwright: mock-mode load, heatmap drill, chat slash command. Post-deploy: `/healthz`, sign-in page reachable | Playwright | Pass |
| Perf | Scan of a ~200k LOC repo < 10 min (nightly) | pipeline job | < 10 min |

## 5. Definition of Done (per feature)

- [ ] Meets the FR/NFR ids it references; acceptance demo-able
- [ ] Server-side validation (allowlists), parameterised SQL, no secrets in code/logs (ST011 baseline)
- [ ] Permission-scoped (tenant + RG) and role-gated; negative test exists
- [ ] Audit event emitted for user-visible actions
- [ ] Unit/integration tests added; CI green; self-scan clean
- [ ] OpenAPI / MCP schema updated; README/docs touched if behaviour changed

## 6. Demo script (≤ 5 min, maps to judging criteria)

1. **0:00 Sign in as Sarah** → RG picker shows 3 RGs. Sign in as Dev (private window) → 1 RG. *(Access and onboarding)*
2. **0:40 Onboard** Sarah: pick RGs, link the ADO sample repo, scan starts. Show the scan finishing (pre-warmed). *(Code sources)*
3. **1:20 Dashboard:** posture score, readiness, KPI zero-day match = 2, heatmap Gap cell → drill-down to `CFG-SECRET-001 config/db.py:14 ST011-1025`. Most violated ST011 rules. *(Detection, dashboard)*
4. **2:00 Feed + matches:** today's THN items with OWASP/zero-day tags and attribution. Match row with reason "2.14.1 < fixed 2.17.1 (OSV), in CISA KEV". A no-CVE advisory shown as "verify". *(Intel and matching)*
5. **2:40 Relationships:** focus the zero-day advisory → blast radius (RGs, repos, modules, team to notify) → attack path internet-facing App Service → vulnerable lib → RG with PostgreSQL that has a TLS finding. Hover an edge to see evidence. *(Graph)*
6. **3:30 Chat:** `/top-risks` → confirmed vs advisory split with citations. `/draft-ticket` → plan card → "Create draft ticket" → confirmation dialog. *(Copilot)*
7. **4:10 MCP:** second agent terminal calls `check_exposure("example-logging-lib","2.14.1")` and `get_blast_radius("CVE-2026-00002")`. The audit log shows the agent identity. *(MCP)*
8. **4:40 Launch readiness:** pipeline run (lint stage, regression gate), App Insights workbook (ingest health), `deploy.ps1` output. *(Engineering)*

## 7. Risks and mitigations

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| Organiser Entra/app-reg not ready | M | H | Own dev tenant for build. Config-only switch. Mock-user mode for UI work |
| Venue network blocks THN | M | M | Fixture mode (organiser fixture feed), cached enrichment snapshots; KEV and GHSA sources keep ingest running when only THN is unreachable |
| SDC LLM Gateway key, rate limit or reachability from Azure | M | M | Rule-only classification + templated slash answers. LLM optional at runtime. Check reachability during the 0.6 sandbox deploy |
| Semgrep rule false positives | H | M | Fixtures, negative tests, test-file downgrade, regression precision gate, suppressions |
| Graph query slowness | L | M | Depth cap, indexes, materialised exposure view, perf test early |
| MCP streamable HTTP behind App Service | L | M | Spike in Phase 0. Fallback: SSE transport or stdio proxy |
| Scope creep (launch track is large) | H | H | Phase exits are demoable. Bonus only in Phase 5. Unclosed gaps recorded in backlog (scored) |
| Long synchronous repo fetch | M | L | Stream to blob, 202 early, size caps |
