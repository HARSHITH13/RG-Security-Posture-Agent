# ADR-002 — Hosting: App Service (web) + Azure Functions (workers) on one dedicated Linux plan

- **Status:** Accepted
- **Date:** 2026-12-03

## Context
We need to host:
- an interactive web tier (SPA, REST API, chat, MCP streamable HTTP, OIDC BFF);
- background work: daily ingest (timer), scans (up to 10 min, CPU-heavy, needs Semgrep and gitleaks binaries), matching and graph updates (queue-driven), retention purge.

Launch requirements: a container image, IaC, one-command deploy, and observability. The team chose App Service + Functions over Container Apps.

## Options considered
1. **Functions Flex Consumption** for workers. No custom containers, so Semgrep/gitleaks binaries are awkward. Cold starts. Execution limits need tuning.
2. **Functions Elastic Premium (EP1)** with a container. Works, but adds a second plan (≈ +US$150/month).
3. **Functions on the same App Service Plan (dedicated) as the web app, both as containers from one image.** Unbounded execution with Always On. One bill. Same image and dependencies. Scale out the plan as needed.

## Decision
Option 3. One Linux **P1v3** plan (dev can use B2/B3) hosts:
- `app-rgsec-web`: container target `web` (Gunicorn + Uvicorn workers, FastAPI). Serves the React build and mounts MCP at `/mcp`.
- `func-rgsec`: container target `func` (Azure Functions Python v2 programming model), triggers: timer, storage queue.

One multi-stage `Dockerfile` builds both targets from the same source tree and lockfile.

## Consequences
- ✅ Meets "container image + IaC + one command". No timeout limits for scans. Shared code means the CLI, API and worker run the same scanner engine.
- ✅ Simple networking and Managed Identity per app.
- ⚠️ Web and workers share plan capacity. A heavy scan can slow the API. Mitigations: scan concurrency = 1 per instance (`FUNCTIONS_WORKER_PROCESS_COUNT`, `batchSize=1`), and plan autoscale on CPU. Backlog: move workers to their own plan or to Container Apps Jobs when load grows.
- ⚠️ App Service streamable HTTP for MCP needs response buffering off and suitable idle timeouts. Verified in the spike (Phase 0).
