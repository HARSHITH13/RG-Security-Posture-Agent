# RG+ Security Posture Agent — Design Pack

Derived from `context/` (hackathon brief, brief screenshots, starter dashboard template) and the workspace ST011 baseline (`.github/instructions/`).

The documents follow this order: **requirements → architecture → decisions → detailed design → plan → backlog**.

| # | Document | Purpose |
|---|----------|---------|
| 1 | [01-requirements-analysis.md](./01-requirements-analysis.md) | Functional/non-functional requirements, traceability to brief and judging criteria, assumptions, open questions |
| 2 | [02-architecture.md](./02-architecture.md) | One-page sketch, context/container/component views, key flows, security architecture, deployment topology |
| 3 | [03-detailed-design.md](./03-detailed-design.md) | Data model, graph model and queries, API and MCP contracts, scanner rules, ingest and classification, matching, scoring, chat copilot |
| 4 | [04-implementation-plan.md](./04-implementation-plan.md) | Repository layout, workstreams, phased plan (36–48 h), test strategy, Definition of Done, risks |
| 5 | [05-backlog.md](./05-backlog.md) | Launch requirement coverage (9A) and what remains before the first customer release |
| 6 | [06-threat-model.md](./06-threat-model.md) | STRIDE threat model of the product itself, mapped to ST011 controls |
| ADR | [adr/](./adr/) | Graph store, hosting, identity and access, LLM usage, code-source access |

## Confirmed technology decisions

| Concern | Decision |
|---------|----------|
| Backend | Python 3.12, FastAPI, SQLAlchemy 2 + Alembic, Pydantic v2 |
| Frontend | React 18 + TypeScript (Vite), rebuilt from the starter template (same layout, tokens, sections) |
| Graph and data store | Azure Database for PostgreSQL Flexible Server: relational tables behind a graph API (recursive CTEs), Row-Level Security for tenant isolation |
| LLM | Siemens SDC LLM Gateway (OpenAI-compatible API, API key in Key Vault), see ADR-004 |
| Hosting | Azure App Service (Linux container: SPA + API + MCP) and Azure Functions (ingest, scan worker, matcher) on the same dedicated plan |
| IaC and CI | Terraform (`terraform_prj/`) and Azure DevOps pipelines with the mandated lint stage |
| Identity | Microsoft Entra ID (OIDC auth code + PKCE, BFF pattern), app roles Viewer / Scanner / Admin, OBO for agents |
