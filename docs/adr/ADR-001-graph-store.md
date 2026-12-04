# ADR-001 — Graph store: PostgreSQL relational tables behind a graph API

- **Status:** Accepted
- **Date:** 2026-12-03
- **Deciders:** Team (backend, security, data/AI)

## Context
The brief (section 3.7) requires one graph of how RG+ fits together. It must answer blast radius, attack path and who-to-notify queries in under 2 s. Edges must carry evidence and history, the graph must update incrementally, and every query must be filtered by the caller's permissions. The brief allows a graph database or relational tables behind a graph API, and the choice must be justified on query needs, cost, Azure hosting and operations.

Expected scale per tenant: ≈ 10³–10⁵ nodes (RGs, resources, repos, modules, components, findings, advisories, CVEs), ≈ 10⁵–10⁶ edges, traversal depth ≤ 6.

## Options

| Criterion | PostgreSQL Flexible (recursive CTE) | Cosmos DB for Apache Gremlin | Neo4j (Aura / self-hosted) |
|-----------|-------------------------------------|------------------------------|-----------------------------|
| Query needs (≤ 6 hops, path, filters) | Recursive CTE with cycle detection, `pg_trgm` search. Adequate at this scale | Native traversal | Best-in-class Cypher |
| Permission filtering | **Row-Level Security** on `tenant_id` and `rg_ids`, enforced by the DB | App-side only; partition key per tenant | App-side only (RBAC in Enterprise edition) |
| One store for findings, advisories, audit and graph | **Yes**: transactional upsert of findings and edges together | No: needs a second store | No: needs a second store |
| Azure hosting and identity | First-party PaaS, Entra auth, MI, Terraform `azurerm` | First-party, but Gremlin API has limited ecosystem/drivers | Aura is a marketplace/3rd-party service; self-host = ops burden |
| Cost (dev) | ~US$15–30/month (B1ms/B2s) | RU-based, 400 RU/s minimum per container; harder to predict | Aura Pro priced per GB; licence for Enterprise features |
| Operations | Backups, PITR, HA built in; team already knows SQL | Gremlin skills rare; RU tuning | New skill + separate backup/HA story |
| Temporal history | `valid_from` / `valid_to` columns, simple | Manual | Manual |

## Decision
Use **Azure Database for PostgreSQL Flexible Server**. Nodes and edges live in `graph_node` and `graph_edge` tables, exposed only through a `GraphService` (graph API). Traversals use depth-limited recursive CTEs. Tenant and RG isolation use RLS.

## Consequences
- ✅ One transactional store. Findings and their graph edges are written atomically, so the incremental update needs no cross-store consistency work.
- ✅ Defence-in-depth tenant isolation that is testable at DB level.
- ✅ Lowest cost and ops burden on Azure. Fits Terraform and Entra-only auth.
- ⚠️ Deep, unbounded traversals are slower than in a native graph DB. Mitigations: depth cap 6, `CYCLE` clause, composite indexes, a precomputed `component_exposure` materialised view, and p95 measured in CI against a synthetic 1M-edge dataset.
- ⚠️ Cypher-style exploration for analysts is not available. `GraphService` is an interface (`GraphStore` port), so a Neo4j or Cosmos Gremlin adapter can be added later without changing callers. Recorded in the backlog.
- Revisit if p95 > 2 s at real scale, or if traversal depth/pattern needs grow (e.g. arbitrary path search across tenants for MSSP use).
