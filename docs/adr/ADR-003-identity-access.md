# ADR-003 — Identity, access and multi-tenancy

- **Status:** Accepted
- **Date:** 2026-12-03

## Context
Brief section 3.6 / section 3.8 / section 9A: Entra sign-in (OIDC auth code + PKCE), data filtered by the user's Azure role assignments, app roles Viewer/Scanner/Admin, no stored user tokens, server secrets in Key Vault, tenant id on every record, agents act via OBO or a service identity with fixed roles. Installing the product must not widen anyone's access.

## Decision

### Sign-in: Backend-for-Frontend (BFF)
- A multi-tenant Entra app registration (`signInAudience = AzureADMultipleOrgs`) with a **certificate** credential stored in Key Vault.
- FastAPI handles `/auth/login` and `/auth/callback` with MSAL Python (`ConfidentialClientApplication`, `initiate_auth_code_flow` = PKCE + state + nonce).
- The browser holds only an opaque `__Host-sid` cookie (`Secure; HttpOnly; SameSite=Lax; Path=/`).
- The MSAL token cache is serialised, AES-GCM-encrypted (key from Key Vault) and stored in Redis under the session id with TTL ≤ 8 h. It is deleted on logout. It is never written to Postgres, the graph, logs or telemetry. This is the "session" from the brief.
- Requested delegated scopes: `openid profile offline_access`, `https://management.azure.com/user_impersonation`. ADO (`499b84ac-1321-427f-aa17-267ca6975798/user_impersonation`) is requested incrementally when the user picks Azure DevOps.

### Authorisation: two independent gates
1. **Capability** = app role from the `roles` claim: `Viewer` (read), `Scanner` (scan, ingest, confirm drafts), `Admin` (tenant settings, service principals, retention, LLM settings). No role means no access (deny by default).
2. **Data scope** = RGs the user can read in ARM. Computed by calling ARM **as the user** (`GET /subscriptions`, then `GET /subscriptions/{id}/resourcegroups`). Cached in the session for 10 min, refreshable. The product never uses its own identity to list customer RGs, so access cannot widen.

### Multi-tenancy
- `tenant_id` = Entra `tid` of the caller. It is on every row of every table. Shared reference data (advisories, CVEs, OWASP, ST011) uses a reserved system tenant id and is readable by all through an explicit RLS policy.
- Postgres RLS: `tenant_id = current_setting('app.tenant_id')::uuid`. Scoped tables (`resource`, `repository`, `module`, `finding`, `match`, `graph_node`, `graph_edge` …) also require `rg_ids && current_setting('app.allowed_rgs')::uuid[]`.
- The DB session sets `SET LOCAL app.tenant_id / app.allowed_rgs` per transaction from `RequestContext`. The app role is `NOBYPASSRLS` and not the owner. Migrations run as a separate owner role.

### Agents (MCP)
- **Delegated:** the agent obtains a token for `api://rgsec/.default` (scope `Posture.Read`, `Posture.Scan`) for the user. The backend performs **OBO** to ARM to derive allowed RGs. Roles come from the user's token.
- **App-only (pipelines):** service principal / managed identity with app roles assigned. An Admin maps it to a fixed RG list (`service_scope` table). It never gets more than the RGs the Admin can read.
- Every MCP call writes `audit_event(actor_oid, actor_type, tool, args_hash, scope, result_count)`.

### GitHub
- Preferred: **GitHub App** (read-only `contents`, `metadata`), installed by the org. Private key in Key Vault. Short-lived installation tokens are minted per fetch and never persisted.
- Alternative: GitHub OAuth app sign-in; the user token lives in the session only.

## Consequences
- ✅ Satisfies all identity requirements. Two-user demo shows different RG lists naturally (ARM answers differently per user).
- ✅ RLS means a forgotten `WHERE tenant_id` cannot leak data.
- ⚠️ Background jobs (scan worker, matcher) have no user token. They run with system privileges **within one tenant** (`SET app.tenant_id`, `app.allowed_rgs = ALL` for that tenant). They never read across tenants, and they never call ARM. ARM inventory refresh happens on user activity, or with an Admin-consented service principal (backlog).
- ⚠️ RG permission changes take effect within ≤ 10 min (cache TTL). A "Refresh access" button forces re-evaluation.
