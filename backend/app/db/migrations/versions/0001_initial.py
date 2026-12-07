"""Initial schema, RLS policies and roles (03-detailed-design section 1, ADR-003).

Revision ID: 0001
"""
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

TENANT_RG_TABLES = ["resource_group", "azure_resource", "code_source", "repository", "module", "finding",
                    "component_use", "match", "graph_node", "graph_edge"]
TENANT_TABLES = ["subscription", "team", "ownership", "service_scope", "scan_run", "file_hash_cache", "suppression",
                 "posture_snapshot", "draft", "llm_call"]
SHARED_READ = ["advisory", "advisory_cve", "cve", "component", "owasp_category", "st011_rule", "rule", "ingest_run",
               "traversal_rule"]

SCHEMA = r"""
CREATE EXTENSION IF NOT EXISTS pgcrypto;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rgsec_app') THEN CREATE ROLE rgsec_app NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rgsec_ingest') THEN CREATE ROLE rgsec_ingest NOLOGIN; END IF;
END $$;
GRANT rgsec_app TO CURRENT_USER;
GRANT rgsec_ingest TO CURRENT_USER;

-- Session context helpers. Missing context => NULL tenant / empty RG list => no rows (deny by default).
CREATE FUNCTION app_tenant() RETURNS uuid LANGUAGE sql STABLE AS
  $$ SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid $$;
CREATE FUNCTION app_allowed_rgs() RETURNS uuid[] LANGUAGE sql STABLE AS
  $$ SELECT COALESCE(NULLIF(current_setting('app.allowed_rgs', true), '')::uuid[], '{}'::uuid[]) $$;
CREATE FUNCTION app_all_rgs() RETURNS boolean LANGUAGE sql STABLE AS
  $$ SELECT COALESCE(current_setting('app.all_rgs', true), 'off') = 'on' $$;

-- identity / scope
CREATE TABLE tenant (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  settings jsonb NOT NULL DEFAULT '{"allow_code_snippets_to_llm": false, "retention_days": 90}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE subscription (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  arm_id text NOT NULL UNIQUE, name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE resource_group (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  subscription_id uuid REFERENCES subscription(id), arm_id text NOT NULL UNIQUE, name text NOT NULL,
  region text, tags jsonb NOT NULL DEFAULT '{}'::jsonb, rg_ids uuid[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE azure_resource (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  rg_id uuid NOT NULL REFERENCES resource_group(id), arm_id text NOT NULL, type text NOT NULL, name text NOT NULL,
  kind text, sku text, internet_facing boolean NOT NULL DEFAULT false, is_data_store boolean NOT NULL DEFAULT false,
  props jsonb NOT NULL DEFAULT '{}'::jsonb, last_seen timestamptz NOT NULL DEFAULT now(), rg_ids uuid[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, arm_id)
);
CREATE TABLE team (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL, contact text,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);
CREATE TABLE ownership (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  team_id uuid NOT NULL REFERENCES team(id), target_type text NOT NULL CHECK (target_type IN ('repo','rg','module','resource')),
  target_id text NOT NULL, source text NOT NULL CHECK (source IN ('tag','codeowners','manual','inventory')),
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, team_id, target_type, target_id)
);
CREATE TABLE service_scope (
  tenant_id uuid NOT NULL REFERENCES tenant(id), principal_oid text NOT NULL, rg_ids uuid[] NOT NULL,
  roles text[] NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, principal_oid)
);

-- code
CREATE TABLE code_source (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  kind text NOT NULL CHECK (kind IN ('local','github','azure')), ref text NOT NULL, default_branch text,
  rg_ids uuid[] NOT NULL, created_by_oid text,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, kind, ref)
);
CREATE TABLE repository (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  code_source_id uuid NOT NULL REFERENCES code_source(id), display_name text NOT NULL, rg_ids uuid[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, code_source_id)
);
CREATE TABLE module (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  repository_id uuid NOT NULL REFERENCES repository(id), name text NOT NULL, path text NOT NULL, language text,
  assessed_areas text[] NOT NULL DEFAULT '{}', rg_ids uuid[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, repository_id, path)
);
CREATE TABLE scan_run (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  code_source_id uuid NOT NULL REFERENCES code_source(id), branch text, commit_sha text,
  status text NOT NULL CHECK (status IN ('queued','running','succeeded','failed')),
  started_at timestamptz NOT NULL DEFAULT now(), finished_at timestamptz, stats jsonb NOT NULL DEFAULT '{}'::jsonb,
  error_class text, triggered_by_oid text,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE file_hash_cache (
  tenant_id uuid NOT NULL REFERENCES tenant(id), repository_id uuid NOT NULL REFERENCES repository(id),
  path text NOT NULL, sha256 char(64) NOT NULL, last_scan_id uuid REFERENCES scan_run(id),
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, repository_id, path)
);

-- reference data (shared)
CREATE TABLE owasp_category (id text PRIMARY KEY CHECK (id ~ '^A(0[1-9]|10)$'), name text NOT NULL);
CREATE TABLE st011_rule (id text PRIMARY KEY, title text NOT NULL);
CREATE TABLE rule (
  id text PRIMARY KEY, area text NOT NULL CHECK (area IN ('APP','DEP','CFG','THREAT')), title text NOT NULL,
  severity text NOT NULL, owasp_id text REFERENCES owasp_category(id), st011_id text REFERENCES st011_rule(id),
  cwe text, confidence text NOT NULL, remediation text NOT NULL, version int NOT NULL DEFAULT 1
);

-- inventory
CREATE TABLE component (
  tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), purl text NOT NULL UNIQUE, cpe text, ecosystem text NOT NULL,
  name text NOT NULL, aliases text[] NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE component_use (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  component_id uuid NOT NULL REFERENCES component(id), use_key char(64) NOT NULL, version text,
  version_source text NOT NULL CHECK (version_source IN ('lockfile','manifest','arm','manual')),
  module_id uuid REFERENCES module(id), resource_id uuid REFERENCES azure_resource(id), resource_name text,
  owner_team text, direct boolean NOT NULL DEFAULT true, evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
  first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(),
  status text NOT NULL DEFAULT 'present' CHECK (status IN ('present','removed')), rg_ids uuid[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, use_key)
);

-- findings
CREATE TABLE finding (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_run_id uuid NOT NULL REFERENCES scan_run(id), module_id uuid NOT NULL REFERENCES module(id),
  rule_id text NOT NULL REFERENCES rule(id), severity text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  confidence text NOT NULL CHECK (confidence IN ('low','medium','high')), file text NOT NULL, line int NOT NULL,
  snippet varchar(160) NOT NULL DEFAULT '', message text NOT NULL DEFAULT '', fingerprint char(64) NOT NULL,
  evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL CHECK (status IN ('open','fixed','suppressed')),
  first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(), rg_ids uuid[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, module_id, fingerprint)
);
CREATE TABLE suppression (
  tenant_id uuid NOT NULL REFERENCES tenant(id), fingerprint char(64) NOT NULL, reason text NOT NULL,
  created_by_oid text NOT NULL, expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, fingerprint)
);

-- intelligence (shared, written by rgsec_ingest only)
CREATE TABLE advisory (
  tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), source text NOT NULL, url text NOT NULL,
  url_hash char(64) NOT NULL UNIQUE, guid text, title text NOT NULL, summary varchar(600) NOT NULL DEFAULT '',
  published_at timestamptz, first_seen_at timestamptz NOT NULL DEFAULT now(), severity text,
  severity_estimated boolean NOT NULL DEFAULT false, cvss numeric(3,1), owasp_id text REFERENCES owasp_category(id),
  is_zero_day boolean NOT NULL DEFAULT false, actively_exploited boolean NOT NULL DEFAULT false,
  products jsonb NOT NULL DEFAULT '[]'::jsonb, classified_by text NOT NULL DEFAULT 'rules',
  classification_confidence text, enrichment jsonb NOT NULL DEFAULT '{}'::jsonb, last_enriched_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE cve (
  id text PRIMARY KEY CHECK (id ~ '^CVE-\d{4}-\d{4,7}$'), cvss numeric(3,1), epss numeric, kev boolean NOT NULL DEFAULT false,
  kev_added date, cwes text[] NOT NULL DEFAULT '{}', products jsonb NOT NULL DEFAULT '[]'::jsonb,
  sources text[] NOT NULL DEFAULT '{}', refreshed_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE advisory_cve (
  advisory_id uuid NOT NULL REFERENCES advisory(id), cve_id text NOT NULL REFERENCES cve(id),
  PRIMARY KEY (advisory_id, cve_id)
);

-- correlation
CREATE TABLE match (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  advisory_id uuid NOT NULL REFERENCES advisory(id), component_use_id uuid NOT NULL REFERENCES component_use(id),
  confidence text NOT NULL CHECK (confidence IN ('low','medium','high')),
  verdict text NOT NULL CHECK (verdict IN ('affected','not_affected','unknown')), step int NOT NULL,
  reason text NOT NULL, evidence jsonb NOT NULL DEFAULT '{}'::jsonb, is_zero_day boolean NOT NULL DEFAULT false,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','dismissed','resolved')),
  first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(), rg_ids uuid[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, advisory_id, component_use_id)
);

-- graph
CREATE TABLE graph_node (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(), type text NOT NULL,
  natural_key text NOT NULL, label text NOT NULL, props jsonb NOT NULL DEFAULT '{}'::jsonb, rg_ids uuid[] NOT NULL,
  valid_from timestamptz NOT NULL DEFAULT now(), valid_to timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX graph_node_current ON graph_node (tenant_id, natural_key) WHERE valid_to IS NULL;
CREATE TABLE graph_edge (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  src_id uuid NOT NULL REFERENCES graph_node(id), dst_id uuid NOT NULL REFERENCES graph_node(id), rel text NOT NULL,
  confidence text, evidence jsonb NOT NULL DEFAULT '{}'::jsonb, source text NOT NULL,
  first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(),
  valid_from timestamptz NOT NULL DEFAULT now(), valid_to timestamptz, rg_ids uuid[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE traversal_rule (purpose text NOT NULL, rel text NOT NULL, direction text NOT NULL CHECK (direction IN ('fwd','rev')),
  PRIMARY KEY (purpose, rel, direction));

-- operations
CREATE TABLE ingest_run (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), run_key text NOT NULL UNIQUE,
  status text NOT NULL CHECK (status IN ('running','succeeded','failed','not_modified')),
  source_stats jsonb NOT NULL DEFAULT '{}'::jsonb, error_class text, feed_etag text, feed_last_modified text,
  started_at timestamptz NOT NULL DEFAULT now(), finished_at timestamptz
);
CREATE TABLE posture_snapshot (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  taken_at timestamptz NOT NULL DEFAULT now(), scope_hash char(64) NOT NULL, score int NOT NULL, readiness text NOT NULL,
  cells jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE draft (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  kind text NOT NULL CHECK (kind IN ('ticket','pr')), payload jsonb NOT NULL,
  status text NOT NULL CHECK (status IN ('draft','confirmed','rejected')), created_by_oid text NOT NULL,
  confirmed_by_oid text, external_ref text,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE audit_event (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  at timestamptz NOT NULL DEFAULT now(), actor_oid text NOT NULL,
  actor_type text NOT NULL CHECK (actor_type IN ('user','agent','service')), action text NOT NULL, target text,
  scope_rg_ids uuid[] NOT NULL DEFAULT '{}', args_hash char(64), result text NOT NULL, trace_id text
);
CREATE TABLE llm_call (
  tenant_id uuid NOT NULL REFERENCES tenant(id), id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  at timestamptz NOT NULL DEFAULT now(), actor_oid text, purpose text NOT NULL, model text NOT NULL, prompt_id text,
  prompt_version text, tokens_in int, tokens_out int, cost_usd numeric(10,5), latency_ms int, outcome text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);

-- indexes
CREATE INDEX finding_module_status ON finding (tenant_id, module_id, status);
CREATE INDEX finding_rgs ON finding USING gin (rg_ids);
CREATE INDEX match_advisory ON match (tenant_id, advisory_id);
CREATE INDEX match_rgs ON match USING gin (rg_ids);
CREATE INDEX component_use_component ON component_use (tenant_id, component_id);
CREATE INDEX component_use_rgs ON component_use USING gin (rg_ids);
CREATE INDEX graph_edge_src ON graph_edge (tenant_id, src_id, rel);
CREATE INDEX graph_edge_dst ON graph_edge (tenant_id, dst_id, rel);
CREATE INDEX advisory_first_seen ON advisory (first_seen_at DESC);
CREATE INDEX advisory_cve_cve ON advisory_cve (cve_id);
CREATE INDEX audit_event_at ON audit_event (tenant_id, at DESC);

-- Tenants can only be enumerated by workers through this definer function (no direct cross-tenant read).
CREATE FUNCTION list_tenant_ids() RETURNS SETOF uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS
  $$ SELECT id FROM tenant $$;
REVOKE ALL ON FUNCTION list_tenant_ids() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION list_tenant_ids() TO rgsec_ingest, rgsec_app;
"""


def _rls_sql() -> str:
    stmts: list[str] = []
    scope = "tenant_id = app_tenant() AND (app_all_rgs() OR rg_ids && app_allowed_rgs())"
    for t in TENANT_RG_TABLES:
        stmts += [
            f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY", f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY",
            f"CREATE POLICY {t}_scope ON {t} USING ({scope}) WITH CHECK ({scope})",
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON {t} TO rgsec_app",
        ]
    for t in TENANT_TABLES:
        stmts += [
            f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY", f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY",
            f"CREATE POLICY {t}_tenant ON {t} USING (tenant_id = app_tenant()) WITH CHECK (tenant_id = app_tenant())",
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON {t} TO rgsec_app",
        ]
    stmts += [
        "ALTER TABLE tenant ENABLE ROW LEVEL SECURITY", "ALTER TABLE tenant FORCE ROW LEVEL SECURITY",
        "CREATE POLICY tenant_self ON tenant USING (id = app_tenant())",
        "CREATE POLICY tenant_owner_all ON tenant TO CURRENT_USER USING (true) WITH CHECK (true)",
        "GRANT SELECT ON tenant TO rgsec_app",
        # audit is append-only for the application
        "ALTER TABLE audit_event ENABLE ROW LEVEL SECURITY", "ALTER TABLE audit_event FORCE ROW LEVEL SECURITY",
        "CREATE POLICY audit_tenant ON audit_event USING (tenant_id = app_tenant()) WITH CHECK (tenant_id = app_tenant())",
        "GRANT SELECT, INSERT ON audit_event TO rgsec_app",
    ]
    for t in SHARED_READ:
        stmts.append(f"GRANT SELECT ON {t} TO rgsec_app, rgsec_ingest")
    stmts += [
        "GRANT INSERT, UPDATE ON advisory, cve, advisory_cve, ingest_run TO rgsec_ingest",
        "GRANT INSERT ON component TO rgsec_app, rgsec_ingest",
        "REVOKE INSERT, UPDATE, DELETE ON advisory, cve, advisory_cve, ingest_run FROM rgsec_app",
        # matcher worker writes matches across tenants (one tenant per transaction, RLS-checked)
        "GRANT SELECT, INSERT, UPDATE ON match, component_use, module, repository TO rgsec_ingest",
        "GRANT SELECT ON tenant TO rgsec_ingest",
        "GRANT SELECT, INSERT ON audit_event TO rgsec_ingest",
    ]
    for t in ("match", "component_use", "module", "repository"):
        stmts.append(f"CREATE POLICY {t}_ingest ON {t} TO rgsec_ingest USING (tenant_id = app_tenant() AND app_all_rgs())"
                     f" WITH CHECK (tenant_id = app_tenant() AND app_all_rgs())")
    stmts.append("CREATE POLICY tenant_ingest ON tenant TO rgsec_ingest USING (id = app_tenant())")
    stmts.append("CREATE POLICY audit_ingest ON audit_event TO rgsec_ingest USING (tenant_id = app_tenant()) "
                 "WITH CHECK (tenant_id = app_tenant())")
    return ";\n".join(stmts) + ";"


def upgrade() -> None:
    op.execute(SCHEMA)
    op.execute(_rls_sql())


def downgrade() -> None:
    raise NotImplementedError("downgrade of the initial schema is not supported; drop the database instead")
