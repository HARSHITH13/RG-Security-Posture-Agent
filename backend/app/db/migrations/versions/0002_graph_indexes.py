"""Graph updater support (03-detailed-design section 2): one current edge per (src, dst, rel), lookup indexes.

Revision ID: 0002
"""
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE UNIQUE INDEX graph_edge_current ON graph_edge (tenant_id, src_id, dst_id, rel) WHERE valid_to IS NULL")
    op.execute("CREATE INDEX graph_node_type_current ON graph_node (tenant_id, type) WHERE valid_to IS NULL")
    op.execute("CREATE INDEX graph_node_rgs ON graph_node USING gin (rg_ids)")
    op.execute("CREATE INDEX graph_edge_rgs ON graph_edge USING gin (rg_ids)")
    # Temporal validity: current rows when ``at`` is NULL, else rows valid at that time (GET /api/graph?at=).
    op.execute("CREATE FUNCTION graph_valid_at(vf timestamptz, vt timestamptz, at timestamptz) RETURNS boolean"
               " LANGUAGE sql IMMUTABLE AS"
               " $$ SELECT CASE WHEN at IS NULL THEN vt IS NULL ELSE vf <= at AND (vt IS NULL OR vt > at) END $$")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS graph_valid_at(timestamptz, timestamptz, timestamptz)")
    for index in ("graph_edge_current", "graph_node_type_current", "graph_node_rgs", "graph_edge_rgs"):
        op.execute(f"DROP INDEX IF EXISTS {index}")
