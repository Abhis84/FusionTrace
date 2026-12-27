"""Cross-source correlation links and incident reconstruction records (Phase 5)."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "0005_correlation_engine"
down_revision = "0004_ml_intelligence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    tables = set(inspect(bind).get_table_names())
    if "correlation_links" not in tables:
        op.create_table(
            "correlation_links",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
            sa.Column("source_artifact_id", sa.String(36), sa.ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False),
            sa.Column("target_artifact_id", sa.String(36), sa.ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False),
            sa.Column("source_evidence_id", sa.String(36), sa.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False),
            sa.Column("target_evidence_id", sa.String(36), sa.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False),
            sa.Column("relationship_type", sa.String(64), nullable=False),
            sa.Column("strength_category", sa.String(32), nullable=False),
            sa.Column("confidence_score", sa.Float(), nullable=False),
            sa.Column("matching_attributes", sa.JSON(), nullable=False),
            sa.Column("supporting_evidence", sa.JSON(), nullable=False),
            sa.Column("explanation", sa.Text(), nullable=False, server_default=""),
            sa.Column("limitations", sa.Text(), nullable=False, server_default=""),
            sa.Column("method", sa.String(32), nullable=False, server_default="multi_signal"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_correlation_links_case_id", "correlation_links", ["case_id"])
        op.create_index("ix_correlation_links_source_artifact_id", "correlation_links", ["source_artifact_id"])
        op.create_index("ix_correlation_links_target_artifact_id", "correlation_links", ["target_artifact_id"])
        op.create_index("ix_correlation_links_relationship_type", "correlation_links", ["relationship_type"])
        op.create_index("ix_correlation_links_strength_category", "correlation_links", ["strength_category"])
        op.create_index("ix_correlation_links_confidence_score", "correlation_links", ["confidence_score"])
        op.create_index("ix_correlation_links_created_at", "correlation_links", ["created_at"])

    if "incident_reconstructions" not in tables:
        op.create_table(
            "incident_reconstructions",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
            sa.Column("title", sa.String(200), nullable=False, server_default="Automated Incident Sequence"),
            sa.Column("stages", sa.JSON(), nullable=False),
            sa.Column("timeline_warnings", sa.JSON(), nullable=False),
            sa.Column("metrics", sa.JSON(), nullable=False),
            sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id")),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_incident_reconstructions_case_id", "incident_reconstructions", ["case_id"])
        op.create_index("ix_incident_reconstructions_created_at", "incident_reconstructions", ["created_at"])


def downgrade() -> None:
    raise RuntimeError("Correlation engine migration is forward-only to preserve investigation records")
