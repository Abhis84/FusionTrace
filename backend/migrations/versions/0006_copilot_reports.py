"""Forensic PDF reports and case-scoped RAG copilot exchanges (Phase 6)."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "0006_copilot_reports"
down_revision = "0005_correlation_engine"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    tables = set(inspect(bind).get_table_names())
    if "forensic_reports" not in tables:
        op.create_table(
            "forensic_reports",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
            sa.Column("title", sa.String(240), nullable=False),
            sa.Column("report_format", sa.String(16), nullable=False, server_default="pdf"),
            sa.Column("backend", sa.String(48), nullable=False, server_default="pure_python_pdf14"),
            sa.Column("storage_ref", sa.String(1024), nullable=False),
            sa.Column("sha256", sa.String(64), nullable=False),
            sa.Column("size_bytes", sa.BigInteger(), nullable=False, server_default="0"),
            sa.Column("sections_included", sa.JSON(), nullable=False),
            sa.Column("generated_by", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_forensic_reports_case_id", "forensic_reports", ["case_id"])
        op.create_index("ix_forensic_reports_sha256", "forensic_reports", ["sha256"])
        op.create_index("ix_forensic_reports_created_at", "forensic_reports", ["created_at"])

    if "copilot_exchanges" not in tables:
        op.create_table(
            "copilot_exchanges",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
            sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("query", sa.Text(), nullable=False),
            sa.Column("answer", sa.Text(), nullable=False),
            sa.Column("intent", sa.String(64), nullable=False, server_default="general_retrieval"),
            sa.Column("citations", sa.JSON(), nullable=False),
            sa.Column("uncertainties", sa.JSON(), nullable=False),
            sa.Column("retrieval_stats", sa.JSON(), nullable=False),
            sa.Column("provider", sa.String(48), nullable=False, server_default="local_rag"),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_copilot_exchanges_case_id", "copilot_exchanges", ["case_id"])
        op.create_index("ix_copilot_exchanges_created_at", "copilot_exchanges", ["created_at"])


def downgrade() -> None:
    raise RuntimeError("Phase 6 migration is forward-only to preserve reports and copilot history")
