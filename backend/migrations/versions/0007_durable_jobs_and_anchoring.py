"""Durable background verification jobs and external custody anchor proofs."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "0007_durable_jobs_and_anchoring"
down_revision = "0006_copilot_reports"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    tables = set(inspect(bind).get_table_names())
    if "background_jobs" not in tables:
        op.create_table(
            "background_jobs",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("job_type", sa.String(40), nullable=False, server_default="evidence_verify"),
            sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
            sa.Column("evidence_id", sa.String(36), sa.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False),
            sa.Column("target", sa.String(32), nullable=False, server_default="original"),
            sa.Column("status", sa.String(32), nullable=False, server_default="queued"),
            sa.Column("processed_bytes", sa.BigInteger(), nullable=False, server_default="0"),
            sa.Column("total_bytes", sa.BigInteger(), nullable=False, server_default="0"),
            sa.Column("percent", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("error", sa.Text()),
            sa.Column("result", sa.JSON()),
            sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id")),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("completed_at", sa.DateTime(timezone=True)),
        )
        op.create_index("ix_background_jobs_job_type", "background_jobs", ["job_type"])
        op.create_index("ix_background_jobs_case_id", "background_jobs", ["case_id"])
        op.create_index("ix_background_jobs_evidence_id", "background_jobs", ["evidence_id"])
        op.create_index("ix_background_jobs_status", "background_jobs", ["status"])
        op.create_index("ix_background_jobs_created_at", "background_jobs", ["created_at"])

    if "custody_anchors" not in tables:
        op.create_table(
            "custody_anchors",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("evidence_id", sa.String(36), sa.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False),
            sa.Column("event_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("head_event_id", sa.String(36)),
            sa.Column("chain_digest_sha256", sa.String(64), nullable=False),
            sa.Column("witness_type", sa.String(48), nullable=False, server_default="local_proof_bundle"),
            sa.Column("witness_ref", sa.String(1024)),
            sa.Column("anchor_payload", sa.JSON(), nullable=False),
            sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id")),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_custody_anchors_evidence_id", "custody_anchors", ["evidence_id"])
        op.create_index("ix_custody_anchors_chain_digest_sha256", "custody_anchors", ["chain_digest_sha256"])
        op.create_index("ix_custody_anchors_created_at", "custody_anchors", ["created_at"])


def downgrade() -> None:
    raise RuntimeError("Migration 0007 is forward-only to preserve job history and custody anchors")
