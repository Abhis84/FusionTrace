"""Forensic analysis jobs and common normalized artifact store."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "0003_forensic_engines"
down_revision = "0002_evidence_integrity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    tables = set(inspect(bind).get_table_names())
    if "analysis_jobs" not in tables:
        op.create_table(
            "analysis_jobs",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
            sa.Column("evidence_id", sa.String(36), sa.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False),
            sa.Column("engine", sa.String(32), nullable=False),
            sa.Column("status", sa.String(32), nullable=False, server_default="queued"),
            sa.Column("progress", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("stage", sa.String(160), nullable=False, server_default="Queued"),
            sa.Column("requested_by", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("parameters", sa.JSON(), nullable=False),
            sa.Column("summary", sa.JSON(), nullable=False),
            sa.Column("tool_status", sa.JSON(), nullable=False),
            sa.Column("plugin_runs", sa.JSON(), nullable=False),
            sa.Column("warnings", sa.JSON(), nullable=False),
            sa.Column("raw_output_ref", sa.String(1024)),
            sa.Column("error", sa.Text()),
            sa.Column("started_at", sa.DateTime(timezone=True)),
            sa.Column("completed_at", sa.DateTime(timezone=True)),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_analysis_jobs_case_id", "analysis_jobs", ["case_id"])
        op.create_index("ix_analysis_jobs_evidence_id", "analysis_jobs", ["evidence_id"])
        op.create_index("ix_analysis_jobs_engine", "analysis_jobs", ["engine"])
        op.create_index("ix_analysis_jobs_status", "analysis_jobs", ["status"])
        op.create_index("ix_analysis_jobs_created_at", "analysis_jobs", ["created_at"])

    if "artifacts" not in tables:
        op.create_table(
            "artifacts",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
            sa.Column("evidence_id", sa.String(36), sa.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False),
            sa.Column("job_id", sa.String(36), sa.ForeignKey("analysis_jobs.id", ondelete="CASCADE"), nullable=False),
            sa.Column("artifact_type", sa.String(80), nullable=False),
            sa.Column("source_type", sa.String(32), nullable=False),
            sa.Column("timestamp", sa.DateTime(timezone=True)),
            sa.Column("original_timestamp", sa.String(128)),
            sa.Column("normalized_utc_timestamp", sa.String(64)),
            sa.Column("file_path", sa.Text()),
            sa.Column("hash_value", sa.String(128)),
            sa.Column("process_id", sa.Integer()),
            sa.Column("ip_address", sa.String(128)),
            sa.Column("extraction_tool", sa.String(80), nullable=False, server_default=""),
            sa.Column("extraction_method", sa.String(120), nullable=False, server_default=""),
            sa.Column("source_reference", sa.Text(), nullable=False, server_default=""),
            sa.Column("raw_metadata", sa.JSON(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_artifacts_case_id", "artifacts", ["case_id"])
        op.create_index("ix_artifacts_evidence_id", "artifacts", ["evidence_id"])
        op.create_index("ix_artifacts_job_id", "artifacts", ["job_id"])
        op.create_index("ix_artifacts_artifact_type", "artifacts", ["artifact_type"])
        op.create_index("ix_artifacts_source_type", "artifacts", ["source_type"])
        op.create_index("ix_artifacts_timestamp", "artifacts", ["timestamp"])
        op.create_index("ix_artifacts_hash_value", "artifacts", ["hash_value"])
        op.create_index("ix_artifacts_ip_address", "artifacts", ["ip_address"])


def downgrade() -> None:
    raise RuntimeError("Forensic engines migration is forward-only to preserve extracted artifacts")
