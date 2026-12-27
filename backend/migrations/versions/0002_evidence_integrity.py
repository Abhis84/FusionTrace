"""Evidence hashes, controlled working copy reference, and custody ledger."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "0002_evidence_integrity"
down_revision = "0001_foundation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    cols = {c["name"] for c in inspect(bind).get_columns("evidence")}
    for name, column in [
        ("sha512", sa.Column("sha512", sa.String(128))),
        ("working_copy_ref", sa.Column("working_copy_ref", sa.String(1024))),
        ("analysis_status", sa.Column("analysis_status", sa.String(32), nullable=False, server_default="Not analyzed")),
        ("source_info", sa.Column("source_info", sa.Text(), nullable=False, server_default="")),
    ]:
        if name not in cols:
            op.add_column("evidence", column)
    with op.batch_alter_table("evidence") as batch:
        batch.alter_column("size_bytes", existing_type=sa.Integer(), type_=sa.BigInteger())
    tables = set(inspect(bind).get_table_names())
    if "custody_events" not in tables:
        op.create_table("custody_events",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("evidence_id", sa.String(36), sa.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False),
            sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id")),
            sa.Column("action", sa.String(80), nullable=False),
            sa.Column("previous_event_id", sa.String(36)),
            sa.Column("event_metadata", sa.JSON(), nullable=False),
            sa.Column("event_hash", sa.String(64), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_custody_events_evidence_id", "custody_events", ["evidence_id"])
        op.create_index("ix_custody_events_action", "custody_events", ["action"])
        op.create_index("ix_custody_events_created_at", "custody_events", ["created_at"])
    if "integrity_checks" not in tables:
        op.create_table("integrity_checks",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("evidence_id", sa.String(36), sa.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False),
            sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("target", sa.String(32), nullable=False),
            sa.Column("expected_sha256", sa.String(64), nullable=False),
            sa.Column("actual_sha256", sa.String(64), nullable=False),
            sa.Column("expected_sha512", sa.String(128), nullable=False),
            sa.Column("actual_sha512", sa.String(128), nullable=False),
            sa.Column("matched", sa.Boolean(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_integrity_checks_evidence_id", "integrity_checks", ["evidence_id"])


def downgrade() -> None:
    raise RuntimeError("Evidence integrity migration is forward-only to preserve custody data")
