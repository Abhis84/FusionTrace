"""Initial FusionTrace foundation; upgrades the pre-Alembic Phase 1 schema too."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "0001_foundation"
down_revision = None
branch_labels = None
depends_on = None


def _table_exists(name: str) -> bool:
    return name in inspect(op.get_bind()).get_table_names()


def upgrade() -> None:
    if not _table_exists("users"):
        op.create_table(
            "users",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("email", sa.String(320), nullable=False),
            sa.Column("full_name", sa.String(160), nullable=False),
            sa.Column("password_hash", sa.String(256), nullable=False),
            sa.Column("role", sa.String(32), nullable=False, server_default="investigator"),
            sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_users_email", "users", ["email"], unique=True)
    elif "is_active" not in {c["name"] for c in inspect(op.get_bind()).get_columns("users")}:
        op.add_column("users", sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()))

    if not _table_exists("cases"):
        op.create_table(
            "cases",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("case_number", sa.String(40), nullable=False),
            sa.Column("title", sa.String(200), nullable=False),
            sa.Column("description", sa.Text(), nullable=False, server_default=""),
            sa.Column("status", sa.String(32), nullable=False, server_default="New"),
            sa.Column("priority", sa.String(16), nullable=False, server_default="Medium"),
            sa.Column("incident_date", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        )
        op.create_index("ix_cases_case_number", "cases", ["case_number"], unique=True)

    if not _table_exists("roles"):
        op.create_table(
            "roles", sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("name", sa.String(40), nullable=False, unique=True),
            sa.Column("description", sa.String(240), nullable=False, server_default=""),
        )
        op.create_index("ix_roles_name", "roles", ["name"], unique=True)
    if not _table_exists("user_roles"):
        op.create_table(
            "user_roles",
            sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
            sa.Column("role_id", sa.String(36), sa.ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True),
        )
    role_ids = {
        "administrator": "00000000-0000-4000-8000-000000000001",
        "investigator": "00000000-0000-4000-8000-000000000002",
        "reviewer": "00000000-0000-4000-8000-000000000003",
    }
    connection = op.get_bind()
    for role_name, role_id in role_ids.items():
        if not connection.execute(sa.text("SELECT id FROM roles WHERE name = :name"), {"name": role_name}).first():
            connection.execute(sa.text("INSERT INTO roles (id, name, description) VALUES (:id, :name, :description)"), {"id": role_id, "name": role_name, "description": f"{role_name.title()} role"})
    if _table_exists("users") and _table_exists("user_roles"):
        for user_id, role_name in connection.execute(sa.text("SELECT id, role FROM users")).all():
            role_id = role_ids.get(role_name, role_ids["investigator"])
            connection.execute(sa.text("INSERT INTO user_roles (user_id, role_id) VALUES (:user_id, :role_id) ON CONFLICT DO NOTHING"), {"user_id": user_id, "role_id": role_id})

    if not _table_exists("case_members"):
        op.create_table(
            "case_members", sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
            sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("member_role", sa.String(24), nullable=False, server_default="investigator"),
            sa.Column("assigned_by", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("assigned_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("case_id", "user_id", name="uq_case_member"),
        )
        op.create_index("ix_case_members_case_id", "case_members", ["case_id"])
        op.create_index("ix_case_members_user_id", "case_members", ["user_id"])
    if not _table_exists("case_notes"):
        op.create_table(
            "case_notes", sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
            sa.Column("author_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("body", sa.Text(), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_case_notes_case_id", "case_notes", ["case_id"])
    if not _table_exists("evidence"):
        op.create_table(
            "evidence", sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id", ondelete="CASCADE"), nullable=False),
            sa.Column("original_filename", sa.String(512), nullable=False), sa.Column("evidence_type", sa.String(48), nullable=False),
            sa.Column("size_bytes", sa.Integer(), nullable=False, server_default="0"), sa.Column("sha256", sa.String(64)),
            sa.Column("storage_ref", sa.String(1024)), sa.Column("verification_status", sa.String(32), nullable=False, server_default="Not verified"),
            sa.Column("uploaded_by", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
            sa.Column("acquired_at", sa.DateTime(timezone=True)), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_evidence_case_id", "evidence", ["case_id"])
        op.create_index("ix_evidence_sha256", "evidence", ["sha256"])
    if not _table_exists("audit_logs"):
        op.create_table(
            "audit_logs", sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("actor_id", sa.String(36), sa.ForeignKey("users.id")),
            sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id")),
            sa.Column("action", sa.String(80), nullable=False), sa.Column("object_type", sa.String(40), nullable=False, server_default=""),
            sa.Column("object_id", sa.String(36)), sa.Column("details", sa.JSON(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_audit_logs_actor_id", "audit_logs", ["actor_id"])
        op.create_index("ix_audit_logs_case_id", "audit_logs", ["case_id"])
        op.create_index("ix_audit_logs_action", "audit_logs", ["action"])
        op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"])
    if not _table_exists("auth_sessions"):
        op.create_table(
            "auth_sessions", sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("revoked_at", sa.DateTime(timezone=True)), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_auth_sessions_user_id", "auth_sessions", ["user_id"])


def downgrade() -> None:
    # Preserve pre-migration users/cases data; schema rollback is intentionally forward-only.
    raise RuntimeError("Foundation migration is data-preserving and cannot be automatically downgraded")
