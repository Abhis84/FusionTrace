"""ML models and explainable prediction records for Phase 4."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = "0004_ml_intelligence"
down_revision = "0003_forensic_engines"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    tables = set(inspect(bind).get_table_names())
    if "ml_models" not in tables:
        op.create_table(
            "ml_models",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("name", sa.String(120), nullable=False),
            sa.Column("model_type", sa.String(48), nullable=False),
            sa.Column("version", sa.String(32), nullable=False),
            sa.Column("backend", sa.String(64), nullable=False),
            sa.Column("dataset_name", sa.String(120), nullable=False),
            sa.Column("dataset_version", sa.String(40), nullable=False, server_default="v1"),
            sa.Column("feature_names", sa.JSON(), nullable=False),
            sa.Column("hyperparameters", sa.JSON(), nullable=False),
            sa.Column("preprocessing_state", sa.JSON(), nullable=False),
            sa.Column("metrics", sa.JSON(), nullable=False),
            sa.Column("feature_importances", sa.JSON(), nullable=False),
            sa.Column("artifact_ref", sa.String(1024), nullable=False),
            sa.Column("status", sa.String(24), nullable=False, server_default="active"),
            sa.Column("trained_by", sa.String(36), sa.ForeignKey("users.id")),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_ml_models_name", "ml_models", ["name"])
        op.create_index("ix_ml_models_model_type", "ml_models", ["model_type"])
        op.create_index("ix_ml_models_status", "ml_models", ["status"])
        op.create_index("ix_ml_models_created_at", "ml_models", ["created_at"])

    if "ml_predictions" not in tables:
        op.create_table(
            "ml_predictions",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("case_id", sa.String(36), sa.ForeignKey("cases.id", ondelete="CASCADE")),
            sa.Column("evidence_id", sa.String(36), sa.ForeignKey("evidence.id", ondelete="CASCADE")),
            sa.Column("artifact_id", sa.String(36), sa.ForeignKey("artifacts.id", ondelete="CASCADE")),
            sa.Column("model_id", sa.String(36), sa.ForeignKey("ml_models.id", ondelete="CASCADE"), nullable=False),
            sa.Column("model_name", sa.String(120), nullable=False),
            sa.Column("model_version", sa.String(32), nullable=False),
            sa.Column("prediction_label", sa.String(40), nullable=False),
            sa.Column("model_score", sa.Float(), nullable=False),
            sa.Column("risk_score", sa.Float(), nullable=False),
            sa.Column("risk_category", sa.String(24), nullable=False),
            sa.Column("input_features", sa.JSON(), nullable=False),
            sa.Column("feature_contributions", sa.JSON(), nullable=False),
            sa.Column("explanation_method", sa.String(80), nullable=False, server_default="baseline_perturbation_attribution"),
            sa.Column("explanation", sa.Text(), nullable=False, server_default=""),
            sa.Column("source_reference", sa.Text(), nullable=False, server_default=""),
            sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id")),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_ml_predictions_case_id", "ml_predictions", ["case_id"])
        op.create_index("ix_ml_predictions_evidence_id", "ml_predictions", ["evidence_id"])
        op.create_index("ix_ml_predictions_artifact_id", "ml_predictions", ["artifact_id"])
        op.create_index("ix_ml_predictions_model_id", "ml_predictions", ["model_id"])
        op.create_index("ix_ml_predictions_prediction_label", "ml_predictions", ["prediction_label"])
        op.create_index("ix_ml_predictions_risk_category", "ml_predictions", ["risk_category"])
        op.create_index("ix_ml_predictions_created_at", "ml_predictions", ["created_at"])


def downgrade() -> None:
    raise RuntimeError("ML intelligence migration is forward-only to preserve model and prediction history")
