"""FusionTrace Phase 4 AI/ML Forensic Intelligence Engine."""
from .features import FEATURE_NAMES, extract_artifact_features
from .dataset import DATASET_CATALOG, DatasetPreprocessor, generate_synthetic_forensics
from .models_core import IsolationForestModel, RandomForestModel, compute_risk, evaluate_binary
from .registry import get_ml_status, load_model_instance, save_model_instance

__all__ = [
    "FEATURE_NAMES",
    "extract_artifact_features",
    "DATASET_CATALOG",
    "DatasetPreprocessor",
    "generate_synthetic_forensics",
    "IsolationForestModel",
    "RandomForestModel",
    "compute_risk",
    "evaluate_binary",
    "get_ml_status",
    "load_model_instance",
    "save_model_instance",
]
