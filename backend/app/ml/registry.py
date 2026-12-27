"""Model persistence, versioning, loading, and optional ML package status."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
from typing import Any

from ..evidence_service import storage_root
from .dataset import DATASET_CATALOG
from .models_core import IsolationForestModel, RandomForestModel


def _has_mod(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def get_ml_status() -> dict[str, Any]:
    optional = {
        "numpy": _has_mod("numpy"),
        "pandas": _has_mod("pandas"),
        "scikit_learn": _has_mod("sklearn"),
        "joblib": _has_mod("joblib"),
        "xgboost": _has_mod("xgboost"),
        "shap": _has_mod("shap"),
    }
    return {
        "available_backends": {
            "isolation_forest": "sklearn_iforest" if optional["scikit_learn"] else "pure_python_iforest",
            "random_forest": "sklearn_rf" if optional["scikit_learn"] else "pure_python_rf",
            "xgboost": "xgboost" if optional["xgboost"] else "unavailable",
        },
        "explainability_backend": "shap_tree_explainer" if optional["shap"] else "baseline_perturbation_attribution",
        "persistence_backend": "joblib" if optional["joblib"] else "json_model_store",
        "optional_packages": optional,
        "datasets": DATASET_CATALOG,
        "score_disclaimer": "Model scores measure statistical similarity to training scenarios and must not be interpreted as real-world probabilities or proof of maliciousness.",
    }


def _models_dir() -> Path:
    d = storage_root() / "ml_models"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    return d


def save_model_instance(model_id: str, model: IsolationForestModel | RandomForestModel) -> str:
    d = _models_dir()
    path = d / f"{model_id}.json"
    path.write_text(json.dumps(model.to_dict(), indent=2), encoding="utf-8")
    os.chmod(path, 0o440)
    return f"ml_models/{model_id}.json"


def load_model_instance(artifact_ref: str) -> IsolationForestModel | RandomForestModel:
    root = storage_root()
    path = (root / artifact_ref).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise FileNotFoundError(f"Saved model artifact not found: {artifact_ref}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("model_type") == "isolation_forest":
        return IsolationForestModel.from_dict(data)
    if data.get("model_type") == "random_forest":
        return RandomForestModel.from_dict(data)
    raise ValueError(f"Unsupported saved model type: {data.get('model_type')}")
