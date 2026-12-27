"""Real Isolation Forest, Random Forest, evaluation metrics, explainability, and risk scoring."""
from __future__ import annotations

import math
import random
import statistics
from typing import Any

from .dataset import DatasetPreprocessor
from .features import FEATURE_DESCRIPTIONS, FEATURE_NAMES

RISK_THRESHOLDS = (
    (80.0, "Critical"),
    (60.0, "High"),
    (40.0, "Medium"),
    (20.0, "Low"),
    (0.0, "Informational"),
)

HIGH_SIGNAL_RULE_WEIGHTS: dict[str, float] = {
    "suspicious_parent_child_flag": 18.0,
    "high_risk_port_flag": 16.0,
    "suspicious_extension_flag": 12.0,
    "http_suspicious_ua_flag": 10.0,
    "deleted_file_flag": 8.0,
    "off_hours_activity_flag": 5.0,
}


def _c_factor(n: int) -> float:
    """Average path length of unsuccessful search in BST (Liu et al., 2008)."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    euler = 0.5772156649
    h = math.log(n - 1) + euler
    return 2.0 * h - (2.0 * (n - 1) / n)


class IsolationForestModel:
    """Pure-Python Isolation Forest (Liu, Ting & Zhou 2008) with path-based explainability."""

    model_type = "isolation_forest"
    backend = "pure_python_iforest"

    def __init__(
        self,
        n_estimators: int = 80,
        max_samples: int = 128,
        contamination: float = 0.22,
        seed: int = 42,
        feature_names: tuple[str, ...] = FEATURE_NAMES,
    ) -> None:
        self.n_estimators = max(10, min(n_estimators, 300))
        self.max_samples = max(16, min(max_samples, 512))
        self.contamination = max(0.01, min(contamination, 0.49))
        self.seed = seed
        self.feature_names = tuple(feature_names)
        self.trees: list[dict] = []
        self.sample_size = 0
        self.threshold = 0.55
        self.feature_importances: dict[str, float] = {}
        self.preprocessor: DatasetPreprocessor | None = None
        self.baseline_vec: list[float] = []

    def _build_tree(self, data: list[list[float]], depth: int, max_depth: int, rng: random.Random) -> dict:
        n = len(data)
        if depth >= max_depth or n <= 1:
            return {"leaf": True, "size": n}
        d = len(self.feature_names)
        # Pick a feature that actually varies in this node when possible.
        candidates = list(range(d))
        rng.shuffle(candidates)
        for feat in candidates:
            vals = [row[feat] for row in data]
            lo, hi = min(vals), max(vals)
            if hi > lo + 1e-12:
                split = rng.uniform(lo, hi)
                left = [row for row in data if row[feat] < split]
                right = [row for row in data if row[feat] >= split]
                if left and right:
                    return {
                        "leaf": False,
                        "feat": feat,
                        "split": split,
                        "left": self._build_tree(left, depth + 1, max_depth, rng),
                        "right": self._build_tree(right, depth + 1, max_depth, rng),
                    }
        return {"leaf": True, "size": n}

    def _path_length(self, vec: list[float], node: dict, depth: int = 0) -> float:
        if node["leaf"]:
            return depth + _c_factor(node["size"])
        if vec[node["feat"]] < node["split"]:
            return self._path_length(vec, node["left"], depth + 1)
        return self._path_length(vec, node["right"], depth + 1)

    def _score_vec(self, vec: list[float]) -> float:
        if not self.trees or self.sample_size <= 1:
            return 0.5
        avg_depth = math.fsum(self._path_length(vec, t) for t in self.trees) / len(self.trees)
        c = _c_factor(self.sample_size)
        if c <= 0:
            return 0.5
        return float(2.0 ** (-avg_depth / c))

    def fit(self, X: list[list[float]], preprocessor: DatasetPreprocessor) -> "IsolationForestModel":
        rng = random.Random(self.seed)
        self.preprocessor = preprocessor
        self.sample_size = min(self.max_samples, len(X))
        max_depth = max(1, int(math.ceil(math.log2(max(self.sample_size, 2)))))
        self.trees = []
        split_counts = [0.0] * len(self.feature_names)

        for _ in range(self.n_estimators):
            sample = rng.sample(X, self.sample_size) if len(X) > self.sample_size else list(X)
            tree = self._build_tree(sample, 0, max_depth, rng)
            self.trees.append(tree)
            self._accumulate_splits(tree, split_counts)

        # Baseline vector is the column median in scaled space.
        self.baseline_vec = [
            float(statistics.median(row[i] for row in X)) for i in range(len(self.feature_names))
        ]
        # Learn anomaly threshold from training score quantile matching contamination.
        scores = sorted(self._score_vec(vec) for vec in X)
        q_idx = min(len(scores) - 1, max(0, int(len(scores) * (1.0 - self.contamination))))
        self.threshold = float(scores[q_idx])

        total_splits = sum(split_counts) or 1.0
        self.feature_importances = {
            name: round(split_counts[i] / total_splits, 4) for i, name in enumerate(self.feature_names)
        }
        return self

    def _accumulate_splits(self, node: dict, counts: list[float], weight: float = 1.0) -> None:
        if node["leaf"]:
            return
        counts[node["feat"]] += weight
        self._accumulate_splits(node["left"], counts, weight * 0.5)
        self._accumulate_splits(node["right"], counts, weight * 0.5)

    def predict_one(self, row: dict[str, Any]) -> dict[str, Any]:
        assert self.preprocessor is not None
        vec, imputed, missing = self.preprocessor.transform_row(row, scale=True)
        score = self._score_vec(vec)
        is_anomaly = score >= self.threshold
        # Leave-one-feature-out attribution relative to baseline median.
        contributions: list[dict[str, Any]] = []
        for i, name in enumerate(self.feature_names):
            alt = list(vec)
            alt[i] = self.baseline_vec[i]
            delta = score - self._score_vec(alt)
            contributions.append({
                "feature": name,
                "value": imputed[name],
                "contribution": round(delta, 4),
                "description": FEATURE_DESCRIPTIONS.get(name, ""),
            })
        contributions.sort(key=lambda item: abs(item["contribution"]), reverse=True)
        return {
            "label": "anomaly" if is_anomaly else "normal",
            "model_score": round(score, 4),
            "threshold": round(self.threshold, 4),
            "imputed_features": imputed,
            "missing_features": missing,
            "feature_contributions": contributions[:6],
            "explanation_method": "baseline_perturbation_attribution",
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_type": self.model_type,
            "backend": self.backend,
            "n_estimators": self.n_estimators,
            "max_samples": self.max_samples,
            "contamination": self.contamination,
            "seed": self.seed,
            "feature_names": list(self.feature_names),
            "sample_size": self.sample_size,
            "threshold": self.threshold,
            "trees": self.trees,
            "baseline_vec": self.baseline_vec,
            "feature_importances": self.feature_importances,
            "preprocessor": self.preprocessor.to_dict() if self.preprocessor else None,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IsolationForestModel":
        obj = cls(
            n_estimators=data["n_estimators"],
            max_samples=data["max_samples"],
            contamination=data["contamination"],
            seed=data["seed"],
            feature_names=tuple(data["feature_names"]),
        )
        obj.sample_size = data["sample_size"]
        obj.threshold = data["threshold"]
        obj.trees = data["trees"]
        obj.baseline_vec = data["baseline_vec"]
        obj.feature_importances = data["feature_importances"]
        obj.preprocessor = DatasetPreprocessor.from_dict(data["preprocessor"]) if data.get("preprocessor") else None
        return obj


def _gini(labels: list[int]) -> float:
    n = len(labels)
    if n == 0:
        return 0.0
    p1 = sum(labels) / n
    p0 = 1.0 - p1
    return 1.0 - (p0 * p0 + p1 * p1)


class RandomForestModel:
    """Pure-Python Random Forest classifier (Breiman 2001, bagged Gini CART trees)."""

    model_type = "random_forest"
    backend = "pure_python_rf"

    def __init__(
        self,
        n_estimators: int = 45,
        max_depth: int = 8,
        min_samples_split: int = 4,
        seed: int = 42,
        feature_names: tuple[str, ...] = FEATURE_NAMES,
    ) -> None:
        self.n_estimators = max(5, min(n_estimators, 200))
        self.max_depth = max(2, min(max_depth, 20))
        self.min_samples_split = max(2, min(min_samples_split, 20))
        self.seed = seed
        self.feature_names = tuple(feature_names)
        self.trees: list[dict] = []
        self.feature_importances: dict[str, float] = {}
        self.preprocessor: DatasetPreprocessor | None = None
        self.baseline_vec: list[float] = []

    def _best_split(self, X: list[list[float]], y: list[int], feat_indices: list[int], rng: random.Random) -> tuple[int | None, float | None, float]:
        parent_g = _gini(y)
        n = len(y)
        best_gain = 0.0
        best_feat: int | None = None
        best_thr: float | None = None
        for feat in feat_indices:
            vals = sorted({row[feat] for row in X})
            if len(vals) < 2:
                continue
            # Sample candidate thresholds for speed on continuous features.
            if len(vals) > 12:
                step = max(1, len(vals) // 10)
                mids = [(vals[i] + vals[i + step]) / 2.0 for i in range(0, len(vals) - step, step)]
            else:
                mids = [(vals[i] + vals[i + 1]) / 2.0 for i in range(len(vals) - 1)]
            for thr in mids:
                ly = [y[i] for i in range(n) if X[i][feat] <= thr]
                ry = [y[i] for i in range(n) if X[i][feat] > thr]
                if not ly or not ry:
                    continue
                gain = parent_g - ((len(ly) / n) * _gini(ly) + (len(ry) / n) * _gini(ry))
                if gain > best_gain:
                    best_gain = gain
                    best_feat = feat
                    best_thr = thr
        return best_feat, best_thr, best_gain

    def _build_tree(self, X: list[list[float]], y: list[int], depth: int, max_features: int, rng: random.Random, imp: list[float]) -> dict:
        n = len(y)
        pos = sum(y)
        p1 = pos / n if n else 0.0
        if depth >= self.max_depth or n < self.min_samples_split or pos == 0 or pos == n:
            return {"leaf": True, "p1": p1}
        feat_indices = rng.sample(range(len(self.feature_names)), min(max_features, len(self.feature_names)))
        feat, thr, gain = self._best_split(X, y, feat_indices, rng)
        if feat is None or thr is None or gain <= 1e-7:
            return {"leaf": True, "p1": p1}
        imp[feat] += gain * n
        lx, ly, rx, ry = [], [], [], []
        for row, lbl in zip(X, y):
            if row[feat] <= thr:
                lx.append(row)
                ly.append(lbl)
            else:
                rx.append(row)
                ry.append(lbl)
        return {
            "leaf": False,
            "feat": feat,
            "thr": thr,
            "left": self._build_tree(lx, ly, depth + 1, max_features, rng, imp),
            "right": self._build_tree(rx, ry, depth + 1, max_features, rng, imp),
        }

    def _predict_tree(self, vec: list[float], node: dict) -> float:
        while not node["leaf"]:
            node = node["left"] if vec[node["feat"]] <= node["thr"] else node["right"]
        return float(node["p1"])

    def _score_vec(self, vec: list[float]) -> float:
        if not self.trees:
            return 0.0
        return math.fsum(self._predict_tree(vec, t) for t in self.trees) / len(self.trees)

    def fit(self, X: list[list[float]], y: list[int], preprocessor: DatasetPreprocessor) -> "RandomForestModel":
        rng = random.Random(self.seed)
        self.preprocessor = preprocessor
        n = len(X)
        d = len(self.feature_names)
        max_features = max(2, int(round(math.sqrt(d))))
        imp = [0.0] * d
        self.trees = []
        for _ in range(self.n_estimators):
            idxs = [rng.randrange(n) for _ in range(n)]
            bx = [X[i] for i in idxs]
            by = [y[i] for i in idxs]
            self.trees.append(self._build_tree(bx, by, 0, max_features, rng, imp))
        self.baseline_vec = [float(statistics.median(row[i] for row in X)) for i in range(d)]
        total_imp = sum(imp) or 1.0
        self.feature_importances = {name: round(imp[i] / total_imp, 4) for i, name in enumerate(self.feature_names)}
        return self

    def predict_one(self, row: dict[str, Any]) -> dict[str, Any]:
        assert self.preprocessor is not None
        vec, imputed, missing = self.preprocessor.transform_row(row, scale=False)
        score = self._score_vec(vec)
        label = "suspicious" if score >= 0.5 else "benign"
        contributions: list[dict[str, Any]] = []
        for i, name in enumerate(self.feature_names):
            alt = list(vec)
            alt[i] = self.baseline_vec[i]
            delta = score - self._score_vec(alt)
            contributions.append({
                "feature": name,
                "value": imputed[name],
                "contribution": round(delta, 4),
                "description": FEATURE_DESCRIPTIONS.get(name, ""),
            })
        contributions.sort(key=lambda item: abs(item["contribution"]), reverse=True)
        return {
            "label": label,
            "model_score": round(score, 4),
            "threshold": 0.5,
            "imputed_features": imputed,
            "missing_features": missing,
            "feature_contributions": contributions[:6],
            "explanation_method": "baseline_perturbation_attribution",
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_type": self.model_type,
            "backend": self.backend,
            "n_estimators": self.n_estimators,
            "max_depth": self.max_depth,
            "min_samples_split": self.min_samples_split,
            "seed": self.seed,
            "feature_names": list(self.feature_names),
            "trees": self.trees,
            "baseline_vec": self.baseline_vec,
            "feature_importances": self.feature_importances,
            "preprocessor": self.preprocessor.to_dict() if self.preprocessor else None,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RandomForestModel":
        obj = cls(
            n_estimators=data["n_estimators"],
            max_depth=data["max_depth"],
            min_samples_split=data["min_samples_split"],
            seed=data["seed"],
            feature_names=tuple(data["feature_names"]),
        )
        obj.trees = data["trees"]
        obj.baseline_vec = data["baseline_vec"]
        obj.feature_importances = data["feature_importances"]
        obj.preprocessor = DatasetPreprocessor.from_dict(data["preprocessor"]) if data.get("preprocessor") else None
        return obj


def evaluate_binary(y_true: list[int], y_pred: list[int]) -> dict[str, Any]:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    total = max(len(y_true), 1)
    accuracy = (tp + tn) / total
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "support": len(y_true),
    }


def compute_risk(model_score: float, features: dict[str, float], label: str) -> tuple[float, str, list[str]]:
    """Combine ML model score with transparent heuristic rules into a 0-100 risk category."""
    rule_bonus = 0.0
    rule_hits: list[str] = []
    for feat, weight in HIGH_SIGNAL_RULE_WEIGHTS.items():
        if float(features.get(feat, 0.0)) >= 1.0:
            rule_bonus += weight
            rule_hits.append(feat)
    if float(features.get("max_dns_query_len", 0.0)) >= 55.0:
        rule_bonus += 10.0
        rule_hits.append("long_dns_query")
    score = min(100.0, max(0.0, model_score * 65.0 + rule_bonus))
    if label in {"normal", "benign"} and not rule_hits:
        score = min(score, 39.0)
    category = "Informational"
    for thr, cat in RISK_THRESHOLDS:
        if score >= thr:
            category = cat
            break
    return round(score, 1), category, rule_hits


def build_explanation(model_name: str, model_version: str, pred: dict[str, Any], risk_score: float, risk_category: str, rule_hits: list[str]) -> str:
    top_feats = [f"{c['feature']}={c['value']} (Δ{c['contribution']:+.3f})" for c in pred["feature_contributions"][:3] if abs(c["contribution"]) > 0.001]
    feat_text = ", ".join(top_feats) if top_feats else "no single feature deviated strongly from baseline"
    rule_text = f" Rules triggered: {', '.join(rule_hits)}." if rule_hits else ""
    return (
        f"{model_name} {model_version} classified this record as '{pred['label']}' "
        f"(model score {pred['model_score']:.4f}, threshold {pred['threshold']:.4f}; "
        f"risk {risk_score:.1f}/100 [{risk_category}]). "
        f"Top drivers: {feat_text}.{rule_text} "
        "Note: a model score is a statistical indicator relative to training data, NOT proof of malicious activity."
    )
