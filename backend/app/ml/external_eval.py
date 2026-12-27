"""Real-world external CSV dataset ingestion (CIC-IDS2017 & custom labeled CSV) + 5-fold CV."""
from __future__ import annotations

import csv
import io
import random
from typing import Any

from .dataset import DatasetPreprocessor, deduplicate_rows
from .features import FEATURE_NAMES
from .models_core import RandomForestModel, evaluate_binary

# Maps CIC-IDS2017 flow CSV columns (stripped) onto FusionTrace's compatible network subset.
CIC_IDS_REQUIRED = {"Destination Port", "Total Fwd Packets", "Total Backward Packets", "Label"}


def parse_labeled_csv(csv_text: str, schema: str = "auto") -> tuple[list[dict[str, float]], list[int], str, list[str]]:
    """Parse CIC-IDS2017 flow CSV or FusionTrace 12-feature labeled CSV."""
    reader = csv.DictReader(io.StringIO(csv_text))
    if not reader.fieldnames:
        raise ValueError("CSV file has no header row")
    headers = {h.strip() for h in reader.fieldnames if h}
    notes: list[str] = []

    if schema == "cic_ids2017" or (schema == "auto" and CIC_IDS_REQUIRED <= headers):
        mode = "cic_ids2017_network_subset"
        notes.append("CIC-IDS2017 contains network flow features only; disk/memory/browser flags are set to 0.0 (never fabricated as observed host activity).")
    elif "label" in {h.lower() for h in headers}:
        mode = "fusiontrace_tabular"
    else:
        raise ValueError("CSV must either match CIC-IDS2017 columns or contain a 'label' column (0/1).")

    rows: list[dict[str, float]] = []
    labels: list[int] = []
    for raw in reader:
        clean = {k.strip(): (v or "").strip() for k, v in raw.items() if k}
        if mode == "cic_ids2017_network_subset":
            try:
                dport = float(clean.get("Destination Port") or 0)
                fwd = float(clean.get("Total Fwd Packets") or 0)
                bwd = float(clean.get("Total Backward Packets") or 0)
            except ValueError:
                continue
            lbl_str = clean.get("Label", "").upper()
            if not lbl_str:
                continue
            label = 0 if lbl_str == "BENIGN" else 1
            row = {name: 0.0 for name in FEATURE_NAMES}
            row["network_conn_count"] = fwd + bwd
            row["unique_dst_ports"] = 1.0 if dport > 0 else 0.0
            row["high_risk_port_flag"] = 1.0 if int(dport) in {4444, 5555, 6667, 1337, 31337, 8443, 9001} else 0.0
            row["dns_query_count"] = 1.0 if int(dport) == 53 else 0.0
            rows.append(row)
            labels.append(label)
        else:
            lbl_raw = clean.get("label") or clean.get("Label") or ""
            try:
                lbl = int(float(lbl_raw))
            except ValueError:
                continue
            if lbl not in (0, 1):
                continue
            row = {}
            for name in FEATURE_NAMES:
                val = clean.get(name)
                row[name] = float(val) if val not in (None, "") else 0.0
            rows.append(row)
            labels.append(lbl)
    return rows, labels, mode, notes


def cross_validate_rf(rows: list[dict[str, Any]], labels: list[int], k: int = 5, seed: int = 42) -> dict[str, Any]:
    """Stratified k-fold cross-validation using leak-free per-fold preprocessing."""
    clean_r, clean_y, dups = deduplicate_rows(rows, labels)
    assert clean_y is not None
    if len(clean_r) < k * 2 or len(set(clean_y)) < 2:
        raise ValueError(f"Need at least {k * 2} unique rows across both classes (0 and 1) for {k}-fold CV")

    rng = random.Random(seed)
    by_cls: dict[int, list[int]] = {0: [], 1: []}
    for idx, y in enumerate(clean_y):
        by_cls[y].append(idx)
    folds: list[list[int]] = [[] for _ in range(k)]
    for cls_indices in by_cls.values():
        rng.shuffle(cls_indices)
        for pos, idx in enumerate(cls_indices):
            folds[pos % k].append(idx)

    fold_metrics: list[dict[str, Any]] = []
    for f in range(k):
        test_set = set(folds[f])
        tr_r = [clean_r[i] for i in range(len(clean_r)) if i not in test_set]
        tr_y = [clean_y[i] for i in range(len(clean_r)) if i not in test_set]
        te_r = [clean_r[i] for i in folds[f]]
        te_y = [clean_y[i] for i in folds[f]]
        prep = DatasetPreprocessor(FEATURE_NAMES).fit(tr_r)
        model = RandomForestModel(n_estimators=30, max_depth=8, seed=seed + f)
        model.fit(prep.transform(tr_r, scale=False), tr_y, prep)
        preds = [1 if model.predict_one(r)["label"] == "suspicious" else 0 for r in te_r]
        fold_metrics.append(evaluate_binary(te_y, preds))

    def avg(key: str) -> float:
        return round(sum(m[key] for m in fold_metrics) / len(fold_metrics), 4)

    return {
        "folds": k,
        "rows_total": len(rows),
        "duplicates_removed": dups,
        "rows_evaluated": len(clean_r),
        "mean_accuracy": avg("accuracy"),
        "mean_precision": avg("precision"),
        "mean_recall": avg("recall"),
        "mean_f1_score": avg("f1_score"),
        "mean_false_positive_rate": avg("false_positive_rate"),
        "per_fold": fold_metrics,
    }
