"""Documented dataset catalog, controlled synthetic forensic generator, and leak-free preprocessor."""
from __future__ import annotations

import math
import random
import statistics
from typing import Any

from .features import FEATURE_DESCRIPTIONS, FEATURE_NAMES

DATASET_CATALOG: list[dict[str, Any]] = [
    {
        "name": "synthetic_forensics_v1",
        "bundled": True,
        "version": "v1.0",
        "source": "FusionTrace controlled deterministic scenario generator",
        "license": "MIT (project-generated synthetic data)",
        "features": list(FEATURE_NAMES),
        "feature_descriptions": FEATURE_DESCRIPTIONS,
        "labels": {"0": "benign / baseline", "1": "suspicious / anomalous scenario"},
        "preprocessing": "Deduplication -> Stratified train/test split -> Train-only median imputation -> Train-only z-score scaling (zero leakage).",
        "limitations": (
            "Synthetic scenarios capture simplified structural patterns (C2 beacons, DNS tunneling, "
            "Office-to-PowerShell spawns, double-extension/deleted payloads, risky browser downloads). "
            "Metrics on synthetic data verify pipeline correctness and explainability — they do NOT predict "
            "real-world enterprise detection accuracy or false-positive rates."
        ),
    },
    {
        "name": "CIC-IDS2017",
        "bundled": False,
        "version": "2017",
        "source": "Canadian Institute for Cybersecurity (University of New Brunswick) — https://www.unb.ca/cic/datasets/ids-2017.html",
        "license": "Research / academic use (citation required; check UNB terms before redistribution).",
        "features": ["network flow stats (78 features) — requires mapping to FusionTrace network subset"],
        "labels": "BENIGN, DoS, DDoS, PortScan, Brute Force, Bot, Infiltration, Web Attack",
        "compatibility": "Partial: maps network connection frequency, ports, DNS/HTTP flags. Does NOT contain disk, memory, or browser features; do not concatenate blindly with host-level datasets.",
        "limitations": "Known flow-labeling artifacts and synthetic background traffic bias documented in academic literature.",
    },
    {
        "name": "NIST CFReDS",
        "bundled": False,
        "version": "current",
        "source": "NIST Computer Forensic Reference Data Sets — https://cfreds.nist.gov/",
        "license": "Public domain (U.S. Government work).",
        "features": "Reference disk images, memory dumps, and scenario artifacts extracted via Phase 3 engines.",
        "labels": "Case-level scenario ground truth (not pre-tabularized).",
        "compatibility": "End-to-end validation of Disk/Browser/Memory extraction before mapping to the 12-feature schema.",
        "limitations": "Small sample count per scenario; suitable for regression/validation rather than large supervised training.",
    },
    {
        "name": "Digital Corpora",
        "bundled": False,
        "version": "current",
        "source": "Digital Corpora (Garfinkel et al.) — https://digitalcorpora.org/",
        "license": "Research / educational use (per-corpus terms).",
        "features": "Real-world-style disk images, PCAPs, and file corpora.",
        "labels": "Mostly unlabeled; suitable for unsupervised anomaly detection and parser validation.",
        "compatibility": "Compatible after Phase 3 extraction.",
        "limitations": "Unlabeled scenarios require manual analyst labeling before supervised training.",
    },
    {
        "name": "MemLabs",
        "bundled": False,
        "version": "current",
        "source": "MemLabs Memory Forensics Labs — https://github.com/stuxnet999/MemLabs",
        "license": "Educational / open-source lab repository.",
        "features": "Windows memory images requiring Volatility 3 extraction.",
        "labels": "CTF challenge ground truth (malicious process/artifact indicators).",
        "compatibility": "Memory subset only (requires Volatility 3 installed).",
        "limitations": "CTF images are staged and sparse; unsuitable as sole supervised training data.",
    },
]


def generate_synthetic_forensics(n_samples: int = 600, seed: int = 42, anomaly_ratio: float = 0.22) -> tuple[list[dict[str, float]], list[int]]:
    """Generate deterministic controlled forensic scenario rows (benign vs 5 realistic attack scenarios)."""
    rng = random.Random(seed)
    n_anom = max(12, int(n_samples * anomaly_ratio))
    n_benign = max(24, n_samples - n_anom)
    rows: list[dict[str, float]] = []
    labels: list[int] = []

    # Benign baseline profiles (normal workstation, browser, office, routine DNS/HTTP)
    for _ in range(n_benign):
        row = {
            "process_spawn_count": float(rng.randint(1, 5)),
            "suspicious_parent_child_flag": 0.0,
            "network_conn_count": float(rng.randint(1, 18)),
            "unique_dst_ports": float(rng.randint(1, 3)),
            "high_risk_port_flag": 0.0,
            "dns_query_count": float(rng.randint(0, 6)),
            "max_dns_query_len": float(rng.randint(8, 30)) if rng.random() > 0.2 else 0.0,
            "http_suspicious_ua_flag": 0.0,
            "file_event_count": float(rng.randint(0, 6)),
            "deleted_file_flag": 1.0 if rng.random() < 0.06 else 0.0,
            "suspicious_extension_flag": 1.0 if rng.random() < 0.03 else 0.0,
            "off_hours_activity_flag": 1.0 if rng.random() < 0.08 else 0.0,
        }
        # Mild overlap / realistic noise so metrics aren't trivially 100.0%
        if rng.random() < 0.04:
            row["network_conn_count"] = float(rng.randint(19, 32))
            row["unique_dst_ports"] = float(rng.randint(3, 5))
        rows.append(row)
        labels.append(0)

    # 5 controlled forensic anomaly / suspicious scenarios
    for idx in range(n_anom):
        scenario = idx % 5
        row = {name: 0.0 for name in FEATURE_NAMES}
        row["process_spawn_count"] = float(rng.randint(1, 4))
        row["network_conn_count"] = float(rng.randint(2, 12))
        row["unique_dst_ports"] = float(rng.randint(1, 3))
        row["file_event_count"] = float(rng.randint(0, 4))
        row["off_hours_activity_flag"] = 1.0 if rng.random() < 0.65 else 0.0

        if scenario == 0:
            # C2 beaconing / high-risk port
            row["network_conn_count"] = float(rng.randint(35, 140))
            row["unique_dst_ports"] = float(rng.randint(2, 10))
            row["high_risk_port_flag"] = 1.0
            row["http_suspicious_ua_flag"] = 1.0 if rng.random() < 0.7 else 0.0
        elif scenario == 1:
            # DNS tunneling / exfiltration pattern
            row["dns_query_count"] = float(rng.randint(18, 80))
            row["max_dns_query_len"] = float(rng.randint(58, 120))
            row["network_conn_count"] = float(rng.randint(20, 75))
        elif scenario == 2:
            # Office -> PowerShell/cmd execution pattern
            row["process_spawn_count"] = float(rng.randint(6, 18))
            row["suspicious_parent_child_flag"] = 1.0
            row["http_suspicious_ua_flag"] = 1.0 if rng.random() < 0.5 else 0.0
        elif scenario == 3:
            # Double-extension / deleted staging payload
            row["file_event_count"] = float(rng.randint(8, 30))
            row["deleted_file_flag"] = 1.0
            row["suspicious_extension_flag"] = 1.0
        else:
            # Risky browser HTTP executable download + port fan-out
            row["file_event_count"] = float(rng.randint(4, 15))
            row["suspicious_extension_flag"] = 1.0
            row["http_suspicious_ua_flag"] = 1.0
            row["unique_dst_ports"] = float(rng.randint(5, 22))
            row["network_conn_count"] = float(rng.randint(15, 60))

        rows.append(row)
        labels.append(1)

    return rows, labels


def deduplicate_rows(rows: list[dict[str, Any]], labels: list[int] | None = None) -> tuple[list[dict[str, Any]], list[int] | None, int]:
    """Remove exact duplicate feature rows while preserving label alignment."""
    seen: set[tuple[Any, ...]] = set()
    out_rows: list[dict[str, Any]] = []
    out_labels: list[int] | None = [] if labels is not None else None
    removed = 0
    for idx, row in enumerate(rows):
        key = tuple(row.get(name) for name in FEATURE_NAMES)
        if key in seen:
            removed += 1
            continue
        seen.add(key)
        out_rows.append(row)
        if out_labels is not None and labels is not None:
            out_labels.append(labels[idx])
    return out_rows, out_labels, removed


def stratified_split(
    rows: list[dict[str, Any]],
    labels: list[int],
    test_ratio: float = 0.25,
    seed: int = 42,
) -> tuple[list[dict[str, Any]], list[int], list[dict[str, Any]], list[int]]:
    """Deterministic stratified train/test split preventing class collapse or leakage."""
    rng = random.Random(seed)
    by_class: dict[int, list[int]] = {}
    for idx, label in enumerate(labels):
        if label not in (0, 1):
            raise ValueError(f"Invalid binary label {label!r}; expected 0 or 1")
        by_class.setdefault(label, []).append(idx)

    train_idx: list[int] = []
    test_idx: list[int] = []
    for _cls, indices in sorted(by_class.items()):
        shuffled = list(indices)
        rng.shuffle(shuffled)
        cut = max(1, int(round(len(shuffled) * test_ratio)))
        if len(shuffled) <= 1:
            train_idx.extend(shuffled)
        else:
            test_idx.extend(shuffled[:cut])
            train_idx.extend(shuffled[cut:])

    rng.shuffle(train_idx)
    rng.shuffle(test_idx)
    return (
        [rows[i] for i in train_idx],
        [labels[i] for i in train_idx],
        [rows[i] for i in test_idx],
        [labels[i] for i in test_idx],
    )


class DatasetPreprocessor:
    """Fits train-only median imputation and z-score standardization (no test leakage)."""

    def __init__(self, feature_names: tuple[str, ...] = FEATURE_NAMES) -> None:
        self.feature_names = tuple(feature_names)
        self.medians: dict[str, float] = {}
        self.means: dict[str, float] = {}
        self.stds: dict[str, float] = {}
        self.fitted = False

    def _coerce(self, value: Any) -> float | None:
        if value is None or value == "":
            return None
        try:
            num = float(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Non-numeric feature value: {value!r}") from exc
        if math.isnan(num) or math.isinf(num):
            return None
        return num

    def fit(self, rows: list[dict[str, Any]]) -> "DatasetPreprocessor":
        if not rows:
            raise ValueError("Cannot fit preprocessor on empty dataset")
        for name in self.feature_names:
            valid = [v for v in (self._coerce(r.get(name)) for r in rows) if v is not None]
            med = float(statistics.median(valid)) if valid else 0.0
            self.medians[name] = med
            imputed = [v if v is not None else med for v in (self._coerce(r.get(name)) for r in rows)]
            mean = float(statistics.fmean(imputed))
            var = float(statistics.fmean((x - mean) ** 2 for x in imputed))
            std = math.sqrt(var)
            self.means[name] = mean
            self.stds[name] = std if std > 1e-9 else 1.0
        self.fitted = True
        return self

    def transform_row(self, row: dict[str, Any], scale: bool = True) -> tuple[list[float], dict[str, float], list[str]]:
        """Return (model_vector, imputed_raw_dict, missing_features_list)."""
        if not self.fitted:
            raise RuntimeError("Preprocessor must be fitted before transform")
        missing: list[str] = []
        imputed: dict[str, float] = {}
        vec: list[float] = []
        for name in self.feature_names:
            val = self._coerce(row.get(name))
            if val is None:
                missing.append(name)
                val = self.medians[name]
            imputed[name] = val
            vec.append((val - self.means[name]) / self.stds[name] if scale else val)
        return vec, imputed, missing

    def transform(self, rows: list[dict[str, Any]], scale: bool = True) -> list[list[float]]:
        return [self.transform_row(r, scale=scale)[0] for r in rows]

    def to_dict(self) -> dict[str, Any]:
        return {
            "feature_names": list(self.feature_names),
            "medians": self.medians,
            "means": self.means,
            "stds": self.stds,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DatasetPreprocessor":
        obj = cls(tuple(data["feature_names"]))
        obj.medians = dict(data["medians"])
        obj.means = dict(data["means"])
        obj.stds = dict(data["stds"])
        obj.fitted = True
        return obj
