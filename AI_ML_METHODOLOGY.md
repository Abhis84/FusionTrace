# AI/ML Forensic Intelligence Methodology

## Runtime backends
- **Anomaly Detection**: Isolation Forest (Liu, Ting & Zhou 2008) — pure-Python exact implementation (`pure_python_iforest`) when `scikit-learn` is not installed; reports runtime backend explicitly via `GET /api/v1/ml/status`.
- **Supervised Classification**: Random Forest (Breiman 2001, bagged Gini CART trees, `pure_python_rf`). `xgboost` is reported honestly as unavailable (`503`) until installed.
- **Explainability**: Baseline-perturbation leave-one-feature-out attribution (`baseline_perturbation_attribution`) when `shap` is not installed; reports exact method per prediction.
- **Model Persistence**: Versioned read-only JSON model store under private `storage/ml_models/` (`0o440`), ready for `joblib` when `scikit-learn`/`joblib` are installed.

## Dataset documentation
- **Bundled (`synthetic_forensics_v1`, MIT)**: Deterministic seeded scenario generator modeling benign workstation/browser profiles vs. 5 forensic scenarios (C2 beaconing, DNS tunneling, Office→PowerShell spawns, double-extension/deleted payload staging, risky HTTP executable downloads). Includes mild overlap noise so metrics verify real pipeline correctness rather than trivial perfection.
- **External reference benchmarks (NOT bundled)**: CIC-IDS2017, NIST CFReDS, Digital Corpora, and MemLabs are documented in `/api/v1/ml/status` with source URLs, licenses, feature compatibility notes, and limitations. Incompatible datasets are never blindly concatenated.

## Preprocessing & leakage prevention
1. Exact duplicate row removal (`deduplicate_rows`).
2. Deterministic stratified 75/25 train/test split (`stratified_split`).
3. Train-only median imputation and train-only z-score standardization (`DatasetPreprocessor`).
4. Binary label validation (`0`/`1`) and non-numeric input rejection (`422`).

## Evaluation & risk scoring
- Supervised and anomaly models report real held-out **accuracy**, **precision**, **recall**, **F1-score**, **false-positive rate**, and **confusion matrix** (`tn`, `fp`, `fn`, `tp`).
- Risk categories (`Informational`, `Low`, `Medium`, `High`, `Critical`) combine model score and transparent rule weights.
- **Critical limitation**: Model scores measure statistical similarity to training scenarios — they are **never** real-world probabilities or proof of malicious activity. Metrics on synthetic scenarios do not generalize directly to enterprise incident rates.
