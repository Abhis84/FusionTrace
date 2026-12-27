# Research Methodology — Cross-Source Correlation & Incident Reconstruction

## Objective
Evaluate whether explainable multi-signal cross-source correlation improves investigative recall without inflating false relationships compared to independent artifact analysis and single-signal rule-based matching.

## Correlation Scoring Algorithm
Each compatible artifact pair $(a, b)$ is scored across up to 7 independent signals combined via noisy-OR:

$$S(a, b) = 1 - \prod_{i}(1 - w_i)$$

| Signal | Weight | Notes |
| :--- | :--- | :--- |
| Exact SHA-256 hash | `0.96` | `direct_match` (content identity) |
| Exact normalized file path | `0.72` | Cross-source path match |
| Shared filename (basename) | `0.52` | Flags verification limit (no hash) |
| Process ID (memory context) | `0.62` | Flags PID reuse caveat |
| Network IP (+ port bonus) | `0.60` (+`0.16`) | Flags NAT/CDN/proxy caveat |
| Domain / hostname | `0.58` | Links URL/download ↔ DNS/HTTP/TLS |
| Shared entity identifier | `0.48` | Account / phone / user |
| Timestamp proximity | `≤ 0.24` | **Hard-capped** strictly below `0.55` strong threshold |

### Relationship Categories
- `direct_match`: exact content hash (`≥ 0.90`).
- `strong_correlation`: ≥1 non-temporal signal with combined score `≥ 0.55`.
- `weak_correlation`: ≥1 non-temporal signal below `0.55`.
- `unverified_hypothesis`: temporal proximity only (capped `≤ 0.24`; emitted only within `60s` across distinct sources).

## Graph & Timeline Semantics
- Graph engine uses a typed adjacency-list directed multigraph (`networkx_compatible_digraph`) supporting BFS shortest path, connected components, and degree hub ranking (switches to `networkx` metadata when installed).
- Every timeline event preserves original & normalized UTC timestamps, precision, timezone status, and provenance (`directly_observed`, `derived`, `inferred`, `ai_hypothesis`).
- Ambiguous timestamps and inverted sequences are flagged explicitly rather than silently resolved. Temporal order never implies causality.

## Controlled Ground-Truth Benchmark
Run live via `GET /api/v1/correlation/evaluation` (`backend/app/correlation/evaluation.py`): compares `independent`, `rule_based` (hash + exact IP), and `multi_signal` on an 8-artifact multi-source incident with 6 ground-truth links and 2 distractors (including a coincidental timestamp).

**Limitations**: The controlled benchmark is synthetic and small; real-world precision/recall and false relationship rates must be re-measured on annotated external corpora (e.g., NIST CFReDS, Digital Corpora) before claiming generalizable improvements.
