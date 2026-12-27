# FusionTrace — B.Tech Final-Year Project Report

## 1. Abstract
FusionTrace is a local-first, hybrid digital forensics investigation platform designed to address the fragmentation of multi-source cyber incident analysis. Built with a FastAPI/SQLAlchemy/Alembic backend, a React/TypeScript/Vite frontend, and a restricted Tauri v2 desktop scaffold, FusionTrace integrates cryptographic evidence preservation, five modular forensic engines (Disk via The Sleuth Kit, Network via `tshark`, Browser via read-only SQLite, Mobile backup inspection, and an optional Volatility 3 memory adapter), explainable AI/ML anomaly detection and classification (Isolation Forest and Random Forest), multi-signal cross-source evidence correlation, unified timeline reconstruction with uncertainty flags, an interactive evidence graph, a case-scoped local RAG investigation copilot, and SHA-256-hashed PDF forensic report generation. On controlled synthetic validation scenarios, all 24 backend tests pass (covering authentication, RBAC, integrity, custody tampering, real TSK/tshark/SQLite execution, ML pipelines, correlation, copilot grounding, PDF generation, and security controls). All reported metrics reflect controlled synthetic fixtures and are not claimed as field-validated enterprise error rates.

## 2. Introduction
Modern incident response spans disk images, volatile memory, packet captures, browser databases, and mobile backups. Investigators routinely stitch together outputs from incompatible CLI tools using spreadsheets, creating risks of broken chain-of-custody, lost provenance, timestamp misinterpretation, and missed cross-source links. FusionTrace unifies these stages inside a single auditable, local-first workspace while preserving strict evidentiary traceability.

## 3. Problem Statement
Existing single-domain forensic tools operate in silos, lack unified tamper-evident provenance across tool outputs, often present black-box ML scores without feature explanations or uncertainty indicators, and risk leaking sensitive evidence when sent to external cloud AI services. There is a need for an integrated, transparent, privacy-preserving forensic platform that links every finding, correlation, ML score, and report statement back to verifiable source artifacts.

## 4. Objectives
1. Provide secure account access, role-based authorization, and case management for local and multi-user deployments.
2. Preserve original evidence read-only with streaming SHA-256/SHA-512 verification and HMAC-SHA-256 hash-chained custody logs.
3. Extract and normalize artifacts from disk, memory, network, browser, and mobile sources into a single 16-field common artifact schema.
4. Train, evaluate, persist, and explain anomaly detection (Isolation Forest) and supervised baseline (Random Forest) models without random scores or data leakage.
5. Correlate artifacts across sources using multi-signal explainable scoring (preventing temporal proximity alone from creating strong links), construct an interactive evidence graph, and reconstruct unified timelines with ambiguity/conflict flags.
6. Provide a case-scoped local RAG investigation copilot and reproducible SHA-256-hashed PDF forensic report generation inside a hybrid web/desktop architecture.

## 5. Literature Review
- **Isolation Forest** (Liu, Ting & Zhou, 2008): Isolates anomalies through random recursive partitioning, producing anomaly scores from expected BST path length without assuming Gaussian distributions.
- **Random Forest** (Breiman, 2001): Ensemble of bagged CART decision trees using random feature subspaces, offering robustness against variance and intrinsic impurity-based feature importance.
- **Digital Forensics Preservation & TSK** (Carrier, 2005): File-system forensic analysis principles separating partition/volume/filesystem/metadata layers, implemented in The Sleuth Kit.
- **Benchmark Corpora**: CIC-IDS2017 (Sharafaldin et al., UNB) for network flow research, NIST CFReDS for forensic reference validation, Digital Corpora (Garfinkel et al.) for disk/network corpora, and MemLabs for memory forensics education. *(External corpora are referenced for compatibility and not bundled in this repository.)*

## 6. Existing System
Traditional workflows rely on standalone tools (`fls`, `tshark`, Volatility, DB browsers) combined with ad-hoc scripts and manual report writing. Weaknesses include disconnected evidence stores, unlinked custody records across analysis runs, lack of normalized UTC timestamps with explicit ambiguity flags, and no integrated cross-source graph or explainable ML triage layer.

## 7. Proposed System
FusionTrace provides an end-to-end, API-driven platform with a single normalized artifact store (`Artifact`), strict case-level access control (`404` on inaccessible resources to prevent existence disclosure), working-copy/read-only analysis execution, explicit dependency honesty (missing external tools trigger warnings rather than fabricated outputs), and full traceability from raw tool output through ML explanations, correlation edges, copilot citations, and PDF appendices.

## 8. System Architecture
```
[ React 19 + TS + Vite / Tauri v2 Shell ]
                  |
                  v  (REST /api/v1, Bearer HMAC tokens)
         [ FastAPI Backend ]
   +--------------+--------------+------------------+
   |              |              |                  |
Auth & RBAC   Evidence Vault  5 Forensic Engines  AI/ML & XAI
(scrypt +     (1 MiB chunks,  (TSK, tshark,       (IForest, RF,
AuthSession)   SHA-256/512,    read-only SQLite,   LOFO attr.,
               HMAC custody)   plist/zip, Vol3*)   Risk 0-100)
   |              |              |                  |
   +--------------+--------------+------------------+
                  |
     Correlation, Graph, Timeline & Reconstruction
       (7-signal noisy-OR, BFS, conflict flags)
                  |
     Local RAG Copilot & PDF 1.4 Report Builder
                  |
  [ SQLAlchemy 2.0 + Alembic (SQLite / PostgreSQL) ]
  [ Private Read-Only Object Store (0o700 / 0o440) ]
```

## 9. Methodology
Development progressed through 7 gated phases (Planning → Foundation → Evidence Integrity → Forensic Engines → AI/ML Intelligence → Correlation/Graph/Timeline → Copilot/Reports/Tauri → QA/Security/Validation). Each phase required passing automated unit/integration tests and a clean TypeScript production build before advancing.

## 10. Module Descriptions
- **Authentication & Case Management**: Salted `scrypt` hashing, 8-hour HMAC-SHA-256 bearer tokens tied to revocable DB `AuthSession` rows, admin/investigator roles, case CRUD/archive/notes/assignments, and structured JSON audit logging.
- **Evidence Vault & Integrity**: Streaming 1 MiB uploads, configurable size cap, extension + magic-byte validation, opaque UUID storage (`0o700`/`0o440`), dual SHA-256/SHA-512 digests, working-copy creation & verification, async verification jobs, transfers, and HMAC-SHA-256 hash-chained custody events.
- **Five Forensic Engines**: Disk (TSK `mmls`/`fsstat`/`fls`/`ils`/`icat`), Memory (Volatility 3 allowlisted plugin adapter), Network (`tshark`/`capinfos`, `encrypted_payload_decrypted: false`), Browser (immutable read-only Chromium/Firefox SQLite), Mobile (ALEAPP/iLEAPP hooks + read-only zip/tar/plist/SQLite inspection).
- **AI/ML Engine**: 12-feature structured vector mapped from real Phase 3 artifacts, leak-free `DatasetPreprocessor`, pure-Python Isolation Forest & Random Forest (with optional library status reporting), baseline-perturbation feature attributions, risk categories (`Informational`–`Critical`), and model versioning/registry.
- **Correlation, Graph, Timeline & Reconstruction**: 7-signal noisy-OR correlation (temporal proximity hard-capped ≤ 0.24), typed `networkx_compatible_digraph` with BFS shortest path (`min_confidence=0.5`), unified timeline with provenance classes & conflict detection, 5-stage incident sequence (missing stages marked honestly), and live 3-way ground-truth benchmark.
- **Copilot, PDF Reports & Tauri Desktop**: Case-scoped deterministic local RAG copilot with 7 intents and artifact citations; dependency-free PDF 1.4 18-section report writer with SHA-256 digest; restricted Tauri v2 shell (`capabilities/default.json` without unrestricted shell access).

## 11. Dataset Descriptions
- **Bundled (`synthetic_forensics_v1`, MIT)**: Deterministic seeded generator (`seed=42`, `n=600`, 450 train / 150 test stratified split, 0 duplicates removed) modeling benign profiles vs. 5 forensic attack scenarios (C2 beaconing, DNS tunneling, Office→PowerShell spawns, double-extension/deleted payloads, risky HTTP downloads).
- **External reference datasets (not bundled)**: CIC-IDS2017, NIST CFReDS, Digital Corpora, and MemLabs — documented in `AI_ML_METHODOLOGY.md` and `/api/v1/ml/status`.
- **Forensic Engine Fixtures**: Programmatically generated ext2 disk image (`mkfs.ext2`/`debugfs` with deleted & double-extension files), Ethernet/IPv4 PCAP (DNS/HTTP/port 4444), Chromium & Firefox SQLite DBs, iOS `.plist`, and Android backup `.zip` with call/SMS SQLite tables.

## 12. Implementation
- **Backend**: Python 3.14, FastAPI 0.115, SQLAlchemy 2.0, Alembic (migrations `0001`–`0006`), SQLite default / PostgreSQL compatible.
- **Frontend**: React 19, TypeScript 5.7, Vite 6, Tailwind CSS v4, TanStack Query v5, Zustand v5, React Router v7, Recharts 3, `@xyflow/react` 12, Lucide icons.
- **Desktop**: Tauri v2 (`desktop/src-tauri/`), loopback-only backend health probe and notifications, zero unrestricted shell plugin.

## 13. Testing
The 24-test suite covers authentication, RBAC, upload/extension/size checks, working-copy integrity, async hashing, custody tampering, path traversal, SQL injection, XSS data handling, subprocess allowlist and bounded-output enforcement, storage permissions (`0o700`/`0o440`), production secret requirements, adapter fixtures (Volatility execution unavailable), ML preprocessing/training/persistence/explainability, correlation/graph/timeline/reconstruction, copilot grounding/case isolation, PDF structure/hashes, Tauri static security posture, and an 11-step synthetic end-to-end demonstration using disk, PCAP, and browser fixtures. It does not include a working memory dump because Volatility 3 is unavailable on the host.

## 14. Results
Measured live from this host (Python 3.14.6, `backend/.venv`):
- **Isolation Forest (`synthetic_forensics_v1`, 450 train / 150 test, `seed=42`)**: Accuracy `0.9867`, Precision `0.9697`, Recall `0.9697`, F1 `0.9697`, FPR `0.0085`, Confusion Matrix `TN=116, FP=1, FN=1, TP=32` (`87.1 ms` fit in the repeat run).
- **Random Forest (`synthetic_forensics_v1`, 450 train / 150 test, `seed=42`)**: Accuracy `1.0000`, Precision `1.0000`, Recall `1.0000`, F1 `1.0000`, FPR `0.0000`, Confusion Matrix `TN=117, FP=0, FN=0, TP=33` (`162.5 ms` fit in the repeat run). Top features: `dns_query_count` (`0.1842`), `network_conn_count` (`0.1523`), `http_suspicious_ua_flag` (`0.1370`), `max_dns_query_len` (`0.1204`), `off_hours_activity_flag` (`0.1203`). *(Synthetic metrics verify pipeline correctness and do NOT generalize to real-world enterprise incident rates.)*
- **Cross-Source Correlation Benchmark (8 artifacts, 6 ground-truth links, 2 distractors)**:
  - Independent analysis: Precision `0.0`, Recall `0.0`, F1 `0.0`, FRR `0.0`, `0.004 ms`.
  - Rule-based single-signal (hash + exact IP): Precision `1.0`, Recall `0.3333`, F1 `0.5000`, FRR `0.0`, `0.302 ms` (`TP=2, FP=0, FN=4`).
  - Enhanced multi-signal (FusionTrace): Precision `1.0`, Recall `1.0`, F1 `1.0`, FRR `0.0`, `0.303 ms` (`TP=6, FP=0, FN=0`, 19 total links including weak/unverified hypotheses; timeline ordering accurate).

## 15. Performance Evaluation
Live end-to-end timings measured during the automated 11-step demonstration scenario (`tests/test_security_and_demo.py`, Linux Python 3.14.6):
- Import + SHA-256/512 verification (3 small synthetic items including 2 MiB ext2 disk image, PCAP, Chromium SQLite DB): **`98.9 ms`**
- Disk Forensics Engine (The Sleuth Kit `mmls`/`fsstat`/`ils`/`fls`/`icat`): **`221.5 ms`**
- Network Forensics Engine (`capinfos` + `tshark`): **`689.9 ms`**
- Browser Forensics Engine (immutable read-only SQLite): **`71.4 ms`**
- AI/ML (train Isolation Forest + Random Forest + score case artifacts): **`305.8 ms`**
- Cross-Source Correlation + Timeline + Evidence Graph: **`37.1 ms`** (3-way benchmark `multi_signal`: `0.303 ms`)
- PDF Forensic Report Generation (18 sections + SHA-256 + download): **`249.1 ms`**

## 16. Limitations
1. Optional host tools (`volatility3`, `pytsk3`, `pyewf`/`ewfinfo`, `zeek`, `scapy`, `aleapp`, `ileapp`, `scikit-learn`, `xgboost`, `shap`, `networkx`, `reportlab`, `ollama`, `rustc`/`cargo`) are not installed on this host; FusionTrace uses transparent built-in alternatives or reports missing dependencies honestly.
2. Application-level `0o440` permissions and HMAC-SHA-256 custody chains protect against casual mutation while `FUSIONTRACE_SECRET_KEY` remains secret, but do **not** provide WORM storage, trusted RFC 3161 timestamps, or legal admissibility certification.
3. Synthetic ML and correlation benchmarks are small and clean; real-world field validation on annotated external corpora is required before deployment claims.
4. The browser UI currently buffers downloaded evidence in a `Blob`; very large authenticated downloads should use a streaming browser transport. Uploads are chunked by the route after multipart parsing; production deployments must apply a reverse-proxy request-body limit to bound multipart temporary storage.

## 17. Future Scope
- Install and validate Volatility 3, `pytsk3`/`libewf`, Zeek, ALEAPP/iLEAPP on a full forensic workstation image.
- Validate ML models and correlation weights against labeled NIST CFReDS, Digital Corpora, and CIC-IDS2017 subsets with cross-validation.
- Integrate `scikit-learn`/`joblib`/`xgboost`/`shap` accelerators and local Ollama LLM synthesis behind explicit consent controls.
- Anchor custody chain digests to an external append-only witness / RFC 3161 timestamp authority.
- Compile and sign native Tauri v2 desktop installers for Ubuntu and Windows.

## 18. Conclusion
FusionTrace delivers a cohesive, auditable, local-first digital forensics platform uniting evidence integrity, multi-source artifact extraction, explainable ML triage, cross-source correlation, incident reconstruction, evidence-grounded RAG assistance, and reproducible PDF reporting in a single codebase.

## 19. References
1. Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). “Isolation Forest.” *2008 Eighth IEEE International Conference on Data Mining*, 413–422. DOI: 10.1109/ICDM.2008.17.
2. Breiman, L. (2001). “Random Forests.” *Machine Learning*, 45(1), 5–32. DOI: 10.1023/A:1010933404324.
3. Carrier, B. (2005). *File System Forensic Analysis*. Addison-Wesley Professional. (The Sleuth Kit: https://www.sleuthkit.org/)
4. Sharafaldin, I., Habibi Lashkari, A., & Ghorbani, A. A. (2018). “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization.” *Proceedings of ICISSP*, 108–116. DOI: 10.5220/0006639801080116. CIC-IDS2017 is cited as external context; it is not bundled or used for the reported model metrics.
5. NIST Computer Forensic Reference Data Sets (CFReDS): https://cfreds.nist.gov/
6. Digital Corpora: https://digitalcorpora.org/
7. MemLabs: https://github.com/stuxnet999/MemLabs
8. Wireshark / TShark Documentation: https://www.wireshark.org/docs/
9. Tauri v2 Security & Capabilities Documentation: https://v2.tauri.app/security/
