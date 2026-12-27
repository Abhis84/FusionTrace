# FusionTrace Task Tracker

Updated: 2026-12-28

## Phase 0 — Planning

- [x] Repository and toolchain inspection documented.
- [x] Modular architecture and implementation roadmap documented.

## Phase 1 — Application Foundation

- [x] FastAPI configuration, database, authentication, session handling, and role checks.
- [x] React/TypeScript shell, protected routes, case management, dashboard, and honest module states.
- [x] Alembic foundation migration and API tests.

## Phase 2 — Evidence Management and Integrity

- [x] Chunked multipart upload with configurable per-file byte limit and safe display filenames.
- [x] Extension and selected file-signature validation; opaque storage references under private directories.
- [x] SHA-256 and SHA-512 calculated while streaming, without reading full evidence into memory.
- [x] Original evidence preserved as a read-only file; controlled read-only working-copy creation and rehash.
- [x] Original integrity verification history and evidence status updates on mismatch.
- [x] Per-evidence, HMAC-SHA-256 linked custody events, chronological history, and chain verification.
- [x] Evidence Vault inventory, filters, case selection, folder/file import, progress, details, hashes, custody, verification, and downloads.
- [x] Alembic migration 0002 for hashes, working-copy metadata, custody events, and integrity checks.
- [x] Documentation for parser support and custody trust limits.
- [x] Backend tests cover supported and rejected upload, hashes, verification, copy, custody validation, unauthorized reads, and tampering.
- [x] Add a multi-megabyte upload and configured size-limit regression test.
- [x] Final migration and frontend production-build rerun after latest UI fixes.
- [x] Sync `/api/v1/capabilities`, Evidence Vault sidebar count, case detail evidence summary, README, and upload pre-validation/cleanup.
- [x] Evidence type filter, `source_info`, and `acquired_at` inputs in Evidence Vault UI.
- [x] Working-copy re-verification (`?target=working_copy`) and `evidence.transferred` custody action with UI controls.
- [x] Async background hashing verification jobs (`verify-async` / `jobs/{job_id}`) with live byte progress bar and polling UI.

### Phase 2 capability boundary

Evidence is preserved and integrity checked. The upload service does not parse or analyze evidence. TSK, Volatility, tshark, Zeek, ALEAPP, and iLEAPP adapters are not part of this phase. E01 files are accepted only when the extension and EVF header validate; no E01 parser is integrated. Folder imports create one evidence record per file and preserve the relative path as source metadata.

## Phase 3 — Multi-Source Digital Forensic Engines

- [x] Common adapter framework (`base.py`, `registry.py`, `runner.py`) with safe allowlisted subprocess execution (`shell=False`, timeouts, bounded stdout).
- [x] Alembic migration `0003_forensic_engines` for `analysis_jobs` and normalized `artifacts` table (16-field common schema) + preserved raw JSON outputs.
- [x] Disk Forensics Engine (The Sleuth Kit `mmls`, `fsstat`, `fls`, `ils`, `icat` + optional `pytsk3`/`libewf` E01 checks).
- [x] Memory Forensics Engine (Volatility 3 allowlisted plugin adapter, plugin run log, suspicious process indicators, honest missing-dependency warning).
- [x] Network Forensics Engine (`tshark` + `capinfos` + optional `zeek`/`scapy`, DNS/HTTP/TLS SNI metadata, conversations, suspicious indicators, explicit `encrypted_payload_decrypted: false`).
- [x] Browser Forensics Engine (read-only immutable SQLite URI extraction for Chromium & Firefox history, downloads, searches, cookie metadata, suspicious downloads).
- [x] Mobile Forensics Engine (ALEAPP/iLEAPP adapter hooks + safe read-only Android backup zip/tar, iOS plist, and SQLite call-log/SMS inspection; no device lock bypass).
- [x] Forensic API routes (`engines`, `{engine}/analyze`, `jobs`, `jobs/{id}/raw`, `artifacts`, `artifacts/export?format=json|csv`) with `analysis.initiated` / `analysis.completed` custody events.
- [x] Frontend `ForensicsEnginePage` wired for all 5 engines (dependency badges, evidence picker, progress polling, artifact filtering, expandable raw metadata, JSON/CSV/raw export).
- [x] Independent and end-to-end tests with real synthetic fixtures (ext2 + deleted file, PCAP, Chromium/Firefox SQLite, plist + Android zip, Volatility 3 parser unit test).

### Phase 3 host dependency notes

- **Installed & live-tested on host**: The Sleuth Kit 4.14.0 (`fls`, `mmls`, `fsstat`, `ils`, `icat`, `tsk_recover`), TShark 4.6.6 + `capinfos`, Python `sqlite3` read-only, `plistlib`/`zipfile`/`tarfile`.
- **Optional / not installed on host** (reported honestly as warnings; no fake results generated): `volatility3`/`vol`, `pytsk3`, `pyewf`/`ewfinfo`, `zeek`, `scapy`, `aleapp`, `ileapp`.

## Phase 4 — AI/ML Forensic Intelligence Engine

- [x] Alembic migration `0004_ml_intelligence` for `ml_models` and `ml_predictions`.
- [x] 12-feature structured forensic schema (`features.py`) mapping real Phase 3 artifacts to ML input vectors.
- [x] Documented dataset catalog (`synthetic_forensics_v1` bundled + CIC-IDS2017, NIST CFReDS, Digital Corpora, MemLabs reference notes) and leak-free `DatasetPreprocessor`.
- [x] Real Isolation Forest (`pure_python_iforest`) and Random Forest (`pure_python_rf`) with exact held-out metrics (accuracy, precision, recall, F1, FPR, confusion matrix) and honest `503` for unavailable `xgboost`.
- [x] Per-prediction explainability (baseline-perturbation feature attributions, risk categories `Informational`–`Critical`, explicit score ≠ maliciousness disclaimer).
- [x] Model persistence, versioning, active/archived replacement controls, and AI Intelligence API routes (`status`, `models`, `models/train`, `models/{id}/activate`, `predict/custom`, `predict/case/{id}`, `predictions`).
- [x] Interactive `IntelligencePage` with Recharts risk distribution & feature importance charts, model registry/metrics table, case artifact scoring, and expandable explanations linked to evidence.
- [x] Unit & end-to-end API tests (`test_ml.py`) covering preprocessing, leakage prevention, training, save/load, prediction, explainability, invalid/missing inputs, and RBAC.

## Phase 5 — Cross-Source Evidence Correlation & Incident Reconstruction

- [x] Alembic migration `0005_correlation_engine` for `correlation_links` and `incident_reconstructions`.
- [x] Multi-signal 7-method correlation engine (`engine.py`) with noisy-OR scoring, strict temporal-alone cap (`≤ 0.24`), 4 strength categories, explanations, and limitations.
- [x] Evidence Graph engine (`graph.py`) with typed nodes, BFS shortest path, connected components, hub ranking, and React Flow coordinates (`networkx` optional / pure-Python digraph fallback).
- [x] Unified chronological timeline (`timeline.py`) with original & normalized UTC timestamps, precision/timezone uncertainty, conflict detection, and 4 provenance classes.
- [x] 5-stage incident sequence reconstruction (`reconstruction.py`) clearly reporting observed vs. missing stages (never fabricated).
- [x] Live controlled ground-truth benchmark (`evaluation.py`) comparing independent vs. rule-based vs. multi-signal correlation.
- [x] Frontend `CorrelationPage`, `TimelinePage`, and interactive React Flow `GraphPage` with node/edge inspection panels and live benchmark chart.
- [x] Unit, benchmark, and API E2E tests (`test_correlation.py`).

## Phase 6 — Advanced Intelligence and Hybrid Application

- [x] Alembic migration `0006_copilot_reports` for `forensic_reports` and `copilot_exchanges`.
- [x] Local case-scoped evidence-grounded RAG Investigation Copilot (`copilot/rag.py`) covering all 7 forensic intents, strict RBAC, exact artifact citations, uncertainties, and zero cross-case leakage. External LLM disabled by default (opt-in only).
- [x] Dependency-free standards-compliant PDF 1.4 forensic report generator (`reports/pdf_writer.py`, `reports/builder.py`) producing all 18 sections with SHA-256 report integrity hash and read-only storage (`0o440`). Automatic `reportlab` detection flag included.
- [x] Restricted Tauri v2 desktop scaffold (`desktop/`) with loopback-only health check, notifications, and zero unrestricted shell permissions.
- [x] Frontend `CopilotPage` (`/copilot`) and `ReportsPage` (`/reports`) integrated; all 8 dashboard KPIs now show live DB counts; `SettingsPage` updated for hybrid deployment.
- [x] Comprehensive tests (`test_phase6.py`) verifying all 7 copilot intents, empty-case non-hallucination, cross-case `404`, real PDF structure/hash/content, live dashboard metrics, and Tauri security posture.

### Environment notes

- `reportlab` is not installed in `backend/.venv`; FusionTrace uses its built-in pure-Python PDF 1.4 writer (`pure_python_pdf14`) and detects `reportlab` automatically if installed later.
- `rustc`/`cargo`/`tauri` CLI are not installed on this host; `desktop/` contains the ready-to-build Tauri v2 project and security capabilities.
- `ollama` is not installed; Copilot uses local deterministic evidence-grounded RAG with zero external data transfer.

## Phase 7 — Final Testing, Security, Optimization & Delivery

- [x] Security validation suite (`test_security_and_demo.py`): subprocess allowlist and bounded output, filename/path traversal, SQLi, XSS raw handling, `0o700`/`0o440` permissions, custody tamper detection, forged tokens, production secret enforcement, and Tauri capability check.
- [x] Full 11-step end-to-end demonstration scenario passing on real ext2/TSK, PCAP/`tshark`, and Chromium SQLite fixtures with live timings.
- [x] Helper scripts added (`scripts/start_backend.sh`, `scripts/start_frontend.sh`, `scripts/check_deps.py`).
- [x] Final documentation updated (`PROJECT_REPORT.md` 19-section B.Tech report, `TESTING.md`, `INSTALLATION.md`, `TASK_TRACKER.md`, `README.md`, `API_DOCUMENTATION.md`, `AI_ML_METHODOLOGY.md`, `RESEARCH_METHODOLOGY.md`).
- [x] Verified: **24/24 backend tests passing** (`pytest -q --durations=12`, 9.46 s), Alembic at **`0006_copilot_reports`**, and frontend production build succeeds.
- [x] Fixed CSV export test-client streaming stall by returning the already-buffered CSV string as a bounded response.
- [x] Captured one small synthetic demo timing sample; see `TESTING.md` and `PROJECT_REPORT.md`. It is not a large-evidence throughput benchmark.

## Status

Phases 0–7 are implemented and the documented automated suite/build checks pass. Known host and validation limits remain as listed in README, INSTALLATION, TESTING, and PROJECT_REPORT; this is not a production-readiness or forensic-validity claim.
