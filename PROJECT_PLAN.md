# FusionTrace Project Plan and Current State

Updated: 2026-12-28

## Purpose

FusionTrace is a local-first case workspace for preserving digital evidence, running available forensic adapters, normalizing source-linked artifacts, scoring them with documented ML baselines, correlating artifacts, reconstructing a timeline, and producing cited investigation outputs.

## Repository and environment

- Host checked: Kali Linux, Python 3.14.6, Node.js 24.19.0, npm 11.16.0. pnpm, Rust/Cargo, PostgreSQL server, Volatility 3, Zeek, ALEAPP, and iLEAPP are absent.
- Installed host tools: The Sleuth Kit CLI (`fls`, `mmls`, `fsstat`, `ils`, `icat`, `tsk_recover`) and TShark/capinfos. Python `sqlite3`, `plistlib`, and archive modules support browser/mobile inspection.
- Project virtual environment contains FastAPI, SQLAlchemy, Alembic, pytest, and the API dependencies. Optional scientific packages are absent; FusionTrace uses its documented pure-Python ML and graph implementations.
- The workspace `.git` directory is empty and is not a usable Git checkout. No history or remote was available for review.

## Implemented scope

1. **Foundation**: Authentication, revocable sessions, role checks, case creation/edit/archive, assignment, notes, dashboard, and audit events.
2. **Evidence**: Chunked ingestion and hashing, file-type gates, original/working-copy references, verification history, HMAC custody ledger, transfers, async verification jobs, and authorized downloads.
3. **Forensic adapters**: Disk (TSK), network (tshark/capinfos), browser SQLite, mobile plist/archive/SQLite inspection, and a Volatility 3 adapter. Tool availability is checked at runtime.
4. **Artifact/ML**: Common source-linked artifact model; deterministic Isolation Forest and Random Forest implementations; holdout metrics, feature attributions, risk scoring, and model registry.
5. **Correlation/reconstruction**: Explainable multi-signal links, evidence graph, timeline, conflict/precision flags, reconstruction stages, and a controlled synthetic benchmark.
6. **Copilot/reports/desktop scaffold**: Case-scoped local retrieval with artifact citations; generated PDF with digest; restricted Tauri v2 source scaffold.
7. **Final validation**: Security-focused tests and synthetic end-to-end demo.

The above describes tested repository behavior; it does not establish field forensic validity or production readiness. Volatility execution and native Tauri packaging are not validated on this host.

## Module boundaries

- Auth and case policy: `backend/app/main.py`, `models.py`, `security.py`.
- Evidence storage and custody: `evidence_service.py`, `evidence_jobs.py`, evidence API routes.
- Forensics: `backend/app/forensics/{base,registry,runner,disk,memory,network,browser,mobile}.py`.
- ML: `backend/app/ml/`.
- Correlation/timeline/graph: `backend/app/correlation/`.
- Copilot: `backend/app/copilot/`.
- Reports: `backend/app/reports/`.
- Frontend pages: `frontend/src/pages/`; API shell and route tree in `frontend/src/App.tsx`.

## Phase acceptance snapshot

| Phase | State | Evidence |
|---|---|---|
| 0 Planning | Complete | Repository docs and environment inspection |
| 1 Foundation | Implemented | API/UI and migration tests |
| 2 Evidence | Implemented | Hash, working-copy, custody, async verification tests |
| 3 Forensics | Implemented with host-dependent adapters | Real synthetic TSK/tshark/browser/mobile fixtures; Volatility unavailable |
| 4 ML | Implemented | Deterministic synthetic holdout pipeline and API lifecycle tests |
| 5 Correlation | Implemented | Ground-truth synthetic benchmark and API tests |
| 6 Copilot/reports/desktop | Web and PDF paths tested; desktop scaffold only | Copilot/PDF tests; Tauri static security test, no native build |
| 7 QA | Backend suite and frontend build passed | 24 backend tests; `npm run build` |

## Remaining work

- Validate Volatility 3 on a supported memory image and install/test E01, Zeek, ALEAPP/iLEAPP adapters on a dedicated forensic workstation.
- Run native Tauri builds on Ubuntu and Windows with the required Rust/WebView toolchains.
- Benchmark multi-gigabyte upload/download and analysis throughput with representative authorized corpora; current timings are small synthetic fixtures.
- Validate model and correlation behavior on licensed, labeled real-world datasets before operational use.
- Add externally controlled custody anchoring and formal backup/restore exercises for deployments that need those assurances.
