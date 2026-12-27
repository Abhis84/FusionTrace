# Technology Stack and Dependency Assessment

Updated: 2026-12-28. Host availability was checked with `backend/.venv/bin/python scripts/check_deps.py`. Presence is not equivalent to parser compatibility or forensic validation.

## Runtime

| Item | Observed |
|---|---|
| Host | Kali Linux, 2026.3; kernel 7.0.12-kali-amd64 |
| Python | 3.14.6 (project venv) |
| Node / npm | Node 24.19.0 / npm 11.16.0 |
| pnpm | Not installed |
| Git | Installed, but workspace `.git` is empty/not a valid repository |
| Host resources | 12 logical CPUs, approximately 7.1 GiB RAM, approximately 53 GiB workspace filesystem free at initial inspection |

## Application stack

| Layer | Present and used |
|---|---|
| Frontend | React 19, TypeScript 5.7, Vite 6, Tailwind v4, React Router v7, Zustand v5, TanStack Query v5, Lucide React, Recharts 3, `@xyflow/react` 12 |
| Backend | FastAPI 0.115 range, Pydantic, SQLAlchemy 2, Uvicorn, Alembic, HTTPX/pytest |
| Database | SQLite for standalone mode; PostgreSQL URL support via psycopg driver, not tested against a live server |
| Desktop | Tauri v2 source/config scaffold; no Rust/Cargo toolchain on this host, so no native binary tested |

## Forensic tools

| Tool | Host availability | Tested behavior |
|---|---|---|
| The Sleuth Kit CLI | Installed; `fls`, `mmls`, `fsstat`, `ils`, `icat`, `tsk_recover` | Disk adapter tested with generated ext2 image |
| TShark / capinfos | Installed | Network adapter tested with generated PCAP |
| Browser SQLite | Python stdlib `sqlite3` | Read-only Chromium/Firefox fixtures tested |
| plist/archive | Python stdlib `plistlib`, `zipfile`, `tarfile` | Mobile-style fixture handling tested |
| Volatility 3 / `vol` | Missing | Adapter and parser normalization exist; real memory analysis not run |
| libewf / `ewfinfo` | Missing | E01 parsing not tested |
| Zeek, Scapy | Missing | Optional paths unavailable |
| ALEAPP, iLEAPP | Missing | Optional extraction hooks unavailable; built-in mobile inspection is separate |

## AI/ML and reporting

`scikit-learn`, XGBoost, PyTorch, pandas, NumPy, joblib, SHAP, NetworkX, and ReportLab are absent from the project venv. The current code uses pure-Python Isolation Forest and Random Forest implementations, baseline perturbation explanations, graph fallback, and a built-in PDF writer. These are tested on bundled deterministic synthetic data/fixtures. External corpora are documented but not bundled or included in the reported model results.

## Dependency rules

- Use `backend/.venv/bin/python scripts/check_deps.py` from repository root to check host executables and the project interpreter.
- Optional tools must report missing dependencies; never present a tool binary as proof that a format is supported.
- Do not install optional forensic dependencies on production systems without checking their format support and isolation requirements.
- Keep model metrics, parser versions, unsupported formats, and dataset provenance in reports.
