# FusionTrace Architecture

## Runtime layout

```mermaid
flowchart LR
  Investigator --> UI[React / TypeScript / Vite]
  UI --> API[FastAPI /api/v1]
  Desktop[Tauri v2 scaffold] --> UI
  API --> Auth[Authentication and case policy]
  API --> Vault[Evidence intake, hashes, custody]
  API --> Jobs[Threaded local job runners]
  Jobs --> Adapters[Forensic adapters]
  Adapters --> TSK[The Sleuth Kit]
  Adapters --> Vol[Volatility 3 when installed]
  Adapters --> Network[tshark / capinfos]
  Adapters --> Browser[SQLite read-only parsers]
  Adapters --> Mobile[plist / archives / SQLite; optional ALEAPP/iLEAPP]
  Adapters --> Artifacts[Normalized source-linked artifacts]
  Artifacts --> ML[Pure-Python ML baselines]
  Artifacts --> Corr[Correlation and reconstruction]
  Corr --> Graph[Evidence graph and timeline]
  Artifacts --> Copilot[Case-scoped cited retrieval]
  Corr --> Reports[PDF report]
  API --> DB[(SQLite or PostgreSQL)]
  Vault --> Store[(Private object store)]
```

## Module boundaries

Authentication/case policy owns access checks. Evidence storage owns intake, hashes, references, verification, custody, and access logs. Each forensic adapter handles only its supported input and emits source-linked records. Normalization preserves original timestamps, source references, and tool information. ML scores structured artifacts and does not replace extraction. Correlation writes explainable artifact relationships. Timeline and graph are read models over artifacts and links. Copilot and reports are case scoped and cite the records used.

## Data and job flow

1. Upload is authorized against a case. The API applies an extension gate, then signature checks for selected formats. It streams chunks into a temporary object while calculating SHA-256/SHA-512, then moves it to an opaque object name and marks it read-only.
2. Analysis uses a working copy when available, otherwise the read-only original. Job records capture requested engine, user, status, parameters, tool state, warnings, output reference, and lifecycle timestamps. Adapter subprocess calls use allowlisted executables, argument arrays, timeouts, and output limits.
3. Adapters return normalized artifacts with evidence/job provenance and native source references. ML, correlation, timeline, graph, copilot, and reports consume these records; none should claim more than their source and rule/model support.

## Storage and persistence

SQLAlchemy models are versioned by Alembic migrations `0001`–`0006`. SQLite is the standalone default; PostgreSQL is supported by the SQLAlchemy URL and psycopg driver but was not operationally tested here. Evidence and generated files stay outside database rows under `FUSIONTRACE_STORAGE_DIR`; database records contain references, hashes, size, and provenance. The service uses local Python threads for asynchronous hash and analysis jobs, not a durable distributed queue. Some synchronous SQLAlchemy calls execute inside async FastAPI routes; no concurrent-load benchmark was run, so deploy behind resource limits and measure before scaling.

## Trust boundaries and limitations

- File extension/signature validation is an intake filter, not malware scanning or complete file identification.
- Read-only permissions are application controls. A privileged host process can change permissions or bytes.
- HMAC custody hashes can be recomputed by an operator who controls the database and key. They do not supply trusted timestamps or legal chain-of-custody certification.
- Optional adapters depend on host tools. A visible binary is not proof of format compatibility or forensic validation.
- The native desktop project is a restricted scaffold; it has not been compiled on this host.
