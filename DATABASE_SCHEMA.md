# Database Schema

Alembic revisions `0001_foundation` through `0006_copilot_reports` describe the current schema. `backend/app/models.py` is the SQLAlchemy source of truth.

## Tables

| Table | Purpose |
|---|---|
| `users`, `roles`, `user_roles` | Accounts, role labels, and role associations |
| `auth_sessions` | Expiry and revocation state for bearer sessions |
| `cases` | Case metadata, status, priority, creator, and dates |
| `case_members` | User assignment and case role |
| `case_notes` | Case journal entries with authorship and timestamp |
| `audit_logs` | Account, case, evidence, analysis, report, and other API activity records |
| `evidence` | Case, safe display filename, category, `BigInteger` size, SHA-256/SHA-512, original/working-copy refs, acquisition/source metadata, importer, verification and analysis status |
| `custody_events` | Evidence event, actor, event metadata, timestamp, predecessor reference, HMAC digest |
| `integrity_checks` | Expected/observed SHA-256 and SHA-512 for original or working copy, match, actor, timestamp |
| `analysis_jobs` | Forensic engine, evidence, requester, parameters, status/progress, tool metadata, warnings, raw output reference, timestamps |
| `artifacts` | Normalized artifact fields, native/source reference, extraction method/tool, source evidence and job, raw metadata |
| `ml_models`, `ml_predictions` | Model/dataset/version/metrics and per-artifact predictions/explanations |
| `correlation_links`, `incident_reconstructions` | Evidence relationships, signals/confidence/rationale and reconstruction output |
| `copilot_exchanges` | Case-scoped query, response, citations, uncertainty, provider and retrieval stats |
| `forensic_reports` | Case, report file reference/hash, backend, title, size, sections, author, timestamp |

## Integrity semantics

Original files are external to the relational database. `evidence.created_at` is the import timestamp. `storage_ref` and `working_copy_ref` are relative opaque references resolved beneath the configured storage root. `custody_events.previous_event_id` forms a per-evidence chain and `event_hash` is HMAC-SHA-256 over canonical event fields. `integrity_checks` retain verification history independently of the current evidence status.

## Deployment notes

SQLite is the default local mode. PostgreSQL uses the same SQLAlchemy model and Alembic migrations but was not integration-tested against a running PostgreSQL server in this environment. Back up both database and evidence storage; they are separate data stores.
