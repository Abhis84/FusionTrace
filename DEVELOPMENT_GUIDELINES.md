# Development Guidelines

## General

- State whether functionality is implemented, unavailable, or experimental. Never display placeholders as forensic results.
- Keep modules independently testable: routes orchestrate services; services enforce business rules; adapters handle external forensic tools.
- Preserve source evidence and provenance. Store native parser references alongside normalized fields.
- Do not fabricate timestamps, hashes, extracted files, correlation edges, model metrics, or tool results.
- Add dependencies only when the scoped feature needs them. Check platform/version compatibility first.
- Do not place evidence, secrets, database contents, or private case data in Git.

## Python/backend

- Use Python type hints and Pydantic schemas at API boundaries.
- Keep SQLAlchemy persistence behind repository/service functions; use Alembic for schema changes.
- Do not execute blocking SQLAlchemy calls directly in `async def` routes. Use sync routes or the async SQLAlchemy stack consistently.
- Use structured logs with case/evidence/job IDs while excluding passwords, tokens, and raw evidence content.
- External processes must receive fixed executable paths and argument arrays, never shell strings; enforce timeout, output caps, and controlled temp paths.
- Return structured job errors and preserve the original parser stderr/output under access policy.

## TypeScript/frontend

- Keep strict TypeScript and typed API contracts; avoid `any` without a reason.
- Use TanStack Query for remote state and invalidate the exact affected query after mutations.
- Treat client state as untrusted; all access decisions belong to the API.
- Include loading, empty, error, and unavailable states. Make timestamps and timezone assumptions explicit.
- Do not put evidence bytes, tokens, or secrets in analytics or external services.

## Database and provenance

- Use Alembic migrations; avoid import-time schema creation once migration setup lands.
- Use UUID identifiers and explicit foreign keys. Define retention/deletion behavior before adding evidence rows.
- Store evidence bytes outside relational tables. Keep original and derived objects distinguishable.
- Record extraction tool/version/options/status and native source locator. Correlation records include rule version and artifact IDs.
- Use UTC instants and preserve original timestamp string/timezone/precision where available.

## Testing and completion

- Use synthetic fixtures or authorized datasets; never include real evidence in test fixtures.
- Test integrity, authorization boundaries, unsupported formats, parser failures/timeouts, and source references.
- Run backend tests and frontend type/build checks. Add parser tests only against known, authorized fixtures.
- Update `TASK_TRACKER.md` and docs with actual commands/results and remaining limitations.
- A feature is complete only after a successful supported workflow is verified; binary detection alone is not integration.
