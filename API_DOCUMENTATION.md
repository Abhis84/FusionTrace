# API Documentation

Base path: `/api/v1`. Except health, capabilities, login, and registration, requests require `Authorization: Bearer <token>`. Case-scoped routes return `404` for inaccessible resources. OpenAPI at `/docs` lists request/response schemas.

## Core and evidence

- Auth: `POST /auth/register`, `/auth/login`, `/auth/logout`; `GET /auth/me`.
- Cases: `GET/POST /cases`, `GET/PATCH/DELETE /cases/{case_id}`; `/members`, `/notes`.
- Dashboard and admin audit: `GET /dashboard`, `/audit-logs`.
- Evidence: `POST /cases/{case_id}/evidence` (multipart `files`, optional repeated `relative_paths`, `source_info`, `acquired_at`), `GET /evidence` filters, `GET /evidence/{id}`, `POST /evidence/{id}/verify`, `/verify-async`, `/working-copy`, `/transfer`, `GET /evidence/{id}/jobs/{job_id}`, and authorized `/download` (`?working_copy=true` selects the copy).

Uploads are chunked at the route layer, subject to `FUSIONTRACE_MAX_UPLOAD_BYTES`, and gated by extension plus selected signatures. Acceptance means stored/hashed, not analyzed.

## Forensic analysis

- `GET /forensics/engines` reports detected adapter/tool state.
- `POST /forensics/{engine}/analyze` returns a queued job; `GET /forensics/jobs`, `/forensics/jobs/{id}`, and `/forensics/jobs/{id}/raw` expose status/output.
- `GET /forensics/artifacts` supports case/evidence/job/source/type/search and pagination filters; `/artifacts/export?format=json|csv` exports filtered records.
- Engines: `disk`, `memory`, `network`, `browser`, `mobile`. Missing required dependencies return `503`; unsupported input returns validation errors.

## ML, correlation, copilot, reports

- ML: `GET /ml/status`, `/ml/models`, `/ml/predictions`; `POST /ml/models/train`, `/ml/models/{id}/activate`, `/ml/predict/custom`, `/ml/predict/case/{case_id}`.
- Correlation: `POST /correlation/cases/{id}/run`; `GET /correlation/cases/{id}/links`, `/graph`, `/graph/path`, `/timeline`, `/reconstruction`, and `/correlation/evaluation`.
- Copilot: `POST /copilot/cases/{id}/ask`; `GET /copilot/cases/{id}/history`.
- Reports: `POST /reports/cases/{id}/generate`, `GET /reports?case_id=`, and authorized `GET /reports/{report_id}/download`.

## Trust and deployment

Analysis jobs use local threads and are not durable across process restarts. PostgreSQL deployment is supported by configuration but was not live-tested on this host. Custody is HMAC based and has the limitations documented in `SECURITY.md`.
