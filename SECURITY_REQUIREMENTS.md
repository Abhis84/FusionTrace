# Security Requirements

These are target requirements; current implementation coverage is summarized in [SECURITY.md](SECURITY.md). Do not treat this document as evidence that every control already exists.

## Accounts and authorization

- Use Argon2id or a reviewed password hash configuration with per-password salts; enforce password policy and rate-limit authentication attempts.
- Provision the first administrator through a deliberate one-time bootstrap. Do not allow a race in which arbitrary public sign-up can claim administrator.
- Close registration by default for shared deployments. Require explicit administrator-enabled onboarding.
- Apply case-level RBAC to every API, job, artifact, graph, export, report, and copilot retrieval operation. Deny by default.
- Protect tokens at rest/in transit, use short expirations, rotate signing keys, and support revocation/logout semantics.
- Log authentication and privileged actions without storing credentials or bearer tokens.

## Evidence and parser isolation

- Treat all evidence and derived artifacts as sensitive. Enforce per-case access for storage and temporary files.
- Preserve originals; record acquisition source, custodian, time, hash algorithm/digest, and each access/transfer/analysis event.
- Verify hashes before analysis and after creation of any working copy. Do not call hash logging legal chain-of-custody certification.
- Validate size/type by content and format parser, normalize filenames, prevent path traversal and symlink escapes, and bound archive expansion.
- Never execute evidence binaries or auto-open evidence in desktop applications.
- Run parsers in a restricted worker/process with least privilege, resource limits, timeouts, clean temporary storage, and no unnecessary network access.
- Use fixed binaries and separated argv; never construct shell commands from evidence metadata.
- Record tool version, arguments/options, start/end, status, output, and errors with access controls.

## API and platform

- Enforce TLS in deployment, strict CORS, request/body limits, validation, rate limits, and secure headers.
- Use CSRF protection if cookie-based sessions are introduced; current bearer-token design still needs XSS-aware storage review.
- Store secrets in deployment secret management, not source or `.env` commits.
- Restrict database credentials and storage permissions. Encrypt backups and document restore/key-rotation procedures.
- Keep PostgreSQL private and least-privileged for multi-user deployment; SQLite is for standalone/local use.
- Apply dependency pinning, vulnerability review, and update process.
- Tauri commands must be narrow, typed, and allowlisted; do not expose a generic shell command to the frontend.

## AI/copilot and reporting

- Do not send evidence or case data to external AI services without explicit authorization and configured disclosure controls.
- Scope retrieval to authorized case IDs; cite retrieved artifact IDs and source locators.
- Treat model outputs as interpretations with version, input features, explanation, uncertainty, and evaluation metadata; never state predictions as verified facts.
- Reports must preserve provenance, distinguish observed data from inference, identify missing/unsupported analysis, and be reproducible from stored records.

## Evidence controls

- Store evidence under `FUSIONTRACE_STORAGE_DIR`, with generated object identifiers, private directories, safe display names, and configurable maximum upload size.
- Stream evidence and compute SHA-256/SHA-512 without full-file buffering. Keep original objects read-only and analyze only a verified working copy or read-only source.
- Log access, import, verification, copy, analysis, export, transfer, and integrity failure as custody events.
- Custody HMAC chain trust limitations are documented in `SECURITY.md`; an independent key and external anchor are needed for stronger audit assurance.
- Extension and magic validation do not prove a file is benign or complete. Never execute evidence and do not treat stored evidence as analyzed output.
