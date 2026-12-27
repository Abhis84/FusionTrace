# Security Notes

Evidence is never executed. Uploads stream to a private storage root using generated evidence IDs; user-supplied names are metadata only. The service validates supported extensions and selected file signatures, enforces a configurable per-file size ceiling, and serves downloads with `nosniff` and `no-store` headers. Case-level authorization applies to inventory, detail, verify, working-copy, and download operations.

Original files are marked read-only by filesystem permissions, and forensic preparation uses a separate copy. This is an application-level preservation control, not immutable/WORM storage: a privileged host administrator or compromised service process can change permissions or bytes. Verify originals before analysis and preserve independent backups under organizational controls.

Custody events are linked per evidence item and each canonical event payload is authenticated with HMAC-SHA-256 using `FUSIONTRACE_SECRET_KEY`. Chain validation checks event hashes, links, fork/duplicate roots, and completeness. This detects unauthorized mutation only while the HMAC key remains secret and an independent trustworthy anchor is retained. A database administrator who can read the key or compromise the service can rewrite the ledger and recompute hashes. The mechanism does not provide a trusted timestamp, external signature, append-only remote witness, or legal certification. Export or anchor ledger digests to independently controlled systems for stronger assurance.

## Verified Security Controls (Phase 7)
- **Subprocess execution**: `safe_run()` enforces `ALLOWED_BINARIES`, `shell=False`, argument arrays, timeouts, and bounded stdout (`sh`, `bash`, `rm`, `/bin/cat` verified blocked).
- **Path & filename safety**: `safe_filename()` strips POSIX/Windows separators and control chars; `evidence_path()` verifies resolved path stays within `storage_root()`.
- **Storage permissions**: Private directories created `0o700`; originals, raw outputs, saved ML models, and PDF reports set `0o440`.
- **Auth & RBAC**: Salted `scrypt` password hashes, HMAC-SHA-256 tokens backed by revocable `AuthSession` rows, production startup requires `FUSIONTRACE_SECRET_KEY`, and inaccessible cases/evidence/jobs/predictions/links/reports/copilot return `404`.
- **SQLi & XSS**: Parameterized SQLAlchemy ORM queries verified against injection payloads; API returns raw JSON strings with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
- **Desktop shell**: Tauri v2 `capabilities/default.json` grants no unrestricted shell plugin; health check is restricted to loopback URLs.
- **Custody tamper detection**: Mutating a single `CustodyEvent.event_metadata` field verified to flip `custody_valid` to `False`.

The subprocess output cap is enforced while the child writes to temporary files; tools exceeding the configured stdout/stderr limits are terminated. Jobs still run in the API host process and need operating-system resource isolation for hostile or unusually expensive evidence.

The multipart endpoint checks file sizes while streaming from Starlette upload files, after Starlette has parsed the multipart request. A production reverse proxy must set a request-body size cap to bound temporary upload storage, including requests without a trusted `Content-Length`.

The current upload validator is a format intake gate, not a complete forensic file identification system. It does not scan malware, unpack archives, or parse evidence. E01 and mobile backup files may be stored but are not analyzed here.
