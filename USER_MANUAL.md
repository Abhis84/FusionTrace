# Investigator Quick Guide

1. Sign in and create an investigation.
2. Open **Evidence Vault**, choose the investigation, then select files or a folder. Folder-relative paths are retained as source metadata; each file becomes its own evidence record.
3. Wait for transfer and server-side hashing. The evidence page displays the computed SHA-256 and SHA-512 and the current verification status.
4. Open an evidence record to inspect acquisition metadata and custody history. **Verify original** recomputes the recorded hashes against stored bytes and creates a verification-history record.
5. Use **Create working copy** before analysis. The original is read-only and downloads are permission checked. A working copy is verified against the imported hashes.
6. Download the original or working copy when authorized. Download actions enter the custody history.

The current release imports and preserves evidence only. Forensic analysis modules and third-party parsers are not wired to this vault yet.
