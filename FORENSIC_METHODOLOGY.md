# Forensic Methodology

## Evidence handling

FusionTrace records case association, importer, source metadata, acquisition time when supplied, import time, byte size, SHA-256, and SHA-512. Uploads are chunked and stored under generated object names. Originals are marked read-only; analysis selects a verified working copy if present, otherwise the original is opened read-only by the adapter. Verification checks recompute digests, and custody events record import, access, verify, copy, analysis, export, and transfer operations.

The HMAC chain is tamper evident while the service key remains secret. It is not WORM storage, an independent witness, a trusted timestamp, or a legal chain-of-custody certification. See `SECURITY.md`.

## Extraction

Adapters must report dependencies, tool status, warnings, parameters, and source references. Current supported/host-tested paths are:

- Disk: The Sleuth Kit CLI on synthetic ext2 images; optional pytsk3/libewf are absent.
- Network: tshark/capinfos on synthetic PCAP; encrypted payload decryption is not performed.
- Browser: read-only immutable SQLite inspection for tested Chromium/Firefox schema fixtures.
- Mobile: plist, archive, and SQLite inspection on synthetic iOS/Android-style fixtures; ALEAPP/iLEAPP unavailable.
- Memory: Volatility 3 adapter and JSON parsing path exist; actual Volatility execution is unvalidated because the dependency is absent.

These fixtures validate implementation behavior, not broad format compatibility or evidentiary accuracy. Unsupported and malformed data must produce errors/warnings rather than fabricated output.

## Correlation and reporting

Artifacts retain source evidence/job and native locators. Correlations store input references, signals, rationale, confidence, and rule version. Timelines preserve source timestamps and mark ambiguity/conflict. Copilot answers cite case artifacts and report uncertainty. PDF reports serialize stored case results and hash the generated file. Statistical scores and correlation confidence are investigative aids, not proof.
