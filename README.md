# FusionTrace

FusionTrace is a local-first digital forensics case workspace. It provides case management, evidence integrity and custody records, host-dependent forensic adapters, source-linked artifact normalization, deterministic ML baselines, cross-source correlation, timelines, an evidence graph, cited case retrieval, and PDF report generation.

## Current status

The implementation has automated coverage for the web/API workflows and a restricted Tauri source scaffold. Validation on this host completed with **24 backend tests passing** and a successful frontend production build. This does not establish general forensic validity or production readiness.

- Tested with real synthetic fixtures: disk through The Sleuth Kit, PCAP through tshark, Chromium/Firefox SQLite, plist and Android archive inspection.
- Memory analysis adapter exists, but Volatility 3 is absent here; the real adapter could not run on this host.
- E01, Zeek, Scapy, ALEAPP, and iLEAPP are optional and unavailable here. Mobile built-in plist/archive/SQLite paths are tested.
- AI/ML uses deterministic pure-Python Isolation Forest and Random Forest implementations. Metrics are from bundled synthetic data only.
- PostgreSQL is configured in the stack but not tested against a live server here.
- Desktop is a Tauri v2 scaffold, not a compiled or signed application on this host.

## Run locally

Follow [INSTALLATION.md](INSTALLATION.md). The interactive API is available at `/docs`. See [TESTING.md](TESTING.md), [SECURITY.md](SECURITY.md), and the 19-section [B.Tech project report](PROJECT_REPORT.md) for validation evidence and limitations.
