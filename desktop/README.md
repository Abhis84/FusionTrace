# FusionTrace Hybrid Desktop App (Tauri v2)

This desktop shell wraps the exact same React/TypeScript frontend (`../frontend/dist`) and connects to the local FastAPI backend (`http://127.0.0.1:8000/api/v1`) and SQLite/PostgreSQL database.

## Security Model
- **No unrestricted shell plugin** is registered or permitted (`capabilities/default.json`).
- Only typed allowlisted commands are exposed: `get_app_info` and loopback-only `check_backend_health`.
- Evidence stays local by default inside the backend's private storage directory.

## Hybrid Deployment Modes
1. **Standalone Desktop Mode**: Start the FastAPI backend on `127.0.0.1:8000` with SQLite, then run `npx @tauri-apps/cli dev` or package with `npx @tauri-apps/cli build`.
2. **Local Web Mode**: Run FastAPI + `npm run dev` on loopback (`127.0.0.1:5173`).
3. **Authorized Multi-User Web Deployment**: Configure `FUSIONTRACE_ENV=production`, PostgreSQL (`FUSIONTRACE_DATABASE_URL`), strong `FUSIONTRACE_SECRET_KEY`, `FUSIONTRACE_ALLOW_REGISTRATION=false`, and explicit `FUSIONTRACE_CORS_ORIGINS` behind TLS.

## Build Prerequisites
`rustc`, `cargo`, and OS WebView libraries (`webkit2gtk-4.1` on Linux) are required to compile the native binary. They are not installed on the current host, so this directory provides the ready-to-build Tauri v2 configuration and restricted command layer.
