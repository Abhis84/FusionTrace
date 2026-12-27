# Installation and deployment

## Tested local setup

The repository test run used Kali Linux, Python 3.14.6, Node.js 24.19.0, npm 11.16.0, SQLite, The Sleuth Kit CLI, and tshark. The documented Linux and Windows commands are provided below; Windows and PostgreSQL were not exercised here.

## Ubuntu / Linux development

```sh
cd backend
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
export FUSIONTRACE_SECRET_KEY="$(.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export FUSIONTRACE_STORAGE_DIR="$PWD/storage"
.venv/bin/alembic upgrade head
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

In another terminal:

```sh
cd frontend
npm install
npm run dev
```

The frontend defaults to `http://127.0.0.1:8000/api/v1`; set `VITE_API_URL` to override. The backend defaults to SQLite. Keep the storage directory private and back up both it and the database.

Helper scripts from repository root: `scripts/start_backend.sh`, `scripts/start_frontend.sh`. Check host tools with `backend/.venv/bin/python scripts/check_deps.py`.

## Windows development (instructions, not host-tested)

PowerShell, backend terminal:

```powershell
cd backend
py -3 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
$env:FUSIONTRACE_SECRET_KEY = (py -c "import secrets; print(secrets.token_urlsafe(48))")
$env:FUSIONTRACE_STORAGE_DIR = "$PWD\storage"
.venv\Scripts\alembic upgrade head
.venv\Scripts\uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Frontend terminal:

```powershell
cd frontend
npm install
npm run dev
```

Optional forensic tools must be installed separately and added to `PATH`. Native Tauri build instructions are in `desktop/README.md`; Rust/Cargo and WebView dependencies are required and were absent on the validation host.

## Production configuration

Set environment variables before starting the API:

- `FUSIONTRACE_ENV=production`
- `FUSIONTRACE_SECRET_KEY` to a durable high-entropy secret (required in production)
- `FUSIONTRACE_DATABASE_URL=postgresql+psycopg://user:pass@host:5432/fusiontrace`
- `FUSIONTRACE_ALLOW_REGISTRATION=false`
- `FUSIONTRACE_CORS_ORIGINS=https://your-domain.example`
- `FUSIONTRACE_STORAGE_DIR=/var/lib/fusiontrace/storage`
- `FUSIONTRACE_MAX_UPLOAD_BYTES=10737418240`

Then run `alembic upgrade head` before starting the backend. Provision the initial administrator with `python -m app.cli create-admin --email admin@org.example --name "Admin"`. Put a TLS reverse proxy in front of the API, set a request-body limit there (multipart parsing happens before per-file streaming checks), isolate evidence storage, and back up database and storage consistently. PostgreSQL deployment is configured but not validated against a live server here.

## Troubleshooting

- `503` from memory analysis: Volatility 3 is not installed or not on `PATH`; current host only tested dependency reporting and parser normalization.
- `503` from E01/ALEAPP/iLEAPP/Zeek paths: optional tool is missing. Evidence storage does not imply parser availability.
- `415` on upload: extension unsupported or the selected magic bytes do not match.
- Custody check changes after a development restart: use the same persistent `FUSIONTRACE_SECRET_KEY`; development otherwise generates an ephemeral key.
- Evidence/report files are missing: confirm storage root is writable by the API service and retained with its database.
- Tauri command unavailable: native Tauri binary has not been built; see the desktop prerequisites.
