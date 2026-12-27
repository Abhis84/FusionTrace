$ErrorActionPreference = "Stop"
Set-Location "$PSScriptRoot\..\backend"
if (Test-Path ".venv\Scripts\alembic.exe") {
    & ".venv\Scripts\alembic.exe" upgrade head
    & ".venv\Scripts\uvicorn.exe" app.main:app --host 127.0.0.1 --port 8000 --reload
} else {
    alembic upgrade head
    uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
}
