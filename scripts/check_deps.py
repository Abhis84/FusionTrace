"""Verify installed forensic, ML, reporting, and desktop dependencies honestly."""
from __future__ import annotations

import importlib.util
import shutil

BINARIES = ["fls", "mmls", "fsstat", "ils", "icat", "tsk_recover", "ewfinfo", "tshark", "capinfos", "zeek", "vol", "vol3", "aleapp", "ileapp", "rustc", "cargo", "ollama"]
PY_MODULES = ["fastapi", "sqlalchemy", "alembic", "pytest", "pytsk3", "pyewf", "volatility3", "scapy", "aleapp", "ileapp", "numpy", "pandas", "sklearn", "joblib", "xgboost", "shap", "networkx", "reportlab"]

print("=== FusionTrace Host Dependency Check ===")
print("\nBinaries:")
LOCAL_ZEEK = __import__("pathlib").Path(__file__).resolve().parents[1] / "backend" / ".tools" / "zeek" / "usr" / "bin" / "zeek"
LOCAL_EWF = __import__("pathlib").Path(__file__).resolve().parents[1] / "backend" / ".tools" / "ewf" / "usr" / "bin"
LOCAL_TOOLS_BIN = __import__("pathlib").Path(__file__).resolve().parents[1] / "backend" / ".tools" / "bin"
LOCAL_VENV = __import__("pathlib").Path(__file__).resolve().parents[1] / "backend" / ".venv" / "bin"
for b in BINARIES:
    found = shutil.which(b)
    if not found and b == "zeek" and LOCAL_ZEEK.is_file():
        found = str(LOCAL_ZEEK)
    if not found and b in {"ewfinfo", "ewfverify", "ewfexport"} and (LOCAL_EWF / b).is_file():
        found = str(LOCAL_EWF / b)
    if not found and b in {"aleapp", "ileapp"} and (LOCAL_TOOLS_BIN / b).is_file():
        found = str(LOCAL_TOOLS_BIN / b)
    if not found and b in {"vol", "vol3"} and (LOCAL_VENV / b).is_file():
        found = str(LOCAL_VENV / b)
    print(f"  {b:14s} {'OK -> ' + found if found else 'MISSING'}")

print("\nPython modules:")
for m in PY_MODULES:
    ok = importlib.util.find_spec(m) is not None
    print(f"  {m:14s} {'OK' if ok else 'MISSING (optional/fallback active)' if m not in ('fastapi', 'sqlalchemy', 'alembic') else 'MISSING (REQUIRED)'}")
