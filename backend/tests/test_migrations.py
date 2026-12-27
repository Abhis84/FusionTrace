import os
import subprocess
import sys
from pathlib import Path

from sqlalchemy import create_engine, inspect


BACKEND = Path(__file__).resolve().parents[1]


def run_upgrade(database_url: str) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["FUSIONTRACE_DATABASE_URL"] = database_url
    return subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=BACKEND, env=env, capture_output=True, text=True, check=False)


def test_initial_migration_creates_foundation(tmp_path):
    db_path = tmp_path / "fresh.db"
    result = run_upgrade(f"sqlite:///{db_path}")
    assert result.returncode == 0, result.stdout + result.stderr
    engine = create_engine(f"sqlite:///{db_path}")
    tables = set(inspect(engine).get_table_names())
    assert {"users", "roles", "user_roles", "cases", "case_members", "case_notes", "evidence", "audit_logs", "auth_sessions", "alembic_version"} <= tables
    engine.dispose()


def test_initial_migration_adopts_legacy_phase_one_schema(tmp_path):
    db_path = tmp_path / "legacy.db"
    engine = create_engine(f"sqlite:///{db_path}")
    with engine.begin() as connection:
        connection.exec_driver_sql("CREATE TABLE users (id VARCHAR(36) PRIMARY KEY, email VARCHAR(320) NOT NULL, full_name VARCHAR(160) NOT NULL, password_hash VARCHAR(256) NOT NULL, role VARCHAR(32) NOT NULL, created_at DATETIME NOT NULL)")
        connection.exec_driver_sql("CREATE TABLE cases (id VARCHAR(36) PRIMARY KEY, case_number VARCHAR(40) NOT NULL, title VARCHAR(200) NOT NULL, description TEXT NOT NULL, status VARCHAR(32) NOT NULL, priority VARCHAR(16) NOT NULL, incident_date DATETIME, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, created_by VARCHAR(36) NOT NULL)")
        connection.exec_driver_sql("CREATE UNIQUE INDEX ix_users_email ON users(email)")
        connection.exec_driver_sql("CREATE UNIQUE INDEX ix_cases_case_number ON cases(case_number)")
    engine.dispose()
    result = run_upgrade(f"sqlite:///{db_path}")
    assert result.returncode == 0, result.stdout + result.stderr
    engine = create_engine(f"sqlite:///{db_path}")
    inspector = inspect(engine)
    assert {"users", "cases", "roles", "evidence", "audit_logs", "alembic_version"} <= set(inspector.get_table_names())
    assert "is_active" in {column["name"] for column in inspector.get_columns("users")}
    engine.dispose()
