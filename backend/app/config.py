from functools import lru_cache
import os
import secrets


class Settings:
    def __init__(self) -> None:
        self.environment = os.getenv("FUSIONTRACE_ENV", "development").lower()
        self.database_url = os.getenv("FUSIONTRACE_DATABASE_URL", "sqlite:///./fusiontrace.db")
        self.secret_key = os.getenv("FUSIONTRACE_SECRET_KEY")
        if not self.secret_key:
            if self.environment == "production":
                raise RuntimeError("FUSIONTRACE_SECRET_KEY is required in production")
            self.secret_key = secrets.token_urlsafe(48)
        self.cors_origins = [
            origin.strip()
            for origin in os.getenv(
                "FUSIONTRACE_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
            ).split(",")
            if origin.strip()
        ]
        self.allow_registration = os.getenv(
            "FUSIONTRACE_ALLOW_REGISTRATION", "false" if self.environment == "production" else "true"
        ).lower() in {"1", "true", "yes", "on"}
        self.log_level = os.getenv("FUSIONTRACE_LOG_LEVEL", "INFO").upper()
        self.storage_dir = os.getenv("FUSIONTRACE_STORAGE_DIR", "./storage").strip()
        self.max_upload_bytes = int(os.getenv("FUSIONTRACE_MAX_UPLOAD_BYTES", str(10 * 1024**3)))
        self.custody_witness_dir = os.getenv("FUSIONTRACE_CUSTODY_WITNESS_DIR", "").strip()


@lru_cache
def get_settings() -> Settings:
    return Settings()
