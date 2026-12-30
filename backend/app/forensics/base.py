"""Common adapter protocol, safe subprocess runner, and normalization helpers."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import importlib.util
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import os
from typing import Callable
from uuid import uuid4

# Strict executable allowlist for forensic subprocess execution.
ALLOWED_BINARIES = frozenset({
    "mmls", "fsstat", "fls", "ils", "icat", "tsk_recover", "ewfinfo", "ewfverify", "ewfexport",
    "tshark", "capinfos", "zeek",
    "vol", "vol3", "volatility3",
    "aleapp", "ileapp",
})

MAX_STDOUT_BYTES = 16 * 1024 * 1024  # 16 MiB cap per tool call
ProgressCallback = Callable[[int, str], None]

SIGNATURES: list[tuple[bytes, str]] = [
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "PE/DOS executable"),
    (b"%PDF-", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF87a", "GIF image"),
    (b"GIF89a", "GIF image"),
    (b"PK\x03\x04", "ZIP/Office/APK archive"),
    (b"SQLite format 3\x00", "SQLite database"),
    (b"\x1f\x8b", "gzip archive"),
    (b"\xd4\xc3\xb2\xa1", "PCAP capture (LE)"),
    (b"\xa1\xb2\xc3\xd4", "PCAP capture (BE)"),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG capture"),
    (b"EVF\x09", "E01 forensic image"),
    (b"#!/", "Shell/script file"),
    (b"<?xml", "XML document"),
    (b"bplist00", "Apple binary plist"),
]


@dataclass
class ArtifactRecord:
    """Common normalized artifact schema shared by all five engines."""
    artifact_type: str
    source_type: str
    extraction_tool: str
    extraction_method: str
    source_reference: str
    case_id: str
    evidence_id: str
    id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: datetime | None = None
    original_timestamp: str | None = None
    normalized_utc_timestamp: str | None = None
    file_path: str | None = None
    hash_value: str | None = None
    process_id: int | None = None
    ip_address: str | None = None
    raw_metadata: dict = field(default_factory=dict)


@dataclass
class EngineResult:
    summary: dict = field(default_factory=dict)
    artifacts: list[ArtifactRecord] = field(default_factory=list)
    raw_output: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    tool_status: dict = field(default_factory=dict)
    plugin_runs: list[dict] = field(default_factory=list)


class SafeExecutionError(RuntimeError):
    """Raised when a forensic subprocess is disallowed, times out, or fails."""


def _local_zeek_root() -> Path:
    return Path(__file__).resolve().parents[2] / ".tools" / "zeek"


def _local_ewf_root() -> Path:
    return Path(__file__).resolve().parents[2] / ".tools" / "ewf"


def _local_venv_bin() -> Path:
    return Path(__file__).resolve().parents[2] / ".venv" / "bin"


def _local_binary(name: str) -> str | None:
    if name == "zeek":
        candidate = _local_zeek_root() / "usr" / "bin" / "zeek"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    if name in {"ewfinfo", "ewfverify", "ewfexport"}:
        candidate = _local_ewf_root() / "usr" / "bin" / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    if name in {"aleapp", "ileapp"}:
        candidate = Path(__file__).resolve().parents[2] / ".tools" / "bin" / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    if name in {"vol", "vol3", "volatility3"}:
        candidate = _local_venv_bin() / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def _tool_env(binary_name: str, resolved_path: str) -> dict[str, str]:
    env = os.environ.copy()
    if binary_name == "zeek":
        zroot = _local_zeek_root()
        if Path(resolved_path).resolve().is_relative_to(zroot.resolve()):
            lib_dir = str(zroot / "usr" / "lib" / "x86_64-linux-gnu")
            existing_ld = env.get("LD_LIBRARY_PATH", "")
            env["LD_LIBRARY_PATH"] = f"{lib_dir}:{existing_ld}" if existing_ld else lib_dir
            share = zroot / "usr" / "share" / "zeek"
            env["ZEEKPATH"] = ":".join([
                ".",
                str(share),
                str(share / "builtin-plugins"),
                str(share / "policy"),
                str(share / "site"),
            ])
            env["ZEEK_PLUGIN_PATH"] = str(zroot / "usr" / "lib" / "zeek" / "plugins")
    return env


def has_binary(name: str) -> str | None:
    if name not in ALLOWED_BINARIES:
        return None
    return shutil.which(name) or _local_binary(name)


def has_python_module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def get_binary_version(name: str, flag: str = "-V") -> str | None:
    path = has_binary(name)
    if not path:
        return None
    try:
        completed = subprocess.run(
            [path, flag],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            env=_tool_env(name, path),
        )
        text = (completed.stdout or completed.stderr).strip().splitlines()
        return text[0][:120] if text else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def safe_run(
    argv: list[str],
    timeout: int = 120,
    allowlist: frozenset[str] = ALLOWED_BINARIES,
    max_bytes: int = MAX_STDOUT_BYTES,
    cwd: str | Path | None = None,
) -> tuple[int, bytes, bytes]:
    """Execute an allowlisted forensic tool with argument arrays (never shell=True)."""
    if not argv:
        raise SafeExecutionError("Empty command")
    binary_name = Path(argv[0]).name
    if binary_name not in allowlist:
        raise SafeExecutionError(f"Executable is not in the forensic allowlist: {binary_name}")
    resolved = (shutil.which(argv[0]) or _local_binary(binary_name)) if Path(argv[0]).parent == Path(".") else argv[0]
    if not resolved or not Path(resolved).is_file():
        raise SafeExecutionError(f"Required executable not found: {binary_name}")
    command = [resolved, *argv[1:]]
    stderr_limit = min(max_bytes, 1024 * 1024)
    try:
        with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
            process = subprocess.Popen(
                command,
                shell=False,
                stdout=stdout_file,
                stderr=stderr_file,
                cwd=str(cwd) if cwd is not None else None,
                env=_tool_env(binary_name, resolved),
            )
            started = time.monotonic()
            while process.poll() is None:
                if time.monotonic() - started > timeout:
                    process.kill()
                    process.wait()
                    raise SafeExecutionError(f"{binary_name} timed out after {timeout}s")
                if os.fstat(stdout_file.fileno()).st_size > max_bytes or os.fstat(stderr_file.fileno()).st_size > stderr_limit:
                    process.kill()
                    process.wait()
                    raise SafeExecutionError(f"{binary_name} exceeded its output limit")
                time.sleep(0.01)
            if os.fstat(stdout_file.fileno()).st_size > max_bytes or os.fstat(stderr_file.fileno()).st_size > stderr_limit:
                raise SafeExecutionError(f"{binary_name} exceeded its output limit")
            stdout_file.seek(0)
            stderr_file.seek(0)
            stdout = stdout_file.read(max_bytes)
            stderr = stderr_file.read(stderr_limit)
            return process.returncode, stdout, stderr
    except SafeExecutionError:
        raise
    except OSError as exc:
        raise SafeExecutionError(f"Failed to execute {binary_name}: {exc}") from exc


def detect_signature(head: bytes) -> str:
    if not head:
        return "empty"
    for magic, label in SIGNATURES:
        if head.startswith(magic):
            return label
    if all(b in b"\t\n\r" or 32 <= b <= 126 for b in head[:64]):
        return "plain text / ASCII"
    return "binary / unknown"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_utc(value: object, kind: str = "auto") -> tuple[datetime | None, str | None, str | None]:
    """Return (datetime_utc, original_str, iso_utc_str) for common forensic epochs."""
    if value is None or value == "" or value == 0:
        return None, None if value is None else str(value), None
    original = str(value).strip()
    if not original or original == "0":
        return None, original or None, None
    dt: datetime | None = None
    try:
        if kind == "webkit":
            # Chromium microseconds since 1601-01-01 UTC
            micros = int(original)
            if micros > 0:
                unix_sec = (micros / 1_000_000) - 11_644_473_600
                if 0 < unix_sec < 4_102_444_800:
                    dt = datetime.fromtimestamp(unix_sec, tz=timezone.utc)
        elif kind == "prtime":
            # Firefox microseconds since 1970-01-01 UTC
            micros = int(original)
            if micros > 0:
                unix_sec = micros / 1_000_000
                if 0 < unix_sec < 4_102_444_800:
                    dt = datetime.fromtimestamp(unix_sec, tz=timezone.utc)
        elif kind == "unix":
            sec = float(original)
            if 0 < sec < 4_102_444_800:
                dt = datetime.fromtimestamp(sec, tz=timezone.utc)
        else:
            try:
                num = float(original)
                if num > 1_000_000_000_000_000:
                    return normalize_utc(original, "prtime")
                if num > 1_000_000_000_000:
                    return normalize_utc(num / 1000.0, "unix")
                if num > 0:
                    return normalize_utc(num, "unix")
            except ValueError:
                parsed = datetime.fromisoformat(original.replace("Z", "+00:00"))
                dt = parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (ValueError, OSError, OverflowError):
        return None, original, None
    if not dt:
        return None, original, None
    return dt, original, dt.isoformat()


class ForensicAdapter(ABC):
    engine: str
    display_name: str
    description: str
    supported_types: tuple[str, ...]
    install_hint: str

    @abstractmethod
    def check_dependencies(self) -> dict:
        """Return availability, versions, and missing dependency details."""

    @abstractmethod
    def validate_input(self, evidence_type: str, filename: str, path: Path) -> None:
        """Raise ValueError if evidence is incompatible with this engine."""

    @abstractmethod
    def analyze(
        self,
        case_id: str,
        evidence_id: str,
        path: Path,
        evidence_type: str,
        filename: str,
        parameters: dict,
        progress: ProgressCallback | None = None,
    ) -> EngineResult:
        """Run analysis safely against a read-only source or working copy."""

    def parse_results(self, raw: object) -> dict:
        return raw if isinstance(raw, dict) else {"raw": raw}

    def normalize(self, record: ArtifactRecord) -> ArtifactRecord:
        return record
