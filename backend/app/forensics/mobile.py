"""Mobile Forensics Engine for authorized Android backups and iOS backup files."""
from __future__ import annotations

from pathlib import Path
import plistlib
import sqlite3
import tarfile
import tempfile
from urllib.parse import quote
import zipfile

from .base import (
    ArtifactRecord,
    EngineResult,
    ForensicAdapter,
    ProgressCallback,
    has_binary,
    has_python_module,
    normalize_utc,
    safe_run,
)


class MobileForensicsAdapter(ForensicAdapter):
    engine = "mobile"
    display_name = "Mobile Forensics"
    description = "Authorized Android/iOS backup inspection with ALEAPP/iLEAPP adapter support. Never performs device lock bypass or unauthorized extraction."
    supported_types = ("android_backup", "mobile_backup_or_archive", "ios_backup_file", "database_or_backup")
    install_hint = "Install ALEAPP / iLEAPP for full Android/iOS artifact parsing (`pip install aleapp ileapp` or official CLI tools). Built-in read-only archive/plist/SQLite metadata inspection works without extra dependencies."

    def check_dependencies(self) -> dict:
        aleapp_cli = bool(has_binary("aleapp"))
        ileapp_cli = bool(has_binary("ileapp"))
        aleapp_py = has_python_module("aleapp")
        ileapp_py = has_python_module("ileapp")
        missing_opt = []
        if not (aleapp_cli or aleapp_py):
            missing_opt.append("aleapp")
        if not (ileapp_cli or ileapp_py):
            missing_opt.append("ileapp")
        return {
            "engine": self.engine,
            "available": True,
            "version": "built-in read-only inspector" + (" + aleapp" if (aleapp_cli or aleapp_py) else "") + (" + ileapp" if (ileapp_cli or ileapp_py) else ""),
            "tools": {
                "aleapp_cli": aleapp_cli,
                "aleapp_python": aleapp_py,
                "ileapp_cli": ileapp_cli,
                "ileapp_python": ileapp_py,
                "plistlib_readonly": True,
                "archive_inspector": True,
            },
            "missing_required": [],
            "missing_optional": missing_opt,
            "install_hint": self.install_hint,
        }

    def validate_input(self, evidence_type: str, filename: str, path: Path) -> None:
        if evidence_type not in self.supported_types:
            raise ValueError(f"Unsupported evidence type for mobile engine: {evidence_type}")
        if not path.is_file():
            raise ValueError("Mobile backup file is missing on disk")

    def _inspect_plist(self, data: bytes, source_ref: str, file_path: str, case_id: str, evidence_id: str) -> list[ArtifactRecord]:
        artifacts: list[ArtifactRecord] = []
        try:
            parsed = plistlib.loads(data)
        except Exception:
            return artifacts
        if isinstance(parsed, dict):
            summary_meta = {k: str(v)[:300] for k, v in list(parsed.items())[:40]}
            artifacts.append(ArtifactRecord(
                artifact_type="mobile_device_metadata" if any(k in parsed for k in ("Device Name", "Product Type", "Product Version", "Serial Number", "UDID")) else "ios_plist_metadata",
                source_type="mobile",
                file_path=file_path,
                extraction_tool="plistlib_readonly",
                extraction_method="plist_parse",
                source_reference=source_ref,
                case_id=case_id,
                evidence_id=evidence_id,
                raw_metadata=summary_meta,
            ))
        return artifacts

    def _inspect_sqlite_bytes(self, data: bytes, member_name: str, case_id: str, evidence_id: str) -> tuple[list[ArtifactRecord], dict]:
        counts = {"calls": 0, "sms": 0}
        artifacts: list[ArtifactRecord] = []
        if not data.startswith(b"SQLite format 3\x00"):
            return artifacts, counts
        with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
            tmp.write(data)
            tmp.flush()
            uri = f"file:{quote(str(Path(tmp.name).resolve()))}?mode=ro&immutable=1"
            conn = sqlite3.connect(uri, uri=True)
            conn.row_factory = sqlite3.Row
            try:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "calls" in tables:
                    for row in conn.execute("SELECT * FROM calls LIMIT 500"):
                        d = dict(row)
                        dt, orig_ts, norm_ts = normalize_utc(d.get("date") or d.get("timestamp"))
                        counts["calls"] += 1
                        artifacts.append(ArtifactRecord(
                            artifact_type="mobile_call_log",
                            source_type="mobile",
                            timestamp=dt,
                            original_timestamp=orig_ts,
                            normalized_utc_timestamp=norm_ts,
                            file_path=member_name,
                            extraction_tool="sqlite3_readonly",
                            extraction_method="android_calls_table",
                            source_reference=f"{evidence_id}:{member_name}:table=calls",
                            case_id=case_id,
                            evidence_id=evidence_id,
                            raw_metadata=d,
                        ))
                if "sms" in tables:
                    for row in conn.execute("SELECT * FROM sms LIMIT 500"):
                        d = dict(row)
                        dt, orig_ts, norm_ts = normalize_utc(d.get("date") or d.get("timestamp"))
                        counts["sms"] += 1
                        artifacts.append(ArtifactRecord(
                            artifact_type="mobile_sms",
                            source_type="mobile",
                            timestamp=dt,
                            original_timestamp=orig_ts,
                            normalized_utc_timestamp=norm_ts,
                            file_path=member_name,
                            extraction_tool="sqlite3_readonly",
                            extraction_method="android_sms_table",
                            source_reference=f"{evidence_id}:{member_name}:table=sms",
                            case_id=case_id,
                            evidence_id=evidence_id,
                            raw_metadata=d,
                        ))
            finally:
                conn.close()
        return artifacts, counts

    def _is_sqlite(self, path: Path) -> bool:
        with path.open("rb", buffering=0) as stream:
            return stream.read(16).startswith(b"SQLite format 3\x00")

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
        deps = self.check_dependencies()
        artifacts: list[ArtifactRecord] = []
        warnings: list[str] = []
        raw: dict = {"evidence_filename": filename, "members": [], "aleapp_invoked": False, "ileapp_invoked": False}
        call_count = 0
        sms_count = 0
        app_entries = 0

        if deps["missing_optional"]:
            warnings.append(
                f"Optional mobile parsers not installed: {', '.join(deps['missing_optional'])}. "
                "Using built-in read-only archive/plist/SQLite metadata inspection."
            )

        if evidence_type == "android_backup" and not (deps["tools"]["aleapp_cli"] or deps["tools"]["aleapp_python"]):
            warnings.append("Android .ab backups require ALEAPP or android-backup unpacking tools for full extraction.")

        if progress:
            progress(20, "Inspecting mobile backup structure (read-only)")

        if evidence_type == "ios_backup_file" or filename.lower().endswith(".plist"):
            with path.open("rb", buffering=0) as stream:
                plist_data = stream.read(2 * 1024 * 1024)
            artifacts.extend(self._inspect_plist(plist_data, f"{evidence_id}:{filename}", filename, case_id, evidence_id))
        elif zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                infos = zf.infolist()[:500]
                for info in infos:
                    if info.is_dir():
                        continue
                    # Guard against zip-slip by treating member name purely as metadata.
                    name = info.filename.replace("\\", "/")
                    raw["members"].append({"name": name, "size": info.file_size})
                    if any(k in name.lower() for k in ("apps/", "data/", "manifest", "sms", "call", "browser", "history")):
                        app_entries += 1
                    artifacts.append(ArtifactRecord(
                        artifact_type="mobile_backup_entry",
                        source_type="mobile",
                        file_path=name,
                        extraction_tool="zipfile_readonly",
                        extraction_method="archive_inventory",
                        source_reference=f"{evidence_id}:zip:{name}",
                        case_id=case_id,
                        evidence_id=evidence_id,
                        raw_metadata={"size": info.file_size, "compress_size": info.compress_size},
                    ))
                    if info.file_size <= 2 * 1024 * 1024 and name.lower().endswith(".plist"):
                        artifacts.extend(self._inspect_plist(zf.read(info), f"{evidence_id}:zip:{name}", name, case_id, evidence_id))
                    elif info.file_size <= 4 * 1024 * 1024 and name.lower().endswith((".db", ".sqlite", ".sqlite3")):
                        sub_arts, sub_counts = self._inspect_sqlite_bytes(zf.read(info), name, case_id, evidence_id)
                        artifacts.extend(sub_arts)
                        call_count += sub_counts["calls"]
                        sms_count += sub_counts["sms"]
        elif tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers()[:500]:
                    if not member.isfile():
                        continue
                    name = member.name.replace("\\", "/")
                    raw["members"].append({"name": name, "size": member.size})
                    if any(k in name.lower() for k in ("apps/", "data/", "manifest", "sms", "call", "browser", "history")):
                        app_entries += 1
                    artifacts.append(ArtifactRecord(
                        artifact_type="mobile_backup_entry",
                        source_type="mobile",
                        file_path=name,
                        extraction_tool="tarfile_readonly",
                        extraction_method="archive_inventory",
                        source_reference=f"{evidence_id}:tar:{name}",
                        case_id=case_id,
                        evidence_id=evidence_id,
                        raw_metadata={"size": member.size},
                    ))
        elif path.stat().st_size <= 16 * 1024 * 1024 and self._is_sqlite(path):
            with path.open("rb", buffering=0) as stream:
                sqlite_data = stream.read(16 * 1024 * 1024 + 1)
            sub_arts, sub_counts = self._inspect_sqlite_bytes(sqlite_data, filename, case_id, evidence_id)
            artifacts.extend(sub_arts)
            call_count += sub_counts["calls"]
            sms_count += sub_counts["sms"]
        else:
            warnings.append("Unrecognized container format for built-in mobile inspector; no artifacts fabricated.")

        # Safe CLI hook when ALEAPP is installed on the host.
        if has_binary("aleapp") and evidence_type in {"android_backup", "mobile_backup_or_archive"}:
            with tempfile.TemporaryDirectory() as out_dir:
                rc, _, stderr = safe_run(["aleapp", "-t", "zip", "-i", str(path), "-o", out_dir], timeout=180)
                raw["aleapp_invoked"] = True
                raw["aleapp_rc"] = rc
                if rc != 0:
                    warnings.append(f"ALEAPP returned exit code {rc}: {stderr.decode('utf-8', errors='replace')[:200]}")

        summary = {
            "archive_entries": len(raw["members"]),
            "application_related_entries": app_entries,
            "call_logs": call_count,
            "sms_records": sms_count,
            "total_artifacts": len(artifacts),
        }
        return EngineResult(
            summary=summary,
            artifacts=artifacts,
            raw_output=raw,
            warnings=warnings,
            tool_status=deps,
        )
