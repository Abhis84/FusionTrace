"""Memory Forensics Engine with Volatility 3 plugin execution adapter."""
from __future__ import annotations

import json
from pathlib import Path

from .base import (
    ArtifactRecord,
    EngineResult,
    ForensicAdapter,
    ProgressCallback,
    get_binary_version,
    has_binary,
    has_python_module,
    normalize_utc,
    safe_run,
)

# Strict allowlist of read-only Volatility 3 plugins.
ALLOWED_PLUGINS = (
    "windows.info",
    "windows.pslist",
    "windows.pstree",
    "windows.cmdline",
    "windows.dlllist",
    "windows.netscan",
    "linux.pslist",
    "linux.pstree",
    "linux.bash",
    "mac.pslist",
    "banners.Banners",
)

SUSPICIOUS_PARENT_CHILD = {
    ("winword.exe", "cmd.exe"),
    ("winword.exe", "powershell.exe"),
    ("excel.exe", "cmd.exe"),
    ("excel.exe", "powershell.exe"),
    ("explorer.exe", "powershell.exe"),
    ("services.exe", "cmd.exe"),
}


class MemoryForensicsAdapter(ForensicAdapter):
    engine = "memory"
    display_name = "Memory Forensics"
    description = "Volatility 3 plugin execution adapter for OS detection, process lists, trees, command lines, loaded modules, and network artifacts."
    supported_types = ("memory_dump", "binary_file")
    install_hint = "Install Volatility 3 (`pip install volatility3`) so the `vol` CLI or `volatility3` Python package is available on the backend host."

    def _find_cli(self) -> str | None:
        for candidate in ("vol", "vol3", "volatility3"):
            if has_binary(candidate):
                return candidate
        return None

    def check_dependencies(self) -> dict:
        cli = self._find_cli()
        py_mod = has_python_module("volatility3")
        version = get_binary_version(cli, "--help") if cli else None
        if version and "Volatility 3" not in version:
            version = get_binary_version(cli, "-h")
        return {
            "engine": self.engine,
            "available": bool(cli),
            "version": version,
            "tools": {"vol_cli": cli or False, "volatility3_python": py_mod},
            "allowed_plugins": list(ALLOWED_PLUGINS),
            "missing_required": [] if cli else ["volatility3 / vol CLI"],
            "missing_optional": [],
            "install_hint": self.install_hint,
        }

    def validate_input(self, evidence_type: str, filename: str, path: Path) -> None:
        if evidence_type not in self.supported_types:
            raise ValueError(f"Unsupported evidence type for memory engine: {evidence_type}")
        if not path.is_file():
            raise ValueError("Memory dump file is missing on disk")
        if path.stat().st_size == 0:
            raise ValueError("Memory dump file is empty")

    def parse_plugin_json(
        self,
        plugin: str,
        rows: list[dict],
        case_id: str,
        evidence_id: str,
        version: str | None,
    ) -> list[ArtifactRecord]:
        """Parse Volatility 3 JSON renderer rows into normalized ArtifactRecords."""
        artifacts: list[ArtifactRecord] = []
        pid_to_name: dict[int, str] = {}
        for row in rows:
            pid = row.get("PID") or row.get("Pid")
            name = str(row.get("ImageFileName") or row.get("COMM") or row.get("Name") or "")
            if isinstance(pid, int) and name:
                pid_to_name[pid] = name.lower()

        for row in rows:
            pid = row.get("PID") if isinstance(row.get("PID"), int) else (row.get("Pid") if isinstance(row.get("Pid"), int) else None)
            ppid = row.get("PPID") if isinstance(row.get("PPID"), int) else None
            ts_raw = row.get("CreateTime") or row.get("TimeStamp") or row.get("Created")
            dt, orig_ts, norm_ts = normalize_utc(ts_raw)
            ip = row.get("ForeignAddr") or row.get("LocalAddr") or None
            if ip in {"*", "::", "0.0.0.0"}:
                ip = None
            file_path = row.get("Path") or row.get("MappedPath") or row.get("ImageFileName") or None

            art_type = "memory_artifact"
            if plugin.endswith("pslist") or plugin.endswith("pstree"):
                art_type = "memory_process"
            elif plugin.endswith("cmdline") or plugin.endswith("bash"):
                art_type = "memory_commandline"
            elif plugin.endswith("dlllist"):
                art_type = "memory_module"
            elif plugin.endswith("netscan"):
                art_type = "memory_network"
            elif plugin == "windows.info" or plugin == "banners.Banners":
                art_type = "memory_os_info"

            artifacts.append(ArtifactRecord(
                artifact_type=art_type,
                source_type="memory",
                timestamp=dt,
                original_timestamp=orig_ts,
                normalized_utc_timestamp=norm_ts,
                file_path=str(file_path) if file_path else None,
                process_id=pid,
                ip_address=str(ip) if ip else None,
                extraction_tool=f"volatility3 ({version or 'unknown'})",
                extraction_method=plugin,
                source_reference=f"{evidence_id}:plugin={plugin}:pid={pid if pid is not None else 'n/a'}",
                case_id=case_id,
                evidence_id=evidence_id,
                raw_metadata=row,
            ))

            # Suspicious parent/child indicator check
            if art_type == "memory_process" and ppid is not None:
                parent = pid_to_name.get(ppid, "")
                child = str(row.get("ImageFileName") or row.get("COMM") or "").lower()
                if (parent, child) in SUSPICIOUS_PARENT_CHILD:
                    artifacts.append(ArtifactRecord(
                        artifact_type="suspicious_process",
                        source_type="memory",
                        timestamp=dt,
                        original_timestamp=orig_ts,
                        normalized_utc_timestamp=norm_ts,
                        file_path=child,
                        process_id=pid,
                        extraction_tool="volatility3",
                        extraction_method="parent_child_indicator",
                        source_reference=f"{evidence_id}:plugin={plugin}:pid={pid}",
                        case_id=case_id,
                        evidence_id=evidence_id,
                        raw_metadata={"parent_name": parent, "parent_pid": ppid, "child_name": child, "child_pid": pid},
                    ))
        return artifacts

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
        cli = self._find_cli()
        if not cli:
            raise RuntimeError(f"Volatility 3 is not installed on this host. {self.install_hint}")

        requested = parameters.get("plugins") or [
            "windows.info", "windows.pslist", "windows.pstree", "windows.cmdline", "windows.netscan", "banners.Banners"
        ]
        plugins = [p for p in requested if p in ALLOWED_PLUGINS]
        if not plugins:
            raise ValueError(f"No allowlisted Volatility 3 plugins selected. Allowed: {', '.join(ALLOWED_PLUGINS)}")

        artifacts: list[ArtifactRecord] = []
        plugin_runs: list[dict] = []
        warnings: list[str] = []
        raw: dict = {"evidence_filename": filename, "plugins": {}}

        for idx, plugin in enumerate(plugins):
            if progress:
                progress(10 + int((idx / len(plugins)) * 80), f"Running Volatility plugin {plugin}")
            rc, stdout, stderr = safe_run([cli, "-r", "json", "-f", str(path), plugin], timeout=180)
            out_text = stdout.decode("utf-8", errors="replace")
            err_text = stderr.decode("utf-8", errors="replace").strip()
            run_record = {
                "plugin_name": plugin,
                "version": deps["version"],
                "execution_status": "completed" if rc == 0 else "failed",
                "output_rows": 0,
                "error": err_text[:1000] if rc != 0 else None,
            }
            if rc == 0 and out_text.strip():
                try:
                    parsed = json.loads(out_text)
                    if isinstance(parsed, list):
                        run_record["output_rows"] = len(parsed)
                        raw["plugins"][plugin] = parsed[:500]
                        artifacts.extend(self.parse_plugin_json(plugin, parsed, case_id, evidence_id, deps["version"]))
                except json.JSONDecodeError as exc:
                    run_record["execution_status"] = "parse_error"
                    run_record["error"] = f"Invalid JSON output: {exc}"
                    warnings.append(f"Plugin {plugin} returned non-JSON output.")
            elif rc != 0:
                warnings.append(f"Plugin {plugin} did not succeed for this image: {err_text[:160]}")
            plugin_runs.append(run_record)

        summary = {
            "plugins_executed": len(plugin_runs),
            "plugins_succeeded": sum(1 for r in plugin_runs if r["execution_status"] == "completed"),
            "plugins_failed": sum(1 for r in plugin_runs if r["execution_status"] != "completed"),
            "suspicious_processes": sum(1 for a in artifacts if a.artifact_type == "suspicious_process"),
            "total_artifacts": len(artifacts),
        }
        return EngineResult(
            summary=summary,
            artifacts=artifacts,
            raw_output=raw,
            warnings=warnings,
            tool_status=deps,
            plugin_runs=plugin_runs,
        )
