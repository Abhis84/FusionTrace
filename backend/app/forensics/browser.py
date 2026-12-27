"""Browser Forensics Engine using strictly read-only SQLite URI access."""
from __future__ import annotations

from pathlib import Path
import sqlite3
from urllib.parse import quote

from .base import ArtifactRecord, EngineResult, ForensicAdapter, ProgressCallback, normalize_utc

RISKY_DOWNLOAD_EXTS = {".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".scr", ".apk", ".dmg", ".sh"}


class BrowserForensicsAdapter(ForensicAdapter):
    engine = "browser"
    display_name = "Browser Forensics"
    description = "Read-only extraction of Chromium and Firefox history, downloads, cookie metadata, search terms, and suspicious download indicators."
    supported_types = ("browser_database", "database_or_backup")
    install_hint = "Uses Python's built-in sqlite3 module in immutable read-only mode (no external dependencies required)."

    def check_dependencies(self) -> dict:
        return {
            "engine": self.engine,
            "available": True,
            "version": f"sqlite3 {sqlite3.sqlite_version}",
            "tools": {"sqlite3_readonly": True},
            "missing_required": [],
            "missing_optional": [],
            "install_hint": self.install_hint,
        }

    def validate_input(self, evidence_type: str, filename: str, path: Path) -> None:
        if evidence_type not in self.supported_types:
            raise ValueError(f"Unsupported evidence type for browser engine: {evidence_type}")
        if not path.is_file():
            raise ValueError("Browser database file is missing on disk")
        with path.open("rb", buffering=0) as stream:
            header = stream.read(16)
        if not header.startswith(b"SQLite format 3\x00"):
            raise ValueError("File is not a valid SQLite 3 database")

    def _open_readonly(self, path: Path) -> sqlite3.Connection:
        uri = f"file:{quote(str(path.resolve()))}?mode=ro&immutable=1"
        conn = sqlite3.connect(uri, uri=True)
        conn.row_factory = sqlite3.Row
        return conn

    def _tables(self, conn: sqlite3.Connection) -> set[str]:
        return {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}

    def _is_suspicious_download(self, target_path: str, url: str) -> list[str]:
        reasons: list[str] = []
        suffix = Path(target_path or url.split("?")[0]).suffix.lower()
        if suffix in RISKY_DOWNLOAD_EXTS:
            reasons.append("executable_or_script_download")
        if url.lower().startswith("http://"):
            reasons.append("insecure_http_download")
        return reasons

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
        limit = min(int(parameters.get("max_rows", 2000)), 10000)
        artifacts: list[ArtifactRecord] = []
        warnings: list[str] = []
        raw: dict = {"evidence_filename": filename, "detected_browser": "unknown", "tables": []}
        counts = {"history": 0, "downloads": 0, "cookies": 0, "searches": 0, "suspicious_downloads": 0}

        if progress:
            progress(15, "Opening browser SQLite database (read-only)")

        conn = self._open_readonly(path)
        try:
            tables = self._tables(conn)
            raw["tables"] = sorted(tables)

            # Chromium schema detection
            if "urls" in tables or "downloads" in tables or "cookies" in tables:
                raw["detected_browser"] = "chromium"
                if "urls" in tables:
                    if progress:
                        progress(35, "Extracting Chromium history")
                    for row in conn.execute("SELECT id, url, title, visit_count, typed_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT ?", (limit,)):
                        dt, orig_ts, norm_ts = normalize_utc(row["last_visit_time"], "webkit")
                        counts["history"] += 1
                        artifacts.append(ArtifactRecord(
                            artifact_type="browser_history",
                            source_type="browser",
                            timestamp=dt,
                            original_timestamp=orig_ts,
                            normalized_utc_timestamp=norm_ts,
                            file_path=row["url"],
                            extraction_tool="sqlite3_readonly",
                            extraction_method="chromium_urls",
                            source_reference=f"{evidence_id}:table=urls:id={row['id']}",
                            case_id=case_id,
                            evidence_id=evidence_id,
                            raw_metadata=dict(row),
                        ))
                if "keyword_search_terms" in tables and "urls" in tables:
                    for row in conn.execute(
                        "SELECT k.term, u.url, u.last_visit_time FROM keyword_search_terms k LEFT JOIN urls u ON u.id = k.url_id LIMIT ?",
                        (limit,),
                    ):
                        dt, orig_ts, norm_ts = normalize_utc(row["last_visit_time"], "webkit")
                        counts["searches"] += 1
                        artifacts.append(ArtifactRecord(
                            artifact_type="browser_search",
                            source_type="browser",
                            timestamp=dt,
                            original_timestamp=orig_ts,
                            normalized_utc_timestamp=norm_ts,
                            file_path=row["url"],
                            extraction_tool="sqlite3_readonly",
                            extraction_method="chromium_keyword_search_terms",
                            source_reference=f"{evidence_id}:table=keyword_search_terms",
                            case_id=case_id,
                            evidence_id=evidence_id,
                            raw_metadata=dict(row),
                        ))
                if "downloads" in tables:
                    if progress:
                        progress(55, "Extracting Chromium downloads")
                    cols = {c[1] for c in conn.execute("PRAGMA table_info(downloads)").fetchall()}
                    url_expr = "tab_url" if "tab_url" in cols else "''"
                    for row in conn.execute(f"SELECT id, target_path, current_path, start_time, total_bytes, {url_expr} AS source_url FROM downloads ORDER BY start_time DESC LIMIT ?", (limit,)):
                        dt, orig_ts, norm_ts = normalize_utc(row["start_time"], "webkit")
                        counts["downloads"] += 1
                        target = row["target_path"] or row["current_path"] or ""
                        url = row["source_url"] or ""
                        reasons = self._is_suspicious_download(target, url)
                        artifacts.append(ArtifactRecord(
                            artifact_type="browser_download",
                            source_type="browser",
                            timestamp=dt,
                            original_timestamp=orig_ts,
                            normalized_utc_timestamp=norm_ts,
                            file_path=target,
                            extraction_tool="sqlite3_readonly",
                            extraction_method="chromium_downloads",
                            source_reference=f"{evidence_id}:table=downloads:id={row['id']}",
                            case_id=case_id,
                            evidence_id=evidence_id,
                            raw_metadata={**dict(row), "suspicious": bool(reasons), "suspicious_reasons": reasons},
                        ))
                        if reasons:
                            counts["suspicious_downloads"] += 1
                            artifacts.append(ArtifactRecord(
                                artifact_type="suspicious_download",
                                source_type="browser",
                                timestamp=dt,
                                original_timestamp=orig_ts,
                                normalized_utc_timestamp=norm_ts,
                                file_path=target,
                                extraction_tool="sqlite3_readonly",
                                extraction_method="download_risk_heuristic",
                                source_reference=f"{evidence_id}:table=downloads:id={row['id']}",
                                case_id=case_id,
                                evidence_id=evidence_id,
                                raw_metadata={"reasons": reasons, "source_url": url, "target_path": target},
                            ))
                if "cookies" in tables:
                    if progress:
                        progress(75, "Extracting Chromium cookie metadata")
                    cols = {c[1] for c in conn.execute("PRAGMA table_info(cookies)").fetchall()}
                    has_enc = "encrypted_value" in cols
                    select_cols = "host_key, name, path, creation_utc, expires_utc, last_access_utc, is_secure, is_httponly" + (", length(encrypted_value) AS value_length" if has_enc else ", 0 AS value_length")
                    for row in conn.execute(f"SELECT {select_cols} FROM cookies LIMIT ?", (limit,)):
                        dt, orig_ts, norm_ts = normalize_utc(row["last_access_utc"], "webkit")
                        counts["cookies"] += 1
                        # Only metadata is retained; raw cookie values are intentionally omitted.
                        artifacts.append(ArtifactRecord(
                            artifact_type="browser_cookie_metadata",
                            source_type="browser",
                            timestamp=dt,
                            original_timestamp=orig_ts,
                            normalized_utc_timestamp=norm_ts,
                            file_path=f"{row['host_key']}{row['path']}",
                            extraction_tool="sqlite3_readonly",
                            extraction_method="chromium_cookies_metadata",
                            source_reference=f"{evidence_id}:table=cookies:{row['host_key']}:{row['name']}",
                            case_id=case_id,
                            evidence_id=evidence_id,
                            raw_metadata=dict(row),
                        ))

            # Firefox schema detection
            elif "moz_places" in tables or "moz_cookies" in tables:
                raw["detected_browser"] = "firefox"
                if "moz_places" in tables:
                    if progress:
                        progress(40, "Extracting Firefox history")
                    for row in conn.execute("SELECT id, url, title, visit_count, last_visit_date FROM moz_places ORDER BY last_visit_date DESC LIMIT ?", (limit,)):
                        dt, orig_ts, norm_ts = normalize_utc(row["last_visit_date"], "prtime")
                        counts["history"] += 1
                        artifacts.append(ArtifactRecord(
                            artifact_type="browser_history",
                            source_type="browser",
                            timestamp=dt,
                            original_timestamp=orig_ts,
                            normalized_utc_timestamp=norm_ts,
                            file_path=row["url"],
                            extraction_tool="sqlite3_readonly",
                            extraction_method="firefox_moz_places",
                            source_reference=f"{evidence_id}:table=moz_places:id={row['id']}",
                            case_id=case_id,
                            evidence_id=evidence_id,
                            raw_metadata=dict(row),
                        ))
                if "moz_annos" in tables and "moz_anno_attributes" in tables and "moz_places" in tables:
                    for row in conn.execute(
                        "SELECT p.url, a.content, a.dateAdded, attr.name AS attr_name FROM moz_annos a "
                        "JOIN moz_anno_attributes attr ON attr.id = a.anno_attribute_id "
                        "JOIN moz_places p ON p.id = a.place_id "
                        "WHERE attr.name LIKE '%download%' LIMIT ?",
                        (limit,),
                    ):
                        dt, orig_ts, norm_ts = normalize_utc(row["dateAdded"], "prtime")
                        counts["downloads"] += 1
                        reasons = self._is_suspicious_download(str(row["content"]), str(row["url"]))
                        artifacts.append(ArtifactRecord(
                            artifact_type="browser_download",
                            source_type="browser",
                            timestamp=dt,
                            original_timestamp=orig_ts,
                            normalized_utc_timestamp=norm_ts,
                            file_path=str(row["content"]),
                            extraction_tool="sqlite3_readonly",
                            extraction_method="firefox_moz_annos",
                            source_reference=f"{evidence_id}:table=moz_annos",
                            case_id=case_id,
                            evidence_id=evidence_id,
                            raw_metadata={**dict(row), "suspicious": bool(reasons), "suspicious_reasons": reasons},
                        ))
                        if reasons:
                            counts["suspicious_downloads"] += 1
                if "moz_cookies" in tables:
                    for row in conn.execute("SELECT host, name, path, expiry, lastAccessed, creationTime, isSecure, isHttpOnly FROM moz_cookies LIMIT ?", (limit,)):
                        dt, orig_ts, norm_ts = normalize_utc(row["lastAccessed"], "prtime")
                        counts["cookies"] += 1
                        artifacts.append(ArtifactRecord(
                            artifact_type="browser_cookie_metadata",
                            source_type="browser",
                            timestamp=dt,
                            original_timestamp=orig_ts,
                            normalized_utc_timestamp=norm_ts,
                            file_path=f"{row['host']}{row['path']}",
                            extraction_tool="sqlite3_readonly",
                            extraction_method="firefox_moz_cookies_metadata",
                            source_reference=f"{evidence_id}:table=moz_cookies:{row['host']}:{row['name']}",
                            case_id=case_id,
                            evidence_id=evidence_id,
                            raw_metadata=dict(row),
                        ))
            else:
                warnings.append(f"SQLite database contains no recognized Chromium or Firefox tables (found: {', '.join(raw['tables'][:15])}).")
        finally:
            conn.close()

        summary = {
            "browser_detected": raw["detected_browser"],
            **counts,
            "total_artifacts": len(artifacts),
        }
        return EngineResult(
            summary=summary,
            artifacts=artifacts,
            raw_output=raw,
            warnings=warnings,
            tool_status=self.check_dependencies(),
        )
