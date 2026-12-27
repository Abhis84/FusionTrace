"""Common structured forensic feature schema and Phase 3 artifact extraction."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
import re

FEATURE_NAMES: tuple[str, ...] = (
    "process_spawn_count",
    "suspicious_parent_child_flag",
    "network_conn_count",
    "unique_dst_ports",
    "high_risk_port_flag",
    "dns_query_count",
    "max_dns_query_len",
    "http_suspicious_ua_flag",
    "file_event_count",
    "deleted_file_flag",
    "suspicious_extension_flag",
    "off_hours_activity_flag",
)

FEATURE_DESCRIPTIONS: dict[str, str] = {
    "process_spawn_count": "Observed process creation / activity count associated with the record.",
    "suspicious_parent_child_flag": "Indicator (0/1) for high-risk parent-child execution pairs (e.g., Office spawning PowerShell/cmd).",
    "network_conn_count": "Observed network connection or packet conversation count.",
    "unique_dst_ports": "Distinct destination port count (elevated during port scanning or broad lateral movement).",
    "high_risk_port_flag": "Indicator (0/1) for non-standard high-risk ports (e.g., 4444, 5555, 6667, 1337, 31337).",
    "dns_query_count": "Observed DNS query frequency.",
    "max_dns_query_len": "Maximum observed DNS query length (elevated in DNS tunneling).",
    "http_suspicious_ua_flag": "Indicator (0/1) for automated/scripted HTTP User-Agent strings (curl, wget, powershell, etc.).",
    "file_event_count": "File system or download event count.",
    "deleted_file_flag": "Indicator (0/1) for deleted file entries or unallocated recovery artifacts.",
    "suspicious_extension_flag": "Indicator (0/1) for double-extension masquerading or risky executable/script downloads.",
    "off_hours_activity_flag": "Indicator (0/1) for activity occurring between 00:00 and 05:59 UTC.",
}

HIGH_RISK_PORTS = {4444, 5555, 6667, 1337, 31337, 8443, 9001}
RISKY_EXTS = {".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".scr", ".apk", ".sh", ".elf"}
DOUBLE_EXT_RE = re.compile(r"\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt)\.(exe|scr|bat|cmd|ps1|vbs|js|hta)$", re.I)


def _is_off_hours(dt: datetime | None, iso_str: str | None) -> float:
    if dt is not None:
        return 1.0 if 0 <= dt.hour <= 5 else 0.0
    if iso_str:
        try:
            parsed = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
            return 1.0 if 0 <= parsed.hour <= 5 else 0.0
        except ValueError:
            return 0.0
    return 0.0


def extract_artifact_features(artifact) -> dict[str, float]:
    """Map a real Phase 3 SQLAlchemy Artifact record into the 12-feature ML schema."""
    feats: dict[str, float] = {name: 0.0 for name in FEATURE_NAMES}
    meta = artifact.raw_metadata or {}
    art_type = (artifact.artifact_type or "").lower()
    src_type = (artifact.source_type or "").lower()
    file_path = artifact.file_path or ""
    feats["off_hours_activity_flag"] = _is_off_hours(artifact.timestamp, artifact.normalized_utc_timestamp)

    if src_type == "memory" or art_type.startswith("memory_") or art_type == "suspicious_process":
        feats["process_spawn_count"] = 1.0
        if art_type == "suspicious_process":
            feats["suspicious_parent_child_flag"] = 1.0
            feats["process_spawn_count"] = 3.0
        if art_type == "memory_network":
            feats["network_conn_count"] = 1.0
            feats["unique_dst_ports"] = 1.0

    elif src_type == "network" or art_type in {"dns_query", "http_request", "http_response", "tls_metadata", "network_conversation", "suspicious_network"}:
        pkt_count = float(meta.get("packet_count") or 1.0)
        feats["network_conn_count"] = max(1.0, min(pkt_count, 500.0))
        dport_val = meta.get("dst_port")
        if str(dport_val or "").isdigit():
            dport_int = int(dport_val)
            feats["unique_dst_ports"] = 1.0
            if dport_int in HIGH_RISK_PORTS:
                feats["high_risk_port_flag"] = 1.0
        if art_type == "dns_query" or "query" in meta:
            q = str(meta.get("query") or "")
            feats["dns_query_count"] = 1.0
            feats["max_dns_query_len"] = float(len(q))
        if art_type == "http_request":
            ua = str(meta.get("user_agent") or "").lower()
            if any(tok in ua for tok in ("curl", "wget", "python-requests", "powershell", "sqlmap", "nmap", "nikto", "metasploit")):
                feats["http_suspicious_ua_flag"] = 1.0
        if art_type == "suspicious_network":
            reason = str(meta.get("reason") or "")
            if "dns" in reason:
                feats["dns_query_count"] = max(feats["dns_query_count"], 5.0)
                feats["max_dns_query_len"] = max(feats["max_dns_query_len"], float(meta.get("length") or 60.0))
            if "port" in reason:
                feats["high_risk_port_flag"] = 1.0
            if "user_agent" in reason:
                feats["http_suspicious_ua_flag"] = 1.0

    elif src_type == "disk" or art_type in {"file_entry", "deleted_file", "suspicious_file"}:
        feats["file_event_count"] = 1.0
        if art_type == "deleted_file" or bool(meta.get("deleted")):
            feats["deleted_file_flag"] = 1.0
        name = Path(file_path).name
        if DOUBLE_EXT_RE.search(name) or Path(name).suffix.lower() in RISKY_EXTS:
            feats["suspicious_extension_flag"] = 1.0
        if art_type == "suspicious_file":
            feats["suspicious_extension_flag"] = 1.0
            feats["file_event_count"] = 2.0

    elif src_type == "browser" or art_type.startswith("browser_") or art_type == "suspicious_download":
        if art_type in {"browser_download", "suspicious_download"}:
            feats["file_event_count"] = 1.0
            target = str(meta.get("target_path") or file_path)
            if Path(target).suffix.lower() in RISKY_EXTS or art_type == "suspicious_download":
                feats["suspicious_extension_flag"] = 1.0
            url = str(meta.get("source_url") or meta.get("tab_url") or "")
            if url.lower().startswith("http://"):
                feats["http_suspicious_ua_flag"] = 1.0
        elif art_type == "browser_history":
            feats["network_conn_count"] = float(min(int(meta.get("visit_count") or 1), 100))
        elif art_type == "browser_search":
            feats["dns_query_count"] = 1.0

    elif src_type == "mobile":
        feats["file_event_count"] = 1.0

    return feats
