"""Explainable multi-signal cross-source evidence correlation engine."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse

DOMAIN_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}", re.I)
NON_CORRELATABLE_TYPES = {"disk_partition", "filesystem_metadata", "memory_os_info"}
IGNORED_BASENAMES = {"", ".", "..", "index.html", "index.htm", "default", "data", "db", "tmp", "temp", "cache"}


@dataclass
class CorrelationConfig:
    time_window_seconds: int = 300
    exact_hash_weight: float = 0.96
    exact_path_weight: float = 0.72
    basename_weight: float = 0.52
    pid_weight: float = 0.62
    endpoint_ip_weight: float = 0.60
    endpoint_port_bonus: float = 0.16
    domain_weight: float = 0.58
    shared_id_weight: float = 0.48
    temporal_max_weight: float = 0.24  # Strictly below strong_threshold so time alone cannot create strong links
    strong_threshold: float = 0.55
    direct_threshold: float = 0.90


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _norm_path(value: str | None) -> str:
    if not value:
        return ""
    return value.replace("\\", "/").strip().lower()


def _basename(value: str | None) -> str:
    p = _norm_path(value)
    if not p or "://" in p:
        if "://" in p:
            parsed = urlparse(p)
            p = parsed.path
    name = Path(p).name.lower()
    return "" if name in IGNORED_BASENAMES or len(name) < 4 else name


def _extract_domains(art: Any) -> set[str]:
    domains: set[str] = set()
    meta = getattr(art, "raw_metadata", None) or {}
    for candidate in (
        getattr(art, "file_path", None),
        meta.get("query"),
        meta.get("host"),
        meta.get("sni"),
        meta.get("source_url"),
        meta.get("tab_url"),
        meta.get("url"),
    ):
        if not candidate:
            continue
        text = str(candidate)
        if "://" in text:
            host = (urlparse(text).hostname or "").lower().rstrip(".")
            if host and "." in host:
                domains.add(host)
        else:
            for m in DOMAIN_RE.findall(text):
                d = m.lower().rstrip(".")
                if not d.endswith((".exe", ".dll", ".bat", ".txt", ".pdf", ".doc", ".png", ".jpg", ".zip", ".db", ".sqlite", ".ps1", ".sh")):
                    domains.add(d)
    return domains


def _extract_ips(art: Any) -> set[str]:
    ips: set[str] = set()
    meta = getattr(art, "raw_metadata", None) or {}
    for candidate in (getattr(art, "ip_address", None), meta.get("src_ip"), meta.get("dst_ip"), meta.get("ForeignAddr"), meta.get("LocalAddr")):
        if candidate and str(candidate) not in {"*", "::", "0.0.0.0", "127.0.0.1", "None"}:
            ips.add(str(candidate).strip())
    return ips


def _extract_ports(art: Any) -> set[str]:
    ports: set[str] = set()
    meta = getattr(art, "raw_metadata", None) or {}
    for key in ("dst_port", "src_port", "ForeignPort", "LocalPort"):
        val = meta.get(key)
        if val is not None and str(val).isdigit() and int(val) > 0:
            ports.add(str(val))
    return ports


def _extract_identifiers(art: Any) -> set[str]:
    ids: set[str] = set()
    meta = getattr(art, "raw_metadata", None) or {}
    for key in ("number", "address", "phone", "account", "user", "username"):
        val = meta.get(key)
        if val and len(str(val).strip()) >= 4:
            ids.add(f"{key}:{str(val).strip().lower()}")
    return ids


def _compatible(a: Any, b: Any) -> bool:
    if a.id == b.id:
        return False
    if a.artifact_type in NON_CORRELATABLE_TYPES or b.artifact_type in NON_CORRELATABLE_TYPES:
        return False
    return True


def _noisy_or(weights: list[float]) -> float:
    prod = 1.0
    for w in weights:
        prod *= (1.0 - max(0.0, min(0.99, w)))
    return 1.0 - prod


def _categorize(score: float, has_direct: bool, non_temporal_signals: int, cfg: CorrelationConfig) -> str:
    if has_direct and score >= cfg.direct_threshold:
        return "direct_match"
    if non_temporal_signals > 0 and score >= cfg.strong_threshold:
        return "strong_correlation"
    if non_temporal_signals > 0:
        return "weak_correlation"
    return "unverified_hypothesis"


def correlate_artifacts(
    artifacts: list[Any],
    config: CorrelationConfig | None = None,
    mode: str = "multi_signal",
) -> list[dict[str, Any]]:
    """
    Correlate artifacts across sources.

    mode:
      - 'independent': returns no cross-source links (baseline)
      - 'rule_based': only exact hash or exact IP match (single-signal baseline)
      - 'multi_signal': full explainable 7-signal correlation with strict temporal cap
    """
    if mode == "independent" or len(artifacts) < 2:
        return []
    cfg = config or CorrelationConfig()
    # Precompute normalized attributes once for speed.
    features = []
    for art in artifacts:
        features.append({
            "art": art,
            "path": _norm_path(getattr(art, "file_path", None)),
            "base": _basename(getattr(art, "file_path", None)),
            "domains": _extract_domains(art),
            "ips": _extract_ips(art),
            "ports": _extract_ports(art),
            "ids": _extract_identifiers(art),
            "dt": _ensure_utc(getattr(art, "timestamp", None)),
            "pid": getattr(art, "process_id", None),
            "hash": (getattr(art, "hash_value", None) or "").lower().strip(),
        })

    links: list[dict[str, Any]] = []
    n = len(features)
    for i in range(n):
        fa = features[i]
        a = fa["art"]
        for j in range(i + 1, n):
            fb = features[j]
            b = fb["art"]
            if not _compatible(a, b):
                continue

            weights: list[float] = []
            matched: list[str] = []
            primary_type = ""
            has_direct = False
            non_temporal = 0
            notes: list[str] = []
            limitations: list[str] = []

            # 1. Exact SHA-256 hash match
            if fa["hash"] and fb["hash"] and fa["hash"] == fb["hash"]:
                weights.append(cfg.exact_hash_weight)
                matched.append(f"sha256={fa['hash'][:16]}…")
                primary_type = "hash_match"
                has_direct = True
                non_temporal += 1
                notes.append("Identical SHA-256 digest links exact binary/file content.")

            if mode == "multi_signal":
                # 2. File path / basename match
                if fa["path"] and fb["path"] and "://" not in fa["path"] and "://" not in fb["path"]:
                    if fa["path"] == fb["path"]:
                        weights.append(cfg.exact_path_weight)
                        matched.append(f"exact_path={fa['path']}")
                        primary_type = primary_type or "file_path_match"
                        non_temporal += 1
                        notes.append("Exact normalized file path match.")
                    elif fa["base"] and fb["base"] and fa["base"] == fb["base"]:
                        weights.append(cfg.basename_weight)
                        matched.append(f"filename={fa['base']}")
                        primary_type = primary_type or "file_path_match"
                        non_temporal += 1
                        notes.append(f"Shared filename '{fa['base']}' across records.")
                        limitations.append("Matching filenames alone do not prove identical file contents without a hash match.")
                elif fa["base"] and fb["base"] and fa["base"] == fb["base"]:
                    weights.append(cfg.basename_weight)
                    matched.append(f"filename={fa['base']}")
                    primary_type = primary_type or "file_path_match"
                    non_temporal += 1
                    notes.append(f"Shared filename '{fa['base']}' (e.g., URL/download/disk/process).")
                    limitations.append("Verify binary hash before treating filename match as identical payload.")

                # 3. Process ID match
                if fa["pid"] is not None and fb["pid"] is not None and fa["pid"] == fb["pid"] and fa["pid"] > 0:
                    if a.source_type == "memory" or b.source_type == "memory":
                        weights.append(cfg.pid_weight)
                        matched.append(f"pid={fa['pid']}")
                        primary_type = primary_type or "process_id_match"
                        non_temporal += 1
                        notes.append(f"Shared process identifier PID {fa['pid']}.")
                        limitations.append("OS PIDs can be reused across time; confirm creation timestamps match.")

                # 4. Network endpoint (IP + optional port)
                shared_ips = fa["ips"] & fb["ips"]
                if shared_ips:
                    weights.append(cfg.endpoint_ip_weight)
                    matched.append(f"ip={','.join(sorted(shared_ips)[:3])}")
                    primary_type = primary_type or "network_endpoint_match"
                    non_temporal += 1
                    shared_ports = fa["ports"] & fb["ports"]
                    if shared_ports:
                        weights.append(cfg.endpoint_port_bonus)
                        matched.append(f"port={','.join(sorted(shared_ports)[:3])}")
                        notes.append("Shared IP address and destination/source port.")
                    else:
                        notes.append("Shared network IP endpoint.")
                    limitations.append("Shared IP addresses may reflect NAT, CDN, or proxy infrastructure.")

                # 5. Domain / Hostname match
                shared_domains = fa["domains"] & fb["domains"]
                if shared_domains:
                    weights.append(cfg.domain_weight)
                    matched.append(f"domain={','.join(sorted(shared_domains)[:3])}")
                    primary_type = primary_type or "domain_match"
                    non_temporal += 1
                    notes.append(f"Shared domain/host: {', '.join(sorted(shared_domains)[:2])}.")

                # 6. Shared entity identifier
                shared_ids = fa["ids"] & fb["ids"]
                if shared_ids:
                    weights.append(cfg.shared_id_weight)
                    matched.append(f"identifier={','.join(sorted(shared_ids)[:2])}")
                    primary_type = primary_type or "shared_identifier"
                    non_temporal += 1
                    notes.append("Shared account, phone, or entity identifier.")

                # 7. Timestamp proximity (strictly capped — NEVER sufficient alone for strong correlation!)
                if fa["dt"] and fb["dt"] and a.source_type != b.source_type:
                    delta_s = abs((fa["dt"] - fb["dt"]).total_seconds())
                    if delta_s <= cfg.time_window_seconds:
                        # Linearly decay within time window, maxing at temporal_max_weight (0.24)
                        tw = cfg.temporal_max_weight * (1.0 - (delta_s / (cfg.time_window_seconds * 1.1)))
                        if tw > 0.05:
                            weights.append(round(tw, 4))
                            matched.append(f"delta_t={int(delta_s)}s")
                            if not primary_type:
                                primary_type = "temporal_proximity"
                            notes.append(f"Events occurred within {int(delta_s)}s across different sources.")
                            if non_temporal == 0:
                                limitations.append(
                                    "Temporal proximity alone does NOT establish causality or a strong relationship. "
                                    "Labeled as unverified hypothesis."
                                )
            else:
                # Single-signal rule-based baseline: only exact IP match in addition to hash
                shared_ips = fa["ips"] & fb["ips"]
                if shared_ips and not has_direct:
                    weights.append(cfg.endpoint_ip_weight)
                    matched.append(f"ip={','.join(sorted(shared_ips)[:3])}")
                    primary_type = "network_endpoint_match"
                    non_temporal += 1
                    notes.append("Rule-based exact IP match.")

            if not weights:
                continue

            # For temporal-only pairs, enforce hard ceiling strictly below strong_threshold.
            score = _noisy_or(weights)
            if non_temporal == 0:
                score = min(score, cfg.temporal_max_weight)
            score = round(score, 4)

            strength = _categorize(score, has_direct, non_temporal, cfg)
            # Keep graph clean: emit cross-source temporal-only hypotheses only if delta_t <= 60s
            if strength == "unverified_hypothesis":
                delta_tag = [m for m in matched if m.startswith("delta_t=")]
                if delta_tag and int(delta_tag[0].split("=")[1][:-1]) > 60:
                    continue

            if not limitations:
                limitations.append("Correlation indicates evidentiary overlap; manual analyst verification is required.")

            links.append({
                "source_artifact_id": a.id,
                "target_artifact_id": b.id,
                "source_evidence_id": a.evidence_id,
                "target_evidence_id": b.evidence_id,
                "relationship_type": primary_type,
                "strength_category": strength,
                "confidence_score": score,
                "matching_attributes": matched,
                "supporting_evidence": {
                    "source_ref": a.source_reference,
                    "target_ref": b.source_reference,
                    "source_type": a.source_type,
                    "target_type": b.source_type,
                },
                "explanation": " ".join(notes),
                "limitations": " ".join(limitations),
                "method": mode,
            })

    links.sort(key=lambda item: item["confidence_score"], reverse=True)
    return links
