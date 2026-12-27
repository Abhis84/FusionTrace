"""Unified chronological timeline reconstruction with uncertainty & conflict detection."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def _detect_precision_and_tz(original: str | None, normalized: str | None) -> tuple[str, str, bool]:
    if not original and not normalized:
        return "unknown", "missing", True
    if normalized:
        if "." in normalized:
            precision = "microsecond"
        elif "T" in normalized:
            precision = "second"
        else:
            precision = "day"
    else:
        return "unknown", "unparsed", True
    ambiguous = False
    tz_info = "UTC"
    if original and original.replace(".", "", 1).isdigit():
        tz_info = "epoch_utc_assumed"
    elif original and not (original.endswith("Z") or "+" in original[10:] or "-" in original[10:]):
        tz_info = "ambiguous_missing_tz"
        ambiguous = True
    return precision, tz_info, ambiguous


def _provenance_class(artifact: Any, ml_art_ids: set[str]) -> str:
    if artifact.id in ml_art_ids:
        return "ai_hypothesis"
    t = (artifact.artifact_type or "").lower()
    if t.startswith("suspicious_"):
        return "inferred"
    if t in {"network_conversation", "disk_partition", "filesystem_metadata"}:
        return "derived"
    return "directly_observed"


def build_unified_timeline(
    artifacts: list[Any],
    links: list[Any] | None = None,
    ml_predictions: list[Any] | None = None,
    source_filter: str | None = None,
    provenance_filter: str | None = None,
    suspicious_only: bool = False,
) -> dict[str, Any]:
    ml_art_ids = {p.artifact_id for p in (ml_predictions or []) if getattr(p, "artifact_id", None) and p.prediction_label in {"anomaly", "suspicious"}}
    events: list[dict[str, Any]] = []
    warnings: list[dict[str, str]] = []
    art_map = {a.id: a for a in artifacts}

    for art in artifacts:
        if source_filter and art.source_type != source_filter:
            continue
        prov = _provenance_class(art, ml_art_ids)
        if provenance_filter and prov != provenance_filter:
            continue
        is_suspicious = art.artifact_type.startswith("suspicious_") or art.id in ml_art_ids
        if suspicious_only and not is_suspicious:
            continue
        precision, tz_info, ambiguous = _detect_precision_and_tz(art.original_timestamp, art.normalized_utc_timestamp)
        if ambiguous:
            warnings.append({"artifact_id": art.id, "type": "ambiguous_timestamp", "detail": f"Timestamp missing or lacks explicit timezone ({art.original_timestamp or 'none'})."})
        # Detect disk metadata timestamp inversion (mtime before crtime when both exist)
        meta = art.raw_metadata or {}
        if art.source_type == "disk" and meta.get("mtime") and meta.get("crtime"):
            try:
                if float(meta["mtime"]) > 0 and float(meta["crtime"]) > 0 and float(meta["mtime"]) < float(meta["crtime"]):
                    warnings.append({"artifact_id": art.id, "type": "conflicting_timestamp", "detail": f"mtime ({meta['mtime']}) precedes crtime ({meta['crtime']}) on {art.file_path}."})
            except (TypeError, ValueError):
                pass

        events.append({
            "artifact_id": art.id,
            "evidence_id": art.evidence_id,
            "source_type": art.source_type,
            "artifact_type": art.artifact_type,
            "provenance": prov,
            "suspicious": is_suspicious,
            "original_timestamp": art.original_timestamp,
            "normalized_utc_timestamp": art.normalized_utc_timestamp,
            "timestamp_precision": precision,
            "timezone_info": tz_info,
            "ambiguous": ambiguous,
            "summary": art.file_path or art.ip_address or (f"PID {art.process_id}" if art.process_id is not None else art.artifact_type),
            "source_reference": art.source_reference,
            "extraction_tool": art.extraction_tool,
        })

    # Detect inverted correlated sequence (e.g., browser download after process execution)
    for lnk in (links or []):
        if lnk.strength_category not in {"direct_match", "strong_correlation"}:
            continue
        a = art_map.get(lnk.source_artifact_id)
        b = art_map.get(lnk.target_artifact_id)
        if not a or not b or not a.timestamp or not b.timestamp:
            continue
        ta = a.timestamp.replace(tzinfo=timezone.utc) if a.timestamp.tzinfo is None else a.timestamp
        tb = b.timestamp.replace(tzinfo=timezone.utc) if b.timestamp.tzinfo is None else b.timestamp
        pair = {(a.artifact_type, b.artifact_type)}
        if ("browser_download", "memory_process") in pair and ta > tb:
            warnings.append({"artifact_id": a.id, "type": "conflicting_sequence", "detail": f"Correlated download ({ta.isoformat()}) occurs after process ({tb.isoformat()}). Check clock skew."})

    # Sort deterministically: timestamped events chronologically, unknown timestamps last.
    def sort_key(ev: dict[str, Any]) -> tuple[int, str, str]:
        ts = ev["normalized_utc_timestamp"]
        if not ts:
            return (1, "9999", ev["artifact_id"])
        return (0, ts, ev["artifact_id"])

    events.sort(key=sort_key)

    return {
        "total_events": len(events),
        "ambiguous_count": sum(1 for e in events if e["ambiguous"]),
        "conflict_count": sum(1 for w in warnings if "conflict" in w["type"]),
        "disclaimer": "Temporal ordering does NOT establish causality. Ambiguous timestamps are preserved rather than silently resolved.",
        "warnings": warnings[:100],
        "events": events,
    }
