"""Five-stage incident sequence reconstruction from verified evidence relationships."""
from __future__ import annotations

from typing import Any

STAGE_SPECS = [
    ("browser_download", "Browser Download / Delivery", lambda a: a.source_type == "browser" and a.artifact_type in {"browser_download", "suspicious_download", "browser_history"}),
    ("disk_file", "File Creation / Disk Staging", lambda a: a.source_type == "disk" and a.artifact_type in {"file_entry", "deleted_file", "suspicious_file"}),
    ("process_execution", "Process Execution (Memory)", lambda a: a.source_type == "memory" and a.artifact_type in {"memory_process", "suspicious_process", "memory_commandline"}),
    ("network_communication", "Network Communication", lambda a: a.source_type == "network" and a.artifact_type in {"dns_query", "http_request", "tls_metadata", "suspicious_network", "network_conversation"}),
    ("related_activity", "Related Device / System Activity", lambda a: a.source_type == "mobile"),
]


def reconstruct_incident(artifacts: list[Any], links: list[Any]) -> dict[str, Any]:
    """Reconstruct incident sequence from real correlated artifacts; flag missing stages honestly."""
    strong_ids: set[str] = set()
    for lnk in links:
        if lnk.strength_category in {"direct_match", "strong_correlation"}:
            strong_ids.add(lnk.source_artifact_id)
            strong_ids.add(lnk.target_artifact_id)

    stages: list[dict[str, Any]] = []
    observed_count = 0
    for order, (stage_key, label, predicate) in enumerate(STAGE_SPECS, start=1):
        matches = [a for a in artifacts if predicate(a)]
        # Prefer correlated or suspicious records first.
        matches.sort(
            key=lambda a: (
                0 if a.id in strong_ids else 1,
                0 if a.artifact_type.startswith("suspicious_") else 1,
                a.normalized_utc_timestamp or "9999",
            )
        )
        if matches:
            observed_count += 1
            sample = [
                {
                    "artifact_id": a.id,
                    "evidence_id": a.evidence_id,
                    "artifact_type": a.artifact_type,
                    "summary": a.file_path or a.ip_address or (f"PID {a.process_id}" if a.process_id is not None else a.artifact_type),
                    "timestamp": a.normalized_utc_timestamp,
                    "correlated": a.id in strong_ids,
                    "source_reference": a.source_reference,
                }
                for a in matches[:8]
            ]
            stages.append({
                "order": order,
                "stage": stage_key,
                "label": label,
                "status": "observed",
                "artifact_count": len(matches),
                "correlated_count": sum(1 for a in matches if a.id in strong_ids),
                "evidence": sample,
                "gap_note": None,
            })
        else:
            stages.append({
                "order": order,
                "stage": stage_key,
                "label": label,
                "status": "missing",
                "artifact_count": 0,
                "correlated_count": 0,
                "evidence": [],
                "gap_note": f"No {label.lower()} artifacts were observed in this case. Missing stage is reported honestly and never invented.",
            })

    return {
        "title": "Reconstructed Incident Sequence",
        "stages_observed": observed_count,
        "stages_total": len(STAGE_SPECS),
        "completeness_ratio": round(observed_count / len(STAGE_SPECS), 2),
        "stages": stages,
        "disclaimer": "Sequence reflects observed and correlated evidence only. Missing stages indicate gaps in collected evidence, not proof that an action did not occur.",
    }
