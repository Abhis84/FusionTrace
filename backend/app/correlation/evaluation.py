"""Controlled ground-truth benchmark comparing independent, rule-based, and multi-signal correlation."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import time
from typing import Any

from .engine import correlate_artifacts


@dataclass
class _MockArtifact:
    id: str
    evidence_id: str
    source_type: str
    artifact_type: str
    timestamp: datetime | None
    normalized_utc_timestamp: str | None
    file_path: str | None = None
    hash_value: str | None = None
    process_id: int | None = None
    ip_address: str | None = None
    source_reference: str = ""
    raw_metadata: dict = field(default_factory=dict)


def _build_ground_truth_scenario() -> tuple[list[_MockArtifact], set[tuple[str, str]]]:
    """Build deterministic multi-source scenario with known true links and distractors."""
    t0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    def ts(sec: int) -> tuple[datetime, str]:
        d = t0 + timedelta(seconds=sec)
        return d, d.isoformat()

    artifacts = [
        # True chain 1: Browser download -> Disk file (same hash + filename) -> Memory process (same filename)
        _MockArtifact("a1", "ev-b", "browser", "browser_download", *ts(0), file_path="/tmp/update_drop.exe", hash_value="aaa111", raw_metadata={"source_url": "http://c2.evil.example/update_drop.exe"}, source_reference="ev-b:downloads:1"),
        _MockArtifact("a2", "ev-d", "disk", "suspicious_file", *ts(12), file_path="/tmp/update_drop.exe", hash_value="aaa111", source_reference="ev-d:inode:42"),
        _MockArtifact("a3", "ev-m", "memory", "suspicious_process", *ts(25), file_path="update_drop.exe", process_id=4120, source_reference="ev-m:pid:4120"),
        # True chain 2: Memory cmdline + network socket (same PID) + Network packet (same IP+port + domain)
        _MockArtifact("a4", "ev-m", "memory", "memory_network", *ts(30), process_id=4120, ip_address="198.51.100.77", raw_metadata={"dst_port": 4444}, source_reference="ev-m:netscan:4120"),
        _MockArtifact("a5", "ev-n", "network", "suspicious_network", *ts(32), ip_address="198.51.100.77", raw_metadata={"dst_ip": "198.51.100.77", "dst_port": 4444}, source_reference="ev-n:frame:88"),
        _MockArtifact("a6", "ev-n", "network", "dns_query", *ts(28), raw_metadata={"query": "c2.evil.example"}, source_reference="ev-n:frame:80"),
        # Distractors (unrelated artifacts, one with coincidental timestamp!)
        _MockArtifact("d1", "ev-d", "disk", "file_entry", *ts(14), file_path="/usr/share/doc/manual.pdf", hash_value="bbb222", source_reference="ev-d:inode:99"),
        _MockArtifact("d2", "ev-n", "network", "http_request", *ts(450), ip_address="93.184.216.34", raw_metadata={"host": "benign.org", "dst_port": 80}, source_reference="ev-n:frame:200"),
    ]
    # Ground-truth meaningful relationships (unordered pairs)
    truth = {
        tuple(sorted(p)) for p in [
            ("a1", "a2"),  # browser download == disk file (hash + path)
            ("a1", "a3"),  # browser download -> executed process (filename)
            ("a2", "a3"),  # disk file -> executed process (filename)
            ("a3", "a4"),  # process -> its socket (PID)
            ("a4", "a5"),  # memory socket == pcap flow (IP + port)
            ("a1", "a6"),  # browser URL domain == DNS query domain
        ]
    }
    return artifacts, truth


def run_correlation_benchmark() -> dict[str, Any]:
    """Execute live comparison across independent, rule-based, and multi-signal engines."""
    artifacts, truth = _build_ground_truth_scenario()
    methods = []
    for mode, label in [
        ("independent", "Independent artifact analysis"),
        ("rule_based", "Rule-based single-signal (hash + exact IP)"),
        ("multi_signal", "Enhanced multi-signal correlation (FusionTrace)"),
    ]:
        start = time.perf_counter()
        raw_links = correlate_artifacts(artifacts, mode=mode)
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        # Strong/direct predictions only for precision/recall evaluation (excludes unverified hypotheses)
        predicted = {
            tuple(sorted((lnk["source_artifact_id"], lnk["target_artifact_id"])))
            for lnk in raw_links
            if lnk["strength_category"] in {"direct_match", "strong_correlation"}
        }
        tp = len(predicted & truth)
        fp = len(predicted - truth)
        fn = len(truth - predicted)
        total_possible = (len(artifacts) * (len(artifacts) - 1)) // 2
        tn = max(total_possible - tp - fp - fn, 0)
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        frr = fp / (fp + tn) if (fp + tn) else 0.0

        # Check timeline ordering accuracy across timestamped ground-truth artifacts
        ordered = sorted([a for a in artifacts if a.timestamp], key=lambda a: a.timestamp)
        expected_chain = ["a1", "a2", "a3", "a6", "a4", "a5"]
        got_chain = [a.id for a in ordered if a.id in expected_chain]
        ordering_ok = got_chain == expected_chain

        methods.append({
            "mode": mode,
            "label": label,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "false_relationship_rate": round(frr, 4),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "total_links_emitted": len(raw_links),
            "timeline_ordering_accurate": ordering_ok,
            "processing_time_ms": elapsed_ms,
        })

    return {
        "scenario": "controlled_multi_source_incident_v1",
        "artifact_count": len(artifacts),
        "ground_truth_pairs": len(truth),
        "note": "Metrics are computed live on a controlled synthetic benchmark (8 artifacts, 6 ground-truth links, 2 distractors including a coincidental timestamp). Do not generalize directly to unseen field cases.",
        "results": methods,
    }
