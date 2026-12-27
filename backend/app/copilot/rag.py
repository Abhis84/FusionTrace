"""Local, case-scoped, evidence-grounded RAG Investigation Copilot."""
from __future__ import annotations

import os
import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..correlation import build_evidence_graph, build_unified_timeline, reconstruct_incident
from ..models import Artifact, Case, CorrelationLink, Evidence, MLPrediction

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "what", "which", "were",
    "was", "are", "there", "have", "has", "about", "into", "your", "show", "list",
    "find", "give", "tell", "case", "this", "before", "after", "found",
}


def _classify_intent(query: str) -> str:
    q = query.lower()
    if any(w in q for w in ("suspicious file", "malicious file", "deleted file", "double extension")):
        return "suspicious_files"
    if IP_RE.search(query) or ("process" in q and any(w in q for w in ("ip", "communicat", "connect", "network"))):
        return "process_ip"
    if any(w in q for w in ("before", "prior to", "precede", "led up to")):
        return "events_before"
    if any(w in q for w in ("support", "citation", "backing", "which artifact")):
        return "supporting_artifacts"
    if any(w in q for w in ("conflict", "ambiguous", "clock skew", "timestamp")):
        return "timestamp_conflicts"
    if any(w in q for w in ("graph", "relationship", "connected", "hub", "edge")):
        return "graph_explanation"
    if any(w in q for w in ("summary", "summarize", "overview", "brief")):
        return "case_summary"
    return "general_retrieval"


def _cite(art: Artifact) -> dict[str, str]:
    return {
        "artifact_id": art.id,
        "evidence_id": art.evidence_id,
        "source_type": art.source_type,
        "artifact_type": art.artifact_type,
        "source_reference": art.source_reference,
        "timestamp": art.normalized_utc_timestamp or "",
    }


def _tokenize(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9._-]+", text.lower()) if len(t) >= 3 and t not in STOPWORDS}


def answer_case_query(db: Session, case: Case, query: str, external_consent: bool = False) -> dict[str, Any]:
    """
    Case-scoped evidence-grounded RAG workflow.
    Caller MUST enforce require_case(db, case_id, user) before invoking this function.
    """
    intent = _classify_intent(query)
    evidence_items = db.scalars(select(Evidence).where(Evidence.case_id == case.id)).all()
    artifacts = db.scalars(select(Artifact).where(Artifact.case_id == case.id).order_by(Artifact.timestamp.asc().nullslast())).all()
    links = db.scalars(select(CorrelationLink).where(CorrelationLink.case_id == case.id).order_by(CorrelationLink.confidence_score.desc())).all()
    preds = db.scalars(select(MLPrediction).where(MLPrediction.case_id == case.id).order_by(MLPrediction.risk_score.desc())).all()

    citations: list[dict[str, str]] = []
    uncertainties: list[str] = []
    lines: list[str] = []

    if not evidence_items:
        return {
            "intent": intent,
            "provider": "local_rag",
            "answer": f"No evidence has been imported into case {case.case_number} ({case.title}) yet. Import evidence and run forensic engines before asking case-specific questions.",
            "citations": [],
            "uncertainties": ["Case contains zero evidence records; no factual findings can be stated."],
            "retrieval_stats": {"evidence": 0, "artifacts": 0, "links": 0, "predictions": 0, "citations": 0},
        }

    art_map = {a.id: a for a in artifacts}

    if intent == "suspicious_files":
        hits = [a for a in artifacts if a.artifact_type in {"suspicious_file", "suspicious_download", "deleted_file"}]
        if hits:
            lines.append(f"Found {len(hits)} suspicious or deleted file artifact(s) in case {case.case_number}:")
            for a in hits[:10]:
                reasons = (a.raw_metadata or {}).get("suspicious_reasons") or (a.raw_metadata or {}).get("reasons") or []
                reason_txt = f" — indicators: {', '.join(reasons)}" if reasons else ""
                lines.append(f"• [{a.artifact_type}] {a.file_path or a.source_reference}{reason_txt} (artifact {a.id[:8]}, evidence {a.evidence_id[:8]}).")
                citations.append(_cite(a))
        else:
            lines.append(f"No suspicious or deleted file artifacts were found in case {case.case_number}.")
            uncertainties.append("If disk or browser evidence has not been analyzed yet, run the Disk or Browser engine first.")

    elif intent == "process_ip":
        ips = IP_RE.findall(query)
        target_ip = ips[0] if ips else None
        net_hits = [
            a for a in artifacts
            if (target_ip and (a.ip_address == target_ip or target_ip in str(a.raw_metadata)))
            or (not target_ip and a.artifact_type in {"memory_network", "suspicious_network", "network_conversation"})
        ]
        # Find processes correlated to any matching network artifact
        hit_ids = {a.id for a in net_hits}
        proc_hits: list[Artifact] = []
        for lnk in links:
            if lnk.source_artifact_id in hit_ids and lnk.target_artifact_id in art_map:
                cand = art_map[lnk.target_artifact_id]
                if cand.source_type == "memory" or cand.process_id is not None:
                    proc_hits.append(cand)
            elif lnk.target_artifact_id in hit_ids and lnk.source_artifact_id in art_map:
                cand = art_map[lnk.source_artifact_id]
                if cand.source_type == "memory" or cand.process_id is not None:
                    proc_hits.append(cand)

        if target_ip:
            if proc_hits:
                lines.append(f"Process artifact(s) linked to IP {target_ip} in case {case.case_number}:")
                for p in proc_hits[:8]:
                    lines.append(f"• PID {p.process_id} ({p.file_path or p.artifact_type}) via correlation link (artifact {p.id[:8]}).")
                    citations.append(_cite(p))
            elif net_hits:
                lines.append(f"Found {len(net_hits)} network record(s) involving IP {target_ip}, but no correlated memory process links exist yet:")
                for n in net_hits[:8]:
                    lines.append(f"• [{n.artifact_type}] {n.source_reference} (artifact {n.id[:8]}).")
                    citations.append(_cite(n))
                uncertainties.append("No memory process was directly linked to this IP. Ensure Volatility 3 memory analysis and Phase 5 correlation have been executed.")
            else:
                lines.append(f"No artifacts referencing IP {target_ip} were found in case {case.case_number}.")
        else:
            if net_hits:
                lines.append(f"Retrieved {len(net_hits)} network/socket artifact(s) (specify an exact IP address to narrow attribution):")
                for n in net_hits[:8]:
                    lines.append(f"• [{n.artifact_type}] {n.ip_address or n.source_reference} (artifact {n.id[:8]}).")
                    citations.append(_cite(n))
            else:
                lines.append("No network communication artifacts were found in this case.")
                uncertainties.append("No memory/network artifacts available to determine process-to-IP communication.")

    elif intent == "events_before":
        tl = build_unified_timeline(artifacts, links, preds)
        events = tl["events"]
        pivots = [i for i, e in enumerate(events) if e["suspicious"]]
        if pivots:
            first_idx = pivots[0]
            pivot = events[first_idx]
            before = events[max(0, first_idx - 8):first_idx]
            if before:
                lines.append(f"Events recorded immediately before suspicious event '{pivot['artifact_type']}' ({pivot['normalized_utc_timestamp'] or 'unknown time'}):")
                for e in before:
                    lines.append(f"• [{e['normalized_utc_timestamp'] or 'no-ts'}] ({e['source_type']}) {e['artifact_type']}: {e['summary']} (artifact {e['artifact_id'][:8]}).")
                    if e["artifact_id"] in art_map:
                        citations.append(_cite(art_map[e["artifact_id"]]))
            else:
                lines.append(f"The earliest observed event is already the suspicious event '{pivot['artifact_type']}' ({pivot['summary']}); no prior timestamped events exist.")
                if pivot["artifact_id"] in art_map:
                    citations.append(_cite(art_map[pivot["artifact_id"]]))
            uncertainties.append("Temporal precedence does NOT establish causality.")
        else:
            lines.append("No suspicious events are currently flagged in this case's timeline.")

    elif intent == "timestamp_conflicts":
        tl = build_unified_timeline(artifacts, links, preds)
        if tl["warnings"]:
            lines.append(f"Detected {len(tl['warnings'])} timestamp warning(s) ({tl['ambiguous_count']} ambiguous, {tl['conflict_count']} conflicting):")
            for w in tl["warnings"][:10]:
                lines.append(f"• [{w['type']}] {w['detail']} (artifact {w['artifact_id'][:8]}).")
                if w["artifact_id"] in art_map:
                    citations.append(_cite(art_map[w["artifact_id"]]))
        else:
            lines.append(f"No ambiguous or conflicting timestamps were detected across {tl['total_events']} timeline event(s).")
        uncertainties.append("Timezone offsets may still differ if source hosts had misconfigured clocks (clock skew).")

    elif intent == "graph_explanation":
        graph = build_evidence_graph(artifacts, links)
        if graph["edge_count"] > 0:
            hubs = ", ".join(f"{h['label']} (deg {h['degree']})" for h in graph["top_hubs"][:3])
            lines.append(
                f"The evidence graph for {case.case_number} contains {graph['node_count']} nodes, "
                f"{graph['edge_count']} edges, and {graph['component_count']} connected component(s). "
                f"Top hubs: {hubs or 'none'}."
            )
            for lnk in links[:6]:
                lines.append(f"• {lnk.relationship_type} [{lnk.strength_category}, conf {lnk.confidence_score:.2f}]: {lnk.explanation}")
                if lnk.source_artifact_id in art_map:
                    citations.append(_cite(art_map[lnk.source_artifact_id]))
            uncertainties.append("Graph edges reflect evidential overlap; verify weak correlations and unverified hypotheses manually.")
        else:
            lines.append("No correlation graph edges exist yet for this case. Run Phase 5 Correlation first.")

    elif intent == "supporting_artifacts":
        high_preds = [p for p in preds if p.prediction_label in {"anomaly", "suspicious"}][:5]
        strong_links = [l for l in links if l.strength_category in {"direct_match", "strong_correlation"}][:5]
        if high_preds or strong_links:
            lines.append(f"Supporting artifacts retrieved for case {case.case_number}:")
            for p in high_preds:
                lines.append(f"• ML finding [{p.risk_category}, score {p.model_score:.3f}]: {p.model_name} {p.model_version} on {p.source_reference}.")
                if p.artifact_id and p.artifact_id in art_map:
                    citations.append(_cite(art_map[p.artifact_id]))
            for l in strong_links:
                lines.append(f"• Correlation [{l.relationship_type}, conf {l.confidence_score:.2f}]: {l.explanation}")
                if l.source_artifact_id in art_map:
                    citations.append(_cite(art_map[l.source_artifact_id]))
        else:
            lines.append("No ML anomalies or strong correlation links exist yet to cite as findings.")
            uncertainties.append("Run Phase 3 forensic engines, Phase 4 AI scoring, and Phase 5 correlation first.")

    elif intent == "case_summary":
        recon = reconstruct_incident(artifacts, links)
        susp = sum(1 for a in artifacts if a.artifact_type.startswith("suspicious_"))
        lines.append(
            f"Case {case.case_number} — {case.title} (status: {case.status}, priority: {case.priority}). "
            f"Evidence records: {len(evidence_items)}. Extracted artifacts: {len(artifacts)} ({susp} suspicious indicators). "
            f"Correlation links: {len(links)}. ML predictions: {len(preds)}. "
            f"Incident sequence stages observed: {recon['stages_observed']}/{recon['stages_total']}."
        )
        missing = [s["label"] for s in recon["stages"] if s["status"] == "missing"]
        if missing:
            uncertainties.append(f"Missing incident stages (not observed in evidence): {', '.join(missing)}.")
        for a in [x for x in artifacts if x.artifact_type.startswith("suspicious_")][:6]:
            citations.append(_cite(a))

    else:
        # General keyword/token retrieval across case artifacts
        q_tokens = _tokenize(query)
        scored: list[tuple[int, Artifact]] = []
        for a in artifacts:
            hay = f"{a.artifact_type} {a.source_type} {a.file_path or ''} {a.ip_address or ''} {a.source_reference} {a.raw_metadata}"
            overlap = len(q_tokens & _tokenize(hay))
            if overlap > 0:
                scored.append((overlap, a))
        scored.sort(key=lambda item: item[0], reverse=True)
        if scored:
            lines.append(f"Retrieved {len(scored)} matching artifact(s) for '{query[:80]}':")
            for _score, a in scored[:8]:
                lines.append(f"• ({a.source_type}) {a.artifact_type}: {a.file_path or a.ip_address or a.source_reference} (artifact {a.id[:8]}).")
                citations.append(_cite(a))
        else:
            lines.append(f"No artifacts in case {case.case_number} matched your query terms. FusionTrace will not invent facts outside retrieved evidence.")
            uncertainties.append("Try asking about suspicious files, a specific IP address, timestamp conflicts, graph structure, or a case summary.")

    # Deduplicate citations by artifact_id
    seen_ids: set[str] = set()
    unique_citations: list[dict[str, str]] = []
    for c in citations:
        if c["artifact_id"] not in seen_ids:
            seen_ids.add(c["artifact_id"])
            unique_citations.append(c)

    external_enabled = os.getenv("FUSIONTRACE_EXTERNAL_LLM_ENABLED", "false").lower() in {"1", "true", "yes"}
    provider = "local_rag"
    if external_consent and external_enabled:
        uncertainties.append("External LLM synthesis is enabled by configuration, but local evidence-grounded summary was returned directly.")

    uncertainties.append("Responses are generated strictly from retrieved records in this case; no external or cross-case data is accessed.")

    return {
        "intent": intent,
        "provider": provider,
        "answer": "\n".join(lines),
        "citations": unique_citations,
        "uncertainties": uncertainties,
        "retrieval_stats": {
            "evidence": len(evidence_items),
            "artifacts": len(artifacts),
            "links": len(links),
            "predictions": len(preds),
            "citations": len(unique_citations),
        },
    }
