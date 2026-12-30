"""Background forensic analysis runner that preserves original evidence and custody."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading

from sqlalchemy.orm import sessionmaker

from ..evidence_service import custody_event, storage_root
from ..models import AnalysisJob, Artifact, AuditLog, Evidence
from .base import EngineResult, ForensicAdapter


def _resolve_analysis_source(evidence: Evidence) -> tuple[Path, str]:
    """Use the controlled working copy when present; otherwise read-only original or authorized localref://."""
    root = storage_root()
    if evidence.working_copy_ref:
        wc = (root / evidence.working_copy_ref).resolve()
        if wc.is_relative_to(root) and wc.is_file():
            return wc, "working_copy"
    ref = evidence.storage_ref or ""
    if ref.startswith("localref://"):
        from ..local_drives import is_path_authorized
        ext_path = Path(ref.removeprefix("localref://")).resolve()
        if not is_path_authorized(None, ext_path, allow_any_user=True):
            raise PermissionError("External drive access grant is inactive. Re-grant access in Evidence Vault.")
        if not ext_path.is_file():
            raise FileNotFoundError("Referenced external drive file is missing or is a directory")
        return ext_path, "external_drive_readonly"
    orig = (root / ref).resolve()
    if not ref or not orig.is_relative_to(root) or not orig.is_file():
        raise FileNotFoundError("Stored evidence file is missing")
    return orig, "original_readonly"


def _store_raw_output(case_id: str, evidence_id: str, job_id: str, payload: dict) -> str:
    root = storage_root()
    out_dir = root / case_id / evidence_id / "analysis" / job_id
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    out_path = out_dir / "raw.json"
    out_path.write_text(json.dumps(payload, default=str, indent=2), encoding="utf-8")
    os.chmod(out_path, 0o440)
    return f"{case_id}/{evidence_id}/analysis/{job_id}/raw.json"


def _execute_job(job_id: str, adapter: ForensicAdapter, factory: sessionmaker, user_id: str) -> None:
    with factory() as db:
        job = db.get(AnalysisJob, job_id)
        if not job:
            return
        evidence = db.get(Evidence, job.evidence_id)
        if not evidence:
            job.status = "failed"
            job.error = "Evidence record no longer exists"
            job.completed_at = datetime.now(timezone.utc)
            db.commit()
            return
        job.status = "running"
        job.started_at = datetime.now(timezone.utc)
        job.progress = 5
        job.stage = "Preparing read-only evidence source"
        evidence.analysis_status = "Analyzing"
        db.commit()

        case_id = evidence.case_id
        evidence_id = evidence.id
        ev_type = evidence.evidence_type
        ev_name = evidence.original_filename
        params = dict(job.parameters or {})

        try:
            source_path, source_mode = _resolve_analysis_source(evidence)
            adapter.validate_input(ev_type, ev_name, source_path)

            def update_progress(pct: int, stage: str) -> None:
                with factory() as pdb:
                    pj = pdb.get(AnalysisJob, job_id)
                    if pj:
                        pj.progress = max(0, min(99, int(pct)))
                        pj.stage = stage[:160]
                        pdb.commit()

            result: EngineResult = adapter.analyze(
                case_id=case_id,
                evidence_id=evidence_id,
                path=source_path,
                evidence_type=ev_type,
                filename=ev_name,
                parameters=params,
                progress=update_progress,
            )
            raw_ref = _store_raw_output(case_id, evidence_id, job_id, {
                "engine": adapter.engine,
                "source_mode": source_mode,
                "summary": result.summary,
                "warnings": result.warnings,
                "plugin_runs": result.plugin_runs,
                "raw_output": result.raw_output,
            })

            db.expire_all()
            job = db.get(AnalysisJob, job_id)
            evidence = db.get(Evidence, evidence_id)
            for rec in result.artifacts:
                db.add(Artifact(
                    id=rec.id,
                    case_id=rec.case_id,
                    evidence_id=rec.evidence_id,
                    job_id=job_id,
                    artifact_type=rec.artifact_type,
                    source_type=rec.source_type,
                    timestamp=rec.timestamp,
                    original_timestamp=rec.original_timestamp,
                    normalized_utc_timestamp=rec.normalized_utc_timestamp,
                    file_path=rec.file_path,
                    hash_value=rec.hash_value,
                    process_id=rec.process_id,
                    ip_address=rec.ip_address,
                    extraction_tool=rec.extraction_tool,
                    extraction_method=rec.extraction_method,
                    source_reference=rec.source_reference,
                    raw_metadata=rec.raw_metadata,
                ))
            job.status = "completed"
            job.progress = 100
            job.stage = "Analysis complete"
            job.summary = {**result.summary, "source_mode": source_mode}
            job.tool_status = result.tool_status
            job.plugin_runs = result.plugin_runs
            job.warnings = result.warnings
            job.raw_output_ref = raw_ref
            job.completed_at = datetime.now(timezone.utc)
            evidence.analysis_status = "Analyzed"
            custody_event(db, evidence, user_id, "analysis.completed", {
                "engine": adapter.engine,
                "job_id": job_id,
                "source_mode": source_mode,
                "artifacts": len(result.artifacts),
            })
            db.add(AuditLog(
                actor_id=user_id,
                case_id=case_id,
                action="analysis.completed",
                object_type="analysis_job",
                object_id=job_id,
                details={"engine": adapter.engine, "evidence_id": evidence_id, "artifacts": len(result.artifacts)},
            ))
            db.commit()
        except Exception as exc:
            db.rollback()
            job = db.get(AnalysisJob, job_id)
            evidence = db.get(Evidence, evidence_id)
            if job:
                job.status = "failed"
                job.progress = 100
                job.stage = "Analysis failed"
                job.error = str(exc)[:4000]
                job.completed_at = datetime.now(timezone.utc)
            if evidence:
                evidence.analysis_status = "Analysis failed"
                custody_event(db, evidence, user_id, "analysis.failed", {
                    "engine": adapter.engine,
                    "job_id": job_id,
                    "error": str(exc)[:500],
                })
            db.add(AuditLog(
                actor_id=user_id,
                case_id=case_id,
                action="analysis.failed",
                object_type="analysis_job",
                object_id=job_id,
                details={"engine": adapter.engine, "error": str(exc)[:500]},
            ))
            db.commit()


def start_analysis_job(job_id: str, adapter: ForensicAdapter, factory: sessionmaker, user_id: str) -> None:
    worker = threading.Thread(
        target=_execute_job,
        args=(job_id, adapter, factory, user_id),
        daemon=True,
    )
    worker.start()
