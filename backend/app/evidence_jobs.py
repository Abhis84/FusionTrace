"""DB-backed durable hashing verification jobs surviving API restarts."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
from pathlib import Path
import threading
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from .database import SessionLocal
from .evidence_service import CHUNK_SIZE, custody_event
from .models import AnalysisJob, AuditLog, BackgroundJob, Case, Evidence, IntegrityCheck


def job_to_dict(job: BackgroundJob) -> dict:
    return {
        "job_id": job.id,
        "evidence_id": job.evidence_id,
        "target": job.target,
        "status": job.status,
        "processed_bytes": job.processed_bytes,
        "total_bytes": job.total_bytes,
        "percent": job.percent,
        "error": job.error,
        "result": job.result,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
    }


def get_job(job_id: str, evidence_id: str, db: Session | None = None) -> dict | None:
    if db is not None:
        job = db.get(BackgroundJob, job_id)
        if not job or job.evidence_id != evidence_id:
            return None
        return job_to_dict(job)
    with SessionLocal() as session:
        job = session.get(BackgroundJob, job_id)
        if not job or job.evidence_id != evidence_id:
            return None
        return job_to_dict(job)


def recover_interrupted_jobs(db: Session) -> dict[str, int]:
    """Mark any queued/running jobs left behind by a prior crashed/restarted process."""
    bg_count = 0
    for job in db.scalars(select(BackgroundJob).where(BackgroundJob.status.in_(("queued", "running")))).all():
        job.status = "interrupted"
        job.error = "Worker process restarted before job completed. Re-run verification safely."
        job.completed_at = datetime.now(timezone.utc)
        bg_count += 1
    an_count = 0
    for job in db.scalars(select(AnalysisJob).where(AnalysisJob.status.in_(("queued", "running")))).all():
        job.status = "interrupted"
        job.stage = "Interrupted by API restart"
        job.error = "Worker process restarted before analysis completed. Re-run analysis safely."
        job.completed_at = datetime.now(timezone.utc)
        an_count += 1
    if bg_count or an_count:
        db.commit()
    return {"background_jobs_interrupted": bg_count, "analysis_jobs_interrupted": an_count}


def _update_job(factory, job_id: str, **updates) -> None:
    with factory() as db:
        job = db.get(BackgroundJob, job_id)
        if not job:
            return
        for key, value in updates.items():
            setattr(job, key, value)
        db.commit()


def _run_verify_job(job_id: str, evidence_id: str, user_id: str, target: str, path_str: str, total_bytes: int, factory) -> None:
    path = Path(path_str)
    _update_job(factory, job_id, status="running", processed_bytes=0, total_bytes=total_bytes, percent=0)
    try:
        sha256, sha512 = hashlib.sha256(), hashlib.sha512()
        processed = 0
        last_reported_pct = -1
        with path.open("rb", buffering=0) as stream:
            while chunk := stream.read(CHUNK_SIZE):
                processed += len(chunk)
                sha256.update(chunk)
                sha512.update(chunk)
                pct = int(min(100, (processed / total_bytes) * 100)) if total_bytes > 0 else 100
                if pct != last_reported_pct:
                    _update_job(factory, job_id, processed_bytes=processed, percent=pct)
                    last_reported_pct = pct
        actual256, actual512 = sha256.hexdigest(), sha512.hexdigest()
        with factory() as db:
            item = db.get(Evidence, evidence_id)
            if not item:
                raise RuntimeError("Evidence record no longer exists")
            case = db.get(Case, item.case_id)
            matched = (
                processed == item.size_bytes
                and hmac.compare_digest(actual256, item.sha256 or "")
                and hmac.compare_digest(actual512, item.sha512 or "")
            )
            db.add(
                IntegrityCheck(
                    evidence_id=item.id,
                    user_id=user_id,
                    target=target,
                    expected_sha256=item.sha256 or "",
                    actual_sha256=actual256,
                    expected_sha512=item.sha512 or "",
                    actual_sha512=actual512,
                    matched=matched,
                )
            )
            if target == "original":
                item.verification_status = "Verified" if matched else "Integrity failure"
            custody_event(
                db,
                item,
                user_id,
                "evidence.verified" if matched else "evidence.integrity_failure",
                {"target": target, "matched": matched, "actual_sha256": actual256, "async_job_id": job_id},
            )
            db.add(
                AuditLog(
                    actor_id=user_id,
                    case_id=case.id if case else None,
                    action="evidence.verified" if matched else "evidence.integrity_failure",
                    object_type="evidence",
                    object_id=item.id,
                    details={"target": target, "matched": matched, "async_job_id": job_id},
                )
            )
            job = db.get(BackgroundJob, job_id)
            result = {
                "target": target,
                "matched": matched,
                "size_bytes": processed,
                "sha256": actual256,
                "sha512": actual512,
                "verification_status": item.verification_status,
            }
            if job:
                job.status = "completed"
                job.processed_bytes = processed
                job.percent = 100
                job.result = result
                job.completed_at = datetime.now(timezone.utc)
            db.commit()
    except Exception as exc:
        _update_job(
            factory,
            job_id,
            status="failed",
            error=str(exc),
            completed_at=datetime.now(timezone.utc),
        )


def start_verify_job(evidence_id: str, case_id: str, user_id: str, target: str, path_str: str, total_bytes: int, session_factory=None) -> dict:
    factory = session_factory or SessionLocal
    job_id = str(uuid4())
    with factory() as db:
        job = BackgroundJob(
            id=job_id,
            job_type="evidence_verify",
            case_id=case_id,
            evidence_id=evidence_id,
            target=target,
            status="queued",
            total_bytes=total_bytes,
            created_by=user_id,
        )
        db.add(job)
        db.commit()
        db.refresh(job)
        snapshot = job_to_dict(job)

    worker = threading.Thread(
        target=_run_verify_job,
        args=(job_id, evidence_id, user_id, target, path_str, total_bytes, factory),
        daemon=True,
    )
    worker.start()
    return snapshot
