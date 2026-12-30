from collections import defaultdict, deque
from contextlib import asynccontextmanager
import csv
import io
import json
import hashlib
import hmac
import os
import logging
import shutil
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload, sessionmaker

from .config import get_settings
from .database import SessionLocal, get_db
from .models import AnalysisJob, Artifact, AuditLog, AuthSession, BackgroundJob, Case, CaseMember, CaseNote, CopilotExchange, CorrelationLink, CustodyAnchor, CustodyEvent, Evidence, ForensicReport, IncidentReconstruction, IntegrityCheck, MLModel, MLPrediction, Role, User
from .schemas import (
    AnalysisRequestInput, AssignUserInput, CaseCreate, CaseListItem, CaseNoteInput, CaseOutput, CaseUpdate,
    CopilotQueryInput, DashboardOutput, EvidenceTransferInput, LoginInput, MLPredictCustomInput, MLTrainInput, PasswordChangeInput, ProfileUpdateInput, RegisterInput, ReportCreateInput, TokenOutput, UserOutput,
)
from .security import create_download_ticket, create_token, hash_password, read_download_ticket, read_token, verify_password
from .evidence_jobs import get_job, recover_interrupted_jobs, start_verify_job
from .evidence_service import CHUNK_SIZE, custody_event, hash_file, safe_filename, storage_root, validate_extension, validate_header, verify_custody
from .local_drives import browse_directory, discover_external_drives, grant_access, hash_in_place, is_path_authorized, list_grants, mount_external_partition, revoke_access, scan_mounted_drive_forensics, unmount_external_partition
from .forensics import get_engine, list_engine_statuses
from .forensics.base import has_binary
from .forensics.runner import start_analysis_job
from .ml import (
    DatasetPreprocessor, FEATURE_NAMES, IsolationForestModel, RandomForestModel,
    compute_risk, evaluate_binary, extract_artifact_features, generate_synthetic_forensics,
    get_ml_status, load_model_instance, save_model_instance,
)
from .ml.dataset import deduplicate_rows, stratified_split
from .ml.external_eval import cross_validate_rf, parse_labeled_csv
from .ml.models_core import build_explanation
from .correlation import (
    build_evidence_graph, build_unified_timeline, correlate_artifacts,
    find_shortest_path, reconstruct_incident, run_correlation_benchmark,
)
from .copilot import answer_case_query
from .reports import generate_forensic_report

settings = get_settings()
logger = logging.getLogger("fusiontrace.api")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {"timestamp": datetime.now(timezone.utc).isoformat(), "level": record.levelname, "logger": record.name, "message": record.getMessage()}
        for key in ("request_id", "method", "status", "duration_ms"):
            if hasattr(record, key):
                payload[key] = getattr(record, key)
        return json.dumps(payload)


handler = logging.StreamHandler()
handler.setFormatter(JsonFormatter())
logger.handlers = [handler]
logger.setLevel(settings.log_level)
logger.propagate = False

@asynccontextmanager
async def lifespan(_: FastAPI):
    try:
        with SessionLocal() as db:
            stats = recover_interrupted_jobs(db)
            if any(stats.values()):
                logger.info("recovered_interrupted_jobs", extra={"status": json.dumps(stats)})
    except Exception:
        pass
    yield


app = FastAPI(
    title="FusionTrace API", version="1.0.0",
    description="Case-scoped evidence management, integrity verification, forensic adapters, ML triage, correlation, timeline, copilot, and reporting. Adapter availability depends on installed host tools.",
    docs_url="/docs", redoc_url="/redoc", openapi_url="/openapi.json",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    expose_headers=["X-Request-ID", "X-Skipped-Count", "X-Skipped-Files"],
)
bearer = HTTPBearer(auto_error=False)
CASE_STATUSES = {"New", "In Progress", "Under Analysis", "Review Required", "Completed", "Archived"}
PRIORITIES = {"Low", "Medium", "High", "Critical"}

_rate_lock = threading.Lock()
_rate_buckets: dict[tuple[str, str], deque[float]] = defaultdict(deque)
_RATE_LIMITS = {
    "/api/v1/auth/login": (25, 60.0),
    "/api/v1/auth/register": (20, 60.0),
}


def reset_rate_limits() -> None:
    with _rate_lock:
        _rate_buckets.clear()


def _check_rate_limit(client_ip: str, path: str) -> int | None:
    rule = _RATE_LIMITS.get(path)
    if not rule:
        return None
    limit, window = rule
    now = time.monotonic()
    key = (client_ip, path)
    with _rate_lock:
        bucket = _rate_buckets[key]
        while bucket and now - bucket[0] >= window:
            bucket.popleft()
        if len(bucket) >= limit:
            retry_after = max(1, int(window - (now - bucket[0])) + 1)
            return retry_after
        bucket.append(now)
    return None


def _apply_security_headers(response: Response, request: Request) -> None:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("X-XSS-Protection", "0")
    if request.url.scheme == "https" or get_settings().environment == "production":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")


@app.middleware("http")
async def request_context(request: Request, call_next):
    request_id = request.headers.get("X-Request-ID", str(uuid4()))[:80]
    if request.method == "POST" and request.url.path in _RATE_LIMITS:
        client_ip = request.client.host if request.client else "unknown"
        retry_after = _check_rate_limit(client_ip, request.url.path)
        if retry_after is not None:
            resp = JSONResponse(
                status_code=429,
                headers={"Retry-After": str(retry_after), "X-Request-ID": request_id},
                content={"detail": f"Too many attempts. Please wait {retry_after} seconds and try again.", "request_id": request_id},
            )
            _apply_security_headers(resp, request)
            return resp
    if request.method == "POST" and request.url.path.endswith("/evidence"):
        cl = request.headers.get("content-length")
        if cl and cl.isdigit():
            max_body = get_settings().max_upload_bytes + (25 * 1024 * 1024)
            if int(cl) > max_body:
                resp = JSONResponse(status_code=413, content={"detail": "Upload request body exceeds the configured limit", "request_id": request_id})
                _apply_security_headers(resp, request)
                return resp
    start = time.monotonic()
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    _apply_security_headers(response, request)
    logger.info("request_complete", extra={"request_id": request_id, "method": request.method, "status": response.status_code, "duration_ms": round((time.monotonic() - start) * 1000, 2)})
    return response


@app.exception_handler(HTTPException)
async def handle_http_error(request: Request, exc: HTTPException):
    request_id = request.headers.get("X-Request-ID", "")
    return JSONResponse(status_code=exc.status_code, headers=exc.headers, content={"detail": exc.detail, "request_id": request_id or None})


@app.exception_handler(Exception)
async def handle_unexpected_error(request: Request, exc: Exception):
    request_id = request.headers.get("X-Request-ID", "")
    logger.exception("unhandled_api_error", extra={"request_id": request_id, "method": request.method})
    return JSONResponse(status_code=500, content={"detail": "Internal server error", "request_id": request_id or None})


def add_audit(db: Session, action: str, actor: User | None = None, case: Case | None = None, object_type: str = "", object_id: str | None = None, details: dict | None = None) -> None:
    db.add(AuditLog(actor_id=actor.id if actor else None, case_id=case.id if case else None, action=action, object_type=object_type, object_id=object_id, details=details or {}))


async def get_current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db)) -> User:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Authentication required")
    try:
        claims = read_token(credentials.credentials)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired access token") from exc
    user = db.get(User, claims.get("sub"))
    session = db.get(AuthSession, claims.get("jti"))
    if not user or not user.is_active or not session or session.revoked_at:
        raise HTTPException(status_code=401, detail="Session is no longer active")
    expires = session.expires_at.replace(tzinfo=timezone.utc) if session.expires_at.tzinfo is None else session.expires_at
    if expires <= datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Session has expired")
    return user


async def administrator(user: User = Depends(get_current_user)) -> User:
    if user.role != "administrator":
        raise HTTPException(status_code=403, detail="Administrator permission required")
    return user


def case_query_for(user: User):
    query = select(Case)
    if user.role != "administrator":
        query = query.where(or_(Case.created_by == user.id, Case.members.any(CaseMember.user_id == user.id)))
    return query


def require_case(db: Session, case_id: str, user: User) -> Case:
    case = db.scalar(case_query_for(user).where(Case.id == case_id).options(joinedload(Case.creator)))
    if not case:
        # Avoid disclosing a case that exists but belongs to another user.
        raise HTTPException(status_code=404, detail="Case not found")
    return case


def validate_case_values(values: dict) -> None:
    if "status" in values and values["status"] not in CASE_STATUSES:
        raise HTTPException(status_code=422, detail="Unsupported case status")
    if "priority" in values and values["priority"] not in PRIORITIES:
        raise HTTPException(status_code=422, detail="Unsupported priority")


def case_output(db: Session, case: Case) -> dict:
    members = db.scalars(select(CaseMember).where(CaseMember.case_id == case.id).options(joinedload(CaseMember.user))).all()
    notes = db.scalars(select(CaseNote).where(CaseNote.case_id == case.id).options(joinedload(CaseNote.author)).order_by(CaseNote.created_at.desc())).all()
    return {
        "id": case.id, "case_number": case.case_number, "title": case.title, "description": case.description,
        "status": case.status, "priority": case.priority, "incident_date": case.incident_date,
        "created_at": case.created_at, "updated_at": case.updated_at, "created_by": case.created_by,
        "creator_name": case.creator.full_name,
        "members": [{"user_id": m.user_id, "full_name": m.user.full_name, "email": m.user.email, "member_role": m.member_role, "assigned_at": m.assigned_at} for m in members],
        "notes": [{"id": n.id, "author_id": n.author_id, "author_name": n.author.full_name, "body": n.body, "created_at": n.created_at} for n in notes],
    }


@app.get("/api/v1/health")
async def health() -> dict:
    return {"status": "ok", "service": "fusiontrace-api", "api_version": "v1"}


@app.get("/api/v1/capabilities")
async def capabilities() -> dict:
    engine_statuses = list_engine_statuses()
    integrated = [e["engine"] for e in engine_statuses if e["available"]]
    unavailable_engines = [f"{e['engine']}_forensics" for e in engine_statuses if not e["available"]]
    return {
        "implemented": ["authentication", "case_management", "dashboard_metrics", "audit_logs", "evidence_import", "evidence_integrity", "ai_ml", "correlation", "timeline", "evidence_graph", "copilot", "reports", *[f"{name}_forensics" for name in integrated]],
        "available_tools": {name: bool(has_binary(name)) for name in ("tshark", "fls", "mmls", "fsstat", "vol", "zeek", "aleapp", "ileapp")},
        "integrated_forensics": integrated,
        "not_implemented": [*unavailable_engines],
    }


@app.post("/api/v1/auth/register", response_model=TokenOutput, status_code=201)
async def register(payload: RegisterInput, db: Session = Depends(get_db)) -> TokenOutput:
    if not settings.allow_registration:
        raise HTTPException(status_code=403, detail="User registration is disabled")
    email = str(payload.email).strip().lower()
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(status_code=409, detail="An account with this email already exists")
    user = User(email=email, full_name=payload.full_name.strip(), password_hash=hash_password(payload.password), role="investigator")
    role = db.scalar(select(Role).where(Role.name == "investigator"))
    if role:
        user.roles.append(role)
    db.add(user)
    try:
        db.flush()
        add_audit(db, "auth.register", user, object_type="user", object_id=user.id)
        token, session_id, expires = create_token(user.id, user.role)
        db.add(AuthSession(id=session_id, user_id=user.id, expires_at=datetime.fromtimestamp(expires, timezone.utc)))
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(user)
    return TokenOutput(access_token=token, user=user)


@app.post("/api/v1/auth/login", response_model=TokenOutput)
async def login(payload: LoginInput, db: Session = Depends(get_db)) -> TokenOutput:
    email = str(payload.email).strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    if not user or not user.is_active or not verify_password(payload.password, user.password_hash):
        add_audit(db, "auth.login_failed", object_type="user", details={"email": email})
        db.commit()
        raise HTTPException(status_code=401, detail="Email or password is incorrect")
    token, session_id, expires = create_token(user.id, user.role)
    db.add(AuthSession(id=session_id, user_id=user.id, expires_at=datetime.fromtimestamp(expires, timezone.utc)))
    add_audit(db, "auth.login", user, object_type="session", object_id=session_id)
    db.commit()
    return TokenOutput(access_token=token, user=user)


@app.post("/api/v1/auth/logout", status_code=204)
async def logout(credentials: HTTPAuthorizationCredentials | None = Depends(bearer), user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> None:
    claims = read_token(credentials.credentials)  # authenticated dependency already validated this token
    session = db.get(AuthSession, claims["jti"])
    if session and not session.revoked_at:
        session.revoked_at = datetime.now(timezone.utc)
        add_audit(db, "auth.logout", user, object_type="session", object_id=session.id)
        db.commit()


@app.get("/api/v1/auth/me", response_model=UserOutput)
async def me(user: User = Depends(get_current_user)) -> User:
    return user


@app.patch("/api/v1/auth/profile", response_model=UserOutput)
async def update_profile(payload: ProfileUpdateInput, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> User:
    cleaned = payload.full_name.strip()
    if not cleaned:
        raise HTTPException(422, "Full name cannot be blank")
    user.full_name = cleaned
    add_audit(db, "auth.profile_updated", user, object_type="user", object_id=user.id)
    db.commit()
    db.refresh(user)
    return user


@app.post("/api/v1/auth/change-password")
async def change_password(
    payload: PasswordChangeInput,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    if not verify_password(payload.current_password, user.password_hash):
        add_audit(db, "auth.password_change_failed", user, object_type="user", object_id=user.id)
        db.commit()
        raise HTTPException(400, "Current password is incorrect")
    if payload.new_password == payload.current_password:
        raise HTTPException(422, "New password must be different from the current password")
    user.password_hash = hash_password(payload.new_password)
    current_jti = read_token(credentials.credentials)["jti"] if credentials else None
    revoked_sessions = 0
    for sess in db.scalars(select(AuthSession).where(AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None))).all():
        if sess.id != current_jti:
            sess.revoked_at = datetime.now(timezone.utc)
            revoked_sessions += 1
    add_audit(db, "auth.password_changed", user, object_type="user", object_id=user.id, details={"other_sessions_revoked": revoked_sessions})
    db.commit()
    return {"changed": True, "other_sessions_revoked": revoked_sessions}


@app.get("/api/v1/search")
async def global_search(
    q: str = Query(default="", max_length=120),
    limit: int = Query(default=6, ge=1, le=20),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    term = q.strip()
    if len(term) < 2:
        return {"query": term, "cases": [], "evidence": [], "artifacts": []}
    pattern = f"%{term}%"
    visible_case_ids = select(case_query_for(user).subquery().c.id)

    case_rows = db.scalars(
        case_query_for(user)
        .where(or_(Case.case_number.ilike(pattern), Case.title.ilike(pattern), Case.description.ilike(pattern)))
        .order_by(Case.updated_at.desc())
        .limit(limit)
    ).all()
    ev_rows = db.scalars(
        select(Evidence)
        .where(
            Evidence.case_id.in_(visible_case_ids),
            or_(Evidence.original_filename.ilike(pattern), Evidence.evidence_type.ilike(pattern), Evidence.sha256.ilike(pattern), Evidence.source_info.ilike(pattern)),
        )
        .order_by(Evidence.created_at.desc())
        .limit(limit)
    ).all()
    art_rows = db.scalars(
        select(Artifact)
        .where(
            Artifact.case_id.in_(visible_case_ids),
            or_(Artifact.file_path.ilike(pattern), Artifact.ip_address.ilike(pattern), Artifact.artifact_type.ilike(pattern), Artifact.hash_value.ilike(pattern), Artifact.source_reference.ilike(pattern)),
        )
        .order_by(Artifact.created_at.desc())
        .limit(limit)
    ).all()
    return {
        "query": term,
        "cases": [{"id": c.id, "case_number": c.case_number, "title": c.title, "status": c.status, "priority": c.priority} for c in case_rows],
        "evidence": [{"id": e.id, "case_id": e.case_id, "filename": e.original_filename, "evidence_type": e.evidence_type, "verification_status": e.verification_status} for e in ev_rows],
        "artifacts": [{"id": a.id, "case_id": a.case_id, "evidence_id": a.evidence_id, "artifact_type": a.artifact_type, "source_type": a.source_type, "label": a.file_path or a.ip_address or a.source_reference} for a in art_rows],
    }


@app.get("/api/v1/activity")
async def user_activity(
    limit: int = Query(default=20, ge=1, le=50),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[dict]:
    query = select(AuditLog).options(joinedload(AuditLog.actor))
    if user.role != "administrator":
        visible_case_ids = select(case_query_for(user).subquery().c.id)
        query = query.where(or_(AuditLog.actor_id == user.id, AuditLog.case_id.in_(visible_case_ids)))
    rows = db.scalars(query.order_by(AuditLog.created_at.desc()).limit(limit)).all()
    return [
        {
            "id": r.id,
            "action": r.action,
            "actor_name": r.actor.full_name if r.actor else "System",
            "case_id": r.case_id,
            "object_type": r.object_type,
            "object_id": r.object_id,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@app.get("/api/v1/users", response_model=list[UserOutput])
async def list_users(db: Session = Depends(get_db), _: User = Depends(administrator)) -> list[User]:
    return list(db.scalars(select(User).where(User.is_active.is_(True)).order_by(User.full_name)).all())


@app.get("/api/v1/dashboard", response_model=DashboardOutput)
async def dashboard(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> DashboardOutput:
    cases = case_query_for(user).subquery()
    total = db.scalar(select(func.count()).select_from(cases)) or 0
    active = db.scalar(select(func.count()).select_from(cases).where(cases.c.status.not_in(["Completed", "Archived"]))) or 0
    evidence_count = db.scalar(select(func.count()).select_from(Evidence).join(Case, Evidence.case_id == Case.id).where(Case.id.in_(select(cases.c.id)))) or 0
    verified_count = db.scalar(select(func.count()).select_from(Evidence).join(Case, Evidence.case_id == Case.id).where(Case.id.in_(select(cases.c.id)), Evidence.verification_status == "Verified")) or 0
    artifact_count = db.scalar(select(func.count()).select_from(Artifact).where(Artifact.case_id.in_(select(cases.c.id)))) or 0
    suspicious_count = db.scalar(select(func.count()).select_from(Artifact).where(Artifact.case_id.in_(select(cases.c.id)), Artifact.artifact_type.like("suspicious_%"))) or 0
    correlated_count = db.scalar(select(func.count()).select_from(CorrelationLink).where(CorrelationLink.case_id.in_(select(cases.c.id)))) or 0
    reports_count = db.scalar(select(func.count()).select_from(ForensicReport).where(ForensicReport.case_id.in_(select(cases.c.id)))) or 0
    status_rows = db.execute(select(cases.c.status, func.count()).group_by(cases.c.status)).all()
    return DashboardOutput(
        total_investigations=total, active_cases=active, evidence_files=evidence_count, verified_evidence=verified_count,
        extracted_artifacts=artifact_count, suspicious_findings=suspicious_count, correlated_artifacts=correlated_count, reports_generated=reports_count,
        cases_by_status={row[0]: row[1] for row in status_rows},
    )


@app.get("/api/v1/cases", response_model=list[CaseListItem])
async def list_cases(
    q: str | None = None, status_filter: str | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db), user: User = Depends(get_current_user),
) -> list[dict]:
    query = case_query_for(user).options(joinedload(Case.creator)).order_by(Case.updated_at.desc())
    if q:
        pattern = f"%{q.strip()}%"
        query = query.where(or_(Case.case_number.ilike(pattern), Case.title.ilike(pattern), Case.description.ilike(pattern)))
    if status_filter:
        query = query.where(Case.status == status_filter)
    result = db.scalars(query).unique().all()
    case_ids = [c.id for c in result]
    member_counts: dict[str, int] = {}
    if case_ids:
        rows = db.execute(select(CaseMember.case_id, func.count()).where(CaseMember.case_id.in_(case_ids)).group_by(CaseMember.case_id)).all()
        member_counts = {row[0]: row[1] for row in rows}
    return [{
        "id": c.id, "case_number": c.case_number, "title": c.title, "description": c.description,
        "status": c.status, "priority": c.priority, "incident_date": c.incident_date,
        "created_at": c.created_at, "updated_at": c.updated_at, "created_by": c.created_by,
        "creator_name": c.creator.full_name,
        "member_count": member_counts.get(c.id, 0),
    } for c in result]


@app.post("/api/v1/cases", response_model=CaseOutput, status_code=201)
async def create_case(payload: CaseCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    values = payload.model_dump()
    validate_case_values(values)
    case = Case(case_number=f"FT-{datetime.now(timezone.utc):%Y%m%d}-{uuid4().hex[:6].upper()}", created_by=user.id, **values)
    db.add(case)
    db.flush()
    db.add(CaseMember(case_id=case.id, user_id=user.id, member_role="lead", assigned_by=user.id))
    add_audit(db, "case.created", user, case, "case", case.id)
    db.commit()
    case = db.scalar(select(Case).where(Case.id == case.id).options(joinedload(Case.creator)))
    return case_output(db, case)


@app.get("/api/v1/cases/{case_id}", response_model=CaseOutput)
async def get_case(case_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    return case_output(db, require_case(db, case_id, user))


@app.patch("/api/v1/cases/{case_id}", response_model=CaseOutput)
async def update_case(case_id: str, payload: CaseUpdate, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    case = require_case(db, case_id, user)
    if user.role != "administrator" and case.created_by != user.id:
        raise HTTPException(status_code=403, detail="Only a case lead or administrator can edit case details")
    values = payload.model_dump(exclude_unset=True)
    if not values:
        raise HTTPException(status_code=422, detail="At least one field is required")
    validate_case_values(values)
    for name, value in values.items():
        setattr(case, name, value)
    case.updated_at = datetime.now(timezone.utc)
    add_audit(db, "case.updated", user, case, "case", case.id, {"fields": list(values)})
    db.commit()
    return case_output(db, require_case(db, case_id, user))


@app.delete("/api/v1/cases/{case_id}", response_model=CaseOutput)
async def archive_case(case_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    case = require_case(db, case_id, user)
    if user.role != "administrator" and case.created_by != user.id:
        raise HTTPException(status_code=403, detail="Only a case lead or administrator can archive a case")
    case.status = "Archived"
    case.updated_at = datetime.now(timezone.utc)
    add_audit(db, "case.archived", user, case, "case", case.id)
    db.commit()
    return case_output(db, require_case(db, case_id, user))


@app.post("/api/v1/cases/{case_id}/members", status_code=201)
async def assign_case_member(case_id: str, payload: AssignUserInput, db: Session = Depends(get_db), user: User = Depends(administrator)) -> dict:
    case = require_case(db, case_id, user)
    target = db.get(User, payload.user_id)
    if not target or not target.is_active:
        raise HTTPException(status_code=404, detail="Active user not found")
    existing = db.scalar(select(CaseMember).where(CaseMember.case_id == case.id, CaseMember.user_id == target.id))
    if existing:
        raise HTTPException(status_code=409, detail="User is already assigned to this case")
    member = CaseMember(case_id=case.id, user_id=target.id, member_role=payload.member_role, assigned_by=user.id)
    db.add(member)
    add_audit(db, "case.member_assigned", user, case, "user", target.id, {"member_role": payload.member_role})
    db.commit()
    db.refresh(member)
    return {"user_id": target.id, "full_name": target.full_name, "email": target.email, "member_role": member.member_role, "assigned_at": member.assigned_at}


@app.post("/api/v1/cases/{case_id}/notes", response_model=dict, status_code=201)
async def add_case_note(case_id: str, payload: CaseNoteInput, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    case = require_case(db, case_id, user)
    note = CaseNote(case_id=case.id, author_id=user.id, body=payload.body.strip())
    db.add(note)
    add_audit(db, "case.note_added", user, case, "note", note.id)
    db.commit()
    db.refresh(note)
    return {"id": note.id, "author_id": user.id, "author_name": user.full_name, "body": note.body, "created_at": note.created_at}


@app.get("/api/v1/audit-logs")
async def list_audit_logs(limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db), user: User = Depends(administrator)) -> list[dict]:
    rows = db.scalars(select(AuditLog).options(joinedload(AuditLog.actor)).order_by(AuditLog.created_at.desc()).limit(limit)).all()
    return [{"id": r.id, "actor_id": r.actor_id, "actor_name": r.actor.full_name if r.actor else "System", "case_id": r.case_id, "action": r.action, "object_type": r.object_type, "object_id": r.object_id, "details": r.details, "created_at": r.created_at} for r in rows]



async def stream_file(path: Path, filename: str, media_type: str, headers: dict[str, str] | None = None) -> StreamingResponse:
    """Send local artifacts in bounded chunks without buffering their full contents."""
    async def chunks():
        with path.open("rb", buffering=0) as stream:
            while chunk := stream.read(1024 * 1024):
                yield chunk
    safe_name = filename.replace("\r", "").replace("\n", "").replace('"', "'")
    response_headers = {
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(safe_name)}",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Content-Length": str(path.stat().st_size),
        **(headers or {}),
    }
    return StreamingResponse(chunks(), media_type=media_type, headers=response_headers)

# Evidence Vault: files are streamed into an opaque private object store and never executed.
def evidence_path(ref: str | None):
    if not ref:
        raise HTTPException(status_code=404, detail="Evidence object is unavailable")
    if ref.startswith("localref://"):
        raw = ref.removeprefix("localref://")
        path = Path(raw).resolve()
        if not is_path_authorized(None, path, allow_any_user=True):
            raise HTTPException(status_code=403, detail="External drive access grant is inactive. Re-grant access in Evidence Vault.")
        return path
    root = storage_root()
    path = (root / ref).resolve()
    if not path.is_relative_to(root):
        raise HTTPException(status_code=400, detail="Invalid evidence storage reference")
    return path


def evidence_output(item: Evidence) -> dict:
    return {"id": item.id, "case_id": item.case_id, "filename": item.original_filename, "evidence_type": item.evidence_type,
        "size_bytes": item.size_bytes, "sha256": item.sha256, "sha512": item.sha512, "acquired_at": item.acquired_at,
        "imported_at": item.created_at, "source_info": item.source_info, "investigator_id": item.uploaded_by,
        "verification_status": item.verification_status, "analysis_status": item.analysis_status}


@app.post("/api/v1/cases/{case_id}/evidence", status_code=201)
async def import_evidence(
    case_id: str,
    response: Response,
    files: list[UploadFile] = File(...),
    source_info: str = Form(default=""),
    acquired_at: str | None = Form(default=None),
    relative_paths: list[str] = Form(default=[]),
    skip_unsupported: bool = Form(default=False),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[dict]:
    case = require_case(db, case_id, user)
    if not files:
        raise HTTPException(422, "At least one file is required")
    settings_now = get_settings()
    root = storage_root()
    created: list[Evidence] = []
    created_dirs: list = []
    skipped_files: list[str] = []
    try:
        for index, upload in enumerate(files):
            try:
                filename = safe_filename(upload.filename or "")
                validate_extension(filename)
            except HTTPException as exc:
                if skip_unsupported and exc.status_code in {415, 422}:
                    skipped_files.append(upload.filename or "(unnamed)")
                    upload.file.close()
                    continue
                raise
            evidence_id = str(uuid4())
            directory = root / case.id / evidence_id
            directory.mkdir(mode=0o700, parents=True, exist_ok=False)
            created_dirs.append(directory)
            temp_path = directory / ".upload-part"
            sha256, sha512, size, head = hashlib.sha256(), hashlib.sha512(), 0, bytearray()
            try:
                with temp_path.open("xb", buffering=0) as output:
                    while chunk := upload.file.read(CHUNK_SIZE):
                        size += len(chunk)
                        if size > settings_now.max_upload_bytes:
                            raise HTTPException(413, f"{filename} exceeds the configured upload limit")
                        if len(head) < 65536:
                            head.extend(chunk[:65536 - len(head)])
                        sha256.update(chunk); sha512.update(chunk); output.write(chunk)
                try:
                    evidence_type = validate_header(filename, bytes(head))
                except HTTPException as exc:
                    if skip_unsupported and exc.status_code == 415:
                        skipped_files.append(filename)
                        temp_path.unlink(missing_ok=True)
                        shutil.rmtree(directory, ignore_errors=True)
                        created_dirs.remove(directory)
                        continue
                    raise
                final_path = directory / "original"
                os.replace(temp_path, final_path)
                os.chmod(final_path, 0o440)
                ref = f"{case.id}/{evidence_id}/original"
                acquired = None
                if acquired_at:
                    try:
                        acquired = datetime.fromisoformat(acquired_at.replace("Z", "+00:00"))
                    except ValueError as exc:
                        raise HTTPException(422, "Acquisition date must be an ISO 8601 timestamp") from exc
                rel = relative_paths[index] if index < len(relative_paths) else ""
                # Relative folder names are source metadata only, never storage paths.
                source = " · ".join(part for part in (source_info.strip(), rel[:1000]) if part)
                item = Evidence(id=evidence_id, case_id=case.id, original_filename=filename, evidence_type=evidence_type,
                    size_bytes=size, sha256=sha256.hexdigest(), sha512=sha512.hexdigest(), storage_ref=ref,
                    verification_status="Verified", analysis_status="Not analyzed", source_info=source,
                    uploaded_by=user.id, acquired_at=acquired)
                db.add(item); db.flush()
                custody_event(db, item, user.id, "evidence.received", {"filename": filename, "size_bytes": size})
                custody_event(db, item, user.id, "evidence.imported", {"sha256": item.sha256, "sha512": item.sha512})
                add_audit(db, "evidence.imported", user, case, "evidence", item.id, {"size_bytes": size, "sha256": item.sha256})
                created.append(item)
            except Exception:
                temp_path.unlink(missing_ok=True)
                raise
            finally:
                upload.file.close()
        db.commit()
        if skipped_files:
            response.headers["X-Skipped-Count"] = str(len(skipped_files))
            response.headers["X-Skipped-Files"] = quote(", ".join(skipped_files[:20]))
        return [evidence_output(item) for item in created]
    except Exception:
        db.rollback()
        for directory in created_dirs:
            shutil.rmtree(directory, ignore_errors=True)
        raise


@app.get("/api/v1/evidence")
async def list_evidence(case_id: str | None = None, q: str = "", evidence_type: str | None = None, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    query = select(Evidence).join(Case, Evidence.case_id == Case.id)
    if user.role != "administrator":
        query = query.where(or_(Case.created_by == user.id, Case.members.any(CaseMember.user_id == user.id)))
    if case_id:
        query = query.where(Evidence.case_id == case_id)
    if q.strip():
        query = query.where(Evidence.original_filename.ilike(f"%{q.strip()}%"))
    if evidence_type:
        query = query.where(Evidence.evidence_type == evidence_type)
    rows = db.scalars(query.order_by(Evidence.created_at.desc())).all()
    return [evidence_output(item) for item in rows]


@app.get("/api/v1/evidence/{evidence_id}")
async def get_evidence(evidence_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(404, "Evidence not found")
    case = require_case(db, item.case_id, user)
    custody_event(db, item, user.id, "evidence.accessed", {"view": "details"})
    db.commit()
    events = db.scalars(select(CustodyEvent).where(CustodyEvent.evidence_id == item.id).order_by(CustodyEvent.created_at, CustodyEvent.id)).all()
    checks = db.scalars(select(IntegrityCheck).where(IntegrityCheck.evidence_id == item.id).order_by(IntegrityCheck.created_at.desc())).all()
    return {**evidence_output(item), "custody_events": [{"id": e.id, "user_id": e.user_id, "action": e.action, "previous_event_id": e.previous_event_id, "metadata": e.event_metadata, "event_hash": e.event_hash, "created_at": e.created_at} for e in events],
        "custody_valid": verify_custody(events), "integrity_checks": [{"id": c.id, "target": c.target, "expected_sha256": c.expected_sha256, "actual_sha256": c.actual_sha256, "expected_sha512": c.expected_sha512, "actual_sha512": c.actual_sha512, "matched": c.matched, "created_at": c.created_at} for c in checks]}


@app.post("/api/v1/evidence/{evidence_id}/verify")
async def verify_evidence(evidence_id: str, target: str = Query(default="original", pattern="^(original|working_copy)$"), db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(404, "Evidence not found")
    case = require_case(db, item.case_id, user)
    if item.evidence_type == "external_drive" and target == "original":
        raise HTTPException(422, "External drive directory references cannot be single-file hashed. Re-run HDD Forensics in place instead.")
    ref = item.working_copy_ref if target == "working_copy" else item.storage_ref
    path = evidence_path(ref)
    if not path.is_file():
        raise HTTPException(410, f"Stored {target.replace('_', ' ')} is missing")
    size, actual256, actual512 = hash_file(path)
    matched = size == item.size_bytes and hmac.compare_digest(actual256, item.sha256 or "") and hmac.compare_digest(actual512, item.sha512 or "")
    check = IntegrityCheck(evidence_id=item.id, user_id=user.id, target=target, expected_sha256=item.sha256 or "", actual_sha256=actual256,
        expected_sha512=item.sha512 or "", actual_sha512=actual512, matched=matched)
    db.add(check)
    if target == "original":
        item.verification_status = "Verified" if matched else "Integrity failure"
    custody_event(db, item, user.id, "evidence.verified" if matched else "evidence.integrity_failure", {"target": target, "matched": matched, "actual_sha256": actual256})
    add_audit(db, "evidence.verified" if matched else "evidence.integrity_failure", user, case, "evidence", item.id, {"target": target, "matched": matched})
    db.commit()
    return {"target": target, "matched": matched, "size_bytes": size, "sha256": actual256, "sha512": actual512, "verification_status": item.verification_status}


@app.post("/api/v1/evidence/{evidence_id}/verify-async", status_code=202)
async def verify_evidence_async(evidence_id: str, target: str = Query(default="original", pattern="^(original|working_copy)$"), db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(404, "Evidence not found")
    require_case(db, item.case_id, user)
    if item.evidence_type == "external_drive" and target == "original":
        raise HTTPException(422, "External drive directory references cannot be single-file hashed. Re-run HDD Forensics in place instead.")
    ref = item.working_copy_ref if target == "working_copy" else item.storage_ref
    path = evidence_path(ref)
    if not path.is_file():
        raise HTTPException(410, f"Stored {target.replace('_', ' ')} is missing")
    factory = sessionmaker(bind=db.get_bind(), autoflush=False, expire_on_commit=False)
    return start_verify_job(item.id, item.case_id, user.id, target, str(path), item.size_bytes, session_factory=factory)


@app.get("/api/v1/evidence/{evidence_id}/jobs/{job_id}")
async def get_evidence_job(evidence_id: str, job_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(404, "Evidence not found")
    require_case(db, item.case_id, user)
    job = get_job(job_id, item.id, db=db)
    if not job:
        raise HTTPException(404, "Job not found")
    return job


@app.post("/api/v1/evidence/{evidence_id}/transfer", status_code=201)
async def transfer_evidence(evidence_id: str, payload: EvidenceTransferInput, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(404, "Evidence not found")
    case = require_case(db, item.case_id, user)
    recipient = payload.recipient.strip()
    reason = payload.reason.strip()
    event = custody_event(db, item, user.id, "evidence.transferred", {"recipient": recipient, "reason": reason})
    add_audit(db, "evidence.transferred", user, case, "evidence", item.id, {"recipient": recipient, "reason": reason})
    db.commit()
    return {"transferred": True, "custody_event_id": event.id, "recipient": recipient, "reason": reason}


@app.post("/api/v1/evidence/{evidence_id}/working-copy", status_code=201)
async def create_working_copy(evidence_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(404, "Evidence not found")
    case = require_case(db, item.case_id, user)
    if item.evidence_type == "external_drive":
        raise HTTPException(422, "Working copies are created for individual evidence files, not external drive directory references.")
    source = evidence_path(item.storage_ref)
    if not source.is_file():
        raise HTTPException(410, "Stored original is missing")
    original_size, original256, original512 = hash_file(source)
    if (original_size, original256, original512) != (item.size_bytes, item.sha256, item.sha512):
        item.verification_status = "Integrity failure"
        custody_event(db, item, user.id, "evidence.integrity_failure", {"target": "original", "reason": "pre-copy mismatch"})
        db.commit()
        raise HTTPException(409, "Original evidence failed integrity verification")
    directory = source.parent
    target = directory / "working-copy"
    if target.exists():
        raise HTTPException(409, "A working copy already exists")
    sha256, sha512 = hashlib.sha256(), hashlib.sha512()
    with source.open("rb", buffering=0) as src, target.open("xb", buffering=0) as dst:
        while chunk := src.read(CHUNK_SIZE):
            dst.write(chunk); sha256.update(chunk); sha512.update(chunk)
    os.chmod(target, 0o440)
    matched = hmac.compare_digest(sha256.hexdigest(), item.sha256 or "") and hmac.compare_digest(sha512.hexdigest(), item.sha512 or "")
    if not matched:
        target.unlink(missing_ok=True)
        raise HTTPException(500, "Working copy failed post-copy verification")
    item.working_copy_ref = f"{item.case_id}/{item.id}/working-copy"
    db.add(IntegrityCheck(evidence_id=item.id, user_id=user.id, target="working_copy", expected_sha256=item.sha256 or "", actual_sha256=sha256.hexdigest(), expected_sha512=item.sha512 or "", actual_sha512=sha512.hexdigest(), matched=True))
    custody_event(db, item, user.id, "evidence.copied", {"target": "working_copy", "sha256": sha256.hexdigest()})
    add_audit(db, "evidence.working_copy_created", user, case, "evidence", item.id)
    db.commit()
    return {"working_copy_created": True, "verification_status": "Verified", "sha256": sha256.hexdigest(), "sha512": sha512.hexdigest()}


@app.post("/api/v1/evidence/{evidence_id}/custody/anchor", status_code=201)
async def anchor_custody_chain(evidence_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(404, "Evidence not found")
    case = require_case(db, item.case_id, user)
    events = db.scalars(select(CustodyEvent).where(CustodyEvent.evidence_id == item.id).order_by(CustodyEvent.created_at, CustodyEvent.id)).all()
    if not verify_custody(events):
        raise HTTPException(409, "Cannot anchor a custody chain that fails HMAC verification")
    chain_input = json.dumps(
        [{"id": e.id, "hash": e.event_hash, "action": e.action, "at": e.created_at.isoformat() if e.created_at else ""} for e in events],
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    digest = hashlib.sha256(chain_input).hexdigest()
    head_id = events[-1].id if events else None
    witness_type = "local_proof_bundle"
    witness_ref = None
    now_iso = datetime.now(timezone.utc).isoformat()
    payload = {
        "evidence_id": item.id,
        "case_id": case.id,
        "event_count": len(events),
        "head_event_id": head_id,
        "chain_digest_sha256": digest,
        "anchored_at": now_iso,
        "anchored_by": user.id,
        "note": "External RFC 3161 TSA not configured; submit chain_digest_sha256 to an independent timestamp authority for third-party legal non-repudiation.",
    }
    witness_dir = get_settings().custody_witness_dir
    if witness_dir:
        wdir = Path(witness_dir).expanduser().resolve()
        wdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        wfile = wdir / "custody_anchors.jsonl"
        with wfile.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, sort_keys=True) + "\n")
        witness_type = "append_only_file_witness"
        witness_ref = str(wfile)
    anchor = CustodyAnchor(
        evidence_id=item.id,
        event_count=len(events),
        head_event_id=head_id,
        chain_digest_sha256=digest,
        witness_type=witness_type,
        witness_ref=witness_ref,
        anchor_payload=payload,
        created_by=user.id,
    )
    db.add(anchor)
    add_audit(db, "custody.anchored", user, case, "evidence", item.id, {"digest": digest, "witness_type": witness_type})
    db.commit()
    db.refresh(anchor)
    return {"id": anchor.id, "witness_type": witness_type, "witness_ref": witness_ref, **payload}


@app.get("/api/v1/evidence/{evidence_id}/custody/export-proof")
async def export_custody_proof(evidence_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(404, "Evidence not found")
    require_case(db, item.case_id, user)
    events = db.scalars(select(CustodyEvent).where(CustodyEvent.evidence_id == item.id).order_by(CustodyEvent.created_at, CustodyEvent.id)).all()
    anchors = db.scalars(select(CustodyAnchor).where(CustodyAnchor.evidence_id == item.id).order_by(CustodyAnchor.created_at.desc())).all()
    return {
        "evidence_id": item.id,
        "filename": item.original_filename,
        "sha256": item.sha256,
        "sha512": item.sha512,
        "custody_valid": verify_custody(events),
        "event_count": len(events),
        "events": [{"id": e.id, "action": e.action, "previous_event_id": e.previous_event_id, "event_hash": e.event_hash, "created_at": e.created_at.isoformat() if e.created_at else None} for e in events],
        "anchors": [{"id": a.id, "chain_digest_sha256": a.chain_digest_sha256, "event_count": a.event_count, "witness_type": a.witness_type, "created_at": a.created_at.isoformat() if a.created_at else None} for a in anchors],
    }


@app.post("/api/v1/evidence/{evidence_id}/download-ticket")
async def issue_download_ticket(evidence_id: str, working_copy: bool = False, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(404, "Evidence not found")
    require_case(db, item.case_id, user)
    ticket, ttl = create_download_ticket(item.id, working_copy, user.id, ttl_seconds=120)
    return {
        "ticket": ticket,
        "expires_in": ttl,
        "url": f"/api/v1/evidence/{item.id}/download?working_copy={'true' if working_copy else 'false'}&ticket={ticket}",
    }


@app.get("/api/v1/evidence/{evidence_id}/download")
async def download_evidence(
    evidence_id: str,
    working_copy: bool = False,
    ticket: str | None = None,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
):
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(404, "Evidence not found")
    if ticket:
        try:
            claims = read_download_ticket(ticket, item.id, working_copy)
        except ValueError as exc:
            raise HTTPException(401, str(exc)) from exc
        user = db.get(User, claims.get("sub"))
        if not user or not user.is_active:
            raise HTTPException(401, "Ticket user is inactive")
    else:
        user = await get_current_user(credentials, db)
    case = require_case(db, item.case_id, user)
    if item.evidence_type == "external_drive" and not working_copy:
        raise HTTPException(422, "External drive directory references cannot be downloaded as a single file.")
    path = evidence_path(item.working_copy_ref if working_copy else item.storage_ref)
    if not path.is_file():
        raise HTTPException(410, "Requested evidence object is unavailable")
    custody_event(db, item, user.id, "evidence.exported", {"target": "working_copy" if working_copy else "original", "streaming_ticket": bool(ticket)})
    add_audit(db, "evidence.exported", user, case, "evidence", item.id, {"working_copy": working_copy})
    db.commit()
    return await stream_file(path, item.original_filename, "application/octet-stream")


# Phase 3: Multi-source digital forensic engine API routes.
def job_output(job: AnalysisJob) -> dict:
    return {
        "id": job.id,
        "case_id": job.case_id,
        "evidence_id": job.evidence_id,
        "engine": job.engine,
        "status": job.status,
        "progress": job.progress,
        "stage": job.stage,
        "requested_by": job.requested_by,
        "parameters": job.parameters,
        "summary": job.summary,
        "tool_status": job.tool_status,
        "plugin_runs": job.plugin_runs,
        "warnings": job.warnings,
        "has_raw_output": bool(job.raw_output_ref),
        "error": job.error,
        "started_at": job.started_at,
        "completed_at": job.completed_at,
        "created_at": job.created_at,
    }


def artifact_output(art: Artifact) -> dict:
    return {
        "id": art.id,
        "case_id": art.case_id,
        "evidence_id": art.evidence_id,
        "job_id": art.job_id,
        "artifact_type": art.artifact_type,
        "source_type": art.source_type,
        "timestamp": art.timestamp.isoformat() if art.timestamp else None,
        "original_timestamp": art.original_timestamp,
        "normalized_utc_timestamp": art.normalized_utc_timestamp,
        "file_path": art.file_path,
        "hash_value": art.hash_value,
        "process_id": art.process_id,
        "ip_address": art.ip_address,
        "extraction_tool": art.extraction_tool,
        "extraction_method": art.extraction_method,
        "source_reference": art.source_reference,
        "raw_metadata": art.raw_metadata,
        "created_at": art.created_at.isoformat() if art.created_at else None,
    }


@app.get("/api/v1/forensics/engines")
async def forensic_engines(_: User = Depends(get_current_user)) -> list[dict]:
    return list_engine_statuses()


@app.post("/api/v1/forensics/{engine}/analyze", status_code=202)
async def start_forensic_analysis(
    engine: str,
    payload: AnalysisRequestInput,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    adapter = get_engine(engine)
    if not adapter:
        raise HTTPException(404, f"Unknown forensic engine: {engine}")
    item = db.get(Evidence, payload.evidence_id)
    if not item:
        raise HTTPException(404, "Evidence not found")
    case = require_case(db, item.case_id, user)
    deps = adapter.check_dependencies()
    if not deps["available"]:
        raise HTTPException(
            503,
            f"{adapter.display_name} dependency missing ({', '.join(deps['missing_required'])}). {deps['install_hint']}",
        )
    source_ref = item.working_copy_ref or item.storage_ref
    path = evidence_path(source_ref)
    try:
        adapter.validate_input(item.evidence_type, item.original_filename, path)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc

    job = AnalysisJob(
        case_id=case.id,
        evidence_id=item.id,
        engine=engine,
        status="queued",
        progress=0,
        stage="Queued for analysis",
        requested_by=user.id,
        parameters=payload.parameters or {},
        tool_status=deps,
    )
    db.add(job)
    db.flush()
    item.analysis_status = "Queued"
    custody_event(db, item, user.id, "analysis.initiated", {"engine": engine, "job_id": job.id})
    add_audit(db, "analysis.initiated", user, case, "analysis_job", job.id, {"engine": engine, "evidence_id": item.id})
    db.commit()
    db.refresh(job)

    factory = sessionmaker(bind=db.get_bind(), autoflush=False, expire_on_commit=False)
    start_analysis_job(job.id, adapter, factory, user.id)
    return job_output(job)


@app.get("/api/v1/forensics/jobs")
async def list_forensic_jobs(
    case_id: str | None = None,
    evidence_id: str | None = None,
    engine: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[dict]:
    query = select(AnalysisJob).join(Case, AnalysisJob.case_id == Case.id)
    if user.role != "administrator":
        query = query.where(or_(Case.created_by == user.id, Case.members.any(CaseMember.user_id == user.id)))
    if case_id:
        query = query.where(AnalysisJob.case_id == case_id)
    if evidence_id:
        query = query.where(AnalysisJob.evidence_id == evidence_id)
    if engine:
        query = query.where(AnalysisJob.engine == engine)
    rows = db.scalars(query.order_by(AnalysisJob.created_at.desc()).limit(100)).all()
    return [job_output(row) for row in rows]


@app.get("/api/v1/forensics/jobs/{job_id}")
async def get_forensic_job(job_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    job = db.get(AnalysisJob, job_id)
    if not job:
        raise HTTPException(404, "Analysis job not found")
    require_case(db, job.case_id, user)
    return job_output(job)


@app.get("/api/v1/forensics/jobs/{job_id}/raw")
async def get_forensic_job_raw(job_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    job = db.get(AnalysisJob, job_id)
    if not job:
        raise HTTPException(404, "Analysis job not found")
    require_case(db, job.case_id, user)
    path = evidence_path(job.raw_output_ref)
    if not path.is_file():
        raise HTTPException(404, "Raw analysis output is unavailable")
    return JSONResponse(content=json.loads(path.read_text(encoding="utf-8")), headers={"Content-Disposition": f"attachment; filename=\"{job.engine}-{job.id[:8]}-raw.json\"", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})


@app.post("/api/v1/forensics/disk/{evidence_id}/recover", status_code=201)
async def recover_disk_deleted_files(
    evidence_id: str,
    offset: int | None = Query(default=None, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(404, "Evidence not found")
    case = require_case(db, item.case_id, user)
    if item.evidence_type == "external_drive":
        raise HTTPException(422, "Deleted-file carving requires a RAW/E01 disk image file, not a mounted filesystem reference.")
    adapter = get_engine("disk")
    if not adapter:
        raise HTTPException(503, "Disk engine unavailable")
    source_ref = item.working_copy_ref or item.storage_ref
    source_path = evidence_path(source_ref)
    recovery_id = str(uuid4())
    root = storage_root()
    out_zip = (root / case.id / item.id / "recovered" / recovery_id / "recovered.zip").resolve()
    if not out_zip.is_relative_to(root):
        raise HTTPException(400, "Invalid recovery output path")
    try:
        result = adapter.recover_deleted_files(source_path, item.id, out_zip, offset=offset)
    except RuntimeError as exc:
        raise HTTPException(503, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    custody_event(db, item, user.id, "evidence.deleted_files_recovered", {
        "recovery_id": recovery_id,
        "recovered_count": result["recovered_count"],
        "zip_sha256": result["zip_sha256"],
        "source_mode": "working_copy" if item.working_copy_ref else "original_readonly",
    })
    add_audit(db, "evidence.deleted_files_recovered", user, case, "evidence", item.id, {"recovery_id": recovery_id, "recovered_count": result["recovered_count"]})
    db.commit()
    return {
        "recovery_id": recovery_id,
        "evidence_id": item.id,
        "download_url": f"/api/v1/forensics/disk/{item.id}/recovered/{recovery_id}/download",
        **result,
    }


@app.get("/api/v1/forensics/disk/{evidence_id}/recovered/{recovery_id}/download")
async def download_recovered_zip(
    evidence_id: str,
    recovery_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(404, "Evidence not found")
    case = require_case(db, item.case_id, user)
    safe_rid = str(recovery_id).replace("/", "").replace("\\", "").replace("..", "")
    zip_path = evidence_path(f"{case.id}/{item.id}/recovered/{safe_rid}/recovered.zip")
    if not zip_path.is_file():
        raise HTTPException(404, "Recovered archive not found")
    custody_event(db, item, user.id, "evidence.exported", {"target": "recovered_deleted_files_zip", "recovery_id": safe_rid})
    add_audit(db, "evidence.exported", user, case, "evidence", item.id, {"recovery_id": safe_rid})
    db.commit()
    return await stream_file(zip_path, f"recovered-{item.id[:8]}-{safe_rid[:8]}.zip", "application/zip")


@app.post("/api/v1/forensics/network/{evidence_id}/decrypt", status_code=201)
async def decrypt_network_payloads(
    evidence_id: str,
    keylog_file: UploadFile | None = File(default=None),
    keylog_text: str = Form(default=""),
    rsa_key_file: UploadFile | None = File(default=None),
    rsa_password: str = Form(default=""),
    max_packets: int = Form(default=5000),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    """
    Extract cleartext payloads and decrypt TLS payloads ONLY when authorized key material
    (SSLKEYLOGFILE or PEM RSA private key) is supplied. Keys are never stored or logged.
    """
    item = db.get(Evidence, evidence_id)
    if not item:
        raise HTTPException(404, "Evidence not found")
    case = require_case(db, item.case_id, user)
    if item.evidence_type not in {"pcap", "pcapng"}:
        raise HTTPException(422, "Payload inspection/decryption requires a PCAP or PCAPNG evidence file.")
    adapter = get_engine("network")
    if not adapter:
        raise HTTPException(503, "Network forensics engine unavailable")

    source_ref = item.working_copy_ref or item.storage_ref
    source_path = evidence_path(source_ref)
    if not source_path.is_file():
        raise HTTPException(410, "Evidence capture file is unavailable")

    combined_keylog = ""
    if keylog_file is not None and keylog_file.filename:
        raw_kl = await keylog_file.read(2 * 1024 * 1024 + 1)
        await keylog_file.close()
        if len(raw_kl) > 2 * 1024 * 1024:
            raise HTTPException(413, "SSLKEYLOGFILE exceeds 2 MiB limit.")
        combined_keylog += raw_kl.decode("utf-8", errors="replace") + "\n"
    if keylog_text.strip():
        if len(keylog_text.encode("utf-8")) > 256 * 1024:
            raise HTTPException(413, "Pasted key log text exceeds 256 KiB limit.")
        combined_keylog += keylog_text

    rsa_bytes: bytes | None = None
    if rsa_key_file is not None and rsa_key_file.filename:
        rsa_bytes = await rsa_key_file.read(64 * 1024 + 1)
        await rsa_key_file.close()
        if len(rsa_bytes) > 64 * 1024:
            raise HTTPException(413, "RSA private key file exceeds 64 KiB limit.")

    try:
        res = adapter.extract_payloads(
            case_id=case.id,
            evidence_id=item.id,
            path=source_path,
            keylog_text=combined_keylog or None,
            rsa_key_bytes=rsa_bytes or None,
            rsa_password=rsa_password,
            max_packets=max_packets,
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(503, str(exc)) from exc
    finally:
        # Help discard transient key strings/bytes from local references promptly.
        combined_keylog = ""
        rsa_bytes = None

    now = datetime.now(timezone.utc)
    job = AnalysisJob(
        id=str(uuid4()),
        case_id=case.id,
        evidence_id=item.id,
        engine="network",
        status="completed",
        progress=100,
        stage="Payload inspection complete",
        parameters={
            "mode": "payload_decryption",
            "key_mode": res["key_mode"],
            "key_fingerprints": res["key_fingerprints"],
            "max_packets": max(100, min(int(max_packets), 50000)),
        },
        summary={
            "decryption_status": res["decryption_status"],
            "encrypted_payload_decrypted": res["encrypted_payload_decrypted"],
            "tls_frames_seen": res["tls_frames_seen"],
            "decrypted_frame_count": res["decrypted_frame_count"],
            "decrypted_streams_count": res["decrypted_streams_count"],
            "cleartext_payload_count": res["cleartext_payload_count"],
            "total_artifacts": len(res["artifacts"]),
        },
        warnings=res["warnings"],
        requested_by=user.id,
        started_at=now,
        completed_at=now,
    )
    db.add(job)
    db.flush()
    for rec in res["artifacts"]:
        db.add(Artifact(
            id=rec.id,
            case_id=rec.case_id,
            evidence_id=rec.evidence_id,
            job_id=job.id,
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
    item.analysis_status = "Analyzed"
    custody_event(db, item, user.id, "network.payload_inspection", {
        "job_id": job.id,
        "key_mode": res["key_mode"],
        "key_fingerprints": res["key_fingerprints"],
        "decryption_status": res["decryption_status"],
        "decrypted_frame_count": res["decrypted_frame_count"],
        "decrypted_streams_count": res["decrypted_streams_count"],
        "cleartext_payload_count": res["cleartext_payload_count"],
        "key_material_stored": False,
    })
    add_audit(db, "network.payload_inspection", user, case, "analysis_job", job.id, {
        "evidence_id": item.id,
        "key_mode": res["key_mode"],
        "decryption_status": res["decryption_status"],
        "decrypted_frame_count": res["decrypted_frame_count"],
        "cleartext_payload_count": res["cleartext_payload_count"],
    })
    db.commit()
    return {
        "job_id": job.id,
        "evidence_id": item.id,
        "decryption_status": res["decryption_status"],
        "encrypted_payload_decrypted": res["encrypted_payload_decrypted"],
        "key_mode": res["key_mode"],
        "key_fingerprints": res["key_fingerprints"],
        "tls_frames_seen": res["tls_frames_seen"],
        "decrypted_frame_count": res["decrypted_frame_count"],
        "decrypted_streams_count": res["decrypted_streams_count"],
        "cleartext_payload_count": res["cleartext_payload_count"],
        "payloads": res["payloads"],
        "decrypted_streams": res["decrypted_streams"],
        "warnings": res["warnings"],
        "artifacts_created": len(res["artifacts"]),
    }


def _artifact_query(user: User, case_id: str | None, evidence_id: str | None, job_id: str | None, source_type: str | None, artifact_type: str | None, q: str):
    query = select(Artifact).join(Case, Artifact.case_id == Case.id)
    if user.role != "administrator":
        query = query.where(or_(Case.created_by == user.id, Case.members.any(CaseMember.user_id == user.id)))
    if case_id:
        query = query.where(Artifact.case_id == case_id)
    if evidence_id:
        query = query.where(Artifact.evidence_id == evidence_id)
    if job_id:
        query = query.where(Artifact.job_id == job_id)
    if source_type:
        query = query.where(Artifact.source_type == source_type)
    if artifact_type:
        query = query.where(Artifact.artifact_type == artifact_type)
    if q.strip():
        pat = f"%{q.strip()}%"
        query = query.where(or_(Artifact.file_path.ilike(pat), Artifact.ip_address.ilike(pat), Artifact.source_reference.ilike(pat), Artifact.artifact_type.ilike(pat), Artifact.hash_value.ilike(pat)))
    return query


@app.get("/api/v1/forensics/artifacts")
async def list_forensic_artifacts(
    case_id: str | None = None,
    evidence_id: str | None = None,
    job_id: str | None = None,
    source_type: str | None = None,
    artifact_type: str | None = None,
    q: str = "",
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    base = _artifact_query(user, case_id, evidence_id, job_id, source_type, artifact_type, q)
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = db.scalars(base.order_by(Artifact.timestamp.desc().nullslast(), Artifact.created_at.desc()).limit(limit).offset(offset)).all()
    return {"total": total, "limit": limit, "offset": offset, "items": [artifact_output(r) for r in rows]}


@app.get("/api/v1/forensics/artifacts/export")
async def export_forensic_artifacts(
    format: str = Query(default="json", pattern="^(json|csv)$"),
    case_id: str | None = None,
    evidence_id: str | None = None,
    job_id: str | None = None,
    source_type: str | None = None,
    artifact_type: str | None = None,
    q: str = "",
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    rows = db.scalars(_artifact_query(user, case_id, evidence_id, job_id, source_type, artifact_type, q).order_by(Artifact.created_at.desc()).limit(5000)).all()
    items = [artifact_output(r) for r in rows]
    if format == "json":
        return JSONResponse(
            content=items,
            headers={"Content-Disposition": 'attachment; filename="fusiontrace-artifacts.json"', "X-Content-Type-Options": "nosniff"},
        )
    buf = io.StringIO()
    cols = ["id", "case_id", "evidence_id", "job_id", "artifact_type", "source_type", "normalized_utc_timestamp", "file_path", "hash_value", "process_id", "ip_address", "extraction_tool", "extraction_method", "source_reference"]
    writer = csv.DictWriter(buf, fieldnames=cols)
    writer.writeheader()
    for item in items:
        writer.writerow({k: item.get(k, "") for k in cols})
    buf.seek(0)
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="fusiontrace-artifacts.csv"', "X-Content-Type-Options": "nosniff"},
    )


# Phase 4: Explainable AI/ML Forensic Intelligence routes.
def ml_model_output(m: MLModel) -> dict:
    return {
        "id": m.id,
        "name": m.name,
        "model_type": m.model_type,
        "version": m.version,
        "backend": m.backend,
        "dataset_name": m.dataset_name,
        "dataset_version": m.dataset_version,
        "feature_names": m.feature_names,
        "hyperparameters": m.hyperparameters,
        "preprocessing_state": m.preprocessing_state,
        "metrics": m.metrics,
        "feature_importances": m.feature_importances,
        "status": m.status,
        "trained_by": m.trained_by,
        "created_at": m.created_at.isoformat() if m.created_at else None,
    }


def ml_prediction_output(p: MLPrediction) -> dict:
    return {
        "id": p.id,
        "case_id": p.case_id,
        "evidence_id": p.evidence_id,
        "artifact_id": p.artifact_id,
        "model_id": p.model_id,
        "model_name": p.model_name,
        "model_version": p.model_version,
        "prediction_label": p.prediction_label,
        "model_score": p.model_score,
        "risk_score": p.risk_score,
        "risk_category": p.risk_category,
        "input_features": p.input_features,
        "feature_contributions": p.feature_contributions,
        "explanation_method": p.explanation_method,
        "explanation": p.explanation,
        "source_reference": p.source_reference,
        "created_at": p.created_at.isoformat() if p.created_at else None,
    }


@app.get("/api/v1/ml/status")
async def ml_status(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict:
    active_models = db.scalars(select(MLModel).where(MLModel.status == "active").order_by(MLModel.created_at.desc())).all()
    return {**get_ml_status(), "active_models": [ml_model_output(m) for m in active_models]}


@app.get("/api/v1/ml/models")
async def list_ml_models(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> list[dict]:
    rows = db.scalars(select(MLModel).order_by(MLModel.created_at.desc())).all()
    return [ml_model_output(m) for m in rows]


@app.post("/api/v1/ml/datasets/evaluate-csv")
async def evaluate_external_csv(
    file: UploadFile = File(...),
    csv_schema: str = Form(default="auto", alias="schema"),
    folds: int = Form(default=5),
    _: User = Depends(get_current_user),
) -> dict:
    raw_bytes = await file.read(16 * 1024 * 1024)
    try:
        rows, labels, mode, notes = parse_labeled_csv(raw_bytes.decode("utf-8", errors="replace"), schema=csv_schema)
        cv = cross_validate_rf(rows, labels, k=max(2, min(folds, 10)))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"schema_detected": mode, "notes": notes, "evaluation": cv}


@app.post("/api/v1/ml/models/train", status_code=201)
async def train_ml_model(payload: MLTrainInput, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    if payload.model_type == "xgboost":
        raise HTTPException(503, "xgboost is not installed in this environment. Train isolation_forest or random_forest, or install xgboost first.")

    # Prepare dataset (controlled synthetic generator or user-supplied labeled rows).
    if payload.custom_rows:
        rows = []
        labels = []
        for idx, item in enumerate(payload.custom_rows):
            if "label" not in item:
                raise HTTPException(422, f"Row {idx} is missing required 'label' (0 or 1)")
            try:
                lbl = int(item["label"])
            except (TypeError, ValueError) as exc:
                raise HTTPException(422, f"Row {idx} has non-integer label") from exc
            if lbl not in (0, 1):
                raise HTTPException(422, f"Row {idx} label must be 0 or 1")
            rows.append({name: item.get(name) for name in FEATURE_NAMES})
            labels.append(lbl)
        dataset_name = payload.dataset_name or "custom_uploaded_csv"
        dataset_version = "user"
    else:
        rows, labels = generate_synthetic_forensics(n_samples=payload.n_samples, seed=payload.seed)
        dataset_name = "synthetic_forensics_v1"
        dataset_version = "v1.0"

    rows, dedup_labels, duplicates_removed = deduplicate_rows(rows, labels)
    assert dedup_labels is not None
    if len(rows) < 20 or len(set(dedup_labels)) < 2:
        raise HTTPException(422, "Dataset must contain at least 20 unique rows across both classes (0 and 1)")

    try:
        train_rows, train_y, test_rows, test_y = stratified_split(rows, dedup_labels, test_ratio=0.25, seed=payload.seed)
        preprocessor = DatasetPreprocessor(FEATURE_NAMES).fit(train_rows)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc

    hp = dict(payload.hyperparameters or {})
    existing_count = db.scalar(select(func.count()).select_from(MLModel).where(MLModel.model_type == payload.model_type)) or 0
    version = f"v{existing_count + 1}"
    model_id = str(uuid4())

    if payload.model_type == "isolation_forest":
        n_est = int(hp.get("n_estimators", 80))
        max_samples = int(hp.get("max_samples", 128))
        contamination = float(hp.get("contamination", round(sum(train_y) / len(train_y), 3)))
        X_train = preprocessor.transform(train_rows, scale=True)
        model = IsolationForestModel(n_estimators=n_est, max_samples=max_samples, contamination=contamination, seed=payload.seed)
        model.fit(X_train, preprocessor)
        preds = [1 if model.predict_one(r)["label"] == "anomaly" else 0 for r in test_rows]
        metrics = {**evaluate_binary(test_y, preds), "threshold": round(model.threshold, 4), "validation_strategy": "stratified_75_25_holdout"}
        name = "Isolation Forest"
        used_hp = {"n_estimators": model.n_estimators, "max_samples": model.max_samples, "contamination": model.contamination, "seed": payload.seed}
    else:
        n_est = int(hp.get("n_estimators", 45))
        max_depth = int(hp.get("max_depth", 8))
        X_train = preprocessor.transform(train_rows, scale=False)
        model = RandomForestModel(n_estimators=n_est, max_depth=max_depth, seed=payload.seed)
        model.fit(X_train, train_y, preprocessor)
        preds = [1 if model.predict_one(r)["label"] == "suspicious" else 0 for r in test_rows]
        metrics = {**evaluate_binary(test_y, preds), "threshold": 0.5, "validation_strategy": "stratified_75_25_holdout"}
        name = "Random Forest Classifier"
        used_hp = {"n_estimators": model.n_estimators, "max_depth": model.max_depth, "seed": payload.seed}

    artifact_ref = save_model_instance(model_id, model)
    # Archive prior active versions of the same model_type.
    prior_active = db.scalars(select(MLModel).where(MLModel.model_type == payload.model_type, MLModel.status == "active")).all()
    for prev in prior_active:
        prev.status = "archived"

    record = MLModel(
        id=model_id,
        name=name,
        model_type=payload.model_type,
        version=version,
        backend=model.backend,
        dataset_name=dataset_name,
        dataset_version=dataset_version,
        feature_names=list(FEATURE_NAMES),
        hyperparameters=used_hp,
        preprocessing_state={
            "duplicates_removed": duplicates_removed,
            "train_size": len(train_rows),
            "test_size": len(test_rows),
            "train_positive_ratio": round(sum(train_y) / len(train_y), 4),
            "test_positive_ratio": round(sum(test_y) / len(test_y), 4),
            "imputation": "train_only_median",
            "scaling": "train_only_z_score" if payload.model_type == "isolation_forest" else "none_tree_model",
        },
        metrics=metrics,
        feature_importances=model.feature_importances,
        artifact_ref=artifact_ref,
        status="active",
        trained_by=user.id,
    )
    db.add(record)
    add_audit(db, "ml.model_trained", user, object_type="ml_model", object_id=record.id, details={"model_type": record.model_type, "version": version, "f1": metrics["f1_score"]})
    db.commit()
    db.refresh(record)
    return ml_model_output(record)


@app.post("/api/v1/ml/models/{model_id}/activate")
async def activate_ml_model(model_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    target = db.get(MLModel, model_id)
    if not target:
        raise HTTPException(404, "Model not found")
    siblings = db.scalars(select(MLModel).where(MLModel.model_type == target.model_type, MLModel.id != target.id)).all()
    for sib in siblings:
        sib.status = "archived"
    target.status = "active"
    add_audit(db, "ml.model_activated", user, object_type="ml_model", object_id=target.id, details={"version": target.version})
    db.commit()
    db.refresh(target)
    return ml_model_output(target)


@app.post("/api/v1/ml/predict/custom")
async def predict_ml_custom(payload: MLPredictCustomInput, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    model_rec: MLModel | None = None
    if payload.model_id:
        model_rec = db.get(MLModel, payload.model_id)
    elif payload.model_type:
        model_rec = db.scalar(select(MLModel).where(MLModel.model_type == payload.model_type, MLModel.status == "active").order_by(MLModel.created_at.desc()))
    else:
        model_rec = db.scalar(select(MLModel).where(MLModel.status == "active").order_by(MLModel.created_at.desc()))
    if not model_rec:
        raise HTTPException(404, "No matching active ML model found. Train a model first.")
    try:
        model = load_model_instance(model_rec.artifact_ref)
        pred = model.predict_one(payload.features)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(500, str(exc)) from exc
    risk_score, risk_category, rule_hits = compute_risk(pred["model_score"], pred["imputed_features"], pred["label"])
    explanation = build_explanation(model_rec.name, model_rec.version, pred, risk_score, risk_category, rule_hits)
    rec = MLPrediction(
        model_id=model_rec.id,
        model_name=model_rec.name,
        model_version=model_rec.version,
        prediction_label=pred["label"],
        model_score=pred["model_score"],
        risk_score=risk_score,
        risk_category=risk_category,
        input_features=pred["imputed_features"],
        feature_contributions=pred["feature_contributions"],
        explanation_method=pred["explanation_method"],
        explanation=explanation,
        source_reference="custom_input",
        created_by=user.id,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return {**ml_prediction_output(rec), "missing_features_imputed": pred["missing_features"], "rule_hits": rule_hits}


@app.post("/api/v1/ml/predict/case/{case_id}")
async def predict_ml_case(case_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    case = require_case(db, case_id, user)
    active_models = db.scalars(select(MLModel).where(MLModel.status == "active")).all()
    if not active_models:
        raise HTTPException(409, "No active ML models trained yet. Train Isolation Forest or Random Forest first.")
    artifacts = db.scalars(select(Artifact).where(Artifact.case_id == case.id).order_by(Artifact.created_at.desc()).limit(500)).all()
    if not artifacts:
        raise HTTPException(409, "No extracted forensic artifacts exist for this case yet. Run a Phase 3 forensic engine first.")

    loaded = [(m, load_model_instance(m.artifact_ref)) for m in active_models]
    created: list[MLPrediction] = []
    for art in artifacts:
        feats = extract_artifact_features(art)
        for model_rec, model in loaded:
            pred = model.predict_one(feats)
            risk_score, risk_category, rule_hits = compute_risk(pred["model_score"], pred["imputed_features"], pred["label"])
            explanation = build_explanation(model_rec.name, model_rec.version, pred, risk_score, risk_category, rule_hits)
            rec = MLPrediction(
                case_id=case.id,
                evidence_id=art.evidence_id,
                artifact_id=art.id,
                model_id=model_rec.id,
                model_name=model_rec.name,
                model_version=model_rec.version,
                prediction_label=pred["label"],
                model_score=pred["model_score"],
                risk_score=risk_score,
                risk_category=risk_category,
                input_features=pred["imputed_features"],
                feature_contributions=pred["feature_contributions"],
                explanation_method=pred["explanation_method"],
                explanation=explanation,
                source_reference=art.source_reference,
                created_by=user.id,
            )
            db.add(rec)
            created.append(rec)

    add_audit(db, "ml.case_analyzed", user, case, "case", case.id, {"artifacts": len(artifacts), "predictions": len(created)})
    db.commit()
    return {
        "case_id": case.id,
        "artifacts_scored": len(artifacts),
        "predictions_created": len(created),
        "models_used": [f"{m.name} {m.version}" for m in active_models],
    }


@app.get("/api/v1/ml/predictions")
async def list_ml_predictions(
    case_id: str | None = None,
    model_id: str | None = None,
    risk_category: str | None = None,
    limit: int = Query(default=200, ge=1, le=1000),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[dict]:
    query = select(MLPrediction)
    if user.role != "administrator":
        visible_cases = select(case_query_for(user).subquery().c.id)
        query = query.where(or_(MLPrediction.case_id.in_(visible_cases), MLPrediction.created_by == user.id))
    if case_id:
        require_case(db, case_id, user)
        query = query.where(MLPrediction.case_id == case_id)
    if model_id:
        query = query.where(MLPrediction.model_id == model_id)
    if risk_category:
        query = query.where(MLPrediction.risk_category == risk_category)
    rows = db.scalars(query.order_by(MLPrediction.risk_score.desc(), MLPrediction.created_at.desc()).limit(limit)).all()
    return [ml_prediction_output(p) for p in rows]


# Phase 5: Cross-source evidence correlation, graph, timeline, and incident reconstruction routes.
def correlation_link_output(lnk: CorrelationLink) -> dict:
    return {
        "id": lnk.id,
        "case_id": lnk.case_id,
        "source_artifact_id": lnk.source_artifact_id,
        "target_artifact_id": lnk.target_artifact_id,
        "source_evidence_id": lnk.source_evidence_id,
        "target_evidence_id": lnk.target_evidence_id,
        "relationship_type": lnk.relationship_type,
        "strength_category": lnk.strength_category,
        "confidence_score": lnk.confidence_score,
        "matching_attributes": lnk.matching_attributes,
        "supporting_evidence": lnk.supporting_evidence,
        "explanation": lnk.explanation,
        "limitations": lnk.limitations,
        "method": lnk.method,
        "created_at": lnk.created_at.isoformat() if lnk.created_at else None,
    }


@app.post("/api/v1/correlation/cases/{case_id}/run")
async def run_case_correlation(
    case_id: str,
    mode: str = Query(default="multi_signal", pattern="^(independent|rule_based|multi_signal)$"),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    case = require_case(db, case_id, user)
    artifacts = db.scalars(select(Artifact).where(Artifact.case_id == case.id).order_by(Artifact.created_at.desc()).limit(400)).all()
    if len(artifacts) < 2:
        raise HTTPException(409, "At least two extracted forensic artifacts are required to run correlation.")

    # Replace previous correlation links for this case cleanly to avoid stale duplicates.
    db.query(CorrelationLink).filter(CorrelationLink.case_id == case.id).delete()
    raw_links = correlate_artifacts(artifacts, mode=mode)
    link_models: list[CorrelationLink] = []
    for item in raw_links:
        rec = CorrelationLink(case_id=case.id, **item)
        db.add(rec)
        link_models.append(rec)
    db.flush()

    preds = db.scalars(select(MLPrediction).where(MLPrediction.case_id == case.id)).all()
    timeline = build_unified_timeline(artifacts, link_models, preds)
    recon = reconstruct_incident(artifacts, link_models)
    recon_rec = IncidentReconstruction(
        case_id=case.id,
        title=recon["title"],
        stages=recon["stages"],
        timeline_warnings=timeline["warnings"],
        metrics={
            "artifacts_analyzed": len(artifacts),
            "links_created": len(link_models),
            "stages_observed": recon["stages_observed"],
            "stages_total": recon["stages_total"],
            "mode": mode,
        },
        created_by=user.id,
    )
    db.add(recon_rec)
    add_audit(db, "correlation.completed", user, case, "case", case.id, {"mode": mode, "links": len(link_models)})
    db.commit()

    by_strength: dict[str, int] = {}
    for lnk in link_models:
        by_strength[lnk.strength_category] = by_strength.get(lnk.strength_category, 0) + 1
    return {
        "case_id": case.id,
        "mode": mode,
        "artifacts_analyzed": len(artifacts),
        "links_created": len(link_models),
        "by_strength": by_strength,
        "reconstruction": recon,
    }


@app.get("/api/v1/correlation/cases/{case_id}/links")
async def list_correlation_links(
    case_id: str,
    strength: str | None = None,
    relationship_type: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[dict]:
    require_case(db, case_id, user)
    query = select(CorrelationLink).where(CorrelationLink.case_id == case_id)
    if strength:
        query = query.where(CorrelationLink.strength_category == strength)
    if relationship_type:
        query = query.where(CorrelationLink.relationship_type == relationship_type)
    rows = db.scalars(query.order_by(CorrelationLink.confidence_score.desc()).limit(500)).all()
    return [correlation_link_output(r) for r in rows]


@app.get("/api/v1/correlation/cases/{case_id}/graph")
async def get_case_evidence_graph(
    case_id: str,
    min_confidence: float = Query(default=0.0, ge=0.0, le=1.0),
    strength: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    require_case(db, case_id, user)
    artifacts = db.scalars(select(Artifact).where(Artifact.case_id == case_id)).all()
    links = db.scalars(select(CorrelationLink).where(CorrelationLink.case_id == case_id)).all()
    return build_evidence_graph(artifacts, links, min_confidence=min_confidence, strength_filter=strength)


@app.get("/api/v1/correlation/cases/{case_id}/graph/path")
async def get_graph_shortest_path(
    case_id: str,
    source_id: str,
    target_id: str,
    min_confidence: float = Query(default=0.5, ge=0.0, le=1.0),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    require_case(db, case_id, user)
    links = db.scalars(select(CorrelationLink).where(CorrelationLink.case_id == case_id)).all()
    return find_shortest_path(links, source_id, target_id, min_confidence=min_confidence)


@app.get("/api/v1/correlation/cases/{case_id}/timeline")
async def get_case_timeline(
    case_id: str,
    source_type: str | None = None,
    provenance: str | None = None,
    suspicious_only: bool = False,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    require_case(db, case_id, user)
    artifacts = db.scalars(select(Artifact).where(Artifact.case_id == case_id)).all()
    links = db.scalars(select(CorrelationLink).where(CorrelationLink.case_id == case_id)).all()
    preds = db.scalars(select(MLPrediction).where(MLPrediction.case_id == case_id)).all()
    return build_unified_timeline(artifacts, links, preds, source_filter=source_type, provenance_filter=provenance, suspicious_only=suspicious_only)


@app.get("/api/v1/correlation/cases/{case_id}/reconstruction")
async def get_case_reconstruction(
    case_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    require_case(db, case_id, user)
    artifacts = db.scalars(select(Artifact).where(Artifact.case_id == case_id)).all()
    links = db.scalars(select(CorrelationLink).where(CorrelationLink.case_id == case_id)).all()
    return reconstruct_incident(artifacts, links)


@app.get("/api/v1/correlation/evaluation")
async def get_correlation_evaluation(_: User = Depends(get_current_user)) -> dict:
    return run_correlation_benchmark()


# Phase 6: Local RAG Investigation Copilot & PDF Forensic Report Generation.
def copilot_output(ex: CopilotExchange) -> dict:
    return {
        "id": ex.id,
        "case_id": ex.case_id,
        "query": ex.query,
        "answer": ex.answer,
        "intent": ex.intent,
        "citations": ex.citations,
        "uncertainties": ex.uncertainties,
        "retrieval_stats": ex.retrieval_stats,
        "provider": ex.provider,
        "created_at": ex.created_at.isoformat() if ex.created_at else None,
    }


def report_output(rep: ForensicReport) -> dict:
    return {
        "id": rep.id,
        "case_id": rep.case_id,
        "title": rep.title,
        "report_format": rep.report_format,
        "backend": rep.backend,
        "sha256": rep.sha256,
        "size_bytes": rep.size_bytes,
        "sections_included": rep.sections_included,
        "generated_by": rep.generated_by,
        "created_at": rep.created_at.isoformat() if rep.created_at else None,
    }


@app.post("/api/v1/copilot/cases/{case_id}/ask", status_code=201)
async def ask_copilot(
    case_id: str,
    payload: CopilotQueryInput,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    case = require_case(db, case_id, user)
    res = answer_case_query(db, case, payload.query.strip(), external_consent=payload.external_consent)
    ex = CopilotExchange(
        case_id=case.id,
        user_id=user.id,
        query=payload.query.strip(),
        answer=res["answer"],
        intent=res["intent"],
        citations=res["citations"],
        uncertainties=res["uncertainties"],
        retrieval_stats=res["retrieval_stats"],
        provider=res["provider"],
    )
    db.add(ex)
    add_audit(db, "copilot.query", user, case, "copilot_exchange", ex.id, {"intent": res["intent"], "citations": len(res["citations"])})
    db.commit()
    db.refresh(ex)
    return copilot_output(ex)


@app.get("/api/v1/copilot/cases/{case_id}/history")
async def copilot_history(case_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    require_case(db, case_id, user)
    rows = db.scalars(select(CopilotExchange).where(CopilotExchange.case_id == case_id).order_by(CopilotExchange.created_at.desc()).limit(50)).all()
    return [copilot_output(r) for r in rows]


@app.post("/api/v1/reports/cases/{case_id}/generate", status_code=201)
async def create_case_report(
    case_id: str,
    payload: ReportCreateInput | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    case = require_case(db, case_id, user)
    rep = generate_forensic_report(db, case, user, custom_title=payload.title if payload else None)
    add_audit(db, "report.generated", user, case, "forensic_report", rep.id, {"sha256": rep.sha256, "size_bytes": rep.size_bytes})
    db.commit()
    return report_output(rep)


@app.get("/api/v1/reports")
async def list_reports(case_id: str | None = None, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict]:
    query = select(ForensicReport).join(Case, ForensicReport.case_id == Case.id)
    if user.role != "administrator":
        query = query.where(or_(Case.created_by == user.id, Case.members.any(CaseMember.user_id == user.id)))
    if case_id:
        require_case(db, case_id, user)
        query = query.where(ForensicReport.case_id == case_id)
    rows = db.scalars(query.order_by(ForensicReport.created_at.desc()).limit(100)).all()
    return [report_output(r) for r in rows]


@app.get("/api/v1/reports/{report_id}/download")
async def download_report(report_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rep = db.get(ForensicReport, report_id)
    if not rep:
        raise HTTPException(404, "Report not found")
    case = require_case(db, rep.case_id, user)
    path = evidence_path(rep.storage_ref)
    if not path.is_file():
        raise HTTPException(410, "Stored report file is missing")
    add_audit(db, "report.downloaded", user, case, "forensic_report", rep.id)
    db.commit()
    return await stream_file(path, f"{case.case_number}-forensic-report-{rep.id[:8]}.pdf", "application/pdf")


# Local External Drives: consent-gated read-only in-place discovery, browsing, hashing, and zero-copy registration.
@app.get("/api/v1/local-drives")
async def get_local_drives(user: User = Depends(get_current_user)) -> dict:
    return {"drives": discover_external_drives(), "grants": list_grants(user.id)}


@app.post("/api/v1/local-drives/mount")
async def mount_local_drive(payload: dict, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    device = str(payload.get("device") or "").strip()
    if not device:
        raise HTTPException(422, "device path is required")
    try:
        res = mount_external_partition(device)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc
    add_audit(db, "local_drive.mounted_readonly", user, object_type="local_drive", details={"device": device, "mountpoint": res.get("mountpoint")})
    db.commit()
    return res


@app.post("/api/v1/local-drives/unmount")
async def unmount_local_drive(payload: dict, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    device = str(payload.get("device") or "").strip()
    if not device:
        raise HTTPException(422, "device path is required")
    try:
        res = unmount_external_partition(device)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc
    add_audit(db, "local_drive.unmounted", user, object_type="local_drive", details={"device": device})
    db.commit()
    return res


@app.post("/api/v1/local-drives/grant")
async def grant_local_drive(payload: dict, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    target = str(payload.get("path") or "").strip()
    label = str(payload.get("label") or "").strip()
    if not target:
        raise HTTPException(422, "Drive/folder path is required")
    try:
        grant = grant_access(user.id, target, label=label)
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    add_audit(db, "local_drive.access_granted", user, object_type="local_drive", details={"root_path": grant["root_path"]})
    db.commit()
    return grant


@app.post("/api/v1/local-drives/revoke")
async def revoke_local_drive(payload: dict, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    target = str(payload.get("path") or "").strip()
    removed = revoke_access(user.id, target) if target else False
    add_audit(db, "local_drive.access_revoked", user, object_type="local_drive", details={"path": target, "removed": removed})
    db.commit()
    return {"revoked": removed}


@app.get("/api/v1/local-drives/browse")
async def browse_local_drive(root_path: str, subpath: str = "", user: User = Depends(get_current_user)) -> dict:
    try:
        return browse_directory(user.id, root_path, subpath)
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/v1/local-drives/hash")
async def hash_local_drive_file(payload: dict, user: User = Depends(get_current_user)) -> dict:
    file_path = str(payload.get("file_path") or "").strip()
    if not file_path:
        raise HTTPException(422, "file_path is required")
    try:
        return hash_in_place(user.id, file_path)
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/v1/local-drives/register", status_code=201)
async def register_local_drive_evidence(payload: dict, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    case_id = str(payload.get("case_id") or "").strip()
    file_path = str(payload.get("file_path") or "").strip()
    if not case_id or not file_path:
        raise HTTPException(422, "case_id and file_path are required")
    case = require_case(db, case_id, user)
    target = Path(file_path).expanduser().resolve()
    if not is_path_authorized(user.id, target):
        raise HTTPException(403, "Access not granted for this external drive path.")
    if not target.is_file():
        raise HTTPException(422, "Target is not a regular file.")
    filename = safe_filename(target.name)
    with target.open("rb", buffering=0) as fh:
        head = fh.read(65536)
    evidence_type = validate_header(filename, head)
    size, sha256_hex, sha512_hex = hash_file(target)
    ev = Evidence(
        id=str(uuid4()),
        case_id=case.id,
        original_filename=filename,
        evidence_type=evidence_type,
        size_bytes=size,
        sha256=sha256_hex,
        sha512=sha512_hex,
        storage_ref=f"localref://{target}",
        verification_status="Verified",
        analysis_status="Not analyzed",
        source_info=f"External drive (no upload): {target}",
        uploaded_by=user.id,
    )
    db.add(ev)
    db.flush()
    custody_event(db, ev, user.id, "evidence.received", {"mode": "zero_copy_local_ref", "path": str(target), "size_bytes": size})
    custody_event(db, ev, user.id, "evidence.imported", {"sha256": sha256_hex, "sha512": sha512_hex, "uploaded": False})
    add_audit(db, "evidence.registered_local", user, case, "evidence", ev.id, {"path": str(target), "size_bytes": size})
    db.commit()
    return {**evidence_output(ev), "uploaded": False, "zero_copy": True}


@app.post("/api/v1/local-drives/analyze", status_code=201)
async def analyze_local_drive(payload: dict, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict:
    case_id = str(payload.get("case_id") or "").strip()
    root_path = str(payload.get("root_path") or "").strip()
    try:
        max_files = max(1, min(int(payload.get("max_files") or 1000), 5000))
    except (TypeError, ValueError) as exc:
        raise HTTPException(422, "max_files must be an integer between 1 and 5000") from exc
    if not case_id or not root_path:
        raise HTTPException(422, "case_id and root_path are required")
    case = require_case(db, case_id, user)
    root = Path(root_path).expanduser().resolve()
    if not is_path_authorized(user.id, root):
        raise HTTPException(403, "Access not granted for this external drive. Click 'Allow Access' first.")
    if not root.is_dir():
        raise HTTPException(422, "Target drive path is not a directory.")

    storage_ref = f"localref://{root}"
    ev = db.scalar(select(Evidence).where(Evidence.case_id == case.id, Evidence.storage_ref == storage_ref))
    if not ev:
        label = safe_filename(root.name or "external-drive")
        ref_hash = hashlib.sha256(storage_ref.encode("utf-8")).hexdigest()
        ref_hash512 = hashlib.sha512(storage_ref.encode("utf-8")).hexdigest()
        ev = Evidence(
            id=str(uuid4()),
            case_id=case.id,
            original_filename=label,
            evidence_type="external_drive",
            size_bytes=0,
            sha256=ref_hash,
            sha512=ref_hash512,
            storage_ref=storage_ref,
            verification_status="Reference only",
            analysis_status="Analyzing",
            source_info=f"External drive (in-place, no upload): {root}",
            uploaded_by=user.id,
        )
        db.add(ev)
        db.flush()
        custody_event(db, ev, user.id, "evidence.received", {"mode": "zero_copy_local_drive", "path": str(root)})

    now = datetime.now(timezone.utc)
    job = AnalysisJob(
        id=str(uuid4()),
        case_id=case.id,
        evidence_id=ev.id,
        engine="disk",
        status="running",
        progress=10,
        stage="Scanning external drive in place (read-only)",
        parameters={"root_path": str(root), "max_files": max_files, "source_mode": "external_drive_readonly_no_upload"},
        requested_by=user.id,
        started_at=now,
    )
    db.add(job)
    db.flush()
    custody_event(db, ev, user.id, "analysis.initiated", {"job_id": job.id, "engine": "disk", "mode": "external_drive_readonly_no_upload", "path": str(root)})
    db.commit()

    try:
        res = scan_mounted_drive_forensics(user.id, str(root), case.id, ev.id, max_files=max_files)
    except PermissionError as exc:
        job.status = "failed"
        job.error = str(exc)
        job.completed_at = datetime.now(timezone.utc)
        ev.analysis_status = "Failed"
        db.commit()
        raise HTTPException(403, str(exc)) from exc
    except Exception as exc:
        job.status = "failed"
        job.error = str(exc)
        job.completed_at = datetime.now(timezone.utc)
        ev.analysis_status = "Failed"
        db.commit()
        raise HTTPException(500, f"HDD forensic scan failed: {exc}") from exc

    for rec in res["artifacts"]:
        db.add(Artifact(
            id=rec.id,
            case_id=rec.case_id,
            evidence_id=rec.evidence_id,
            job_id=job.id,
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

    ev.size_bytes = int(res["summary"]["total_bytes"])
    ev.analysis_status = "Analyzed"
    job.status = "completed"
    job.progress = 100
    job.stage = "HDD forensic scan complete"
    job.summary = res["summary"]
    job.warnings = res["warnings"]
    job.completed_at = datetime.now(timezone.utc)
    custody_event(db, ev, user.id, "analysis.completed", {
        "job_id": job.id,
        "engine": "disk",
        "files_scanned": res["summary"]["files_scanned"],
        "suspicious_files": res["summary"]["suspicious_files"],
        "artifacts_created": len(res["artifacts"]),
        "uploaded": False,
    })
    add_audit(db, "hdd_forensics.completed", user, case, "analysis_job", job.id, {"evidence_id": ev.id, **res["summary"]})
    db.commit()
    return {
        "job_id": job.id,
        "evidence_id": ev.id,
        "summary": res["summary"],
        "artifacts_created": len(res["artifacts"]),
        "warnings": res["warnings"],
    }
