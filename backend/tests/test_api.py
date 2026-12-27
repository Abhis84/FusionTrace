from contextlib import asynccontextmanager

import anyio
import httpx
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app
from app.models import Role, User


@asynccontextmanager
async def client_context():
    test_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TestSession = sessionmaker(bind=test_engine, autoflush=False, expire_on_commit=False)
    Base.metadata.create_all(bind=test_engine)
    with TestSession() as db:
        db.add_all([Role(id="role-admin", name="administrator"), Role(id="role-investigator", name="investigator"), Role(id="role-reviewer", name="reviewer")])
        db.commit()

    async def override_db():
        session = TestSession()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as test_client:
            yield test_client, TestSession
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=test_engine)
        test_engine.dispose()


def auth_headers(session: dict) -> dict[str, str]:
    return {"Authorization": f"Bearer {session['access_token']}"}


def test_auth_case_dashboard_notes_assignment_and_logout():
    async def scenario():
        async with client_context() as (client, session_factory):
            assert (await client.get("/api/v1/health")).json()["api_version"] == "v1"
            first = await client.post("/api/v1/auth/register", json={"email": "one@example.org", "full_name": "One Investigator", "password": "not-a-real-secret-123"})
            second = await client.post("/api/v1/auth/register", json={"email": "two@example.org", "full_name": "Two Investigator", "password": "another-secret-456"})
            assert first.status_code == second.status_code == 201
            assert first.json()["user"]["role"] == "investigator"
            one_headers = auth_headers(first.json())
            two_headers = auth_headers(second.json())

            created = await client.post("/api/v1/cases", headers=one_headers, json={"title": "Endpoint review", "description": "Initial scope", "priority": "High"})
            assert created.status_code == 201
            case = created.json()
            assert case["case_number"].startswith("FT-")
            assert case["members"][0]["user_id"] == first.json()["user"]["id"]
            assert (await client.get("/api/v1/cases", headers=one_headers)).json()[0]["id"] == case["id"]
            assert (await client.get(f"/api/v1/cases/{case['id']}", headers=two_headers)).status_code == 404
            assert (await client.get("/api/v1/dashboard", headers=two_headers)).json()["total_investigations"] == 0

            updated = await client.patch(f"/api/v1/cases/{case['id']}", headers=one_headers, json={"status": "Under Analysis", "title": "Endpoint compromise review"})
            assert updated.status_code == 200
            note = await client.post(f"/api/v1/cases/{case['id']}/notes", headers=one_headers, json={"body": "Preserve endpoint logs."})
            assert note.status_code == 201
            detailed = await client.get(f"/api/v1/cases/{case['id']}", headers=one_headers)
            assert detailed.json()["notes"][0]["body"] == "Preserve endpoint logs."
            dashboard = (await client.get("/api/v1/dashboard", headers=one_headers)).json()
            assert dashboard["total_investigations"] == 1 and dashboard["active_cases"] == 1
            assert dashboard["evidence_files"] == 0 and dashboard["extracted_artifacts"] == 0 and dashboard["suspicious_findings"] == 0

            with session_factory() as db:
                admin = db.scalar(select(User).where(User.email == "one@example.org"))
                admin.role = "administrator"
                admin.roles.append(db.scalar(select(Role).where(Role.name == "administrator")))
                db.commit()
            login = await client.post("/api/v1/auth/login", json={"email": "one@example.org", "password": "not-a-real-secret-123"})
            admin_headers = auth_headers(login.json())
            assert (await client.get("/api/v1/users", headers=admin_headers)).status_code == 200
            assigned = await client.post(f"/api/v1/cases/{case['id']}/members", headers=admin_headers, json={"user_id": second.json()["user"]["id"], "member_role": "investigator"})
            assert assigned.status_code == 201
            assert (await client.get(f"/api/v1/cases/{case['id']}", headers=two_headers)).status_code == 200
            assert (await client.get("/api/v1/audit-logs", headers=admin_headers)).status_code == 200

            assert (await client.post("/api/v1/auth/logout", headers=admin_headers)).status_code == 204
            assert (await client.get("/api/v1/cases", headers=admin_headers)).status_code == 401
    anyio.run(scenario)


def test_registration_validation_and_non_admin_permissions():
    async def scenario():
        async with client_context() as (client, _):
            one = await client.post("/api/v1/auth/register", json={"email": "one@example.org", "full_name": "One Investigator", "password": "not-a-real-secret-123"})
            assert one.status_code == 201
            assert (await client.post("/api/v1/auth/register", json={"email": "one@example.org", "full_name": "One", "password": "not-a-real-secret-123"})).status_code == 409
            assert (await client.post("/api/v1/auth/login", json={"email": "one@example.org", "password": "incorrect-password"})).status_code == 401
            headers = auth_headers(one.json())
            assert (await client.post("/api/v1/cases", headers=headers, json={"title": "Invalid", "status": "Invented"})).status_code == 422
            assert (await client.get("/api/v1/audit-logs", headers=headers)).status_code == 403
            assert (await client.patch("/api/v1/cases/not-a-case", headers=headers, json={"title": "No"})).status_code == 404
    anyio.run(scenario)


def test_evidence_import_integrity_custody_and_access(tmp_path):
    from pathlib import Path
    from app.config import get_settings
    import hashlib

    async def scenario():
        settings = get_settings()
        previous_storage = settings.storage_dir
        settings.storage_dir = str(tmp_path / "private-store")
        try:
            async with client_context() as (client, _):
                one = await client.post("/api/v1/auth/register", json={"email": "evidence@example.org", "full_name": "Evidence Investigator", "password": "not-a-real-secret-123"})
                two = await client.post("/api/v1/auth/register", json={"email": "outsider@example.org", "full_name": "Outside User", "password": "another-secret-456"})
                owner, outsider = auth_headers(one.json()), auth_headers(two.json())
                case = (await client.post("/api/v1/cases", headers=owner, json={"title": "Evidence test"})).json()
                payload = bytes.fromhex("d4c3b2a1") + b"synthetic pcap test fixture"
                uploaded = await client.post(f"/api/v1/cases/{case['id']}/evidence", headers=owner,
                    files=[("files", ("capture.pcap", payload, "application/octet-stream"))], data={"source_info": "synthetic test"})
                assert uploaded.status_code == 201, uploaded.text
                record = uploaded.json()[0]
                assert record["sha256"] == hashlib.sha256(payload).hexdigest()
                assert record["sha512"] == hashlib.sha512(payload).hexdigest()
                assert (await client.get(f"/api/v1/evidence/{record['id']}", headers=outsider)).status_code == 404
                verified = await client.post(f"/api/v1/evidence/{record['id']}/verify", headers=owner)
                assert verified.status_code == 200 and verified.json()["matched"] is True
                copied = await client.post(f"/api/v1/evidence/{record['id']}/working-copy", headers=owner)
                assert copied.status_code == 201 and copied.json()["working_copy_created"] is True
                detail = await client.get(f"/api/v1/evidence/{record['id']}", headers=owner)
                assert detail.json()["custody_valid"] is True
                assert [event["action"] for event in detail.json()["custody_events"][:2]] == ["evidence.received", "evidence.imported"]
                bad = await client.post(f"/api/v1/cases/{case['id']}/evidence", headers=owner,
                    files=[("files", ("blocked.exe", b"not executable", "application/octet-stream"))])
                assert bad.status_code == 415
                original = Path(settings.storage_dir) / case["id"] / record["id"] / "original"
                original.chmod(0o600)
                original.write_bytes(b"tampered bytes")
                failed = await client.post(f"/api/v1/evidence/{record['id']}/verify", headers=owner)
                assert failed.status_code == 200 and failed.json()["matched"] is False
        finally:
            settings.storage_dir = previous_storage
    anyio.run(scenario)


def test_evidence_working_copy_verify_transfer_filter_and_async_job(tmp_path):
    from pathlib import Path
    from app.config import get_settings

    async def scenario():
        settings = get_settings()
        old_storage = settings.storage_dir
        settings.storage_dir = str(tmp_path / "full-phase2-store")
        try:
            async with client_context() as (client, _):
                one = await client.post("/api/v1/auth/register", json={"email": "owner2@example.org", "full_name": "Owner Two", "password": "not-a-real-secret-123"})
                two = await client.post("/api/v1/auth/register", json={"email": "outsider2@example.org", "full_name": "Outsider Two", "password": "another-secret-456"})
                owner, outsider = auth_headers(one.json()), auth_headers(two.json())
                case = (await client.post("/api/v1/cases", headers=owner, json={"title": "Phase 2 full coverage"})).json()
                pcap_bytes = bytes.fromhex("d4c3b2a1") + b"A" * (1024 * 64)
                acquired = "2026-12-20T10:30:00Z"
                uploaded = await client.post(
                    f"/api/v1/cases/{case['id']}/evidence",
                    headers=owner,
                    files=[("files", ("net.pcap", pcap_bytes, "application/octet-stream"))],
                    data={"source_info": "Lab TAP-1", "acquired_at": acquired},
                )
                assert uploaded.status_code == 201, uploaded.text
                ev = uploaded.json()[0]
                assert ev["source_info"] == "Lab TAP-1"
                assert ev["acquired_at"] is not None

                # Filter by evidence_type
                filtered = await client.get("/api/v1/evidence?evidence_type=pcap", headers=owner)
                assert filtered.status_code == 200 and len(filtered.json()) == 1
                empty_filter = await client.get("/api/v1/evidence?evidence_type=memory_dump", headers=owner)
                assert empty_filter.status_code == 200 and len(empty_filter.json()) == 0

                # Create working copy and verify it
                copied = await client.post(f"/api/v1/evidence/{ev['id']}/working-copy", headers=owner)
                assert copied.status_code == 201
                wc_verify = await client.post(f"/api/v1/evidence/{ev['id']}/verify?target=working_copy", headers=owner)
                assert wc_verify.status_code == 200 and wc_verify.json()["matched"] is True and wc_verify.json()["target"] == "working_copy"

                # Async background verification job + outsider 404 check
                started = await client.post(f"/api/v1/evidence/{ev['id']}/verify-async?target=original", headers=owner)
                assert started.status_code == 202
                job_id = started.json()["job_id"]
                assert (await client.get(f"/api/v1/evidence/{ev['id']}/jobs/{job_id}", headers=outsider)).status_code == 404
                job = None
                for _ in range(40):
                    resp = await client.get(f"/api/v1/evidence/{ev['id']}/jobs/{job_id}", headers=owner)
                    assert resp.status_code == 200
                    job = resp.json()
                    if job["status"] in {"completed", "failed"}:
                        break
                    await anyio.sleep(0.05)
                assert job is not None and job["status"] == "completed"
                assert job["percent"] == 100 and job["result"]["matched"] is True

                # Transfer custody event keeps hash chain valid
                transferred = await client.post(
                    f"/api/v1/evidence/{ev['id']}/transfer",
                    headers=owner,
                    json={"recipient": "External Forensics Lab", "reason": "Secondary review"},
                )
                assert transferred.status_code == 201 and transferred.json()["transferred"] is True
                assert (await client.post(f"/api/v1/evidence/{ev['id']}/transfer", headers=outsider, json={"recipient": "Bad"})).status_code == 404

                detail = (await client.get(f"/api/v1/evidence/{ev['id']}", headers=owner)).json()
                assert detail["custody_valid"] is True
                assert any(e["action"] == "evidence.transferred" and e["metadata"]["recipient"] == "External Forensics Lab" for e in detail["custody_events"])

                # Tampering working copy flags integrity failure check without corrupting original status
                wc_path = Path(settings.storage_dir) / case["id"] / ev["id"] / "working-copy"
                wc_path.chmod(0o600)
                wc_path.write_bytes(b"corrupted working copy")
                wc_fail = await client.post(f"/api/v1/evidence/{ev['id']}/verify?target=working_copy", headers=owner)
                assert wc_fail.status_code == 200 and wc_fail.json()["matched"] is False
                assert wc_fail.json()["verification_status"] == "Verified"
        finally:
            settings.storage_dir = old_storage
    anyio.run(scenario)


def test_evidence_chunked_size_limit(tmp_path):
    from app.config import get_settings

    async def scenario():
        settings = get_settings()
        old_storage, old_limit = settings.storage_dir, settings.max_upload_bytes
        settings.storage_dir, settings.max_upload_bytes = str(tmp_path / "large-store"), 3 * 1024 * 1024
        try:
            async with client_context() as (client, _):
                account = await client.post("/api/v1/auth/register", json={"email": "large@example.org", "full_name": "Large File User", "password": "not-a-real-secret-123"})
                headers = auth_headers(account.json())
                case = (await client.post("/api/v1/cases", headers=headers, json={"title": "Chunked evidence"})).json()
                body = b"F" * (2 * 1024 * 1024 + 17)
                accepted = await client.post(f"/api/v1/cases/{case['id']}/evidence", headers=headers,
                    files=[("files", ("memory.dmp", body, "application/octet-stream"))])
                assert accepted.status_code == 201
                assert accepted.json()[0]["size_bytes"] == len(body)
                rejected = await client.post(f"/api/v1/cases/{case['id']}/evidence", headers=headers,
                    files=[("files", ("oversized.dmp", b"F" * (3 * 1024 * 1024 + 1), "application/octet-stream"))])
                assert rejected.status_code == 413
        finally:
            settings.storage_dir, settings.max_upload_bytes = old_storage, old_limit
    anyio.run(scenario)
