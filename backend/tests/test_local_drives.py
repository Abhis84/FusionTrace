"""Tests for folder upload skip_unsupported and consent-gated local external drive access."""
from __future__ import annotations

from contextlib import asynccontextmanager
import hashlib
from pathlib import Path

import anyio
import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.database import Base, get_db
from app.main import app
from app.models import Role


@asynccontextmanager
async def api_client():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)
    with Session() as db:
        db.add_all([Role(id="ra", name="administrator"), Role(id="ri", name="investigator"), Role(id="rr", name="reviewer")])
        db.commit()

    async def override_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_db
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            yield client
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def test_folder_upload_skip_unsupported_and_local_drive_zero_copy(tmp_path):
    async def scenario():
        settings = get_settings()
        old_storage = settings.storage_dir
        storage_dir = tmp_path / "vault-store"
        settings.storage_dir = str(storage_dir)
        ext_drive = tmp_path / "mock_external_usb"
        ext_drive.mkdir()
        (ext_drive / "sub").mkdir()
        sample_log = ext_drive / "sub" / "system.log"
        sample_log.write_bytes(b"in-place usb log entry\n")
        expected_sha256 = hashlib.sha256(b"in-place usb log entry\n").hexdigest()
        try:
            async with api_client() as client:
                u = await client.post("/api/v1/auth/register", json={"email": "drv@example.org", "full_name": "Drive Examiner", "password": "strong-password-123"})
                h = {"Authorization": f"Bearer {u.json()['access_token']}"}
                case = (await client.post("/api/v1/cases", headers=h, json={"title": "External Drive Case"})).json()

                # 1. Folder upload with skip_unsupported=true skips .exe & imports .log cleanly
                folder_up = await client.post(
                    f"/api/v1/cases/{case['id']}/evidence",
                    headers=h,
                    files=[
                        ("files", ("good.log", b"valid log\n", "application/octet-stream")),
                        ("files", ("skip.exe", b"unsupported", "application/octet-stream")),
                    ],
                    data={"relative_paths": ["folder/good.log", "folder/skip.exe"], "skip_unsupported": "true"},
                )
                assert folder_up.status_code == 201, folder_up.text
                assert len(folder_up.json()) == 1
                assert folder_up.json()[0]["filename"] == "good.log"
                assert folder_up.headers.get("x-skipped-count") == "1"

                # 2. Discover local drives succeeds
                drv_resp = await client.get("/api/v1/local-drives", headers=h)
                assert drv_resp.status_code == 200 and "drives" in drv_resp.json()

                # 3. Forbidden system directory grant rejected
                assert (await client.post("/api/v1/local-drives/grant", headers=h, json={"path": "/etc"})).status_code == 422
                assert (await client.post("/api/v1/local-drives/grant", headers=h, json={"path": "/"})).status_code == 422

                # 4. Grant read-only access to mock external drive
                g = await client.post("/api/v1/local-drives/grant", headers=h, json={"path": str(ext_drive), "label": "Mock USB"})
                assert g.status_code == 200

                # 5. Browse + block traversal + survive symlink pointing outside root
                escape_link = ext_drive / "escape_etc"
                escape_link.symlink_to("/etc/passwd")
                top = (await client.get(f"/api/v1/local-drives/browse?root_path={ext_drive}", headers=h)).json()
                assert any(e["name"] == "sub" and e["is_dir"] for e in top["entries"])
                assert all(e["name"] != "escape_etc" for e in top["entries"])
                assert (await client.get(f"/api/v1/local-drives/browse?root_path={ext_drive}&subpath=../../etc", headers=h)).status_code == 422

                # 6. Hash in place (no upload)
                hashed = (await client.post("/api/v1/local-drives/hash", headers=h, json={"file_path": str(sample_log)})).json()
                assert hashed["sha256"] == expected_sha256 and hashed["uploaded"] is False

                # 7. Register zero-copy reference (no upload, no duplicate file in storage)
                reg = await client.post("/api/v1/local-drives/register", headers=h, json={"case_id": case["id"], "file_path": str(sample_log)})
                assert reg.status_code == 201, reg.text
                ev_id = reg.json()["id"]
                assert reg.json()["zero_copy"] is True and reg.json()["sha256"] == expected_sha256
                assert not (storage_dir / case["id"] / ev_id).exists()

                # 7b. Verify runner resolves localref:// zero-copy files directly
                from app.forensics.runner import _resolve_analysis_source
                from app.models import Evidence as EvidenceModel
                resolved_path, source_mode = _resolve_analysis_source(EvidenceModel(
                    id=ev_id, case_id=case["id"], storage_ref=f"localref://{sample_log}",
                ))
                assert resolved_path == sample_log.resolve() and source_mode == "external_drive_readonly"

                # 8. Verify works directly on external drive file
                ver = await client.post(f"/api/v1/evidence/{ev_id}/verify", headers=h)
                assert ver.status_code == 200 and ver.json()["matched"] is True

                # 8b. Run in-place HDD forensics on the mounted drive (no upload) + reject invalid max_files
                assert (await client.post("/api/v1/local-drives/analyze", headers=h, json={"case_id": case["id"], "root_path": str(ext_drive), "max_files": "oops"})).status_code == 422
                suspicious = ext_drive / "sub" / "invoice.pdf.exe"
                suspicious.write_bytes(b"MZfake-pe-header-for-heuristic-test")
                scan = await client.post("/api/v1/local-drives/analyze", headers=h, json={"case_id": case["id"], "root_path": str(ext_drive)})
                assert scan.status_code == 201, scan.text
                scan_data = scan.json()
                assert scan_data["summary"]["files_scanned"] == 2
                assert scan_data["summary"]["suspicious_files"] == 1
                assert scan_data["artifacts_created"] == 3  # 2 file_entry + 1 suspicious_file
                drive_ev_id = scan_data["evidence_id"]
                assert not (storage_dir / case["id"] / drive_ev_id).exists()

                # Single-file endpoints reject external_drive directory references cleanly with 422
                assert (await client.post(f"/api/v1/evidence/{drive_ev_id}/verify", headers=h)).status_code == 422
                assert (await client.post(f"/api/v1/evidence/{drive_ev_id}/verify-async", headers=h)).status_code == 422
                assert (await client.post(f"/api/v1/evidence/{drive_ev_id}/working-copy", headers=h)).status_code == 422
                assert (await client.get(f"/api/v1/evidence/{drive_ev_id}/download", headers=h)).status_code == 422
                assert (await client.post(f"/api/v1/forensics/disk/{drive_ev_id}/recover", headers=h)).status_code == 422

                # Verify persisted artifacts and custody chain
                arts = (await client.get(f"/api/v1/forensics/artifacts?evidence_id={drive_ev_id}", headers=h)).json()
                assert arts["total"] == 3
                assert {a["artifact_type"] for a in arts["items"]} == {"file_entry", "suspicious_file"}
                ev_detail = (await client.get(f"/api/v1/evidence/{drive_ev_id}", headers=h)).json()
                actions = [e["action"] for e in ev_detail["custody_events"]]
                assert "analysis.initiated" in actions and "analysis.completed" in actions
                assert ev_detail["custody_valid"] is True

                # 9. Revoking access immediately blocks further browsing, verification, and scanning
                assert (await client.post("/api/v1/local-drives/revoke", headers=h, json={"path": str(ext_drive)})).status_code == 200
                assert (await client.get(f"/api/v1/local-drives/browse?root_path={ext_drive}", headers=h)).status_code == 403
                assert (await client.post(f"/api/v1/evidence/{ev_id}/verify", headers=h)).status_code == 403
                assert (await client.post("/api/v1/local-drives/analyze", headers=h, json={"case_id": case["id"], "root_path": str(ext_drive)})).status_code == 403

                # 10. Unmount helper revokes nested grants under the mountpoint
                from app.local_drives import _revoke_grants_under
                assert (await client.post("/api/v1/local-drives/grant", headers=h, json={"path": str(ext_drive / "sub"), "label": "Nested"})).status_code == 200
                assert _revoke_grants_under(str(ext_drive)) == 1
                assert (await client.get(f"/api/v1/local-drives/browse?root_path={ext_drive / 'sub'}", headers=h)).status_code == 403
        finally:
            settings.storage_dir = old_storage
    anyio.run(scenario)
