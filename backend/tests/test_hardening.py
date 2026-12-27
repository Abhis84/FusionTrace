"""Hardening & real-tool validation tests: E01, Volatility 3, durable jobs, anchoring, streaming tickets, upload guard, and CIC-IDS2017 CSV CV."""
from __future__ import annotations

from contextlib import asynccontextmanager
import os
from pathlib import Path
import shutil
import subprocess

import anyio
import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.database import Base, get_db
from app.evidence_jobs import recover_interrupted_jobs
from app.forensics import get_engine
from app.forensics.base import has_binary
from app.main import app
from app.models import BackgroundJob, CustodyEvent, Evidence, Role

EWF_ACQUIRE = Path(__file__).resolve().parents[1] / ".tools" / "ewf" / "usr" / "bin" / "ewfacquire"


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
            yield client, Session
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def test_e01_ewfinfo_ewfverify_real_container(tmp_path):
    if not (has_binary("ewfinfo") and EWF_ACQUIRE.is_file() and shutil.which("mkfs.ext2")):
        pytest.skip("ewf-tools / mkfs.ext2 unavailable")
    raw_img = tmp_path / "disk.raw"
    subprocess.run(["truncate", "-s", "2M", str(raw_img)], check=True)
    subprocess.run(["mkfs.ext2", "-F", "-q", str(raw_img)], check=True)
    target_base = tmp_path / "acquired"
    env = os.environ.copy()
    lib_dir = str(Path(__file__).resolve().parents[1] / ".tools" / "ewf" / "usr" / "lib")
    env["LD_LIBRARY_PATH"] = lib_dir
    res = subprocess.run(
        [str(EWF_ACQUIRE), "-u", "-t", str(target_base), "-f", "encase6", "-c", "none", "-S", "0", str(raw_img)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    e01_path = tmp_path / "acquired.E01"
    assert res.returncode == 0 and e01_path.is_file(), res.stdout + res.stderr

    disk_adapter = get_engine("disk")
    assert disk_adapter is not None
    deps = disk_adapter.check_dependencies()
    assert deps["e01_supported"] is True
    out = disk_adapter.analyze("case-e01", "ev-e01", e01_path, "e01_image", "acquired.E01", {})
    assert any(a.artifact_type == "e01_metadata" for a in out.artifacts)
    assert out.raw_output.get("ewfverify_rc") == 0


def test_volatility3_live_dependency_and_honest_failure(tmp_path):
    mem_adapter = get_engine("memory")
    assert mem_adapter is not None
    deps = mem_adapter.check_dependencies()
    assert deps["available"] is True
    assert "Volatility 3" in (deps["version"] or "")
    # Pass a small incompatible synthetic blob: Volatility must NOT fabricate any processes.
    dummy = tmp_path / "invalid.mem"
    dummy.write_bytes(b"NOT_A_REAL_MEMORY_DUMP" * 64)
    res = mem_adapter.analyze("case-m", "ev-m", dummy, "memory_dump", "invalid.mem", {"plugins": ["windows.pslist"]})
    assert res.summary["plugins_executed"] == 1
    assert res.summary["plugins_failed"] == 1
    assert res.summary["total_artifacts"] == 0


def test_durable_jobs_anchoring_tickets_upload_guard_and_csv_cv(tmp_path, monkeypatch):
    async def scenario():
        settings = get_settings()
        old_storage, old_witness, old_limit = settings.storage_dir, settings.custody_witness_dir, settings.max_upload_bytes
        witness_dir = tmp_path / "witness"
        settings.storage_dir = str(tmp_path / "hardened-store")
        settings.custody_witness_dir = str(witness_dir)
        try:
            async with api_client() as (client, Session):
                u = await client.post("/api/v1/auth/register", json={"email": "h1@example.org", "full_name": "Hardened User", "password": "strong-password-123"})
                h = {"Authorization": f"Bearer {u.json()['access_token']}"}
                case = (await client.post("/api/v1/cases", headers=h, json={"title": "Hardening Case"})).json()

                # 1. Content-Length upload guard rejects oversized request before multipart parsing
                settings.max_upload_bytes = 1024
                oversized = await client.post(
                    f"/api/v1/cases/{case['id']}/evidence",
                    headers={**h, "Content-Length": str(50 * 1024 * 1024)},
                    content=b"small-probe",
                )
                assert oversized.status_code == 413
                settings.max_upload_bytes = old_limit

                # 2. Import real evidence & test signed streaming download ticket
                up = await client.post(
                    f"/api/v1/cases/{case['id']}/evidence",
                    headers=h,
                    files=[("files", ("stream.log", b"streaming evidence content\n", "application/octet-stream"))],
                )
                assert up.status_code == 201
                ev_id = up.json()[0]["id"]

                ticket_resp = await client.post(f"/api/v1/evidence/{ev_id}/download-ticket", headers=h)
                assert ticket_resp.status_code == 200
                ticket_url = ticket_resp.json()["url"]
                # Download using ticket ONLY (no Authorization header)
                streamed = await client.get(ticket_url)
                assert streamed.status_code == 200 and streamed.content == b"streaming evidence content\n"
                # Wrong target with original ticket must fail
                assert (await client.get(ticket_url.replace("working_copy=false", "working_copy=true"))).status_code == 401

                # 3. External custody anchoring + append-only witness JSONL + proof export
                anchored = await client.post(f"/api/v1/evidence/{ev_id}/custody/anchor", headers=h)
                assert anchored.status_code == 201
                assert anchored.json()["witness_type"] == "append_only_file_witness"
                assert (witness_dir / "custody_anchors.jsonl").is_file()
                proof = await client.get(f"/api/v1/evidence/{ev_id}/custody/export-proof", headers=h)
                assert proof.status_code == 200 and proof.json()["custody_valid"] is True and len(proof.json()["anchors"]) == 1

                # 4. Durable job recovery marks orphaned running jobs as interrupted
                with Session() as db:
                    orphan = BackgroundJob(id="orphan-1", case_id=case["id"], evidence_id=ev_id, status="running", total_bytes=100)
                    db.add(orphan)
                    db.commit()
                    stats = recover_interrupted_jobs(db)
                    assert stats["background_jobs_interrupted"] == 1
                    assert db.get(BackgroundJob, "orphan-1").status == "interrupted"

                # 5. Tampered custody chain cannot be anchored (409)
                with Session() as db:
                    ce = db.query(CustodyEvent).filter(CustodyEvent.evidence_id == ev_id).first()
                    ce.event_metadata = {"tampered": True}
                    db.commit()
                assert (await client.post(f"/api/v1/evidence/{ev_id}/custody/anchor", headers=h)).status_code == 409

                # 6. Real-world CIC-IDS2017 CSV ingestion + 5-fold stratified CV
                csv_lines = ["Destination Port,Total Fwd Packets,Total Backward Packets,Label"]
                for i in range(15):
                    csv_lines.append(f"80,{2 + i},{1 + i},BENIGN")
                    csv_lines.append(f"4444,{80 + i},{60 + i},Bot")
                csv_resp = await client.post(
                    "/api/v1/ml/datasets/evaluate-csv",
                    headers=h,
                    files=[("file", ("cic_sample.csv", "\n".join(csv_lines).encode(), "text/csv"))],
                    data={"schema": "cic_ids2017", "folds": "5"},
                )
                assert csv_resp.status_code == 200, csv_resp.text
                assert csv_resp.json()["schema_detected"] == "cic_ids2017_network_subset"
                assert csv_resp.json()["evaluation"]["folds"] == 5
                assert csv_resp.json()["evaluation"]["mean_f1_score"] >= 0.8
        finally:
            settings.storage_dir, settings.custody_witness_dir, settings.max_upload_bytes = old_storage, old_witness, old_limit
    anyio.run(scenario)
