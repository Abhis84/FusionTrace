"""Phase 6 tests: evidence-grounded RAG Copilot, real PDF reports, RBAC, and Tauri security."""
from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path

import anyio
import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.database import Base, get_db
from app.main import app
from app.models import AnalysisJob, Artifact, CorrelationLink, CustodyEvent, Evidence, Role

REPO_ROOT = Path(__file__).resolve().parents[2]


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


def test_copilot_rag_grounding_no_cross_case_leak_and_pdf_report(tmp_path):
    async def scenario():
        settings = get_settings()
        old_storage = settings.storage_dir
        settings.storage_dir = str(tmp_path / "phase6-store")
        try:
            async with api_client() as (client, Session):
                u1 = await client.post("/api/v1/auth/register", json={"email": "p6a@example.org", "full_name": "Lead Examiner", "password": "strong-password-123"})
                u2 = await client.post("/api/v1/auth/register", json={"email": "p6b@example.org", "full_name": "Other User", "password": "strong-password-456"})
                owner = {"Authorization": f"Bearer {u1.json()['access_token']}"}
                other = {"Authorization": f"Bearer {u2.json()['access_token']}"}
                owner_id = u1.json()["user"]["id"]

                case = (await client.post("/api/v1/cases", headers=owner, json={"title": "Phase 6 Full Case", "priority": "Critical"})).json()
                empty_case = (await client.post("/api/v1/cases", headers=owner, json={"title": "Empty Case"})).json()

                # Empty case must NOT hallucinate findings
                empty_ans = await client.post(f"/api/v1/copilot/cases/{empty_case['id']}/ask", headers=owner, json={"query": "What suspicious files were found?"})
                assert empty_ans.status_code == 201
                assert "No evidence" in empty_ans.json()["answer"] and empty_ans.json()["citations"] == []

                # Seed multi-source artifacts + correlation + custody into main case
                t0 = datetime(2026, 12, 10, 8, 0, 0, tzinfo=timezone.utc)
                with Session() as db:
                    ev = Evidence(id="ev-p6-1", case_id=case["id"], original_filename="capture.pcap", evidence_type="pcap", size_bytes=2048, sha256="a" * 64, sha512="b" * 128, verification_status="Verified", analysis_status="Analyzed", uploaded_by=owner_id)
                    job = AnalysisJob(id="job-p6-1", case_id=case["id"], evidence_id=ev.id, engine="disk", status="completed", requested_by=owner_id)
                    a1 = Artifact(id="p6-art-1", case_id=case["id"], evidence_id=ev.id, job_id=job.id, artifact_type="suspicious_file", source_type="disk", timestamp=t0 + timedelta(seconds=10), original_timestamp=(t0 + timedelta(seconds=10)).isoformat(), normalized_utc_timestamp=(t0 + timedelta(seconds=10)).isoformat(), file_path="/tmp/invoice.pdf.exe", hash_value="c" * 64, source_reference="ev:disk:1", raw_metadata={"reasons": ["double_extension_masquerading"]})
                    a2 = Artifact(id="p6-art-2", case_id=case["id"], evidence_id=ev.id, job_id=job.id, artifact_type="browser_download", source_type="browser", timestamp=t0, original_timestamp=t0.isoformat(), normalized_utc_timestamp=t0.isoformat(), file_path="/tmp/invoice.pdf.exe", source_reference="ev:dl:1", raw_metadata={})
                    a3 = Artifact(id="p6-art-3", case_id=case["id"], evidence_id=ev.id, job_id=job.id, artifact_type="memory_process", source_type="memory", timestamp=t0 + timedelta(seconds=20), original_timestamp="2026-12-10T08:00:20", normalized_utc_timestamp=(t0 + timedelta(seconds=20)).isoformat(), process_id=900, file_path="invoice.pdf.exe", source_reference="ev:mem:900", raw_metadata={})
                    a4 = Artifact(id="p6-art-4", case_id=case["id"], evidence_id=ev.id, job_id=job.id, artifact_type="suspicious_network", source_type="network", timestamp=t0 + timedelta(seconds=30), original_timestamp=(t0 + timedelta(seconds=30)).isoformat(), normalized_utc_timestamp=(t0 + timedelta(seconds=30)).isoformat(), ip_address="203.0.113.55", source_reference="ev:net:44", raw_metadata={"dst_port": 4444})
                    lnk = CorrelationLink(id="lnk-p6-1", case_id=case["id"], source_artifact_id=a3.id, target_artifact_id=a4.id, source_evidence_id=ev.id, target_evidence_id=ev.id, relationship_type="network_endpoint_match", strength_category="strong_correlation", confidence_score=0.76, matching_attributes=["ip=203.0.113.55"], explanation="Process socket linked to pcap flow", limitations="Verify NAT")
                    db.add_all([ev, job, a1, a2, a3, a4, lnk])
                    db.commit()

                # Test all key copilot intents
                q_files = (await client.post(f"/api/v1/copilot/cases/{case['id']}/ask", headers=owner, json={"query": "What suspicious files were found?"})).json()
                assert q_files["intent"] == "suspicious_files" and "invoice.pdf.exe" in q_files["answer"] and len(q_files["citations"]) >= 1

                q_ip = (await client.post(f"/api/v1/copilot/cases/{case['id']}/ask", headers=owner, json={"query": "Which process communicated with 203.0.113.55?"})).json()
                assert q_ip["intent"] == "process_ip" and "900" in q_ip["answer"]

                q_before = (await client.post(f"/api/v1/copilot/cases/{case['id']}/ask", headers=owner, json={"query": "What events occurred before a suspicious execution?"})).json()
                assert q_before["intent"] == "events_before" and "browser_download" in q_before["answer"]

                q_ts = (await client.post(f"/api/v1/copilot/cases/{case['id']}/ask", headers=owner, json={"query": "Are there conflicting timestamps?"})).json()
                assert q_ts["intent"] == "timestamp_conflicts" and "ambiguous" in q_ts["answer"]

                q_graph = (await client.post(f"/api/v1/copilot/cases/{case['id']}/ask", headers=owner, json={"query": "Explain the evidence relationship graph."})).json()
                assert q_graph["intent"] == "graph_explanation" and "1 connected component" in q_graph["answer"]

                q_sum = (await client.post(f"/api/v1/copilot/cases/{case['id']}/ask", headers=owner, json={"query": "Summarize the investigation."})).json()
                assert q_sum["intent"] == "case_summary" and "4" in q_sum["answer"]

                q_sup = (await client.post(f"/api/v1/copilot/cases/{case['id']}/ask", headers=owner, json={"query": "Which artifacts support this finding?"})).json()
                assert q_sup["intent"] == "supporting_artifacts" and len(q_sup["citations"]) >= 1

                # Outsider MUST be blocked from copilot & reports
                assert (await client.post(f"/api/v1/copilot/cases/{case['id']}/ask", headers=other, json={"query": "Summarize"})).status_code == 404
                assert (await client.get(f"/api/v1/copilot/cases/{case['id']}/history", headers=other)).status_code == 404

                # Generate real PDF report and verify binary structure, content, SHA-256, and RBAC
                rep_resp = await client.post(f"/api/v1/reports/cases/{case['id']}/generate", headers=owner, json={"title": "Final Examination Report"})
                assert rep_resp.status_code == 201, rep_resp.text
                rep = rep_resp.json()
                assert len(rep["sections_included"]) >= 18

                dl = await client.get(f"/api/v1/reports/{rep['id']}/download", headers=owner)
                assert dl.status_code == 200 and dl.headers["content-type"] == "application/pdf"
                pdf_bytes = dl.content
                assert pdf_bytes.startswith(b"%PDF-1.4") and pdf_bytes.rstrip().endswith(b"%%EOF")
                assert hashlib.sha256(pdf_bytes).hexdigest() == rep["sha256"]
                assert b"invoice.pdf.exe" in pdf_bytes
                assert b"Chain of Custody" in pdf_bytes
                assert b"203.0.113.55" in pdf_bytes
                assert (await client.get(f"/api/v1/reports/{rep['id']}/download", headers=other)).status_code == 404

                # All 8 dashboard metrics are now real live database values
                dash = (await client.get("/api/v1/dashboard", headers=owner)).json()
                assert dash["reports_generated"] == 1
        finally:
            settings.storage_dir = old_storage
    anyio.run(scenario)


def test_tauri_desktop_scaffold_has_no_unrestricted_shell():
    tauri_dir = REPO_ROOT / "desktop" / "src-tauri"
    cap = json.loads((tauri_dir / "capabilities" / "default.json").read_text(encoding="utf-8"))
    perms = [str(p).lower() for p in cap.get("permissions", [])]
    assert not any("shell" in p for p in perms), f"Unrestricted shell permission found: {perms}"
    main_rs = (tauri_dir / "src" / "main.rs").read_text(encoding="utf-8")
    assert "unrestricted_shell_enabled: false" in main_rs
    assert "127.0.0.1:" in main_rs
    assert (tauri_dir / "tauri.conf.json").is_file()
    assert (tauri_dir / "Cargo.toml").is_file()
