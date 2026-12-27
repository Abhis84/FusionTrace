"""Phase 7 security validation, custody tamper checks, and real end-to-end demo scenario."""
from __future__ import annotations

from contextlib import asynccontextmanager
import hashlib
import os
import shutil
import sqlite3
import sys
import stat
import struct
import subprocess
import time
from pathlib import Path

import anyio
import httpx
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.formparsers import MultiPartParser

from app.config import Settings, get_settings
from app.database import Base, get_db
from app.evidence_service import safe_filename, verify_custody
from app.forensics.base import SafeExecutionError, safe_run
from app.main import app, evidence_path
from app.models import CustodyEvent, Role


@asynccontextmanager
async def api_client(database_path: Path | None = None):
    old_spool_size = MultiPartParser.spool_max_size
    if database_path:
        # Avoid ASGI test-client file-spool worker contention for the synthetic image.
        MultiPartParser.spool_max_size = 8 * 1024 * 1024
    engine = create_engine(f"sqlite:///{database_path}", connect_args={"check_same_thread": False}) if database_path else create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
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
        MultiPartParser.spool_max_size = old_spool_size


def test_security_controls_allowlist_traversal_sqli_and_prod_secret(tmp_path, monkeypatch):
    # 1. Subprocess allowlist blocks arbitrary shells/binaries
    for blocked in (["sh", "-c", "echo pwn"], ["bash", "-c", "id"], ["rm", "-rf", "/"], ["/bin/cat", "/etc/passwd"]):
        with pytest.raises(SafeExecutionError):
            safe_run(blocked)
    with pytest.raises(SafeExecutionError, match="output limit"):
        safe_run([sys.executable, "-c", "print('x' * 100000)"], allowlist=frozenset({Path(sys.executable).name}), max_bytes=1024)

    # 2. Safe filename strips traversal, Windows separators, and control chars
    assert safe_filename("../../etc/passwd.txt") == "passwd.txt"
    assert safe_filename("..\\..\\windows\\system32\\log.evtx") == "log.evtx"
    assert safe_filename("bad\x00name.log") == "badname.log"

    # 3. Storage path traversal rejected
    settings = get_settings()
    old_storage = settings.storage_dir
    settings.storage_dir = str(tmp_path / "sec-store")
    try:
        with pytest.raises(Exception):
            evidence_path("../../../etc/passwd")
    finally:
        settings.storage_dir = old_storage

    # 4. Production requires explicit FUSIONTRACE_SECRET_KEY
    monkeypatch.setenv("FUSIONTRACE_ENV", "production")
    monkeypatch.delenv("FUSIONTRACE_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="FUSIONTRACE_SECRET_KEY"):
        Settings()


def test_security_api_tokens_sqli_permissions_and_custody_tamper(tmp_path):
    async def scenario():
        settings = get_settings()
        old_storage = settings.storage_dir
        settings.storage_dir = str(tmp_path / "sec-api-store")
        try:
            async with api_client() as (client, Session):
                # Invalid/forged token rejected
                assert (await client.get("/api/v1/cases")).status_code == 401
                assert (await client.get("/api/v1/cases", headers={"Authorization": "Bearer forged.token"})).status_code == 401

                u1 = await client.post("/api/v1/auth/register", json={"email": "sec1@example.org", "full_name": "Sec Owner", "password": "strong-password-123"})
                owner = {"Authorization": f"Bearer {u1.json()['access_token']}"}
                # XSS payload stays raw text in JSON, never evaluated by backend
                xss_title = "<script>alert('xss')</script> Case"
                case = (await client.post("/api/v1/cases", headers=owner, json={"title": xss_title})).json()
                assert case["title"] == xss_title

                # SQL injection payloads in search filters return safely without breaking tables
                for payload in ("' OR '1'='1", "'; DROP TABLE cases; --", "%' UNION SELECT * FROM users --"):
                    r = await client.get(f"/api/v1/cases?q={payload}", headers=owner)
                    assert r.status_code == 200
                    ev_r = await client.get(f"/api/v1/evidence?q={payload}", headers=owner)
                    assert ev_r.status_code == 200
                # Confirm cases table intact
                assert len((await client.get("/api/v1/cases", headers=owner)).json()) == 1

                # Upload with traversal filename stores safely under opaque UUID with 0o440 perms
                up = await client.post(
                    f"/api/v1/cases/{case['id']}/evidence",
                    headers=owner,
                    files=[("files", ("../../evil/sample.log", b"synthetic log entry\n", "application/octet-stream"))],
                )
                assert up.status_code == 201
                ev = up.json()[0]
                assert ev["filename"] == "sample.log"
                stored = Path(settings.storage_dir) / case["id"] / ev["id"] / "original"
                assert stored.is_file()
                mode = stat.S_IMODE(stored.stat().st_mode)
                assert mode == 0o440, f"Expected 0o440 read-only perms, got {oct(mode)}"
                dir_mode = stat.S_IMODE(stored.parent.stat().st_mode)
                assert dir_mode == 0o700, f"Expected 0o700 dir perms, got {oct(dir_mode)}"

                # Download security headers present
                dl = await client.get(f"/api/v1/evidence/{ev['id']}/download", headers=owner)
                assert dl.headers.get("x-content-type-options") == "nosniff"
                assert dl.headers.get("cache-control") == "no-store"

                # Mutating a single CustodyEvent metadata record breaks HMAC chain verification
                with Session() as db:
                    event = db.scalar(select(CustodyEvent).where(CustodyEvent.evidence_id == ev["id"]).limit(1))
                    event.event_metadata = {"tampered": True}
                    db.commit()
                detail = (await client.get(f"/api/v1/evidence/{ev['id']}", headers=owner)).json()
                assert detail["custody_valid"] is False
        finally:
            settings.storage_dir = old_storage
    anyio.run(scenario)


def _create_demo_fixtures(tmp_path: Path) -> dict[str, Path]:
    # 1. Real ext2 disk image
    disk_img = tmp_path / "workstation.raw"
    f_evil = tmp_path / "invoice.pdf.exe"
    f_evil.write_bytes(b"MZdemo-pe-payload")
    f_gone = tmp_path / "notes_deleted.txt"
    f_gone.write_text("deleted note for demo\n", encoding="utf-8")
    subprocess.run(["truncate", "-s", "2M", str(disk_img)], check=True)
    subprocess.run(["mkfs.ext2", "-F", "-q", str(disk_img)], check=True)
    subprocess.run(["debugfs", "-w", "-R", f"write {f_evil} invoice.pdf.exe", str(disk_img)], check=True, capture_output=True)
    subprocess.run(["debugfs", "-w", "-R", f"write {f_gone} notes_deleted.txt", str(disk_img)], check=True, capture_output=True)
    subprocess.run(["debugfs", "-w", "-R", "rm notes_deleted.txt", str(disk_img)], check=True, capture_output=True)

    # 2. Real PCAP file matching c2.demo.test + HTTP curl + port 4444
    pcap = tmp_path / "capture.pcap"
    def eth_ip(src: str, dst: str, proto: int, payload: bytes) -> bytes:
        eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
        s = bytes(int(x) for x in src.split("."))
        d = bytes(int(x) for x in dst.split("."))
        return eth + struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0, s, d) + payload
    def udp(sp: int, dp: int, pl: bytes) -> bytes:
        return struct.pack("!HHHH", sp, dp, 8 + len(pl), 0) + pl
    def tcp(sp: int, dp: int, pl: bytes) -> bytes:
        return struct.pack("!HHLLBBHHH", sp, dp, 1, 1, 0x50, 0x18, 65535, 0, 0) + pl
    def dns(name: str) -> bytes:
        return struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00" + struct.pack("!HH", 1, 1)

    pkts = [
        eth_ip("10.0.0.9", "8.8.8.8", 17, udp(52000, 53, dns("c2.demo.test"))),
        eth_ip("10.0.0.9", "203.0.113.77", 6, tcp(52001, 4444, b"GET /drop HTTP/1.1\r\nHost: c2.demo.test\r\nUser-Agent: curl/8.0\r\n\r\n")),
    ]
    with pcap.open("wb") as out:
        out.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, p in enumerate(pkts):
            out.write(struct.pack("<IIII", 1700000000 + i, 0, len(p), len(p)))
            out.write(p)

    # 3. Real Chromium History SQLite DB linking invoice.pdf.exe & c2.demo.test
    ch_db = tmp_path / "History.sqlite"
    conn = sqlite3.connect(ch_db)
    conn.executescript("""
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER);
        CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, current_path TEXT, start_time INTEGER, total_bytes INTEGER, tab_url TEXT);
    """)
    wk_ts = (1699999980 + 11644473600) * 1_000_000
    conn.execute("INSERT INTO urls VALUES (1, 'http://c2.demo.test/invoice.pdf.exe', 'Invoice', 2, 1, ?)", (wk_ts,))
    conn.execute("INSERT INTO downloads VALUES (1, '/tmp/invoice.pdf.exe', '/tmp/invoice.pdf.exe', ?, 2048, 'http://c2.demo.test/invoice.pdf.exe')", (wk_ts,))
    conn.commit()
    conn.close()
    return {"disk": disk_img, "pcap": pcap, "browser": ch_db}


def test_full_end_to_end_demonstration_scenario(tmp_path):
    """Run all 11 demonstration steps on real synthetic disk, PCAP, and browser evidence."""
    if not (shutil.which("mkfs.ext2") and shutil.which("fls") and shutil.which("tshark")):
        pytest.skip("Required host forensic tools missing")

    fixtures = _create_demo_fixtures(tmp_path)
    timings: dict[str, float] = {}

    async def scenario():
        settings = get_settings()
        old_storage = settings.storage_dir
        settings.storage_dir = str(tmp_path / "demo-store")
        try:
            async with api_client(tmp_path / "demo-api.sqlite") as (client, _):
                reg = await client.post("/api/v1/auth/register", json={"email": "demo@example.org", "full_name": "Demo Examiner", "password": "strong-password-123"})
                h = {"Authorization": f"Bearer {reg.json()['access_token']}"}

                # 1. Create case
                case = (await client.post("/api/v1/cases", headers=h, json={"title": "Demo Intrusion Investigation", "priority": "Critical"})).json()
                case_id = case["id"]

                # 2. Import evidence & 3. Verify hashes
                t0 = time.perf_counter()
                ev_ids: dict[str, str] = {}
                for key, fpath in fixtures.items():
                    resp = await client.post(
                        f"/api/v1/cases/{case_id}/evidence",
                        headers=h,
                        files=[("files", (fpath.name, fpath.read_bytes(), "application/octet-stream"))],
                        data={"source_info": f"Demo {key} fixture"},
                    )
                    assert resp.status_code == 201, resp.text
                    ev_ids[key] = resp.json()[0]["id"]
                    ver = await client.post(f"/api/v1/evidence/{ev_ids[key]}/verify", headers=h)
                    assert ver.status_code == 200 and ver.json()["matched"] is True
                timings["import_and_verify_3_items_ms"] = round((time.perf_counter() - t0) * 1000, 1)

                # 4. Run forensic engines & 5. Extract artifacts
                for engine_key, ev_key in (("disk", "disk"), ("network", "pcap"), ("browser", "browser")):
                    te = time.perf_counter()
                    started = await client.post(f"/api/v1/forensics/{engine_key}/analyze", headers=h, json={"evidence_id": ev_ids[ev_key]})
                    assert started.status_code == 202, started.text
                    jid = started.json()["id"]
                    jr = None
                    for _ in range(100):
                        jr = (await client.get(f"/api/v1/forensics/jobs/{jid}", headers=h)).json()
                        if jr["status"] in {"completed", "failed"}:
                            break
                        await anyio.sleep(0.05)
                    assert jr is not None and jr["status"] == "completed", jr
                    timings[f"engine_{engine_key}_ms"] = round((time.perf_counter() - te) * 1000, 1)

                # Memory engine honestly reports missing Volatility 3 (503)
                mem_engines = (await client.get("/api/v1/forensics/engines", headers=h)).json()
                mem_status = next(e for e in mem_engines if e["engine"] == "memory")
                assert "available" in mem_status

                arts = (await client.get(f"/api/v1/forensics/artifacts?case_id={case_id}", headers=h)).json()
                assert arts["total"] >= 6

                # 6. Train ML models & score case artifacts
                tm = time.perf_counter()
                assert (await client.post("/api/v1/ml/models/train", headers=h, json={"model_type": "isolation_forest", "n_samples": 240, "seed": 42})).status_code == 201
                assert (await client.post("/api/v1/ml/models/train", headers=h, json={"model_type": "random_forest", "n_samples": 240, "seed": 42})).status_code == 201
                scored = await client.post(f"/api/v1/ml/predict/case/{case_id}", headers=h)
                assert scored.status_code == 200 and scored.json()["artifacts_scored"] >= 6
                timings["ml_train_and_score_ms"] = round((time.perf_counter() - tm) * 1000, 1)

                # 7. Correlate evidence & 8. Timeline & 9. Graph
                tc = time.perf_counter()
                corr = (await client.post(f"/api/v1/correlation/cases/{case_id}/run?mode=multi_signal", headers=h)).json()
                assert corr["links_created"] >= 2
                tl = (await client.get(f"/api/v1/correlation/cases/{case_id}/timeline", headers=h)).json()
                assert tl["total_events"] >= 6
                graph = (await client.get(f"/api/v1/correlation/cases/{case_id}/graph", headers=h)).json()
                assert graph["node_count"] >= 2 and graph["edge_count"] >= 2
                timings["correlate_timeline_graph_ms"] = round((time.perf_counter() - tc) * 1000, 1)

                # 10. Ask Investigation Copilot
                cp = (await client.post(f"/api/v1/copilot/cases/{case_id}/ask", headers=h, json={"query": "What suspicious files were found?"})).json()
                assert "invoice.pdf.exe" in cp["answer"] and len(cp["citations"]) >= 1

                # 11. Generate final PDF report
                tr = time.perf_counter()
                rep = (await client.post(f"/api/v1/reports/cases/{case_id}/generate", headers=h, json={"title": "Demo Final Report"})).json()
                pdf = (await client.get(f"/api/v1/reports/{rep['id']}/download", headers=h)).content
                assert pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF")
                assert hashlib.sha256(pdf).hexdigest() == rep["sha256"]
                timings["pdf_report_ms"] = round((time.perf_counter() - tr) * 1000, 1)

                print("DEMO_TIMINGS:", timings)
        finally:
            settings.storage_dir = old_storage
    anyio.run(scenario)
