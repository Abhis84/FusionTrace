"""Independent and end-to-end tests for all five Phase 3 forensic engines."""
from __future__ import annotations

from contextlib import asynccontextmanager
import hashlib
import plistlib
import shutil
import sqlite3
import struct
import subprocess
import zipfile
from pathlib import Path

import anyio
import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.database import Base, get_db
from app.forensics import get_engine
from app.forensics.memory import MemoryForensicsAdapter
from app.main import app
from app.models import Role


def _build_synthetic_pcap(path: Path) -> None:
    """Create a valid Ethernet/IPv4 PCAP with DNS query, suspicious long DNS, HTTP GET, and port 4444 traffic."""
    def eth_ipv4(src_ip: str, dst_ip: str, proto: int, payload: bytes) -> bytes:
        eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
        src = bytes(int(x) for x in src_ip.split("."))
        dst = bytes(int(x) for x in dst_ip.split("."))
        total_len = 20 + len(payload)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0, 64, proto, 0, src, dst)
        return eth + ip + payload

    def udp(sport: int, dport: int, payload: bytes) -> bytes:
        return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload

    def tcp(sport: int, dport: int, payload: bytes = b"") -> bytes:
        return struct.pack("!HHLLBBHHH", sport, dport, 1, 1, 0x50, 0x18, 65535, 0, 0) + payload

    def dns_query(name: str) -> bytes:
        header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
        return header + qname + struct.pack("!HH", 1, 1)

    packets = [
        eth_ipv4("10.0.0.5", "8.8.8.8", 17, udp(53001, 53, dns_query("example.org"))),
        eth_ipv4("10.0.0.5", "8.8.8.8", 17, udp(53002, 53, dns_query("a" * 30 + ".b" * 1 + ".c.d.e.f.g.evil-test.example"))),
        eth_ipv4("10.0.0.5", "93.184.216.34", 6, tcp(54000, 80, b"GET /beacon HTTP/1.1\r\nHost: example.org\r\nUser-Agent: curl/8.0\r\n\r\n")),
        eth_ipv4("10.0.0.5", "198.51.100.10", 6, tcp(54001, 4444, b"ping")),
    ]
    with path.open("wb") as out:
        out.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for idx, pkt in enumerate(packets):
            out.write(struct.pack("<IIII", 1700000000 + idx, 0, len(pkt), len(pkt)))
            out.write(pkt)


def _build_chromium_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER);
        CREATE TABLE keyword_search_terms (keyword_id INTEGER, url_id INTEGER, term TEXT, normalized_term TEXT);
        CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, current_path TEXT, start_time INTEGER, total_bytes INTEGER, tab_url TEXT);
        CREATE TABLE cookies (host_key TEXT, name TEXT, path TEXT, creation_utc INTEGER, expires_utc INTEGER, last_access_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, encrypted_value BLOB);
    """)
    wk_ts = (1700000000 + 11644473600) * 1_000_000
    conn.execute("INSERT INTO urls VALUES (1, 'https://example.org/search?q=forensics', 'Search', 3, 1, ?)", (wk_ts,))
    conn.execute("INSERT INTO keyword_search_terms VALUES (1, 1, 'digital forensics', 'digital forensics')")
    conn.execute("INSERT INTO downloads VALUES (1, '/tmp/invoice.exe', '/tmp/invoice.exe', ?, 4096, 'http://untrusted.example/invoice.exe')", (wk_ts,))
    conn.execute("INSERT INTO cookies VALUES ('.example.org', 'session_id', '/', ?, ?, ?, 1, 1, X'01020304')", (wk_ts, wk_ts + 3600, wk_ts))
    conn.commit()
    conn.close()


def _build_firefox_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER);
        CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute_id INTEGER, content TEXT, dateAdded INTEGER);
        CREATE TABLE moz_cookies (host TEXT, name TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER);
    """)
    pr_ts = 1700000000 * 1_000_000
    conn.execute("INSERT INTO moz_places VALUES (1, 'https://mozilla.org', 'Mozilla', 2, ?)", (pr_ts,))
    conn.execute("INSERT INTO moz_anno_attributes VALUES (1, 'downloads/destinationFileURI')")
    conn.execute("INSERT INTO moz_annos VALUES (1, 1, 1, 'file:///tmp/drop.ps1', ?)", (pr_ts,))
    conn.execute("INSERT INTO moz_cookies VALUES ('.mozilla.org', 'pref', '/', 1800000000, ?, ?, 1, 1)", (pr_ts, pr_ts))
    conn.commit()
    conn.close()


def test_disk_engine_with_sleuthkit_ext2_fixture(tmp_path):
    if not (shutil.which("mkfs.ext2") and shutil.which("debugfs") and shutil.which("fls")):
        pytest.skip("ext2/TSK tooling not installed")
    img = tmp_path / "synthetic.raw"
    sample = tmp_path / "readme.txt"
    sample.write_text("synthetic evidence file\n", encoding="utf-8")
    evil = tmp_path / "invoice.pdf.exe"
    evil.write_bytes(b"MZfake-pe-header-for-test")
    gone = tmp_path / "removed.txt"
    gone.write_text("deleted synthetic note\n", encoding="utf-8")

    subprocess.run(["truncate", "-s", "2M", str(img)], check=True)
    subprocess.run(["mkfs.ext2", "-F", "-q", str(img)], check=True)
    subprocess.run(["debugfs", "-w", "-R", f"write {sample} readme.txt", str(img)], check=True, capture_output=True)
    subprocess.run(["debugfs", "-w", "-R", f"write {evil} invoice.pdf.exe", str(img)], check=True, capture_output=True)
    subprocess.run(["debugfs", "-w", "-R", f"write {gone} removed.txt", str(img)], check=True, capture_output=True)
    subprocess.run(["debugfs", "-w", "-R", "rm removed.txt", str(img)], check=True, capture_output=True)

    adapter = get_engine("disk")
    assert adapter is not None
    deps = adapter.check_dependencies()
    assert deps["available"] is True
    result = adapter.analyze("case-1", "ev-1", img, "disk_image", "synthetic.raw", {})
    assert result.summary["filesystems_parsed"] >= 1
    assert result.summary["entries_extracted"] >= 2
    assert result.summary["files_hashed"] >= 1
    assert result.summary["suspicious_files"] >= 1
    paths = [a.file_path or "" for a in result.artifacts]
    assert any("readme.txt" in p for p in paths)
    assert any(a.artifact_type == "suspicious_file" and "invoice.pdf.exe" in (a.file_path or "") for a in result.artifacts)
    assert any(a.artifact_type == "deleted_file" and "removed.txt" in (a.file_path or "") for a in result.artifacts)
    assert all(a.evidence_id == "ev-1" and a.source_reference for a in result.artifacts)

    # Also verify real deleted-file recovery via tsk_recover into ZIP archive.
    if shutil.which("tsk_recover"):
        import json
        out_zip = tmp_path / "recovered.zip"
        rec = adapter.recover_deleted_files(img, "ev-1", out_zip)
        assert rec["recovered_count"] >= 1, rec
        assert out_zip.is_file()
        with zipfile.ZipFile(out_zip, "r") as zf:
            names = zf.namelist()
            assert "recovery_manifest.json" in names
            manifest = json.loads(zf.read("recovery_manifest.json").decode("utf-8"))
            assert manifest["recovered_count"] == rec["recovered_count"]
            matched = [n for n in names if "removed.txt" in n]
            assert matched, f"Expected removed.txt in recovered zip, got {names}"
            assert zf.read(matched[0]) == b"deleted synthetic note\n"


def test_network_engine_with_tshark_pcap_fixture(tmp_path):
    if not shutil.which("tshark"):
        pytest.skip("tshark not installed")
    pcap = tmp_path / "synthetic.pcap"
    _build_synthetic_pcap(pcap)
    adapter = get_engine("network")
    assert adapter is not None
    assert adapter.check_dependencies()["available"] is True
    result = adapter.analyze("case-1", "ev-2", pcap, "pcap", "synthetic.pcap", {})
    assert result.summary["packets_analyzed"] == 4
    assert result.summary["dns_queries"] >= 2
    assert result.summary["http_events"] >= 1
    assert result.summary["suspicious_indicators"] >= 2
    assert result.summary["encrypted_payload_decrypted"] is False
    assert result.summary["scapy_enabled"] is True
    assert result.raw_output["scapy_enrichment"]["packets_inspected"] == 4
    assert result.summary["zeek_logs_parsed"], f"Expected Zeek logs parsed, warnings={result.warnings}"
    assert "conn.log" in result.summary["zeek_logs_parsed"]
    assert "dns.log" in result.summary["zeek_logs_parsed"]
    assert adapter.check_dependencies()["missing_optional"] == []
    types = {a.artifact_type for a in result.artifacts}
    assert {"dns_query", "http_request", "network_conversation", "suspicious_network", "zeek_conn", "zeek_dns"} <= types

    # Unit-test Zeek TSV log parser directly.
    zeek_log = tmp_path / "conn.log"
    zeek_log.write_text(
        "#separator \\x09\n#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\n1700000000.5\t10.0.0.5\t93.184.216.34\t80\n",
        encoding="utf-8",
    )
    parsed_zeek = adapter._parse_zeek_log(zeek_log)
    assert len(parsed_zeek) == 1 and parsed_zeek[0]["id.resp_h"] == "93.184.216.34"


def test_browser_engine_chromium_and_firefox_readonly(tmp_path):
    adapter = get_engine("browser")
    assert adapter is not None
    ch_db = tmp_path / "History.sqlite"
    ff_db = tmp_path / "places.sqlite"
    _build_chromium_db(ch_db)
    _build_firefox_db(ff_db)
    ch_before = hashlib.sha256(ch_db.read_bytes()).hexdigest()
    ff_before = hashlib.sha256(ff_db.read_bytes()).hexdigest()

    ch_res = adapter.analyze("case-1", "ev-3", ch_db, "browser_database", "History.sqlite", {})
    assert ch_res.summary["browser_detected"] == "chromium"
    assert ch_res.summary["history"] == 1
    assert ch_res.summary["searches"] == 1
    assert ch_res.summary["downloads"] == 1
    assert ch_res.summary["cookies"] == 1
    assert ch_res.summary["suspicious_downloads"] == 1
    assert hashlib.sha256(ch_db.read_bytes()).hexdigest() == ch_before

    ff_res = adapter.analyze("case-1", "ev-4", ff_db, "browser_database", "places.sqlite", {})
    assert ff_res.summary["browser_detected"] == "firefox"
    assert ff_res.summary["history"] == 1
    assert ff_res.summary["downloads"] == 1
    assert ff_res.summary["cookies"] == 1
    assert hashlib.sha256(ff_db.read_bytes()).hexdigest() == ff_before


def test_memory_engine_honest_dependency_check_and_parser():
    adapter = MemoryForensicsAdapter()
    deps = adapter.check_dependencies()
    if not deps["available"]:
        assert "volatility3 / vol CLI" in deps["missing_required"]
    # Unit-test JSON parser directly against synthetic Volatility 3 rows.
    rows = [
        {"PID": 100, "PPID": 4, "ImageFileName": "WINWORD.EXE", "CreateTime": "2026-12-01T10:00:00Z"},
        {"PID": 200, "PPID": 100, "ImageFileName": "powershell.exe", "CreateTime": "2026-12-01T10:01:00Z"},
    ]
    parsed = adapter.parse_plugin_json("windows.pslist", rows, "case-1", "ev-5", "2.7.0")
    assert any(a.artifact_type == "memory_process" and a.process_id == 200 for a in parsed)
    assert any(a.artifact_type == "suspicious_process" and a.process_id == 200 for a in parsed)


def test_mobile_engine_plist_and_android_zip(tmp_path):
    adapter = get_engine("mobile")
    assert adapter is not None
    # iOS plist fixture
    plist_file = tmp_path / "Info.plist"
    plist_file.write_bytes(plistlib.dumps({"Device Name": "Lab iPhone", "Product Version": "18.0"}))
    plist_res = adapter.analyze("case-1", "ev-6", plist_file, "ios_backup_file", "Info.plist", {})
    assert any(a.artifact_type == "mobile_device_metadata" for a in plist_res.artifacts)

    # Android backup zip containing SQLite call/SMS tables
    db_path = tmp_path / "mmssms.db"
    conn = sqlite3.connect(db_path)
    conn.executescript("CREATE TABLE calls (number TEXT, date INTEGER, duration INTEGER); CREATE TABLE sms (address TEXT, body TEXT, date INTEGER);")
    conn.execute("INSERT INTO calls VALUES ('+15550001111', 1700000000000, 42)")
    conn.execute("INSERT INTO sms VALUES ('+15550002222', 'test message', 1700000005000)")
    conn.commit()
    conn.close()
    zip_path = tmp_path / "android_backup.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.write(db_path, arcname="apps/com.android.providers.telephony/db/mmssms.db")
        zf.writestr("Info.plist", plistlib.dumps({"Product Type": "TestPhone"}))
    zres = adapter.analyze("case-1", "ev-7", zip_path, "mobile_backup_or_archive", "android_backup.zip", {})
    assert zres.summary["call_logs"] == 1
    assert zres.summary["sms_records"] == 1
    assert zres.summary["archive_entries"] == 2


@asynccontextmanager
async def api_client_context(database_path: Path):
    engine = create_engine(f"sqlite:///{database_path}", connect_args={"check_same_thread": False})
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)
    with Session() as db:
        db.add_all([Role(id="r-a", name="administrator"), Role(id="r-i", name="investigator"), Role(id="r-r", name="reviewer")])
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


def test_forensic_api_end_to_end_and_custody(tmp_path):
    async def scenario():
        settings = get_settings()
        old_storage = settings.storage_dir
        settings.storage_dir = str(tmp_path / "forensic-store")
        try:
            db_path = tmp_path / "History.sqlite"
            _build_chromium_db(db_path)
            async with api_client_context(tmp_path / "forensics-api.db") as client:
                owner_reg = await client.post("/api/v1/auth/register", json={"email": "f1@example.org", "full_name": "Forensic Lead", "password": "strong-password-123"})
                other_reg = await client.post("/api/v1/auth/register", json={"email": "f2@example.org", "full_name": "Outsider", "password": "strong-password-456"})
                owner = {"Authorization": f"Bearer {owner_reg.json()['access_token']}"}
                other = {"Authorization": f"Bearer {other_reg.json()['access_token']}"}

                engines = (await client.get("/api/v1/forensics/engines", headers=owner)).json()
                assert {e["engine"] for e in engines} == {"disk", "memory", "network", "browser", "mobile"}

                case = (await client.post("/api/v1/cases", headers=owner, json={"title": "Phase 3 E2E"})).json()
                uploaded = await client.post(
                    f"/api/v1/cases/{case['id']}/evidence",
                    headers=owner,
                    files=[("files", ("History.sqlite", db_path.read_bytes(), "application/octet-stream"))],
                )
                assert uploaded.status_code == 201
                ev_id = uploaded.json()[0]["id"]

                # Trigger browser analysis
                started = await client.post("/api/v1/forensics/browser/analyze", headers=owner, json={"evidence_id": ev_id})
                assert started.status_code == 202
                job_id = started.json()["id"]
                assert (await client.get(f"/api/v1/forensics/jobs/{job_id}", headers=other)).status_code == 404

                job = None
                for _ in range(60):
                    r = await client.get(f"/api/v1/forensics/jobs/{job_id}", headers=owner)
                    assert r.status_code == 200
                    job = r.json()
                    if job["status"] in {"completed", "failed"}:
                        break
                    await anyio.sleep(0.05)
                assert job is not None and job["status"] == "completed", job
                assert job["has_raw_output"] is True

                # Artifacts, export JSON/CSV, raw output
                arts = (await client.get(f"/api/v1/forensics/artifacts?job_id={job_id}", headers=owner)).json()
                assert arts["total"] >= 4
                assert (await client.get(f"/api/v1/forensics/artifacts/export?format=json&job_id={job_id}", headers=owner)).status_code == 200
                csv_resp = await client.get(f"/api/v1/forensics/artifacts/export?format=csv&job_id={job_id}", headers=owner)
                assert csv_resp.status_code == 200 and "browser_history" in csv_resp.text
                assert (await client.get(f"/api/v1/forensics/jobs/{job_id}/raw", headers=owner)).status_code == 200

                # Custody chain records analysis.initiated & analysis.completed and remains valid
                ev_detail = (await client.get(f"/api/v1/evidence/{ev_id}", headers=owner)).json()
                assert ev_detail["custody_valid"] is True
                actions = {e["action"] for e in ev_detail["custody_events"]}
                assert {"analysis.initiated", "analysis.completed"} <= actions
        finally:
            settings.storage_dir = old_storage
    anyio.run(scenario)
