"""End-to-end test proving real authorized TLS payload decryption via tshark + SSLKEYLOGFILE."""
from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
import shutil
import ssl
import subprocess

import anyio
import httpx
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.database import Base, get_db
from app.main import app
from app.models import AnalysisJob, AuditLog, CustodyEvent, Role


def _build_real_tls_pcap(tmp_path: Path, secret_body: str) -> tuple[Path, str]:
    """Perform a genuine TLS 1.3 exchange over MemoryBIO and wrap the wire bytes into a PCAP."""
    from scapy.all import Ether, IP, TCP, Raw, wrpcap  # type: ignore

    cert_file = tmp_path / "srv.crt"
    key_file = tmp_path / "srv.key"
    keylog_file = tmp_path / "sslkey.log"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key_file), "-out", str(cert_file),
            "-days", "1", "-subj", "/CN=localhost",
        ],
        check=True, capture_output=True,
    )

    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    cli_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cli_ctx.check_hostname = False
    cli_ctx.verify_mode = ssl.CERT_NONE
    cli_ctx.keylog_filename = str(keylog_file)

    c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = cli_ctx.wrap_bio(c_in, c_out, server_hostname="localhost")
    server = srv_ctx.wrap_bio(s_in, s_out, server_side=True)

    c_ip, s_ip = "10.0.0.10", "10.0.0.20"
    c_port, s_port = 51234, 443
    c_seq, s_seq = 1000, 2000
    pkts = []
    ts = 1700000000.0

    def push_tcp(src_ip, dst_ip, sp, dp, seq, ack, flags, payload=b""):
        nonlocal ts
        pkt = Ether() / IP(src=src_ip, dst=dst_ip) / TCP(sport=sp, dport=dp, seq=seq, ack=ack, flags=flags)
        if payload:
            pkt = pkt / Raw(load=payload)
        pkt.time = ts
        ts += 0.005
        pkts.append(pkt)

    # TCP 3-way handshake
    push_tcp(c_ip, s_ip, c_port, s_port, c_seq, 0, "S")
    c_seq += 1
    push_tcp(s_ip, c_ip, s_port, c_port, s_seq, c_seq, "SA")
    s_seq += 1
    push_tcp(c_ip, s_ip, c_port, s_port, c_seq, s_seq, "A")

    def pump():
        nonlocal c_seq, s_seq
        moved = False
        data = c_out.read()
        if data:
            push_tcp(c_ip, s_ip, c_port, s_port, c_seq, s_seq, "PA", data)
            c_seq += len(data)
            s_in.write(data)
            moved = True
        data = s_out.read()
        if data:
            push_tcp(s_ip, c_ip, s_port, c_port, s_seq, c_seq, "PA", data)
            s_seq += len(data)
            c_in.write(data)
            moved = True
        return moved

    # TLS handshake
    c_done = s_done = False
    for _ in range(25):
        if not c_done:
            try:
                client.do_handshake()
                c_done = True
            except ssl.SSLWantReadError:
                pass
        if not s_done:
            try:
                server.do_handshake()
                s_done = True
            except ssl.SSLWantReadError:
                pass
        moved = pump()
        if c_done and s_done and not moved:
            break
    assert c_done and s_done

    # Encrypted HTTP request + response
    req = b"GET /secret-evidence HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    client.write(req)
    pump()
    received = b""
    while True:
        try:
            received += server.read(4096)
        except ssl.SSLWantReadError:
            break
    assert b"GET /secret-evidence" in received

    resp_body = secret_body.encode("utf-8")
    resp = (
        f"HTTP/1.1 200 OK\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n"
    ).encode("utf-8") + resp_body
    server.write(resp)
    pump()
    cli_rx = b""
    while True:
        try:
            cli_rx += client.read(4096)
        except ssl.SSLWantReadError:
            break
    assert secret_body.encode("utf-8") in cli_rx

    pcap_path = tmp_path / "tls_real.pcap"
    wrpcap(str(pcap_path), pkts)
    return pcap_path, keylog_file.read_text(encoding="utf-8")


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


def test_real_tls_payload_decryption_and_honest_no_key_behavior(tmp_path):
    if not (shutil.which("tshark") and shutil.which("openssl")):
        pytest.skip("tshark or openssl unavailable")

    secret_token = "TOP_SECRET_FORENSIC_TOKEN_98765"
    pcap_path, keylog_text = _build_real_tls_pcap(tmp_path, secret_token)
    assert "CLIENT_TRAFFIC_SECRET_0" in keylog_text or "CLIENT_RANDOM" in keylog_text

    # Keep one secret hex snippet to confirm it is NEVER persisted in DB/audit/custody.
    first_secret_hex = next(
        ln.split()[2] for ln in keylog_text.splitlines() if ln.strip() and not ln.startswith("#")
    )

    async def scenario():
        settings = get_settings()
        old_storage = settings.storage_dir
        settings.storage_dir = str(tmp_path / "vault")
        try:
            async with api_client() as (client, Session):
                u = await client.post("/api/v1/auth/register", json={"email": "net@example.org", "full_name": "Net Examiner", "password": "strong-password-123"})
                h = {"Authorization": f"Bearer {u.json()['access_token']}"}
                case = (await client.post("/api/v1/cases", headers=h, json={"title": "TLS Decrypt Case"})).json()
                up = await client.post(
                    f"/api/v1/cases/{case['id']}/evidence",
                    headers=h,
                    files=[("files", ("tls_real.pcap", pcap_path.read_bytes(), "application/octet-stream"))],
                )
                assert up.status_code == 201, up.text
                ev_id = up.json()[0]["id"]

                # 1. Without key -> honestly stays encrypted, secret never exposed
                no_key = await client.post(f"/api/v1/forensics/network/{ev_id}/decrypt", headers=h)
                assert no_key.status_code == 201, no_key.text
                assert no_key.json()["encrypted_payload_decrypted"] is False
                assert no_key.json()["decryption_status"] == "encrypted_no_key"
                assert secret_token not in str(no_key.json())

                # 2. Malformed keylog -> HTTP 422
                bad_key = await client.post(
                    f"/api/v1/forensics/network/{ev_id}/decrypt",
                    headers=h,
                    data={"keylog_text": "NOT_A_VALID_KEYLOG"},
                )
                assert bad_key.status_code == 422

                # 3. Wrong (non-matching) valid hex keylog -> key_no_match
                fake_keylog = f"CLIENT_RANDOM {'a' * 64} {'b' * 96}\n"
                wrong_key = await client.post(
                    f"/api/v1/forensics/network/{ev_id}/decrypt",
                    headers=h,
                    data={"keylog_text": fake_keylog},
                )
                assert wrong_key.status_code == 201
                assert wrong_key.json()["encrypted_payload_decrypted"] is False
                assert wrong_key.json()["decryption_status"] == "key_no_match"
                assert secret_token not in str(wrong_key.json())

                # 4. Real authorized SSLKEYLOGFILE -> genuine tshark decryption!
                ok = await client.post(
                    f"/api/v1/forensics/network/{ev_id}/decrypt",
                    headers=h,
                    data={"keylog_text": keylog_text},
                )
                assert ok.status_code == 201, ok.text
                data = ok.json()
                assert data["decryption_status"] == "decrypted", data
                assert data["encrypted_payload_decrypted"] is True
                combined_text = str(data["payloads"]) + str(data["decrypted_streams"])
                assert secret_token in combined_text, f"Decrypted secret missing: {combined_text[:600]}"
                assert "GET /secret-evidence" in combined_text

                # 5. Confirm secret key material was NEVER persisted in DB tables
                with Session() as db:
                    all_jobs = str([j.parameters for j in db.scalars(select(AnalysisJob)).all()])
                    all_custody = str([c.event_metadata for c in db.scalars(select(CustodyEvent)).all()])
                    all_audits = str([a.details for a in db.scalars(select(AuditLog)).all()])
                    assert first_secret_hex not in all_jobs
                    assert first_secret_hex not in all_custody
                    assert first_secret_hex not in all_audits
        finally:
            settings.storage_dir = old_storage

    anyio.run(scenario)
