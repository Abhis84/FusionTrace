"""Unit, research evaluation, and API E2E tests for Phase 5."""
from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import anyio
import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.correlation import (
    build_evidence_graph,
    build_unified_timeline,
    correlate_artifacts,
    find_shortest_path,
    reconstruct_incident,
    run_correlation_benchmark,
)
from app.database import Base, get_db
from app.main import app
from app.models import AnalysisJob, Artifact, Case, Evidence, Role, User


@dataclass
class FakeArt:
    id: str
    evidence_id: str
    source_type: str
    artifact_type: str
    timestamp: datetime | None
    original_timestamp: str | None = None
    normalized_utc_timestamp: str | None = None
    file_path: str | None = None
    hash_value: str | None = None
    process_id: int | None = None
    ip_address: str | None = None
    extraction_tool: str = "test"
    source_reference: str = "ref"
    raw_metadata: dict = field(default_factory=dict)


def test_temporal_proximity_alone_cannot_create_strong_link():
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    a = FakeArt("1", "ev1", "disk", "file_entry", t0, t0.isoformat(), t0.isoformat(), file_path="/home/user/notes.txt", hash_value="111")
    b = FakeArt("2", "ev2", "network", "dns_query", t0 + timedelta(seconds=5), (t0 + timedelta(seconds=5)).isoformat(), (t0 + timedelta(seconds=5)).isoformat(), raw_metadata={"query": "unrelated.example"})
    links = correlate_artifacts([a, b], mode="multi_signal")
    assert len(links) == 1
    assert links[0]["relationship_type"] == "temporal_proximity"
    assert links[0]["strength_category"] == "unverified_hypothesis"
    assert links[0]["confidence_score"] < 0.55
    assert "does NOT establish causality" in links[0]["limitations"]


def test_multi_signal_graph_timeline_and_reconstruction():
    t0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    arts = [
        FakeArt("a1", "evb", "browser", "browser_download", t0, t0.isoformat(), t0.isoformat(), file_path="/tmp/drop.exe", hash_value="deadbeef", raw_metadata={"source_url": "http://c2.example/drop.exe"}),
        FakeArt("a2", "evd", "disk", "suspicious_file", t0 + timedelta(seconds=10), (t0 + timedelta(seconds=10)).isoformat(), (t0 + timedelta(seconds=10)).isoformat(), file_path="/tmp/drop.exe", hash_value="deadbeef", raw_metadata={"mtime": 200, "crtime": 300}),
        FakeArt("a3", "evm", "memory", "suspicious_process", t0 + timedelta(seconds=20), "2026-12-01T12:00:20", (t0 + timedelta(seconds=20)).isoformat(), file_path="drop.exe", process_id=500),
        FakeArt("a4", "evn", "network", "dns_query", t0 + timedelta(seconds=25), (t0 + timedelta(seconds=25)).isoformat(), (t0 + timedelta(seconds=25)).isoformat(), raw_metadata={"query": "c2.example"}),
    ]
    links = correlate_artifacts(arts, mode="multi_signal")
    assert any(l["strength_category"] == "direct_match" and l["relationship_type"] == "hash_match" for l in links)
    assert any(l["relationship_type"] == "domain_match" for l in links)

    # Convert to simple attribute objects for graph/timeline/reconstruction
    @dataclass
    class FakeLink:
        id: str
        source_artifact_id: str
        target_artifact_id: str
        relationship_type: str
        strength_category: str
        confidence_score: float
        matching_attributes: list
        explanation: str
        limitations: str

    link_objs = [
        FakeLink(f"l{i}", l["source_artifact_id"], l["target_artifact_id"], l["relationship_type"], l["strength_category"], l["confidence_score"], l["matching_attributes"], l["explanation"], l["limitations"])
        for i, l in enumerate(links)
    ]
    graph = build_evidence_graph(arts, link_objs)
    assert graph["node_count"] == 4 and graph["edge_count"] >= 3 and graph["component_count"] == 1
    path = find_shortest_path(link_objs, "a1", "a4")
    assert path["found"] is True and path["hops"] == 1

    timeline = build_unified_timeline(arts, link_objs)
    assert timeline["ambiguous_count"] >= 1  # a3 lacked explicit timezone
    assert timeline["conflict_count"] >= 1   # a2 had mtime < crtime

    recon = reconstruct_incident(arts, link_objs)
    assert recon["stages_observed"] == 4 and recon["stages_total"] == 5
    missing = [s for s in recon["stages"] if s["status"] == "missing"]
    assert len(missing) == 1 and missing[0]["stage"] == "related_activity"


def test_controlled_ground_truth_benchmark_results():
    bench = run_correlation_benchmark()
    by_mode = {r["mode"]: r for r in bench["results"]}
    assert by_mode["independent"]["f1_score"] == 0.0
    assert by_mode["rule_based"]["precision"] == 1.0
    assert by_mode["multi_signal"]["f1_score"] >= by_mode["rule_based"]["f1_score"]
    assert by_mode["multi_signal"]["recall"] > by_mode["rule_based"]["recall"]
    assert by_mode["multi_signal"]["false_relationship_rate"] == 0.0
    assert by_mode["multi_signal"]["timeline_ordering_accurate"] is True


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


def test_correlation_api_end_to_end():
    async def scenario():
        async with api_client() as (client, Session):
            u1 = await client.post("/api/v1/auth/register", json={"email": "c1@example.org", "full_name": "Corr Lead", "password": "strong-password-123"})
            u2 = await client.post("/api/v1/auth/register", json={"email": "c2@example.org", "full_name": "Outsider", "password": "strong-password-456"})
            owner = {"Authorization": f"Bearer {u1.json()['access_token']}"}
            other = {"Authorization": f"Bearer {u2.json()['access_token']}"}
            case = (await client.post("/api/v1/cases", headers=owner, json={"title": "Correlation E2E"})).json()

            # Seed multi-source artifacts directly in DB for deterministic API testing
            t0 = datetime(2026, 12, 1, 14, 0, 0, tzinfo=timezone.utc)
            with Session() as db:
                user_id = u1.json()["user"]["id"]
                ev = Evidence(id="ev-corr-1", case_id=case["id"], original_filename="multi.zip", evidence_type="mobile_backup_or_archive", size_bytes=100, sha256="abc", sha512="def", uploaded_by=user_id)
                job = AnalysisJob(id="job-corr-1", case_id=case["id"], evidence_id=ev.id, engine="browser", status="completed", requested_by=user_id)
                a1 = Artifact(id="art-1", case_id=case["id"], evidence_id=ev.id, job_id=job.id, artifact_type="browser_download", source_type="browser", timestamp=t0, original_timestamp=t0.isoformat(), normalized_utc_timestamp=t0.isoformat(), file_path="/tmp/beacon.exe", hash_value="f00dbabe", raw_metadata={"source_url": "http://bad.test/beacon.exe"}, source_reference="ev:dl:1")
                a2 = Artifact(id="art-2", case_id=case["id"], evidence_id=ev.id, job_id=job.id, artifact_type="suspicious_file", source_type="disk", timestamp=t0 + timedelta(seconds=15), original_timestamp=(t0 + timedelta(seconds=15)).isoformat(), normalized_utc_timestamp=(t0 + timedelta(seconds=15)).isoformat(), file_path="/tmp/beacon.exe", hash_value="f00dbabe", source_reference="ev:disk:1")
                a3 = Artifact(id="art-3", case_id=case["id"], evidence_id=ev.id, job_id=job.id, artifact_type="dns_query", source_type="network", timestamp=t0 + timedelta(seconds=30), original_timestamp=(t0 + timedelta(seconds=30)).isoformat(), normalized_utc_timestamp=(t0 + timedelta(seconds=30)).isoformat(), raw_metadata={"query": "bad.test"}, source_reference="ev:net:1")
                db.add_all([ev, job, a1, a2, a3])
                db.commit()

            run = await client.post(f"/api/v1/correlation/cases/{case['id']}/run?mode=multi_signal", headers=owner)
            assert run.status_code == 200 and run.json()["links_created"] >= 2
            assert run.json()["reconstruction"]["stages_observed"] == 3

            assert (await client.get(f"/api/v1/correlation/cases/{case['id']}/links", headers=other)).status_code == 404
            graph = (await client.get(f"/api/v1/correlation/cases/{case['id']}/graph", headers=owner)).json()
            assert graph["node_count"] == 3 and graph["edge_count"] >= 2

            path = (await client.get(f"/api/v1/correlation/cases/{case['id']}/graph/path?source_id=art-2&target_id=art-3", headers=owner)).json()
            assert path["found"] is True and path["hops"] == 2

            tl = (await client.get(f"/api/v1/correlation/cases/{case['id']}/timeline", headers=owner)).json()
            assert tl["total_events"] == 3 and "causality" in tl["disclaimer"]

            bench = (await client.get("/api/v1/correlation/evaluation", headers=owner)).json()
            assert len(bench["results"]) == 3

            dash = (await client.get("/api/v1/dashboard", headers=owner)).json()
            assert dash["correlated_artifacts"] == run.json()["links_created"]
    anyio.run(scenario)
