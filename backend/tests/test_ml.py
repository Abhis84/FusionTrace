"""Unit and API end-to-end tests for Phase 4 AI/ML Forensic Intelligence Engine."""
from __future__ import annotations

from contextlib import asynccontextmanager
import sqlite3
from pathlib import Path

import anyio
import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.database import Base, get_db
from app.main import app
from app.ml import (
    DatasetPreprocessor,
    FEATURE_NAMES,
    IsolationForestModel,
    RandomForestModel,
    compute_risk,
    evaluate_binary,
    generate_synthetic_forensics,
    load_model_instance,
    save_model_instance,
)
from app.ml.dataset import deduplicate_rows, stratified_split
from app.models import Role


def test_preprocessing_dedup_leakage_and_invalid_inputs():
    rows, labels = generate_synthetic_forensics(n_samples=120, seed=7)
    # Add an exact duplicate and a missing value row.
    rows_dup = rows + [dict(rows[0])]
    labels_dup = labels + [labels[0]]
    clean_rows, clean_labels, removed = deduplicate_rows(rows_dup, labels_dup)
    assert removed >= 1
    assert len(clean_rows) == len(clean_labels)

    train_r, train_y, test_r, test_y = stratified_split(clean_rows, clean_labels, test_ratio=0.25, seed=7)
    assert len(train_r) > 0 and len(test_r) > 0
    assert set(train_y) == {0, 1} and set(test_y) == {0, 1}

    prep = DatasetPreprocessor(FEATURE_NAMES).fit(train_r)
    # Missing feature should be imputed with train median (no crash).
    vec, imputed, missing = prep.transform_row({"network_conn_count": None, "dns_query_count": 5}, scale=True)
    assert len(vec) == len(FEATURE_NAMES)
    assert "network_conn_count" in missing
    assert "process_spawn_count" in missing
    assert imputed["dns_query_count"] == 5.0

    # Non-numeric input must be rejected.
    with pytest.raises(ValueError):
        prep.transform_row({"network_conn_count": "not-a-number"})

    # Invalid label must be rejected.
    with pytest.raises(ValueError):
        stratified_split(clean_rows[:10], [2] * 10)


def test_isolation_forest_and_random_forest_train_save_load_explain(tmp_path):
    settings = get_settings()
    old_storage = settings.storage_dir
    settings.storage_dir = str(tmp_path / "ml-store")
    try:
        rows, labels = generate_synthetic_forensics(n_samples=300, seed=42)
        rows, labels, _ = deduplicate_rows(rows, labels)
        train_r, train_y, test_r, test_y = stratified_split(rows, labels, test_ratio=0.25, seed=42)

        # Isolation Forest
        prep_if = DatasetPreprocessor(FEATURE_NAMES).fit(train_r)
        if_model = IsolationForestModel(n_estimators=50, max_samples=64, contamination=0.22, seed=42)
        if_model.fit(prep_if.transform(train_r, scale=True), prep_if)
        if_ref = save_model_instance("if-test", if_model)
        if_loaded = load_model_instance(if_ref)
        if_preds = [1 if if_loaded.predict_one(r)["label"] == "anomaly" else 0 for r in test_r]
        if_metrics = evaluate_binary(test_y, if_preds)
        assert if_metrics["accuracy"] > 0.70

        suspicious_sample = {
            "process_spawn_count": 12,
            "suspicious_parent_child_flag": 1,
            "network_conn_count": 90,
            "unique_dst_ports": 10,
            "high_risk_port_flag": 1,
            "dns_query_count": 40,
            "max_dns_query_len": 85,
            "http_suspicious_ua_flag": 1,
            "file_event_count": 15,
            "deleted_file_flag": 1,
            "suspicious_extension_flag": 1,
            "off_hours_activity_flag": 1,
        }
        if_exp = if_loaded.predict_one(suspicious_sample)
        assert if_exp["label"] == "anomaly"
        assert len(if_exp["feature_contributions"]) > 0

        # Random Forest
        prep_rf = DatasetPreprocessor(FEATURE_NAMES).fit(train_r)
        rf_model = RandomForestModel(n_estimators=30, max_depth=8, seed=42)
        rf_model.fit(prep_rf.transform(train_r, scale=False), train_y, prep_rf)
        rf_ref = save_model_instance("rf-test", rf_model)
        rf_loaded = load_model_instance(rf_ref)
        rf_preds = [1 if rf_loaded.predict_one(r)["label"] == "suspicious" else 0 for r in test_r]
        rf_metrics = evaluate_binary(test_y, rf_preds)
        assert rf_metrics["f1_score"] > 0.85
        assert abs(sum(rf_loaded.feature_importances.values()) - 1.0) < 0.02

        rf_exp = rf_loaded.predict_one(suspicious_sample)
        assert rf_exp["label"] == "suspicious"
        risk_score, risk_cat, rule_hits = compute_risk(rf_exp["model_score"], suspicious_sample, rf_exp["label"])
        assert risk_cat in {"High", "Critical"} and risk_score >= 60.0 and len(rule_hits) > 0
    finally:
        settings.storage_dir = old_storage


def _make_chromium_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER);
        CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, current_path TEXT, start_time INTEGER, total_bytes INTEGER, tab_url TEXT);
    """)
    wk_ts = (1700000000 + 11644473600) * 1_000_000
    conn.execute("INSERT INTO urls VALUES (1, 'https://example.org', 'Example', 2, 1, ?)", (wk_ts,))
    conn.execute("INSERT INTO downloads VALUES (1, '/tmp/payload.exe', '/tmp/payload.exe', ?, 2048, 'http://bad.example/payload.exe')", (wk_ts,))
    conn.commit()
    conn.close()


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


def test_ml_api_lifecycle_and_case_artifact_scoring(tmp_path):
    async def scenario():
        settings = get_settings()
        old_storage = settings.storage_dir
        settings.storage_dir = str(tmp_path / "ml-api-store")
        try:
            db_path = tmp_path / "History.sqlite"
            _make_chromium_db(db_path)
            async with api_client() as client:
                u1 = await client.post("/api/v1/auth/register", json={"email": "ml1@example.org", "full_name": "ML Analyst", "password": "strong-password-123"})
                u2 = await client.post("/api/v1/auth/register", json={"email": "ml2@example.org", "full_name": "Outsider", "password": "strong-password-456"})
                owner = {"Authorization": f"Bearer {u1.json()['access_token']}"}
                other = {"Authorization": f"Bearer {u2.json()['access_token']}"}

                status = (await client.get("/api/v1/ml/status", headers=owner)).json()
                assert "datasets" in status and len(status["datasets"]) >= 5

                # Unavailable xgboost fails honestly with 503.
                xgb = await client.post("/api/v1/ml/models/train", headers=owner, json={"model_type": "xgboost"})
                assert xgb.status_code == 503

                # Train v1 Isolation Forest and v1 Random Forest + v2 Random Forest
                if_v1 = await client.post("/api/v1/ml/models/train", headers=owner, json={"model_type": "isolation_forest", "n_samples": 240, "seed": 42})
                rf_v1 = await client.post("/api/v1/ml/models/train", headers=owner, json={"model_type": "random_forest", "n_samples": 240, "seed": 42})
                rf_v2 = await client.post("/api/v1/ml/models/train", headers=owner, json={"model_type": "random_forest", "n_samples": 240, "seed": 99})
                assert if_v1.status_code == rf_v1.status_code == rf_v2.status_code == 201
                assert rf_v2.json()["version"] == "v2" and rf_v2.json()["status"] == "active"

                # Re-activate v1
                reactivated = await client.post(f"/api/v1/ml/models/{rf_v1.json()['id']}/activate", headers=owner)
                assert reactivated.status_code == 200 and reactivated.json()["status"] == "active"

                # Custom prediction with missing features imputed
                custom = await client.post("/api/v1/ml/predict/custom", headers=owner, json={"model_type": "random_forest", "features": {"high_risk_port_flag": 1, "network_conn_count": 100}})
                assert custom.status_code == 200
                assert "NOT proof of malicious activity" in custom.json()["explanation"]
                assert len(custom.json()["missing_features_imputed"]) > 0

                # Upload + analyze real Chromium DB, then score artifacts
                case = (await client.post("/api/v1/cases", headers=owner, json={"title": "ML Case"})).json()
                up = await client.post(f"/api/v1/cases/{case['id']}/evidence", headers=owner, files=[("files", ("History.sqlite", db_path.read_bytes(), "application/octet-stream"))])
                ev_id = up.json()[0]["id"]
                job_resp = await client.post("/api/v1/forensics/browser/analyze", headers=owner, json={"evidence_id": ev_id})
                job_id = job_resp.json()["id"]
                for _ in range(60):
                    jr = (await client.get(f"/api/v1/forensics/jobs/{job_id}", headers=owner)).json()
                    if jr["status"] in {"completed", "failed"}:
                        break
                    await anyio.sleep(0.05)

                scored = await client.post(f"/api/v1/ml/predict/case/{case['id']}", headers=owner)
                assert scored.status_code == 200 and scored.json()["artifacts_scored"] >= 2
                assert scored.json()["predictions_created"] == scored.json()["artifacts_scored"] * 2

                # Outsider cannot read or score case
                assert (await client.post(f"/api/v1/ml/predict/case/{case['id']}", headers=other)).status_code == 404
                preds = (await client.get(f"/api/v1/ml/predictions?case_id={case['id']}", headers=owner)).json()
                assert len(preds) >= 4
                assert all(p["evidence_id"] == ev_id and p["source_reference"] for p in preds)
        finally:
            settings.storage_dir = old_storage
    anyio.run(scenario)
