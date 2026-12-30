"""Tests for security headers, auth rate limiting, profile/password management, global search, and activity feed."""
from __future__ import annotations

from contextlib import asynccontextmanager

import anyio
import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app, reset_rate_limits
from app.models import Role


@asynccontextmanager
async def api_client():
    reset_rate_limits()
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
        reset_rate_limits()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def test_security_headers_search_activity_and_account_controls():
    async def scenario():
        async with api_client() as client:
            # 1. Security headers present on responses
            health = await client.get("/api/v1/health")
            assert health.status_code == 200
            assert health.headers.get("x-content-type-options") == "nosniff"
            assert health.headers.get("x-frame-options") == "DENY"
            assert health.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
            assert health.headers.get("permissions-policy") == "camera=(), microphone=(), geolocation=()"

            # 2. Register two isolated users
            a = await client.post("/api/v1/auth/register", json={"email": "alice@example.org", "full_name": "Alice Examiner", "password": "strong-password-123"})
            b = await client.post("/api/v1/auth/register", json={"email": "bob@example.org", "full_name": "Bob Examiner", "password": "strong-password-456"})
            assert a.status_code == 201 and b.status_code == 201
            ha = {"Authorization": f"Bearer {a.json()['access_token']}"}
            hb = {"Authorization": f"Bearer {b.json()['access_token']}"}

            # 3. Profile update & validation
            bad_prof = await client.patch("/api/v1/auth/profile", headers=ha, json={"full_name": "   "})
            assert bad_prof.status_code == 422
            prof = await client.patch("/api/v1/auth/profile", headers=ha, json={"full_name": "Alice Senior Examiner"})
            assert prof.status_code == 200 and prof.json()["full_name"] == "Alice Senior Examiner"

            # 4. Create a second session for Alice, change password, verify old second session is revoked
            a_login2 = await client.post("/api/v1/auth/login", json={"email": "alice@example.org", "password": "strong-password-123"})
            ha2 = {"Authorization": f"Bearer {a_login2.json()['access_token']}"}
            assert (await client.post("/api/v1/auth/change-password", headers=ha, json={"current_password": "wrong-password-1", "new_password": "new-strong-password-789"})).status_code == 400
            assert (await client.post("/api/v1/auth/change-password", headers=ha, json={"current_password": "strong-password-123", "new_password": "strong-password-123"})).status_code == 422
            pw_ok = await client.post("/api/v1/auth/change-password", headers=ha, json={"current_password": "strong-password-123", "new_password": "new-strong-password-789"})
            assert pw_ok.status_code == 200 and pw_ok.json()["other_sessions_revoked"] >= 1
            assert (await client.get("/api/v1/auth/me", headers=ha2)).status_code == 401
            assert (await client.get("/api/v1/auth/me", headers=ha)).status_code == 200

            # 5. Global search is strictly case-scoped (no cross-case leakage)
            ca = (await client.post("/api/v1/cases", headers=ha, json={"title": "TopSecret Phoenix Breach"})).json()
            sa = (await client.get("/api/v1/search?q=Phoenix", headers=ha)).json()
            sb = (await client.get("/api/v1/search?q=Phoenix", headers=hb)).json()
            assert any(c["id"] == ca["id"] for c in sa["cases"])
            assert sb["cases"] == []

            # 6. Activity feed is strictly scoped
            act_a = (await client.get("/api/v1/activity?limit=20", headers=ha)).json()
            act_b = (await client.get("/api/v1/activity?limit=20", headers=hb)).json()
            assert any(ev["case_id"] == ca["id"] for ev in act_a)
            assert all(ev["case_id"] != ca["id"] for ev in act_b)

            # 7. Rate limiter blocks login brute force after threshold with 429 + Retry-After
            reset_rate_limits()
            last_status = None
            last_resp = None
            for _ in range(26):
                last_resp = await client.post("/api/v1/auth/login", json={"email": "alice@example.org", "password": "wrong-attempt-password"})
                last_status = last_resp.status_code
            assert last_status == 429
            assert last_resp is not None and last_resp.headers.get("retry-after") is not None

    anyio.run(scenario)
