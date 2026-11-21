"""Inviting an email that already has a creator account fails at INVITE time (the brand sees it),
not later on the accept page after the invitee typed a password. Runs the real routes in memory."""
import pytest

pytest.importorskip("mongomock_motor")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402
from mongomock_motor import AsyncMongoMockClient  # noqa: E402

import server  # noqa: E402


def test_invite_rejects_existing_creator_email_but_allows_new_email(monkeypatch):
    monkeypatch.setenv("RESEND_API_KEY", "")
    monkeypatch.setattr(server, "db", AsyncMongoMockClient()["team_invite"])
    client = TestClient(server.app, follow_redirects=False)

    def signup(email, role, i):
        r = client.post("/api/auth/signup", json={"email": email, "password": "Passw0rd!x", "role": role,
                                                  "phone": f"98765{48000 + i}", "dial_code": "+91", "name": f"T{i}"})
        assert r.status_code < 300, r.text
        return r.json()["token"]

    brand_t = signup("owner@example.com", "business", 1)
    signup("creator@example.com", "creator", 2)
    hdr = {"Authorization": f"Bearer {brand_t}"}

    r = client.post("/api/business/settings/team/invite", headers=hdr, json={"email": "creator@example.com", "role": "member"})
    assert r.status_code == 409 and "already has a UGCad account" in r.json()["detail"]

    r = client.post("/api/business/settings/team/invite", headers=hdr, json={"email": "new.person@example.com", "role": "member"})
    assert r.status_code == 200, r.text
