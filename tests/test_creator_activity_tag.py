from datetime import datetime, timedelta, timezone

import pytest
from fastapi.security import HTTPAuthorizationCredentials
from mongomock_motor import AsyncMongoMockClient
from starlette.requests import Request

import server

NOW = datetime(2026, 12, 23, tzinfo=timezone.utc)


def _seen(days):
    return {"last_active_at": (NOW - timedelta(days=days)).isoformat()}


def test_activity_tag_windows():
    tag = lambda c: server.creator_activity_tag(c, NOW)
    assert tag(_seen(0)) == tag(_seen(7)) == "super_active"
    assert tag(_seen(7.1)) == tag(_seen(30)) == "active"
    assert tag(_seen(30.1)) == ""
    assert tag({}) == "" and tag({"last_active_at": "garbage"}) == ""


def test_directory_view_exposes_only_the_tag():
    now = datetime.now(timezone.utc).isoformat()
    view = server.creator_directory_public_view({"id": "c1", "last_active_at": now}, 0)
    assert view["activity_tag"] == "super_active"
    assert "last_active_at" not in view


@pytest.mark.asyncio
async def test_creator_request_stamps_last_active_once_an_hour(monkeypatch):
    database = AsyncMongoMockClient()["activity"]
    monkeypatch.setattr(server, "db", database)
    await database.users.insert_one({"id": "c1", "role": "creator"})
    await database.users.insert_one({"id": "b1", "role": "business"})
    request = Request({"type": "http", "method": "GET", "path": "/api/auth/me", "headers": []})
    creds = lambda uid, role: HTTPAuthorizationCredentials(scheme="Bearer", credentials=server.create_token(uid, f"{uid}@example.com", role))

    await server.get_current_user(request, creds("c1", "creator"))
    first = (await database.users.find_one({"id": "c1"}))["last_active_at"]
    assert server.creator_activity_tag({"last_active_at": first}) == "super_active"
    await server.get_current_user(request, creds("c1", "creator"))
    assert (await database.users.find_one({"id": "c1"}))["last_active_at"] == first   # throttled

    await server.get_current_user(request, creds("b1", "business"))
    assert "last_active_at" not in await database.users.find_one({"id": "b1"})        # brands untouched


@pytest.mark.asyncio
async def test_admin_user_list_tags_every_creator_including_inactive(monkeypatch):
    monkeypatch.setattr(server, 'db', AsyncMongoMockClient()['admin_activity'])
    rows = await server.enrich_admin_users([
        {"id": "a", "role": "creator", "last_active_at": server.now_iso()},
        {"id": "b", "role": "creator"},
        {"id": "c", "role": "business"},
    ])
    assert [r.get("activity_tag") for r in rows] == ["super_active", "inactive", None]
