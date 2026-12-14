from unittest.mock import AsyncMock

import httpx
import pytest
from mongomock_motor import AsyncMongoMockClient
import server


@pytest.mark.asyncio
async def test_each_creator_and_brand_can_only_read_and_count_their_own_notifications(monkeypatch):
    db = AsyncMongoMockClient()['notification_account_isolation']
    monkeypatch.setattr(server, 'db', db)
    monkeypatch.setattr(server, 'recover_missing_address_notifications', AsyncMock())
    accounts = [{'id': ident, 'role': role} for role in ('creator', 'business') for ident in (role + '-one', role + '-two')]
    await db.users.insert_many(accounts)
    await db.in_app_notifications.insert_many([
        {'id': user['id'] + '-notice', 'user_id': user['id'], 'title': 'Private account update',
         'message': 'For this account only', 'created_by': 'system', 'read': False} for user in accounts])
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server.app), base_url='http://test') as client:
            for user in accounts:
                server.app.dependency_overrides[server.get_current_user] = lambda user=user: user
                feed = await client.get('/api/notifications/my-notifications')
                count = await client.get('/api/notifications/unread-count')
                assert feed.status_code == count.status_code == 200
                assert [row['user_id'] for row in feed.json()] == [user['id']]
                assert count.json() == {'count': 1, 'user_id': user['id']}
                assert 'no-store' in feed.headers['cache-control']
                assert 'authorization' in count.headers['vary'].lower()
    finally:
        server.app.dependency_overrides.pop(server.get_current_user, None)
