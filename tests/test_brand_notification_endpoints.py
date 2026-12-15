from unittest.mock import AsyncMock

import httpx
import pytest
from bson import BSON
from mongomock_motor import AsyncMongoMockClient

import server


def test_brand_notification_filter_uses_a_mongodb_compatible_regex():
    # Python and mongomock accept \u escapes, but MongoDB's PCRE2 rejects them.
    # Check the serialized expression actually sent to MongoDB, not just Python's match.
    query = server.notification_query({'id': 'brand', 'role': 'business'})
    wire_query = BSON.encode(query).decode()
    pattern = wire_query['$or'][1]['title']['$not'].pattern
    assert r'\u' not in pattern and r'\U' not in pattern
    assert '’' in pattern


@pytest.mark.asyncio
async def test_brand_notification_list_and_count_return_200_and_match(monkeypatch):
    database = AsyncMongoMockClient()['brand_notification_endpoints']
    monkeypatch.setattr(server, 'db', database)
    monkeypatch.setattr(server, 'recover_missing_address_notifications', AsyncMock())
    monkeypatch.setattr(server, 'enrich_notification_context', AsyncMock())
    await database.in_app_notifications.insert_many([
        {'id': str(index), 'user_id': 'brand', 'title': title, 'created_by': 'system',
         'read': False, 'created_at': '2026-12-14T09:00:00+00:00'}
        for index, title in enumerate([
            'New application received', 'Payment received', 'KYC verified',
            "You've been selected for a campaign!", 'You’ve been selected for a campaign!',
        ])
    ] + [{'id': 'private', 'user_id': 'other', 'title': 'Other account', 'read': False}])
    server.app.dependency_overrides[server.get_current_user] = lambda: {'id': 'brand', 'role': 'business'}
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server.app), base_url='http://test') as client:
            response = await client.get('/api/notifications/my-notifications')
            count = await client.get('/api/notifications/unread-count')
        assert response.status_code == count.status_code == 200
        assert {row['title'] for row in response.json()} == {'New application received', 'Payment received'}
        assert count.json() == {'count': 2, 'user_id': 'brand'}
    finally:
        server.app.dependency_overrides.pop(server.get_current_user, None)
