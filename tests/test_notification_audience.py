from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient
import server


@pytest.fixture
async def database(monkeypatch):
    db = AsyncMongoMockClient()['notification_audience']
    monkeypatch.setattr(server, 'db', db)
    monkeypatch.setattr(server, 'recover_missing_address_notifications', AsyncMock())
    await db.users.insert_many([{'id': 'creator', 'role': 'creator'}, {'id': 'brand', 'role': 'business'}])
    return db


@pytest.mark.asyncio
async def test_creator_feed_and_count_hide_brand_notices_and_preserve_own_and_admin(database):
    rows = [
        ('brand-route', 'Custom brand wording', '/dashboard/business/campaign/example', None),
        ('brand-query', 'Custom brand wording', '/dashboard/business?campaign=example', None),
        ('brand-title', 'Your brief is approved and live', '/messages', None),
        ('brand-counter', 'Creator sent a counteroffer', '/messages', None),
        ('brand-explicit', 'Custom wording', '/messages', 'business'),
        ('own', 'Payment released', '/withdrawal', 'creator'),
        ('message', 'New message', '/messages', None),
    ]
    for ident, title, link, audience in rows:
        await database.in_app_notifications.insert_one({'id': ident, 'user_id': 'creator', 'title': title,
          'message': '', 'link': link, 'audience_role': audience, 'created_by': 'system', 'read': False})
    await database.in_app_notifications.insert_one({'id': 'admin', 'user_id': 'creator', 'title': 'A team announcement',
      'created_by': 'admin-id', 'read': False})
    # Use the exact registry title, including its emoji, for the legacy event.
    await database.in_app_notifications.update_one({'id': 'brand-title'}, {'$set': {'title': server.NOTIF_EVENTS['brief_approved_private']['title']}})
    result = await server.get_my_notifications({'id': 'creator', 'role': 'creator'})
    assert {n['id'] for n in result} == {'own', 'message', 'admin'}
    assert await server.get_unread_count({'id': 'creator', 'role': 'creator'}) == {'count': 3, 'user_id': 'creator'}


@pytest.mark.asyncio
@pytest.mark.parametrize('event,recipient', [('brief_approved_private', 'creator'), ('payment_released', 'brand')])
async def test_wrong_event_audience_never_reaches_in_app_push_or_email(database, monkeypatch, event, recipient):
    push, email = Mock(), AsyncMock()
    monkeypatch.setattr(server, 'queue_push', push)
    monkeypatch.setattr(server, 'send_email', email)
    await server.notify_event(recipient, event, {'title': 'Private brief', 'amount': 1000})
    assert await database.in_app_notifications.count_documents({}) == 0
    push.assert_not_called()
    email.assert_not_called()


@pytest.mark.asyncio
async def test_direct_brand_destination_is_not_sent_to_creator(database, monkeypatch):
    push = Mock()
    monkeypatch.setattr(server, 'queue_push', push)
    await server.notify_user('creator', 'New bid', 'Review the application', link='/dashboard/business/pending-bids')
    assert await database.in_app_notifications.count_documents({}) == 0
    push.assert_not_called()


@pytest.mark.asyncio
async def test_correct_events_are_stamped_and_delivered(database, monkeypatch):
    monkeypatch.setattr(server, 'queue_push', Mock())
    await server.notify_event('creator', 'content_approved', email=False)
    row = await database.in_app_notifications.find_one({'user_id': 'creator'})
    assert row['audience_role'] == 'creator'


@pytest.mark.asyncio
async def test_creator_cannot_inject_notifications_into_another_account(database):
    with pytest.raises(HTTPException) as exc:
        await server.create_notification('brand', server.InAppNotification(title='Injected', message='Wrong audience'),
                                         {'id': 'creator', 'role': 'creator'})
    assert exc.value.status_code == 403
