from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from mongomock_motor import AsyncMongoMockClient

import server
from admin_notification_access import admin_can_receive, notification_capability, notification_destination
from support_tickets import make_support_router


@pytest.fixture
async def desk(monkeypatch):
    db = AsyncMongoMockClient()['support']
    monkeypatch.setattr(server, 'db', db)
    await server.ensure_indexes()
    actor = {'id': 'creator', 'role': 'creator', 'full_name': 'Test Creator'}
    async def current():
        return actor
    async def context(deal_id, user):
        if deal_id != 'my-deal' or user['id'] not in ['creator', 'brand']:
            raise HTTPException(403, 'Not your deal')
        return {'campaign': {'id': 'campaign', 'title': 'Test campaign'}}
    notify = AsyncMock()
    app = FastAPI()
    app.include_router(make_support_router(lambda: db, current, context, notify, server.notify_admins))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        yield db, actor, client, notify


async def create(client, **overrides):
    data = {'subject': 'Shipment help', 'message': 'Where is my product?', 'deal_id': 'my-deal', 'request_id': 'create-request-1'}
    data.update(overrides)
    return await client.post('/support/tickets', json=data)


def become(actor, **fields):
    actor.clear()
    actor.update(fields)


async def test_private_tickets_are_idempotent_and_do_not_change_the_order(desk):
    db, actor, client, _ = desk
    first = await create(client)
    assert first.status_code == 200
    ticket = first.json()['ticket']
    assert ticket['campaign_name'] == 'Test campaign'
    second = await create(client)
    assert second.json()['ticket']['id'] == ticket['id']
    assert not second.json()['created']
    assert await db.support_tickets.count_documents({}) == 1
    assert await db.support_messages.count_documents({}) == 1
    for collection in ['messages', 'deal_action_cards', 'chat_action_cards', 'escrow', 'disputes']:
        assert await db[collection].count_documents({}) == 0
    for outsider in [{'id': 'other', 'role': 'creator'}, {'id': 'brand', 'role': 'business'}]:
        become(actor, **outsider)
        assert (await client.get('/support/tickets')).json() == []
        assert (await client.get('/support/tickets/' + ticket['id'])).status_code == 404
        assert (await client.post(f"/support/tickets/{ticket['id']}/messages", json={'message': 'Hi', 'request_id': 'foreign-message'})).status_code == 404


async def test_existing_open_deal_ticket_keeps_new_message_without_duplicates(desk):
    db, _, client, _ = desk
    original = (await create(client)).json()['ticket']
    response = await create(client, request_id='different-request', message='Another question')
    assert response.json()['ticket']['id'] == original['id']
    await create(client, request_id='different-request', message='Another question')
    assert await db.support_messages.count_documents({}) == 2


async def test_cannot_link_a_ticket_to_someone_elses_deal(desk):
    db, _, client, _ = desk
    assert (await create(client, deal_id='foreign-deal')).status_code == 403
    assert await db.support_tickets.count_documents({}) == 0


async def test_admin_reply_reads_and_resolution_notify_requester(desk):
    db, actor, client, notify = desk
    ticket_id = (await create(client)).json()['ticket']['id']
    become(actor, id='ops', role='admin', admin_role='ops_regular', full_name='Support Agent')
    assert (await client.get('/support/tickets')).json()[0]['unread']
    thread = (await client.get(f'/support/tickets/{ticket_id}')).json()
    assert thread['can_reply']
    await client.post(f'/support/tickets/{ticket_id}/read', params={'message_id': thread['messages'][-1]['id']})
    assert not (await client.get('/support/tickets')).json()[0]['unread']
    for _ in range(2):
        result = await client.post(f'/support/tickets/{ticket_id}/messages', json={'message': 'We are checking.', 'request_id': 'reply-request-1'})
        assert result.status_code == 200
    assert await db.support_messages.count_documents({}) == 2
    assert notify.await_count == 1
    assert notify.call_args.args[:2] == ('creator', 'Support replied')
    assert (await client.patch(f'/support/tickets/{ticket_id}', json={'status': 'closed'})).status_code == 200
    assert notify.await_count == 2
    await client.patch(f'/support/tickets/{ticket_id}', json={'status': 'closed'})
    assert notify.await_count == 2
    become(actor, id='creator', role='creator')
    assert (await client.get('/support/tickets')).json()[0]['unread']
    assert (await client.post(f'/support/tickets/{ticket_id}/messages', json={'message': 'Hello', 'request_id': 'late-request-1'})).status_code == 409
    assert (await create(client)).json()['ticket']['id'] == ticket_id  # Original request remains idempotent after close.
    new_ticket = (await create(client, request_id='next-ticket-request')).json()['ticket']['id']
    assert new_ticket != ticket_id


@pytest.mark.parametrize('admin,expected,reply', [
    ({'admin_role': 'finance'}, 403, False),
    ({'admin_role': 'sales'}, 403, False),
    ({'admin_role': 'custom', 'admin_caps': ['manage_support'], 'admin_scope': 'business'}, 403, False),
    ({'admin_role': 'custom', 'admin_caps': ['manage_support'], 'admin_scope': 'creator', 'admin_cap_modes': {'manage_support': 'view'}}, 200, False),
    ({'admin_role': 'custom', 'admin_caps': ['manage_support'], 'admin_scope': 'creator'}, 200, True),
])
async def test_admin_capability_scope_and_view_only_are_enforced(desk, admin, expected, reply):
    _, actor, client, _ = desk
    ticket_id = (await create(client)).json()['ticket']['id']
    become(actor, id='limited', role='admin', **admin)
    response = await client.get(f'/support/tickets/{ticket_id}')
    assert response.status_code == expected
    if expected == 200:
        assert response.json()['can_reply'] == reply
    response = await client.post(f'/support/tickets/{ticket_id}/messages', json={'message': 'Reply', 'request_id': 'permission-reply'})
    assert response.status_code == (200 if reply else 403)
    if admin.get('admin_scope') == 'business':
        assert (await client.get('/support/tickets')).json() == []


async def test_brand_can_raise_ticket_and_creator_cannot_close_it(desk):
    _, actor, client, _ = desk
    become(actor, id='brand', role='business', full_name='Test Brand')
    ticket_id = (await create(client)).json()['ticket']['id']
    assert (await client.get(f'/support/tickets/{ticket_id}')).json()['ticket']['requester_role'] == 'business'
    assert (await client.patch(f'/support/tickets/{ticket_id}', json={'status': 'closed'})).status_code == 403


async def test_message_pagination_never_mixes_threads(desk):
    db, actor, client, _ = desk
    ticket_id = (await create(client)).json()['ticket']['id']
    await db.support_messages.insert_many([{'id': f'm-{i:03}', 'ticket_id': ticket_id, 'sender_id': actor['id'], 'message': str(i), 'created_at': f'2026-12-12T00:00:{i:03}'} for i in range(120)])
    first = (await client.get(f'/support/tickets/{ticket_id}')).json()
    assert len(first['messages']) == 50 and first['has_more']
    second = (await client.get(f'/support/tickets/{ticket_id}', params={'before': first['messages'][0]['id']})).json()
    assert len(second['messages']) == 50
    assert not {m['id'] for m in first['messages']} & {m['id'] for m in second['messages']}
    assert (await client.get(f'/support/tickets/{ticket_id}', params={'before': 'foreign-message'})).status_code == 400


async def test_admin_fanout_and_reads_respect_current_role_permissions(desk):
    db, _, client, _ = desk
    admins = [
        {'id': 'founder', 'role': 'admin', 'admin_role': 'founder'},
        {'id': 'ops', 'role': 'admin', 'admin_role': 'ops_regular'},
        {'id': 'finance', 'role': 'admin', 'admin_role': 'finance'},
        {'id': 'creator-support', 'role': 'admin', 'admin_role': 'custom', 'admin_caps': ['manage_support'], 'admin_scope': 'creator'},
        {'id': 'brand-support', 'role': 'admin', 'admin_role': 'custom', 'admin_caps': ['manage_support'], 'admin_scope': 'business'},
    ]
    await db.users.insert_many(admins)
    await create(client)
    alerts = await db.in_app_notifications.find({}).to_list(None)
    assert {n['user_id'] for n in alerts} == {'founder', 'ops', 'creator-support'}
    actor = admins[3]
    assert len(await server.get_my_notifications(actor)) == 1
    assert (await server.get_unread_count(actor))['count'] == 1
    actor['admin_caps'] = []
    assert await server.get_my_notifications(actor) == []
    assert (await server.get_unread_count(actor))['count'] == 0
    await server.notify_admins('Withdrawal requested', 'A creator requested a withdrawal')
    assert {n['user_id'] for n in await db.in_app_notifications.find({'title': 'Withdrawal requested'}).to_list(None)} == {'founder', 'finance'}


async def test_notification_pages_apply_permissions_before_offset_and_filter_unread(desk):
    db, _, _, _ = desk
    actor = {'id': 'kyc-admin', 'role': 'admin', 'admin_role': 'custom', 'admin_caps': ['manage_kyc'], 'admin_scope': 'creator'}
    await db.in_app_notifications.insert_many([
        {'id': f'kyc-{i:03}', 'user_id': actor['id'], 'title': 'New KYC submission', 'read': i % 2 == 0, 'created_at': '2026-12-12'}
        for i in range(65)
    ] + [
        {'id': 'hidden', 'user_id': actor['id'], 'title': 'Withdrawal requested', 'read': False, 'created_at': '2026-12-13'},
        {'id': 'foreign', 'user_id': 'someone-else', 'title': 'New KYC submission', 'read': False, 'created_at': '2026-12-13'},
    ])
    first = await server.get_my_notifications(actor)
    second = await server.get_my_notifications(actor, offset=50)
    assert len(first) == 50 and len(second) == 15
    assert not {n['id'] for n in first} & {n['id'] for n in second}
    assert second[0]['id'] == 'kyc-014'
    unread = await server.get_my_notifications(actor, offset=30, limit=10, unread_only=True)
    assert [n['id'] for n in unread] == ['kyc-003', 'kyc-001']
    with pytest.raises(HTTPException):
        await server.get_my_notifications(actor, offset=-1)


async def test_legacy_notifications_and_unread_count_do_not_leak_other_features(desk):
    db, _, _, _ = desk
    actor = {'id': 'kyc-admin', 'role': 'admin', 'admin_role': 'custom', 'admin_caps': ['manage_kyc'], 'admin_scope': 'creator'}
    await db.in_app_notifications.insert_many([
        {'id': 'legacy-kyc', 'user_id': actor['id'], 'title': 'New KYC submission', 'read': False, 'created_at': '2026-12-11'},
        {'id': 'legacy-gst', 'user_id': actor['id'], 'title': 'GST verification pending', 'read': False, 'created_at': '2026-12-12'},
        {'id': 'legacy-money', 'user_id': actor['id'], 'title': 'Withdrawal requested', 'read': False, 'created_at': '2026-12-12'},
    ])
    feed = await server.get_my_notifications(actor)
    assert [n['id'] for n in feed] == ['legacy-kyc']
    assert feed[0]['link'] == '/dashboard/admin/kyc'
    assert (await server.get_unread_count(actor))['count'] == 1
    assert notification_destination({'title': 'Brief published', 'link': '/admin/campaigns/some-id'}) == '/dashboard/admin/campaigns'


@pytest.mark.parametrize('title,link,cap', [
    ('New KYC submission', None, 'manage_kyc'), ('GST verification pending', None, 'manage_gst'),
    ('New campaign awaiting approval', '/dashboard/admin/campaigns', 'manage_briefs'),
    ('New dispute', '/dashboard/admin/disputes', 'rule_disputes'),
    ('Shipment ready', None, 'manage_shipping'), ('Chat policy strike', None, 'content_moderation'),
    ('Support ticket updated', None, 'manage_support'), ('Application pending', None, 'review_applications'),
])
def test_notifications_target_the_feature_capability(title, link, cap):
    assert notification_capability(title, link) == cap
    user = {'role': 'admin', 'admin_role': 'custom', 'admin_caps': [cap]}
    assert admin_can_receive(user, {'title': title, 'link': link})
    user['admin_caps'] = ['view_financials']
    assert not admin_can_receive(user, {'title': title, 'link': link})


@pytest.mark.parametrize('body', [
    {'subject': ' ', 'message': 'help', 'request_id': 'valid-request'},
    {'subject': 'Help', 'message': ' ', 'request_id': 'valid-request'},
    {'subject': 'Help', 'message': 'Hello', 'request_id': '../unsafe'},
])
async def test_invalid_ticket_cannot_be_persisted(desk, body):
    db, _, client, _ = desk
    assert (await client.post('/support/tickets', json=body)).status_code == 422
    assert await db.support_tickets.count_documents({}) == 0


@pytest.mark.parametrize('path,cap', [('/admin/kyc', 'manage_kyc'), ('/admin/gst', 'manage_gst'), ('/admin/pending-campaigns', 'manage_briefs')])
async def test_notification_destinations_use_the_same_feature_permission(desk, path, cap):
    _, actor, _, _ = desk
    become(actor, id='specialist', role='admin', admin_role='custom', admin_caps=[cap])
    app = FastAPI()
    app.include_router(server.api_router)
    app.dependency_overrides[server.get_current_user] = lambda: actor
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        assert (await client.get('/api' + path)).status_code == 200
        actor['admin_caps'] = ['manage_support']
        assert (await client.get('/api' + path)).status_code == 403


async def test_public_api_includes_authenticated_support_routes(desk):
    _, actor, _, _ = desk
    app = FastAPI()
    app.include_router(server.api_router)
    app.dependency_overrides[server.get_current_user] = lambda: actor
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        response = await client.post('/api/support/tickets', json={'subject': 'General help', 'message': 'Please help', 'request_id': 'public-api-request'})
        assert response.status_code == 200
        assert (await client.get('/api/support/tickets')).json()[0]['id'] == response.json()['ticket']['id']


@pytest.mark.parametrize('link', ['/admin/campaigns/c1', '/dashboard/admin/all-campaigns?campaign=c1'])
def test_resume_request_opens_that_campaign_in_all_campaigns(link):
    notification = {'title': 'Campaign resume requested', 'link': link}
    assert notification_destination(notification) == '/dashboard/admin/all-campaigns?campaign=c1'
