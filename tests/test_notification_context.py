from unittest.mock import Mock, AsyncMock

import pytest
from mongomock_motor import AsyncMongoMockClient
import server
from notification_context import enrich_notification_context


@pytest.fixture
async def database(monkeypatch):
    db = AsyncMongoMockClient()['notification_context']
    monkeypatch.setattr(server, 'db', db)
    await db.campaigns.insert_one({'id': 'campaign', 'title': 'Glow Serum', 'business_id': 'brand',
                                 'selected_creators': ['first', 'second']})
    await db.users.insert_many([
        {'id': 'first', 'full_name': 'Arushi Sharma', 'role': 'creator'},
        {'id': 'second', 'full_name': 'Deshna Shrimal', 'role': 'creator'},
        {'id': 'brand', 'nickname': 'Brand', 'role': 'business', 'email': 'brand@example.com'},
    ])
    return db


@pytest.mark.asyncio
async def test_individual_event_uses_correct_creator_in_all_channels(database, monkeypatch):
    push = Mock()
    email = AsyncMock(return_value={})
    monkeypatch.setattr(server, 'queue_push', push)
    monkeypatch.setattr(server, 'send_email', email)
    monkeypatch.setattr(server, '_in_quiet_hours', lambda: False)
    monkeypatch.setattr(server, '_email_category_allowed', AsyncMock(return_value=True))
    await server.notify_user('brand', 'Creator responded to your revision request',
        'The creator accepted the revision request and will revise.', email=True, email_html='Revision accepted.',
        context={'campaign_id': 'campaign', 'creator_id': 'second'})
    saved = await database.in_app_notifications.find_one({'user_id': 'brand'})
    assert saved['creator_id'] == 'second'
    assert 'Campaign: Glow Serum' in saved['message']
    assert 'Creator: Deshna' in saved['message']
    assert 'Arushi' not in saved['message']
    assert push.call_args.args[2] == saved['message']
    assert 'Deshna' in email.call_args.args[2]
    assert 'Glow Serum' in email.call_args.args[3]
    assert '_context' not in saved


@pytest.mark.asyncio
async def test_private_brief_response_has_names_for_both_parties(database, monkeypatch):
    monkeypatch.setattr(server, 'queue_push', Mock())
    campaign = await database.campaigns.find_one({'id': 'campaign'})
    creator = await database.users.find_one({'id': 'second'})
    await server.notify_private_offer_response({'type': 'private_invitation', 'sender_id': 'brand',
        'participants': ['brand', 'second']}, 'accept', creator, campaign)
    records = await database.in_app_notifications.find({}).to_list(None)
    assert len(records) == 2
    assert all('Glow Serum' in n['message'] and 'Deshna' in n['message'] for n in records)


@pytest.mark.asyncio
async def test_revision_response_identifies_its_creator_and_opens_their_campaign(database, monkeypatch):
    monkeypatch.setattr(server, 'queue_push', Mock())
    campaign = await database.campaigns.find_one({'id': 'campaign'})
    creator = await database.users.find_one({'id': 'second'})
    monkeypatch.setattr(server, 'get_deal_context', AsyncMock(return_value={'campaign': campaign}))
    monkeypatch.setattr(server, 'insert_deal_activity', AsyncMock())
    monkeypatch.setattr(server, 'insert_deal_system_message', AsyncMock())
    await server.submit_revision_response('campaign~second', server.DealRevisionResponseSubmit(response='accepted'), creator)
    record = await database.in_app_notifications.find_one({'user_id': 'brand'})
    assert record['creator_name'] == 'Deshna'
    assert record['campaign_title'] == 'Glow Serum'
    assert record['link'] == '/dashboard/business/campaign/campaign?creator=second'


@pytest.mark.asyncio
async def test_counteroffer_context_uses_card_creator_in_multi_creator_campaign(database):
    rows = [{'user_id': 'brand', 'message': 'Top up to confirm', '_context': {
        'card': {'deal_id': 'campaign', 'participants': ['brand', 'second']}}}]
    await enrich_notification_context(database, rows)
    assert rows[0]['creator_name'] == 'Deshna'
    assert rows[0]['campaign_title'] == 'Glow Serum'


@pytest.mark.asyncio
async def test_legacy_link_context_is_batched_and_idempotent(database):
    rows = [{'user_id': 'brand', 'message': 'Product shipped',
             'link': '/dashboard/business/campaign/campaign?creator=second'},
            {'user_id': 'second', 'message': 'Your content was approved', 'link': '/my-deals?campaign=campaign'}]
    await enrich_notification_context(database, rows)
    assert all(r['creator_name'] == 'Deshna' for r in rows)
    messages = [r['message'] for r in rows]
    await enrich_notification_context(database, rows)
    assert [r['message'] for r in rows] == messages


@pytest.mark.asyncio
async def test_campaign_wide_names_and_unrelated_notifications(database):
    rows = [{'user_id': 'brand', 'message': 'Campaign paused', '_context': {'campaign_id': 'campaign'}},
            {'user_id': 'brand', 'message': 'Welcome!', 'link': '/dashboard/business'},
            {'user_id': 'brand', 'message': 'Old revision response', 'link': '/dashboard/business/all-campaigns'}]
    await enrich_notification_context(database, rows)
    assert rows[0]['creator_name'] == 'Arushi, Deshna'
    assert rows[1]['message'] == 'Welcome!'
    # A generic historical link cannot identify a particular campaign or creator.
    assert rows[2]['message'] == 'Old revision response'


@pytest.mark.asyncio
async def test_user_authored_link_does_not_reveal_campaign_context(database):
    rows = [{'user_id': 'stranger', 'created_by': 'stranger', 'message': 'Custom message',
             'link': '/dashboard/business/campaign/campaign?creator=second'}]
    await enrich_notification_context(database, rows)
    assert rows[0]['message'] == 'Custom message'
    assert 'campaign_title' not in rows[0]
