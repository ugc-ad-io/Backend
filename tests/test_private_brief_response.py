import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient
import server


@pytest.fixture
def database(monkeypatch):
    db = AsyncMongoMockClient()['private_response']
    monkeypatch.setattr(server, 'db', db)
    return db


def campaign(**extra):
    return {'id': 'private', 'business_id': 'brand', 'visibility': server.PRIVATE_VISIBILITY,
            'selected_creator': 'creator', 'status': 'in_progress', **extra}


def invite(status='open'):
    return {'id': 'invite', 'deal_id': 'private', 'type': 'private_invitation', 'status': status,
            'sender_id': 'brand', 'recipient_id': 'creator', 'created_at': '2026-12-14T08:00:00Z'}


@pytest.mark.asyncio
@pytest.mark.parametrize('status,party', [('open', 'creator'), ('pending', 'creator'), ('counter', 'brand')])
async def test_unaccepted_private_terms_lock_content_and_keep_summary_in_sync(database, status, party):
    c = campaign()
    await database.chat_action_cards.insert_one(invite(status))
    offer = await server.private_offer_for_campaign(c)
    assert offer['pending'] and offer['party'] == party
    state = server.compute_deal_state(c, None, {}, None, None, [],
                                      invitation_pending=offer['pending'], invitation_party=offer['party'])
    assert state['current_state'] == f'Awaiting {party.title()} Response'
    with pytest.raises(HTTPException) as exc:
        await server.ensure_ready_for_content(c, 'creator')
    assert exc.value.status_code == 409
    rows = await server.creator_deal_summaries([c], 'creator', settle_due=False)
    assert rows[0]['current_state'] == state['current_state']
    assert rows[0]['private_offer']['is_counter'] == (status == 'counter')
    assert 'card' not in rows[0]['private_offer']


@pytest.mark.asyncio
async def test_accepted_counter_unlocks_original_private_brief(database):
    await database.chat_action_cards.insert_one(invite('counter'))
    c = campaign(counter_accepted={'card_id': 'counter'})
    assert not await server.private_invitation_pending(c)
    await server.ensure_ready_for_content(c, 'creator')
    assert server.compute_deal_state(c, None, {}, None, None, [])['current_state'] == 'Received - Content in Progress'


def test_accepted_invitation_wins_over_duplicate_open_card():
    assert server.private_offer_context(campaign(), [invite('accepted'), invite('open')]) == {}


def test_brand_counter_is_actionable_by_creator():
    counter = {**invite(), 'id': 'counter', 'type': 'counter_offer', 'created_at': '2026-12-14T09:00:00Z'}
    result = server.private_offer_context(campaign(), [invite('counter'), counter])
    assert result['party'] == 'creator' and result['card']['id'] == 'counter'


def test_creator_counter_is_waiting_on_brand():
    counter = {**invite(), 'id': 'counter', 'type': 'counter_offer', 'sender_id': 'creator',
               'recipient_id': 'brand', 'created_at': '2026-12-14T09:00:00Z'}
    assert server.private_offer_context(campaign(), [invite('counter'), counter])['party'] == 'brand'


@pytest.mark.asyncio
async def test_standalone_pending_counter_keeps_amount_and_state_in_summary(database):
    c = campaign()
    await database.chat_action_cards.insert_one({
        **invite(), 'id': 'counter', 'type': 'counter_offer', 'sender_id': 'creator',
        'recipient_id': 'brand', 'fields': {'modified_price': 3000},
    })
    offer = await server.private_offer_for_campaign(c)
    assert offer['pending'] and offer['is_counter'] and offer['party'] == 'brand'
    assert offer['proposed_amount'] == 3000
    rows = await server.creator_deal_summaries([c], 'creator', settle_due=False)
    assert rows[0]['current_state'] == 'Awaiting Brand Response'
    assert rows[0]['private_offer']['proposed_amount'] == 3000
    with pytest.raises(HTTPException) as exc:
        await server.ensure_ready_for_content(c, 'creator')
    assert exc.value.status_code == 409
