from copy import deepcopy
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient

import server
from brand_display import enrich_brand_progress


@pytest.fixture
def database(monkeypatch):
    db = AsyncMongoMockClient()['brand_hiring_hold']
    monkeypatch.setattr(server, 'db', db)
    return db


BRAND = {'id': 'member', 'team_of': 'owner', 'role': 'business'}
CAMPAIGN = {'id': 'c', 'business_id': 'owner', 'title': 'Test brief', 'status': 'active',
            'creators_wanted': 3, 'selected_creators': ['hired'],
            'bids': [{'id': 'bid', 'creator_id': 'new', 'amount': 1000}]}


@pytest.mark.asyncio
async def test_hold_resume_preserves_hired_work_money_and_open_slots(database):
    await database.campaigns.insert_one(deepcopy(CAMPAIGN))
    escrow = {'id': 'e', 'campaign_id': 'c', 'creator_id': 'hired', 'amount': 1000, 'status': 'held'}
    work = {'id': 'w', 'campaign_id': 'c', 'creator_id': 'hired', 'status': 'submitted'}
    await database.escrow.insert_one(deepcopy(escrow))
    await database.work_submissions.insert_one(deepcopy(work))
    assert await server.set_campaign_hiring_hold('c', {'on_hold': True}, BRAND) == {'hiring_on_hold': True}
    held = await database.campaigns.find_one({'id': 'c'}, {'_id': 0})
    assert held['status'] == 'active'
    assert held['selected_creators'] == ['hired']
    assert held['creators_wanted'] == 3
    assert await database.escrow.find_one({'id': 'e'}, {'_id': 0}) == escrow
    assert await database.work_submissions.find_one({'id': 'w'}, {'_id': 0}) == work
    await server.ensure_ready_for_content(held, 'hired')
    await enrich_brand_progress(database, [held])
    assert held['hiring_on_hold'] is True
    assert held['status'] == 'active'
    with pytest.raises(HTTPException) as error:
        await server.select_creator('c', 'new', BRAND)
    assert error.value.status_code == 409
    assert await server.set_campaign_hiring_hold('c', {'on_hold': False}, BRAND) == {'hiring_on_hold': False}
    restored = await database.campaigns.find_one({'id': 'c'})
    server.ensure_campaign_hiring_available(restored)
    assert restored['creators_wanted'] == 3
    assert restored['selected_creators'] == ['hired']


@pytest.mark.asyncio
async def test_held_brief_hidden_from_browse_but_hired_creator_keeps_it(database):
    await database.campaigns.insert_one({**deepcopy(CAMPAIGN), 'hiring_on_hold': True})
    outsider = {'id': 'new', 'role': 'creator'}
    hired = {'id': 'hired', 'role': 'creator'}
    assert await server.get_campaigns(None, False, outsider) == []
    my_bids = await server.get_my_bids(outsider)
    assert my_bids[0]['bid_status'] == 'pending'
    assert [c['id'] for c in await server.get_campaigns(None, False, hired)] == ['c']
    await server.set_campaign_hiring_hold('c', {'on_hold': False}, BRAND)
    assert [c['id'] for c in await server.get_campaigns(None, False, outsider)] == ['c']


@pytest.mark.asyncio
async def test_hold_blocks_direct_bids_and_shortlist_invites(database, monkeypatch):
    await database.campaigns.insert_one({**deepcopy(CAMPAIGN), 'hiring_on_hold': True})
    monkeypatch.setattr(server, 'creator_profile_missing', lambda user: [])
    monkeypatch.setattr(server, 'kyc_status_of', lambda user: 'verified')
    creator = {'id': 'new', 'role': 'creator', 'approval_status': 'approved'}
    bid = server.BidCreate(campaign_id='c', amount=1000, proposal='I can make this', estimated_delivery_days=3)
    with pytest.raises(HTTPException) as error:
        await server.submit_bid('c', bid, creator)
    assert error.value.status_code == 409
    with pytest.raises(HTTPException) as error:
        await server.invite_shortlist_candidate('c', 'new', server.ShortlistInviteCreate(), BRAND)
    assert error.value.status_code == 409
    assert await database.chat_action_cards.count_documents({}) == 0


@pytest.mark.asyncio
async def test_pending_offer_cannot_be_accepted_while_hiring_held(database, monkeypatch):
    await database.campaigns.insert_one({**deepcopy(CAMPAIGN), 'hiring_on_hold': True})
    card = {'id': 'card', 'deal_id': 'c', 'participants': ['owner', 'new'], 'type': 'private_invitation',
            'status': 'open', 'available_actions': ['accept']}
    await database.chat_action_cards.insert_one(card)
    monkeypatch.setattr(server, 'get_campaign_by_deal_id', AsyncMock(return_value={**CAMPAIGN, 'hiring_on_hold': True}))
    with pytest.raises(HTTPException) as error:
        await server.respond_chat_action_card('card', server.ChatActionCardRespond(action='accept'), {'id': 'new', 'role': 'creator'})
    assert error.value.status_code == 409
    assert (await database.chat_action_cards.find_one({'id': 'card'}))['status'] == 'open'


@pytest.mark.asyncio
@pytest.mark.parametrize('status', ['draft', 'pending_approval', 'paused', 'banned', 'cancelled', 'completed'])
async def test_brand_cannot_resume_admin_pauses_or_hold_nonlive_briefs(database, status):
    await database.campaigns.insert_one({**deepcopy(CAMPAIGN), 'status': status})
    for value in [True, False]:
        with pytest.raises(HTTPException) as error:
            await server.set_campaign_hiring_hold('c', {'on_hold': value}, BRAND)
        assert error.value.status_code == 400


@pytest.mark.asyncio
async def test_permissions_validation_and_full_campaign(database):
    await database.campaigns.insert_one(deepcopy(CAMPAIGN))
    with pytest.raises(HTTPException) as error:
        await server.set_campaign_hiring_hold('c', {'on_hold': True}, {'id': 'other'})
    assert error.value.status_code == 404
    with pytest.raises(HTTPException) as error:
        await server.set_campaign_hiring_hold('c', {'on_hold': 'false'}, BRAND)
    assert error.value.status_code == 400
    await database.campaigns.update_one({'id': 'c'}, {'$set': {'creators_wanted': 1}})
    with pytest.raises(HTTPException) as error:
        await server.set_campaign_hiring_hold('c', {'on_hold': True}, BRAND)
    assert error.value.status_code == 400
