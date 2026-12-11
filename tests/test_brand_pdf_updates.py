import copy
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient

from brand_display import enrich_brand_progress, enrich_wallet_context
import server


@pytest.fixture
def database(monkeypatch):
    db = AsyncMongoMockClient()['brand_pdf_updates']
    monkeypatch.setattr(server, 'db', db)
    return db


@pytest.mark.asyncio
async def test_progress_uses_same_shipping_and_work_evidence(database):
    campaign = {'id': 'c', 'status': 'active', 'selected_creator': 'a', 'requires_shipment': True}
    await database.shipments.insert_one({'campaign_id': 'c', 'creator_id': 'a', 'status': 'shipped'})
    rows = [copy.deepcopy(campaign)]
    await enrich_brand_progress(database, rows)
    assert rows[0]['progress_stage'] == 3
    assert rows[0]['status'] == 'in_progress'
    await database.work_submissions.insert_one({'campaign_id': 'c', 'creator_id': 'a', 'status': 'submitted'})
    detail = [copy.deepcopy(campaign)]
    await enrich_brand_progress(database, detail)
    assert detail[0]['progress_stage'] == 4
    assert detail[0]['status'] == 'work_submitted'


@pytest.mark.asyncio
async def test_one_released_creator_does_not_complete_multi_creator_campaign(database):
    campaign = {'id': 'c', 'status': 'active', 'selected_creators': ['a', 'b'], 'creators_wanted': 2}
    await database.escrow.insert_one({'campaign_id': 'c', 'creator_id': 'a', 'status': 'released'})
    await enrich_brand_progress(database, [campaign])
    assert campaign['status'] == 'in_progress'
    await database.escrow.insert_one({'campaign_id': 'c', 'creator_id': 'b', 'status': 'released'})
    await enrich_brand_progress(database, [campaign])
    assert campaign['status'] == 'completed'
    assert campaign['progress_stage'] == 5


@pytest.mark.asyncio
async def test_moderation_and_open_hiring_slots_are_preserved(database):
    await database.escrow.insert_one({'campaign_id': 'c', 'creator_id': 'a', 'status': 'released'})
    held = {'id': 'c', 'status': 'paused', 'selected_creator': 'a'}
    await enrich_brand_progress(database, [held])
    assert held['status'] == 'paused'
    open_campaign = {'id': 'c', 'status': 'active', 'selected_creator': 'a', 'creators_wanted': 2}
    await enrich_brand_progress(database, [open_campaign])
    assert open_campaign['status'] == 'active'
    assert open_campaign['progress_stage'] == 1


@pytest.mark.asyncio
async def test_shortlist_survives_hiring_and_is_shared_with_team(database):
    await database.campaigns.insert_one({'id': 'c', 'business_id': 'owner', 'status': 'completed',
        'bids': [{'id': 'bid', 'creator_id': 'a'}], 'selected_creator': 'a'})
    member = {'id': 'member', 'team_of': 'owner', 'role': 'business', 'approval_status': 'approved'}
    await server.shortlist_brand_bid('c', 'bid', {'shortlisted': True}, member)
    await server.shortlist_brand_bid('c', 'bid', {'shortlisted': True}, member)
    saved = await database.campaigns.find_one({'id': 'c'})
    assert saved['shortlisted_bid_ids'] == ['bid']
    assert saved['status'] == 'completed'
    with pytest.raises(HTTPException) as error:
        await server.shortlist_brand_bid('c', 'bid', {'shortlisted': True}, {'id': 'other', 'role': 'business'})
    assert error.value.status_code == 404
    await server.shortlist_brand_bid('c', 'bid', {'shortlisted': False}, member)
    assert (await database.campaigns.find_one({'id': 'c'}))['shortlisted_bid_ids'] == []


@pytest.mark.asyncio
async def test_resume_request_notifies_once_without_lifting_admin_hold(database, monkeypatch):
    notify = AsyncMock()
    monkeypatch.setattr(server, 'notify_admins', notify)
    await database.campaigns.insert_one({'id': 'c', 'business_id': 'b', 'status': 'paused'})
    brand = {'id': 'b', 'role': 'business'}
    await server.request_campaign_resume('c', brand)
    await server.request_campaign_resume('c', brand)
    assert (await database.campaigns.find_one({'id': 'c'}))['status'] == 'paused'
    notify.assert_awaited_once()


@pytest.mark.asyncio
async def test_wallet_context_uses_names_and_does_not_change_amounts(database):
    await database.users.insert_one({'id': 'a', 'nickname': 'Arushi'})
    rows = [{'campaign_id': 'c', 'creator_id': 'a', 'amount': 1100}]
    await enrich_wallet_context(database, rows, [{'id': 'c', 'title': 'Tee'}])
    assert rows[0]['campaign_title'] == 'Tee'
    assert rows[0]['creator_name'] == 'Arushi'
    assert rows[0]['amount'] == 1100


@pytest.mark.asyncio
async def test_legacy_wallet_context_identifies_single_creator_without_guessing_multi_creator(database):
    await database.users.insert_one({'id': 'a', 'nickname': 'Arushi'})
    rows = [{'reference': 'one'}, {'reference': 'two'}]
    await enrich_wallet_context(database, rows, [
        {'id': 'one', 'title': 'Tee', 'selected_creator': 'a'},
        {'id': 'two', 'title': 'Reels', 'selected_creators': ['a', 'b']},
    ])
    assert rows[0]['creator_name'] == 'Arushi'
    assert 'creator_name' not in rows[1]
    assert rows[1]['campaign_title'] == 'Reels'


@pytest.mark.asyncio
async def test_shipping_label_rejects_missing_creator_before_any_courier_call(monkeypatch):
    monkeypatch.setattr(server, 'get_brand_deal_context', AsyncMock(return_value=({'id': 'c', 'requires_shipment': True}, None)))
    with pytest.raises(HTTPException) as error:
        await server.create_shipping_label('c', None, {'id': 'b', 'role': 'business'})
    assert error.value.status_code == 400
    assert 'Select a creator' in error.value.detail
