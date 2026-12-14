from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient

import server
from notification_context import enrich_notification_context


@pytest.fixture
async def database(monkeypatch):
    db = AsyncMongoMockClient()['brand_bid_followups']
    monkeypatch.setattr(server, 'db', db)
    monkeypatch.setattr(server, 'notify_user', AsyncMock())
    monkeypatch.setattr(server, 'notify_confirm_delivery_address', AsyncMock())
    monkeypatch.setattr(server, 'queue_push', Mock())
    monkeypatch.setattr(server, 'commission_percent', lambda: 20)
    await db.users.insert_many([
        {'id': 'owner', 'role': 'business', 'balance': 21898, 'nickname': 'Brand'},
        {'id': 'creator', 'role': 'creator', 'nickname': 'Deepali',
         'profile': {'profile_picture': '/uploads/current.jpg', 'portfolio': [{'video_url': '/uploads/current.mp4'}]}},
    ])
    await db.campaigns.insert_one({'id': 'campaign', 'business_id': 'owner', 'title': 'Brief',
        'status': 'active', 'bids': [{'id': 'bid', 'creator_id': 'creator', 'amount': 1000, 'estimated_delivery_days': 3}]})
    return db


@pytest.mark.parametrize('reserve,debit,refund', [(0, 1200, 0), (1000, 200, 0), (1500, 0, 300)])
@pytest.mark.asyncio
async def test_quote_and_real_hire_apply_full_cost_once(database, reserve, debit, refund):
    if reserve:
        await database.escrow.insert_one({'id': 'pool', 'campaign_id': 'campaign', 'status': 'reserved',
            'amount': reserve, 'reserved_amount': reserve, 'slot_amount': reserve, 'slots_total': 1})
    brand = await database.users.find_one({'id': 'owner'})
    quote = await server.get_hire_quote('campaign', 'creator', brand)
    assert quote['amount'] == 1000
    assert quote['platform_fee'] == 200
    assert quote['total_cost'] == 1200
    assert quote['wallet_deduction'] == debit
    assert quote['wallet_refund'] == refund
    # Quoting must never move money.
    assert (await database.users.find_one({'id': 'owner'}))['balance'] == 21898
    result = await server.select_creator('campaign', 'creator', brand)
    escrow = await database.escrow.find_one({'status': 'held'})
    assert escrow['amount'] == 1000
    assert escrow['brand_charged'] == result['amount_charged'] == 1200
    assert result['wallet_deduction'] == debit
    assert (await database.users.find_one({'id': 'owner'}))['balance'] == quote['wallet_after'] == 21898 - debit + refund


@pytest.mark.asyncio
async def test_team_quote_uses_owners_wallet_and_rejects_other_brands(database):
    quote = await server.get_hire_quote('campaign', 'creator', {'id': 'member', 'team_of': 'owner', 'balance': 0})
    assert quote['wallet_balance'] == 21898
    with pytest.raises(HTTPException) as error:
        await server.get_hire_quote('campaign', 'creator', {'id': 'outsider'})
    assert error.value.status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize('funded,reserved_applied,debit', [(False, 0, 1800), (True, 1500, 300)])
async def test_1500_hire_charges_1800_total_and_applies_only_real_reservations(database, funded, reserved_applied, debit):
    await database.campaigns.update_one({'id': 'campaign'}, {'$set': {
        'bids.0.amount': 1500, 'selection_funded': True,
    }})
    await database.escrow.insert_one({'id': 'pool', 'campaign_id': 'campaign', 'status': 'reserved',
        'amount': 1500, 'reserved_amount': 1500, 'slot_amount': 1500, 'slots_total': 1, 'funded': funded})
    brand = await database.users.find_one({'id': 'owner'})
    quote = await server.get_hire_quote('campaign', 'creator', brand)
    assert quote['platform_fee'] == 300 and quote['total_cost'] == 1800
    assert quote['reserved_applied'] == reserved_applied and quote['wallet_deduction'] == debit
    result = await server.select_creator('campaign', 'creator', brand)
    assert result['amount_charged'] == 1800
    assert (await database.users.find_one({'id': 'owner'}))['balance'] == 21898 - debit
    escrow = await database.escrow.find_one({'status': 'held'})
    assert escrow['brand_charged'] == 1800 and escrow['amount'] == 1500
    assert escrow['wallet_deduction'] == debit and escrow['reserved_applied'] == reserved_applied
    assert await database.escrow.find_one({'id': 'pool'}) is None


@pytest.mark.asyncio
async def test_balance_check_does_not_waive_300_fee_when_1500_creator_is_hired(database):
    await database.campaigns.update_one({'id': 'campaign'}, {'$set': {'bids.0.amount': 1500, 'selection_funded': True}})
    brand = await database.users.find_one({'id': 'owner'})
    result = await server.select_creator('campaign', 'creator', brand)
    assert result['amount_charged'] == result['wallet_deduction'] == 1800
    assert result['platform_fee'] == 300
    assert (await database.users.find_one({'id': 'owner'}))['balance'] == 20098


@pytest.mark.asyncio
async def test_fee_only_balance_cannot_fund_1500_hire_with_unfunded_reservation(database):
    await database.campaigns.update_one({'id': 'campaign'}, {'$set': {'bids.0.amount': 1500}})
    await database.users.update_one({'id': 'owner'}, {'$set': {'balance': 300}})
    await database.escrow.insert_one({'id': 'pool', 'campaign_id': 'campaign', 'status': 'reserved',
        'amount': 1500, 'slot_amount': 1500, 'slots_total': 1, 'funded': False})
    brand = await database.users.find_one({'id': 'owner'})
    with pytest.raises(HTTPException, match='Insufficient wallet balance'):
        await server.select_creator('campaign', 'creator', brand)
    assert (await database.users.find_one({'id': 'owner'}))['balance'] == 300
    assert await database.escrow.find_one({'id': 'pool'}) is not None
    assert await database.escrow.find_one({'status': 'held'}) is None


@pytest.mark.asyncio
async def test_bid_media_comes_from_current_profile_even_outside_discovery(database):
    campaign = await database.campaigns.find_one({'id': 'campaign'})
    campaign['bids'][0]['creator_photo'] = '/uploads/stale.jpg'
    await server.enrich_bids_with_creator_names([campaign])
    bid = campaign['bids'][0]
    assert bid['creator_photo'] == '/uploads/current.jpg'
    assert bid['portfolio_video'] == '/uploads/current.mp4'
    assert 'profile' not in bid


@pytest.mark.asyncio
async def test_old_compare_notification_retains_campaign_and_other_query_context(database):
    notification = {'user_id': 'owner', 'campaign_id': 'campaign', 'link': '/dashboard/business/pending-bids?view=all#bids'}
    await enrich_notification_context(database, [notification])
    assert notification['link'] == '/dashboard/business/pending-bids?view=all&campaign=campaign#bids'
