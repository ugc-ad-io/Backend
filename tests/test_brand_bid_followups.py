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
