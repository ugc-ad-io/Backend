import asyncio
from datetime import datetime, timezone, timedelta
from unittest.mock import AsyncMock, Mock
import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient
import server
from shipping_payments import store_quote, pay_quote, confirmed_payment

PRODUCT = {'description': 'Box', 'weight': 0.5, 'dimensions': {'length': 10.0, 'width': 10.0, 'height': 10.0}}
PICKUP = {'full_name': 'Brand', 'phone': '9999999999', 'line1': 'Pickup', 'line2': '', 'city': 'Delhi', 'state': 'Delhi', 'pincode': '110017', 'country': 'India'}
DELIVERY = {'full_name': 'Creator', 'line1': 'Private address', 'pincode': '122002'}
CAMPAIGN = {'id': 'c', 'business_id': 'owner', 'title': 'Product', 'requires_shipment': True, 'selected_creators': ['a', 'b']}


@pytest.fixture
async def database(monkeypatch):
    db = AsyncMongoMockClient()['shipping_payments']
    await db.users.insert_many([{'id': 'owner', 'balance': 500}, {'id': 'member', 'balance': 1000}])
    monkeypatch.setattr(server, 'db', db)
    monkeypatch.setenv('SHIPPING_TEST_MODE', 'true')
    monkeypatch.setenv('DELHIVERY_API_TOKEN', 'configured-key')
    monkeypatch.setattr(server, 'get_brand_deal_context', AsyncMock(return_value=(CAMPAIGN, 'b')))
    monkeypatch.setattr(server, 'insert_deal_activity', AsyncMock())
    monkeypatch.setattr(server, 'insert_deal_system_message', AsyncMock())
    await db.shipments.insert_one({'campaign_id': 'c', 'creator_id': 'b', 'delivery_address': DELIVERY})
    return db


@pytest.mark.asyncio
async def test_demo_deducts_workspace_wallet_once_and_generates_only_test_tracking(database, monkeypatch):
    quote = await store_quote(database, CAMPAIGN, 'b', PRODUCT, PICKUP, DELIVERY, 118, True)
    no_network = Mock(side_effect=AssertionError('No real courier requests'))
    monkeypatch.setattr(server.requests, 'post', no_network)
    monkeypatch.setattr(server.requests, 'get', no_network)
    data = server.ShipLabelRequest(**PRODUCT, pickup_address=PICKUP, quote_id=quote['id'])
    result = await server.request_shipment('c~b', data, {'id': 'member', 'role': 'business'})
    assert result['tracking_number'].startswith('TEST')
    # Network retries and double submits cannot create another wallet debit.
    await asyncio.gather(*(server.request_shipment('c~b', data, {'id': 'member', 'role': 'business'}) for _ in range(3)))
    assert (await database.users.find_one({'id': 'owner'}))['balance'] == 382
    assert (await database.users.find_one({'id': 'member'}))['balance'] == 1000
    assert await database.wallet_ledger.count_documents({'type': 'shipping_fee', 'is_test': True}) == 1
    no_network.assert_not_called()


@pytest.mark.asyncio
async def test_missing_expired_changed_mode_or_foreign_quotes_never_debit(database):
    quote = await store_quote(database, CAMPAIGN, 'b', PRODUCT, PICKUP, DELIVERY, 118, True)
    for qid, creator, product, mode in [(None, 'b', PRODUCT, True), (quote['id'], 'a', PRODUCT, True),
            (quote['id'], 'b', {**PRODUCT, 'weight': 5}, True), (quote['id'], 'b', PRODUCT, False)]:
        with pytest.raises(HTTPException):
            await pay_quote(database, CAMPAIGN, creator, qid, product, PICKUP, DELIVERY, mode)
    await database.shipping_quotes.update_one({'id': quote['id']}, {'$set': {'expires_at': (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()}})
    with pytest.raises(HTTPException):
        await pay_quote(database, CAMPAIGN, 'b', quote['id'], PRODUCT, PICKUP, DELIVERY, True)
    assert (await database.users.find_one({'id': 'owner'}))['balance'] == 500


@pytest.mark.asyncio
async def test_insufficient_balance_does_not_book_or_debit(database):
    quote = await store_quote(database, CAMPAIGN, 'b', PRODUCT, PICKUP, DELIVERY, 600, True)
    assert not quote['sufficient_balance']
    with pytest.raises(HTTPException) as error:
        await pay_quote(database, CAMPAIGN, 'b', quote['id'], PRODUCT, PICKUP, DELIVERY, True)
    assert error.value.status_code == 402
    with pytest.raises(HTTPException):
        await confirmed_payment(database, CAMPAIGN, 'b', PRODUCT, PICKUP, DELIVERY, True)
    assert await database.wallet_ledger.count_documents({}) == 0
