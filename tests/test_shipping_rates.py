from unittest.mock import AsyncMock, Mock
import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient
import server
from shipping_rates import chargeable_grams, courier_amount


def test_quote_weight_and_tax_inclusive_amount():
    assert chargeable_grams(0.5, {'length': 50, 'width': 30, 'height': 20}) == 6000
    assert chargeable_grams(1.5, {}) == 1500
    assert courier_amount([{'gross_amount': 100, 'total_amount': 118}]) == 118
    for response in [[], {}, [{'total_amount': 0}], [{'total_amount': 'NaN'}]]:
        with pytest.raises(HTTPException):
            courier_amount(response)


@pytest.mark.asyncio
async def test_demo_can_fetch_real_rate_without_booking_or_wallet_access(monkeypatch):
    monkeypatch.setenv('SHIPPING_TEST_MODE', 'true')
    monkeypatch.setenv('DELHIVERY_API_TOKEN', 'mock-key')
    db = AsyncMongoMockClient()['rates']
    await db.users.insert_one({'id': 'owner', 'balance': 500})
    monkeypatch.setattr(server, 'db', db)
    campaign = {'id': 'c', 'business_id': 'owner', 'requires_shipment': True, 'selected_creator': 'creator'}
    monkeypatch.setattr(server, 'get_brand_deal_context', AsyncMock(return_value=(campaign, 'creator')))
    monkeypatch.setattr(server, 'find_shipment', AsyncMock(return_value={'delivery_address': {'pincode': '122002', 'line1': 'Private'}}))
    response = Mock()
    response.json.return_value = [{'total_amount': 118}]
    lookup = Mock(return_value=response)
    monkeypatch.setattr(server.requests, 'get', lookup)
    booking = Mock(side_effect=AssertionError('Must not book a courier'))
    monkeypatch.setattr(server.requests, 'post', booking)
    payload = server.ShipLabelRequest(description='Box', weight=0.5, pickup_address={
        'full_name': 'Brand', 'phone': '9999999999', 'line1': 'Pickup', 'city': 'Delhi', 'state': 'Delhi', 'pincode': '110017'})
    quote = await server.quote_deal_shipping('c', payload, {'id': 'owner'})
    assert quote['amount'] == 118 and quote['is_test'] is True
    assert (await db.users.find_one({'id': 'owner'}))['balance'] == 500
    assert await db.wallet_ledger.count_documents({}) == 0
    assert lookup.call_args.kwargs['params']['pt'] == 'Pre-paid'
    assert lookup.call_args.kwargs['params']['d_pin'] == '122002'
    assert 'Private' not in str(quote) and '122002' not in str(quote)
    assert server.delhivery_token() == ''  # Real booking helpers remain disabled.
    booking.assert_not_called()


@pytest.mark.asyncio
async def test_missing_key_does_not_invent_a_free_shipping_price(monkeypatch):
    monkeypatch.delenv('DELHIVERY_API_TOKEN', raising=False)
    campaign = {'id': 'c', 'requires_shipment': True, 'selected_creator': 'creator'}
    monkeypatch.setattr(server, 'get_brand_deal_context', AsyncMock(return_value=(campaign, 'creator')))
    monkeypatch.setattr(server, 'find_shipment', AsyncMock(return_value={'delivery_address': {'pincode': '122002'}}))
    payload = server.ShipLabelRequest(description='Box', weight=0.5, pickup_address={
        'full_name': 'Brand', 'phone': '9999999999', 'line1': 'Pickup', 'city': 'Delhi', 'state': 'Delhi', 'pincode': '110017'})
    with pytest.raises(HTTPException) as error:
        await server.quote_deal_shipping('c', payload, {'id': 'owner'})
    assert error.value.status_code == 503
