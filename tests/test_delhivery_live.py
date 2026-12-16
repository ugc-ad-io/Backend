from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient

import server
from shipping_payments import store_quote


CAMPAIGN = {'id': 'campaign', 'business_id': 'brand', 'requires_shipment': True,
            'selected_creators': ['creator']}
PICKUP = {'full_name': 'Brand', 'phone': '9999999999', 'line1': 'A & B warehouse',
          'city': 'Delhi', 'state': 'Delhi', 'pincode': '110017'}
DELIVERY = {'full_name': 'Creator', 'phone': '8888888888', 'line1': 'Private address',
            'city': 'Gurugram', 'state': 'Haryana', 'pincode': '122002'}


def response(body, ok=True):
    result = Mock(ok=ok, content=b'json')
    result.json.return_value = body
    return result


@pytest.fixture
async def live(monkeypatch):
    monkeypatch.setenv('SHIPPING_TEST_MODE', 'false')
    monkeypatch.setenv('DELHIVERY_API_TOKEN', 'fake-token-for-mocked-http')
    monkeypatch.setattr(server, 'DELHIVERY_BASE', 'https://track.delhivery.com')
    db = AsyncMongoMockClient()['live_shipping']
    await db.users.insert_one({'id': 'brand', 'balance': 500})
    await db.shipments.insert_one({'campaign_id': 'campaign', 'creator_id': 'creator',
                                 'delivery_address': DELIVERY})
    monkeypatch.setattr(server, 'db', db)
    monkeypatch.setattr(server, 'get_brand_deal_context', AsyncMock(return_value=(CAMPAIGN, 'creator')))
    monkeypatch.setattr(server, 'require_shipping_unlocked', AsyncMock())
    monkeypatch.setattr(server, 'insert_deal_activity', AsyncMock())
    monkeypatch.setattr(server, 'insert_deal_system_message', AsyncMock())
    monkeypatch.setattr(server.requests, 'get', Mock(side_effect=AssertionError('Unexpected GET')))
    monkeypatch.setattr(server.requests, 'post', Mock(side_effect=AssertionError('Unexpected POST')))
    return db


def test_live_is_default_and_missing_credentials_fail(monkeypatch):
    monkeypatch.delenv('SHIPPING_TEST_MODE', raising=False)
    monkeypatch.delenv('DELHIVERY_API_TOKEN', raising=False)
    assert server.shipping_test_mode() is False
    with pytest.raises(HTTPException) as error:
        server._dlv_headers()
    assert error.value.status_code == 503


def test_explicit_demo_mode_still_blocks_booking(monkeypatch):
    monkeypatch.setenv('SHIPPING_TEST_MODE', 'true')
    monkeypatch.setenv('DELHIVERY_API_TOKEN', 'configured-token')
    with pytest.raises(HTTPException):
        server._dlv_headers()


@pytest.mark.asyncio
async def test_live_mode_rejects_staging_host(live, monkeypatch):
    monkeypatch.setattr(server, 'DELHIVERY_BASE', 'https://staging-express.delhivery.com')
    with pytest.raises(HTTPException) as error:
        server.require_live_shipping()
    assert error.value.status_code == 503


@pytest.mark.asyncio
async def test_manifest_encodes_form_and_rejects_failed_awb(live, monkeypatch):
    post = Mock(return_value=response({'success': True, 'packages': [{'status': 'Success', 'waybill': '123'}]}))
    monkeypatch.setattr(server.requests, 'post', post)
    assert server.delhivery_create_package('order', 'warehouse', DELIVERY, 'A & B #sample', 0.5, {}) == '123'
    args = post.call_args.kwargs
    assert args['headers']['Content-Type'] == 'application/x-www-form-urlencoded'
    assert args['data']['format'] == 'json'
    assert 'A & B #sample' in args['data']['data']
    post.return_value = response({'success': False, 'packages': [{'status': 'Fail', 'waybill': '123'}]})
    with pytest.raises(HTTPException):
        server.delhivery_create_package('order', 'warehouse', DELIVERY, 'Sample', 0.5, {})


@pytest.mark.asyncio
async def test_serviceability_outage_does_not_authorize_booking(live, monkeypatch):
    monkeypatch.setattr(server.requests, 'get', Mock(side_effect=TimeoutError()))
    with pytest.raises(HTTPException):
        server.delhivery_pin_serviceable('122002')
    monkeypatch.setattr(server.requests, 'get', Mock(return_value=response({'delivery_codes': [
        {'postal_code': {'pre_paid': 'N'}}]})))
    assert server.delhivery_pin_serviceable('122002') is False


@pytest.mark.asyncio
async def test_live_configuration_and_demo_records_checked_before_wallet_debit(live, monkeypatch):
    data = server.ShipLabelRequest(description='Sample', weight=0.5, pickup_address=PICKUP)
    monkeypatch.delenv('DELHIVERY_API_TOKEN')
    with pytest.raises(HTTPException) as error:
        await server.request_shipment('campaign~creator', data, {'id': 'brand'})
    assert error.value.status_code == 503
    monkeypatch.setenv('DELHIVERY_API_TOKEN', 'fake-token')
    await live.shipments.update_one({'campaign_id': 'campaign'}, {'$set': {'is_test': True, 'tracking_number': 'TEST123'}})
    with pytest.raises(HTTPException) as error:
        await server.request_shipment('campaign~creator', data, {'id': 'brand'})
    assert error.value.status_code == 409
    assert (await live.users.find_one({'id': 'brand'}))['balance'] == 500
    server.requests.post.assert_not_called()


@pytest.mark.asyncio
async def test_paid_live_flow_persists_awb_and_schedules_pickup_once(live, monkeypatch):
    data = server.ShipLabelRequest(description='A & B sample', weight=0.5, pickup_address=PICKUP)
    product = {'description': data.description, 'weight': data.weight, 'dimensions': {}}
    quote = await store_quote(live, CAMPAIGN, 'creator', product, data.pickup_address.dict(), DELIVERY, 118, False)
    data.quote_id = quote['id']
    monkeypatch.setattr(server.requests, 'get', Mock(side_effect=[
        response({'delivery_codes': [{'postal_code': {'pre_paid': 'Y'}}]}),
        response({'packages': [{'pdf_download_link': 'https://courier.example/label.pdf'}]})]))
    post = Mock(side_effect=[response({'success': True}), response({'success': True,
        'packages': [{'status': 'Success', 'waybill': '123456789'}]}), response({'pickup_id': 456})])
    monkeypatch.setattr(server.requests, 'post', post)
    result = await server.request_shipment('campaign~creator', data, {'id': 'brand'})
    assert result.get('tracking_number') == '123456789', result
    assert result['pickup_request_id'] == '456'
    assert result['courier_tracking_url'].endswith('waybill=123456789')
    saved = await live.shipments.find_one({'campaign_id': 'campaign'})
    assert saved['is_test'] is False
    assert saved['pickup_request_id'] == '456'
    assert (await live.users.find_one({'id': 'brand'}))['balance'] == 382
    assert await live.wallet_ledger.count_documents({'type': 'shipping_fee', 'is_test': False}) == 1
    assert post.call_args.args[0].endswith('/fm/request/new/')
    assert post.call_args.kwargs['json']['expected_package_count'] == 1
    assert 'Private address' not in str(result)
    await server.generate_saved_shipping_label(CAMPAIGN, 'creator')
    await server.request_shipment('campaign~creator', data, {'id': 'brand'})
    assert post.call_count == 3
    assert (await live.users.find_one({'id': 'brand'}))['balance'] == 382


@pytest.mark.asyncio
async def test_pickup_failure_preserves_awb_and_retry_does_not_manifest(live, monkeypatch):
    shipment = {'tracking_number': '123', 'courier_name': 'Delhivery', 'pickup_location': 'warehouse', 'is_test': False}
    await live.shipments.update_one({'campaign_id': 'campaign'}, {'$set': shipment})
    post = Mock(return_value=response({'error': 'Unavailable'}, ok=False))
    monkeypatch.setattr(server.requests, 'post', post)
    result = await server.generate_saved_shipping_label(CAMPAIGN, 'creator')
    assert result['tracking_number'] == '123' and result['pickup_error']
    post.return_value = response({'pickup_id': 'PUR123'})
    result = await server.generate_saved_shipping_label(CAMPAIGN, 'creator')
    assert result['pickup_request_id'] == 'PUR123'
    assert all(call.args[0].endswith('/fm/request/new/') for call in post.call_args_list)
    assert (await live.users.find_one({'id': 'brand'}))['balance'] == 500


@pytest.mark.asyncio
async def test_pickup_timeout_requires_reconciliation_instead_of_duplicate_request(live, monkeypatch):
    shipment = {'tracking_number': '123', 'courier_name': 'Delhivery', 'pickup_location': 'warehouse', 'is_test': False}
    await live.shipments.update_one({'campaign_id': 'campaign'}, {'$set': shipment})
    post = Mock(side_effect=TimeoutError())
    monkeypatch.setattr(server.requests, 'post', post)
    await server.generate_saved_shipping_label(CAMPAIGN, 'creator')
    result = await server.generate_saved_shipping_label(CAMPAIGN, 'creator')
    assert result['pickup_error']
    assert post.call_count == 1
    assert (await live.shipments.find_one({'campaign_id': 'campaign'}))['tracking_number'] == '123'
