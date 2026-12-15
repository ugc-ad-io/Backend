import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import HTTPException

import server


def test_test_mode_blocks_real_courier_calls_even_with_live_token(monkeypatch):
    monkeypatch.setenv('SHIPPING_TEST_MODE', 'true')
    monkeypatch.setenv('DELHIVERY_API_TOKEN', 'live-token-must-not-be-used')
    request = Mock(side_effect=AssertionError('No real courier calls allowed'))
    monkeypatch.setattr(server.requests, 'get', request)
    monkeypatch.setattr(server.requests, 'post', request)
    assert server.delhivery_token() == ''
    with pytest.raises(HTTPException):
        server._dlv_headers()
    assert server.delhivery_track_status('EXISTING-LIVE-AWB') is None
    with pytest.raises(HTTPException):
        server.delhivery_register_pickup({'line1': 'Test address'})
    with pytest.raises(HTTPException):
        server.delhivery_create_package('test', 'test', {}, 'sample', 0.5, {})
    request.assert_not_called()


def test_simulated_shipment_does_not_book_or_charge_courier(monkeypatch):
    import shipping_payments
    monkeypatch.setattr(shipping_payments, 'confirmed_payment', AsyncMock(return_value={'amount': 118}))
    monkeypatch.setenv('SHIPPING_TEST_MODE', 'true')
    monkeypatch.setenv('DELHIVERY_API_TOKEN', 'configured-live-token')
    campaign = {'id': 'campaign', 'business_id': 'brand', 'requires_shipment': True,
                'selected_creators': ['creator']}
    monkeypatch.setattr(server, 'get_brand_deal_context', AsyncMock(return_value=(campaign, 'creator')))
    monkeypatch.setattr(server, 'find_shipment', AsyncMock(return_value={}))
    monkeypatch.setattr(server, 'shipment_match_filter', AsyncMock(return_value={'campaign_id': 'campaign'}))
    monkeypatch.setattr(server, 'insert_deal_activity', AsyncMock())
    monkeypatch.setattr(server, 'insert_deal_system_message', AsyncMock())
    update = AsyncMock()
    monkeypatch.setattr(server, 'db', SimpleNamespace(
        users=SimpleNamespace(find_one=AsyncMock(return_value={})),
        shipments=SimpleNamespace(update_one=update)))
    request = Mock(side_effect=AssertionError('No real courier calls allowed'))
    monkeypatch.setattr(server.requests, 'post', request)
    monkeypatch.setattr(server.requests, 'get', request)
    address = SimpleNamespace(dict=lambda: {'line1': 'Test pickup'})
    data = SimpleNamespace(dimensions=None, pickup_address=address, description='Sample', weight=0.5)
    result = asyncio.run(server.create_shipping_label('campaign~creator', data, {'id': 'brand'}))
    assert result['tracking_number'].startswith('TEST')
    assert result['courier_name'] == 'Test shipment (no courier booking)'
    assert result['label_url'] is None
    assert update.call_args.args[1]['$set']['is_test'] is True
    request.assert_not_called()


def test_live_credentials_available_only_when_test_mode_disabled(monkeypatch):
    monkeypatch.setenv('SHIPPING_TEST_MODE', 'false')
    monkeypatch.setenv('DELHIVERY_API_TOKEN', 'configured-token')
    assert server.delhivery_token() == 'configured-token'
