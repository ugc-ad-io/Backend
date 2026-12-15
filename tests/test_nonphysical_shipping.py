"""Nonphysical product type overrides stale shipment flags and records."""
import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient
import server
from campaign_helpers import campaign_requires_shipment, normalize_campaign_response


@pytest.mark.parametrize('product_type', ['digital', 'service', 'other', ' Digital '])
@pytest.mark.asyncio
async def test_nonphysical_ignores_stale_shipping(monkeypatch, product_type):
    db = AsyncMongoMockClient()['nonphysical']
    monkeypatch.setattr(server, 'db', db)
    c = {'id': 'digital', 'business_id': 'brand', 'selected_creator': 'creator',
         'status': 'in_progress', 'product_type': product_type,
         'requires_shipment': True, 'shipment_required': True, 'shipment_option': 'yes'}
    await db.campaigns.insert_one(dict(c))
    assert not campaign_requires_shipment(c)
    normalized = normalize_campaign_response(dict(c))
    assert not normalized['requires_shipment'] and not normalized['shipment_required']
    assert not server.normalize_shipment(c, {'status': 'shipped'})['required']
    assert server.normalize_shipment(c, {'status': 'shipped'})['courier_status'] is None
    assert server.dashboard_stage(c, None, {'status': 'shipped'})['stage'] == 'in_progress'
    assert not server.product_has_arrived(c, {'status': 'delivered'}, {})
    for status in ['shipped', 'delivered', 'received']:
        state = server.compute_deal_state(c, {'status': status}, {}, None, None, [])
        assert state['primary_next_action'] == 'Submit content'
    await server.ensure_ready_for_content(c, 'creator')
    await server.notify_confirm_delivery_address(c, 'creator')
    assert await db.in_app_notifications.count_documents({}) == 0
    assert await server.admin_shipping_requests({'id': 'admin', 'role': 'admin'}) == []


@pytest.mark.asyncio
async def test_physical_still_requires_delivery(monkeypatch):
    monkeypatch.setattr(server, 'db', AsyncMongoMockClient()['physical'])
    c = {'id': 'physical', 'product_type': 'physical', 'status': 'in_progress'}
    assert campaign_requires_shipment(c)
    assert server.compute_deal_state(c, None, {}, None, None, [])['primary_next_action'] == 'Upload shipment tracking'
    with pytest.raises(HTTPException) as exc:
        await server.ensure_ready_for_content(c, 'creator')
    assert exc.value.status_code == 409


def test_legacy_flag_without_product_type_still_supported():
    assert campaign_requires_shipment({'requires_shipment': True})
    assert campaign_requires_shipment({'shipment_required': True})
    assert not campaign_requires_shipment({})
