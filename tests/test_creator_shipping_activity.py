import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
import server


@pytest.mark.parametrize('status,event_type', [('shipped', 'shipment_dispatched'), ('in_transit', 'shipment_in_transit'), ('delivered', 'delivered'), ('received', 'delivered')])
def test_courier_milestone_is_visible_with_existing_activity(status, event_type):
    existing = [{'id': str(i), 'timestamp': '2026-12-17T14:00:00Z', 'event_type': 'label_generated'} for i in range(7)]
    shipment = {'status': status, 'courier_name': 'Delhivery', 'updated_at': '2026-12-22T12:00:00+05:30'}
    feed = server.shipment_activity_feed(existing, shipment, 'campaign', 'creator')
    assert feed[0]['event_type'] == event_type
    assert feed[0]['actor_name'] == 'Delhivery'
    assert len(existing) == 7
    assert server.shipment_activity_feed(feed, shipment, 'campaign', 'creator') == feed
    assert server.shipment_activity_feed(existing, shipment, 'campaign', 'other')[0]['id'] != feed[0]['id']


def test_activity_uses_delivery_time_and_sorts_timezone_offsets():
    old = [{'event_type': 'label_generated', 'timestamp': None}, {'event_type': 'receipt_confirmed', 'timestamp': '2026-12-22T08:00:00Z'}]
    shipment = {'status': 'delivered', 'delivered_at': '2026-12-22T12:00:00+05:30', 'updated_at': '2026-12-23T12:00:00Z'}
    feed = server.shipment_activity_feed(old, shipment, 'c', 'a')
    assert [item['event_type'] for item in feed] == ['receipt_confirmed', 'delivered', 'label_generated']
    assert feed[1]['timestamp'] == shipment['delivered_at']


def test_pending_shipment_does_not_invent_dispatch():
    assert server.shipment_activity_feed([], {'status': 'awaiting_pickup'}, 'c', 'a') == []


def test_sync_uses_courier_delivery_time_and_refreshes_after_two_minutes(monkeypatch):
    monkeypatch.setenv('SHIPPING_TEST_MODE', 'false')
    monkeypatch.setenv('DELHIVERY_API_TOKEN', 'token')
    monkeypatch.setattr(server.requests, 'get', Mock(return_value=Mock(json=Mock(return_value={
        'ShipmentData': [{'Shipment': {'Status': {'Status': 'Delivered', 'StatusDateTime': '2026-12-22T12:15:00'}}}]
    }))))
    monkeypatch.setattr(server, 'shipment_match_filter', AsyncMock(return_value={'campaign_id': 'c', 'creator_id': 'a'}))
    save = AsyncMock(return_value=SimpleNamespace(matched_count=1))
    monkeypatch.setattr(server, 'db', SimpleNamespace(shipments=SimpleNamespace(update_one=save)))
    shipment = {'status': 'in_transit', 'courier_name': 'Delhivery', 'tracking_number': '123',
                'courier_synced_at': (datetime.now(timezone.utc) - timedelta(minutes=3)).isoformat()}
    asyncio.run(server.sync_courier('c', 'a', shipment))
    assert shipment['status'] == 'delivered'
    assert shipment['delivered_at'] == '2026-12-22T12:15:00+05:30'
    assert save.call_args.args[0]['creator_id'] == 'a'


def test_sync_does_not_return_a_status_that_lost_a_concurrent_receipt(monkeypatch):
    monkeypatch.setenv('SHIPPING_TEST_MODE', 'false')
    monkeypatch.setattr(server, 'delhivery_track', lambda awb: {'status': 'in_transit'})
    monkeypatch.setattr(server, 'shipment_match_filter', AsyncMock(return_value={'campaign_id': 'c', 'creator_id': 'a'}))
    saved = {'status': 'received', 'courier_status': 'delivered'}
    monkeypatch.setattr(server, 'db', SimpleNamespace(shipments=SimpleNamespace(
        update_one=AsyncMock(return_value=SimpleNamespace(matched_count=0)), find_one=AsyncMock(return_value=saved))))
    shipment = {'status': 'shipped', 'courier_name': 'Delhivery', 'tracking_number': '123'}
    asyncio.run(server.sync_courier('c', 'a', shipment))
    assert shipment['status'] == 'received'
