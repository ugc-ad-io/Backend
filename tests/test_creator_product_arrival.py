from types import SimpleNamespace
from unittest.mock import AsyncMock
import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient
import server


@pytest.mark.parametrize('status', [None, 'pending', 'address_confirmed', 'shipped', 'in_transit'])
@pytest.mark.parametrize('path', ['damage', 'action', 'chat'])
async def test_early_damage_reports_cannot_write_or_pause_an_order(monkeypatch, status, path):
    db = AsyncMongoMockClient()['early_damage']
    monkeypatch.setattr(server, 'db', db)
    context = {'campaign': {'id': 'c', 'business_id': 'b', 'requires_shipment': True},
               'creator': {'id': 'a'}, 'shipment': {'courier_status': status, 'delivery_address': {'confirmed': True}}, 'receipt': {}}
    monkeypatch.setattr(server, 'get_deal_context', AsyncMock(return_value=context))
    monkeypatch.setattr(server, 'validate_chat_access', AsyncMock())
    actor = {'id': 'a', 'role': 'creator'}
    data = SimpleNamespace(type='damage_report', deal_id='c:a', recipient_id='b', message='Broken', attachment_urls=[])
    with pytest.raises(HTTPException) as error:
        if path == 'damage':
            await server.report_deal_damage('c:a', data, actor)
        elif path == 'action':
            await server.create_deal_action_card('c:a', data, actor)
        else:
            await server.create_chat_action_card(data, actor)
    assert error.value.status_code == 409
    assert await db.deal_action_cards.count_documents({}) == 0
    assert await db.chat_action_cards.count_documents({}) == 0
    assert await db.escrow.count_documents({}) == 0


@pytest.mark.parametrize('shipment,receipt', [({'courier_status': 'delivered'}, {}),
    ({'status': 'received'}, {}), ({'status': 'in_transit'}, {'received_at': '2026-12-11T10:00:00Z'})])
async def test_delivery_or_confirmed_receipt_enables_damage_reporting(monkeypatch, shipment, receipt):
    db = AsyncMongoMockClient()['delivered_damage']
    monkeypatch.setattr(server, 'db', db)
    campaign = {'id': 'c', 'business_id': 'b', 'requires_shipment': True}
    monkeypatch.setattr(server, 'get_deal_context', AsyncMock(return_value={
        'campaign': campaign, 'creator': {'id': 'a'}, 'shipment': shipment, 'receipt': receipt}))
    monkeypatch.setattr(server, 'insert_deal_activity', AsyncMock())
    monkeypatch.setattr(server, 'insert_deal_system_message', AsyncMock())
    await server.report_deal_damage('c:a', SimpleNamespace(message='Broken', attachment_urls=['/uploads/broken.mp4']), {'id': 'a', 'role': 'creator'})
    assert await db.deal_action_cards.count_documents({'type': 'damage_report', 'creator_id': 'a'}) == 1


def test_nonphysical_campaign_cannot_report_product_damage():
    assert not server.product_has_arrived({'requires_shipment': False}, {'status': 'delivered'}, {})


def test_brief_sections_show_fallback_text_once_and_preserve_distinct_requirements():
    text = 'Product\nCampaign: Test\nBrand: Example'
    sections = server.get_brief_sections({'brief_text': text, 'creative_requirements': text,
        'review_summary': text, 'creative_restrictions': 'No competitor logos', 'budget_min': 100, 'budget_max': 100})
    assert [s['content'] for s in sections].count(text) == 1
    assert any(s['content'] == 'No competitor logos' for s in sections)
    assert not any(s['content'] == 'Not specified' for s in sections)
