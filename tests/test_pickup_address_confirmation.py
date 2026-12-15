from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient

import server

ADDRESS = dict(full_name="Brand Team", phone="9876543210", line1="10 Main Road",
               line2="", city="Mumbai", state="Maharashtra", pincode="400001", country="India")
BRAND = {"id": "brand", "role": "business"}


@pytest.fixture
async def database(monkeypatch):
    db = AsyncMongoMockClient()['pickup_confirmation']
    monkeypatch.setattr(server, 'db', db)
    monkeypatch.setattr(server, 'require_shipping_unlocked', AsyncMock())
    monkeypatch.setattr(server, 'auto_generate_shipping_label', AsyncMock(return_value=None))
    monkeypatch.setattr(server, 'notify_admins', AsyncMock())
    monkeypatch.setattr(server, 'insert_deal_system_message', AsyncMock())
    await db.campaigns.insert_one({"id": "brief", "business_id": "brand", "requires_shipment": True,
                                   "selected_creators": ["first", "second"], "status": "in_progress"})
    await db.users.insert_many([dict(BRAND), {"id": "first", "role": "creator"},
                                {"id": "second", "role": "creator"}])
    return db


@pytest.mark.asyncio
async def test_brand_confirms_each_creator_and_reuses_saved_address(database):
    await server.save_shipping_address(server.ShippingAddressSubmit(**ADDRESS, campaign_id="brief", creator_id="first"), BRAND)
    first = await server.get_shipping_address("brief", "first", BRAND)
    second = await server.get_shipping_address("brief", "second", BRAND)
    assert first['brand_confirmed'] is True
    assert second['brand_confirmed'] is False
    assert second['address']['line1'] == ADDRESS['line1']
    await server.save_shipping_address(server.ShippingAddressSubmit(**ADDRESS, campaign_id="brief", creator_id="second"), BRAND)
    assert (await server.get_shipping_address("brief", "second", BRAND))['brand_confirmed'] is True
    assert await database.shipments.count_documents({"campaign_id": "brief"}) == 2


@pytest.mark.asyncio
async def test_change_second_pickup_preserves_first_and_delivery_privacy(database):
    for cid in ['first', 'second']:
        await server.save_shipping_address(server.ShippingAddressSubmit(**ADDRESS, campaign_id="brief", creator_id=cid), BRAND)
    await database.shipments.update_one({"creator_id": "second"}, {"$set": {"delivery_address": {**ADDRESS, "line1": "Private creator home"}}})
    await server.save_shipping_address(server.ShippingAddressSubmit(**{**ADDRESS, "line1": "New warehouse"}, campaign_id="brief", creator_id="second"), BRAND)
    assert (await server.get_shipping_address("brief", "first", BRAND))['address']['line1'] == ADDRESS['line1']
    second = await server.get_shipping_address("brief", "second", BRAND)
    assert second['address']['line1'] == 'New warehouse'
    assert second['both_ready'] is True
    assert 'Private creator home' not in str(second)
    server.auto_generate_shipping_label.assert_not_awaited()


@pytest.mark.asyncio
async def test_sibling_address_is_not_silently_confirmed(database):
    await database.shipments.insert_one({"campaign_id": "brief", "creator_id": "first", "pickup_address": ADDRESS,
                                         "product": {"description": "Serum", "weight": 1}})
    second = await server.find_shipment_with_brand_details('brief', 'second')
    assert not second.get('pickup_address')
    suggestion = await server.get_shipping_address('brief', 'second', BRAND)
    assert suggestion['address']['line1'] == ADDRESS['line1']
    assert suggestion['brand_confirmed'] is False


@pytest.mark.asyncio
@pytest.mark.parametrize('target,booked', [('stranger', False), ('second', True)])
async def test_rejected_changes_do_not_mutate_account(database, target, booked):
    if booked:
        await database.shipments.insert_one({"campaign_id": "brief", "creator_id": target, "tracking_number": "AWB"})
    with pytest.raises(HTTPException):
        await server.save_shipping_address(server.ShippingAddressSubmit(**ADDRESS, campaign_id="brief", creator_id=target), BRAND)
    assert not (await database.users.find_one({"id": "brand"})).get('profile')
