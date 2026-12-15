from unittest.mock import AsyncMock
import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient
import server


@pytest.fixture
def database(monkeypatch):
    db = AsyncMongoMockClient()['shipping_acceptance']
    monkeypatch.setattr(server, 'db', db)
    monkeypatch.setattr(server, 'send_email', AsyncMock())
    return db


def brief(**extra):
    return {'id': 'brief', 'business_id': 'brand', 'selected_creator': 'creator',
            'status': 'in_progress', 'product_type': 'physical', 'visibility': 'private', **extra}


@pytest.mark.asyncio
@pytest.mark.parametrize('status', [None, 'open', 'pending', 'counter', 'reject', 'rejected'])
async def test_shipping_requires_acceptance(database, status):
    c = brief()
    await database.campaigns.insert_one(dict(c))
    if status:
        await database.chat_action_cards.insert_one({'id': 'invite', 'type': 'private_invitation',
            'deal_id': 'brief', 'status': status, 'sender_id': 'brand', 'recipient_id': 'creator'})
    assert not await server.shipping_is_unlocked(c)
    await server.notify_confirm_delivery_address(c, 'creator')
    assert await database.in_app_notifications.count_documents({}) == 0
    address = server.ShippingAddressSubmit(campaign_id='brief', full_name='Creator', phone='9999999999',
        line1='Street', city='Indore', state='MP', pincode='452001')
    with pytest.raises(HTTPException) as exc:
        await server.save_shipping_address(address, {'id': 'creator', 'role': 'creator'})
    assert exc.value.status_code == 409
    assert await database.shipments.count_documents({}) == 0
    assert await server.admin_shipping_requests({'id': 'admin', 'role': 'admin'}) == []
    assert await database.users.count_documents({}) == 0
    with pytest.raises(HTTPException) as exc:
        await server.require_shipping_unlocked(c)
    assert exc.value.status_code == 409


@pytest.mark.asyncio
@pytest.mark.parametrize('booking', ['pending_creator', 'price_revision', 'declined'])
async def test_booking_must_be_accepted(database, booking):
    assert not await server.shipping_is_unlocked(brief(booking_status=booking))


@pytest.mark.asyncio
@pytest.mark.parametrize('status', ['accept', 'accepted'])
async def test_accepted_invitation_unlocks_shipping(database, status):
    c = brief()
    await database.chat_action_cards.insert_one({'id': 'invite', 'type': 'private_invitation',
        'deal_id': 'brief', 'status': status})
    assert await server.shipping_is_unlocked(c)


@pytest.mark.asyncio
async def test_accepted_counter_and_booking_unlock_shipping(database):
    assert await server.shipping_is_unlocked(brief(counter_accepted={'card_id': 'counter'}))
    assert await server.shipping_is_unlocked(brief(booking_status='accepted'))
    assert not await server.shipping_is_unlocked(brief(status='cancelled', booking_status='accepted'))
