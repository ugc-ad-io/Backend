from types import SimpleNamespace
from unittest.mock import AsyncMock
import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient
import server

CREATOR = {'id': 'a', 'role': 'creator'}
BRAND = {'id': 'b', 'role': 'business'}


@pytest.fixture
def db(monkeypatch):
    db = AsyncMongoMockClient()['damage_return']
    monkeypatch.setattr(server, 'db', db)
    campaign = {'id': 'c', 'business_id': 'b', 'requires_shipment': True}
    monkeypatch.setattr(server, 'get_deal_context', AsyncMock(return_value={
        'campaign': campaign, 'creator': {'id': 'a'}, 'shipment': {'courier_status': 'delivered'}, 'receipt': {}}))
    for name in ('insert_deal_activity', 'insert_deal_system_message', 'notify_user'):
        monkeypatch.setattr(server, name, AsyncMock())
    return db


async def code(coro):
    with pytest.raises(HTTPException) as error:
        await coro
    return error.value.status_code


@pytest.mark.parametrize('urls', [[], ['/uploads/photo.jpg']])
async def test_damage_report_needs_a_video(db, urls):
    assert await code(server.report_deal_damage('c:a', SimpleNamespace(message='Broken', attachment_urls=urls), CREATOR)) == 400
    assert await db.deal_action_cards.count_documents({}) == 0


async def test_damage_report_accepts_signed_video_url(db):
    await server.report_deal_damage('c:a', SimpleNamespace(message='Broken', attachment_urls=['https://s3/x/dmg.MOV?sig=1']), CREATOR)
    assert await db.deal_action_cards.count_documents({'type': 'damage_report'}) == 1


async def test_existing_unboxing_video_counts_as_proof_for_older_app_builds(db, monkeypatch):
    monkeypatch.setattr(server, 'get_deal_context', AsyncMock(return_value={
        'campaign': {'id': 'c', 'business_id': 'b', 'requires_shipment': True}, 'creator': {'id': 'a'},
        'shipment': {'courier_status': 'delivered'}, 'receipt': {'unboxing_video_url': '/uploads/unbox.mp4'}}))
    data = SimpleNamespace(message='Broken', attachment_urls=[])
    await server.report_deal_damage('c:a', data, CREATOR)
    card = await db.deal_action_cards.find_one({'type': 'damage_report'})
    assert card['attachment_urls'] == ['/uploads/unbox.mp4']


async def test_return_flow_end_to_end(db):
    ask, ship, got = server.ReturnRequestSubmit(message='Send it back'), server.ReturnShipSubmit(courier_name='Delhivery', tracking_id='T1'), None
    # nothing to return until a damage report is open
    assert await code(server.request_deal_return('c:a', ask, BRAND)) == 409
    await server.report_deal_damage('c:a', SimpleNamespace(message='Broken', attachment_urls=['/uploads/d.mp4']), CREATOR)
    # only the brand asks; only the creator ships; shipping needs a request first
    assert await code(server.request_deal_return('c:a', ask, CREATOR)) == 403
    assert await code(server.ship_deal_return('c:a', ship, CREATOR)) == 409
    await server.request_deal_return('c:a', ask, BRAND)
    assert await code(server.request_deal_return('c:a', ask, BRAND)) == 409
    assert await code(server.ship_deal_return('c:a', ship, BRAND)) == 403
    assert await code(server.receive_deal_return('c:a', BRAND)) == 409
    assert await code(server.ship_deal_return('c:a', server.ReturnShipSubmit(courier_name=' ', tracking_id='T1'), CREATOR)) == 400
    await server.ship_deal_return('c:a', ship, CREATOR)
    assert await code(server.receive_deal_return('c:a', CREATOR)) == 403
    await server.receive_deal_return('c:a', BRAND)
    card = await db.deal_action_cards.find_one({'type': 'return_request'})
    assert (card['status'], card['courier_name'], card['tracking_id']) == ('received', 'Delhivery', 'T1')
    # the damage report itself stays open for admin/brand resolution
    assert (await db.deal_action_cards.find_one({'type': 'damage_report'}))['status'] == 'open'


async def received_return(db):
    await server.report_deal_damage('c:a', SimpleNamespace(message='Broken', attachment_urls=['/uploads/d.mp4']), CREATOR)
    await server.request_deal_return('c:a', server.ReturnRequestSubmit(), BRAND)
    await server.ship_deal_return('c:a', server.ReturnShipSubmit(courier_name='Delhivery', tracking_id='T1'), CREATOR)
    await server.receive_deal_return('c:a', BRAND)


async def test_outcome_needs_a_received_return_and_a_valid_choice(db):
    assert await code(server.resolve_deal_return('c:a', server.ReturnResolveSubmit(outcome='replace'), BRAND)) == 409
    await received_return(db)
    assert await code(server.resolve_deal_return('c:a', server.ReturnResolveSubmit(outcome='keep'), BRAND)) == 400
    assert await code(server.resolve_deal_return('c:a', server.ReturnResolveSubmit(outcome='replace'), CREATOR)) == 403
    # a new return cannot be requested while the outcome is still undecided
    assert await code(server.request_deal_return('c:a', server.ReturnRequestSubmit(), BRAND)) == 409


async def test_replacement_resets_the_shipment_and_receipt_but_keeps_the_creator_address(db):
    await db.shipments.insert_one({'campaign_id': 'c', 'creator_id': 'a', 'status': 'received', 'tracking_number': 'OLD1',
        'label_url': '/l.pdf', 'delivery_address': {'pincode': '560001'}, 'pickup_address': {'pincode': '110001'}})
    await db.deal_receipts.insert_one({'_id': 'receipt:c:a', 'campaign_id': 'c', 'creator_id': 'a', 'received_at': 'x'})
    await received_return(db)
    await server.resolve_deal_return('c:a', server.ReturnResolveSubmit(outcome='replace'), BRAND)
    ship = await db.shipments.find_one({'campaign_id': 'c', 'creator_id': 'a'})
    assert ship['status'] == 'awaiting_pickup_address' and ship['delivery_address'] == {'pincode': '560001'}
    assert not any(k in ship for k in ('tracking_number', 'label_url', 'pickup_address')) and ship['replacement_number'] == 1
    assert await db.deal_receipts.count_documents({}) == 0
    assert (await db.shipment_history.find_one({}))['tracking_number'] == 'OLD1'
    assert (await db.deal_action_cards.find_one({'type': 'damage_report'}))['status'] == 'resolved'
    assert (await db.deal_action_cards.find_one({'type': 'return_request'}))['resolution'] == 'replace'
    assert await code(server.resolve_deal_return('c:a', server.ReturnResolveSubmit(outcome='replace'), BRAND)) == 409


async def test_refund_opens_an_admin_dispute_and_moves_no_money(db, monkeypatch):
    monkeypatch.setattr(server, 'notify_admins', AsyncMock())
    await db.escrow.insert_one({'id': 'e', 'campaign_id': 'c', 'amount': 500, 'status': 'held'})
    await received_return(db)
    await server.resolve_deal_return('c:a', server.ReturnResolveSubmit(outcome='refund', message='Want money back'), BRAND)
    dispute = await db.disputes.find_one({})
    assert (dispute['dispute_type'], dispute['desired_outcome'], dispute['creator_id']) == ('damaged_wrong', 'full_refund', 'a')
    assert (await db.escrow.find_one({}))['status'] == 'on_hold'  # frozen for the admin, not refunded
    assert await db.users.count_documents({}) == 0
    assert (await db.deal_action_cards.find_one({'type': 'return_request'}))['resolution'] == 'refund'


async def test_replacement_is_refused_while_admin_is_already_reviewing(db, monkeypatch):
    monkeypatch.setattr(server, 'notify_admins', AsyncMock())
    await received_return(db)
    await db.disputes.insert_one({'id': 'd1', 'campaign_id': 'c', 'creator_id': 'a', 'status': 'open'})
    assert await code(server.resolve_deal_return('c:a', server.ReturnResolveSubmit(outcome='replace'), BRAND)) == 409
