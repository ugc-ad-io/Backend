from unittest.mock import Mock

import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient

import server

COMMISSION = 'Commission: platform 20%, total wallet debit Rs. 5899 (Rs. 1222 per raw video x 3 videos, editing Rs. 0), each creator receives Rs. 1222 pre-tax'
BRIEF = f'Product: Serum\n\nMust include: product\nBudget visibility: hidden\nBudget: fixed Rs. 1222\n{COMMISSION}'
CREATOR = {'id': 'creator', 'role': 'creator'}


def test_stored_system_messages_lose_the_brief_but_keep_the_status():
    selected = ("🎉 Congratulations! You've been selected for the campaign \"Serum\"!\n\n💰 Payment: ₹1,222 held.\n"
                f"📅 Delivery: 5 days\n📋 Campaign Brief: {BRIEF}\n\nLet's discuss the next steps and get started!")
    text = server.message_to_chat_item({'sender_id': 'system', 'message': selected})['message']
    assert 'selected for the campaign' in text and '5 days' in text and "Let's discuss" in text
    assert 'Commission' not in text and 'Must include' not in text
    booking = server.chat_message_text({'sender_id': 'system', 'message': f'📋 Brief received. The work has started.\n\n{BRIEF}'})
    assert booking == '📋 Brief received. The work has started.'


def test_people_can_still_type_the_same_words():
    msg = {'sender_id': 'brand', 'message': '📋 Campaign Brief: see my notes'}
    assert server.chat_message_text(msg) == msg['message']


@pytest.mark.asyncio
async def test_creator_brief_hides_the_brand_fee_without_changing_the_brand_copy(monkeypatch):
    monkeypatch.setattr(server, 'db', AsyncMongoMockClient()['qa'])
    campaign = {'id': 'c', 'status': 'active', 'brief_text': BRIEF}
    scoped = await server.scope_campaign_to_creator(campaign, 'creator')
    assert scoped['brief_text'] == 'Product: Serum\n\nMust include: product\nBudget: fixed Rs. 1222'
    assert campaign['brief_text'] == BRIEF
    own = await server.scope_campaign_to_creator({'id': 'c', 'brief_text': 'Commission: earn 5% per sale'}, 'creator')
    assert own['brief_text'] == 'Commission: earn 5% per sale'


@pytest.mark.asyncio
async def test_my_bids_are_newest_first(monkeypatch):
    db = AsyncMongoMockClient()['qa_bids']
    monkeypatch.setattr(server, 'db', db)
    for cid, at in [('old', '2026-12-01T10:00:00+00:00'), ('new', '2026-12-15T10:00:00+00:00'), ('undated', None), ('mid', '2026-12-10T10:00:00+00:00')]:
        await db.campaigns.insert_one({'id': cid, 'title': cid, 'status': 'active', 'bids': [{'creator_id': 'creator', 'submitted_at': at}]})
    assert [b['campaign']['id'] for b in await server.get_my_bids(CREATOR)] == ['new', 'mid', 'old', 'undated']


def pin_api(monkeypatch, **kw):
    monkeypatch.setattr(server, '_dlv_headers', lambda: {})
    monkeypatch.setattr(server.requests, 'get', Mock(**kw))


def test_pincode_lookup(monkeypatch):
    reply = Mock()
    reply.json.return_value = {'delivery_codes': [{'postal_code': {'district': 'Thane', 'city': 'Navi Mumbai', 'state_code': 'MH'}}]}
    pin_api(monkeypatch, return_value=reply)
    assert server.lookup_pincode('400701', CREATOR) == {'city': 'Thane', 'state': 'Maharashtra'}
    reply.json.side_effect = lambda: [{'PostOffice': None}]   # unknown to Delhivery and India Post
    for pin, code in [('999999', 404), ('12ab', 400)]:
        with pytest.raises(HTTPException) as err:
            server.lookup_pincode(pin, CREATOR)
        assert err.value.status_code == code
    pin_api(monkeypatch, side_effect=OSError('down'))
    with pytest.raises(HTTPException) as err:
        server.lookup_pincode('400701', CREATOR)
    assert err.value.status_code == 502
