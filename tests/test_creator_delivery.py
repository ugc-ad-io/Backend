import pytest
from mongomock_motor import AsyncMongoMockClient

import server
from portfolio_helpers import creator_delivery_days


def legacy_creator():
    return {'id': 'delivery-creator', 'role': 'creator', 'approval_status': 'approved',
            'profile_completed': True, 'profile': {'portfolio_items': [
                {'videoUrl': 'https://media/one.mp4', 'delivery': '2'},
                {'videoUrl': 'https://media/two.mp4', 'delivery': '4 days'},
            ]}}


def test_legacy_signup_delivery_is_available_on_public_creator_cards():
    creator = legacy_creator()
    assert creator_delivery_days(creator) == 4
    assert server.creator_directory_public_view(creator, 0)['delivery_days'] == 4


@pytest.mark.asyncio
async def test_edited_delivery_survives_save_and_takes_precedence_over_signup(monkeypatch):
    db = AsyncMongoMockClient()['creator_delivery']
    monkeypatch.setattr(server, 'db', db)
    creator = legacy_creator()
    await db.users.insert_one(dict(creator))
    await server.update_creator_profile(server.CreatorProfileUpdate(
        delivery_days=6, rate_card={'delivery_days': 6},
    ), creator)
    saved = await db.users.find_one({'id': creator['id']})
    assert saved['profile']['delivery_days'] == 6
    assert saved['profile']['rate_card']['delivery_days'] == 6
    assert server.creator_directory_public_view(saved, 0)['delivery_days'] == 6


@pytest.mark.parametrize('value', [None, '', 0, -1, False, 'unknown', float('inf'), 2.5])
def test_no_invented_delivery(value):
    assert creator_delivery_days({'profile': {'delivery_days': value}}) is None
