from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient

import server


@pytest.mark.parametrize('value', [
    '@example.user', 'example.user', 'https://www.instagram.com/example.user/?igsh=abc',
    'instagram.com/example.user', 'https://instagram.com/EXAMPLE.USER/',
])
def test_profile_inputs_normalize(value):
    assert server._instagram_handle(value) == 'example.user'


@pytest.mark.parametrize('value', [
    '@@person', '@.person', '@person.', '@per..son', '@' + 'a' * 31,
    'https://instagram.com/' + 'a' * 31, 'https://instagram.com/p/abc',
    'https://instagram.com/reels/', 'https://instagram.com/accounts/',
    'https://instagram.com/person/extra', 'https://instagram.com.evil.com/person',
    'https://evil.com/person', 'https://evil.com@instagram.com/person',
    'https://instagram.com/person?bad param',
])
def test_rejects_non_profile_inputs(value):
    assert server._instagram_handle(value) == ''


@pytest.mark.parametrize('status,body,valid', [
    (200, '{"username": "example.user"}', True),
    (200, '{"username":"other.user"}', False),
    (200, '<link rel="canonical" content="https://www.instagram.com/example.user/">Log in', False),
    (200, 'Sorry, this page isn\'t available', False),
    (404, '', False), (429, '', False), (403, '', False),
])
def test_only_positive_profile_evidence_passes(monkeypatch, status, body, valid):
    monkeypatch.setattr(server.requests, 'get', Mock(return_value=SimpleNamespace(status_code=status, text=body)))
    assert (server._check_instagram_sync('@example.user').get('valid') is True) is valid


@pytest.mark.asyncio
@pytest.mark.parametrize('role', ['creator', 'business'])
async def test_profile_save_checks_format_without_account_lookup(monkeypatch, role):
    database = AsyncMongoMockClient()['instagram_format_only']
    monkeypatch.setattr(server, 'db', database)
    lookup = Mock(side_effect=AssertionError('Profile submission must not look up Instagram'))
    monkeypatch.setattr(server, '_check_instagram_sync', lookup)
    user = {'id': 'applicant', 'role': role}
    await database.users.insert_one(dict(user))
    model, save = (server.CreatorProfileUpdate, server.update_creator_profile) if role == 'creator' else (server.BusinessProfileUpdate, server.update_business_profile)
    await save(model(social_links={'instagram': '@random_handle'}), user)
    saved = await database.users.find_one({'id': user['id']})
    assert saved['profile']['social_links']['instagram'] == 'https://instagram.com/random_handle'
    lookup.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize('role', ['creator', 'business'])
async def test_malformed_instagram_cannot_be_saved(monkeypatch, role):
    database = AsyncMongoMockClient()['instagram_invalid_format']
    monkeypatch.setattr(server, 'db', database)
    user = {'id': 'applicant', 'role': role}
    await database.users.insert_one(dict(user))
    model, save = (server.CreatorProfileUpdate, server.update_creator_profile) if role == 'creator' else (server.BusinessProfileUpdate, server.update_business_profile)
    with pytest.raises(HTTPException) as exc:
        await save(model(social_links={'instagram': '@@invalid'}), user)
    assert exc.value.status_code == 400
    assert 'profile' not in await database.users.find_one({'id': user['id']})


@pytest.mark.asyncio
@pytest.mark.parametrize('role', ['creator', 'business'])
async def test_confirmed_account_saved_as_profile_url(monkeypatch, role):
    database = AsyncMongoMockClient()['instagram_validation']
    monkeypatch.setattr(server, 'db', database)
    monkeypatch.setattr(server, '_check_instagram_sync', Mock(return_value={'valid': True}))
    user = {'id': 'applicant', 'role': role}
    await database.users.insert_one(dict(user))
    model, save = (server.CreatorProfileUpdate, server.update_creator_profile) if role == 'creator' else (server.BusinessProfileUpdate, server.update_business_profile)
    await save(model(social_links={'instagram': 'https://www.instagram.com/Example.User/?igsh=abc'}), user)
    saved = await database.users.find_one({'id': user['id']})
    assert saved['profile']['social_links']['instagram'] == 'https://instagram.com/example.user'


@pytest.mark.asyncio
@pytest.mark.parametrize('role', ['creator', 'business'])
@pytest.mark.parametrize('raw', ['https://www.instagram.com/golden.filter/', '@golden.filter'])
async def test_unavailable_instagram_lookup_does_not_block_valid_profile_save(monkeypatch, role, raw):
    database = AsyncMongoMockClient()['instagram_best_effort']
    monkeypatch.setattr(server, 'db', database)
    monkeypatch.setattr(server, '_check_instagram_sync', Mock(return_value={'uncertain': True, 'reason': 'unverified'}))
    user = {'id': 'applicant', 'role': role}
    await database.users.insert_one(dict(user))
    model, save = (server.CreatorProfileUpdate, server.update_creator_profile) if role == 'creator' else (server.BusinessProfileUpdate, server.update_business_profile)
    await save(model(social_links={'instagram': raw}), user)
    saved = await database.users.find_one({'id': user['id']})
    assert saved['profile']['social_links']['instagram'] == 'https://instagram.com/golden.filter'
