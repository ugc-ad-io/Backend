import asyncio
import re
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from mongomock_motor import AsyncMongoMockClient

import server
from account_email import make_email_router


@pytest.fixture
def database(monkeypatch):
    db = AsyncMongoMockClient()['pdf_audit']
    monkeypatch.setattr(server, 'db', db)
    return db


def test_brand_settings_restore_onboarding_phone_and_company_details():
    user = {'email': 'owner@example.com', 'phone_full': '+91 9876543210',
            'profile': {'business_name': 'Glow', 'phone': '+44 1234567890', 'gstin': 'GST-SUBMITTED', 'country': 'UK'}}
    assert server.business_profile_defaults(user)['phone_number'] == '+44 1234567890'
    assert server.business_profile_defaults(user, {'phone_number': 'saved'})['phone_number'] == 'saved'
    assert server.business_company_defaults(user)['gst_number'] == 'GST-SUBMITTED'
    assert server.business_company_defaults(user)['country'] == 'UK'
    assert server.business_profile_defaults({**user, 'profile': {}})['phone_number'] == '+91 9876543210'


@pytest.mark.parametrize('stored,expected', [(None, 'Starter'), ('Pro', 'Starter'), ('Brand Pro', 'Starter'), ('Growth', 'Growth'), ('Brand Scale', 'Scale')])
def test_plan_identity_is_not_inferred_from_a_discounted_fee(stored, expected):
    assert server.business_plan_name({}, {'plan_name': stored}) == expected


@pytest.mark.asyncio
async def test_team_settings_use_the_workspace_plan_and_balance(database):
    await database.users.insert_one({'id': 'owner', 'role': 'business', 'plan_name': 'Growth', 'balance': 9000})
    member = {'id': 'member', 'role': 'business', 'team_of': 'owner', 'balance': 0}
    summary = await server.get_business_settings_summary(member)
    billing = await server.get_business_settings_billing(member)
    assert summary['active_plan'] == billing['plan_name'] == 'Growth'
    assert summary['wallet_balance'] == 9000


@pytest.mark.asyncio
@pytest.mark.parametrize('action', ['request_info', 'reject', 'approve'])
async def test_only_a_real_approval_records_an_approval_timestamp(database, monkeypatch, action):
    monkeypatch.setattr(server, 'send_email', AsyncMock())
    await database.users.insert_one({'id': 'brand', 'role': 'business', 'email': 'brand@example.com', 'approved_at': 'stale'})
    await server.approve_profile(server.ApprovalAction(item_id='brand', action=action), {'id': 'admin', 'role': 'admin'})
    saved = await database.users.find_one({'id': 'brand'})
    assert saved['reviewed_at']
    assert ('approved_at' in saved) == (action == 'approve')


@pytest.mark.asyncio
@pytest.mark.parametrize('action', ['approve', 'reject'])
async def test_kyc_decision_links_to_kyc_and_sends_email_even_in_quiet_hours(database, monkeypatch, action):
    notify = AsyncMock()
    monkeypatch.setattr(server, 'notify_user', notify)
    monkeypatch.setattr(server, 'log_admin_action', AsyncMock())
    await database.users.insert_one({'id': 'creator', 'role': 'creator', 'kyc': {'status': 'pending'}})
    await server.admin_review_kyc('creator', {'action': action, 'reason': 'PAN not readable'}, {'id': 'admin', 'role': 'admin', 'admin_scope': 'all'})
    assert notify.call_args.kwargs['link'] == '/kyc'
    assert notify.call_args.kwargs['email'] is True
    assert notify.call_args.kwargs['critical'] is True
    user = await database.users.find_one({'id': 'creator'})
    assert user.get('approval_status') is None  # KYC and profile review remain independent.


@pytest.mark.asyncio
async def test_kyc_rejects_implausible_dob_before_accepting_documents(database):
    with pytest.raises(HTTPException, match='valid date of birth'):
        await server.submit_kyc({'full_legal_name': 'Test Creator', 'pan_number': 'ABCDE1234F', 'date_of_birth': '1792-02-14'}, {'id': 'creator', 'role': 'creator'})


@pytest.mark.asyncio
async def test_email_change_requires_a_valid_code_and_preserves_pending_review(database):
    user = {'id': 'brand', 'role': 'business', 'email': 'old@example.com', 'approval_status': 'more_info'}
    await database.users.insert_one(dict(user))
    send = AsyncMock(return_value={'success': True})
    app = FastAPI()
    app.include_router(make_email_router(lambda: database, lambda: user, send, lambda *args: 'new-session'))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        assert (await client.post('/auth/email/request', json={'email': 'new@brand.com'})).status_code == 200
        assert (await database.users.find_one({'id': 'brand'}))['email'] == 'old@example.com'
        code = re.search(r'<strong>(\d{6})</strong>', send.call_args.args[2])[1]
        wrong = '999999' if code != '999999' else '000000'
        assert (await client.post('/auth/email/confirm', json={'email': 'new@brand.com', 'code': wrong})).status_code == 400
        response = await client.post('/auth/email/confirm', json={'email': 'new@brand.com', 'code': code})
        assert response.status_code == 200 and response.json()['token'] == 'new-session'
        assert (await client.post('/auth/email/confirm', json={'email': 'new@brand.com', 'code': code})).status_code == 400
    saved = await database.users.find_one({'id': 'brand'})
    assert saved['email'] == 'new@brand.com' and saved['approval_status'] == 'more_info'
    assert (await database.business_settings.find_one({'business_id': 'brand'}))['profile']['work_email'] == 'new@brand.com'


@pytest.mark.asyncio
async def test_email_change_checks_duplicates_delivery_and_attempt_limit(database):
    user = {'id': 'brand', 'role': 'business', 'email': 'old@example.com'}
    await database.users.insert_many([dict(user), {'id': 'other', 'email': 'Taken@brand.com'}])
    send = AsyncMock(return_value={'error': 'email unavailable'})
    app = FastAPI()
    app.include_router(make_email_router(lambda: database, lambda: user, send, lambda *args: 'token'))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        assert (await client.post('/auth/email/request', json={'email': 'taken@brand.com'})).status_code == 409
        assert (await client.post('/auth/email/request', json={'email': 'new@brand.com'})).status_code == 503
        assert not await database.email_changes.find_one({'_id': 'brand'})
        send.return_value = {'success': True}
        assert (await client.post('/auth/email/request', json={'email': 'new@brand.com'})).status_code == 200
        code = re.search(r'<strong>(\d{6})</strong>', send.call_args.args[2])[1]
        wrong = '999999' if code != '999999' else '000000'
        assert (await client.post('/auth/email/request', json={'email': 'new@brand.com'})).status_code == 429
        for _ in range(5):
            assert (await client.post('/auth/email/confirm', json={'email': 'new@brand.com', 'code': wrong})).status_code == 400
        assert (await client.post('/auth/email/confirm', json={'email': 'new@brand.com', 'code': code})).status_code == 400
        assert (await database.users.find_one({'id': 'brand'}))['email'] == 'old@example.com'


@pytest.mark.asyncio
async def test_google_signin_keeps_the_same_brand_after_a_verified_email_change(database, monkeypatch):
    await database.users.insert_one({'id': 'brand', 'email': 'new@brand.com', 'google_id': 'google-sub',
        'role': 'business', 'profile_completed': True, 'approval_status': 'more_info', 'active': False})
    monkeypatch.setattr(server, '_google_audiences', lambda: ['test-app'])
    monkeypatch.setattr(server, '_verify_google_id_token', lambda token: {
        'sub': 'google-sub', 'aud': 'test-app', 'email': 'original@gmail.com', 'email_verified': True})
    response = await server.google_auth(server.GoogleAuthRequest(credential='credential'), totp_token=None)
    assert response['user_id'] == 'brand' and response['approval_status'] == 'more_info'
    assert await database.users.count_documents({}) == 1
    assert (await database.users.find_one({'id': 'brand'}))['active'] is True


@pytest.mark.asyncio
async def test_expired_email_code_cannot_change_login(database):
    user = {'id': 'brand', 'email': 'old@example.com', 'role': 'business'}
    await database.users.insert_one(dict(user))
    await database.email_changes.insert_one({'_id': 'brand', 'email': 'new@brand.com',
        'expires_at': (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(), 'attempts': 0})
    app = FastAPI()
    app.include_router(make_email_router(lambda: database, lambda: user, AsyncMock(), lambda *args: 'token'))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        assert (await client.post('/auth/email/confirm', json={'email': 'new@brand.com', 'code': '123456'})).status_code == 400
    assert (await database.users.find_one({'id': 'brand'}))['email'] == 'old@example.com'


@pytest.mark.asyncio
async def test_concurrent_verified_email_changes_cannot_create_duplicate_accounts(database):
    users = [{'id': str(i), 'email': f'old{i}@example.com', 'role': 'business'} for i in range(2)]
    await database.users.insert_many([dict(user) for user in users])
    clients, codes = [], []
    try:
        for user in users:
            send = AsyncMock(return_value={'success': True})
            app = FastAPI()
            app.include_router(make_email_router(lambda: database, lambda user=user: user, send, lambda *args: 'session'))
            client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test')
            clients.append(client)
            assert (await client.post('/auth/email/request', json={'email': 'shared@brand.com'})).status_code == 200
            codes.append(re.search(r'<strong>(\d{6})</strong>', send.call_args.args[2])[1])
        responses = await asyncio.gather(*[client.post('/auth/email/confirm', json={'email': 'shared@brand.com', 'code': code}) for client, code in zip(clients, codes)])
        assert sorted(response.status_code for response in responses) == [200, 409]
        assert await database.users.count_documents({'email': 'shared@brand.com'}) == 1
    finally:
        for client in clients:
            await client.aclose()
