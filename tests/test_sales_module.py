import asyncio
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from mongomock_motor import AsyncMongoMockClient

import sales_module as sales


@pytest.fixture
async def desk():
    db = AsyncMongoMockClient()['sales_tests']
    await sales.ensure_sales_indexes(db)
    users = [
        {'id': 'root', 'role': 'admin', 'admin_role': 'founder', 'nickname': 'Super Admin'},
        {'id': 'manager', 'role': 'admin', 'admin_role': 'sales_manager', 'nickname': 'Manager'},
        {'id': 'alice', 'role': 'admin', 'admin_role': 'sales', 'sales_manager_id': 'manager', 'nickname': 'Alice', 'sales_referral_code': 'ALICE'},
        {'id': 'bob', 'role': 'admin', 'admin_role': 'sales', 'sales_manager_id': 'manager', 'nickname': 'Bob', 'sales_referral_code': 'BOB'},
        {'id': 'outsider', 'role': 'admin', 'admin_role': 'sales', 'sales_manager_id': 'other-manager', 'nickname': 'Other Team'},
        {'id': 'other-manager', 'role': 'admin', 'admin_role': 'sales_manager', 'nickname': 'Other Manager'},
    ]
    await db.users.insert_many(users)
    actor = dict(users[2])
    async def current():
        return actor
    notify, notify_admins = AsyncMock(), AsyncMock()
    router = sales.make_sales_router(lambda: db, current, notify, notify_admins)
    app = FastAPI()
    app.include_router(router)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        yield db, actor, client, users, router, notify


async def test_shared_demo_login_permissions_and_no_secret_audit(desk):
    db, actor, client, users, _, _ = desk
    assert (await client.get('/sales/demo-login')).json() == {}
    credentials = {'email': 'demo@example.com', 'password': 'shared-demo-password'}
    assert (await client.put('/sales/demo-login', json=credentials)).status_code == 403
    become(actor, users, 'manager')
    assert (await client.put('/sales/demo-login', json=credentials)).status_code == 403
    become(actor, users, 'root')
    assert (await client.put('/sales/demo-login', json=credentials)).status_code == 200
    for who in ['alice', 'outsider', 'manager', 'root']:
        become(actor, users, who)
        response = await client.get('/sales/demo-login')
        assert response.json() == credentials
        assert response.headers['cache-control'] == 'no-store'
    audits = await db.sales_audit.find({}).to_list(None)
    assert credentials['password'] not in str(audits)
    # Resetting the old simulated sandbox must preserve the team's login.
    await client.post('/sales/demo/reset')
    assert (await client.get('/sales/demo-login')).json() == credentials
    actor.clear()
    actor.update({'id': 'brand', 'role': 'business'})
    assert (await client.get('/sales/demo-login')).status_code == 403
    assert (await client.put('/sales/demo-login', json=credentials)).status_code == 403


async def test_shared_demo_login_validates_and_replaces_credentials(desk):
    _, actor, client, users, _, _ = desk
    become(actor, users, 'root')
    for fields in [{'email': 'invalid', 'password': 'secret'}, {'email': 'demo@example.com', 'password': ''}]:
        assert (await client.put('/sales/demo-login', json=fields)).status_code == 422
    for password in ['old-password', 'new-password']:
        assert (await client.put('/sales/demo-login', json={'email': ' Demo@Example.com ', 'password': password})).status_code == 200
    assert (await client.get('/sales/demo-login')).json() == {'email': 'demo@example.com', 'password': 'new-password'}


def become(actor, users, who):
    actor.clear()
    actor.update(next(u for u in users if u['id'] == who))


async def lead(client, **fields):
    return await client.post('/sales/leads', json={'brand_name': 'Acme', 'email': 'owner@acme.io', 'phone': '9876543210',
        'contact_person': 'Private Contact', 'notes': 'Private Notes', 'website': 'https://acme.io', 'request_id': 'lead-request-1', **fields})


async def brand(db, code='ALICE', brand_id='brand'):
    fields = await sales.referral_fields(db, code, 'business')
    row = {'id': brand_id, 'role': 'business', 'email': 'owner@acme.io', 'phone': '9876543210',
        'created_at': sales.now(), 'balance': 10000, 'approval_status': 'approved', 'profile': {'business_name': 'Acme'}, **fields}
    await db.users.insert_one(dict(row))
    await sales.link_referral_brand(db, row)
    return row


def transaction(tx='tx1', owner='brand', **fields):
    return {'id': tx, 'user_id': owner, 'purpose': 'wallet_recharge', 'status': 'success', 'wallet_credited': True,
        'amount': 10000, 'bonus_amount': 1000, 'completed_at': sales.now(), **fields}


async def test_delete_lead_hides_pipeline_export_and_future_followups(desk):
    db, actor, client, users, _, _ = desk
    item = (await lead(client)).json()['lead']
    url = '/sales/leads/' + item['id']
    assert (await client.delete(url)).status_code == 200
    saved = await db.sales_leads.find_one({'id': item['id']})
    assert saved['deleted_at']
    assert saved['deleted_by'] == 'alice'
    assert (await client.get('/sales/workspace')).json()['leads'] == []
    assert 'Acme' not in (await client.get('/sales/export')).text
    assert (await client.get(url)).status_code == 404
    assert (await client.patch(url, json={'notes': 'Revive'})).status_code == 404
    assert (await client.delete(url)).status_code == 404
    alert = AsyncMock()
    await sales.sweep_sales(db, alert)
    alert.assert_not_awaited()
    become(actor, users, 'root')
    analytics = (await client.get('/sales/analytics', params={'period': 'all_time'})).json()
    assert not any(analytics['funnel'].values())
    audit = await db.sales_audit.find_one({'action': 'lead.deleted', 'target_id': item['id']})
    assert audit['before']['brand_name'] == 'Acme'


async def test_delete_lead_enforces_access_and_allows_manager(desk):
    db, actor, client, users, _, _ = desk
    item = (await lead(client)).json()['lead']
    url = '/sales/leads/' + item['id']
    become(actor, users, 'bob')
    assert (await client.delete(url)).status_code == 404
    actor.clear(); actor.update({'id': 'business', 'role': 'business'})
    assert (await client.delete(url)).status_code == 403
    become(actor, users, 'manager')
    assert (await client.delete(url)).status_code == 200


async def test_deleted_brand_lead_stays_hidden_and_keeps_financial_history(desk):
    db, _, client, _, _, _ = desk
    row = await brand(db)
    await sales.record_recharge(db, transaction())
    item = await db.sales_leads.find_one({'brand_id': row['id']})
    assert (await client.delete('/sales/leads/' + item['id'])).status_code == 200
    await sales.link_referral_brand(db, row)
    await sales.sweep_sales(db, AsyncMock())
    assert (await client.get('/sales/workspace')).json()['leads'] == []
    assert await db.sales_leads.count_documents({'brand_id': row['id']}) == 1
    assert await db.users.count_documents({'id': row['id']}) == 1
    assert await db.sales_commissions.count_documents({'brand_id': row['id']}) == 1


async def test_deleted_prospect_is_not_matched_on_signup_or_discount_redemption(desk):
    db, actor, client, users, _, _ = desk
    item = (await lead(client)).json()['lead']
    offer = (await client.post('/sales/leads/' + item['id'] + '/discounts', json={'percent': 10, 'reason': 'Pitch'})).json()
    become(actor, users, 'root')
    await client.post('/sales/discounts/' + offer['id'] + '/decision', json={'decision': 'approved'})
    assert (await client.delete('/sales/leads/' + item['id'])).status_code == 200
    row = {'id': 'new-brand', 'role': 'business', 'email': 'owner@acme.io', 'created_at': sales.now()}
    assert await sales.email_signup_lead(db, row) is None
    offer = await db.sales_discounts.find_one({'id': offer['id']})
    with pytest.raises(HTTPException):
        await sales.redeem_discount_code(db, row, offer['discount_code'])


async def test_edit_lead_data_persists_identity_and_audits_without_changing_ownership(desk):
    db, actor, client, users, _, _ = desk
    created = (await lead(client)).json()['lead']
    fields = {'brand_name': '  Acme Studio  ', 'contact_person': 'Jane', 'designation': 'Founder',
              'email': 'NEW@EXAMPLE.COM', 'phone': '9123456789', 'website': 'https://example.com',
              'industry': 'Games', 'monthly_budget': 25000.5, 'source': 'event'}
    response = await client.patch('/sales/leads/' + created['id'], json=fields)
    assert response.status_code == 200
    saved = await db.sales_leads.find_one({'id': created['id']})
    for key, value in fields.items():
        assert saved[key] == ({'brand_name': 'Acme Studio', 'email': 'new@example.com'}.get(key, value))
    assert saved['salesperson_id'] == 'alice'
    assert saved['status'] == created['status']
    assert saved['notes'] == 'Private Notes'
    for key, value in sales.identity(saved).items():
        assert saved[key] == value
    audit = await db.sales_audit.find_one({'action': 'lead.edited'})
    assert audit['after']['email'] == 'new@example.com'
    become(actor, users, 'outsider')
    assert (await client.patch('/sales/leads/' + created['id'], json={'email': 'attack@example.com'})).status_code == 404


@pytest.mark.parametrize('fields', [{'brand_name': ' '}, {'email': 'bad-email'}, {'monthly_budget': -1},
                                    {'source': 'invalid'}, {'phone': '1' * 41}, {'email': None}, {'monthly_budget': None}])
async def test_edit_lead_data_rejects_invalid_fields(desk, fields):
    db, _, client, _, _, _ = desk
    created = (await lead(client)).json()['lead']
    assert (await client.patch('/sales/leads/' + created['id'], json=fields)).status_code == 422
    saved = await db.sales_leads.find_one({'id': created['id']})
    assert saved['email'] == 'owner@acme.io'


async def test_edit_lead_can_clear_contact_identity_and_protects_linked_profile(desk):
    db, _, client, _, _, _ = desk
    created = (await lead(client)).json()['lead']
    assert (await client.patch('/sales/leads/' + created['id'], json={'email': '', 'phone': '', 'website': ''})).status_code == 200
    saved = await db.sales_leads.find_one({'id': created['id']})
    assert saved['email_key'] == ''
    assert saved['phone_key'] == ''
    await db.sales_leads.update_one({'id': created['id']}, {'$set': {'brand_id': 'brand'}})
    for key in ['brand_name', 'contact_person']:
        assert (await client.patch('/sales/leads/' + created['id'], json={key: 'Overwrite'})).status_code == 400
    assert (await client.patch('/sales/leads/' + created['id'], json={'designation': 'Founder'})).status_code == 200


async def test_referral_names_ignore_account_names_and_refresh_from_business_profile(desk):
    db, _, client, _, _, _ = desk
    row = {'id': 'unnamed-brand', 'role': 'business', 'email': 'new@example.com',
        'phone': '9999999999', 'nickname': 'Karan11', 'full_name': 'Karan',
        'created_at': sales.now(), **await sales.referral_fields(db, 'ALICE', 'business')}
    await db.users.insert_one(dict(row))
    await sales.link_referral_brand(db, row)
    saved = await db.sales_leads.find_one({'brand_id': row['id']})
    assert saved['brand_name'] == 'Brand name pending'
    assert saved['email'] == row['email']
    assert saved['phone'] == row['phone']
    # Existing referrals may still contain a nickname captured at signup.
    await db.sales_leads.update_one({'id': saved['id']}, {'$set': {'brand_name': 'Karan11'}})
    response = (await client.get('/sales/workspace')).json()
    assert response['leads'][0]['brand_name'] == 'Brand name pending'
    await db.users.update_one({'id': row['id']}, {'$set': {'profile.business_name': 'Acme'}})
    response = (await client.get('/sales/workspace')).json()
    assert response['leads'][0]['brand_name'] == 'Acme'


async def test_executives_are_private_and_managers_oversee_all_executives(desk):
    db, actor, client, users, _, _ = desk
    mine = (await lead(client)).json()['lead']
    become(actor, users, 'outsider')
    foreign = (await lead(client, request_id='foreign-request')).json()['lead']
    assert (await client.get('/sales/leads/' + mine['id'])).status_code == 404
    assert (await client.patch('/sales/leads/' + mine['id'], json={'notes': 'attack'})).status_code == 404
    become(actor, users, 'manager')
    assert {l['id'] for l in (await client.get('/sales/workspace')).json()['leads']} == {mine['id'], foreign['id']}
    assert (await client.get('/sales/leads/' + foreign['id'])).status_code == 200
    assert (await client.post('/sales/leads/' + mine['id'] + '/assign', json={'salesperson_id': 'outsider', 'reason': 'Cross-team'})).status_code == 200
    become(actor, users, 'alice')
    assert (await client.get('/sales/analytics')).status_code == 403
    assert (await client.get('/sales/audit')).status_code == 403
    assert (await client.put('/sales/targets', json={'salesperson_id': 'alice', 'month': '2026-12', 'amount': 100})).status_code == 403


async def test_unassigned_executive_syncs_to_every_manager_without_assignment(desk):
    db, actor, client, users, _, _ = desk
    executive = {'id': 'unassigned', 'role': 'admin', 'admin_role': 'sales',
                 'nickname': 'Unassigned Executive', 'sales_referral_code': 'NEWEXEC'}
    users.append(executive)
    await db.users.insert_one(dict(executive))
    become(actor, users, 'unassigned')
    await brand(db, code='NEWEXEC', brand_id='new-brand')
    item = await db.sales_leads.find_one({'brand_id': 'new-brand'})
    response = await client.post('/sales/leads/' + item['id'] + '/activities', json={
        'kind': 'note', 'message': 'Followed up with new brand', 'request_id': 'new-exec-followup'})
    assert response.status_code == 200
    await sales.record_recharge(db, transaction('new-exec-recharge', owner='new-brand'))
    for who in ('manager', 'other-manager'):
        become(actor, users, who)
        workspace = (await client.get('/sales/workspace')).json()
        assert {row['id'] for row in workspace['leads']} == {item['id']}
        assert workspace['leads'][0]['salesperson_name'] == 'Unassigned Executive'
        assert workspace['ledger'][0]['salesperson_id'] == 'unassigned'
        assert workspace['earnings']['approved'] == 500
        assert 'unassigned' in {row['id'] for row in workspace['members']}
        detail = (await client.get('/sales/leads/' + item['id'])).json()
        assert detail['activities'][0]['message'] == 'Followed up with new brand'
        assert (await client.put('/sales/targets', json={
            'salesperson_id': 'unassigned', 'month': '2026-12', 'amount': 50000})).status_code == 200
        assert (await client.get('/sales/workspace')).json()['targets'][0]['salesperson_id'] == 'unassigned'
        analytics = (await client.get('/sales/analytics')).json()
        assert analytics['leaderboard'][0]['salesperson_id'] == 'unassigned'
        assert analytics['leaderboard'][0]['recharge_value'] == 10000
        assert 'commission' not in analytics['leaderboard'][0]
        assert 'sales_commission_cost' not in analytics
        assert 'Acme' in (await client.get('/sales/export')).text
        assert (await client.get('/sales/audit')).status_code == 200
        assert (await client.put('/sales/settings', json={
            'commission_percent': 10, 'dormant_days': 30})).status_code == 403
        assert (await client.put('/sales/team/unassigned', json={
            'salesperson_id': who, 'reason': 'Not permitted'})).status_code == 403
    become(actor, users, 'alice')
    assert not (await client.get('/sales/workspace')).json()['leads']
    assert not (await client.get('/sales/workspace')).json()['ledger']
    assert (await client.get('/sales/leads/' + item['id'])).status_code == 404
    assert 'sales_manager_id' not in await db.users.find_one({'id': 'unassigned'})


@pytest.mark.parametrize('role', ['finance', 'ops_regular', 'custom'])
async def test_other_admin_roles_cannot_open_sales(desk, role):
    _, actor, client, _, _, _ = desk
    actor.update(admin_role=role, admin_caps=['manage_sales'])
    assert (await client.get('/sales/workspace')).status_code == 403


async def test_duplicate_warning_is_nonblocking_and_redacts_foreign_contacts(desk):
    db, actor, client, users, _, _ = desk
    await lead(client)
    become(actor, users, 'bob')
    response = await lead(client, request_id='bob-request-1')
    assert response.status_code == 200
    assert response.json()['warnings'][0]['salesperson'] == 'Alice'
    assert 'Private Contact' not in str(response.json()['warnings'])
    assert 'Private Notes' not in str(response.json()['warnings'])
    assert await db.sales_leads.count_documents({}) == 2
    await lead(client, request_id='bob-request-1')
    assert await db.sales_leads.count_documents({}) == 2


async def test_referral_link_owner_wins_over_another_persons_lead(desk):
    db, actor, client, _, _, _ = desk
    original = (await lead(client)).json()['lead']
    row = await brand(db, 'BOB')
    assert row['salesperson_id'] == 'bob'
    assert not (await db.sales_leads.find_one({'id': original['id']})).get('brand_id')
    assert (await db.sales_leads.find_one({'brand_id': row['id']}))['salesperson_id'] == 'bob'
    assert await sales.referral_fields(db, None, 'business') == {}
    assert await sales.referral_fields(db, 'ALICE', 'creator') == {}
    with pytest.raises(HTTPException):
        await sales.referral_fields(db, 'BAD-CODE', 'business')


async def test_verified_recharges_create_one_immutable_commission_even_when_replayed(desk):
    db, _, _, _, _, _ = desk
    await brand(db)
    tx = transaction()
    await asyncio.gather(*[sales.record_recharge(db, tx) for _ in range(5)])
    entries = await db.sales_commissions.find({}, {'_id': 0}).to_list(None)
    assert len(entries) == 1
    assert entries[0]['commission_amount'] == 500
    assert entries[0]['commission_percent'] == 5
    assert entries[0]['recharge_amount'] == 10000  # Bonus credits do not create a commission.
    assert entries[0]['status'] == 'approved'
    await sales.record_recharge(db, transaction('pending', status='pending'))
    await sales.record_recharge(db, transaction('failed', status='failed'))
    await sales.record_recharge(db, transaction('notcredited', wallet_credited=False))
    await sales.record_recharge(db, transaction('other', purpose='creator_payment'))
    assert await db.sales_commissions.count_documents({}) == 1


async def test_matching_existing_lead_is_linked_once_and_cannot_be_read_after_reassignment(desk):
    db, actor, client, users, router, _ = desk
    original = (await lead(client)).json()['lead']
    await brand(db)
    await sales.record_recharge(db, transaction())
    await sales.sweep_sales(db, router.sales_alert)
    assert await db.sales_leads.count_documents({'brand_id': 'brand'}) == 1
    assert (await db.sales_leads.find_one({'brand_id': 'brand'}))['id'] == original['id']
    become(actor, users, 'manager')
    await client.post('/sales/leads/' + original['id'] + '/assign', json={'salesperson_id': 'bob', 'reason': 'New account manager'})
    await sales.sweep_sales(db, router.sales_alert)
    assert await db.sales_leads.count_documents({'brand_id': 'brand'}) == 1
    become(actor, users, 'alice')
    assert (await lead(client)).status_code == 409


async def test_rate_changes_apply_to_future_recharges_not_old_entries_or_retries(desk, monkeypatch):
    db, actor, client, users, _, _ = desk
    await brand(db)
    old = transaction('old')
    await sales.record_recharge(db, old)
    become(actor, users, 'root')
    # Explicit event times avoid equal Windows clock ticks changing the test meaning.
    rate_time = (datetime.fromisoformat(old['completed_at']) + timedelta(seconds=1)).isoformat()
    monkeypatch.setattr(sales, 'now', lambda: rate_time)
    result = await client.put('/sales/settings', json={'commission_percent': 8, 'dormant_days': 30})
    assert result.status_code == 200
    await sales.record_recharge(db, old)
    await sales.record_recharge(db, transaction('new'))
    # A delayed recovery of an old payment still receives the historical rate.
    await sales.record_recharge(db, {**old, 'id': 'delayed'})
    assert (await db.sales_commissions.find_one({'id': 'recharge:old'}))['commission_amount'] == 500
    assert (await db.sales_commissions.find_one({'id': 'recharge:delayed'}))['commission_amount'] == 500
    assert (await db.sales_commissions.find_one({'id': 'recharge:new'}))['commission_amount'] == 800
    become(actor, users, 'manager')
    assert (await client.put('/sales/settings', json={'commission_percent': 90, 'dormant_days': 30})).status_code == 403


async def test_reassignment_moves_only_future_commissions_and_preserves_history(desk):
    db, actor, client, users, _, _ = desk
    await brand(db)
    old = transaction('old')
    await sales.record_recharge(db, old)
    item = await db.sales_leads.find_one({'brand_id': 'brand'})
    become(actor, users, 'manager')
    result = await client.post(f"/sales/leads/{item['id']}/assign", json={'salesperson_id': 'bob', 'reason': 'No follow-up'})
    assert result.status_code == 200
    await sales.record_recharge(db, transaction('new'))
    await sales.record_recharge(db, {**old, 'id': 'late-old'})
    assert (await db.sales_commissions.find_one({'id': 'recharge:old'}))['salesperson_id'] == 'alice'
    assert (await db.sales_commissions.find_one({'id': 'recharge:late-old'}))['salesperson_id'] == 'alice'
    assert (await db.sales_commissions.find_one({'id': 'recharge:new'}))['salesperson_id'] == 'bob'
    assert len((await db.users.find_one({'id': 'brand'}))['sales_assignments']) == 2
    assert await db.sales_audit.count_documents({'action': 'reassigned'}) == 1
    become(actor, users, 'alice')
    assert (await client.get('/sales/leads/' + item['id'])).status_code == 404


async def test_csv_round_robin_rejects_invalid_rows_but_allows_duplicates(desk):
    db, actor, client, users, _, _ = desk
    become(actor, users, 'manager')
    payload = {'csv_text': 'brand_name,email,monthly_budget\nAcme,one@acme.io,10\nAcme,two@acme.io,20\nBad,bad-email,30\n', 'request_id': 'import-request-1'}
    response = await client.post('/sales/import', json=payload)
    assert response.status_code == 200
    report = response.json()
    assert report['imported'] == 2
    assert report['rejected'][0]['row'] == 4
    assert report['warnings'][0]['row'] == 3
    assert {l['salesperson_id'] for l in await db.sales_leads.find({}).to_list(None)} == {'alice', 'bob'}
    await client.post('/sales/import', json=payload)
    assert await db.sales_leads.count_documents({}) == 2


async def test_csv_export_masks_private_fields_and_blocks_spreadsheet_formulas(desk):
    _, actor, client, users, _, _ = desk
    await lead(client, brand_name='=HYPERLINK("https://bad")')
    become(actor, users, 'outsider')
    await lead(client, brand_name='Foreign Brand', request_id='foreign-lead')
    become(actor, users, 'alice')
    response = await client.get('/sales/export')
    assert response.status_code == 200
    assert '[MASKED]' in response.text
    for secret in ['9876543210', 'owner@acme.io', 'Private Contact', 'Private Notes', 'Foreign Brand', 'https://acme.io']:
        assert secret not in response.text
    assert "'=HYPERLINK" in response.text


async def test_no_followup_alert_and_activity_reset_never_auto_reassigns(desk):
    db, actor, client, users, router, notify = desk
    item = (await lead(client)).json()['lead']
    await db.users.update_one({'id': 'alice'}, {'$unset': {'sales_manager_id': ''}})
    old = (datetime.now(timezone.utc) - timedelta(days=61)).isoformat()
    await db.sales_leads.update_one({'id': item['id']}, {'$set': {'last_activity_at': old}})
    await sales.sweep_sales(db, router.sales_alert)
    assert await db.sales_alerts.count_documents({'user_id': 'manager', 'title': 'Sales inactivity: reassignment needed'}) == 1
    assert await db.sales_alerts.count_documents({'user_id': 'other-manager', 'title': 'Sales inactivity: reassignment needed'}) == 1
    assert (await db.sales_leads.find_one({'id': item['id']}))['salesperson_id'] == 'alice'
    await sales.sweep_sales(db, router.sales_alert)
    assert await db.sales_alerts.count_documents({'user_id': 'manager', 'title': 'Sales inactivity: reassignment needed'}) == 1
    response = await client.post('/sales/leads/' + item['id'] + '/activities', json={'kind': 'note', 'message': 'Followed up', 'request_id': 'activity-request'})
    assert response.status_code == 200
    assert not (await client.get('/sales/workspace')).json()['leads'][0]['needs_reassignment']
    assert await db.sales_activities.count_documents({}) == 1


async def test_stages_update_from_signup_approval_and_recharges_not_manual_edits(desk):
    db, actor, client, _, _, _ = desk
    await lead(client)
    await brand(db)
    item = await db.sales_leads.find_one({'brand_id': 'brand'})
    assert (await client.get('/sales/workspace')).json()['leads'][0]['status'] == 'approved'
    assert (await client.patch('/sales/leads/' + item['id'], json={'status': 'lost', 'lost_reason': 'Timing'})).status_code == 400
    await db.payment_transactions.insert_one(transaction())
    assert (await client.get('/sales/workspace')).json()['leads'][0]['status'] == 'first_recharge'
    await db.payment_transactions.insert_one(transaction('tx2'))
    assert (await client.get('/sales/workspace')).json()['leads'][0]['status'] == 'repeat_recharge'


async def test_manager_can_record_external_payment_once_without_mutating_ledger(desk):
    db, actor, client, users, _, _ = desk
    await brand(db)
    await sales.record_recharge(db, transaction())
    before = await db.sales_commissions.find_one({})
    payload = {'reference': 'UPI-123', 'paid_date': '2026-01-01'}
    assert (await client.post('/sales/commissions/recharge:tx1/paid', json=payload)).status_code == 403
    become(actor, users, 'manager')
    assert (await client.post('/sales/commissions/recharge:tx1/paid', json=payload)).status_code == 200
    assert (await client.post('/sales/commissions/recharge:tx1/paid', json=payload)).json()['already_paid']
    assert await db.sales_payments.count_documents({}) == 1
    assert await db.sales_commissions.find_one({}) == before
    assert (await client.get('/sales/workspace')).json()['earnings']['paid'] == 500
    become(actor, users, 'other-manager')
    assert (await client.post('/sales/commissions/recharge:tx1/paid', json=payload)).json()['already_paid']
    assert await db.sales_payments.count_documents({}) == 1


async def test_discounts_need_super_admin_and_reduce_platform_fee_only(desk):
    db, actor, client, users, _, _ = desk
    await brand(db)
    item = await db.sales_leads.find_one({'brand_id': 'brand'})
    requested = (await client.post('/sales/leads/' + item['id'] + '/discounts', json={'percent': 10, 'reason': 'Agreed client offer'})).json()
    become(actor, users, 'manager')
    assert (await client.post('/sales/discounts/' + requested['id'] + '/decision', json={'decision': 'approved'})).status_code == 403
    become(actor, users, 'root')
    assert (await client.post('/sales/discounts/' + requested['id'] + '/decision', json={'decision': 'approved'})).status_code == 200
    b = await db.users.find_one({'id': 'brand'})
    assert sales.brand_fee_percent(b, 20) == 20
    offer = await db.sales_discounts.find_one({'id': requested['id']})
    await sales.redeem_discount_code(db, b, offer['discount_code'])
    b = await db.users.find_one({'id': 'brand'})
    assert sales.brand_fee_percent(b, 20) == 18
    await sales.record_recharge(db, transaction())
    assert (await db.sales_commissions.find_one({}))['commission_amount'] == 500


@pytest.mark.parametrize('requester', ['alice', 'manager'])
async def test_discount_requests_reach_super_admin_and_survive_lead_removal(desk, requester):
    db, actor, client, users, _, notify = desk
    await brand(db)
    item = await db.sales_leads.find_one({'brand_id': 'brand'})
    become(actor, users, requester)
    response = await client.post('/sales/leads/' + item['id'] + '/discounts', json={'percent': 10, 'reason': 'Client offer'})
    assert response.status_code == 200
    discount = response.json()
    assert discount['brand_name'] == 'Acme'
    assert notify.call_args.kwargs['link'] == '/dashboard/admin/sales?tab=approvals'
    assert not (await db.users.find_one({'id': 'brand'})).get('sales_discount_percent')
    become(actor, users, 'bob')
    assert not (await client.get('/sales/workspace')).json()['discounts']
    assert (await client.post('/sales/discounts/' + discount['id'] + '/decision', json={'decision': 'approved'})).status_code == 403
    await db.sales_leads.delete_one({'id': item['id']})
    for who in (requester, 'manager', 'root'):
        become(actor, users, who)
        assert discount['id'] in {row['id'] for row in (await client.get('/sales/workspace')).json()['discounts']}
    become(actor, users, 'manager')
    assert (await client.post('/sales/discounts/' + discount['id'] + '/decision', json={'decision': 'approved'})).status_code == 403
    become(actor, users, 'root')
    assert (await client.post('/sales/discounts/' + discount['id'] + '/decision', json={'decision': 'approved'})).status_code == 200
    assert not (await db.users.find_one({'id': 'brand'})).get('sales_discount_percent')
    approved = await db.sales_discounts.find_one({'id': discount['id']})
    await sales.redeem_discount_code(db, await db.users.find_one({'id': 'brand'}), approved['discount_code'])
    assert (await db.users.find_one({'id': 'brand'}))['sales_discount_percent'] == 10
    assert await db.sales_alerts.count_documents({'user_id': requester, 'title': 'Discount approved'}) == 1
    assert notify.call_args.kwargs['link'] == '/dashboard/admin/sales?tab=approvals'


async def test_manager_resolves_disputes_across_sales_teams(desk):
    db, actor, client, users, _, _ = desk
    item = (await lead(client)).json()['lead']
    dispute = (await client.post('/sales/disputes', json={'lead_id': item['id'], 'reason': 'Ownership conflict'})).json()
    become(actor, users, 'other-manager')
    response = await client.post('/sales/disputes/' + dispute['id'] + '/resolve', json={'notes': 'Confirmed Bob is responsible', 'salesperson_id': 'bob'})
    assert response.status_code == 200
    assert (await db.sales_disputes.find_one({'id': dispute['id']}))['decided_by'] == 'other-manager'
    assert (await db.sales_leads.find_one({'id': item['id']}))['salesperson_id'] == 'bob'


async def test_shared_demo_is_isolated_from_live_wallets_and_commissions(desk):
    db, actor, client, users, _, _ = desk
    first = (await client.get('/sales/demo')).json()
    await client.post('/sales/demo/recharge')
    become(actor, users, 'bob')
    other = (await client.get('/sales/demo')).json()
    assert other['wallet_balance'] == first['wallet_balance'] + 5000
    assert await db.payment_transactions.count_documents({}) == 0
    assert await db.sales_commissions.count_documents({}) == 0
    await client.post('/sales/demo/reset')
    assert (await client.get('/sales/demo')).json()['wallet_balance'] == first['wallet_balance']


async def test_targets_priority_review_and_asset_access(desk):
    db, actor, client, users, _, _ = desk
    await brand(db)
    await db.users.update_one({'id': 'brand'}, {'$set': {'approval_status': 'pending'}})
    item = await db.sales_leads.find_one({'brand_id': 'brand'})
    assert (await client.post('/sales/leads/' + item['id'] + '/priority-review')).status_code == 200
    assert (await db.users.find_one({'id': 'brand'}))['sales_priority_review']
    assert (await client.post('/sales/assets', json={'title': 'Deck', 'kind': 'pitch_deck', 'url': 'https://example.com/deck.pdf'})).status_code == 200
    become(actor, users, 'manager')
    assert (await client.put('/sales/targets', json={'salesperson_id': 'alice', 'month': '2026-12', 'amount': 50000})).status_code == 200
    assert (await client.put('/sales/targets', json={'salesperson_id': 'outsider', 'month': '2026-12', 'amount': 50000})).status_code == 200
    assert (await client.post('/sales/assets', json={'title': 'Deck', 'kind': 'pitch_deck', 'url': 'https://example.com/deck.pdf'})).status_code == 200
    assert (await client.post('/sales/assets', json={'title': 'Bad', 'kind': 'pitch_deck', 'url': 'javascript:alert(1)'})).status_code == 422


async def test_executive_uploads_shared_asset_but_only_managers_can_archive(desk):
    from unittest.mock import Mock
    db, actor, _, users, _, _ = desk
    storage = Mock(return_value='https://example.com/uploaded-deck.pdf')
    async def current():
        return actor
    app = FastAPI()
    app.include_router(sales.make_sales_router(lambda: db, current, AsyncMock(), AsyncMock(), persist_file=storage))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        upload = await client.post('/sales/assets/upload', files={'file': ('deck.pdf', b'%PDF-1.4 test asset', 'application/pdf')})
        assert upload.status_code == 200
        assert storage.call_args.args[0] == b'%PDF-1.4 test asset'
        response = await client.post('/sales/assets', json={'title': 'Executive deck', 'kind': 'pitch_deck', 'url': upload.json()['url']})
        assert response.status_code == 200
        asset = response.json()
        assert asset['created_by'] == 'alice'
        assert (await client.delete('/sales/assets/' + asset['id'])).status_code == 403
        assert (await client.post('/sales/assets/upload', files={'file': ('bad.exe', b'bad', 'application/octet-stream')})).status_code == 400
        for who in ('bob', 'manager', 'root'):
            become(actor, users, who)
            assert asset['id'] in {row['id'] for row in (await client.get('/sales/workspace')).json()['assets']}
        actor.update(admin_role='finance')
        assert (await client.post('/sales/assets', json={'title': 'Bad', 'kind': 'pitch_deck', 'content': 'No access'})).status_code == 403
        assert (await client.post('/sales/assets/upload', files={'file': ('deck.pdf', b'bad', 'application/pdf')})).status_code == 403
        become(actor, users, 'manager')
        assert (await client.delete('/sales/assets/' + asset['id'])).status_code == 200
        assert not (await client.get('/sales/workspace')).json()['assets']


async def test_analytics_person_filter_applies_to_every_metric_without_widening_access(desk):
    db, actor, client, users, _, _ = desk
    await brand(db)
    await brand(db, code='BOB', brand_id='bob-brand')
    await lead(client, brand_name='Alice prospect', request_id='alice-prospect')
    for tx in (transaction('alice-payment'), transaction('bob-payment', owner='bob-brand', amount=20000)):
        await db.payment_transactions.insert_one(dict(tx))
        await sales.record_recharge(db, tx)
    become(actor, users, 'root')
    all_people = (await client.get('/sales/analytics')).json()
    assert len(all_people['leaderboard']) == 2
    assert all_people['sales_commission_cost'] == 1500
    for period in ('weekly', 'monthly', 'quarterly'):
        result = (await client.get('/sales/analytics', params={'salesperson_id': 'alice', 'period': period})).json()
        assert [row['salesperson_id'] for row in result['leaderboard']] == ['alice']
        assert result['leaderboard'][0]['recharge_value'] == 10000
        assert result['funnel']['submitted'] == 2
        assert result['funnel']['first_recharge'] == 1
        assert result['sources']['referral'] == {'leads': 1, 'converted': 1}
        assert result['sources']['cold_outreach'] == {'leads': 1, 'converted': 0}
        assert result['sales_commission_cost'] == 500
        assert result['commission_cost_per_recharging_brand'] == 500
    become(actor, users, 'manager')
    result = (await client.get('/sales/analytics', params={'salesperson_id': 'bob'})).json()
    assert [row['salesperson_id'] for row in result['leaderboard']] == ['bob']
    assert result['leaderboard'][0]['recharge_value'] == 20000
    assert result['funnel']['submitted'] == 1
    assert 'sales_commission_cost' not in result
    assert 'commission' not in result['leaderboard'][0]
    empty = (await client.get('/sales/analytics', params={'salesperson_id': 'missing-person'})).json()
    assert not empty['leaderboard']
    assert not any(empty['funnel'].values())
    become(actor, users, 'alice')
    assert (await client.get('/sales/analytics', params={'salesperson_id': 'bob'})).status_code == 403


async def test_commission_correction_is_append_only_and_retry_safe(desk):
    db, actor, client, users, _, _ = desk
    await brand(db)
    await sales.record_recharge(db, transaction())
    original = await db.sales_commissions.find_one({'id': 'recharge:tx1'})
    become(actor, users, 'root')
    payload = {'corrected_amount': 450, 'reason': 'Corrected earning'}
    assert (await client.post('/sales/commissions/recharge:tx1/correction', json=payload)).status_code == 200
    assert (await client.post('/sales/commissions/recharge:tx1/correction', json=payload)).status_code == 200
    assert await db.sales_commissions.count_documents({}) == 2
    assert await db.sales_commissions.find_one({'id': 'recharge:tx1'}) == original
    assert (await db.sales_commissions.find_one({'kind': 'correction'}))['commission_amount'] == -50
    become(actor, users, 'manager')
    payment = {'reference': 'TRANSFER-AND-OFFSET', 'paid_date': '2026-01-01'}
    assert (await client.post('/sales/commissions/recharge:tx1/paid', json=payment)).status_code == 200
    assert (await client.post('/sales/commissions/correction:recharge:tx1/paid', json=payment)).status_code == 200
    workspace = (await client.get('/sales/workspace')).json()
    assert workspace['earnings']['paid'] == 450
    assert workspace['earnings']['approved'] == 0


async def test_real_payment_hook_and_sales_api_boundary(desk, monkeypatch):
    import server
    from starlette.requests import Request
    from fastapi.security import HTTPAuthorizationCredentials
    db, actor, _, users, _, _ = desk
    monkeypatch.setattr(server, 'db', db)
    monkeypatch.setattr(server, 'issue_wallet_receipt', AsyncMock())
    await brand(db)
    tx = transaction(wallet_credited=False, status='pending')
    await db.payment_transactions.insert_one(dict(tx))
    await server.credit_wallet_for_successful_transaction(tx, 'verified-gateway-payment')
    await server.credit_wallet_for_successful_transaction(tx, 'verified-gateway-payment')
    assert await db.sales_commissions.count_documents({}) == 1
    assert (await db.sales_commissions.find_one({}))['commission_amount'] == 500
    assert (await db.users.find_one({'id': 'brand'}))['balance'] == 21000
    token = server.create_token('alice', 'alice@example.com', 'admin')
    credentials = HTTPAuthorizationCredentials(scheme='Bearer', credentials=token)
    for path in ['/api/admin/users', '/api/admin/stats', '/api/admin/financials', '/api/deals/business']:
        request = Request({'type': 'http', 'method': 'GET', 'path': path, 'headers': []})
        with pytest.raises(HTTPException) as exc:
            await server.get_current_user(request, credentials)
        assert exc.value.status_code == 403
    assert server.brand_commission(1000, {'sales_discount_percent': 10}) == 180
    assert server.creator_commission(1000) == 200


async def test_password_signup_and_returning_google_login_keep_referral_ownership(desk, monkeypatch):
    import server
    db, _, _, _, _, _ = desk
    monkeypatch.setattr(server, 'db', db)
    monkeypatch.setattr(server, 'send_welcome_notification', AsyncMock())
    monkeypatch.setattr(server, '_google_audiences', lambda: ['test-client'])
    monkeypatch.setattr(server, '_verify_google_id_token', lambda token: {
        'aud': 'test-client', 'email': 'signup@acme.io', 'email_verified': 'true', 'sub': 'google-id', 'name': 'Acme'})
    request = server.SignupRequest(email='signup@acme.io', password='secret12', role=server.UserRole.BUSINESS,
        phone='9876543210', brand_name='Acme', referral_code='ALICE')
    result = await server.signup(request)
    row = await db.users.find_one({'id': result['user_id']})
    assert row['salesperson_id'] == 'alice'
    assert await db.sales_leads.count_documents({'brand_id': row['id']}) == 1
    # Referral codes supplied while logging into an existing account cannot steal it.
    await server.google_auth(server.GoogleAuthRequest(credential='valid', role=server.UserRole.BUSINESS, referral_code='BOB'))
    assert (await db.users.find_one({'id': row['id']}))['salesperson_id'] == 'alice'
    # A signup with no matching lead stays unassigned.
    plain = await server.signup(server.SignupRequest(email='plain@acme.io', password='secret12', role=server.UserRole.BUSINESS,
        phone='9876543211', brand_name='Plain'))
    assert not (await db.users.find_one({'id': plain['user_id']})).get('salesperson_id')


@pytest.mark.parametrize('requester', ['alice', 'manager'])
@pytest.mark.parametrize('decision', ['approved', 'rejected'])
@pytest.mark.parametrize('signup_first', [False, True])
async def test_prospect_discount_before_signup(desk, requester, decision, signup_first):
    db, actor, client, users, _, _ = desk
    become(actor, users, requester)
    item = (await lead(client)).json()['lead']
    response = await client.post('/sales/leads/' + item['id'] + '/discounts', json={'percent': 10, 'reason': 'Prospect pitch'})
    assert response.status_code == 200
    offer = response.json()
    assert offer['brand_id'] is None
    assert (await client.post('/sales/leads/' + item['id'] + '/priority-review')).status_code == 400
    assert (await client.post('/sales/discounts/' + offer['id'] + '/decision', json={'decision': 'approved'})).status_code == 403
    if requester == 'manager':
        await db.users.update_one({'id': 'manager'}, {'$set': {'sales_referral_code': 'MANAGER'}})
    code = 'ALICE' if requester == 'alice' else 'MANAGER'
    if signup_first:
        await brand(db, code=code)
    become(actor, users, 'root')
    assert (await client.post('/sales/discounts/' + offer['id'] + '/decision', json={'decision': decision})).status_code == 200
    if not signup_first:
        await brand(db, code=code)
    saved = await db.users.find_one({'id': 'brand'})
    assert saved.get('sales_discount_percent', 0) == 0
    if decision == 'approved':
        approved = await db.sales_discounts.find_one({'id': offer['id']})
        actor.clear(); actor.update(saved)
        assert (await client.post('/sales/brand-discount', json={'code': approved['discount_code'].lower()})).status_code == 200
        assert (await client.get('/sales/brand-discount')).json()['discount_percent'] == 10
    assert (await db.sales_discounts.find_one({'id': offer['id']}))['brand_id'] == 'brand'
    # Repeated linking does not create another offer or alter commissions.
    await sales.link_referral_brand(db, saved)
    assert await db.sales_discounts.count_documents({}) == 1
    await sales.record_recharge(db, transaction())
    assert (await db.sales_commissions.find_one({}))['commission_amount'] == 500


async def test_prospect_offer_signup_before_approval_and_unrelated_referral(desk):
    db, actor, client, users, _, _ = desk
    item = (await lead(client)).json()['lead']
    offer = (await client.post('/sales/leads/' + item['id'] + '/discounts', json={'percent': 15, 'reason': 'Pitch'})).json()
    await brand(db, code='BOB', brand_id='unrelated')
    become(actor, users, 'root')
    assert (await client.post('/sales/discounts/' + offer['id'] + '/decision', json={'decision': 'approved'})).status_code == 200
    assert not (await db.users.find_one({'id': 'unrelated'})).get('sales_discount_percent')
    await brand(db)
    assert not (await db.users.find_one({'id': 'brand'})).get('sales_discount_percent')
    offer = await db.sales_discounts.find_one({'id': offer['id']})
    with pytest.raises(HTTPException):
        await sales.redeem_discount_code(db, await db.users.find_one({'id': 'unrelated'}), offer['discount_code'])
    await sales.redeem_discount_code(db, await db.users.find_one({'id': 'brand'}), offer['discount_code'])
    assert (await db.users.find_one({'id': 'brand'}))['sales_discount_percent'] == 15
    become(actor, users, 'alice')
    next_offer = (await client.post('/sales/leads/' + item['id'] + '/discounts', json={'percent': 20, 'reason': 'New offer'})).json()
    become(actor, users, 'root')
    assert (await client.post('/sales/discounts/' + next_offer['id'] + '/decision', json={'decision': 'approved'})).status_code == 200
    next_offer = await db.sales_discounts.find_one({'id': next_offer['id']})
    await sales.redeem_discount_code(db, await db.users.find_one({'id': 'brand'}), next_offer['discount_code'])
    await sales.redeem_discount_code(db, await db.users.find_one({'id': 'brand'}), offer['discount_code'])
    await sales.link_referral_brand(db, await db.users.find_one({'id': 'brand'}))
    assert (await db.users.find_one({'id': 'brand'}))['sales_discount_percent'] == 20


async def test_legacy_approved_codes_are_backfilled_once_and_no_staff_can_redeem(desk):
    db, actor, client, users, _, _ = desk
    item = (await lead(client)).json()['lead']
    await db.sales_discounts.insert_one({'id': 'legacy', 'lead_id': item['id'], 'salesperson_id': 'alice',
        'requested_by': 'alice', 'percent': 21, 'status': 'approved', 'decided_by': 'root', 'created_at': sales.now()})
    first = (await client.get('/sales/workspace')).json()['discounts'][0]
    second = (await client.get('/sales/workspace')).json()['discounts'][0]
    assert first['discount_code'] == second['discount_code']
    assert first['discount_code'].startswith('UGCD')
    assert (await client.post('/sales/brand-discount', json={'code': first['discount_code']})).status_code == 403
    assert (await client.get('/sales/brand-discount')).status_code == 403
    await brand(db, code='BOB', brand_id='wrong')
    await db.users.update_one({'id': 'wrong'}, {'$set': {'email': 'wrong@acme.io'}})
    actor.clear(); actor.update(await db.users.find_one({'id': 'wrong'}))
    # Same phone is insufficient when the approved prospect has an email.
    assert (await client.post('/sales/brand-discount', json={'code': first['discount_code']})).status_code == 400
    assert (await client.post('/sales/brand-discount', json={'code': 'INVALID'})).status_code == 400
    assert not (await db.users.find_one({'id': 'wrong'})).get('sales_discount_percent')


async def test_new_prospect_discount_is_not_bound_to_a_shared_email_domain(desk):
    db, actor, client, users, _, _ = desk
    item = (await lead(client, phone='')).json()['lead']
    offer = (await client.post('/sales/leads/' + item['id'] + '/discounts', json={'percent': 21, 'reason': 'Pitch'})).json()
    become(actor, users, 'root')
    approval = (await client.post('/sales/discounts/' + offer['id'] + '/decision', json={'decision': 'approved'})).json()
    unrelated = {'id': 'colleague', 'role': 'business', 'email': 'colleague@acme.io', 'created_at': sales.now(),
        **await sales.referral_fields(db, 'ALICE', 'business')}
    await db.users.insert_one(unrelated)
    await sales.link_referral_brand(db, unrelated)
    assert (await db.sales_discounts.find_one({'id': offer['id']})).get('brand_id') is None
    with pytest.raises(HTTPException):
        await sales.redeem_discount_code(db, unrelated, approval['discount_code'])
    intended = {'id': 'intended', 'role': 'business', 'email': 'owner@acme.io'}
    fields = await sales.referral_fields(db, approval['discount_code'], 'business', intended)
    assert fields['salesperson_id'] == 'alice'


async def test_analytics_combines_date_source_person_and_inclusive_indian_dates(desk):
    db, actor, client, users, _, _ = desk
    for uid, source, stamp, amount in [('alice', 'referral', '2026-12-13T18:30:00+00:00', 100), ('bob', 'event', '2026-12-14T18:29:59+00:00', 200), ('alice', 'event', '2026-12-14T18:30:00+00:00', 300)]:
        key = uid + str(amount)
        await db.sales_leads.insert_one({'id': key, 'brand_id': key, 'brand_name': key, 'salesperson_id': uid, 'source': source, 'status': 'submitted', 'created_at': stamp})
        await db.sales_commissions.insert_one({'id': key, 'brand_id': key, 'salesperson_id': uid, 'kind': 'commission', 'recharge_value': amount, 'recharge_amount': amount, 'commission_amount': amount * .05, 'created_at': stamp})
    become(actor, users, 'root')
    query = {'period': 'custom', 'from_date': '2026-12-14', 'to_date': '2026-12-14'}
    result = (await client.get('/sales/analytics', params=query)).json()
    assert sum(row['recharge_value'] for row in result['leaderboard']) == 300
    assert result['funnel']['submitted'] == 2
    assert result['sales_commission_cost'] == 15
    filtered = (await client.get('/sales/analytics', params={**query, 'source': 'referral', 'salesperson_id': 'alice'})).json()
    assert filtered['leaderboard'][0]['recharge_value'] == 100
    assert filtered['funnel']['submitted'] == 1
    assert set(filtered['sources']) == {'referral'}
    assert filtered['sales_commission_cost'] == 5
    all_time = (await client.get('/sales/analytics', params={'period': 'all_time'})).json()
    assert all_time['funnel']['submitted'] == 3
    assert sum(row['recharge_value'] for row in all_time['leaderboard']) == 600
    for dates in [{'from_date': 'bad', 'to_date': '2026-12-14'}, {'from_date': '2026-12-15', 'to_date': '2026-12-14'}, {}]:
        assert (await client.get('/sales/analytics', params={'period': 'custom', **dates})).status_code == 400
    become(actor, users, 'manager')
    assert 'sales_commission_cost' not in (await client.get('/sales/analytics', params=query)).json()


async def test_referral_contact_person_is_created_and_refreshes_from_profile(desk):
    db, _, client, _, _, _ = desk
    row = {'id': 'contact-brand', 'role': 'business', 'email': 'contact@example.com',
        'created_at': sales.now(), 'profile': {'business_name': 'Acme', 'contact_person': 'Priya Shah'},
        **await sales.referral_fields(db, 'ALICE', 'business')}
    await db.users.insert_one(dict(row))
    await sales.link_referral_brand(db, row)
    saved = await db.sales_leads.find_one({'brand_id': row['id']})
    assert saved['contact_person'] == 'Priya Shah'
    await db.users.update_one({'id': row['id']}, {'$set': {'profile.contact_person': 'New Contact'}})
    response = (await client.get('/sales/workspace')).json()
    assert response['leads'][0]['contact_person'] == 'New Contact'


async def test_matched_lead_keeps_contact_until_brand_supplies_one(desk):
    db, _, client, _, _, _ = desk
    await lead(client)
    row = await brand(db)
    response = (await client.get('/sales/workspace')).json()
    assert response['leads'][0]['contact_person'] == 'Private Contact'
    await db.users.update_one({'id': row['id']}, {'$set': {'profile.contact_person': 'Brand Contact'}})
    response = (await client.get('/sales/workspace')).json()
    assert len(response['leads']) == 1
    assert response['leads'][0]['contact_person'] == 'Brand Contact'


async def test_lead_milestones_show_approval_before_first_recharge(desk):
    db, _, client, _, _, _ = desk
    await lead(client)
    row = await brand(db)
    approval_time = '2026-12-10T10:30:00+00:00'
    await db.users.update_one({'id': row['id']}, {'$set': {'approved_at': approval_time}})
    response = (await client.get('/sales/workspace')).json()['leads'][0]
    assert response['status'] == 'approved'
    assert response['approved_at'] == approval_time
    assert response['recharge_count'] == 0
    assert response['milestones'][-1] == {'stage': 'approved', 'at': approval_time}
    await db.payment_transactions.insert_one(transaction(completed_at='2026-12-12T11:00:00+00:00'))
    response = (await client.get('/sales/workspace')).json()['leads'][0]
    assert response['status'] == 'first_recharge'
    assert response['milestones'][-1] == {'stage': 'first_recharge', 'at': '2026-12-12T11:00:00+00:00', 'amount': 10000.0}
    assert response['approved_at'] == approval_time


async def test_manual_stage_changes_keep_their_action_dates(desk):
    _, _, client, _, _, _ = desk
    created = (await lead(client)).json()['lead']
    for stage in ['contacted', 'demo_done']:
        result = await client.patch(f"/sales/leads/{created['id']}", json={'status': stage})
        assert result.status_code == 200
    result = (await client.get(f"/sales/leads/{created['id']}")).json()['lead']
    assert [event['stage'] for event in result['milestones']] == ['submitted', 'contacted', 'demo_done']
    assert all(event['at'] for event in result['milestones'])


async def test_super_admin_configures_first_recharge_email_days(desk):
    _, actor, client, users, _, _ = desk
    payload = {'commission_percent': 5, 'dormant_days': 30,
        'first_recharge_email_enabled': True, 'first_recharge_email_days': 5}
    for who in ['alice', 'manager']:
        become(actor, users, who)
        assert (await client.put('/sales/settings', json=payload)).status_code == 403
    become(actor, users, 'root')
    response = await client.put('/sales/settings', json=payload)
    assert response.status_code == 200
    assert response.json()['first_recharge_email_days'] == 5
    assert response.json()['first_recharge_email_enabled'] is True
    for invalid in [0, 366]:
        assert (await client.put('/sales/settings', json={**payload, 'first_recharge_email_days': invalid})).status_code == 422


async def reminder_brand(desk, age_days=8):
    db, _, _, _, _, _ = desk
    row = await brand(db)
    await db.users.update_one({'id': row['id']}, {'$set': {
        'approved_at': (datetime.now(timezone.utc) - timedelta(days=age_days)).isoformat()}})
    await db.users.update_one({'id': 'alice'}, {'$set': {'email': 'alice@example.com'}})
    await db.sales_settings.update_one({'_id': 'global'}, {'$set': {
        'first_recharge_email_enabled': True, 'first_recharge_email_days': 7}}, upsert=True)
    return row


async def test_first_recharge_email_goes_only_to_owner_once(desk):
    db, _, _, _, router, _ = desk
    await reminder_brand(desk)
    send = AsyncMock(return_value={'id': 'email-1'})
    await sales.sweep_sales(db, router.sales_alert, send)
    await sales.sweep_sales(db, router.sales_alert, send)
    send.assert_awaited_once()
    assert send.call_args.args[0] == 'alice@example.com'
    assert 'Acme' in send.call_args.args[1]
    assert '7 days' in send.call_args.args[3]
    assert await db.sales_email_reminders.count_documents({'status': 'sent'}) == 1


@pytest.mark.parametrize('condition', ['disabled', 'not_due', 'recharged', 'not_approved', 'unknown_date', 'no_email', 'banned'])
async def test_first_recharge_email_skips_ineligible_brands(desk, condition):
    db, _, _, _, router, _ = desk
    await reminder_brand(desk, age_days=2 if condition == 'not_due' else 8)
    if condition == 'disabled':
        await db.sales_settings.update_one({'_id': 'global'}, {'$set': {'first_recharge_email_enabled': False}})
    elif condition == 'recharged':
        await db.payment_transactions.insert_one(transaction())
    elif condition == 'not_approved':
        await db.users.update_one({'id': 'brand'}, {'$set': {'approval_status': 'pending'}})
    elif condition == 'unknown_date':
        await db.users.update_one({'id': 'brand'}, {'$unset': {'approved_at': ''}})
    elif condition == 'no_email':
        await db.users.update_one({'id': 'alice'}, {'$unset': {'email': ''}})
    elif condition == 'banned':
        await db.users.update_one({'id': 'alice'}, {'$set': {'banned': True}})
    send = AsyncMock(return_value={'id': 'email-1'})
    await sales.sweep_sales(db, router.sales_alert, send)
    send.assert_not_awaited()


async def test_failed_first_recharge_email_retries_next_sweep(desk):
    db, _, _, _, router, _ = desk
    await reminder_brand(desk)
    send = AsyncMock(side_effect=[{'error': 'temporary failure'}, {'id': 'email-2'}])
    await sales.sweep_sales(db, router.sales_alert, send)
    assert await db.sales_email_reminders.count_documents({'status': 'sent'}) == 0
    await sales.sweep_sales(db, router.sales_alert, send)
    assert send.await_count == 2
    assert await db.sales_email_reminders.count_documents({'status': 'sent'}) == 1


async def test_future_recharge_emails_restart_after_each_successful_payment(desk):
    db, _, _, _, router, _ = desk
    await reminder_brand(desk)
    send = AsyncMock(return_value={'id': 'reminder'})
    old = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
    await db.payment_transactions.insert_one(transaction('payment-1', completed_at=old))
    await sales.sweep_sales(db, router.sales_alert, send)
    assert send.await_count == 1
    assert 'Recharge follow-up due' in send.call_args.args[1]
    assert 'last recharged' in send.call_args.args[3]
    await sales.sweep_sales(db, router.sales_alert, send)
    assert send.await_count == 1
    await db.payment_transactions.insert_one(transaction('payment-2', completed_at=sales.now()))
    await sales.sweep_sales(db, router.sales_alert, send)
    assert send.await_count == 1
    await db.payment_transactions.update_one({'id': 'payment-2'}, {'$set': {
        'completed_at': (datetime.now(timezone.utc) - timedelta(days=7, hours=1)).isoformat()}})
    await sales.sweep_sales(db, router.sales_alert, send)
    assert send.await_count == 2
    await sales.sweep_sales(db, router.sales_alert, send)
    assert send.await_count == 2


async def test_failed_recharge_does_not_restart_email_timer(desk):
    db, _, _, _, router, _ = desk
    await reminder_brand(desk)
    await db.payment_transactions.insert_one(transaction('success', completed_at=(datetime.now(timezone.utc) - timedelta(days=8)).isoformat()))
    await db.payment_transactions.insert_one(transaction('failed', status='failed', wallet_credited=False))
    send = AsyncMock(return_value={'id': 'reminder'})
    await sales.sweep_sales(db, router.sales_alert, send)
    send.assert_awaited_once()
    assert 'Recharge follow-up due' in send.call_args.args[1]


async def test_matched_lead_uses_brand_identity_and_settings_contact(desk):
    db, _, client, _, _, _ = desk
    await lead(client, brand_name='Karan11')
    row = await brand(db)
    await db.users.update_one({'id': row['id']}, {'$set': {
        'nickname': 'Random92', 'contact_person': 'Priya Shah', 'profile.business_name': 'Actual Brand'}})
    item = (await client.get('/sales/workspace')).json()['leads'][0]
    assert not item['id'].startswith('referral:')
    assert item['brand_name'] == 'Actual Brand'
    assert item['contact_person'] == 'Priya Shah'
    await db.users.update_one({'id': row['id']}, {'$set': {'contact_person': 'Updated Contact'}})
    item = (await client.get('/sales/workspace')).json()['leads'][0]
    assert item['contact_person'] == 'Updated Contact'


async def test_referral_does_not_use_random_account_name_as_brand_or_contact(desk):
    db, _, client, _, _, _ = desk
    row = {'id': 'no-profile', 'role': 'business', 'email': 'new-brand@example.com',
        'created_at': sales.now(), 'nickname': 'Karan11', 'full_name': 'Random Name',
        **await sales.referral_fields(db, 'ALICE', 'business')}
    await db.users.insert_one(dict(row))
    await sales.link_referral_brand(db, row)
    item = (await client.get('/sales/workspace')).json()['leads'][0]
    assert item['brand_name'] == 'Brand name pending'
    assert not item.get('contact_person')


async def test_signup_without_referral_links_exact_email_to_existing_pipeline_lead(desk):
    db, _, client, _, _, _ = desk
    existing = (await lead(client, email='Sales@Gmail.com', brand_name='Prospect Brand')).json()['lead']
    row = {'id': 'email-signup', 'role': 'business', 'email': 'sales@gmail.com', 'nickname': 'Random11',
        'created_at': sales.now(), 'approval_status': 'pending'}
    await db.users.insert_one(dict(row))
    await sales.link_referral_brand(db, row)
    item = (await client.get('/sales/workspace')).json()['leads'][0]
    assert item['id'] == existing['id']
    assert item['brand_id'] == row['id']
    assert item['status'] == 'signed_up'
    assert item['brand_name'] == 'Prospect Brand'
    assert await db.sales_leads.count_documents({}) == 1
    owner = await db.users.find_one({'id': row['id']})
    assert owner['salesperson_id'] == 'alice'
    assert owner['sales_attribution_source'] == 'lead_email'
    await db.users.update_one({'id': row['id']}, {'$set': {'profile': {
        'business_name': 'Actual Brand', 'contact_person': 'Actual Contact', 'website': 'https://actual.example',
        'phone': '+91 9999999999', 'industry_category': 'Games'}, 'approval_status': 'approved'}})
    item = (await client.get('/sales/workspace')).json()['leads'][0]
    assert item['status'] == 'approved'
    assert item['brand_name'] == 'Actual Brand'
    assert item['contact_person'] == 'Actual Contact'
    assert item['website'] == 'https://actual.example'
    assert item['industry'] == 'Games'
    assert item['phone'] == '+91 9999999999'
    payment = transaction('matched-payment', owner=row['id'])
    await db.payment_transactions.insert_one(payment)
    await sales.record_recharge(db, payment)
    item = (await client.get('/sales/workspace')).json()['leads'][0]
    assert item['status'] == 'first_recharge'
    assert item['recharge_value'] == 10000


async def test_workspace_refresh_repairs_signup_that_missed_email_linking(desk):
    db, _, client, _, _, _ = desk
    existing = (await lead(client)).json()['lead']
    await db.users.insert_one({'id': 'missed-signup', 'role': 'business', 'email': 'owner@acme.io',
        'created_at': sales.now(), 'approval_status': 'pending'})
    for _ in range(2):
        item = (await client.get('/sales/workspace')).json()['leads'][0]
        assert item['id'] == existing['id']
        assert item['status'] == 'signed_up'
        assert item['brand_id'] == 'missed-signup'
    assert await db.sales_leads.count_documents({}) == 1


@pytest.mark.parametrize('condition', ['different_email_same_domain', 'ambiguous_owner', 'lost', 'old_account', 'inactive_owner'])
async def test_email_linking_does_not_claim_unrelated_or_conflicting_accounts(desk, condition):
    db, actor, client, users, _, _ = desk
    await lead(client, status='lost' if condition == 'lost' else 'submitted')
    if condition == 'lost':
        await db.sales_leads.update_many({}, {'$set': {'status': 'lost'}})
    if condition == 'ambiguous_owner':
        become(actor, users, 'bob')
        await lead(client, request_id='bob-email-match')
    if condition == 'inactive_owner':
        await db.users.update_one({'id': 'alice'}, {'$set': {'banned': True}})
    row = {'id': 'unclaimed', 'role': 'business', 'email': 'other@acme.io' if condition == 'different_email_same_domain' else 'owner@acme.io',
        'created_at': (datetime.now(timezone.utc) - timedelta(days=1)).isoformat() if condition == 'old_account' else sales.now()}
    await db.users.insert_one(dict(row))
    await sales.link_referral_brand(db, row)
    assert not (await db.users.find_one({'id': row['id']})).get('salesperson_id')
    assert await db.sales_leads.count_documents({'brand_id': row['id']}) == 0


async def test_real_signup_endpoint_links_lead_without_referral_code(desk, monkeypatch):
    import server
    db, _, client, _, _, _ = desk
    monkeypatch.setattr(server, 'db', db)
    monkeypatch.setattr(server, 'send_welcome_notification', AsyncMock())
    existing = (await lead(client, email='sales@gmail.com', brand_name='test3')).json()['lead']
    response = await server.signup(server.SignupRequest(email='sales@gmail.com', password='Secret123!',
        role=server.UserRole.BUSINESS, phone='9876543210'))
    row = await db.users.find_one({'id': response['user_id']})
    assert row['salesperson_id'] == 'alice'
    assert row['profile_completed'] is False
    assert row['profile']['business_name'] == 'test3'
    assert row['profile']['contact_person'] == 'Private Contact'
    assert row['profile']['website'] == 'https://acme.io'
    assert 'notes' not in row['profile']
    assert 'monthly_budget' not in row['profile']
    saved = await db.sales_leads.find_one({'id': existing['id']})
    assert saved['brand_id'] == row['id']
    assert saved['status'] == 'signed_up'
    workspace = (await client.get('/sales/workspace')).json()
    assert workspace['leads'][0]['brand_name'] == 'test3'
    assert workspace['leads'][0]['status'] == 'signed_up'
