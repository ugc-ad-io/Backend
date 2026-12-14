"""Full authenticated Sales path; only storage, order creation and outbound IO are isolated."""
import hashlib
import hmac
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from mongomock_motor import AsyncMongoMockClient

import sales_module as sales


@pytest.fixture
async def flow(monkeypatch):
    import server
    db = AsyncMongoMockClient()['sales_http_flow']
    await sales.ensure_sales_indexes(db)
    monkeypatch.setattr(server, 'db', db)
    for name in ('send_email', 'send_welcome_notification', 'issue_wallet_receipt'):
        monkeypatch.setattr(server, name, AsyncMock(return_value=True))
    monkeypatch.setattr(server, 'queue_push', lambda *args, **kwargs: None)
    # Keep the SDK's real HMAC signature verifier; replace only network order creation.
    real_client = server.razorpay.Client
    counter = []
    def gateway_client(auth):
        client = real_client(auth=auth)
        def order_create(data):
            counter.append(data)
            return {'id': f'order_flow_{len(counter)}', **data}
        client.order.create = order_create
        return client
    monkeypatch.setattr(server.razorpay, 'Client', gateway_client)
    for uid, role, manager in [('root', 'founder', None), ('manager', 'sales_manager', None),
                               ('alice', 'sales', 'manager'), ('bob', 'sales', 'manager')]:
        await db.users.insert_one({'id': uid, 'email': f'{uid}@example.com', 'password': server.hash_password('Secret123!'),
            'role': 'admin', 'admin_role': role, 'sales_manager_id': manager, 'nickname': uid,
            'sales_referral_code': uid.upper(), 'admin_scope': 'all'})
    await db.payment_gateways.insert_one({'gateway_name': 'razorpay', 'enabled': True, 'is_default': True,
                                         'key_id': 'rzp_test_flow', 'key_secret': 'isolated-test-secret'})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server.app), base_url='http://test') as client:
        yield SimpleNamespace(db=db, client=client, orders=counter)


async def request(flow, method, path, actor=None, payload=None, status=200):
    headers = {'Authorization': f'Bearer {actor}'} if actor else {}
    response = await flow.client.request(method, '/api' + path, json=payload, headers=headers)
    assert response.status_code == status, (path, response.status_code, response.text)
    return response.json()


async def login(flow, who):
    result = await request(flow, 'POST', '/auth/login', payload={'email': f'{who}@example.com', 'password': 'Secret123!'})
    return result['token']


def signed(order, payment):
    signature = hmac.new(b'isolated-test-secret', f'{order}|{payment}'.encode(), hashlib.sha256).hexdigest()
    return {'razorpay_order_id': order, 'razorpay_payment_id': payment, 'razorpay_signature': signature}


async def signup(flow, name='brand', code='ALICE'):
    return await request(flow, 'POST', '/auth/signup', payload={'email': f'{name}@example.com', 'password': 'Secret123!',
        'role': 'business', 'brand_name': name, 'phone': '9876543210', 'referral_code': code})


async def test_referral_to_verified_recharges_earnings_reassignment_and_external_paid(flow):
    alice, bob, manager, root = [await login(flow, who) for who in ('alice', 'bob', 'manager', 'root')]
    workspace = await request(flow, 'GET', '/sales/workspace', alice)
    referral = workspace['referral_code']
    assert referral == 'ALICE'
    registered = await signup(flow, code=referral)
    brand_id = registered['user_id']
    brand = await login(flow, 'brand')
    row = await flow.db.users.find_one({'id': brand_id})
    assert row['salesperson_id'] == 'alice'
    assert await flow.db.sales_leads.count_documents({'brand_id': brand_id}) == 1
    await request(flow, 'POST', '/business/wallet/recharge', brand, {'amount': 10000}, status=403)
    await request(flow, 'POST', '/admin/approve-profile', root, {'item_id': brand_id, 'action': 'approve'})
    first = await request(flow, 'POST', '/business/wallet/recharge', brand, {'amount': 10000})
    assert await flow.db.sales_commissions.count_documents({}) == 0

    bad = {**signed(first['order_id'], 'pay_first'), 'razorpay_signature': 'forged'}
    await request(flow, 'POST', '/payments/verify', brand, bad, status=400)
    assert await flow.db.sales_commissions.count_documents({}) == 0
    assert (await flow.db.users.find_one({'id': brand_id})).get('balance', 0) == 0
    verification = signed(first['order_id'], 'pay_first')
    verified = await request(flow, 'POST', '/payments/verify', brand, verification)
    await request(flow, 'POST', '/payments/verify', brand, verification)
    assert verified['wallet_balance'] == first['credited_amount']
    assert (await flow.db.users.find_one({'id': brand_id}))['balance'] == first['credited_amount']
    wallet_entries = await flow.db.wallet_ledger.find({'user_id': brand_id}, {'_id': 0}).to_list(None)
    assert sorted(row['type'] for row in wallet_entries) == ['Bonus Credit', 'Wallet Recharge']
    assert sorted(row['amount'] for row in wallet_entries) == sorted([10000, first['bonus_amount']])
    first_commission = await flow.db.sales_commissions.find_one({})
    assert first_commission['commission_amount'] == 500
    assert first_commission['recharge_amount'] == 10000
    workspace = await request(flow, 'GET', '/sales/workspace', alice)
    assert workspace['earnings']['approved'] == 500
    lead = workspace['leads'][0]
    assert lead['status'] == 'first_recharge'
    assert lead['recharge_count'] == 1
    assert not (await request(flow, 'GET', '/sales/workspace', bob))['ledger']
    await request(flow, 'PUT', '/sales/settings', manager, {'commission_percent': 8, 'dormant_days': 30}, status=403)
    await request(flow, 'PUT', '/sales/settings', root, {'commission_percent': 8, 'dormant_days': 30})
    second = await request(flow, 'POST', '/business/wallet/recharge', brand, {'amount': 5000})
    await request(flow, 'POST', '/payments/verify', brand, signed(second['order_id'], 'pay_second'))
    assert (await request(flow, 'GET', '/sales/workspace', alice))['earnings']['approved'] == 900
    await request(flow, 'POST', f"/sales/leads/{lead['id']}/assign", manager,
                  {'salesperson_id': 'bob', 'reason': 'Manager approved ownership transfer'})
    third = await request(flow, 'POST', '/business/wallet/recharge', brand, {'amount': 2500})
    await request(flow, 'POST', '/payments/verify', brand, signed(third['order_id'], 'pay_third'))
    assert (await request(flow, 'GET', '/sales/workspace', bob))['earnings']['approved'] == 200
    alice_workspace = await request(flow, 'GET', '/sales/workspace', alice)
    assert alice_workspace['earnings']['approved'] == 900
    assert not alice_workspace['leads']
    bob_lead = (await request(flow, 'GET', '/sales/workspace', bob))['leads'][0]
    assert bob_lead['status'] == 'repeat_recharge'
    assert bob_lead['recharge_count'] == 3
    assert bob_lead['recharge_value'] == 17500
    paid_path = f"/sales/commissions/{first_commission['id']}/paid"
    payment = {'reference': 'EXTERNAL-TRANSFER-FLOW', 'paid_date': '2026-01-01'}
    await request(flow, 'POST', paid_path, alice, payment, status=403)
    await request(flow, 'POST', paid_path, manager, payment)
    assert (await request(flow, 'POST', paid_path, root, payment))['already_paid']
    final = await request(flow, 'GET', '/sales/workspace', alice)
    assert final['earnings']['paid'] == 500
    assert final['earnings']['approved'] == 400
    assert await flow.db.sales_payments.count_documents({}) == 1
    assert await flow.db.sales_commissions.find_one({'id': first_commission['id']}) == first_commission
    assert await flow.db.sales_commissions.count_documents({}) == 3
    assert (await flow.db.users.find_one({'id': brand_id}))['balance'] == sum(
        order['credited_amount'] for order in (first, second, third))
    await request(flow, 'GET', '/admin/users', alice, status=403)


async def test_unverified_cashfree_payment_cannot_create_wallet_credit_or_earnings(flow):
    registered = await signup(flow)
    brand = await login(flow, 'brand')
    await flow.db.payment_gateways.insert_one({'gateway_name': 'cashfree', 'enabled': True})
    await flow.db.payment_transactions.insert_one({'id': 'unverified', 'gateway': 'cashfree',
        'gateway_order_id': 'cf_unverified', 'user_id': registered['user_id'], 'amount': 10000,
        'purpose': 'wallet_recharge', 'wallet_credited': False, 'status': 'created'})
    await request(flow, 'POST', '/payments/verify', brand,
        {'cashfree_order_id': 'cf_unverified', 'cashfree_payment_id': 'client-can-invent-this'}, status=503)
    assert not (await flow.db.payment_transactions.find_one({'id': 'unverified'}))['wallet_credited']
    assert (await flow.db.users.find_one({'id': registered['user_id']})).get('balance', 0) == 0
    assert await flow.db.sales_commissions.count_documents({}) == 0

@pytest.mark.parametrize('event', ['PAYMENT_SUCCESS_WEBHOOK', 'PAYMENT_FAILED_WEBHOOK'])
async def test_unsigned_cashfree_callbacks_cannot_change_recharge_or_earnings(flow, event):
    registered = await signup(flow)
    await flow.db.payment_transactions.insert_one({'id': 'callback-target', 'gateway': 'razorpay',
        'gateway_order_id': 'order_target', 'user_id': registered['user_id'], 'amount': 10000,
        'purpose': 'wallet_recharge', 'wallet_credited': False, 'status': 'created'})
    await request(flow, 'POST', '/webhooks/cashfree', payload={'type': event, 'data': {
        'order': {'order_id': 'order_target'}, 'payment': {'cf_payment_id': 'invented'}}}, status=503)
    assert (await flow.db.payment_transactions.find_one({'id': 'callback-target'}))['status'] == 'created'
    assert (await flow.db.users.find_one({'id': registered['user_id']})).get('balance', 0) == 0
    assert await flow.db.sales_commissions.count_documents({}) == 0



async def test_discount_code_signup_and_existing_brand_activation(flow):
    alice, root = [await login(flow, who) for who in ('alice', 'root')]
    item = (await request(flow, 'POST', '/sales/leads', alice, {'brand_name': 'Prospect', 'email': 'prospect@example.com', 'request_id': 'prospect-discount-1'}))['lead']
    offer = await request(flow, 'POST', '/sales/leads/' + item['id'] + '/discounts', alice, {'percent': 21, 'reason': 'Pitch'})
    approval = await request(flow, 'POST', '/sales/discounts/' + offer['id'] + '/decision', root, {'decision': 'approved'})
    code = approval['discount_code']
    assert code.startswith('UGCD')
    await request(flow, 'POST', '/auth/signup', payload={'email': 'wrong@example.com', 'password': 'Secret123!', 'role': 'business', 'phone': '9876543210', 'referral_code': code}, status=400)
    assert not await flow.db.users.find_one({'email': 'wrong@example.com'})
    registered = await signup(flow, name='prospect', code=code.lower())
    user = await flow.db.users.find_one({'id': registered['user_id']})
    assert user['salesperson_id'] == 'alice'
    assert user['sales_discount_percent'] == 21
    assert sales.brand_fee_percent(user, 20) == 15.8
    token = registered['token']
    state = await request(flow, 'GET', '/sales/brand-discount', token)
    assert state['discount_code'] == code
    await request(flow, 'POST', '/sales/brand-discount', token, {'code': code})
    assert await flow.db.sales_discounts.count_documents({'redeemed_by': user['id']}) == 1
    plain = await signup(flow, name='existing')
    existing = await flow.db.sales_leads.find_one({'brand_id': plain['user_id']})
    request2 = await request(flow, 'POST', '/sales/leads/' + existing['id'] + '/discounts', alice, {'percent': 10, 'reason': 'Existing client'})
    approved2 = await request(flow, 'POST', '/sales/discounts/' + request2['id'] + '/decision', root, {'decision': 'approved'})
    assert not (await flow.db.users.find_one({'id': plain['user_id']})).get('sales_discount_percent')
    await request(flow, 'POST', '/sales/brand-discount', token, {'code': approved2['discount_code']}, status=400)
    result = await request(flow, 'POST', '/sales/brand-discount', plain['token'], {'code': approved2['discount_code']})
    assert result['discount_percent'] == 10
    assert (await flow.db.users.find_one({'id': plain['user_id']}))['salesperson_id'] == 'alice'
