"""Confirmed shipping quotes, charged once to the brand workspace wallet."""
import hashlib
import json
import uuid
from datetime import datetime, timezone, timedelta
from fastapi import HTTPException


def fingerprint(product, pickup, delivery):
    return hashlib.sha256(json.dumps([product, pickup, delivery], sort_keys=True, default=str).encode()).hexdigest()


def payment_key(campaign_id, creator_id):
    return hashlib.sha256(f'{campaign_id}~{creator_id}'.encode()).hexdigest()


async def store_quote(db, campaign, creator_id, product, pickup, delivery, amount, is_test):
    now = datetime.now(timezone.utc)
    quote = {'id': str(uuid.uuid4()), 'campaign_id': campaign['id'], 'creator_id': creator_id,
        'brand_id': campaign['business_id'], 'amount': amount, 'currency': 'INR', 'is_test': is_test,
        'fingerprint': fingerprint(product, pickup, delivery), 'expires_at': (now + timedelta(minutes=15)).isoformat()}
    await db.shipping_quotes.insert_one(quote)
    owner = await db.users.find_one({'id': campaign['business_id']}, {'balance': 1}) or {}
    balance = float(owner.get('balance') or 0)
    return {k: quote[k] for k in ('id', 'amount', 'currency', 'is_test', 'expires_at')} | {
        'wallet_balance': balance, 'sufficient_balance': balance >= amount}


async def confirmed_payment(db, campaign, creator_id, product, pickup, delivery, is_test):
    key = payment_key(campaign['id'], creator_id)
    owner = await db.users.find_one({'id': campaign['business_id']}, {f'shipping_payments.{key}': 1}) or {}
    payment = (owner.get('shipping_payments') or {}).get(key)
    if not payment or payment['fingerprint'] != fingerprint(product, pickup, delivery) or payment['is_test'] != is_test:
        raise HTTPException(402, 'The brand must review and confirm the shipping price first.')
    return payment


async def pay_quote(db, campaign, creator_id, quote_id, product, pickup, delivery, is_test):
    quote = await db.shipping_quotes.find_one({'id': quote_id, 'campaign_id': campaign['id'],
        'creator_id': creator_id, 'brand_id': campaign['business_id'], 'is_test': is_test})
    expected = fingerprint(product, pickup, delivery)
    if not quote or quote['fingerprint'] != expected:
        raise HTTPException(409, 'Shipment details or shipping mode changed. Get a new shipping quote.')
    key = payment_key(campaign['id'], creator_id)
    field = f'shipping_payments.{key}'
    owner = await db.users.find_one({'id': campaign['business_id']}) or {}
    payment = (owner.get('shipping_payments') or {}).get(key)
    if not payment:
        if quote['expires_at'] <= datetime.now(timezone.utc).isoformat():
            raise HTTPException(409, 'Shipping quote expired. Get a new quote before confirming.')
        payment = {'id': f'shipping-{key}', 'amount': quote['amount'], 'quote_id': quote_id,
            'fingerprint': expected, 'is_test': is_test, 'created_at': datetime.now(timezone.utc).isoformat()}
        # The debit and its idempotency receipt share one atomic wallet write.
        result = await db.users.update_one({'id': campaign['business_id'], field: {'$exists': False},
            'balance': {'$gte': payment['amount']}},
            {'$inc': {'balance': -payment['amount']}, '$set': {field: payment}})
        if not result.modified_count:
            owner = await db.users.find_one({'id': campaign['business_id']}) or {}
            payment = (owner.get('shipping_payments') or {}).get(key)
            if not payment:
                raise HTTPException(402, 'Insufficient brand wallet balance for shipping. Add funds and try again.')
    if payment['fingerprint'] != expected or payment['is_test'] != is_test:
        raise HTTPException(409, 'This shipment was already paid with different details or mode. Contact support.')
    await db.wallet_ledger.update_one({'_id': payment['id']}, {'$setOnInsert': {
        'id': payment['id'], 'transaction_id': payment['id'], 'user_id': campaign['business_id'],
        'campaign_id': campaign['id'], 'creator_id': creator_id, 'type': 'shipping_fee',
        'direction': 'debit', 'amount': payment['amount'], 'status': 'success', 'is_test': is_test,
        'note': f"{'Demo' if is_test else 'Delhivery'} shipping for {campaign.get('title') or 'campaign'}",
        'created_at': payment['created_at'], 'date': payment['created_at'],
    }}, upsert=True)
    return payment
