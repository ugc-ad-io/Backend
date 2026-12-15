"""Sales CRM, referral attribution and immutable recharge commissions.

This module deliberately uses separate collections from creator payouts. Monetary
entries are immutable; external-payment receipts and reversals are separate events.
"""
import asyncio
import csv
import io
import html
import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
from typing import Literal, Optional
from urllib.parse import urlparse
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field, validator
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

log = logging.getLogger(__name__)
SALES_ROLES = ('sales', 'sales_manager')
PIPELINE = ('submitted', 'contacted', 'demo_done', 'signed_up', 'approved', 'first_recharge', 'repeat_recharge')
LOST_REASONS = ('No budget', 'Not interested', 'Timing', 'Using another provider', 'Unreachable', 'Other')
DEFAULTS = {'commission_percent': 5.0, 'inactivity_days': 60, 'dormant_days': 30, 'low_wallet_amount': 2500.0, 'first_recharge_email_enabled': False, 'first_recharge_email_days': 7}


def now():
    return datetime.now(timezone.utc).isoformat()


def money(value):
    return float(Decimal(str(value or 0)).quantize(Decimal('0.01'), rounding=ROUND_HALF_UP))


def founder(user):
    return user.get('role') == 'admin' and user.get('admin_role') in (None, 'founder')


def manager(user):
    return founder(user) or (user.get('role') == 'admin' and user.get('admin_role') == 'sales_manager')


def allowed(user):
    return founder(user) or (user.get('role') == 'admin' and user.get('admin_role') in SALES_ROLES)


def name(user):
    return user.get('full_name') or user.get('nickname') or user.get('email', 'Sales')


def referral_brand_name(brand):
    return ((brand.get('profile') or {}).get('business_name') or brand.get('business_name') or '').strip() or 'Brand name pending'


def clean_date(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()
    except (ValueError, TypeError):
        raise ValueError('Enter a valid follow-up date')


def identity(data):
    website = (data.get('website') or '').strip().lower()
    domain = (urlparse(website if '://' in website else 'https://' + website).hostname or '').removeprefix('www.')
    email = (data.get('email') or '').strip().lower()
    # A shared consumer email provider is never a brand identity.
    email_domain = email.rsplit('@', 1)[-1] if '@' in email else ''
    if email_domain in ('gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'icloud.com'):
        email_domain = ''
    return {'website_domain': domain, 'email_domain': email_domain,
            'phone_key': re.sub(r'\D', '', data.get('phone') or '')[-10:], 'email_key': email}


class LeadInput(BaseModel):
    brand_name: str = Field(min_length=1, max_length=160)
    website: str = Field(default='', max_length=500)
    contact_person: str = Field(default='', max_length=160)
    designation: str = Field(default='', max_length=160)
    email: str = Field(default='', max_length=254)
    phone: str = Field(default='', max_length=40)
    industry: str = Field(default='', max_length=100)
    monthly_budget: float = Field(default=0, ge=0, le=1e10)
    source: Literal['past_client', 'cold_outreach', 'referral', 'event'] = 'cold_outreach'
    notes: str = Field(default='', max_length=5000)
    next_follow_up: Optional[str] = None
    request_id: str = Field(min_length=8, max_length=100, regex=r'^[A-Za-z0-9:_-]+$')
    salesperson_id: Optional[str] = None

    @validator('brand_name')
    def brand_not_blank(cls, value):
        if not value.strip():
            raise ValueError('Enter a brand name')
        return value.strip()

    @validator('email')
    def valid_email(cls, value):
        if value and not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', value):
            raise ValueError('Enter a valid contact email')
        return value.strip().lower()

    _date = validator('next_follow_up', allow_reuse=True)(clean_date)

    class Config:
        allow_inf_nan = False


class LeadEdit(BaseModel):
    brand_name: Optional[str] = Field(default=None, min_length=1, max_length=160)
    website: Optional[str] = Field(default=None, max_length=500)
    contact_person: Optional[str] = Field(default=None, max_length=160)
    designation: Optional[str] = Field(default=None, max_length=160)
    email: Optional[str] = Field(default=None, max_length=254)
    phone: Optional[str] = Field(default=None, max_length=40)
    industry: Optional[str] = Field(default=None, max_length=100)
    monthly_budget: Optional[float] = Field(default=None, ge=0, le=1e10)
    source: Optional[Literal['past_client', 'cold_outreach', 'referral', 'event']] = None
    status: Optional[Literal['submitted', 'contacted', 'demo_done', 'lost']] = None
    lost_reason: Optional[str] = Field(default=None, max_length=300)
    next_follow_up: Optional[str] = None
    notes: Optional[str] = Field(default=None, max_length=5000)
    _date = validator('next_follow_up', allow_reuse=True)(clean_date)

    @validator('brand_name', 'website', 'contact_person', 'designation', 'email', 'phone', 'industry', 'monthly_budget', 'source', pre=True)
    def non_null_data(cls, value):
        if value is None:
            raise ValueError('Lead data fields cannot be null')
        return value

    _brand = validator('brand_name', allow_reuse=True)(LeadInput.brand_not_blank.__func__)
    _email = validator('email', allow_reuse=True)(LeadInput.valid_email.__func__)

    class Config:
        allow_inf_nan = False


class ActivityInput(BaseModel):
    kind: Literal['note', 'call', 'email', 'whatsapp', 'meeting'] = 'note'
    message: str = Field(min_length=1, max_length=5000)
    next_follow_up: Optional[str] = None
    request_id: str = Field(min_length=8, max_length=100, regex=r'^[A-Za-z0-9:_-]+$')
    _date = validator('next_follow_up', allow_reuse=True)(clean_date)

    @validator('message')
    def nonempty(cls, value):
        if not value.strip():
            raise ValueError('Enter activity details')
        return value.strip()


class AssignmentInput(BaseModel):
    salesperson_id: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=1000)


class SettingsInput(BaseModel):
    commission_percent: float = Field(ge=0, le=100)
    dormant_days: int = Field(ge=1, le=365)
    inactivity_days: int = Field(default=60, ge=1, le=365)
    low_wallet_amount: float = Field(default=2500, ge=0, le=1e9)
    first_recharge_email_enabled: bool = False
    first_recharge_email_days: int = Field(default=7, ge=1, le=365)

    class Config:
        allow_inf_nan = False


class CsvInput(BaseModel):
    csv_text: str = Field(min_length=1, max_length=2_000_000)
    request_id: str = Field(min_length=8, max_length=80, regex=r'^[A-Za-z0-9:_-]+$')


class DiscountInput(BaseModel):
    percent: float = Field(ge=0, le=100)
    reason: str = Field(min_length=1, max_length=1000)

    class Config:
        allow_inf_nan = False


class DiscountCodeInput(BaseModel):
    code: str = Field(min_length=1, max_length=80)


class DecisionInput(BaseModel):
    decision: Literal['approved', 'rejected']
    notes: str = Field(default='', max_length=1000)


class PaidInput(BaseModel):
    reference: str = Field(min_length=1, max_length=200)
    paid_date: str
    _date = validator('paid_date', allow_reuse=True)(clean_date)

    @validator('paid_date')
    def required_date(cls, value):
        if not value:
            raise ValueError('Enter a payment date')
        return value

    @validator('reference')
    def nonempty(cls, value):
        if not value.strip():
            raise ValueError('Enter a payment reference')
        return value.strip()


class TargetInput(BaseModel):
    salesperson_id: str
    month: str = Field(regex=r'^\d{4}-(0[1-9]|1[0-2])$')
    amount: float = Field(ge=0, le=1e10)

    class Config:
        allow_inf_nan = False


class AssetInput(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    kind: Literal['pitch_deck', 'pricing', 'demo_video', 'sample_campaign', 'email_template', 'whatsapp_template']
    url: str = Field(default='', max_length=2000)
    content: str = Field(default='', max_length=10000)

    @validator('url')
    def public_link(cls, value):
        if value and not value.startswith(('https://', '/uploads/')):
            raise ValueError('Use an HTTPS asset link or an uploaded file')
        return value


class DemoLoginInput(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)

    @validator('email')
    def valid_email(cls, value):
        value = value.strip().lower()
        if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', value):
            raise ValueError('Enter a valid brand email')
        return value


class DisputeInput(BaseModel):
    lead_id: str
    reason: str = Field(min_length=1, max_length=3000)


class ResolutionInput(BaseModel):
    notes: str = Field(min_length=1, max_length=3000)
    salesperson_id: Optional[str] = None


class CorrectionInput(BaseModel):
    corrected_amount: float = Field(ge=0, le=1e10)
    reason: str = Field(min_length=1, max_length=1000)

    class Config:
        allow_inf_nan = False


async def settings(db):
    doc = await db.sales_settings.find_one({'_id': 'global'}, {'_id': 0}) or {}
    config = {**DEFAULTS, **doc}
    rate = await db.sales_rates.find_one({}, sort=[('effective_at', -1)])
    if rate:
        config['commission_percent'] = rate['percent']
    return config


async def audit(db, actor, action, target='', before=None, after=None, reason=''):
    await db.sales_audit.insert_one({'id': uuid.uuid4().hex, 'actor_id': actor['id'], 'actor_name': name(actor),
        'action': action, 'target_id': target, 'before': before, 'after': after, 'reason': reason, 'created_at': now()})


async def owner_ids(db, user):
    if not allowed(user):
        raise HTTPException(403, 'Sales access required')
    if founder(user):
        return None
    if user.get('admin_role') == 'sales_manager':
        # Managers oversee the whole Sales workspace, including executives who
        # have not been assigned a manager. Assignment remains team metadata.
        team = await db.users.find({'role': 'admin', 'admin_role': {'$in': list(SALES_ROLES)}}, {'id': 1}).to_list(None)
        return list({user['id'], *[u['id'] for u in team]})
    return [user['id']]


async def scoped(db, user, field='salesperson_id'):
    ids = await owner_ids(db, user)
    return {} if ids is None else {field: {'$in': ids}}


async def owned_lead(db, user, lead_id):
    query = {'id': lead_id, 'deleted_at': None, **await scoped(db, user)}
    lead = await db.sales_leads.find_one(query, {'_id': 0})
    if not lead:
        raise HTTPException(404, 'Lead not found')
    return lead


async def recipient(db, user, user_id):
    row = await db.users.find_one({'id': user_id, 'role': 'admin', 'admin_role': {'$in': list(SALES_ROLES)}, 'banned': {'$ne': True}}, {'_id': 0})
    if not row:
        raise HTTPException(400, 'Choose an active salesperson')
    ids = await owner_ids(db, user)
    if ids is not None and user_id not in ids:
        raise HTTPException(403, 'You can only assign within your team')
    return row


async def ensure_discount_code(db, offer):
    if offer.get('status') != 'approved' or offer.get('discount_code'):
        return offer
    updated = await db.sales_discounts.find_one_and_update(
        {'id': offer['id'], 'status': 'approved', 'discount_code': {'$exists': False}},
        {'$set': {'discount_code': 'UGCD' + uuid.uuid4().hex[:16].upper()}}, return_document=ReturnDocument.AFTER)
    return updated or await db.sales_discounts.find_one({'id': offer['id']})


async def validate_discount_target(db, offer, brand):
    if offer.get('brand_id'):
        matches = offer['brand_id'] == brand.get('id')
    else:
        lead = await db.sales_leads.find_one({'id': offer['lead_id']}) or {}
        if lead.get('deleted_at'):
            raise HTTPException(400, 'This discount belongs to a deleted lead')
        email = str(offer.get('target_email') or lead.get('email') or '').strip().lower()
        phone = offer.get('target_phone') or identity(lead).get('phone_key')
        matches = email == str(brand.get('email') or '').strip().lower() if email else bool(phone and phone == identity(brand).get('phone_key'))
    if not matches:
        raise HTTPException(400, 'This discount code is approved for a different brand. Use the contact details supplied with the request.')


async def redeem_discount_code(db, brand, code):
    offer = await db.sales_discounts.find_one({'discount_code': str(code).strip().upper(), 'status': 'approved'})
    if not offer:
        raise HTTPException(400, 'Invalid or unapproved discount code')
    await validate_discount_target(db, offer, brand)
    if offer.get('redeemed_by') and offer['redeemed_by'] != brand['id']:
        raise HTTPException(400, 'This discount code has already been used')
    await db.sales_discounts.update_one({'id': offer['id'], 'redeemed_by': {'$exists': False},
        '$or': [{'brand_id': None}, {'brand_id': brand['id']}]}, {'$set': {
        'brand_id': brand['id'], 'redeemed_by': brand['id'], 'redeemed_at': now()}})
    claimed = await db.sales_discounts.find_one({'id': offer['id'], 'redeemed_by': brand['id']})
    if not claimed:
        raise HTTPException(409, 'This discount code is no longer available')
    # A retry of an older code must not replace a more recently activated offer.
    latest = await db.sales_discounts.find_one({'redeemed_by': brand['id'], 'status': 'approved'},
        sort=[('redeemed_at', -1)])
    await db.users.update_one({'id': brand['id'], 'role': 'business'}, {'$set': {
        'sales_discount_percent': latest['percent'], 'sales_discount_approved_by': latest['decided_by'],
        'sales_discount_code': latest['discount_code']}})
    return {'discount_percent': latest['percent'], 'discount_code': latest['discount_code'], 'active': True}


async def referral_fields(db, code, role, brand=None):
    if role != 'business' or not code:
        return {}
    code = str(code).strip().upper()
    offer = await db.sales_discounts.find_one({'discount_code': code, 'status': 'approved'}) if code.startswith('UGCD') else None
    if offer:
        await validate_discount_target(db, offer, brand or {})
        owner_query = {'id': offer['salesperson_id']}
    else:
        owner_query = {'sales_referral_code': code}
    owner = await db.users.find_one({**owner_query, 'role': 'admin',
        'admin_role': {'$in': SALES_ROLES}, 'banned': {'$ne': True}})
    if not owner:
        raise HTTPException(400, 'This referral or discount code is invalid or inactive')
    stamp = now()
    return {'salesperson_id': owner['id'], 'sales_referred_by': owner['id'],
            'sales_referral_code_used': owner.get('sales_referral_code'),
            **({'sales_discount_code_used': code} if offer else {}),
            'sales_assigned_at': stamp, 'sales_last_follow_up': stamp,
            'sales_assignments': [{'salesperson_id': owner['id'], 'from_at': stamp, 'reason': 'Referral signup'}]}


async def link_lead_discounts(db, lead_id, brand_id):
    brand = await db.users.find_one({'id': brand_id, 'role': 'business'})
    if not brand:
        return
    offers = await db.sales_discounts.find({'lead_id': lead_id, 'brand_id': None}).to_list(None)
    for offer in offers:
        try:
            await validate_discount_target(db, offer, brand)
        except HTTPException:
            continue
        await db.sales_discounts.update_one({'id': offer['id'], 'brand_id': None}, {'$set': {'brand_id': brand_id}})


async def email_signup_lead(db, brand):
    """Match an existing prospect by exact email, never by a shared domain."""
    email = str(brand.get('email') or '').strip().lower()
    if not email or not brand.get('created_at'):
        return None
    matches = await db.sales_leads.find({'deleted_at': None, 'brand_id': None, 'status': {'$ne': 'lost'}, '$or': [
        {'email_key': email}, {'email': re.compile('^' + re.escape(email) + '$', re.I)}]}).to_list(None)
    try:
        signup_at = datetime.fromisoformat(brand['created_at'].replace('Z', '+00:00'))
        if signup_at.tzinfo is None:
            signup_at = signup_at.replace(tzinfo=timezone.utc)
        eligible = []
        for item in matches:
            created = datetime.fromisoformat(item['created_at'].replace('Z', '+00:00'))
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            if created <= signup_at:
                eligible.append(item)
    except (ValueError, TypeError, KeyError):
        return None
    owners = {item['salesperson_id'] for item in eligible}
    if brand.get('salesperson_id'):
        owners &= {brand['salesperson_id']}
    if len(owners) != 1:
        return None  # Conflicting ownership needs a manager decision.
    owner_id = next(iter(owners))
    owner = await db.users.find_one({'id': owner_id, 'role': 'admin',
        'admin_role': {'$in': list(SALES_ROLES)}, 'banned': {'$ne': True}})
    if not owner:
        return None
    return min((item for item in eligible if item['salesperson_id'] == owner_id), key=lambda item: (item['created_at'], item['id']))


async def reconcile_email_signups(db, scope):
    """Recover missed signups on workspace refresh and the hourly sweep."""
    leads = await db.sales_leads.find({**scope, 'deleted_at': None, 'brand_id': None, 'status': {'$ne': 'lost'}},
        {'email': 1, 'email_key': 1}).to_list(None)
    emails = {str(row.get('email_key') or row.get('email') or '').strip().lower() for row in leads}
    patterns = [re.compile('^' + re.escape(email) + '$', re.I) for email in emails if email]
    if not patterns:
        return
    async for brand in db.users.find({'role': 'business', 'email': {'$in': patterns},
            '$or': [{'salesperson_id': {'$exists': False}}, {'salesperson_id': None}]}):
        await link_referral_brand(db, brand)


async def prefill_brand_from_lead(db, brand, lead):
    # Only form fields, never internal notes, budgets or sales activity.
    values = {'business_name': lead.get('brand_name'), 'contact_person': lead.get('contact_person'),
        'website': lead.get('website'), 'industry_category': lead.get('industry'),
        'phone': brand.get('phone_full') or brand.get('phone') or lead.get('phone')}
    for field, value in values.items():
        if not str(value or '').strip() or value == 'Brand name pending':
            continue
        await db.users.update_one({'id': brand['id'], '$or': [
            {f'profile.{field}': {'$exists': False}}, {f'profile.{field}': None}, {f'profile.{field}': ''}]},
            {'$set': {f'profile.{field}': value}})


async def link_referral_brand(db, brand):
    if brand.get('role') != 'business':
        return
    email_lead = await email_signup_lead(db, brand)
    if not brand.get('salesperson_id'):
        if not email_lead:
            return
        stamp = brand['created_at']
        fields = {'salesperson_id': email_lead['salesperson_id'], 'sales_attribution_source': 'lead_email',
            'sales_assigned_at': stamp, 'sales_last_follow_up': stamp,
            'sales_assignments': [{'salesperson_id': email_lead['salesperson_id'], 'from_at': stamp, 'reason': 'Existing lead email signup'}]}
        await db.users.update_one({'id': brand['id'], '$or': [
            {'salesperson_id': {'$exists': False}}, {'salesperson_id': None}]}, {'$set': fields})
        fresh = await db.users.find_one({'id': brand['id']}, {'_id': 0})
        if not fresh or not fresh.get('salesperson_id'):
            return
        brand = fresh
        if brand['salesperson_id'] != email_lead['salesperson_id']:
            email_lead = None
    if brand.get('sales_discount_code_used') and not brand.get('sales_discount_code'):
        await redeem_discount_code(db, brand, brand['sales_discount_code_used'])
    linked = await db.sales_leads.find_one({'brand_id': brand['id']})
    if linked:
        await link_lead_discounts(db, linked['id'], brand['id'])
        return
    ident = identity({**(brand.get('profile') or {}), **brand})
    clauses = [{k: v} for k, v in ident.items() if v]
    existing = email_lead or (await db.sales_leads.find_one({'deleted_at': None, 'salesperson_id': brand['salesperson_id'], 'brand_id': None,
        '$or': clauses}) if clauses else None)
    if existing:
        await prefill_brand_from_lead(db, brand, existing)
        await db.sales_leads.update_one({'id': existing['id'], 'brand_id': None}, {'$set': {
            'brand_id': brand['id'], 'status': 'signed_up', 'signed_up_at': brand['created_at'], 'updated_at': now()}})
    else:
        stamp = brand.get('sales_assigned_at') or now()
        await db.sales_leads.update_one({'_id': 'referral:' + brand['id']}, {'$setOnInsert': {
            'id': 'referral:' + brand['id'], 'brand_id': brand['id'], 'brand_name': referral_brand_name(brand),
            'contact_person': brand.get('contact_person') or (brand.get('profile') or {}).get('contact_person') or '',
            'email': brand.get('email', ''), 'phone': brand.get('phone_full') or brand.get('phone', ''),
            'website': (brand.get('profile') or {}).get('website', ''), **ident,
            'salesperson_id': brand['salesperson_id'], 'source': 'referral', 'status': 'signed_up',
            'signed_up_at': brand['created_at'], 'created_at': stamp, 'updated_at': stamp, 'last_activity_at': stamp,
        }}, upsert=True)

    linked = await db.sales_leads.find_one({'brand_id': brand['id']})
    if linked:
        await link_lead_discounts(db, linked['id'], brand['id'])


async def record_recharge(db, transaction):
    """Idempotent on verified payment id, with rate/ownership evaluated at payment time.

    Deterministic Mongo _id guarantees deduplication even before secondary indexes
    are built. Replays repair interrupted inserts without using today's owner/rate.
    """
    if not transaction or transaction.get('purpose') != 'wallet_recharge' or transaction.get('status') != 'success' or not transaction.get('wallet_credited'):
        return
    brand = await db.users.find_one({'id': transaction['user_id'], 'role': 'business'}, {'_id': 0})
    if not brand or brand.get('sales_demo'):
        return
    stamp = transaction.get('completed_at') or transaction.get('credited_at')
    if not stamp:
        return
    history = [r for r in brand.get('sales_assignments', []) if r.get('from_at', '') <= stamp]
    assignment = max(history, key=lambda r: r['from_at']) if history else None
    if not assignment:
        return
    rate_row = await db.sales_rates.find_one({'effective_at': {'$lte': stamp}}, sort=[('effective_at', -1)])
    rate = (rate_row or {}).get('percent', 5.0)
    amount = money(transaction.get('amount'))
    if amount <= 0:
        return
    entry_id = 'recharge:' + transaction['id']
    entry = {'id': entry_id, 'kind': 'commission', 'brand_id': brand['id'],
        'brand_name': (brand.get('profile') or {}).get('business_name') or name(brand),
        'salesperson_id': assignment['salesperson_id'], 'transaction_id': transaction['id'],
        'recharge_amount': amount, 'commission_percent': rate,
        'commission_amount': money(Decimal(str(amount)) * Decimal(str(rate)) / 100),
        'status': 'approved', 'created_at': stamp}
    try:
        await db.sales_commissions.update_one({'_id': entry_id}, {'$setOnInsert': entry}, upsert=True)
    except DuplicateKeyError:
        pass
    await link_referral_brand(db, brand)


def brand_fee_percent(brand, standard=20):
    discount = max(0.0, min(100.0, float((brand or {}).get('sales_discount_percent') or 0)))
    return round(float(standard) * (1 - discount / 100), 4)


async def duplicates(db, data, user):
    ident = identity(data)
    clauses = [{k: v} for k, v in ident.items() if v]
    rows = await db.sales_leads.find({'deleted_at': None, '$or': clauses}, {'_id': 0, 'salesperson_id': 1, 'created_at': 1}).limit(10).to_list(10) if clauses else []
    # Existing brands may predate the sales module, so check their original fields too.
    brand_clauses = []
    if ident['email_key']:
        brand_clauses.append({'email': re.compile('^' + re.escape(ident['email_key']) + '$', re.I)})
    if ident['email_domain']:
        brand_clauses.append({'email': re.compile('@' + re.escape(ident['email_domain']) + '$', re.I)})
    if ident['website_domain']:
        host = re.escape(ident['website_domain'])
        brand_clauses.append({'profile.website': re.compile(r'^(?:https?://)?(?:www\.)?' + host + r'(?:[/:?#]|$)', re.I)})
    if ident['phone_key']:
        brand_clauses.append({'phone': re.compile(re.escape(ident['phone_key']) + '$')})
    if brand_clauses:
        rows += await db.users.find({'role': 'business', '$or': brand_clauses}, {'salesperson_id': 1, 'created_at': 1}).limit(10).to_list(10)
    warnings = []
    for row in rows:
        owner = await db.users.find_one({'id': row.get('salesperson_id')}, {'nickname': 1, 'full_name': 1}) or {}
        warnings.append({'message': 'A matching lead or brand already exists', 'salesperson': name(owner) if owner else 'Unassigned', 'submitted_at': row.get('created_at')})
    # Never return matching contact information or another person's private notes.
    return warnings


async def reassign(db, actor, lead, target, reason):
    if not reason.strip():
        raise HTTPException(400, 'Enter a reassignment reason')
    previous = lead['salesperson_id']
    if previous == target['id']:
        return lead
    stamp = now()
    brand_id = lead.get('brand_id')
    if brand_id:
        result = await db.users.update_one({'id': brand_id, 'salesperson_id': previous}, {'$set': {
            'salesperson_id': target['id'], 'sales_assigned_at': stamp, 'sales_last_follow_up': stamp},
            '$push': {'sales_assignments': {'salesperson_id': target['id'], 'from_at': stamp, 'reason': reason, 'actor_id': actor['id']}}})
        if not result.modified_count:
            raise HTTPException(409, 'Brand ownership changed. Refresh and try again.')
    result = await db.sales_leads.update_one({'id': lead['id'], 'salesperson_id': previous}, {'$set': {
        'salesperson_id': target['id'], 'last_activity_at': stamp, 'updated_at': stamp}})
    if not result.modified_count:
        raise HTTPException(409, 'Lead ownership changed. Refresh and try again.')
    if brand_id:
        await db.sales_leads.update_many({'brand_id': brand_id, 'salesperson_id': previous}, {'$set': {'salesperson_id': target['id'], 'last_activity_at': stamp, 'updated_at': stamp}})
    await audit(db, actor, 'reassigned', lead['id'], {'salesperson_id': previous}, {'salesperson_id': target['id'], 'brand_id': brand_id}, reason)
    return await db.sales_leads.find_one({'id': lead['id']}, {'_id': 0})


async def enrich_leads(db, rows):
    brands = {b['id']: b for b in await db.users.find({'id': {'$in': [r.get('brand_id') for r in rows if r.get('brand_id')]}},
        {'_id': 0, 'id': 1, 'profile.business_name': 1, 'profile.contact_person': 1, 'contact_person': 1, 'email': 1, 'phone': 1, 'phone_full': 1, 'profile.website': 1, 'profile.phone': 1, 'profile.industry_category': 1, 'business_name': 1, 'created_at': 1, 'approved_at': 1, 'reviewed_at': 1, 'approval_status': 1, 'balance': 1, 'sales_last_seen_at': 1, 'sales_last_follow_up': 1, 'sales_discount_percent': 1}).to_list(None)}
    ids = list(brands)
    campaigns = await db.campaigns.find({'business_id': {'$in': ids}}, {'_id': 0, 'business_id': 1, 'status': 1, 'bids': 1}).to_list(None) if ids else []
    transactions = await db.payment_transactions.find({'user_id': {'$in': ids}, 'purpose': 'wallet_recharge', 'status': 'success', 'wallet_credited': True},
        {'_id': 0, 'user_id': 1, 'amount': 1, 'completed_at': 1}).to_list(None) if ids else []
    owners = {u['id']: name(u) for u in await db.users.find({'id': {'$in': list({r['salesperson_id'] for r in rows})}}, {'id': 1, 'nickname': 1, 'full_name': 1}).to_list(None)}
    config = await settings(db)
    for row in rows:
        row['salesperson_name'] = owners.get(row['salesperson_id'], 'Sales')
        row['milestones'] = [{'stage': 'submitted', 'at': row.get('created_at')}, *row.get('stage_history', [])]
        if not row.get('brand_id') and row.get('status') not in ('submitted', None) and not row.get('stage_history'):
            row['milestones'].append({'stage': row['status'], 'at': None})
        b = brands.get(row.get('brand_id'))
        if b:
            contact = str(b.get('contact_person') or (b.get('profile') or {}).get('contact_person') or '').strip()
            if contact:
                row['contact_person'] = contact
            profile = b.get('profile') or {}
            for field, value in {'email': b.get('email'), 'phone': profile.get('phone') or b.get('phone_full') or b.get('phone'),
                    'website': profile.get('website'), 'industry': profile.get('industry_category')}.items():
                if value:
                    row[field] = value
            brand_label = referral_brand_name(b)
            if brand_label != 'Brand name pending' or row['id'].startswith('referral:'):
                row['brand_name'] = brand_label
            tx = [t for t in transactions if t['user_id'] == b['id']]
            bc = [c for c in campaigns if c['business_id'] == b['id']]
            status = 'signed_up'
            if b.get('approval_status') == 'approved':
                status = 'approved'
            if tx:
                status = 'repeat_recharge' if len(tx) > 1 else 'first_recharge'
            row.update(status=status, approval_status=b.get('approval_status'), wallet_balance=money(b.get('balance')),
                campaign_count=len(bc), active_campaigns=sum(c.get('status') in ('active', 'in_progress') for c in bc),
                bids_received=sum(len(c.get('bids') or []) for c in bc), recharge_count=len(tx),
                recharge_value=money(sum(t.get('amount', 0) for t in tx)), last_recharge_at=max((t.get('completed_at', '') for t in tx), default=None),
                first_recharge_at=min((t.get('completed_at', '') for t in tx), default=None),
                last_seen_at=b.get('sales_last_seen_at'), discount_percent=b.get('sales_discount_percent', 0))
            signed_up_at = row.get('signed_up_at') or b.get('created_at')
            approved_at = b.get('approved_at') or (b.get('reviewed_at') if b.get('approval_status') == 'approved' else None)
            row['signed_up_at'] = signed_up_at
            row['approved_at'] = approved_at
            row['milestones'].append({'stage': 'signed_up', 'at': signed_up_at})
            if approved_at or b.get('approval_status') == 'approved':
                row['milestones'].append({'stage': 'approved', 'at': approved_at})
            for index, payment in enumerate(sorted(tx, key=lambda item: item.get('completed_at') or '')):
                row['milestones'].append({'stage': 'first_recharge' if index == 0 else 'repeat_recharge',
                    'at': payment.get('completed_at'), 'amount': money(payment.get('amount'))})
            row['last_activity_at'] = max(row.get('last_activity_at') or row['created_at'], b.get('sales_last_follow_up') or '')
        expiry = datetime.fromisoformat(row.get('last_activity_at') or row['created_at']) + timedelta(days=config['inactivity_days'])
        row['inactivity_due_at'] = expiry.isoformat()
        row['needs_reassignment'] = expiry <= datetime.now(timezone.utc)
        row['follow_up_due'] = bool(row.get('next_follow_up') and row['next_follow_up'] <= now())
    return rows


async def ensure_sales_indexes(db):
    for collection, keys, options in [
        ('sales_leads', 'id', {'unique': True}),
        ('sales_leads', [('salesperson_id', 1), ('created_at', -1)], {}),
        ('sales_leads', 'brand_id', {}), ('sales_leads', 'email_domain', {}),
        ('sales_leads', 'website_domain', {}), ('sales_leads', 'phone_key', {}),
        ('sales_commissions', [('salesperson_id', 1), ('created_at', -1)], {}),
        ('sales_commissions', 'transaction_id', {}),
        ('sales_discounts', 'discount_code', {'unique': True, 'sparse': True}),
        ('sales_discounts', 'lead_id', {}),
        ('sales_rates', 'effective_at', {}), ('sales_audit', [('target_id', 1), ('created_at', -1)], {}),
        ('sales_activities', [('lead_id', 1), ('created_at', -1)], {}),
        ('users', 'sales_referral_code', {'unique': True, 'sparse': True}),
        ('users', [('sales_manager_id', 1), ('admin_role', 1)], {}),
    ]:
        try:
            await db[collection].create_index(keys, **options)
        except Exception:
            log.exception('Could not create sales index %s.%s', collection, keys)


def make_sales_router(get_db, current_user, notify_user, notify_admins, persist_file=None):
    router = APIRouter(prefix='/sales', tags=['sales'])

    async def actor(user: dict = Depends(current_user)):
        if not allowed(user):
            raise HTTPException(403, 'Sales access required')
        return user

    async def leader(user: dict = Depends(actor)):
        if not manager(user):
            raise HTTPException(403, 'Sales Manager or Super Admin access required')
        return user

    async def super_admin(user: dict = Depends(actor)):
        if not founder(user):
            raise HTTPException(403, 'Only Super Admin can perform this action')
        return user

    async def alert(user_id, title, message, key, link='/dashboard/admin/sales'):
        db = get_db()
        stamp = now()
        result = await db.sales_alerts.update_one({'_id': key + ':' + user_id}, {'$setOnInsert': {
            'id': key + ':' + user_id, 'user_id': user_id, 'title': title, 'message': message, 'created_at': stamp}}, upsert=True)
        if result.upserted_id:
            try:
                await notify_user(user_id, title, message, link=link, notification_id='sales:' + key + ':' + user_id)
            except Exception:
                log.exception('Could not deliver sales notification')

    @router.get('/workspace')
    async def workspace(user: dict = Depends(actor)):
        db = get_db()
        query = {**await scoped(db, user), 'deleted_at': None}
        await reconcile_email_signups(db, query)
        leads = await db.sales_leads.find(query, {'_id': 0}).sort('created_at', -1).to_list(None)
        await enrich_leads(db, leads)
        ledger = await db.sales_commissions.find(await scoped(db, user), {'_id': 0}).sort('created_at', -1).to_list(None)
        paid = {r['entry_id']: r for r in await db.sales_payments.find({'entry_id': {'$in': [e['id'] for e in ledger]}}, {'_id': 0}).to_list(None)}
        for e in ledger:
            e['status'] = 'paid' if e['id'] in paid else e.get('status', 'approved')
            if e['id'] in paid:
                e['payment'] = paid[e['id']]
        members_query = {'role': 'admin', 'admin_role': {'$in': list(SALES_ROLES)}}
        ids = await owner_ids(db, user)
        if ids is not None:
            members_query['id'] = {'$in': ids}
        members = await db.users.find(members_query, {'_id': 0, 'id': 1, 'full_name': 1, 'nickname': 1, 'email': 1, 'admin_role': 1, 'sales_manager_id': 1, 'banned': 1}).to_list(None)
        for m in members:
            m['name'] = name(m)
        referral_code = user.get('sales_referral_code')
        if user.get('admin_role') in SALES_ROLES and not referral_code:
            code = 'UGC' + uuid.uuid4().hex[:12].upper()
            await db.users.update_one({'id': user['id'], 'sales_referral_code': {'$exists': False}}, {'$set': {'sales_referral_code': code}})
            fresh = await db.users.find_one({'id': user['id']}, {'sales_referral_code': 1})
            referral_code = fresh.get('sales_referral_code')
        targets = await db.sales_targets.find(await scoped(db, user), {'_id': 0}).to_list(None)
        assets = await db.sales_assets.find({'archived': {'$ne': True}}, {'_id': 0}).sort('created_at', -1).to_list(None)
        # Approval history must remain visible after reassignment or lead removal.
        discount_query = {} if manager(user) else {'$or': [
            {'lead_id': {'$in': [r['id'] for r in leads]}}, {'requested_by': user['id']}]}
        discounts = await db.sales_discounts.find(discount_query, {'_id': 0}).sort('created_at', -1).to_list(None)
        for index, offer in enumerate(discounts):
            discounts[index] = {k: v for k, v in (await ensure_discount_code(db, offer)).items() if k != '_id'}
        disputes = await db.sales_disputes.find({'$or': [{'lead_id': {'$in': [r['id'] for r in leads]}}, {'opened_by': user['id']}]}, {'_id': 0}).sort('created_at', -1).to_list(None)
        alerts = await db.sales_alerts.find({'user_id': user['id']}, {'_id': 0}).sort('created_at', -1).to_list(100)
        config = await settings(db)
        await audit(db, user, 'workspace.viewed', after={'lead_count': len(leads)})
        return {'leads': leads, 'ledger': ledger, 'targets': targets, 'assets': assets, 'members': members,
            'discounts': discounts, 'disputes': disputes, 'alerts': alerts, 'settings': config,
            'referral_code': referral_code, 'can_manage': manager(user), 'is_super_admin': founder(user),
            'pipeline': PIPELINE, 'lost_reasons': LOST_REASONS,
            'earnings': {s: money(sum(e['commission_amount'] for e in ledger if e['status'] == s)) for s in ('pending', 'approved', 'paid')}}

    @router.post('/leads')
    async def create_lead(data: LeadInput, user: dict = Depends(actor)):
        db = get_db()
        # Founder uses the team import/assignment controls; cannot own sales earnings.
        assigned = user['id']
        if data.salesperson_id:
            if not manager(user) and data.salesperson_id != user['id']:
                raise HTTPException(403, 'You can only create your own leads')
            assigned = (await recipient(db, user, data.salesperson_id))['id']
        elif founder(user):
            raise HTTPException(400, 'Choose a salesperson for this lead')
        warnings = await duplicates(db, data.dict(), user)
        stamp = now()
        doc = {**data.dict(exclude={'request_id'}), **identity(data.dict()), 'id': user['id'] + ':' + data.request_id,
            'salesperson_id': assigned, 'status': 'submitted', 'created_at': stamp, 'updated_at': stamp, 'last_activity_at': stamp}
        result = await db.sales_leads.update_one({'_id': doc['id']}, {'$setOnInsert': doc}, upsert=True)
        saved = await db.sales_leads.find_one({'_id': doc['id']}, {'_id': 0})
        ids = await owner_ids(db, user)
        if ids is not None and saved['salesperson_id'] not in ids:
            raise HTTPException(409, 'This previously submitted lead has been reassigned')
        if result.upserted_id:
            await audit(db, user, 'lead.created', saved['id'])
        return {'lead': saved, 'warnings': warnings}

    @router.post('/duplicates')
    async def check_duplicates(data: LeadInput, user: dict = Depends(actor)):
        return await duplicates(get_db(), data.dict(), user)

    @router.post('/import')
    async def import_leads(data: CsvInput, user: dict = Depends(leader)):
        db = get_db()
        key = user['id'] + ':' + data.request_id
        previous = await db.sales_imports.find_one({'_id': key})
        if previous and previous.get('report'):
            return previous['report']
        ids = await owner_ids(db, user)
        query = {'role': 'admin', 'admin_role': 'sales', 'banned': {'$ne': True}}
        if ids is not None:
            query['id'] = {'$in': ids}
        team = await db.users.find(query, {'id': 1}).sort('id', 1).to_list(None)
        if not team:
            raise HTTPException(400, 'Add at least one active Sales Executive to your team first')
        reader = csv.DictReader(io.StringIO(data.csv_text.lstrip('\ufeff')))
        if not reader.fieldnames or 'brand_name' not in reader.fieldnames:
            raise HTTPException(400, 'CSV needs a brand_name column')
        report = {'imported': 0, 'rejected': [], 'warnings': []}
        rows = list(reader)
        if len(rows) > 1000:
            raise HTTPException(400, 'Upload up to 1,000 rows at a time')
        for i, row in enumerate(rows):
            try:
                clean = {k: v for k, v in row.items() if k in LeadInput.__fields__ and v not in (None, '')}
                clean['request_id'] = f'{data.request_id}:{i}'
                lead = LeadInput(**clean)
            except (ValueError, TypeError) as exc:
                report['rejected'].append({'row': i + 2, 'reason': str(exc)})
                continue
            row_key = key + ':' + str(i)
            existing = await db.sales_leads.find_one({'_id': row_key})
            if existing:
                report['imported'] += 1
                continue
            counter = await db.sales_counters.find_one_and_update({'_id': 'roundrobin:' + user['id']}, {'$inc': {'value': 1}}, upsert=True, return_document=ReturnDocument.AFTER)
            assigned = team[(counter['value'] - 1) % len(team)]['id']
            stamp = now()
            warnings = await duplicates(db, lead.dict(), user)
            await db.sales_leads.update_one({'_id': row_key}, {'$setOnInsert': {
                **lead.dict(exclude={'request_id'}), **identity(lead.dict()), 'id': row_key, 'salesperson_id': assigned,
                'status': 'submitted', 'created_at': stamp, 'updated_at': stamp, 'last_activity_at': stamp}}, upsert=True)
            report['imported'] += 1
            if warnings:
                report['warnings'].append({'row': i + 2, 'matches': warnings})
        await db.sales_imports.update_one({'_id': key}, {'$set': {'report': report}}, upsert=True)
        await audit(db, user, 'leads.imported', after={'imported': report['imported'], 'rejected': len(report['rejected'])})
        return report

    @router.get('/export')
    async def export_leads(user: dict = Depends(actor)):
        db = get_db()
        rows = await db.sales_leads.find({**await scoped(db, user), 'deleted_at': None}, {'_id': 0}).to_list(None)
        await enrich_leads(db, rows)
        output = io.StringIO(newline='')
        columns = ['brand_name', 'industry', 'source', 'status', 'contact_person', 'designation', 'email', 'phone', 'website', 'notes', 'monthly_budget']
        writer = csv.DictWriter(output, fieldnames=columns)
        writer.writeheader()
        def safe(value):
            text = str(value or '')
            return "'" + text if text.lstrip().startswith(('=', '+', '-', '@', '\t', '\r')) else text
        for row in rows:
            # Allowlist public CRM metadata. No IDs, URLs with tokens, contact data,
            # budgets, free text, phone suffixes or hidden spreadsheet columns.
            writer.writerow({k: safe(row.get(k, '')) if k in ('brand_name', 'industry', 'source', 'status') else '[MASKED]' for k in columns})
        await audit(db, user, 'leads.exported', after={'count': len(rows), 'masked': True})
        return Response(output.getvalue(), media_type='text/csv', headers={'Content-Disposition': 'attachment; filename="sales-leads-masked.csv"'})

    @router.get('/leads/{lead_id}')
    async def detail(lead_id: str, user: dict = Depends(actor)):
        db = get_db()
        lead = await owned_lead(db, user, lead_id)
        await enrich_leads(db, [lead])
        activities = await db.sales_activities.find({'lead_id': lead_id}, {'_id': 0}).sort('created_at', -1).to_list(200)
        await audit(db, user, 'lead.viewed', lead_id)
        return {'lead': lead, 'activities': activities}

    @router.delete('/leads/{lead_id}')
    async def delete_lead(lead_id: str, user: dict = Depends(actor)):
        db = get_db()
        lead = await owned_lead(db, user, lead_id)
        stamp = now()
        # Retain attribution, history and financial records; hide the CRM entry.
        result = await db.sales_leads.update_one(
            {'id': lead_id, 'salesperson_id': lead['salesperson_id'], 'deleted_at': None},
            {'$set': {'deleted_at': stamp, 'deleted_by': user['id'], 'updated_at': stamp}})
        if not result.modified_count:
            raise HTTPException(409, 'Lead changed. Refresh and try again.')
        await audit(db, user, 'lead.deleted', lead_id,
                    before={'brand_name': lead.get('brand_name')}, after={'deleted_at': stamp})
        return {'success': True}

    @router.patch('/leads/{lead_id}')
    async def edit_lead(lead_id: str, data: LeadEdit, user: dict = Depends(actor)):
        db = get_db()
        lead = await owned_lead(db, user, lead_id)
        fields = data.dict(exclude_unset=True)
        if lead.get('brand_id') and {'brand_name', 'contact_person'} & fields.keys():
            raise HTTPException(400, 'Brand name and contact person come from the business profile')
        if 'status' in fields and lead.get('brand_id'):
            raise HTTPException(400, 'Signed-up brand stages update automatically')
        if 'status' in fields and fields['status'] is None:
            raise HTTPException(400, 'Choose a lead stage')
        if fields.get('status') == 'lost' and not (fields.get('lost_reason') or '').strip():
            raise HTTPException(400, 'Choose a lost reason')
        if {'email', 'phone', 'website'} & fields.keys():
            fields.update(identity({**lead, **fields}))
        stamp = now()
        fields.update(updated_at=stamp, last_activity_at=stamp)
        update = {'$set': fields}
        if fields.get('status') and fields['status'] != lead.get('status'):
            update['$push'] = {'stage_history': {'stage': fields['status'], 'at': stamp}}
        await db.sales_leads.update_one({'id': lead_id, 'salesperson_id': lead['salesperson_id']}, update)
        if lead.get('brand_id'):
            await db.users.update_one({'id': lead['brand_id'], 'salesperson_id': lead['salesperson_id']}, {'$set': {'sales_last_follow_up': stamp}})
        await audit(db, user, 'lead.edited', lead_id, {k: lead.get(k) for k in fields}, fields)
        return {'success': True}

    @router.post('/leads/{lead_id}/activities')
    async def activity(lead_id: str, data: ActivityInput, user: dict = Depends(actor)):
        db = get_db()
        lead = await owned_lead(db, user, lead_id)
        stamp = now()
        key = user['id'] + ':' + data.request_id
        await db.sales_activities.update_one({'_id': key}, {'$setOnInsert': {
            'id': key, 'lead_id': lead_id, 'kind': data.kind, 'message': data.message,
            'author_id': user['id'], 'author_name': name(user), 'created_at': stamp}}, upsert=True)
        saved = await db.sales_activities.find_one({'_id': key})
        if saved['lead_id'] != lead_id:
            raise HTTPException(409, 'Activity request belongs to a different lead')
        changes = {'last_activity_at': saved['created_at'], 'updated_at': stamp}
        if data.next_follow_up:
            changes['next_follow_up'] = data.next_follow_up
        await db.sales_leads.update_one({'id': lead_id, 'salesperson_id': lead['salesperson_id']}, {'$max': {'last_activity_at': changes.pop('last_activity_at')}, '$set': changes})
        if lead.get('brand_id'):
            await db.users.update_one({'id': lead['brand_id'], 'salesperson_id': lead['salesperson_id']}, {'$max': {'sales_last_follow_up': saved['created_at']}})
        await audit(db, user, 'activity.logged', lead_id, after={'activity_id': key})
        return {'success': True}

    @router.post('/leads/{lead_id}/assign')
    async def assign(lead_id: str, data: AssignmentInput, user: dict = Depends(leader)):
        db = get_db()
        lead = await owned_lead(db, user, lead_id)
        target = await recipient(db, user, data.salesperson_id)
        return await reassign(db, user, lead, target, data.reason)

    @router.put('/team/{salesperson_id}')
    async def set_team(salesperson_id: str, data: AssignmentInput, user: dict = Depends(super_admin)):
        db = get_db()
        employee = await db.users.find_one({'id': salesperson_id, 'role': 'admin', 'admin_role': 'sales'})
        boss = await db.users.find_one({'id': data.salesperson_id, 'role': 'admin', 'admin_role': 'sales_manager', 'banned': {'$ne': True}})
        if not employee or not boss:
            raise HTTPException(400, 'Choose an executive and a sales manager')
        await db.users.update_one({'id': salesperson_id}, {'$set': {'sales_manager_id': boss['id']}})
        await audit(db, user, 'team.changed', salesperson_id, {'sales_manager_id': employee.get('sales_manager_id')}, {'sales_manager_id': boss['id']}, data.reason)
        return {'success': True}

    @router.put('/settings')
    async def save_settings(data: SettingsInput, user: dict = Depends(super_admin)):
        db = get_db()
        before = await settings(db)
        stamp = now()
        # Rates are versioned, so backfilled/retried payment events get the rate in
        # force at the payment timestamp rather than the most recently configured rate.
        await db.sales_rates.insert_one({'percent': data.commission_percent, 'effective_at': stamp, 'actor_id': user['id']})
        await db.sales_settings.update_one({'_id': 'global'}, {'$set': {**data.dict(), 'updated_at': stamp}}, upsert=True)
        await audit(db, user, 'settings.changed', 'global', before, data.dict())
        return await settings(db)

    @router.post('/leads/{lead_id}/priority-review')
    async def priority_review(lead_id: str, user: dict = Depends(actor)):
        db = get_db()
        lead = await owned_lead(db, user, lead_id)
        if not lead.get('brand_id'):
            raise HTTPException(400, 'The brand must sign up first')
        brand = await db.users.find_one({'id': lead['brand_id']}) or {}
        if brand.get('approval_status') == 'approved':
            raise HTTPException(400, 'This brand is already approved')
        result = await db.users.update_one({'id': brand['id'], 'sales_priority_review': {'$ne': True}}, {'$set': {'sales_priority_review': True, 'sales_priority_requested_at': now()}})
        if result.modified_count:
            await notify_admins('Brand priority approval requested', f"{name(user)} requested priority review for {lead['brand_name']}.", link='/dashboard/admin/applications', capability='review_applications', scope='business')
        await audit(db, user, 'brand.priority_requested', lead_id)
        return {'success': True}

    @router.post('/leads/{lead_id}/discounts')
    async def request_discount(lead_id: str, data: DiscountInput, user: dict = Depends(actor)):
        db = get_db()
        lead = await owned_lead(db, user, lead_id)
        if not lead.get('brand_id') and not (lead.get('email') or lead.get('phone')):
            raise HTTPException(400, 'Add a contact email or phone to the new brand lead first')
        doc = {'id': uuid.uuid4().hex, 'lead_id': lead_id, 'brand_id': lead.get('brand_id'), 'brand_name': lead['brand_name'], 'salesperson_id': lead['salesperson_id'],
            'requested_by': user['id'], 'target_email': lead.get('email', '').strip().lower(),
            'target_phone': identity(lead).get('phone_key'), **data.dict(), 'status': 'pending', 'created_at': now()}
        await db.sales_discounts.insert_one(dict(doc))
        founders = await db.users.find({'role': 'admin', '$or': [{'admin_role': 'founder'}, {'admin_role': None}]}, {'id': 1}).to_list(None)
        for admin in founders:
            await alert(admin['id'], 'Sales discount approval', f"{name(user)} requested {data.percent}% off UGCAD's fee for {lead['brand_name']}.", 'discount:' + doc['id'], link='/dashboard/admin/sales?tab=approvals')
        await audit(db, user, 'discount.requested', lead_id, after={'request_id': doc['id'], 'percent': data.percent})
        return doc

    @router.post('/discounts/{discount_id}/decision')
    async def decide_discount(discount_id: str, data: DecisionInput, user: dict = Depends(super_admin)):
        db = get_db()
        doc = await db.sales_discounts.find_one_and_update({'id': discount_id, 'status': 'pending'}, {'$set': {
            'status': data.decision, 'decision_notes': data.notes, 'decided_by': user['id'], 'decided_at': now(),
            **({'discount_code': 'UGCD' + uuid.uuid4().hex[:16].upper()} if data.decision == 'approved' else {})}}, return_document=ReturnDocument.AFTER)
        if not doc:
            raise HTTPException(409, 'Discount request is missing or already decided')
        if data.decision == 'approved':
            lead = await db.sales_leads.find_one({'id': doc['lead_id']})
            brand_id = doc.get('brand_id') or (lead or {}).get('brand_id')
            if brand_id:
                await link_lead_discounts(db, doc['lead_id'], brand_id)
        await audit(db, user, 'discount.' + data.decision, doc.get('brand_id') or doc['lead_id'], after={'percent': doc['percent'], 'request_id': discount_id}, reason=data.notes)
        await alert(doc['requested_by'], 'Discount ' + data.decision, f"Your {doc['percent']}% platform commission discount request was {data.decision}.", 'discount-decision:' + discount_id, link='/dashboard/admin/sales?tab=approvals')
        return {'success': True, **({'discount_code': doc['discount_code']} if data.decision == 'approved' else {})}

    @router.get('/brand-discount')
    async def brand_discount(user: dict = Depends(current_user)):
        if user.get('role') != 'business':
            raise HTTPException(403, 'Brand access required')
        brand = await get_db().users.find_one({'id': user['id'], 'role': 'business'}) or {}
        return {'discount_percent': brand.get('sales_discount_percent', 0), 'discount_code': brand.get('sales_discount_code'),
                'active': bool(brand.get('sales_discount_percent'))}

    @router.post('/brand-discount')
    async def activate_brand_discount(data: DiscountCodeInput, user: dict = Depends(current_user)):
        if user.get('role') != 'business':
            raise HTTPException(403, 'Brand access required')
        db = get_db()
        brand = await db.users.find_one({'id': user['id'], 'role': 'business'})
        if not brand:
            raise HTTPException(404, 'Brand not found')
        result = await redeem_discount_code(db, brand, data.code)
        await audit(db, user, 'discount.activated', brand['id'], after={'percent': result['discount_percent']})
        return result

    @router.post('/commissions/{entry_id}/paid')
    async def mark_paid(entry_id: str, data: PaidInput, user: dict = Depends(leader)):
        db = get_db()
        entry = await db.sales_commissions.find_one({'id': entry_id, **await scoped(db, user)}, {'_id': 0})
        if not entry or entry['commission_amount'] == 0:
            raise HTTPException(404, 'Commission not found')
        stamp = now()
        india = timezone(timedelta(hours=5, minutes=30))
        if datetime.fromisoformat(data.paid_date).astimezone(india).date() > datetime.now(india).date():
            raise HTTPException(400, 'Payment date cannot be in the future')
        result = await db.sales_payments.update_one({'_id': entry_id}, {'$setOnInsert': {
            'entry_id': entry_id, 'salesperson_id': entry['salesperson_id'], 'amount': entry['commission_amount'],
            'reference': data.reference, 'paid_date': data.paid_date, 'actor_id': user['id'], 'created_at': stamp}}, upsert=True)
        if result.upserted_id:
            await audit(db, user, 'commission.paid', entry_id, after={'reference': data.reference, 'paid_date': data.paid_date, 'amount': entry['commission_amount']})
        return {'success': True, 'already_paid': not bool(result.upserted_id)}

    @router.put('/targets')
    async def set_target(data: TargetInput, user: dict = Depends(leader)):
        db = get_db()
        await recipient(db, user, data.salesperson_id)
        key = data.salesperson_id + ':' + data.month
        before = await db.sales_targets.find_one({'_id': key}, {'_id': 0})
        await db.sales_targets.update_one({'_id': key}, {'$set': {**data.dict(), 'updated_at': now(), 'set_by': user['id']}}, upsert=True)
        await audit(db, user, 'target.changed', key, before, data.dict())
        return {'success': True}

    @router.post('/commissions/{entry_id}/correction')
    async def correct_commission(entry_id: str, data: CorrectionInput, user: dict = Depends(super_admin)):
        db = get_db()
        entry = await db.sales_commissions.find_one({'id': entry_id, 'kind': 'commission'}, {'_id': 0})
        if not entry:
            raise HTTPException(404, 'Original commission not found')
        # A deterministic reversal ID makes correction requests retry-safe. Neither
        # the original earning nor its payment receipt is edited or deleted.
        key = 'correction:' + entry_id
        existing = await db.sales_commissions.find_one({'_id': key})
        amount = money(data.corrected_amount)
        if existing and existing.get('corrected_amount') != amount:
            raise HTTPException(409, 'This entry has already been corrected')
        doc = {**entry, 'id': key, 'kind': 'correction', 'original_entry_id': entry_id,
            'recharge_amount': 0, 'commission_amount': money(amount - entry['commission_amount']),
            'corrected_amount': amount, 'status': 'approved', 'reason': data.reason,
            'actor_id': user['id'], 'created_at': now()}
        result = await db.sales_commissions.update_one({'_id': key}, {'$setOnInsert': doc}, upsert=True)
        saved = await db.sales_commissions.find_one({'_id': key})
        if saved.get('corrected_amount') != amount:
            raise HTTPException(409, 'This entry has already been corrected to another amount')
        if result.upserted_id:
            await audit(db, user, 'commission.corrected', entry_id, {'amount': entry['commission_amount']}, {'amount': amount, 'adjustment': doc['commission_amount']}, data.reason)
        return {'success': True}

    @router.get('/analytics')
    async def analytics(period: Literal['weekly', 'monthly', 'quarterly', 'all_time', 'custom'] = 'monthly',
                        salesperson_id: Optional[str] = None, source: Optional[Literal['past_client', 'cold_outreach', 'referral', 'event']] = None,
                        from_date: Optional[str] = None, to_date: Optional[str] = None, user: dict = Depends(leader)):
        db = get_db()
        stamp = datetime.now(timezone.utc).astimezone(timezone(timedelta(hours=5, minutes=30)))
        start = stamp.replace(hour=0, minute=0, second=0, microsecond=0)
        if period == 'weekly':
            start -= timedelta(days=stamp.weekday())
        elif period == 'quarterly':
            start = start.replace(month=((stamp.month - 1) // 3) * 3 + 1, day=1)
        else:
            start = start.replace(day=1)
        scope = await scoped(db, user)
        if salesperson_id:
            scope = {'$and': [scope, {'salesperson_id': salesperson_id}]}
        date_scope = {} if period == 'all_time' else {'$gte': start.astimezone(timezone.utc).isoformat()}
        if period == 'custom':
            try:
                zone = timezone(timedelta(hours=5, minutes=30))
                begin = datetime.strptime(from_date or '', '%Y-%m-%d').replace(tzinfo=zone)
                end = datetime.strptime(to_date or '', '%Y-%m-%d').replace(tzinfo=zone)
            except ValueError:
                raise HTTPException(400, 'Choose valid From and To dates')
            if begin > end:
                raise HTTPException(400, 'From date must be on or before To date')
            date_scope = {'$gte': begin.astimezone(timezone.utc).isoformat(),
                          '$lt': (end + timedelta(days=1)).astimezone(timezone.utc).isoformat()}
        lead_query = {'$and': [scope, {'deleted_at': None}, *([{'source': source}] if source else []),
                              *([{'created_at': date_scope}] if date_scope else [])]}
        entry_conditions = [scope, *([{'created_at': date_scope}] if date_scope else [])]
        if source:
            source_leads = await db.sales_leads.find({'source': source, 'brand_id': {'$exists': True}}, {'brand_id': 1}).to_list(None)
            entry_conditions.append({'brand_id': {'$in': [lead['brand_id'] for lead in source_leads]}})
        entries = await db.sales_commissions.find({'$and': entry_conditions}, {'_id': 0}).to_list(None)
        leads = await db.sales_leads.find(lead_query, {'_id': 0}).to_list(None)
        await enrich_leads(db, leads)
        ranking = {}
        for row in entries:
            person = ranking.setdefault(row['salesperson_id'], {'salesperson_id': row['salesperson_id'], 'recharge_value': 0, 'recharge_count': 0, 'commission': 0})
            person['recharge_value'] = money(person['recharge_value'] + row['recharge_amount'])
            person['recharge_count'] += int(row.get('kind') == 'commission')
            person['commission'] = money(person['commission'] + row['commission_amount'])
        for person in ranking.values():
            person['name'] = name(await db.users.find_one({'id': person['salesperson_id']}) or {})
            # Managers do not see UGCAD's margin, revenue or acquisition costs.
            if not founder(user):
                person.pop('commission')
        funnel = {s: sum(1 for lead in leads if lead['status'] in PIPELINE and PIPELINE.index(lead['status']) >= PIPELINE.index(s)) for s in PIPELINE}
        sources = {}
        elapsed = []
        for lead in leads:
            source = sources.setdefault(lead.get('source', 'unknown'), {'leads': 0, 'converted': 0})
            source['leads'] += 1
            if lead.get('recharge_count', 0):
                source['converted'] += 1
                if lead.get('first_recharge_at'):
                    elapsed.append(max(0, (datetime.fromisoformat(lead['first_recharge_at']) - datetime.fromisoformat(lead['created_at'])).total_seconds() / 86400))
        result = {'period': period, 'leaderboard': sorted(ranking.values(), key=lambda r: -r['recharge_value']),
            'funnel': funnel, 'sources': sources, 'average_lead_to_recharge_days': round(sum(elapsed) / len(elapsed), 1) if elapsed else None}
        if founder(user):
            acquired = len({e['brand_id'] for e in entries})
            result['sales_commission_cost'] = money(sum(e['commission_amount'] for e in entries))
            result['commission_cost_per_recharging_brand'] = money(result['sales_commission_cost'] / acquired) if acquired else 0
            # This is commission-based acquisition cost; no marketing-cost data is invented.
        await audit(db, user, 'analytics.viewed', after={'period': period, 'salesperson_id': salesperson_id, 'source': source, 'from_date': from_date, 'to_date': to_date})
        return result

    @router.post('/assets')
    async def asset(data: AssetInput, user: dict = Depends(actor)):
        db = get_db()
        if not data.url and not data.content.strip():
            raise HTTPException(400, 'Add a file link or template content')
        doc = {'id': uuid.uuid4().hex, **data.dict(), 'created_by': user['id'], 'created_at': now()}
        await db.sales_assets.insert_one(dict(doc))
        await audit(db, user, 'asset.created', doc['id'])
        return doc

    @router.post('/assets/upload')
    async def upload_asset(file: UploadFile = File(...), user: dict = Depends(actor)):
        if persist_file is None:
            raise HTTPException(503, 'File storage unavailable')
        suffix = Path(file.filename or '').suffix.lower()
        if suffix not in ('.pdf', '.ppt', '.pptx', '.docx', '.png', '.jpg', '.jpeg', '.mp4', '.webm'):
            raise HTTPException(400, 'Upload a PDF, presentation, document, image or video')
        content = await file.read(25 * 1024 * 1024 + 1)
        if not content or len(content) > 25 * 1024 * 1024:
            raise HTTPException(400, 'Upload a file smaller than 25 MB')
        filename = uuid.uuid4().hex + suffix
        directory = Path(__file__).parent / 'uploads' / 'sales'
        directory.mkdir(parents=True, exist_ok=True)
        url = await asyncio.to_thread(persist_file, content, filename,
            kind='video' if suffix in ('.mp4', '.webm') else 'other', local_dir=directory,
            public_path='/uploads/sales/' + filename, cloud_folder='ugcad/sales')
        await audit(get_db(), user, 'asset.uploaded', after={'filename': filename})
        return {'url': url}

    @router.delete('/assets/{asset_id}')
    async def archive_asset(asset_id: str, user: dict = Depends(leader)):
        db = get_db()
        await db.sales_assets.update_one({'id': asset_id}, {'$set': {'archived': True}})
        await audit(db, user, 'asset.archived', asset_id)
        return {'success': True}

    @router.post('/disputes')
    async def dispute(data: DisputeInput, user: dict = Depends(actor)):
        db = get_db()
        # A salesperson may contest an inaccessible lead without learning its data.
        # Managers can read/resolve disputes across the Sales team.
        if not await db.sales_leads.find_one({'id': data.lead_id}):
            raise HTTPException(404, 'Lead not found')
        doc = {'id': uuid.uuid4().hex, **data.dict(), 'opened_by': user['id'], 'status': 'open', 'created_at': now()}
        await db.sales_disputes.insert_one(dict(doc))
        await audit(db, user, 'dispute.opened', data.lead_id)
        return doc

    @router.post('/disputes/{dispute_id}/resolve')
    async def resolve_dispute(dispute_id: str, data: ResolutionInput, user: dict = Depends(leader)):
        db = get_db()
        doc = await db.sales_disputes.find_one({'id': dispute_id, 'status': 'open'})
        if not doc:
            raise HTTPException(409, 'Dispute is missing or already resolved')
        lead = await owned_lead(db, user, doc['lead_id'])
        if data.salesperson_id:
            target = await recipient(db, user, data.salesperson_id)
            await reassign(db, user, lead, target, data.notes)
        await db.sales_disputes.update_one({'id': dispute_id, 'status': 'open'}, {'$set': {'status': 'resolved', 'resolution_notes': data.notes, 'decided_by': user['id'], 'resolved_at': now()}})
        await audit(db, user, 'dispute.resolved', doc['lead_id'], after={'dispute_id': dispute_id}, reason=data.notes)
        return {'success': True}

    @router.get('/audit')
    async def audit_log(user: dict = Depends(leader)):
        db = get_db()
        if founder(user):
            query = {}
        else:
            leads = await db.sales_leads.find(await scoped(db, user), {'id': 1}).to_list(None)
            query = {'$or': [{'actor_id': {'$in': await owner_ids(db, user)}}, {'target_id': {'$in': [r['id'] for r in leads]}}]}
        return await db.sales_audit.find(query, {'_id': 0}).sort('created_at', -1).to_list(500)

    @router.get('/demo-login')
    async def demo_login(user: dict = Depends(actor)):
        credentials = await get_db().sales_demo.find_one(
            {'_id': 'shared-login'}, {'_id': 0, 'email': 1, 'password': 1})
        return JSONResponse(credentials or {}, headers={'Cache-Control': 'no-store'})

    @router.put('/demo-login')
    async def save_demo_login(data: DemoLoginInput, user: dict = Depends(super_admin)):
        await get_db().sales_demo.update_one({'_id': 'shared-login'}, {'$set': {
            **data.dict(), 'updated_by': user['id'], 'updated_at': now()}}, upsert=True)
        # Credentials must never appear in audit snapshots or notifications.
        await audit(get_db(), user, 'demo_login.changed', 'shared-login')
        return JSONResponse({'success': True}, headers={'Cache-Control': 'no-store'})

    DEMO = {'brand_name': 'Demo Studio', 'wallet_balance': 10000, 'campaigns': [
        {'id': 'demo-campaign', 'title': 'Summer skincare launch', 'status': 'active', 'bids': 4}],
        'approval_status': 'approved', 'recharges': 1, 'is_demo': True}

    @router.get('/demo')
    async def demo(user: dict = Depends(actor)):
        db = get_db()
        await db.sales_demo.update_one({'_id': 'shared-brand'}, {'$setOnInsert': DEMO}, upsert=True)
        return await db.sales_demo.find_one({'_id': 'shared-brand'}, {'_id': 0})

    @router.post('/demo/{action}')
    async def demo_action(action: Literal['recharge', 'campaign', 'reset'], user: dict = Depends(actor)):
        db = get_db()
        await demo(user)
        if action == 'reset':
            await db.sales_demo.update_one({'_id': 'shared-brand'}, {'$set': DEMO})
        elif action == 'recharge':
            await db.sales_demo.update_one({'_id': 'shared-brand'}, {'$inc': {'wallet_balance': 5000, 'recharges': 1}})
        else:
            await db.sales_demo.update_one({'_id': 'shared-brand'}, {'$push': {'campaigns': {'id': uuid.uuid4().hex, 'title': 'Demo product campaign', 'status': 'draft', 'bids': 0}}})
        return await db.sales_demo.find_one({'_id': 'shared-brand'}, {'_id': 0})

    router.sales_alert = alert
    return router


async def email_recharge_reminder(db, lead, config, send_email):
    """One email per recharge gap and assigned owner, with retryable delivery claims."""
    if not send_email or not config['first_recharge_email_enabled'] or not lead.get('brand_id'):
        return
    # Re-read account/payment state so an earlier workspace snapshot cannot send
    # a reminder for a brand that has already recharged or changed owner.
    brand = await db.users.find_one({'id': lead['brand_id'], 'role': 'business',
        'salesperson_id': lead['salesperson_id'], 'approval_status': 'approved'})
    if not brand:
        return
    payment = await db.payment_transactions.find_one({'user_id': brand['id'], 'purpose': 'wallet_recharge',
        'status': 'success', 'wallet_credited': True}, sort=[('completed_at', -1), ('id', -1)])
    approved_at = (payment.get('completed_at') if payment else brand.get('approved_at') or brand.get('reviewed_at'))
    if not approved_at:  # Do not invent a date for historic accounts.
        return
    try:
        approved = datetime.fromisoformat(approved_at.replace('Z', '+00:00'))
        if approved.tzinfo is None:
            approved = approved.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return
    if approved + timedelta(days=config['first_recharge_email_days']) > datetime.now(timezone.utc):
        return
    owner = await db.users.find_one({'id': lead['salesperson_id'], 'role': 'admin',
        'admin_role': {'$in': list(SALES_ROLES)}, 'banned': {'$ne': True}})
    if not owner or not owner.get('email'):
        return
    key = f"first-recharge:{brand['id']}:{owner['id']}:{approved_at}"
    if payment:
        key = f"recharge-gap:{brand['id']}:{owner['id']}:{payment.get('id') or payment['_id']}:{approved_at}"
    await db.sales_email_reminders.update_one({'_id': key}, {'$setOnInsert': {
        'status': 'pending', 'lease_until': '', 'brand_id': brand['id'], 'salesperson_id': owner['id']}}, upsert=True)
    claim = uuid.uuid4().hex
    claimed = await db.sales_email_reminders.find_one_and_update(
        {'_id': key, 'status': {'$ne': 'sent'}, 'lease_until': {'$lte': now()}},
        {'$set': {'claim': claim, 'lease_until': (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()}},
        return_document=ReturnDocument.AFTER)
    if not claimed:
        return
    brand_label = referral_brand_name(brand)
    date_label = approved.astimezone(timezone(timedelta(hours=5, minutes=30))).strftime('%d %b %Y, %I:%M %p')
    if payment:
        subject = f"Recharge follow-up due: {brand_label}"
        event_message = f"{brand_label} last recharged on {date_label} IST and has not recharged again. "
    else:
        subject = f"First recharge pending: {brand_label}"
        event_message = f"{brand_label} was approved on {date_label} IST and has not made its first wallet recharge. "
    message = (event_message + f"Your Super Admin has set the reminder period to {config['first_recharge_email_days']} days. "
        "Please follow up with the brand from your Sales workspace.")
    try:
        result = await send_email(owner['email'], subject,
            '<p>' + html.escape(message) + '</p>', message)
        if not isinstance(result, dict) or result.get('error') or result.get('skipped') or not result.get('id'):
            raise RuntimeError('Email provider did not confirm delivery acceptance')
        await db.sales_email_reminders.update_one({'_id': key, 'claim': claim}, {'$set': {
            'status': 'sent', 'sent_at': now(), 'provider_id': result['id']}})
    except Exception:
        log.exception('Recharge reminder failed; retrying next sweep for %s', brand['id'])
        await db.sales_email_reminders.update_one({'_id': key, 'claim': claim}, {'$set': {'lease_until': ''}})


async def sweep_sales(db, alert, send_email=None):
    """Hourly durable reminders. Never automatically reassigns anyone's brands."""
    config = await settings(db)
    await reconcile_email_signups(db, {})
    # Recover referral lead creation if signup was interrupted after the user insert.
    async for brand in db.users.find({'role': 'business', 'salesperson_id': {'$exists': True}}):
        await link_referral_brand(db, brand)
    rows = await db.sales_leads.find({'deleted_at': None}, {'_id': 0}).to_list(None)
    await enrich_leads(db, rows)
    admins = await db.users.find({'role': 'admin', '$or': [{'admin_role': {'$in': ['founder', 'sales_manager']}}, {'admin_role': None}]}, {'id': 1}).to_list(None)
    for lead in rows:
        if lead['status'] == 'lost':
            continue
        baseline = lead.get('last_activity_at') or lead['created_at']
        if lead['needs_reassignment']:
            recipients = {a['id'] for a in admins}
            for uid in recipients:
                await alert(uid, 'Sales inactivity: reassignment needed', f"{lead['brand_name']} has had no sales follow-up for {config['inactivity_days']} days. Choose whether to reassign.", f"inactive:{lead['id']}:{baseline}")
        elif lead['inactivity_due_at'] <= (datetime.now(timezone.utc) + timedelta(days=7)).isoformat():
            await alert(lead['salesperson_id'], 'Sales follow-up window expiring', lead['brand_name'] + ' needs a follow-up within 7 days.', f"expiring:{lead['id']}:{baseline}")
        if lead.get('follow_up_due'):
            await alert(lead['salesperson_id'], 'Sales follow-up due', 'Follow up with ' + lead['brand_name'], f"followup:{lead['id']}:{lead['next_follow_up']}")
        if lead.get('brand_id'):
            await email_recharge_reminder(db, lead, config, send_email)
            recharge_baseline = lead.get('last_recharge_at') or lead.get('signed_up_at') or lead['created_at']
            if recharge_baseline <= (datetime.now(timezone.utc) - timedelta(days=config['dormant_days'])).isoformat():
                await alert(lead['salesperson_id'], 'Dormant brand', f"{lead['brand_name']} has not recharged in {config['dormant_days']} days.", f"dormant:{lead['id']}:{recharge_baseline}")
            if lead.get('wallet_balance', 0) < config['low_wallet_amount']:
                await alert(lead['salesperson_id'], 'Low brand wallet balance', lead['brand_name'] + ' may need a recharge.', f"low-wallet:{lead['id']}:{lead.get('last_recharge_at') or 'new'}")
            state = str(lead.get('approval_status'))
            await alert(lead['salesperson_id'], 'Brand approval status', f"{lead['brand_name']}: {state}", f"approval:{lead['id']}:{state}")
            if lead.get('bids_received'):
                await alert(lead['salesperson_id'], 'New creator bids for your brand', f"{lead['brand_name']} has received {lead['bids_received']} creator bids.", f"bids:{lead['id']}:{lead['bids_received']}")
    # Repairs the commission insert if a process died between wallet credit and
    # ledger creation. No historic, non-referral brand is attributed retroactively.
    async for transaction in db.payment_transactions.find({'purpose': 'wallet_recharge', 'status': 'success', 'wallet_credited': True}):
        if not await db.sales_commissions.find_one({'_id': 'recharge:' + transaction['id']}):
            await record_recharge(db, transaction)


async def sales_reminder_loop(get_db, alert, send_email=None):
    while True:
        try:
            await sweep_sales(get_db(), alert, send_email)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception('Sales reminder sweep failed; retrying next hour')
        await asyncio.sleep(3600)
