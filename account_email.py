"""Authenticated, verified email changes, including applicants awaiting review."""
import hashlib
import re
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, EmailStr, Field
from pymongo.errors import DuplicateKeyError, OperationFailure


class EmailChange(BaseModel):
    email: EmailStr


class EmailConfirmation(EmailChange):
    code: str = Field(min_length=6, max_length=6)


def make_email_router(get_db, get_user, send_email, create_token):
    router = APIRouter(prefix='/auth/email')

    @router.post('/request')
    async def request_change(data: EmailChange, user=Depends(get_user)):
        db = get_db()
        email = str(data.email).strip().lower()
        if user.get('team_of'):
            raise HTTPException(403, 'Only the workspace owner can change the brand login email.')
        try:
            # The database must arbitrate concurrent changes/signups, not a read-then-write check.
            # Legacy users without an email are excluded; existing user records are never rewritten.
            await db.users.create_index('email', name='account_email_unique', unique=True,
                partialFilterExpression={'email': {'$type': 'string'}}, collation={'locale': 'en', 'strength': 2})
        except (DuplicateKeyError, OperationFailure):
            raise HTTPException(409, 'Email records need administrator review before this email can be changed.')
        if email == str(user.get('email') or '').lower():
            raise HTTPException(400, 'Enter your new email address.')
        if await db.users.find_one({'email': {'$regex': '^' + re.escape(email) + '$', '$options': 'i'}}):
            raise HTTPException(409, 'This email is already registered.')
        now = datetime.now(timezone.utc)
        previous = await db.email_changes.find_one({'_id': user['id']})
        if previous and previous.get('requested_at', '') > (now - timedelta(seconds=60)).isoformat():
            raise HTTPException(429, 'Wait a minute before requesting another code.')
        code = f'{secrets.randbelow(1000000):06d}'
        challenge = secrets.token_hex(16)
        await db.email_changes.replace_one({'_id': user['id']}, {
            '_id': user['id'], 'email': email, 'code_hash': hashlib.sha256(code.encode()).hexdigest(),
            'challenge': challenge, 'attempts': 0, 'requested_at': now.isoformat(),
            'expires_at': (now + timedelta(minutes=15)).isoformat(),
        }, upsert=True)
        try:
            result = await send_email(email, 'Verify your new UGCad.io email',
                f'<p>Your email verification code is <strong>{code}</strong>.</p><p>It expires in 15 minutes. Your login email changes only after you enter this code in UGCad.io.</p>')
            if isinstance(result, dict) and (result.get('error') or result.get('skipped')):
                raise RuntimeError('Email delivery unavailable')
        except Exception:
            await db.email_changes.delete_one({'_id': user['id'], 'challenge': challenge})
            raise HTTPException(503, 'Could not send the verification email. Please try again.')
        return {'message': 'Verification code sent to your new email.'}

    @router.post('/confirm')
    async def confirm_change(data: EmailConfirmation, user=Depends(get_user)):
        db = get_db()
        email = str(data.email).strip().lower()
        now = datetime.now(timezone.utc).isoformat()
        pending = await db.email_changes.find_one_and_update({
            '_id': user['id'], 'email': email, 'expires_at': {'$gt': now}, 'attempts': {'$lt': 5},
        }, {'$inc': {'attempts': 1}})
        if not pending or not secrets.compare_digest(pending['code_hash'], hashlib.sha256(data.code.encode()).hexdigest()):
            raise HTTPException(400, 'Invalid or expired verification code.')
        if await db.users.find_one({'email': {'$regex': '^' + re.escape(email) + '$', '$options': 'i'}, 'id': {'$ne': user['id']}}):
            raise HTTPException(409, 'This email is already registered.')
        consumed = await db.email_changes.delete_one({'_id': user['id'], 'challenge': pending['challenge']})
        if not consumed.deleted_count:
            raise HTTPException(400, 'This code has already been used. Request another code.')
        try:
            result = await db.users.update_one({'id': user['id'], 'email': user['email']}, {'$set': {'email': email, 'updated_at': now}})
            if not result.modified_count:
                raise HTTPException(409, 'Your account changed. Reload and request another code.')
        except DuplicateKeyError:
            raise HTTPException(409, 'This email is already registered.')
        if user.get('role') == 'business':
            await db.business_settings.update_one({'business_id': user['id']}, {'$set': {'profile.work_email': email}}, upsert=True)
        return {'email': email, 'token': create_token(user['id'], email, user['role'])}

    return router
