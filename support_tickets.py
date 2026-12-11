"""Private requester/admin support threads, independent of deal chat and disputes."""
import logging
import uuid
from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, validator
from pymongo.errors import DuplicateKeyError
import admin_caps

log = logging.getLogger(__name__)
def now():
    return datetime.now(timezone.utc).isoformat()


class TicketCreate(BaseModel):
    subject: str = Field(min_length=1, max_length=160)
    message: str = Field(min_length=1, max_length=5000)
    deal_id: Optional[str] = Field(default=None, max_length=160)
    request_id: str = Field(min_length=8, max_length=80, regex=r'^[A-Za-z0-9_-]+$')

    @validator('subject', 'message')
    def not_blank(cls, value):
        if not value.strip():
            raise ValueError('Please enter a message')
        return value.strip()


class TicketMessage(BaseModel):
    message: str = Field(min_length=1, max_length=5000)
    request_id: str = Field(min_length=8, max_length=80, regex=r'^[A-Za-z0-9_-]+$')

    @validator('message')
    def not_blank(cls, value):
        if not value.strip():
            raise ValueError('Please enter a message')
        return value.strip()


class TicketStatus(BaseModel):
    status: str = Field(regex=r'^closed$')


def support_admin(user, access='view'):
    return user.get('role') == 'admin' and admin_caps.can(user, 'manage_support', access)


async def ticket_for(db, ticket_id, user, edit=False):
    ticket = await db.support_tickets.find_one({'id': ticket_id}, {'_id': 0})
    if not ticket:
        raise HTTPException(404, 'Ticket not found')
    if user.get('role') == 'admin':
        if not support_admin(user, 'edit' if edit else 'view') or not admin_caps.in_scope(user, ticket['requester_role']):
            raise HTTPException(403, 'Your role cannot access this support ticket')
    elif ticket['requester_id'] != user['id']:
        raise HTTPException(404, 'Ticket not found')
    return ticket


def make_support_router(get_db, current_user, get_deal_context, notify_user, notify_admins):
    router = APIRouter()

    async def ensure_initial_message(db, ticket):
        try:
            await db.support_messages.update_one({'id': ticket['id'] + ':initial'}, {'$setOnInsert': {
                'id': ticket['id'] + ':initial', 'ticket_id': ticket['id'], 'sender_id': ticket['requester_id'],
                'sender_role': ticket['requester_role'], 'sender_name': ticket['requester_name'],
                'message': ticket['initial_message'], 'created_at': ticket['created_at']}}, upsert=True)
        except DuplicateKeyError:
            pass  # Another retry already persisted the same first message.

    async def alert_admins(ticket, title):
        try:
            await notify_admins(title, f"{ticket['requester_name']}: {ticket['subject']}",
                link=f"/dashboard/admin/support?ticket={ticket['id']}", capability='manage_support', scope=ticket['requester_role'])
        except Exception:
            log.exception('Could not notify support staff')

    @router.post('/support/tickets')
    async def create_ticket(data: TicketCreate, user: dict = Depends(current_user)):
        if user.get('role') not in ['creator', 'business']:
            raise HTTPException(403, 'Only creators and brands can raise support tickets')
        db = get_db()
        previous = await db.support_tickets.find_one({'requester_id': user['id'], 'creation_request_id': data.request_id}, {'_id': 0})
        if previous:
            await ensure_initial_message(db, previous)
            return {'ticket': previous, 'created': False}
        campaign = {}
        if data.deal_id:
            context = await get_deal_context(data.deal_id, user)
            campaign = context['campaign']
        stamp = now()
        key = f"{user['id']}:deal:{data.deal_id}" if data.deal_id else f"{user['id']}:request:{data.request_id}"
        doc = {'id': str(uuid.uuid4()), 'open_key': key, 'creation_request_id': data.request_id, 'requester_id': user['id'], 'requester_role': user['role'],
            'requester_name': user.get('full_name') or (user.get('profile') or {}).get('business_name') or user.get('nickname') or 'User',
            'subject': data.subject, 'initial_message': data.message, 'deal_id': data.deal_id,
            'campaign_id': campaign.get('id'), 'campaign_name': campaign.get('title'), 'status': 'open',
            'created_at': stamp, 'updated_at': stamp, 'last_message_at': stamp, 'last_sender_id': user['id']}
        try:
            result = await db.support_tickets.update_one({'open_key': key}, {'$setOnInsert': doc}, upsert=True)
            created = bool(result.upserted_id)
        except DuplicateKeyError:
            created = False
        ticket = await db.support_tickets.find_one({'open_key': key}, {'_id': 0})
        # Deterministic first message makes retries safe even after an interrupted request.
        await ensure_initial_message(db, ticket)
        if created:
            await alert_admins(ticket, 'New support ticket')
        elif ticket.get('creation_request_id') != data.request_id:
            await send_message(ticket['id'], TicketMessage(message=data.message, request_id=data.request_id), user)
        return {'ticket': ticket, 'created': created}

    @router.get('/support/tickets')
    async def list_tickets(user: dict = Depends(current_user)):
        db = get_db()
        if user.get('role') == 'admin':
            if not support_admin(user):
                raise HTTPException(403, 'Support access required')
            scope = admin_caps.scope_of(user)
            query = {} if scope == 'all' else {'requester_role': scope}
        else:
            query = {'requester_id': user['id']}
        tickets = await db.support_tickets.find(query, {'_id': 0, 'initial_message': 0}).sort('updated_at', -1).to_list(100)
        reads = {r['ticket_id']: r['read_at'] for r in await db.support_reads.find(
            {'user_id': user['id'], 'ticket_id': {'$in': [t['id'] for t in tickets]}}, {'_id': 0}).to_list(100)}
        for t in tickets:
            t['unread'] = t.get('last_sender_id') != user['id'] and t.get('last_message_at', '') > reads.get(t['id'], '')
        return tickets

    @router.get('/support/tickets/{ticket_id}')
    async def get_ticket(ticket_id: str, before: Optional[str] = None, user: dict = Depends(current_user)):
        db = get_db()
        ticket = await ticket_for(db, ticket_id, user)
        query = {'ticket_id': ticket_id}
        if before:
            cursor = await db.support_messages.find_one({'ticket_id': ticket_id, 'id': before})
            if not cursor:
                raise HTTPException(400, 'Invalid message cursor')
            query['$or'] = [{'created_at': {'$lt': cursor['created_at']}}, {'created_at': cursor['created_at'], 'id': {'$lt': cursor['id']}}]
        messages = await db.support_messages.find(query, {'_id': 0}).sort([('created_at', -1), ('id', -1)]).to_list(51)
        return {'ticket': ticket, 'messages': list(reversed(messages[:50])), 'has_more': len(messages) > 50,
            'can_reply': ticket['status'] == 'open' and (user.get('role') != 'admin' or support_admin(user, 'edit'))}

    @router.post('/support/tickets/{ticket_id}/messages')
    async def send_message(ticket_id: str, data: TicketMessage, user: dict = Depends(current_user)):
        db = get_db()
        ticket = await ticket_for(db, ticket_id, user, edit=True)
        if ticket['status'] != 'open':
            raise HTTPException(409, 'This ticket is closed. Please raise a new ticket if you need more help.')
        stamp = now()
        message = {'id': f"{ticket_id}:{user['id']}:{data.request_id}", 'ticket_id': ticket_id,
            'sender_id': user['id'], 'sender_name': user.get('full_name') or user.get('nickname') or 'Support team',
            'sender_role': user['role'], 'message': data.message, 'created_at': stamp}
        try:
            result = await db.support_messages.update_one({'id': message['id']}, {'$setOnInsert': message}, upsert=True)
            created = bool(result.upserted_id)
        except DuplicateKeyError:
            created = False
        if created:
            await db.support_tickets.update_one({'id': ticket_id}, {'$set': {'updated_at': stamp, 'last_message_at': stamp, 'last_sender_id': user['id']}})
            if user.get('role') == 'admin':
                try:
                    await notify_user(ticket['requester_id'], 'Support replied', f"New reply to: {ticket['subject']}",
                        link=f'/support?ticket={ticket_id}', category='messages')
                except Exception:
                    log.exception('Could not notify ticket requester')
            else:
                await alert_admins(ticket, 'Support ticket updated')
        return await db.support_messages.find_one({'id': message['id']}, {'_id': 0})

    @router.post('/support/tickets/{ticket_id}/read')
    async def read_ticket(ticket_id: str, message_id: str = Query(...), user: dict = Depends(current_user)):
        db = get_db()
        await ticket_for(db, ticket_id, user)
        message = await db.support_messages.find_one({'ticket_id': ticket_id, 'id': message_id})
        if not message:
            raise HTTPException(404, 'Message not found')
        await db.support_reads.update_one({'user_id': user['id'], 'ticket_id': ticket_id},
            {'$max': {'read_at': message['created_at']}}, upsert=True)
        return {'success': True}

    @router.patch('/support/tickets/{ticket_id}')
    async def set_status(ticket_id: str, data: TicketStatus, user: dict = Depends(current_user)):
        db = get_db()
        ticket = await ticket_for(db, ticket_id, user, edit=True)
        if not support_admin(user, 'edit'):
            raise HTTPException(403, 'Only support staff can change ticket status')
        if ticket['status'] == data.status:
            return {'success': True}
        changes = {'status': data.status, 'updated_at': now(), 'closed_at': now(), 'closed_by': user['id']}
        if data.status == 'closed':
            changes['open_key'] = f"closed:{ticket_id}"
        result = await db.support_tickets.update_one({'id': ticket_id, 'status': {'$ne': data.status}}, {'$set': changes})
        if not result.modified_count:
            return {'success': True}
        try:
            await notify_user(ticket['requester_id'], f"Support ticket {data.status}", ticket['subject'], link=f'/support?ticket={ticket_id}', category='messages')
        except Exception:
            log.exception('Could not notify ticket requester')
        return {'success': True}

    return router
