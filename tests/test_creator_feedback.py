import io
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException, UploadFile
from starlette.datastructures import Headers
from mongomock_motor import AsyncMongoMockClient
from pydantic import ValidationError
import server


@pytest.fixture
def database(monkeypatch):
    db = AsyncMongoMockClient()['creator_feedback']
    monkeypatch.setattr(server, 'db', db)
    return db


@pytest.mark.parametrize('days', [0, 15, 1.5, '1e1', 300000000000000000000])
def test_bid_delivery_limits(days):
    with pytest.raises(ValidationError):
        server.BidCreate(campaign_id='brief', amount=1000, proposal='My application', estimated_delivery_days=days)


@pytest.mark.parametrize('proposal', [' ', 'x' * 1001])
def test_bid_proposal_limits(proposal):
    with pytest.raises(ValidationError):
        server.BidCreate(campaign_id='brief', amount=1000, proposal=proposal, estimated_delivery_days=3)


def test_net_preview_deducts_platform_fee_once():
    assert server.normalize_escrow({'amount': 1000}, None)['net_payable'] == 800
    assert server.normalize_escrow({'amount': 1000, 'deductions': [{'label': 'Commission', 'amount': 200}]}, None)['net_payable'] == 800
    assert server.normalize_escrow({'amount': 1000, 'net_payable': 0}, None)['net_payable'] == 0


@pytest.mark.asyncio
async def test_second_hired_creator_sees_only_own_escrow(database):
    await database.campaigns.insert_one({'id': 'brief', 'selected_creator': 'first', 'selected_creators': ['first', 'second']})
    await database.escrow.insert_many([
        {'id': 'one', 'campaign_id': 'brief', 'creator_id': 'first', 'amount': 2000, 'status': 'held'},
        {'id': 'two', 'campaign_id': 'brief', 'creator_id': 'second', 'amount': 1000, 'status': 'held'},
        {'id': 'pool', 'campaign_id': 'brief', 'amount': 8000, 'status': 'reserved'},
    ])
    assert (await server.payout_overview({'id': 'second'}))['pending_release'] == 800
    assert (await server.payout_overview({'id': 'first'}))['pending_release'] == 1600


@pytest.mark.asyncio
async def test_deadline_starts_at_hire_for_old_brief(database):
    hired_at = datetime.now(timezone.utc)
    await database.escrow.insert_one({'campaign_id': 'brief', 'creator_id': 'creator', 'created_at': hired_at.isoformat()})
    result = await server.scope_campaign_to_creator({
        'id': 'brief', 'selected_creator': 'creator', 'status': 'in_progress',
        'final_delivery_by': '2020-01-01',
        'bids': [{'creator_id': 'creator', 'estimated_delivery_days': 3}],
    }, 'creator')
    assert server.parse_iso(result['creator_deadline']) == hired_at + timedelta(days=3)


@pytest.mark.asyncio
async def test_agreed_extension_overrides_initial_bid_and_other_creators_date(database):
    result = await server.with_creator_deadline({
        'id': 'brief', 'selected_creators': ['first', 'second'],
        'creator_delivery_deadlines': {'first': '2026-12-20', 'second': '2026-12-24'},
        'bids': [{'creator_id': 'second', 'estimated_delivery_days': 3}],
    }, 'second')
    assert result['creator_deadline'] == '2026-12-24'


@pytest.mark.asyncio
async def test_late_hire_of_legacy_five_day_brief_gets_five_days_from_acceptance(database):
    hired_at = datetime.now(timezone.utc)
    await database.escrow.insert_one({'campaign_id': 'brief', 'creator_id': 'creator', 'created_at': hired_at.isoformat()})
    result = await server.scope_campaign_to_creator({
        'id': 'brief', 'selected_creator': 'creator', 'status': 'in_progress',
        'created_at': '2026-11-01T10:00:00+00:00', 'final_delivery_by': '2026-11-06',
        'bids': [{'creator_id': 'creator'}],
    }, 'creator')
    assert server.parse_iso(result['creator_deadline']) == hired_at + timedelta(days=5)


@pytest.mark.asyncio
async def test_each_creator_starts_their_own_delivery_period_at_their_hire(database):
    now = datetime.now(timezone.utc)
    await database.escrow.insert_many([
        {'campaign_id': 'brief', 'creator_id': creator, 'created_at': started.isoformat()}
        for creator, started in [('first', now - timedelta(days=5)), ('second', now)]
    ])
    campaign = {'id': 'brief', 'selected_creators': ['first', 'second'],
                'work_started_at': (now - timedelta(days=5)).isoformat(),
                'bids': [{'creator_id': creator, 'estimated_delivery_days': 5} for creator in ['first', 'second']]}
    first = await server.with_creator_deadline(campaign, 'first')
    second = await server.with_creator_deadline(campaign, 'second')
    assert server.parse_iso(first['creator_deadline']) == now
    assert server.parse_iso(second['creator_deadline']) == now + timedelta(days=5)


@pytest.mark.asyncio
async def test_legacy_unbounded_delivery_does_not_crash_dashboard(database):
    result = await server.with_creator_deadline({
        'id': 'brief', 'selected_creator': 'creator', 'work_started_at': server.now_iso(),
        'bids': [{'creator_id': 'creator', 'estimated_delivery_days': 300000000000000000000}],
    }, 'creator')
    assert 'creator_deadline' not in result


@pytest.mark.asyncio
async def test_brands_do_not_receive_creator_system_notifications(database):
    await database.in_app_notifications.insert_many([
        {'user_id': 'brand', 'title': title, 'read': False, 'created_by': 'system'}
        for title in ['KYC verified', "🎉 You've been selected for a campaign!", 'Confirm your delivery address', 'Payment received']
    ] + [{'user_id': 'creator', 'title': 'Payment received', 'read': False},
         {'user_id': 'brand', 'title': 'KYC policy update', 'created_by': 'admin', 'read': False}])
    query = server.notification_query({'id': 'brand', 'role': 'business'}, True)
    assert await database.in_app_notifications.count_documents(query) == 2
    assert (await server.get_unread_count({'id': 'brand', 'role': 'business'}))['count'] == 2


def test_kyc_email_repairs_legacy_route_and_api_hostname(monkeypatch):
    monkeypatch.setenv('FRONTEND_URL', 'https://app.ugcad.io/')
    html = server._notification_email_html('KYC verified', 'Approved', '/creator/kyc', 'Creator')
    assert 'href="https://www.ugcad.io/kyc"' in html


@pytest.mark.asyncio
@pytest.mark.parametrize('mime,content', [('image/png', b'not an image'), ('application/pdf', b'not a pdf'), ('text/plain', b'hello')])
async def test_kyc_upload_rejects_disguised_files(mime, content):
    upload = UploadFile(io.BytesIO(content), filename='identity.png', headers=Headers({'content-type': mime}))
    with pytest.raises(HTTPException) as error:
        await server.upload_kyc_document(upload, {'id': 'creator', 'role': 'creator'})
    assert error.value.status_code == 400


@pytest.mark.asyncio
async def test_readable_kyc_upload_records_ownership_without_chat_ocr(database, monkeypatch):
    from PIL import Image
    image_bytes = io.BytesIO()
    Image.new('RGB', (10, 10), 'white').save(image_bytes, format='PNG')
    image_bytes.seek(0)
    monkeypatch.setattr(server, 'persist_file', lambda *args, **kwargs: '/uploads/identity.png')
    monkeypatch.setattr(server, 'scan_image_for_contact_info', lambda *args: pytest.fail('KYC must not use chat contact filtering'))
    result = await server.upload_kyc_document(
        UploadFile(image_bytes, filename='pan.png', headers=Headers({'content-type': 'image/png'})),
        {'id': 'creator', 'role': 'creator'},
    )
    upload = await database.uploaded_files.find_one({'file_url': result['file_url']})
    assert upload['uploaded_by'] == 'creator' and upload['purpose'] == 'kyc'


@pytest.mark.asyncio
async def test_kyc_does_not_accept_another_users_document(database):
    await database.uploaded_files.insert_one({'file_url': '/uploads/pan.png', 'uploaded_by': 'other', 'kind': 'image', 'size': 100})
    with pytest.raises(HTTPException, match='from this account'):
        await server.submit_kyc({
            'full_legal_name': 'Test Creator', 'pan_number': 'ABCPD1234F', 'date_of_birth': '1998-01-01',
            'gender': 'other', 'address': {'line': '123 Street', 'city': 'Indore', 'state': 'MP', 'pincode': '452001'},
            'upi_id': 'creator@bank', 'pan_doc_url': '/uploads/pan.png',
        }, {'id': 'creator', 'role': 'creator'})
