from unittest.mock import AsyncMock

import pytest
from mongomock_motor import AsyncMongoMockClient
from fastapi import HTTPException

import server
from admin_revenue import revenue_report


@pytest.fixture
def database(monkeypatch):
    db = AsyncMongoMockClient()['admin_requested_changes']
    monkeypatch.setattr(server, 'db', db)
    monkeypatch.setattr(server, 'notify_user', AsyncMock())
    monkeypatch.setattr(server, 'log_admin_action', AsyncMock())
    return db


def test_ledger_reconciles_all_sources_and_refunds():
    report = revenue_report('month', [{'id': 'commission', 'total_commission': 400}],
                            [{'id': 'fee', 'purpose': 'listing', 'amount': 100, 'status': 'success'},
                             {'id': 'refund', 'type': 'listing', 'amount': 20, 'direction': 'refund'},
                             {'id': 'failed', 'purpose': 'listing', 'amount': 500, 'status': 'failed'},
                             {'id': 'topup', 'type': 'topup', 'amount': 9999}],
                            [{'id': 'escrow', 'penalty_amount': 1000, 'penalty_brand_credit': 250}],
                            [{'id': 'brand', 'amount': 50}])
    assert report['commission'] == 400
    assert report['penalties'] == 800
    assert report['net'] == 1280
    assert len(report['ledger']) == 5
    assert sum(row['amount'] for row in report['ledger']) == report['net']


@pytest.mark.asyncio
async def test_revenue_uses_settlement_records_not_approval_invoices(database):
    await database.invoices.insert_one({'id': 'not-paid', 'created_at': server.now_iso(), 'gross_amount': 9000})
    await database.platform_revenue.insert_one({'id': 'paid', 'created_at': server.now_iso(), 'total_commission': 321})
    await database.wallet_ledger.insert_one({'id': 'listing', 'created_at': server.now_iso(), 'type': 'listing_fee', 'amount': 500, 'status': 'success'})
    result = await server.admin_financials_revenue('month', {'id': 'admin', 'role': 'admin'})
    assert result['net'] == 821
    assert len(result['ledger']) == 2


@pytest.mark.asyncio
async def test_kyc_approval_does_not_replace_profile_approval(database):
    await database.users.insert_one({'id': 'creator', 'role': 'creator', 'approved_at': '2026-12-11T10:00:00+00:00',
                                     'kyc': {'status': 'pending', 'rejection_reason': 'old reason'}})
    await server.admin_review_kyc('creator', {'action': 'approve'}, {'id': 'admin', 'role': 'admin'})
    saved = await database.users.find_one({'id': 'creator'})
    assert saved['approved_at'] == '2026-12-11T10:00:00+00:00'
    assert saved['kyc']['approved_at'] == saved['kyc']['verified_at']
    assert saved['kyc']['rejection_reason'] is None
    await server.admin_review_kyc('creator', {'action': 'reject', 'reason': 'Unreadable PAN'}, {'id': 'admin', 'role': 'admin'})
    saved = await database.users.find_one({'id': 'creator'})
    assert saved['kyc']['approved_at'] is None
    assert saved['kyc']['verified_at'] is None


@pytest.mark.asyncio
async def test_legacy_reviewer_name_and_brand_spend(database):
    await database.users.insert_one({'id': 'reviewer', 'full_name': 'Saumya', 'role': 'admin'})
    await database.escrow.insert_many([
        {'id': 'held', 'business_id': 'brand', 'status': 'held', 'brand_charged': 1200},
        {'id': 'released', 'business_id': 'brand', 'status': 'released', 'amount': 500, 'brand_commission_amount': 100},
        {'id': 'refunded', 'business_id': 'brand', 'status': 'refunded', 'brand_charged': 9000},
    ])
    await database.disputes.insert_one({'creator_id': 'creator', 'business_id': 'brand', 'status': 'open'})
    result = await server.enrich_admin_users([{'id': 'brand', 'role': 'business', 'review': {'decided_by': 'reviewer'}}])
    assert result[0]['review']['decided_by_name'] == 'Saumya'
    assert result[0]['all_time_spend'] == 1800
    assert result[0]['open_dispute_count'] == 1


@pytest.mark.asyncio
async def test_withdrawal_includes_creator_identity(database):
    await database.users.insert_one({'id': 'creator', 'role': 'creator', 'profile': {'fullName': 'Arushi Khare'}, 'email': 'creator@example.com'})
    await database.withdrawals.insert_one({'id': 'withdrawal', 'user_id': 'creator', 'status': 'pending'})
    rows = await server.get_all_withdrawals('pending', {'id': 'admin', 'role': 'admin'})
    assert rows[0]['creator_name'] == 'Arushi Khare'


@pytest.mark.asyncio
async def test_payment_requires_latest_approval_and_cannot_repeat(database, monkeypatch):
    escrow = {'id': 'escrow', 'creator_id': 'creator', 'status': 'held'}
    monkeypatch.setattr(server, '_admin_deal_escrow', AsyncMock(return_value=escrow))
    release = AsyncMock(return_value={'success': True})
    monkeypatch.setattr(server, 'admin_release_escrow', release)
    admin = {'id': 'admin', 'role': 'admin'}
    with pytest.raises(HTTPException, match='Content must be approved'):
        await server.admin_deal_release_payment('campaign', {}, None, admin)
    release.assert_not_called()
    await database.work_submissions.insert_one({'campaign_id': 'campaign', 'creator_id': 'creator', 'status': 'approved'})
    assert await server.admin_deal_release_payment('campaign', {}, None, admin) == {'success': True}
    escrow['status'] = 'released'
    with pytest.raises(HTTPException, match='already completed'):
        await server.admin_deal_release_payment('campaign', {}, None, admin)
    assert release.await_count == 1


@pytest.mark.asyncio
async def test_deal_rows_include_filter_dates(database):
    await database.campaigns.insert_one({'id': 'campaign', 'business_id': 'brand', 'selected_creator': 'creator',
        'status': 'in_progress', 'created_at': '2026-12-14T05:00:00+00:00'})
    rows = await server.admin_list_deals(None, {'id': 'admin', 'role': 'admin'})
    assert rows[0]['created_at'] == '2026-12-14T05:00:00+00:00'
    assert rows[0]['payment_completed'] is False
