import pytest
from mongomock_motor import AsyncMongoMockClient
from brand_display import enrich_brand_progress


@pytest.mark.asyncio
async def test_shipments_keep_separate_hire_dates_including_completed_campaigns():
    db = AsyncMongoMockClient()['shipment_dates']
    await db.escrow.insert_many([
        {'campaign_id': 'multi', 'creator_id': 'a', 'created_at': '2026-12-10T08:00:00Z', 'status': 'held'},
        {'campaign_id': 'multi', 'creator_id': 'b', 'created_at': '2026-12-13T08:00:00Z', 'status': 'held'},
        {'campaign_id': 'multi', 'created_at': '2026-12-01T08:00:00Z', 'status': 'reserved'},
        {'campaign_id': 'done', 'creator_id': 'c', 'created_at': '2026-11-10T08:00:00Z', 'status': 'released'},
    ])
    rows = [
        {'id': 'multi', 'status': 'active', 'selected_creators': ['a', 'b'], 'creators_wanted': 2},
        {'id': 'done', 'status': 'completed', 'selected_creator': 'c'},
    ]
    await enrich_brand_progress(db, rows)
    assert rows[0]['creator_started_at'] == {'a': '2026-12-10T08:00:00Z', 'b': '2026-12-13T08:00:00Z'}
    assert rows[1]['creator_started_at'] == {'c': '2026-11-10T08:00:00Z'}
    assert rows[1]['progress_stage'] == 5


@pytest.mark.asyncio
async def test_legacy_single_creator_date_ignores_reservation_and_other_campaigns():
    db = AsyncMongoMockClient()['legacy_dates']
    await db.escrow.insert_many([
        {'campaign_id': 'single', 'created_at': '2026-12-01T08:00:00Z', 'status': 'reserved'},
        {'campaign_id': 'single', 'created_at': '2026-12-12T08:00:00Z', 'status': 'held'},
        {'campaign_id': 'other', 'creator_id': 'a', 'created_at': '2026-10-01T08:00:00Z', 'status': 'held'},
    ])
    row = {'id': 'single', 'status': 'in_progress', 'selected_creator': 'a'}
    await enrich_brand_progress(db, [row])
    assert row['creator_started_at'] == {'a': '2026-12-12T08:00:00Z'}
