from unittest.mock import AsyncMock
import pytest
from mongomock_motor import AsyncMongoMockClient
from fastapi import HTTPException
import server
from brand_display import enrich_brand_progress


@pytest.fixture
async def database(monkeypatch):
    db = AsyncMongoMockClient()['campaign_loading']
    monkeypatch.setattr(server, 'db', db)
    await db.campaigns.insert_many([
        {'id': 'target', 'business_id': 'owner', 'selected_creators': ['a', 'b']},
        {'id': 'unrelated', 'business_id': 'owner', 'selected_creator': 'c'},
        {'id': 'other-brand', 'business_id': 'stranger', 'selected_creator': 'd'},
        {'id': 'archived', 'business_id': 'owner', 'selected_creator': 'e', 'archived_by_brand': True},
    ])
    return db


@pytest.mark.asyncio
async def test_campaign_detail_builds_only_its_own_deals_for_brand_workspace(database, monkeypatch):
    build = AsyncMock(return_value=[])
    monkeypatch.setattr(server, 'build_deal_rows', build)
    member = {'id': 'member', 'team_of': 'owner', 'role': 'business'}
    await server.get_business_deals(member, campaign_id='target')
    groups = build.call_args.args[0]
    campaign = await database.campaigns.find_one({'id': 'target'})
    assert groups == [[server.person_deal_id(campaign, 'a'), server.person_deal_id(campaign, 'b')]]
    await server.get_business_deals(member, campaign_id='other-brand')
    assert build.call_args.args[0] == []


@pytest.mark.asyncio
async def test_unfiltered_deal_list_is_compatible_and_creator_cannot_access(database, monkeypatch):
    build = AsyncMock(return_value=[])
    monkeypatch.setattr(server, 'build_deal_rows', build)
    await server.get_business_deals({'id': 'owner', 'role': 'business'})
    assert len(build.call_args.args[0]) == 2
    assert sum(map(len, build.call_args.args[0])) == 3
    with pytest.raises(HTTPException) as error:
        await server.get_business_deals({'id': 'a', 'role': 'creator'}, campaign_id='target')
    assert error.value.status_code == 403


@pytest.mark.asyncio
async def test_drafts_and_campaigns_without_hires_skip_progress_database_reads():
    # No collection methods exist: these states already have all progress facts.
    rows = [{'id': 'draft', 'status': 'draft'}, {'id': 'open', 'status': 'active', 'bids': [{'id': 'bid'}]},
            {'id': 'done', 'status': 'completed', 'selected_creator': 'a'}]
    await enrich_brand_progress(object(), rows)
    assert [row['progress_stage'] for row in rows] == [0, 1, 5]
