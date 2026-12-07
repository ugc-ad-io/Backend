import pytest
from mongomock_motor import AsyncMongoMockClient

import server


@pytest.fixture
def database(monkeypatch):
    db = AsyncMongoMockClient()["campaign_niche_emails"]
    monkeypatch.setattr(server, "db", db)
    monkeypatch.setattr(server, "_in_quiet_hours", lambda: False)
    return db


@pytest.mark.asyncio
async def test_only_matching_approved_creators_are_queued_once_and_emailed(database, monkeypatch):
    campaign = {"id": "c1", "title": "Summer beauty", "status": "active", "product_category": "Beauty"}
    await database.campaigns.insert_one(dict(campaign))
    await database.users.insert_many([
        {"id": "match", "role": "creator", "email": "match@example.com", "approval_status": "approved", "profile_completed": True, "profile": {"content_categories": ["fashion", "BEAUTY"]}},
        {"id": "other", "role": "creator", "email": "other@example.com", "approval_status": "approved", "profile_completed": True, "profile": {"content_categories": ["travel"]}},
        {"id": "pending", "role": "creator", "email": "pending@example.com", "approval_status": "pending", "profile_completed": True, "profile": {"content_categories": ["beauty"]}},
    ])
    sent = []
    async def send(to, subject, body, text):
        sent.append((to, subject, text))
        return {"id": "mail"}
    monkeypatch.setattr(server, "send_email", send)
    assert await server.queue_campaign_niche_emails(campaign) == 1
    assert await server.queue_campaign_niche_emails(campaign) == 0
    assert await server.process_campaign_niche_emails() == 1
    assert sent == [("match@example.com", "New campaign in your category", "A new campaign, 'Summer beauty', matches your creator category. Open UGCad to view the brief.")]
    assert await server.process_campaign_niche_emails() == 0


@pytest.mark.asyncio
async def test_private_and_not_live_campaigns_are_not_queued(database):
    assert await server.queue_campaign_niche_emails({"id": "c1", "status": "active", "visibility": "private"}) == 0
    assert await server.queue_campaign_niche_emails({"id": "c2", "status": "pending_approval"}) == 0


@pytest.mark.asyncio
async def test_quiet_hours_defer_and_failed_delivery_retries(database, monkeypatch):
    campaign = {"id": "c1", "title": "Travel", "status": "active", "creator_niche_tags": ["travel"]}
    await database.campaigns.insert_one(dict(campaign))
    await database.users.insert_one({"id": "u1", "role": "creator", "email": "u@example.com", "approval_status": "approved", "profile_completed": True, "profile": {"primary_category": "travel"}})
    await server.queue_campaign_niche_emails(campaign)
    monkeypatch.setattr(server, "_in_quiet_hours", lambda: True)
    assert await server.process_campaign_niche_emails() == 0
    monkeypatch.setattr(server, "_in_quiet_hours", lambda: False)
    async def fail(*args):
        return {"skipped": True}
    monkeypatch.setattr(server, "send_email", fail)
    assert await server.process_campaign_niche_emails() == 0
    job = await database.campaign_niche_emails.find_one({})
    assert job["status"] == "pending" and job["attempts"] == 1


@pytest.mark.asyncio
async def test_creator_can_disable_matching_brief_emails(database, monkeypatch):
    campaign = {"id": "c1", "status": "active", "category": "fashion"}
    await database.campaigns.insert_one(dict(campaign))
    await database.users.insert_one({"id": "u1", "role": "creator", "email": "u@example.com", "approval_status": "approved", "profile_completed": True, "profile": {"category": "fashion"}, "notification_prefs": {"brief_matches": False}})
    await server.queue_campaign_niche_emails(campaign)
    assert await server.process_campaign_niche_emails() == 0
    assert (await database.campaign_niche_emails.find_one({}))["status"] == "skipped"


@pytest.mark.asyncio
@pytest.mark.parametrize("scripted", [False, True])
async def test_both_campaign_go_live_paths_queue_matches(database, monkeypatch, scripted):
    campaign = {"id": "c1", "business_id": "brand", "title": "Beauty", "category": "beauty",
                "status": "awaiting_brand_confirmation" if scripted else "pending_approval"}
    await database.campaigns.insert_one(dict(campaign))
    await database.users.insert_one({"id": "creator", "role": "creator", "email": "c@example.com", "approval_status": "approved", "profile_completed": True, "profile": {"category": "beauty"}})
    async def noop(*args, **kwargs):
        return None
    monkeypatch.setattr(server, "auto_assign_campaign_manager", noop)
    monkeypatch.setattr(server, "notify_event", noop)
    monkeypatch.setattr(server, "notify_admins", noop)
    if scripted:
        await server.brand_script_confirmation("c1", server.ScriptConfirmationIn(action="confirm"), {"id": "brand", "role": "business"})
    else:
        await server.approve_campaign(server.ApprovalAction(item_id="c1", action="approve"), {"id": "admin", "role": "admin"})
    assert await database.campaign_niche_emails.count_documents({"campaign_id": "c1", "creator_id": "creator"}) == 1
