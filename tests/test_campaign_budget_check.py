import pytest
from fastapi import HTTPException
from mongomock_motor import AsyncMongoMockClient

import server


@pytest.mark.asyncio
async def test_campaign_budget_check_does_not_hold_money(monkeypatch):
    database = AsyncMongoMockClient()["campaign_budget_check"]
    monkeypatch.setattr(server, "db", database)
    brand = {"id": "brand", "role": "business"}
    await database.users.insert_one({**brand, "balance": 4000})
    campaign = {"id": "campaign", "budget": 600, "creators_wanted": 5}

    await server.check_campaign_budget(brand, campaign)
    assert (await database.users.find_one({"id": "brand"}))["balance"] == 4000
    assert await database.escrow.count_documents({}) == 0

    campaign["creators_wanted"] = 7
    with pytest.raises(HTTPException) as error:
        await server.check_campaign_budget(brand, campaign)
    assert error.value.status_code == 400
    assert (await database.users.find_one({"id": "brand"}))["balance"] == 4000
