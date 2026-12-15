"""Counter rounds belong to a brief and are shared by both participants."""
import asyncio

import pytest

pytest.importorskip("mongomock_motor")
from mongomock_motor import AsyncMongoMockClient
from fastapi import HTTPException

import server
from tests.test_private_counter import env as private_counter_env


@pytest.fixture
def counter_env(monkeypatch):
    database = AsyncMongoMockClient()["counter_round_limit"]
    monkeypatch.setattr(server, "db", database)

    async def no_price_floor(*args):
        pass

    monkeypatch.setattr(server, "enforce_offer_price_floor", no_price_floor)
    loop = asyncio.new_event_loop()

    async def send(brief, sender="creator", recipient="brand"):
        data = server.ChatActionCardCreate(
            recipient_id=recipient, type="counter_offer", deal_id=brief,
            fields={"modified_price": 2500, "revisions": 1,
                    "timeline": "2027-02-10", "usage_rights": "Organic social",
                    "diff_vs_original": "Updated price for the requested work"},
        )
        fields = await server.validate_action_card_payload(data, {"id": sender})
        await database.chat_action_cards.insert_one({
            "thread_key": server.thread_key_for(sender, recipient),
            "type": "counter_offer", "deal_id": brief, "fields": fields,
        })
        return fields["round"]

    yield lambda *args: loop.run_until_complete(send(*args)), loop.run_until_complete, database
    loop.close()


def test_three_counters_per_brief_shared_by_both_sides(counter_env):
    send, _, _ = counter_env
    assert send("brief-a") == 1
    assert send("brief-a", "brand", "creator") == 2
    assert send("brief-a") == 3
    with pytest.raises(HTTPException) as error:
        send("brief-a", "brand", "creator")
    assert error.value.status_code == 400
    assert "3 rounds per brief" in error.value.detail


def test_another_brief_gets_its_own_three_rounds(counter_env):
    send, _, _ = counter_env
    assert [send("brief-a") for _ in range(3)] == [1, 2, 3]
    assert [send("brief-b") for _ in range(3)] == [1, 2, 3]
    with pytest.raises(HTTPException):
        send("brief-b")


def test_historical_unlinked_counters_do_not_block_new_briefs(counter_env):
    send, run, database = counter_env
    run(database.chat_action_cards.insert_many([
        {"thread_key": server.thread_key_for("creator", "brand"),
         "type": "counter_offer", "fields": {"round": n}}
        for n in range(1, 5)
    ]))
    assert send("new-brief") == 1


def test_same_brief_with_other_creator_has_separate_rounds(counter_env):
    send, _, _ = counter_env
    for _ in range(3):
        send("brief-a")
    assert send("brief-a", "another-creator", "brand") == 1


def test_unlinked_counter_does_not_consume_linked_brief_rounds(counter_env):
    send, _, _ = counter_env
    for _ in range(3):
        send("brief-a")
    assert send(None) == 1


def test_api_allows_three_per_brief_then_rejects_fourth(private_counter_env):
    env = private_counter_env
    creator_token = server.create_token(env.creator, "pc-creator-1@example.com", "creator")

    def send(brief, brand_sends=False):
        return env.call("POST", "/chat/action-cards",
                        env.brand_t if brand_sends else creator_token, json={
            "recipient_id": env.creator if brand_sends else env.brand,
            "type": "counter_offer", "deal_id": brief,
            "fields": {"modified_price": 2500, "revisions": 1,
                       "timeline": "2027-02-10", "usage_rights": "Organic social",
                       "diff_vs_original": "Updated price for the requested work"},
        })

    for brief in ("brief-a", "brief-b"):
        for round_number in range(1, 4):
            response = send(brief, brand_sends=(round_number == 2))
            assert response.status_code == 200, response.text
            assert response.json()["action_card"]["fields"]["round"] == round_number
        response = send(brief, brand_sends=True)
        assert response.status_code == 400
        assert "3 rounds per brief" in response.json()["detail"]
        assert env.run(env.db.chat_action_cards.count_documents({
            "type": "counter_offer", "deal_id": brief,
        })) == 3
