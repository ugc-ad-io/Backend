"""18% GST on wallet top-ups, and the ids the admin user drawer filters deals by."""
from unittest.mock import AsyncMock, MagicMock

import pytest
from mongomock_motor import AsyncMongoMockClient

import server


@pytest.fixture(autouse=True)
def db(monkeypatch):
    monkeypatch.setattr(server, 'db', AsyncMongoMockClient()['wallet_gst'])


BRAND = {"id": "b1", "email": "b1@example.com", "nickname": "B", "role": "business",
         "approval_status": "approved", "balance": 0}


@pytest.mark.asyncio
async def test_gst_is_charged_on_top_and_wallet_gets_the_base_amount(monkeypatch):
    client = MagicMock()
    client.order.create.return_value = {"id": "order_1"}
    monkeypatch.setattr(server.razorpay, 'Client', lambda auth: client)
    monkeypatch.setattr(server, 'get_active_gateway', AsyncMock(return_value={
        "gateway_name": "razorpay", "key_id": "k", "key_secret": "s"}))
    monkeypatch.setattr(server, 'send_email', AsyncMock())
    monkeypatch.setattr(server, 'notify_user', AsyncMock())
    await server.db.users.insert_one(dict(BRAND))

    res = await server.recharge_business_wallet(
        server.BusinessWalletRechargeCreate(amount=2501, gateway='razorpay'), current_user=BRAND)

    assert (res["base_amount"], res["gst_amount"], res["amount"]) == (2501, 450.18, 2951.18)
    assert client.order.create.call_args.kwargs["data"]["amount"] == 295118

    txn = await server.db.payment_transactions.find_one({"gateway_order_id": "order_1"}, {"_id": 0})
    result = await server.credit_wallet_for_successful_transaction(txn, "pay_1")
    assert result["wallet_balance"] == 2501 + server.wallet_bonus_amount(2501)

    receipt = await server.db.deal_receipts.find_one({"transaction_id": txn["id"]})
    assert (receipt["recharge_amount"], receipt["gst_amount"], receipt["amount_paid"]) == (2501, 450.18, 2951.18)
    assert "GST (18%)" in server.send_email.await_args.args[2]


@pytest.mark.asyncio
async def test_admin_deal_rows_carry_creator_and_brand_ids():
    await server.db.campaigns.insert_one({"id": "c1", "title": "T", "business_id": "b1", "selected_creator": "cr1"})
    await server.db.escrow.insert_one({"campaign_id": "c1", "amount": 1000, "creator_payout": 800})

    [row] = await server.admin_list_deals(current_user={"id": "a", "role": "admin"})

    assert (row["creator_id"], row["business_id"]) == ("cr1", "b1")
    assert (row["escrow"], row["creator_amount"]) == (1000, 800)
