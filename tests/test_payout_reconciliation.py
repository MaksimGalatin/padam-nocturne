from padam.platform_wizard import PLATFORM_CATALOG
from padam.payout_reconciliation import allocate_partial_refund_minor, reconcile_payout
import pytest


@pytest.mark.parametrize("platform", [p["platform_id"] for p in PLATFORM_CATALOG])
def test_reconcile_payout_without_money_movement(platform):
    ids = {"platform": platform, "seller_id": "merchant", "payout_id": "transfer", "currency": "EUR"}
    lines = [{"entry_id": str(i), "kind": kind, "amount_minor": amount, "order_id": "order", "currency": "EUR"}
             for i, (kind, amount) in enumerate([("sale", 1200), ("refund", 200), ("fee", 75)])]
    statement = dict(ids, entries=lines)
    bank = dict(ids, status="credited", amount_minor=925, transaction_id="txn")
    assert reconcile_payout(platform, statement, bank)["matched"]
    for key, value in (("seller_id", "other"), ("amount_minor", 1200), ("status", "pending"), ("currency", "USD")):
        assert not reconcile_payout(platform, statement, dict(bank, **{key: value}))["matched"]
    assert not reconcile_payout(platform, dict(ids, entries=lines + [lines[0]]), bank)["matched"]


def test_partial_refund_item_allocation_conserves_every_cent():
    items = [
        {"item_id": "it-a", "amount_minor": 333},
        {"item_id": "it-b", "amount_minor": 333},
        {"item_id": "it-c", "amount_minor": 334},
    ]
    alloc = allocate_partial_refund_minor(100, items)
    by_id = {row["item_id"]: row["allocated_minor"] for row in alloc}
    assert sum(by_id.values()) == 100
    assert by_id == {"it-a": 33, "it-b": 33, "it-c": 34}

    ids = {"platform": "lemonsqueezy", "seller_id": "seller-1", "payout_id": "pay-1", "currency": "USD"}
    statement = dict(
        ids,
        entries=[
            {
                "entry_id": "e1",
                "kind": "sale",
                "order_id": "ord-100",
                "currency": "USD",
                "amount_minor": 1000,
                "items": items,
            },
            {"entry_id": "e2", "kind": "refund", "order_id": "ord-100", "order_item_id": "it-a", "currency": "USD", "amount_minor": 100},
            {"entry_id": "e3", "kind": "refund", "order_id": "ord-100", "currency": "USD", "amount_minor": 100},
            {"entry_id": "e4", "kind": "fee", "currency": "USD", "amount_minor": 50},
        ],
    )
    deposit = dict(ids, status="credited", transaction_id="tx-100", amount_minor=750)
    res = reconcile_payout("lemonsqueezy", statement, deposit)
    assert res["matched"] is True, res
    ord_rec = res["order_reconciliation"]["ord-100"]
    assert ord_rec["net_minor"] == 800
    rec_items = {row["item_id"]: row for row in ord_rec["items"]}
    assert sum(r["refund_minor"] for r in rec_items.values()) == 200
    assert rec_items["it-a"]["net_minor"] < rec_items["it-b"]["net_minor"]


def test_reconcile_payout_rejects_over_refund_and_bad_items():
    ids = {"platform": "gumroad", "seller_id": "s1", "payout_id": "p1", "currency": "USD"}
    over_stmt = dict(
        ids,
        entries=[
            {"entry_id": "1", "kind": "sale", "order_id": "o1", "currency": "USD", "amount_minor": 500},
            {"entry_id": "2", "kind": "refund", "order_id": "o1", "currency": "USD", "amount_minor": 600},
            {"entry_id": "3", "kind": "sale", "order_id": "o2", "currency": "USD", "amount_minor": 1000,
             "items": [{"item_id": "x1", "amount_minor": 400}, {"item_id": "x2", "amount_minor": 500}]},
        ],
    )
    res = reconcile_payout("gumroad", over_stmt, dict(ids, status="credited", transaction_id="tx1", amount_minor=900))
    assert not res["matched"]
    assert "refund_exceeds_sale" in res["issues"]
    assert "order_items_sum_mismatch" in res["issues"]

