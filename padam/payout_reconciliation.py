# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Сверка состава выплаты с независимой записью о зачислении и распределение частичных возвратов по позициям. Суммы в минимальных единицах валюты."""
from __future__ import annotations

from .platform_wizard import get_platform_spec
from .i18n import t as _msg


def allocate_partial_refund_minor(
    refund_minor: int,
    items: list[dict],
    already_refunded_by_item: dict[str, int] | None = None,
) -> list[dict]:
    """Распределяет частичный возврат по позициям пропорционально остаткам методом наибольших остатков без потери центов."""
    if type(refund_minor) is not int or refund_minor < 0:
        raise ValueError(_msg("Сумма возврата должна быть неотрицательным целым числом минимальных единиц.", "The refund must be a non-negative whole number of minor units."))
    if not items:
        return []
    prior = already_refunded_by_item or {}
    eligible: list[dict] = []
    total_remaining = 0
    for idx, it in enumerate(items):
        iid = str(it.get("item_id") or "")
        sale_m = int(it["amount_minor"])
        prev_m = int(prior.get(iid, 0))
        rem = max(0, sale_m - prev_m)
        eligible.append({"idx": idx, "item_id": iid, "sale_minor": sale_m, "remaining": rem, "allocated": 0, "rem_num": 0})
        total_remaining += rem

    if refund_minor > total_remaining:
        raise ValueError(_msg("Сумма возврата превышает оставшуюся стоимость позиций заказа.", "The refund exceeds the remaining value of the order items."))
    if refund_minor == 0 or total_remaining == 0:
        return [{"item_id": e["item_id"], "allocated_minor": 0} for e in eligible]

    assigned = 0
    for e in eligible:
        if e["remaining"] <= 0:
            continue
        numer = refund_minor * e["remaining"]
        base = min(e["remaining"], numer // total_remaining)
        e["allocated"] = base
        e["rem_num"] = numer % total_remaining if base < e["remaining"] else -1
        assigned += base

    leftover = refund_minor - assigned
    if leftover > 0:
        ranked = sorted(
            [e for e in eligible if e["allocated"] < e["remaining"]],
            key=lambda e: (-e["rem_num"], -e["remaining"], e["idx"]),
        )
        for e in ranked[:leftover]:
            e["allocated"] += 1

    return [{"item_id": e["item_id"], "allocated_minor": e["allocated"]} for e in eligible]


def reconcile_payout(platform_id: str, statement: dict, deposit: dict) -> dict:
    """Сверяет реестр выплаты с банковским/платёжным зачислением и раскладывает частичные возвраты по заказам и позициям."""
    platform = get_platform_spec(platform_id)["platform_id"]
    keys = ("seller_id", "payout_id", "currency")
    if not isinstance(statement, dict) or not isinstance(deposit, dict):
        raise ValueError(_msg("Нужны реестр выплаты и запись о зачислении.", "A payout register and a credit record are needed."))
    issues = []
    if any(row.get("platform") != platform for row in (statement, deposit)):
        issues.append("platform_mismatch")
    for key in keys:
        val = statement.get(key)
        if not isinstance(val, str) or not val.strip() or val != deposit.get(key):
            issues.append(key + "_mismatch")
    currency = statement.get("currency")
    if not isinstance(currency, str) or not currency.isascii() or not currency.isalpha() or currency != currency.upper():
        issues.append("invalid_currency")
    reference = deposit.get("transaction_id")
    if deposit.get("status") != "credited" or not isinstance(reference, str) or not reference.strip():
        issues.append("deposit_unconfirmed")
    entries = statement.get("entries")
    if not isinstance(entries, list) or not entries:
        raise ValueError(_msg("В реестре отсутствуют строки выплаты.", "The register has no payout lines."))

    amounts = {"sale": 0, "refund": 0, "fee": 0, "adjustment": 0}
    seen = set()
    orders: dict[str, dict] = {}

    def _order_bucket(oid: str) -> dict:
        if oid not in orders:
            orders[oid] = {
                "sale_minor": 0,
                "refund_minor": 0,
                "items": [],
                "item_index": {},
                "direct_refunds": {},
                "unallocated_refund_minor": 0,
            }
        return orders[oid]

    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError(_msg("Неверная строка реестра.", "Invalid register line."))
        kind = entry.get("kind")
        amount = entry.get("amount_minor")
        ident = entry.get("entry_id")
        if (not isinstance(ident, str) or not ident.strip() or not isinstance(kind, str) or kind not in amounts
                or type(amount) is not int or (amount < 0 and kind != "adjustment")):
            raise ValueError(_msg("Проверьте вид операции, идентификатор и сумму строки реестра.", "Check the operation type, the id and the amount of the register line."))
        if ident in seen:
            issues.append("duplicate_entry")
            continue
        seen.add(ident)
        if entry.get("currency") != statement.get("currency"):
            issues.append("line_currency_mismatch")
            continue
        oid_raw = entry.get("order_id")
        if kind in ("sale", "refund") and (not isinstance(oid_raw, str) or not oid_raw.strip()):
            issues.append("order_reference_missing")
        amounts[kind] += amount

        if isinstance(oid_raw, str) and oid_raw.strip() and kind in ("sale", "refund"):
            oid = oid_raw.strip()
            b = _order_bucket(oid)
            if kind == "sale":
                b["sale_minor"] += amount
                raw_items = entry.get("items")
                if raw_items is not None:
                    if not isinstance(raw_items, list) or not raw_items:
                        issues.append("order_items_invalid")
                    else:
                        items_sum = 0
                        for it in raw_items:
                            if not isinstance(it, dict):
                                issues.append("order_items_invalid")
                                break
                            iid = it.get("item_id")
                            iamt = it.get("amount_minor")
                            if not isinstance(iid, str) or not iid.strip() or type(iamt) is not int or iamt <= 0:
                                issues.append("order_items_invalid")
                                break
                            iid_clean = iid.strip()
                            if iid_clean in b["item_index"]:
                                issues.append("duplicate_order_item")
                                continue
                            b["item_index"][iid_clean] = len(b["items"])
                            b["items"].append({"item_id": iid_clean, "amount_minor": iamt})
                            items_sum += iamt
                        if items_sum != amount:
                            issues.append("order_items_sum_mismatch")
            else:
                b["refund_minor"] += amount
                target_item = entry.get("order_item_id") or entry.get("item_id")
                if isinstance(target_item, str) and target_item.strip():
                    t_clean = target_item.strip()
                    b["direct_refunds"][t_clean] = b["direct_refunds"].get(t_clean, 0) + amount
                else:
                    b["unallocated_refund_minor"] += amount

    order_reconciliation: dict[str, dict] = {}
    for oid, b in orders.items():
        if b["sale_minor"] > 0 and b["refund_minor"] > b["sale_minor"]:
            issues.append("refund_exceeds_sale")
        rec_entry: dict = {
            "sale_minor": b["sale_minor"],
            "refund_minor": b["refund_minor"],
            "net_minor": b["sale_minor"] - b["refund_minor"],
        }
        if b["items"]:
            for t_clean, ref_amt in b["direct_refunds"].items():
                if t_clean not in b["item_index"]:
                    issues.append("unknown_order_item")
                else:
                    it_sale = b["items"][b["item_index"][t_clean]]["amount_minor"]
                    if ref_amt > it_sale:
                        issues.append("refund_exceeds_sale")
            alloc_map = {it["item_id"]: b["direct_refunds"].get(it["item_id"], 0) for it in b["items"]}
            if b["unallocated_refund_minor"] > 0:
                try:
                    extra = allocate_partial_refund_minor(
                        b["unallocated_refund_minor"],
                        b["items"],
                        already_refunded_by_item=alloc_map,
                    )
                    for row in extra:
                        alloc_map[row["item_id"]] = alloc_map.get(row["item_id"], 0) + row["allocated_minor"]
                except ValueError:
                    issues.append("refund_exceeds_sale")
            rec_entry["items"] = [
                {
                    "item_id": it["item_id"],
                    "sale_minor": it["amount_minor"],
                    "refund_minor": alloc_map.get(it["item_id"], 0),
                    "net_minor": it["amount_minor"] - alloc_map.get(it["item_id"], 0),
                }
                for it in b["items"]
            ]
        order_reconciliation[oid] = rec_entry

    net = amounts["sale"] - amounts["refund"] - amounts["fee"] + amounts["adjustment"]
    if type(deposit.get("amount_minor")) is not int or deposit["amount_minor"] != net or net <= 0:
        issues.append("deposit_amount_mismatch")
    return {
        "matched": not issues,
        "platform": platform,
        "currency": statement.get("currency"),
        "net_minor": net,
        "components_minor": amounts,
        "order_reconciliation": order_reconciliation,
        "issues": sorted(set(issues)),
        "evidence": "supplied_records_only",
    }
