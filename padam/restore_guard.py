# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Восстановление копии возвращает память, но не отменяет решений владельца.

25.12.2026: копия заменяла базу целиком. Вместе с памятью назад уходили реестр оплат (оплаченный счёт проходил второй раз),
стоп-кран (снимался), отозванные ключи приложений (снова работали), убранные устройства и адреса. Теперь учёт и решения
защиты берутся из нынешней базы:

* EVENTS — учёт: объединяются строки обеих баз, при совпадении действует нынешняя;
* RULES  — кому доверено и что запрещено: действует нынешняя версия целиком, если в нынешней базе уже есть память.
"""
from __future__ import annotations

import sqlite3
from typing import Any

EVENTS = (
    # оплаты и обязательства
    "payment_gate_ledger", "ark_owner_payout_hold", "ark_code_fee_invoice", "ark_monetization_ledger", "ark_phoenix_council_aid",
    "ark_store_webhook_event", "tamper_evident_ledger", "ark_mutual_aid_ledger", "ark_agent_ledger", "ark_referral_reward",
    "ark_passport_payment_order", "ark_store_refund_allocation", "ark_store_unmatched_refund", "ark_topup_proposal",
    "ark_earned_treasury", "ark_store_order_items", "ark_phoenix_monthly_earnings", "shield_sales_history",
    # заказы и письма клиентам: возврат к старому статусу отправил бы отклик или письмо второй раз
    "ark_freelance_order", "ark_order_message", "ark_outreach_leads", "ark_org_outreach_leads", "shield_webhook_outbox",
    # секрет кошелька не теряется ни из нынешней базы, ни из копии; номера паспортов не выдаются дважды
    "owner_wallet_secrets", "ark_agent_passport", "ark_passport_counter", "ark_terms_acceptance_history",
    # одобрения и выданные доступы: использованное остаётся использованным, отозванное — отозванным
    "shield_outbound_queue", "shield_approval_receipts", "shield_capabilities", "shield_capability_leases", "oauth_tokens",
    "shield_timelock_ops", "shield_dual_unlock_requests",
    # одноразовые номера
    "shield_replay_nonces", "shield_agent_nonces", "shield_a2a_nonces", "shield_webhook_nonces", "capability_nonces",
    "ark_mesh_replay_nonce", "sync_replay_guard", "ark_handover_replay",
    # кому не писать и кому уже писали
    "ark_outreach_stop_list", "ark_org_do_not_contact", "ark_outreach_log", "ark_org_outreach_lock", "ark_mail_bounce",
    # отклонённое владельцем и расход лимитов
    "memory_rejected_fp", "shield_agent_budget", "shield_dow_ledger", "shield_events", "shield_canaries", "shield_honeytokens",
    "shield_honeytoken_hits", "ark_token_usage_log", "ark_mesh_forget_quarantine", "ark_sovereign_epoch_spend",
)
RULES = (
    "shield_integrity_seals", "padam_setting", "shield_state", "shield_allowlist", "studio_agent_acl", "studio_pin_lock", "ark_role_assignments",
    "app_access_policy", "oauth_clients", "workspace_member", "ark_mesh_peer", "sync_peer", "sync_ratchet_state",
    "shield_agent_registry", "shield_agent_delegations", "shield_a2a_agents", "shield_rbac_policies", "shield_oidc_providers",
    "shield_swarm_quarantine", "shield_mcp_tool_pins", "shield_mcp_pins", "plugin_schema_pins", "shield_fleet_policies",
    "ark_platform_autopilot_config", "ark_mail_prefs", "ark_freelance_prefs", "agent_registry", "studio_backup_schedule",
    # куда приходят деньги, откуда уходит почта и чем программа входит на площадки
    "owner_wallets", "ark_mail_account", "ark_exchange_account", "ark_digital_store_account", "ark_platform_wizard_connection",
    "ark_partner_key", "ark_phoenix_mail_assignment", "ark_mutual_billing_settings", "ark_provider_plan", "ark_agora_settings",
    "ark_terms_acceptance", "connector_state", "sync_identity", "shield_webhook_config", "shield_secret_broker", "ark_ollama_binding", "workspace",
)
# Что из копии не вернулось, владелец узнаёт поимённо: таблица -> столбец с понятным именем
NAMED = {"owner_wallets": "address", "ark_mail_account": "email", "ark_exchange_account": "platform",
         "ark_digital_store_account": "store_type", "ark_platform_wizard_connection": "platform_id"}
EPOCH = "payment_gate_epoch"


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _tables(con: Any) -> set[str]:
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()}


def _info(con: Any, table: str) -> list[tuple]:
    return [(r[1], r[2] or "", r[4]) for r in con.execute(f"PRAGMA table_info({_q(table)})").fetchall()]


def _rows(con: Any, table: str, cols: list[str]) -> list[tuple]:
    return [tuple(r[i] for i in range(len(cols)))
            for r in con.execute(f"SELECT {', '.join(map(_q, cols))} FROM {_q(table)}").fetchall()]


def collect(con: Any) -> dict[str, Any]:
    """Решения и учёт из нынешней базы: схема и строки. Таблицы, которой нет, нет и в ответе."""
    have = _tables(con)
    out: dict[str, Any] = {"tables": {}, "lived": False, "unread": []}
    if "memory" in have:
        try:
            out["lived"] = con.execute("SELECT 1 FROM memory LIMIT 1").fetchone() is not None
        except sqlite3.DatabaseError:
            out["lived"] = True
    for t in (*EVENTS, *RULES, EPOCH):
        if t not in have:
            continue
        try:
            sql = [r[0] for r in con.execute("SELECT sql FROM sqlite_master WHERE tbl_name = ? AND sql IS NOT NULL "
                                             "ORDER BY type = 'table' DESC", (t,)).fetchall()]
            info = _info(con, t)
            out["tables"][t] = (sql, info, _rows(con, t, [c[0] for c in info]))
        except sqlite3.DatabaseError:      # повреждённая база: что прочиталось, то и перенесём
            out["unread"].append(t)
    if "key_vault" in have:               # пароль ключей и ключи записей под ним
        try:
            vault = con.execute("SELECT salt_hex, kdf, check_hex, created_at FROM key_vault WHERE id = 1").fetchone()
            if vault is not None:
                out["vault"] = (tuple(vault[i] for i in range(4)), {
                    r[0]: r[1] for r in con.execute(
                        "SELECT memory_id, key_ref FROM anchor_key WHERE substr(key_ref, 1, 3) IN ('w1:', 'w2:') OR key_ref = 'destroyed'").fetchall()})
        except sqlite3.DatabaseError:
            out["unread"].append("key_vault")
    return out


def _keep_vault(con: Any, vault: tuple | None) -> dict[str, int]:
    """Пароль ключей остаётся нынешним: копия, снятая до его включения или смены, защиту не снимает.

    Ключи записей, которые есть в обеих базах, берутся в нынешней обёртке. Остальные остаются как в копии: открытые
    считаются в plain, закрытые прежним паролем — в old, и его проверочная строка сохраняется, чтобы их можно было открыть.
    """
    if vault is None:
        return {"plain": 0, "old": 0}
    row, refs = vault
    con.execute("CREATE TABLE IF NOT EXISTS key_vault (id INTEGER PRIMARY KEY CHECK (id = 1), salt_hex TEXT NOT NULL, "
                "kdf TEXT NOT NULL, check_hex TEXT NOT NULL, created_at TEXT NOT NULL)")
    was = con.execute("SELECT salt_hex, kdf, check_hex, created_at FROM key_vault WHERE id = 1").fetchone()
    if was is not None and was[0] == row[0]:
        return {"plain": 0, "old": 0}
    old = 0
    if "anchor_key" in _tables(con):
        for memory_id, ref in con.execute("SELECT memory_id, key_ref FROM anchor_key WHERE key_ref != 'destroyed'").fetchall():
            if memory_id in refs:
                con.execute("UPDATE anchor_key SET key_ref = ? WHERE memory_id = ?", (refs[memory_id], memory_id))
            elif str(ref)[:3] in ("w1:", "w2:"):
                old += 1
    if was is not None:
        con.execute("CREATE TABLE IF NOT EXISTS key_vault_old (salt_hex TEXT PRIMARY KEY, kdf TEXT NOT NULL, check_hex TEXT NOT NULL, "
                    "created_at TEXT NOT NULL, moved_at TEXT NOT NULL DEFAULT '')")
        con.execute("INSERT INTO key_vault_old (salt_hex, kdf, check_hex, created_at) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(salt_hex) DO UPDATE SET moved_at = ''", tuple(was[i] for i in range(4)))
    con.execute("INSERT INTO key_vault (id, salt_hex, kdf, check_hex, created_at) VALUES (1, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                "salt_hex = excluded.salt_hex, kdf = excluded.kdf, check_hex = excluded.check_hex, created_at = excluded.created_at", row)
    plain = 0
    if "anchor_key" in _tables(con):
        plain = con.execute("SELECT COUNT(*) FROM anchor_key WHERE key_ref != 'destroyed' "
                            "AND substr(key_ref, 1, 3) NOT IN ('w1:', 'w2:')").fetchone()[0]
    return {"plain": int(plain), "old": old}


def _put(con: Any, table: str, cols: list[str], rows: list[tuple], *, spare_id: bool = False) -> None:
    here: set[tuple] = set()
    if spare_id and "id" in cols and (rest := [c for c in cols if c != "id"]):
        # Та же строка под другим номером уже есть (копию восстанавливают не первый раз): учёт не удваивается.
        here = set(_rows(con, table, rest))
    sql = f"INSERT INTO {_q(table)} ({', '.join(map(_q, cols))}) VALUES ({', '.join('?' * len(cols))})"
    for r in rows:
        if here and tuple(v for c, v in zip(cols, r) if c != "id") in here:
            continue
        try:
            con.execute(sql, r)
        except sqlite3.IntegrityError:
            # Копия с другого компьютера: тот же порядковый номер у другой записи. Учёт терять нельзя — даём новый номер.
            if spare_id and "id" in cols and isinstance(r[cols.index("id")], int):
                i = cols.index("id")
                rest = [c for c in cols if c != "id"]
                try:
                    con.execute(f"INSERT INTO {_q(table)} ({', '.join(map(_q, rest))}) VALUES ({', '.join('?' * len(rest))})",
                                r[:i] + r[i + 1:])
                except sqlite3.IntegrityError:
                    pass


def _left_out(con: Any, table: str, now: tuple) -> list[str]:
    """Кошельки, почта и площадки, которые есть в копии и которых нет сейчас: сами они не возвращаются."""
    column = NAMED[table]
    names = [c[0] for c in now[1]]
    if column not in names or column not in [c[0] for c in _info(con, table)]:
        return []
    current = {r[names.index(column)] for r in now[2]}
    return sorted({str(r[0]) for r in _rows(con, table, [column]) if r[0] not in current})


def _merge(con: Any, table: str, now: tuple, have: set[str]) -> bool:
    sql, info, rows = now
    cols = [c[0] for c in info]
    old_cols: list[str] = []
    old: list[tuple] = []
    if table not in have:
        for s in sql:
            con.execute(s)
    else:
        old_cols = [c[0] for c in _info(con, table)]
        for name, kind, default in info:      # копия старой версии: недостающие столбцы добавляются
            if name not in old_cols:
                con.execute(f"ALTER TABLE {_q(table)} ADD COLUMN {_q(name)} {kind}"
                            + (f" DEFAULT {default}" if default is not None else ""))
        old = _rows(con, table, old_cols)
        if table == EPOCH and old:            # эпоха политики только растёт
            if max(r[old_cols.index("epoch")] for r in old) > max(r[cols.index("epoch")] for r in rows):
                return False
        con.execute(f"DELETE FROM {_q(table)}")
    _put(con, table, cols, rows)
    if old and table not in RULES:
        _put(con, table, old_cols, old, spare_id=True)
    return True


def apply(con: Any, now: dict[str, Any]) -> dict[str, Any]:
    """Возвращает в восстановленную базу нынешние решения. Одной точкой сохранения: либо всё, либо ничего."""
    tables = now["tables"]
    have = _tables(con)
    paid_in_copy = "payment_gate_ledger" in have and con.execute("SELECT 1 FROM payment_gate_ledger LIMIT 1").fetchone() is not None
    locked: dict[str, dict] = {}
    if "shield_state" in tables:
        _, info, rows = tables["shield_state"]
        names = [c[0] for c in info]
        locked = {r[names.index("user_id")]: dict(zip(names, r)) for r in rows if r[names.index("lockdown")]}
    sealed_now = "shield_integrity_seals" in tables and bool(tables["shield_integrity_seals"][2])
    kept: list[str] = []
    left_out: dict[str, list[str]] = {}
    con.execute("SAVEPOINT restore_guard")
    try:
        for t, state in tables.items():
            if (t in RULES and not now["lived"]) or (t not in RULES and not state[2]):
                continue
            if t in NAMED and t in have and (missing := _left_out(con, t, state)):
                left_out[t] = missing
            if _merge(con, t, state, have):
                kept.append(t)
        if locked and "shield_state" not in kept:      # стоп-кран снимает владелец, а не старая копия
            _, info, _rows_now = tables["shield_state"]
            _merge(con, "shield_state", (tables["shield_state"][0], info, [tuple(r.values()) for r in locked.values()]), have)
        if sealed_now and "shield_integrity_seals" not in kept:
            _merge(con, "shield_integrity_seals", tables["shield_integrity_seals"], have)
        vault = _keep_vault(con, now.get("vault") if now["lived"] else None)
        con.execute("RELEASE restore_guard")
    except Exception:
        con.execute("ROLLBACK TO restore_guard")
        con.execute("RELEASE restore_guard")
        raise
    return {"kept": kept, "left_out": left_out, "kill_switch_kept": bool(locked), "unread": list(now.get("unread") or []),
            "keys_plain": vault["plain"], "keys_old": vault["old"],
            # Оплаты, сделанные после копии, в чистой или повреждённой базе не видны: о них знает только владелец.
            "payments_unknown": bool(paid_in_copy and "payment_gate_ledger" not in kept)}
