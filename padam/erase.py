# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Одно место, где стирается забытое (25.12.2026).

Раньше забытое стирали пять мест: `revoke`, «паника», восстановление капсулы Phoenix, обмен PQC и сетка устройств. Полностью
это делало только первое. Когда «забыть» приходило с другого устройства, здесь оставались вектор, исходный эпизод,
ключ шифрования или копии текста. Кроме того, у забытой записи и в её квитанции оставался SHA-256 текста: по нему
короткий текст (телефон, код, имя) подбирается перебором за минуты.

Теперь все пути берут команды отсюда. Отпечатки, без которых забытое вернулось бы из облака или из Notion, заменяются
медленным надгробием: scrypt со случайной солью. Проверить им «это то самое?» можно, перебрать — нет.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
from typing import Any, Callable, Iterable

Q = Callable[[str, tuple], list]
Ops = list[tuple[str, tuple]]

TOMB = "t1:"          # надгробие вместо отпечатка
COMMIT = "c2:"        # обязательство в квитанции: SHA-256 от случайной соли и текста; соль в базе не хранится


def tomb(digest: str, salt: str) -> str:
    """Надгробие отпечатка: 16 МБ памяти и десятки миллисекунд на одну догадку."""
    h = hashlib.scrypt(digest.encode("utf-8"), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1, dklen=32)
    return f"{TOMB}{salt}:{h.hex()}"


def tomb_matches(stored: Any, digest: str) -> bool:
    s = str(stored or "")
    if not s.startswith(TOMB):
        return False
    try:
        return secrets.compare_digest(tomb(digest, s.split(":")[1]), s)
    except (ValueError, IndexError):
        return False


def salt_of(q: Q, table: str, column: str, user_id: str) -> str | None:
    """Соль надгробий этой таблицы: она одна, поэтому проверка нового текста — одно вычисление, а не по числу строк."""
    rows = q(f"SELECT {column} FROM {table} WHERE user_id = ? AND {column} LIKE 't1:%' LIMIT 1", (user_id,))
    return str(rows[0][0]).split(":")[1] if rows else None


def commitment(text: str) -> tuple[str, str]:
    """(обязательство, соль). Соль видит только тот, кому отдали квитанцию в момент забвения."""
    salt = secrets.token_hex(16)
    return hashlib.sha256(bytes.fromhex(salt) + text.encode("utf-8")).hexdigest(), salt


def safe_receipt_hash(value: Any) -> str | None:
    """Отпечаток квитанции из чужого файла или с другого устройства: простой SHA-256 текста не принимается."""
    s = str(value or "").strip()
    if not s.startswith(COMMIT):
        return None
    body = s[len(COMMIT):]
    if ":" in body:
        parts = body.split(":", 1)
        if not re.fullmatch(r"[0-9a-f]{32}", parts[0].lower()) or not re.fullmatch(r"[0-9a-f]{64}", parts[1].lower()):
            return None
        return s
    return s if re.fullmatch(r"[0-9a-f]{64}", body.lower()) else None


def tables(q: Q) -> set[str]:
    return {str(r[0]) for r in q("SELECT name FROM sqlite_master WHERE type = 'table'", ())}


def copies(have: set[str], user_id: str, rows: Iterable[Any] | None) -> Ops:
    """Команды, которые затирают текст забытого там, где он лежал второй раз. None — вся память человека.

    24.12.2026: после «забыть» текст оставался в Корзине, в черновике ветки, из которой запись пришла, в описании
    группы графа и в сохранённом списке споров. Строки остаются, содержимое пустеет.
    """
    ops: Ops = []
    if "_padam_fast_cache" in have:
        ops.append(("UPDATE _padam_fast_cache SET stamp = '', val = '[]' WHERE k LIKE 'conflicts:%'", ()))
    if rows is None:
        if "memory_recycle_bin" in have:
            ops.append(("UPDATE memory_recycle_bin SET content = '' WHERE user_id = ?", (user_id,)))
        if "graph_community" in have:
            ops.append(("UPDATE graph_community SET summary = '', keywords_json = '[]' WHERE user_id = ?", (user_id,)))
        if "ark_branch_record" in have:
            if "ark_memory_branch" in have:
                ops.append(("UPDATE ark_branch_record SET content = '', tags_json = '[]' "
                            "WHERE branch_id IN (SELECT branch_id FROM ark_memory_branch WHERE user_id = ?)", (user_id,)))
            else:
                ops.append(("UPDATE ark_branch_record SET content = '', tags_json = '[]'", ()))
        if "memory_rejected_fp" in have:
            ops.append(("DELETE FROM memory_rejected_fp WHERE user_id = ?", (user_id,)))
        if "cognitive_snapshot_item" in have:
            ops.append(("UPDATE cognitive_snapshot_item SET content_hash = NULL WHERE memory_id IN "
                        "(SELECT id FROM memory WHERE user_id = ?)", (user_id,)))
        for table, column in (("connector_item", "content_hash"), ("ark_cloud_sync_map", "content_sha256")):
            if table in have:
                ops.append((f"UPDATE {table} SET {column} = 'gone:' || hex(randomblob(16)) WHERE user_id = ?", (user_id,)))
        if "ark_cloud_sync_map" in have:
            ops.append(("UPDATE ark_cloud_sync_map SET local_hash = '' WHERE user_id = ?", (user_id,)))
        if "obsidian_sync_state" in have:
            ops.append(("UPDATE obsidian_sync_state SET rel_path = '', last_sha256 = 'gone:' || hex(randomblob(16)) WHERE rec_id IN "
                        "(SELECT id FROM memory WHERE user_id = ?)", (user_id,)))
        if "chat_message" in have:
            ops.append(("UPDATE chat_message SET content = '', content_hash = 'gone:' || hex(randomblob(16)) WHERE user_id = ?",
                        (user_id,)))
            ops.append(("UPDATE chat_thread SET title = '…', summary = '' WHERE user_id = ?", (user_id,)))
        return ops
    for r in rows:
        if "memory_recycle_bin" in have:
            ops.append(("UPDATE memory_recycle_bin SET content = '' WHERE user_id = ? AND record_id = ?",
                        (user_id, r["id"])))
        if "graph_community" in have:
            ops.append(("UPDATE graph_community SET summary = '', keywords_json = '[]' "
                        "WHERE user_id = ? AND instr(member_ids_json, ?) > 0", (user_id, r["id"])))
        if "ark_branch_record" in have and r["content"]:
            texts = {r["content"], re.sub(r"^\[branch:[^\]]*\] ", "", r["content"])}
            if "ark_memory_branch" in have:
                ops += [(
                    "UPDATE ark_branch_record SET content = '', tags_json = '[]' "
                    "WHERE content = ? AND branch_id IN (SELECT branch_id FROM ark_memory_branch WHERE user_id = ?)",
                    (x, user_id),
                ) for x in texts]
            else:
                ops += [("UPDATE ark_branch_record SET content = '', tags_json = '[]' WHERE content = ?", (x,)) for x in texts]
        if "cognitive_snapshot_item" in have:
            ops.append(("UPDATE cognitive_snapshot_item SET content_hash = NULL WHERE memory_id = ?", (r["id"],)))
    return ops


def _outside_marks(q: Q, have: set[str], user_id: str, r: Any, salts: dict[tuple[str, str], str] | None = None) -> Ops:
    """Отпечатки в сверке с облаком и с коннекторами: по ним забытое не возвращается, поэтому не пустота, а надгробие."""
    ops: Ops = []
    salts = {} if salts is None else salts

    def _same_salt(table: str, column: str) -> str:
        key = (table, column)
        if key not in salts:
            salts[key] = salt_of(q, table, column, user_id) or secrets.token_hex(16)
        return salts[key]

    if "connector_item" in have:
        found = [x for x in q("SELECT provider, external_id, content_hash FROM connector_item "
                              "WHERE user_id = ? AND memory_id = ?", (user_id, r["id"]))
                 if not str(x[2]).startswith((TOMB, "gone:"))]
        salt = _same_salt("connector_item", "content_hash") if found else ""
        ops += [("UPDATE connector_item SET content_hash = ? WHERE user_id = ? AND provider = ? AND external_id = ?",
                 (tomb(str(x[2]), salt), user_id, x[0], x[1])) for x in found]
    if "ark_cloud_sync_map" in have:
        found = {x[0]: str(x[1]) for x in q("SELECT id, content_sha256 FROM ark_cloud_sync_map "
                                            "WHERE user_id = ? AND local_id = ?", (user_id, r["id"]))}
        if r["content"]:
            from . import cloud_sync, safety
            text = safety.redact(str(r["content"]).strip())[0]
            for piece in {text, *cloud_sync._parts(text)}:
                for x in q("SELECT id, content_sha256 FROM ark_cloud_sync_map WHERE user_id = ? AND content_sha256 IN (?, ?)",
                           (user_id, cloud_sync._sha256(piece), "full:" + cloud_sync._sha256(piece))):
                    found[x[0]] = str(x[1])
        salt = _same_salt("ark_cloud_sync_map", "content_sha256")
        for row_id, digest in found.items():
            if digest.startswith((TOMB, "gone:")):
                continue
            new = f"same:{r['id']}:" if digest.startswith("same:") else tomb(digest, salt)
            ops.append(("UPDATE OR REPLACE ark_cloud_sync_map SET content_sha256 = ?, local_hash = '' WHERE id = ?", (new, row_id)))
    if "obsidian_sync_state" in have:      # имя файла заметки собрано из первых слов записи, отпечаток — из всего текста
        ops += [("UPDATE obsidian_sync_state SET rel_path = '', last_sha256 = ? WHERE rec_id = ?",
                 (tomb(str(x[0]), secrets.token_hex(16)), r["id"]))
                for x in q("SELECT last_sha256 FROM obsidian_sync_state WHERE rec_id = ?", (r["id"],))
                if not str(x[0]).startswith((TOMB, "gone:"))]
    if "ark_cloud_sync_reject" in have:
        ops.append(("UPDATE OR REPLACE ark_cloud_sync_reject SET local_hash = '', last_error = '' "
                    "WHERE user_id = ? AND local_id = ?", (user_id, r["id"])))
    return ops


# Записи, которые человек или агент сделал отдельно от памяти. Их не режем (это чужая работа), а перечисляем владельцу.
_ELSEWHERE = {
    "ark_commitment": "commitments", "ark_checkpoint": "checkpoints", "ark_lesson": "lessons",
    "family_feed": "agent_messages", "ark_relay": "agent_messages", "ark_memory_branch": "branches", "ark_branch_record": "branches",
    "ark_coop_task": "tasks", "ark_conflict_case": "disputes", "ark_conflict_position": "disputes",
    "ark_audit_chain": "action_log", "audit_log": "action_log",
}
_COVERED = {"memory", "episode", "chat_message", "chat_thread", "forget_receipt", "_padam_fast_cache"}


def elsewhere(q: Q, user_id: str, texts: Iterable[str]) -> dict[str, int]:
    """Где ещё лежит этот текст после «забыть»: место → число строк. Короткие слова не ищем: совпали бы случайно."""
    needles: set[str] = set()
    for text in texts:
        text = str(text or "").strip()
        if len(text) >= 8:
            needles |= {text, json.dumps(text, ensure_ascii=False)[1:-1], json.dumps(text)[1:-1]}
    out: dict[str, int] = {}
    if not needles:
        return out
    for table in sorted(tables(q)):
        if table in _COVERED or "_fts" in table or table.startswith("sqlite_") or not table.replace("_", "").isalnum():
            continue
        info = [(str(c[1]), str(c[2]).upper()) for c in q('PRAGMA table_info("' + table + '")', ())]
        cols = [c for c, kind in info if kind == "TEXT" and c != "user_id" and not c.endswith(("_at", "_hash", "_sha256", "_hex"))]
        if not cols:
            continue
        where = " OR ".join('instr("' + c + '", ?) > 0' for c in cols for _ in needles)
        args: tuple = tuple(n for _ in cols for n in needles)
        mine = any(c == "user_id" for c, _ in info)
        found = q('SELECT COUNT(*) FROM "' + table + '" WHERE (' + where + ")" + (" AND user_id = ?" if mine else ""),
                  args + ((user_id,) if mine else ()))
        n = int(list(found)[0][0])
        if n:
            place = _ELSEWHERE.get(table, "other")
            out[place] = out.get(place, 0) + n
    return out


def _chat_ops(q: Q, user_id: str, text: str, stats: dict, salts: dict[tuple[str, str], str] | None = None) -> Ops:
    """Реплики сохранённых чатов, которые слово в слово равны забытому. Длинные реплики с цитатой не режем, а считаем:
    решать, стирать ли чужой разговор целиком, — владельцу."""
    ops: Ops = []
    salts = {} if salts is None else salts
    salt = salts.get(("chat_message", "content_hash"), "")
    for x in q("SELECT id, content_hash, content = ? AS same FROM chat_message WHERE user_id = ? AND instr(content, ?) > 0",
               (text, user_id, text)):
        if not x[2]:
            stats["chat_quotes"] = stats.get("chat_quotes", 0) + 1
            continue
        if not salt:
            salt = salt_of(q, "chat_message", "content_hash", user_id) or secrets.token_hex(16)
            salts[("chat_message", "content_hash")] = salt
        ops.append(("UPDATE chat_message SET content = '', content_hash = ? WHERE id = ?", (tomb(str(x[1]), salt), x[0])))
    begin = text[:60]                 # название и краткое содержание чата собираются из начала первых реплик
    if len(begin) >= 8:
        ops.append(("UPDATE chat_thread SET title = CASE WHEN instr(title, ?) > 0 THEN '…' ELSE title END, "
                    "summary = CASE WHEN instr(summary, ?) > 0 THEN '' ELSE summary END "
                    "WHERE user_id = ? AND (instr(title, ?) > 0 OR instr(summary, ?) > 0)",
                    (begin[:40], begin, user_id, begin[:40], begin)))
    return ops


def record_ops(q: Q, user_id: str, rows: list[Any], when: str, *, status: str = "revoked", stats: dict | None = None) -> Ops:
    """Все команды, после которых от этих записей не остаётся ни текста, ни вектора, ни отпечатка, ни ключа.

    Строке нужны поля id, content, source_episode_id. Строка записи, якорь и связи остаются: история видна, содержания нет.
    В stats["chat_quotes"] — сколько длинных реплик в чатах ещё цитируют забытое.
    """
    if not str(when or "").strip():
        raise ValueError("when timestamp must not be empty in record_ops")
    stats = {} if stats is None else stats
    have = tables(q)
    salts: dict[tuple[str, str], str] = {}
    ops: Ops = []
    for r in rows:
        # Подпись тоже затирается: по ней с ключом можно проверить догадку «текст был таким». Отпечаток — и без ключа.
        ops.append(("UPDATE memory SET status = ?, content = NULL, embedding = NULL, факт_ключ = NULL, owner_sig = NULL, "
                    "content_hash = NULL WHERE id = ?", (status, r["id"])))
        # Затирается сам ключ, а не только ставится отметка: шифротекст этой записи в Arweave без ключа — шум навсегда.
        # Отметка времени уходит в следующий корень L3 «квитанцией забвения» (anchor.py).
        ops.append(("UPDATE anchor_key SET key_ref = 'destroyed', destroyed_at = COALESCE(destroyed_at, ?) "
                    "WHERE memory_id = ? AND (destroyed_at IS NULL OR key_ref <> 'destroyed')", (when, r["id"])))
        if r["source_episode_id"]:
            ops.append(("UPDATE episode SET content = '', embedding = NULL, processed = 1 WHERE id = ? AND user_id = ?",
                        (r["source_episode_id"], user_id)))
        if r["content"]:
            ops.append(("UPDATE episode SET content = '', embedding = NULL, processed = 1 WHERE user_id = ? AND content = ?",
                        (user_id, r["content"])))
            if "memory_rejected_fp" in have:
                from .memory import _отпечаток, _отпечаток_скелета
                ops.append(("DELETE FROM memory_rejected_fp WHERE user_id = ? AND fp IN (?, ?)",
                            (user_id, _отпечаток(str(r["content"])), _отпечаток_скелета(str(r["content"])))))
            if "chat_message" in have:
                ops += _chat_ops(q, user_id, str(r["content"]), stats, salts=salts)
        ops += _outside_marks(q, have, user_id, r, salts=salts)
    return ops + copies(have, user_id, rows)


def forgotten_ids(q: Q, user_id: str) -> set[str]:
    """Всё, что владелец велел забыть: сами записи, стёртые вместе с ними копии и выводы, и забытое по обмену."""
    ids: set[str] = set()
    for r in q("SELECT memory_id, wiped_ids_json FROM forget_receipt WHERE user_id = ?", (user_id,)):
        ids.add(str(r[0]))
        try:
            ids.update(str(x) for x in json.loads(r[1] or "[]"))
        except (TypeError, ValueError):
            pass
    ids.update(str(r[0]) for r in q("SELECT id FROM memory WHERE user_id = ? AND content IS NULL "
                                    "AND status IN ('revoked', 'forgotten')", (user_id,)))
    return ids


def clean_old_traces(conn: Any) -> bool:
    """Один раз на базу: убрать следы, которые оставили прежние версии у уже забытых записей. Живое не трогает."""
    gone = "(SELECT id FROM memory WHERE content IS NULL AND status IN ('revoked', 'forgotten'))"
    if conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'obsidian_sync_state'").fetchone():
        for rec_id, digest in conn.execute("SELECT rec_id, last_sha256 FROM obsidian_sync_state WHERE rel_path <> '' "
                                           "AND rec_id IN " + gone).fetchall():
            conn.execute("UPDATE obsidian_sync_state SET rel_path = '', last_sha256 = ? WHERE rec_id = ?",
                         (tomb(str(digest), secrets.token_hex(16)), rec_id))
    if conn.execute("SELECT 1 FROM _meta_rev WHERE k = 'forget_traces'").fetchone():
        return False
    now = "strftime('%Y-%m-%dT%H:%M:%f000+00:00', 'now')"
    conn.execute(f"UPDATE anchor_key SET key_ref = 'destroyed', destroyed_at = COALESCE(destroyed_at, {now}) "
                 f"WHERE (destroyed_at IS NULL OR key_ref <> 'destroyed') AND memory_id IN {gone}")
    conn.execute("UPDATE cognitive_snapshot_item SET content_hash = NULL WHERE content_hash IS NOT NULL AND memory_id IN " + gone)
    conn.execute(f"UPDATE episode SET content = '', embedding = NULL, processed = 1 WHERE content <> '' AND id IN "
                 f"(SELECT source_episode_id FROM memory WHERE id IN {gone} AND source_episode_id IS NOT NULL)")
    changed = conn.execute(
        "UPDATE memory SET content_hash = NULL, embedding = NULL, факт_ключ = NULL, owner_sig = NULL "
        "WHERE content IS NULL AND status IN ('revoked', 'forgotten') "
        "AND (content_hash IS NOT NULL OR embedding IS NOT NULL OR факт_ключ IS NOT NULL OR owner_sig IS NOT NULL)").rowcount
    changed += conn.execute("UPDATE forget_receipt SET content_hash_sha256 = NULL "
                            "WHERE content_hash_sha256 IS NOT NULL AND content_hash_sha256 NOT LIKE 'c2:%'").rowcount
    # Прежние версии писали «ключ уничтожен» и там, где ключа не было.
    conn.execute("UPDATE forget_receipt SET key_destroyed = 2 WHERE key_destroyed = 1 AND NOT EXISTS (SELECT 1 FROM anchor_key "
                 "WHERE memory_id = forget_receipt.memory_id OR instr(forget_receipt.wiped_ids_json, memory_id) > 0)")
    conn.execute("INSERT OR REPLACE INTO _meta_rev(k, v) VALUES ('forget_traces', 1)")
    return changed > 0


PROVES = ("PADAM wiped the listed records on this computer at this time: text, vector, content fingerprint and, if there was "
          "one, the encryption key. The signature and the two hash trees let anyone check that the receipt was not edited and that "
          "no other record changed in the same step: padam verify-receipt file.json.")
DOES_NOT_PROVE = ("It is a statement by the owner's own PADAM, not by an independent witness. It does not cover copies made "
                  "earlier: backups, exports, other devices that have not synced, longer chat messages that quote the text, "
                  ""
                  "commitments, checkpoints, lessons, tasks and agent messages that repeat it (counted in still_mentioned_in), "
                  "transcripts kept by other programs, blocks kept by an SSD or a copy-on-write disk, "
                  "or text another program has already read.")


def key_state(stored: Any) -> str:
    """В базе: 1 — ключ был и уничтожен, 2 — ключа не было (запись не уходила в блокчейн), 0 — неизвестно."""
    return {1: "destroyed", 2: "never_existed"}.get(int(stored or 0), "unknown")


def receipt_dict(r: Any, *, salt: str | None = None, chat_quotes: int | None = None) -> dict:
    """Квитанция для человека и файла из строки `forget_receipt`."""
    try:
        wiped = json.loads(r["wiped_ids_json"] or "[]")
    except Exception:
        wiped = [r["memory_id"]]
    mark = str(r["content_hash_sha256"] or "")
    try:
        proof = json.loads(r["proof_json"]) if r["proof_json"] else None
    except (KeyError, IndexError, TypeError, ValueError):
        proof = None
    out = {
        "format": "padam-forget-receipt/2",
        "statement": "owner_statement_of_erasure",
        "receipt_id": r["receipt_id"],
        "memory_id": r["memory_id"],
        "forgotten_at": r["forgotten_at"],
        "content_commitment_sha256": mark[len(COMMIT):] if mark.startswith(COMMIT) else None,
        "kind": r["kind"],
        "scope": r["scope"],
        "with_derived": bool(r["with_derived"]),
        "wiped_count": r["wiped_count"],
        "wiped_ids": wiped,
        "key_destroyed": bool(r["key_destroyed"]),      # True — пригодного ключа нет; был ли он, говорит key_state
        "key_state": key_state(r["key_destroyed"]),
        "anchor_tx": r["anchor_tx"],
        "solana_url": f"https://solscan.io/tx/{r['anchor_tx']}" if r["anchor_tx"] else None,
        "leaf_forget_hex": r["leaf_forget_hex"],
        "proves": PROVES,
        "does_not_prove": DOES_NOT_PROVE,
    }
    if proof:
        out.update(proof["signed"])             # подписанное тело отдаётся ровно таким, каким его подписали
        out["signature"] = proof["signature"]
    else:
        out["signature"] = None
        out["signature_note"] = "Not signed: issued by an older version, or received from another device."
    if chat_quotes is not None:
        out["chat_messages_still_quoting"] = chat_quotes
    if salt:
        out["content_salt_hex"] = salt
        out["salt_note"] = ("commitment = SHA-256(salt + text). PADAM does not keep the salt. Keep it private: with the salt "
                            "a short text can be guessed.")
    return out
