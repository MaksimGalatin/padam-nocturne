# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Защита ключей записей паролем.

Ключ каждой записи (anchor_key.key_ref) раньше лежал в базе открытым hex: кто
получил файл базы, тот читал и шифротексты в Arweave. Теперь ключ хранится
завёрнутым:

    key_ref = "w1:" + hex( nonce(12) ‖ AES-256-GCM(KEK, key, aad) )
    KEK     = scrypt(пароль, соль из key_vault, n=2**15, r=8, p=1) → 32 байта
    aad     = b"padam-key|" + memory_id

* Пароль в базу не пишется. Источник — аргумент, переменная окружения
  PADAM_KEY_PASSPHRASE или ввод в консоли.
* aad привязывает обёртку к id записи: ключ одной записи нельзя подложить
  другой — расшифровка упадёт.
* Проверочная запись в key_vault ловит неверный пароль сразу, до того как
  что-либо будет завёрнуто им.
* Уничтожение ключа (право на забвение) не меняется: key_ref = 'destroyed'.
* Старая база (ключи открытым hex) читается как прежде, пока не выполнена
  protect_existing(); после неё открытых ключей не остаётся, а VACUUM и
  сброс WAL убирают их старые копии из файла.
"""

from __future__ import annotations

import os
import re
import secrets
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .store import now_iso
from .i18n import t

PREFIX = "w1:"
ENV = "PADAM_KEY_PASSPHRASE"
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1
_CHECK_AAD = b"padam-keyvault-check"
_CHECK_PLAIN = b"padam-nocturne key vault v1"

VAULT_SCHEMA = """
CREATE TABLE IF NOT EXISTS key_vault (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    salt_hex    TEXT NOT NULL,
    kdf         TEXT NOT NULL,
    check_hex   TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
"""


class KeyVaultError(Exception):
    """Общая ошибка хранилища ключей."""


class Locked(KeyVaultError):
    """Ключи защищены паролем, а пароль не дан."""


class WrongPassphrase(KeyVaultError):
    """Пароль не подходит к этой базе."""


def _parse_scrypt(spec: str) -> tuple[int, int, int]:
    parts = str(spec or "").split(":")
    if len(parts) != 4 or parts[0] != "scrypt":
        raise KeyVaultError("invalid KDF specification")
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
    except ValueError:
        raise KeyVaultError("invalid KDF specification") from None
    if n < 16384 or n > 2 ** 20 or (n & (n - 1)) != 0 or not (1 <= r <= 32) or not (1 <= p <= 8):
        raise KeyVaultError("unsafe KDF parameters in key_vault")
    return n, r, p


def _derive(passphrase: str, salt: bytes, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    if not passphrase:
        raise KeyVaultError(t("пустой пароль недопустим", "an empty passphrase is not allowed"))
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


def _aad(memory_id: str) -> bytes:
    return b"padam-key|" + memory_id.encode("utf-8")


def ensure_schema(memory) -> None:
    if memory.store.one("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'key_vault'") is None:
        memory.store.script(VAULT_SCHEMA)      # script() завершает открытую транзакцию: посреди смены пароля этого нельзя


def _vault_row(memory):
    ensure_schema(memory)
    return memory.store.one("SELECT * FROM key_vault WHERE id = 1")


def is_enabled(memory) -> bool:
    return _vault_row(memory) is not None


def enable(memory, passphrase: str) -> None:
    """Включить защиту для этой базы: соль, параметры, проверочная запись."""
    if is_enabled(memory):
        raise KeyVaultError(t("защита уже включена; для смены пароля — rekey()",
                               "protection is already on; use rekey() to change the passphrase"))
    if not str(passphrase or "").strip():
        raise KeyVaultError(t("пустой пароль не защищает ключи", "an empty passphrase protects nothing"))
    salt = secrets.token_bytes(16)
    kek = _derive(passphrase, salt)
    nonce = secrets.token_bytes(12)
    check = nonce + AESGCM(kek).encrypt(nonce, _CHECK_PLAIN, _CHECK_AAD)
    memory.store.execute(
        "INSERT INTO key_vault (id, salt_hex, kdf, check_hex, created_at) VALUES (1, ?, ?, ?, ?)",
        (salt.hex(), f"scrypt:{SCRYPT_N}:{SCRYPT_R}:{SCRYPT_P}", check.hex(), now_iso()))
    memory._kek, memory._kek_salt = bytearray(kek), salt.hex()


def unlock(memory, passphrase: Optional[str] = None) -> bool:
    """Открыть ключи паролем (аргумент или PADAM_KEY_PASSPHRASE).

    Возвращает False, если защита не включена (открывать нечего).
    Неверный пароль — WrongPassphrase, без пароля — Locked.
    """
    row = _vault_row(memory)
    if row is None:
        return False
    if passphrase is None and _current(memory, row):
        return True
    passphrase = passphrase if passphrase is not None else os.environ.get(ENV)
    if not passphrase:
        raise Locked(t(f"ключи записей защищены паролем: задайте {ENV} или запустите с --ask-passphrase",
                         f"record keys are protected by a passphrase: set {ENV} or run with --ask-passphrase"))
    n, r, p = _parse_scrypt(row["kdf"])
    try:
        salt = bytes.fromhex(str(row["salt_hex"] or ""))
        check = bytes.fromhex(str(row["check_hex"] or ""))
    except ValueError:
        raise KeyVaultError("corrupted key_vault hex material") from None
    if len(salt) < 16 or len(check) <= 12:
        raise KeyVaultError("corrupted key_vault record length")
    kek = _derive(passphrase, salt, int(n), int(r), int(p))
    try:
        AESGCM(kek).decrypt(check[:12], check[12:], _CHECK_AAD)
    except InvalidTag:
        raise WrongPassphrase(t("пароль не подходит к этой базе",
                                 "the passphrase does not match this database")) from None
    memory._kek, memory._kek_salt = bytearray(kek), row["salt_hex"]
    return True


def _current(memory, row) -> bool:
    """Ключ в памяти программы — от нынешнего пароля, а не от прежнего.

    25.12.2026: после смены пароля другая открытая программа продолжала заворачивать новые ключи прежним паролем,
    и открыть их потом было нечем.
    """
    if not getattr(memory, "_kek", None):
        return False
    if getattr(memory, "_kek_salt", None) == row["salt_hex"]:
        return True
    lock(memory)
    return False


def lock(memory) -> None:
    """Забыть и обнулить ключ шифрования ключей в памяти процесса."""
    cur = getattr(memory, "_kek", None)
    if isinstance(cur, bytearray):
        for i in range(len(cur)):
            cur[i] = 0
    memory._kek = None


def _kek(memory) -> bytes:
    row = _vault_row(memory)
    if row is None or not _current(memory, row):
        unlock(memory)          # PADAM_KEY_PASSPHRASE, если задана
    if not getattr(memory, "_kek", None):
        raise Locked(t(f"ключи записей защищены паролем: задайте {ENV} или запустите с --ask-passphrase",
                         f"record keys are protected by a passphrase: set {ENV} or run with --ask-passphrase"))
    return memory._kek


def wrap(memory, memory_id: str, key: bytes) -> str:
    nonce = secrets.token_bytes(12)
    return PREFIX + (nonce + AESGCM(_kek(memory)).encrypt(nonce, key, _aad(memory_id))).hex()


def unwrap(memory, memory_id: str, key_ref: str) -> bytes:
    blob = bytes.fromhex(key_ref[len(PREFIX):])
    try:
        return AESGCM(_kek(memory)).decrypt(blob[:12], blob[12:], _aad(memory_id))
    except InvalidTag:
        raise KeyVaultError(t(f"обёртка ключа записи {memory_id} не сходится (чужая запись или повреждение)",
                              f"the wrapped key of record {memory_id} does not verify (another record's key or damage)")) from None


def store_form(memory, memory_id: str, key: bytes) -> str:
    """Как записать новый ключ: завёрнутым, если защита включена, иначе hex."""
    return wrap(memory, memory_id, key) if is_enabled(memory) else key.hex()


def wrap_bound(memory, memory_id: str, key: bytes) -> str:
    """Обёртка ключа v2: привязывает KEK к (user_id, memory_id) — защита от переноса между пользователями."""
    uid = str(getattr(memory, "user_id", "") or "default")
    aad = f"padam-key-v2|{uid}|{memory_id}".encode("utf-8")
    nonce = secrets.token_bytes(12)
    kek_buf = bytearray(_kek(memory))
    try:
        return "w2:" + (nonce + AESGCM(bytes(kek_buf)).encrypt(nonce, key, aad)).hex()
    finally:
        for i in range(len(kek_buf)):
            kek_buf[i] = 0


def read_form(memory, memory_id: str, key_ref: str) -> bytes:
    """Достать ключ из key_ref любого вида (w2:, w1: или прежний hex)."""
    if key_ref.startswith("w2:"):
        uid = str(getattr(memory, "user_id", "") or "default")
        aad = f"padam-key-v2|{uid}|{memory_id}".encode("utf-8")
        blob = bytes.fromhex(key_ref[3:])
        try:
            return AESGCM(_kek(memory)).decrypt(blob[:12], blob[12:], aad)
        except InvalidTag:
            raise KeyVaultError(t(f"обёртка w2 ключа {memory_id} не сходится (чужой user_id или повреждение)",
                                  f"w2 wrapped key {memory_id} verification failed")) from None
    if key_ref.startswith(PREFIX):
        return unwrap(memory, memory_id, key_ref)
    return bytes.fromhex(key_ref)


def plain_count(memory) -> int:
    """Сколько ключей лежит открытым hex (не завёрнуты и не уничтожены)."""
    r = memory.store.one(
        "SELECT COUNT(*) AS n FROM anchor_key WHERE key_ref != 'destroyed' AND substr(key_ref, 1, 3) NOT IN ('w1:', 'w2:')")
    return int(r["n"]) if r else 0


def protect_existing(memory, passphrase: str) -> dict:
    """Включить защиту (если ещё нет) и завернуть все открытые ключи.

    После обёртки — сброс WAL и VACUUM: иначе старые открытые копии ключей
    остаются в свободных страницах файла и в журнале.
    """
    enabled_now = False
    if is_enabled(memory):
        unlock(memory, passphrase)
    else:
        enable(memory, passphrase)
        enabled_now = True
    rows = memory.store.query(
        "SELECT memory_id, key_ref FROM anchor_key WHERE key_ref != 'destroyed' AND substr(key_ref, 1, 3) NOT IN ('w1:', 'w2:')")
    conn = memory.store.conn
    with memory.store._lock:  # 16.10.2026: то же соединение делят потоки REST-сервера
        with conn:
            for r in rows:
                conn.execute("UPDATE anchor_key SET key_ref = ? WHERE memory_id = ?",
                             (wrap(memory, r["memory_id"], bytes.fromhex(r["key_ref"])), r["memory_id"]))
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.execute("VACUUM")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    # 0.4.14: ключи ответа — английские, как во всех машинных ответах PADAM (CLI печатает их словами на языке человека).
    return {"enabled_now": enabled_now, "wrapped": len(rows), "plain_left": plain_count(memory)}


def wrap_plain(memory) -> int:
    """Завернуть открытые ключи, если хранилище сейчас открыто. Возвращает, сколько осталось открытых."""
    row = _vault_row(memory)
    if row is None or not _current(memory, row):
        return plain_count(memory)
    conn = memory.store.conn
    with memory.store._lock, conn:
        for r in conn.execute("SELECT memory_id, key_ref FROM anchor_key WHERE key_ref != 'destroyed' "
                              "AND substr(key_ref, 1, 3) NOT IN ('w1:', 'w2:')").fetchall():
            conn.execute("UPDATE anchor_key SET key_ref = ? WHERE memory_id = ?",
                         (wrap(memory, r["memory_id"], bytes.fromhex(r["key_ref"])), r["memory_id"]))
    return plain_count(memory)


def old_vaults(memory) -> list:
    """Прежние пароли, под которыми ещё лежат ключи из восстановленной копии."""
    if memory.store.one("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'key_vault_old'") is None:
        return []
    return list(memory.store.query("SELECT * FROM key_vault_old WHERE moved_at = '' ORDER BY created_at DESC"))


def adopt_old(memory, old_passphrase: str) -> int:
    """Перенести ключи, закрытые прежним паролем, под нынешний. Возвращает, сколько перенесено."""
    new_kek = _kek(memory)
    for row in old_vaults(memory):
        n, r, p = _parse_scrypt(row["kdf"])
        kek = _derive(old_passphrase, bytes.fromhex(row["salt_hex"]), int(n), int(r), int(p))
        check = bytes.fromhex(row["check_hex"])
        try:
            AESGCM(kek).decrypt(check[:12], check[12:], _CHECK_AAD)
        except InvalidTag:
            continue
        conn, moved = memory.store.conn, 0
        with memory.store._lock, conn:
            here = set(_tables(conn))
            for table, column, keys, label in _WRAPPED:
                if table not in here:
                    continue
                for rec in conn.execute(f"SELECT * FROM {table} WHERE substr({column}, 1, 3) IN ('w1:', 'w2:')").fetchall():
                    mark, blob = str(rec[column])[:3], bytes.fromhex(str(rec[column])[3:])
                    rec_keys = rec.keys() if hasattr(rec, "keys") else ()
                    uid = str(rec["user_id"]) if ("user_id" in rec_keys and rec["user_id"]) else str(getattr(memory, "user_id", "") or "default")
                    aad = f"padam-key-v2|{uid}|{label(rec)}".encode("utf-8") if mark == "w2:" else _aad(label(rec))
                    try:
                        raw = AESGCM(kek).decrypt(blob[:12], blob[12:], aad)
                    except InvalidTag:
                        continue            # уже под нынешним паролем
                    nonce = secrets.token_bytes(12)
                    conn.execute(f"UPDATE {table} SET {column} = ? WHERE " + " AND ".join(f"{c} = ?" for c in keys),
                                 (mark + (nonce + AESGCM(new_kek).encrypt(nonce, raw, aad)).hex(), *(rec[c] for c in keys)))
                    moved += 1
            conn.execute("UPDATE key_vault_old SET moved_at = ? WHERE salt_hex = ?", (now_iso(), row["salt_hex"]))
        return moved
    raise WrongPassphrase(t("этим паролем в восстановленной копии ничего не закрыто",
                            "nothing in the restored backup is closed with this passphrase"))


# Всё, что заворачивается паролем ключей: таблица, столбец, столбцы ключа строки, подпись обёртки. Новый столбец без строки
# здесь останавливает смену пароля (см. _unknown_wrapped), а не теряется молча.
_WRAPPED = (
    ("anchor_key", "key_ref", ("memory_id",), lambda r: str(r["memory_id"])),
    ("connector_state", "token_enc", ("provider", "user_id"), lambda r: f"connector:{r['provider']}"),
    ("owner_wallet_secrets", "secret_enc", ("wallet_id",), lambda r: f"wallet:{r['wallet_id']}"),
    ("sync_identity", "sk_enc", ("user_id",), lambda r: f"sync_identity:{r['device_id']}"),
    ("sync_ratchet_state", "send_chain_hex", ("user_id", "peer_device_id"), lambda r: f"ratchet:{r['peer_device_id']}:send"),
    ("sync_ratchet_state", "recv_chain_hex", ("user_id", "peer_device_id"), lambda r: f"ratchet:{r['peer_device_id']}:recv"),
)


def _tables(conn) -> list[str]:
    return [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND sql IS NOT NULL")]


def _unknown_wrapped(conn) -> list[str]:
    known = {(t_, c) for t_, c, _, _ in _WRAPPED}
    out = []
    for name in _tables(conn):
        for col in conn.execute(f'PRAGMA table_info("{name}")').fetchall():
            if not re.search(r"(_enc|_ref|secret|wrapped|sealed)", str(col[1])) or (name, col[1]) in known:
                continue
            if conn.execute(f'SELECT 1 FROM "{name}" WHERE substr("{col[1]}", 1, 3) IN (\'w1:\', \'w2:\') LIMIT 1').fetchone():
                out.append(f"{name}.{col[1]}")
    return out


def rekey(memory, old_passphrase: str, new_passphrase: str) -> int:
    """Сменить пароль: развернуть старым, завернуть новым — одной транзакцией. Возвращает число ключей записей.

    25.12.2026: перекладывались только ключи записей, а токены коннекторов, секреты кошельков и ключ обмена между
    устройствами оставались под прежним паролем, и после смены их нельзя было открыть. Теперь переносится всё, а чего
    смена не знает, из-за того она отказывает до первой записи. Чтение и запись идут под одним замком базы.
    """
    if not str(new_passphrase or "").strip():
        raise KeyVaultError(t("пустой пароль не защищает ключи", "an empty passphrase protects nothing"))
    if old_passphrase is None or not str(old_passphrase):
        raise WrongPassphrase(t("пароль не подходит к этой базе", "the passphrase does not match this database"))
    было = getattr(memory, "_kek", None), getattr(memory, "_kek_salt", None)
    memory._kek = None      # уже открытое хранилище не повод принять любой «прежний» пароль
    try:
        открыто = unlock(memory, old_passphrase)
    except KeyVaultError:
        memory._kek, memory._kek_salt = было
        raise
    if not открыто:
        raise KeyVaultError(t("защита паролем не включена", "passphrase protection is not on"))
    old_salt = memory._kek_salt
    salt = secrets.token_bytes(16)
    new_kek = bytearray(_derive(new_passphrase, salt))
    new_kek_bytes = bytes(new_kek)
    нонс = secrets.token_bytes(12)
    check = нонс + AESGCM(new_kek_bytes).encrypt(нонс, _CHECK_PLAIN, _CHECK_AAD)
    conn = memory.store.conn
    ключей = 0
    with memory.store._lock:  # 16.10.2026: то же соединение делят потоки REST-сервера
        if conn.in_transaction:
            conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT salt_hex FROM key_vault WHERE id = 1").fetchone()
            if row is None or row[0] != old_salt:
                raise KeyVaultError(t("пароль только что сменила другая программа", "another program has just changed the passphrase"))
            чужие = _unknown_wrapped(conn)
            if чужие:
                raise KeyVaultError(t(f"не знаю, как перенести {', '.join(чужие)}: пароль не сменён",
                                      f"cannot carry over {', '.join(чужие)}: the passphrase was not changed"))
            есть = set(_tables(conn))
            for table, column, keys, label in _WRAPPED:
                if table not in есть:
                    continue
                for r in conn.execute(f"SELECT * FROM {table} WHERE substr({column}, 1, 3) IN ('w1:', 'w2:')").fetchall():
                    подпись, прежний = label(r), str(r[column])
                    try:
                        сырой = read_form(memory, подпись, прежний)
                    except KeyVaultError:
                        if table != "owner_wallet_secrets":
                            raise
                        continue      # до 0.9.7 секрет, завёрнутый ключом базы, носил ту же метку w1: пароль к нему не относится
                    if прежний.startswith("w2:"):
                        r_keys = r.keys() if hasattr(r, "keys") else ()
                        uid = str(r["user_id"]) if ("user_id" in r_keys and r["user_id"]) else str(getattr(memory, "user_id", "") or "default")
                        метка, aad = "w2:", f"padam-key-v2|{uid}|{подпись}".encode("utf-8")
                    else:
                        метка, aad = PREFIX, _aad(подпись)
                    nonce = secrets.token_bytes(12)
                    новый = метка + (nonce + AESGCM(new_kek_bytes).encrypt(nonce, сырой, aad)).hex()
                    conn.execute(f"UPDATE {table} SET {column} = ? WHERE " + " AND ".join(f"{c} = ?" for c in keys),
                                 (новый, *(r[c] for c in keys)))
                    ключей += table == "anchor_key"
            conn.execute("UPDATE key_vault SET salt_hex = ?, kdf = ?, check_hex = ? WHERE id = 1",
                         (salt.hex(), f"scrypt:{SCRYPT_N}:{SCRYPT_R}:{SCRYPT_P}", check.hex()))
            conn.commit()
        except BaseException:
            conn.rollback()
            for i in range(len(new_kek)):
                new_kek[i] = 0
            raise
        memory._kek, memory._kek_salt = new_kek, salt.hex()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.execute("VACUUM")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return ключей


def audit_vault_posture(memory) -> dict:
    """Безопасная диагностика состояния хранилища ключей без раскрытия паролей и секретов."""
    row = _vault_row(memory)
    enabled = row is not None
    unlocked = bool(enabled and _current(memory, row))
    plain_keys = plain_count(memory)
    w1_row = memory.store.one("SELECT COUNT(*) AS n FROM anchor_key WHERE substr(key_ref, 1, 3) = 'w1:'")
    w2_row = memory.store.one("SELECT COUNT(*) AS n FROM anchor_key WHERE substr(key_ref, 1, 3) = 'w2:'")
    unknown = _unknown_wrapped(memory.store.conn)
    return {
        "ok": True,
        "enabled": enabled,
        "unlocked": unlocked,
        "kdf": str(row["kdf"]) if row is not None else "none",
        "plain_keys_count": int(plain_keys),
        "w1_keys_count": int(w1_row["n"]) if w1_row else 0,
        "w2_keys_count": int(w2_row["n"]) if w2_row else 0,
        "unknown_wrapped_tables": list(unknown),
        "posture": "hardened" if (enabled and plain_keys == 0 and not unknown) else ("needs_wrap" if plain_keys > 0 else "unencrypted"),
    }
