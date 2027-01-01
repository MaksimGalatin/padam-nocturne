# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Перешифровка сохранённых секретов при смене ключа владельца.

Восстановление копии ставит ключ владельца из неё, а подключения, кошельки, почта и площадки остаются нынешними
(restore_guard). Они зашифрованы прежним ключом: без перешифровки токены и секреты закрывались навсегда, а программа
отвечала «настройки остались нынешними» (25.12.2026).
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

_COLUMN = re.compile(r"_enc$|secret|credential")


class _Key:
    """Ключ владельца без базы: им пользуются те же функции шифрования, что и в работе."""

    path = ":memory:"

    def __init__(self, key: bytes) -> None:
        self.store = self
        self.user_id = ""
        self._padam_owner_key_mem = key

    def one(self, *_a: Any) -> None:       # пароля ключей у голого ключа нет
        return None

    def script(self, *_a: Any) -> None:
        return None


def _open_wallet(key: _Key, wallet_id: str, value: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    raw = bytes.fromhex(value[3:])
    aes = hashlib.sha256(b"padam-owner-wallet-v1|" + key._padam_owner_key_mem).digest()
    return AESGCM(aes).decrypt(raw[:12], raw[12:], wallet_id.encode("utf-8")).decode("utf-8")


def _labelled(table: str, row: dict) -> tuple[str, Any, Any]:
    """(имя для человека, открыть, закрыть) для записи с меткой k1."""
    from . import family_admin, pqc_sync
    from .connectors import base
    if table == "connector_state":
        name = str(row["provider"])
        return name, lambda k, v: base.decrypt_token(k, name, v), lambda k, v: base.encrypt_token(k, name, v)
    if table == "owner_wallet_secrets":
        name = str(row["wallet_id"])
        return name, lambda k, v: _open_wallet(k, name, v), lambda k, v: family_admin._wrap_wallet_secret(k, name, v)
    if table == "shield_webhook_config":
        from . import siem_webhook
        name = f"webhook:{row.get('user_id', 'default')}"
        def _w_open(k, v):
            k.user_id = str(row.get("user_id") or "default")
            return siem_webhook._unwrap_webhook_secret(k, v) or (_ for _ in ()).throw(ValueError("bad webhook hmac key"))
        def _w_seal(k, v):
            k.user_id = str(row.get("user_id") or "default")
            return siem_webhook._wrap_webhook_secret(k, v)
        return name, _w_open, _w_seal
    name = f"sync_identity:{row['device_id']}"
    return name, lambda k, v: pqc_sync._unwrap_secret(k, name, v), lambda k, v: pqc_sync._wrap_secret(k, name, v)


def _move(value: str, was: _Key, now: _Key, opener: Any, sealer: Any) -> str | None:
    """Новое значение; None — уже открывается новым ключом. Не открылось ни одним — ошибка."""
    try:
        opener(now, value)
        return None
    except Exception:  # noqa: BLE001 — закрыто прежним ключом
        return sealer(now, opener(was, value))


def carry(con: Any, was_key: bytes, now_key: bytes) -> list[str]:
    """Перешифровать всё, что закрыто ключом владельца. Возвращает имена того, что открыть не удалось."""
    if was_key == now_key:
        return []
    from . import freelance_autonomy
    from .shield import secret_broker
    was, now = _Key(was_key), _Key(now_key)
    lost: list[str] = []
    con.execute("SAVEPOINT reseal")
    try:
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND sql IS NOT NULL").fetchall()]
        for table in tables:
            info = [(r[1], r[5]) for r in con.execute(f'PRAGMA table_info("{table}")').fetchall()]
            for col in (name for name, _pk in info if _COLUMN.search(name)):
                sealed = con.execute(f'SELECT rowid AS _rid, * FROM "{table}" WHERE substr("{col}", 1, 3) IN (\'k1:\', \'w1:\') '
                                     f'OR substr("{col}", 1, 8) = \'aesgcm1:\'').fetchall()
                for raw in sealed:
                    raw = tuple(raw)
                    row = dict(zip([name for name, _pk in info], raw[1:]))
                    value = str(row[col])
                    if value.startswith("w1:") and table != "owner_wallet_secrets":
                        continue
                    if value.startswith("aesgcm1:"):
                        name = next((str(row[c]) for c in ("email", "store_type", "platform_id", "platform", "name") if row.get(c)), table)
                        opener, sealer = freelance_autonomy._unseal_secret, freelance_autonomy._seal_secret
                    elif table in ("connector_state", "owner_wallet_secrets", "sync_identity", "shield_webhook_config"):
                        name, opener, sealer = _labelled(table, row)
                    else:
                        lost.append(f"{table}.{col}")
                        continue
                    try:
                        fresh = _move(value, was, now, opener, sealer)
                    except Exception:  # noqa: BLE001 — чужой ключ или повреждение: называем, а не роняем восстановление
                        lost.append(name)
                        continue
                    if fresh is not None:
                        con.execute(f'UPDATE "{table}" SET "{col}" = ? WHERE rowid = ?', (fresh, raw[0]))
        if "shield_secret_broker" in tables:
            for row in con.execute("SELECT user_id, name, nonce_hex, ciphertext_b64, mac_hex FROM shield_secret_broker").fetchall():
                uid, name, nonce, ct, mac = tuple(row)
                aad = f"padam-broker-v1|{uid}|{name}".encode("utf-8")
                if secret_broker._decrypt_secret(now_key, nonce, ct, mac, aad) is not None:
                    continue
                plain = secret_broker._decrypt_secret(was_key, nonce, ct, mac, aad)
                if plain is None:
                    lost.append(str(name))
                    continue
                con.execute("UPDATE shield_secret_broker SET nonce_hex = ?, ciphertext_b64 = ?, mac_hex = ? WHERE user_id = ? AND name = ?",
                            (*secret_broker._encrypt_secret(now_key, plain, aad), uid, name))
        con.execute("RELEASE reseal")
    except BaseException:
        con.execute("ROLLBACK TO reseal")
        con.execute("RELEASE reseal")
        raise
    return sorted(set(lost))
