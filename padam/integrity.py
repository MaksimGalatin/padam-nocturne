# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""Подпись владельца на записях о личности и предпочтениях.

Зачем: identity и preference не затухают, поэтому подменённая запись живёт вечно. PADAM уже
не даёт агенту менять их через MCP, но запись в файл базы можно сделать и в обход PADAM —
другим процессом, другим MCP-сервером с доступом к SQLite, вручную. Подпись отличает то,
что внёс владелец через PADAM, от вставленного мимо него: в выдаче такая запись помечается.

Ключ — 32 случайных байта в файле рядом с базой (права 0600 на POSIX). Это защита от записи
в обход PADAM, а не от того, кто уже читает ваши файлы: у него будет и ключ. При первом
создании ключа подписываются все действующие записи этих видов: они были внесены до подписи,
и PADAM считает их своими (доверие при первом использовании).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path

from . import config

# 18.11.2026: кэш живёт на самом объекте хранилища, а не в словаре по id(): Python выдаёт тот же id новому объекту
# после сборки мусора, и новая база наследовала состояние умершей (Совет видел «цепь стёрта»).


def key_path(store) -> Path | None:
    if str(store.path) == ":memory:":
        return None
    return store.path.with_name(store.path.name + ".owner.key")


def owner_key(store) -> tuple[bytes, bool]:
    """(ключ, создан_сейчас)."""
    путь = key_path(store)
    if путь is None:
        if "_padam_owner_key_mem" not in store.__dict__:
            store.__dict__["_padam_owner_key_mem"] = secrets.token_bytes(32)
            return store.__dict__["_padam_owner_key_mem"], True
        return store.__dict__["_padam_owner_key_mem"], False
    if путь.exists():
        текст = путь.read_text(encoding="ascii").strip()
        ключ = _распечатать(текст)
        if len(ключ) != 32:
            raise ValueError(f"owner key file is damaged ({len(ключ)} of 32 bytes): {путь}; restore it from a backup")
        if _печать_включена() and not текст.startswith("dpapi:"):
            _записать_ключ(путь, ключ)                # открытый ключ запечатывается на месте по желанию владельца
        return ключ, False
    ключ = secrets.token_bytes(32)
    _записать_ключ(путь, ключ)
    return ключ, True


def replace_owner_key(memory, ключ: bytes) -> None:
    """Ставит ключ владельца из копии. Файлы ключей этого компьютера (узел сети, маяк) перешифровываются под него же:
    раньше после восстановления копии с другого компьютера они не открывались и вкладка «Заработок» падала."""
    путь = key_path(memory.store)
    if путь is None:
        return
    from . import live_mesh, phoenix_beacon
    свои = []
    for файл, читать, писать in ((live_mesh._node_key_path(memory.store), live_mesh._load_node_secrets, live_mesh._save_node_secrets),
                                 (phoenix_beacon._beacon_key_path(memory.store), phoenix_beacon._read_key, phoenix_beacon._write_key)):
        if файл is not None and файл.exists():
            свои.append((писать, читать(memory)))
    _записать_ключ(путь, ключ)
    for писать, секрет in свои:
        if секрет:
            писать(memory, секрет)


def set_aside(файл: Path) -> Path:
    """Файл не открывается нынешним ключом: он не стирается, а откладывается рядом."""
    from datetime import datetime, timezone
    новое = файл.with_name(f"{файл.name}.unreadable_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}")
    os.replace(файл, новое)
    return новое


# 14.12.2026 (документы 12–13.12, «Evil Maid / холодный диск»): на Windows ключ владельца можно запечатать DPAPI
# (PADAM_OWNER_KEY_SEAL=dpapi). Тогда файл ключа расшифровывается только этой учётной записью этого компьютера:
# копия папки с базой на чужом диске ключа не даёт. Запечатанный ключ читается всегда, включать — по желанию.

def _печать_включена() -> bool:
    import sys
    return sys.platform == "win32" and os.environ.get("PADAM_OWNER_KEY_SEAL", "").strip().lower() == "dpapi"


def _распечатать(текст: str) -> bytes:
    if текст.startswith("dpapi:"):
        import base64
        from . import hardware_seal
        return hardware_seal._dpapi_unprotect(base64.b64decode(текст[6:]))
    return bytes.fromhex(текст)


def _записать_ключ(путь: Path, ключ: bytes) -> None:
    прежнее = путь.read_text(encoding="ascii") if путь.exists() else None
    if _печать_включена():
        import base64
        from . import hardware_seal
        путь.write_text("dpapi:" + base64.b64encode(hardware_seal._dpapi_protect(ключ)).decode("ascii"), encoding="ascii")
        if _распечатать(путь.read_text(encoding="ascii").strip()) != ключ:   # не читается обратно — вернуть прежнее
            путь.write_text(прежнее if прежнее is not None else ключ.hex(), encoding="ascii")
    else:
        врем = путь.with_name(f"{путь.name}.{os.getpid()}.tmp")
        врем.write_text(ключ.hex(), encoding="ascii")
        os.replace(врем, путь)
    if os.name == "posix":
        try:
            os.chmod(путь, 0o600)
        except OSError:
            pass


def _размыта_граница(*поля) -> bool:
    """Внутри поля стоит сам разделитель подписи: по склейке уже не понять, где кончается одно поле и начинается другое."""
    return any("\x1f" in str(п) for п in поля if п is not None)


def _hmac_v3(key: bytes, часть: str, *поля) -> str:
    """Подпись списка полей в JSON: разделитель внутри поля экранируется, граница однозначна."""
    msg = json.dumps(["padam-owner-v3", часть, *(str(п) for п in поля)], ensure_ascii=True).encode("ascii")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _core_hmac(key: bytes, memory_id: str, kind: str, content: str) -> str:
    msg = "\x1f".join((str(memory_id), str(kind), str(content or ""))).encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _full_hmac(
    key: bytes,
    memory_id: str,
    kind: str,
    content: str,
    scope: str,
    user_id: str,
    created_at: str,
    status: str,
) -> str:
    msg = "\x1f".join(
        ("v2", str(memory_id), str(kind), str(content or ""), str(scope or "global"), str(user_id or ""), str(created_at or ""), str(status or "active"))
    ).encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def sign(
    key: bytes,
    memory_id: str,
    kind: str,
    content: str,
    *,
    scope: str | None = None,
    user_id: str | None = None,
    created_at: str | None = None,
    status: str | None = None,
) -> str:
    if _размыта_граница(memory_id, kind, content, scope, user_id, created_at, status):
        # 22.12.2026: сдвиг границы между соседними полями оставлял подпись верной.
        return "v3:{}:{}".format(
            _hmac_v3(key, "core", memory_id, kind, content or ""),
            _hmac_v3(key, "full", memory_id, kind, content or "", scope or "global", user_id or "",
                     created_at or "", status or "active"))
    core = _core_hmac(key, memory_id, kind, content)
    if scope is None and user_id is None and created_at is None and status is None:
        return core
    full = _full_hmac(
        key,
        memory_id,
        kind,
        content,
        scope if scope is not None else "global",
        user_id if user_id is not None else "",
        created_at if created_at is not None else "",
        status if status is not None else "active",
    )
    return f"v2:{core}:{full}"


def _row_keys(row) -> set[str]:
    if isinstance(row, dict):
        return set(row.keys())
    if hasattr(row, "keys"):
        return set(row.keys())
    return set()


def valid(key: bytes, row, *, require_context: bool = False) -> bool:
    keys = _row_keys(row)
    подпись = str(row["owner_sig"] or "") if "owner_sig" in keys else ""
    if not подпись or not подпись.isascii():          # нелатинская «подпись» роняла compare_digest
        return False
    rid = row["id"]
    rkind = row["kind"]
    rcontent = row["content"]
    контекст = {"scope", "user_id", "created_at", "status"}
    размыта = _размыта_граница(rid, rkind, rcontent, *(row[к] for к in контекст if к in keys))
    if размыта or подпись.startswith("v3:"):
        parts = подпись.split(":")
        if len(parts) != 3 or parts[0] != "v3":
            return False
        if not hmac.compare_digest(parts[1], _hmac_v3(key, "core", rid, rkind, rcontent or "")):
            return False
        if not контекст <= keys:
            return not require_context
        return hmac.compare_digest(parts[2], _hmac_v3(
            key, "full", rid, rkind, rcontent or "", row["scope"] or "global", row["user_id"] or "",
            row["created_at"] or "", row["status"] or "active"))
    if подпись.startswith("v2:"):
        parts = подпись.split(":", 2)
        if len(parts) != 3:
            return False
        _, core_sig, full_sig = parts
        if not hmac.compare_digest(core_sig, _core_hmac(key, rid, rkind, rcontent)):
            return False
        has_all_ctx = {"scope", "user_id", "created_at", "status"} <= keys
        if not has_all_ctx:
            if require_context:
                return False
            # Для старых SELECT-запросов (4 колонки) при require_context=False проверяем базовый core HMAC,
            # а если хоть часть контекста есть (напр. scope), требуем совпадения хотя бы доступного — нет, полная проверка требует всех 4.
            return True
        expected_full = _full_hmac(
            key,
            rid,
            rkind,
            rcontent,
            row["scope"],
            row["user_id"],
            row["created_at"],
            row["status"],
        )
        return hmac.compare_digest(full_sig, expected_full)

    if require_context:
        # Запись со старой v1-подписью без привязки к scope/user_id/created_at/status
        return hmac.compare_digest(подпись, _core_hmac(key, rid, rkind, rcontent))
    return hmac.compare_digest(подпись, _core_hmac(key, rid, rkind, rcontent))


def protected(kind: str) -> bool:
    return kind in config.PROTECTED_KINDS
