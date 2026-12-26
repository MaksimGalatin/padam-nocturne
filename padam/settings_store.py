# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Настройки владельца, общие для всех программ PADAM на одной базе (23.12.2026).

Прежде выключатели Студии меняли переменные только в её собственном процессе: сервер памяти агента (`padam serve`)
и REST об этом не знали, а после перезапуска Студии выбор пропадал. Владелец видел «Строгий режим: включён»,
а агент работал без него. Теперь выбор лежит в базе рядом с памятью, и каждая программа читает его при запуске и
сразу после изменения.

Правило старшинства для защитных настроек — побеждает СТРОЖАЙШЕЕ из двух: окружения и выбора в Студии. Поэтому
из окна нельзя ослабить то, что задано строгим в окружении, но можно усилить. Для удобств (поиск, модель, профиль)
побеждает окружение, если переменная задана явно.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

from . import config

_DDL = """CREATE TABLE IF NOT EXISTS padam_setting (
    user_id TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'owner',
    PRIMARY KEY (user_id, key)
)"""

BOOL_KEYS = ("guard", "strict", "mcp_review_all", "search_feedback", "rerank", "mask_pii",
             "hold_external", "keep_secrets", "mcp_trust_writes", "chat_autosync")
TEXT_KEYS = ("profile", "ask_model")
# Служебные записи: владелец их не выбирает, их пишет сама программа.
SYSTEM_KEYS = ("guard_last_test", "housekeeping_backup", "housekeeping_guard", "api_token_mark")

# Опасные стороны выключателей: их нельзя сохранить из окна, только задать в окружении.
UNSAFE_VALUES = {"keep_secrets": True, "mcp_trust_writes": True, "hold_external": False}


def _ensure(store: Any) -> None:
    if store.__dict__.get("_padam_setting_ready"):
        return
    with store._lock:
        store.conn.execute(_DDL)
        store.conn.commit()
    store.__dict__["_padam_setting_ready"] = True


def read(memory: Any) -> dict[str, str]:
    """Все сохранённые настройки владельца (ключ → строка)."""
    store = memory.store
    _ensure(store)
    return {r["key"]: r["value"] for r in store.query(
        "SELECT key, value FROM padam_setting WHERE user_id = ?", (memory.user_id,))}


def _env_flag(name: str) -> bool | None:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return None
    return raw.strip().lower() not in ("0", "false", "no", "off")


def _saved(rows: dict[str, str], key: str) -> bool | None:
    v = rows.get(key)
    return None if v is None else v == "1"


def guard_state(rows: dict[str, str]) -> tuple[bool, str]:
    """(включён ли Guard, чем это решено). Строжайшее побеждает; по умолчанию включён."""
    if config.STRICT or _env_flag("PADAM_STRICT"):
        return True, "strict"
    env, saved = _env_flag("PADAM_GUARD"), _saved(rows, "guard")
    if env is None and saved is None:
        return True, "default"
    if env is None:
        return bool(saved), "owner"
    if saved is None:
        return env, "environment"
    return (env or saved), ("environment" if env else "owner")


def _kill_switch_on(memory: Any) -> bool:
    """Стоп-кран держит строгий режим: перемена настроек во время тревоги не должна его ослабить."""
    try:
        row = memory.store.one("SELECT lockdown FROM shield_state WHERE user_id = ?", (memory.user_id,))
        return bool(row and row["lockdown"])
    except Exception:          # таблицы щита ещё нет — значит, и тревоги не было
        return False


def apply(memory: Any, *, force: bool = False) -> bool:
    """Переносит сохранённый выбор владельца в `config` этого процесса. True — если что-то перечитано.

    Дёшево: при неизменной базе это одно чтение PRAGMA data_version. Настройка, которой в базе нет, не трогается.
    """
    store = memory.store
    try:
        stamp = store.stamp()
        if not force and store.__dict__.get("_padam_setting_stamp") == stamp:
            return False
        rows = read(memory)
        store.__dict__["_padam_setting_stamp"] = stamp      # снят ДО чтения: выбор, сохранённый в этот миг, прочтётся в следующий раз
    except Exception:
        # База занята или закрыта: остаются прежние значения, а не значения по умолчанию.
        return False
    if store.__dict__.get("_padam_setting_rows") == rows and not force:
        return False
    store.__dict__["_padam_setting_rows"] = rows

    if any(k in rows for k in ("strict", "mcp_review_all", "hold_external", "keep_secrets", "mcp_trust_writes")):
        strict = bool(_env_flag("PADAM_STRICT")) or bool(_saved(rows, "strict")) or _kill_switch_on(memory)
        config.STRICT = strict
        config.MCP_REVIEW_ALL = strict or bool(_env_flag("PADAM_MCP_REVIEW_ALL")) or bool(_saved(rows, "mcp_review_all"))
        hold_env = _env_flag("PADAM_HOLD_EXTERNAL")
        config.HOLD_EXTERNAL = strict or hold_env is not False or bool(_saved(rows, "hold_external"))
        config.KEEP_SECRETS = (not strict and bool(_env_flag("PADAM_KEEP_SECRETS"))
                               and _saved(rows, "keep_secrets") is not False)
        config.MCP_TRUST_WRITES = (not strict and bool(_env_flag("PADAM_MCP_TRUST_WRITES"))
                                   and _saved(rows, "mcp_trust_writes") is not False)
    if "mask_pii" in rows:
        config.MASK_PII = bool(_env_flag("PADAM_MASK_PII")) or bool(_saved(rows, "mask_pii"))
    if "search_feedback" in rows and _env_flag("PADAM_SEARCH_FEEDBACK") is None:
        config.SEARCH_FEEDBACK = bool(_saved(rows, "search_feedback"))
    if "rerank" in rows and _env_flag("PADAM_RERANK") is None:
        config.RERANK = bool(_saved(rows, "rerank"))
    if rows.get("profile") in config.PROFILES and not os.environ.get("PADAM_PROFILE") \
            and not os.environ.get("PADAM_SHARP_SHARE"):
        config.PROFILE_NAME = rows["profile"]
        config.K_MAX = config.PROFILES[config.PROFILE_NAME]
        config.MAX_HI_SHARE = config.K_MAX
    if "ask_model" in rows and not os.environ.get("PADAM_ASK_MODEL", "").strip():
        config.ASK_MODEL = rows["ask_model"]
    return True


def save(memory: Any, changes: dict[str, Any], *, actor: str = "owner") -> dict[str, str]:
    """Сохраняет выбор владельца и сразу применяет его. Неизвестный ключ и опасная сторона выключателя — отказ."""
    store = memory.store
    _ensure(store)
    clean: dict[str, str] = {}
    for key, value in changes.items():
        if key in BOOL_KEYS:
            flag = bool(value)
            if UNSAFE_VALUES.get(key) is flag:
                raise ValueError(f"{key}: this value weakens protection and can be set only in the environment")
            clean[key] = "1" if flag else "0"
        elif key == "profile":
            if str(value) not in config.PROFILES:
                raise ValueError(f"unknown profile: {value!r}")
            clean[key] = str(value)
        elif key == "ask_model":
            clean[key] = str(value or "").strip()[:120]
        elif key in SYSTEM_KEYS:
            clean[key] = str(value)[:20000]
        else:
            raise ValueError(f"unknown setting: {key!r}")
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with store._lock:
        store.conn.executemany(
            "INSERT INTO padam_setting (user_id, key, value, updated_at, actor) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(user_id, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, "
            "actor = excluded.actor",
            [(memory.user_id, k, v, now, str(actor)[:80]) for k, v in clean.items()])
        store.conn.commit()
        store.writes += 1
    chosen = {k: v for k, v in clean.items() if k not in SYSTEM_KEYS}
    if chosen:
        try:
            from . import audit_chain
            audit_chain.append_audit(memory, "settings_changed", chosen, agent_id=str(actor)[:80])
        except Exception:
            pass
    apply(memory, force=True)
    return read(memory)


def locked_by_environment() -> list[str]:
    """Настройки, которые заданы переменной окружения: в Студии они показаны, но решает окружение."""
    names = {"guard": "PADAM_GUARD", "strict": "PADAM_STRICT", "mcp_review_all": "PADAM_MCP_REVIEW_ALL",
             "search_feedback": "PADAM_SEARCH_FEEDBACK", "rerank": "PADAM_RERANK", "mask_pii": "PADAM_MASK_PII",
             "profile": "PADAM_PROFILE", "ask_model": "PADAM_ASK_MODEL"}
    return [k for k, env in names.items() if os.environ.get(env, "").strip()]
