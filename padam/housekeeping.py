# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Ежедневное хозяйство, которое идёт само, пока открыта любая программа PADAM (23.12.2026).

Прежде расписание резервных копий только хранилось: Студия показывала «каждые 24 часа», а запускать копию по часам
было некому. Теперь один фоновый поток раз в час смотрит, что пора сделать:

* копия памяти — зашифрована, прочитана обратно и сверена;
* свежая самопроверка Guard, если прошлой больше суток.

Если открыто несколько программ на одной базе, работу делает одна: дело занимается одной записью в базе.
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import settings_store

FIRST_TICK_S = 60.0
EVERY_S = 3600.0
MAX_AUTO_TOTAL_BYTES = 5 * 1024 ** 3


def _claim(memory: Any, key: str, now: float, period_s: float) -> bool:
    """True, если дело пора сделать и его взяла именно эта программа (одна запись в базе, без гонки)."""
    settings_store._ensure(memory.store)
    with memory.store._lock:
        cur = memory.store.conn.execute(
            "INSERT INTO padam_setting (user_id, key, value, updated_at, actor) VALUES (?, ?, ?, ?, 'housekeeping') "
            "ON CONFLICT(user_id, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at "
            "WHERE CAST(padam_setting.value AS REAL) <= ? OR CAST(padam_setting.value AS REAL) > ?",   # часы уходили вперёд
            (memory.user_id, key, repr(now), datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="seconds"),
             now - period_s, now + 60))
        memory.store.conn.commit()
        return cur.rowcount == 1


def backup_folder(memory: Any) -> Path:
    p = Path(memory.store.path)
    return p.parent / "backups_321" / p.stem


def backup_plan(memory: Any) -> dict[str, Any]:
    """Что сделает автоматическая копия и почему может не сделать. Место на диске важнее числа копий."""
    from . import studio_power
    cfg = studio_power.get_backup_schedule(memory)
    path = str(memory.store.path)
    out = {"enabled": bool(cfg["enabled"]), "interval_hours": int(cfg["interval_hours"]), "keep_last": int(cfg["keep_last"]),
           "folder": cfg["target_dir"], "last_at": cfg["last_backup_at"], "last_ok": bool(cfg["last_drill_ok"]), "reason": ""}
    if os.environ.get("PADAM_AUTO_BACKUP", "").strip() == "0":
        return {**out, "enabled": False, "reason": "PADAM_AUTO_BACKUP=0"}
    if path == ":memory:" or not out["enabled"]:
        return {**out, "enabled": False, "reason": "off"}
    out["folder"] = out["folder"] or str(backup_folder(memory))
    try:
        size = max(1, os.path.getsize(path))
        parent = Path(out["folder"])
        while not parent.exists() and parent != parent.parent:
            parent = parent.parent
        free = shutil.disk_usage(parent).free
    except OSError as exc:
        return {**out, "enabled": False, "reason": f"disk_probe_error:{type(exc).__name__}"}
    out["free_bytes"] = int(free)
    out["db_bytes"] = int(size)
    if free < size * 5 + 1024 ** 3:
        return {**out, "enabled": False, "reason": "disk_almost_full"}
    out["keep_last"] = max(1, min(out["keep_last"], int(min(MAX_AUTO_TOTAL_BYTES, free * 0.1) // size) or 1))
    return out


def run_backup_if_due(memory: Any, *, now: float | None = None) -> dict[str, Any] | None:
    from . import studio_power
    now = time.time() if now is None else now
    plan = backup_plan(memory)
    if not plan["enabled"]:
        return None
    period = plan["interval_hours"] * 3600.0
    if plan["last_at"]:
        try:
            if 0 <= now - datetime.fromisoformat(plan["last_at"].replace("Z", "+00:00")).timestamp() < period:   # дата из будущего не в счёт
                return None
        except ValueError:
            pass
    if not _claim(memory, "housekeeping_backup", now, min(period, 6 * 3600.0)):
        return None
    return studio_power.run_scheduled_backup_now(memory, target_dir=plan["folder"], keep_last=plan["keep_last"])


def tick(memory: Any, *, now: float | None = None) -> dict[str, Any]:
    """Один проход. Сбой одного дела не отменяет остальных и не роняет программу."""
    from . import guard_runtime
    now = time.time() if now is None else now
    done: dict[str, Any] = {}
    jobs = {
        "backup": lambda: run_backup_if_due(memory, now=now),
        "guard_test": lambda: guard_runtime.run_test(memory, where="daily")["ok"]
        if guard_runtime.is_on(memory) and _claim(memory, "housekeeping_guard", now, 86400.0) else None,
    }
    for name, job in jobs.items():
        try:
            done[name] = job()
        except sqlite3.ProgrammingError:
            raise                                     # база закрыта — программа завершается
        except Exception as exc:
            done[name] = f"{type(exc).__name__}: {exc}"[:200]
            try:
                from . import audit_chain
                audit_chain.append_audit(memory, "housekeeping_failed", {"job": name, "error": type(exc).__name__},
                                         agent_id="housekeeping")
            except Exception:
                pass
    return done


_running: set[str] = set()
_lock = threading.Lock()


def start(memory: Any, *, first_s: float = FIRST_TICK_S, every_s: float = EVERY_S) -> threading.Thread | None:
    key = str(memory.store.path)
    with _lock:
        if key in _running or key == ":memory:":
            return None
        _running.add(key)

    def loop() -> None:
        pause = first_s
        try:
            while True:
                time.sleep(pause)
                tick(memory)
                pause = every_s
        except Exception:
            pass
        finally:
            with _lock:
                _running.discard(key)

    th = threading.Thread(target=loop, name="padam-housekeeping", daemon=True)
    th.start()
    return th


def run_full_maintenance_audit(memory: Any) -> dict[str, Any]:
    """Сводный аудит автоматического обслуживания: план бэкапов 3-2-1, свежесть кода и статус Guard."""
    from . import code_freshness, guard_runtime
    plan = backup_plan(memory)
    fresh = code_freshness.status()
    guard_on = bool(guard_runtime.is_on(memory))
    return {
        "ok": True,
        "backup_plan": plan,
        "code_freshness": fresh,
        "guard_enabled": guard_on,
        "stale_code_needs_restart": bool(fresh.get("stale")),
    }
