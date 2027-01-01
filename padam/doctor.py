# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Глубокий аудит и безопасное самолечение базы памяти (padam doctor --fix).

Проверяет:
1) PRAGMA integrity_check;
2) согласованность FTS5-индекса (memory_fts);
3) целостность SHA-256 аудит-цепи app_access_event;
4) висячие рёбра memory_link (отсутствующий или отозванный узел);
5) незаполненные битемпоральные метки learned_at.

При fix=True перед любым изменением ОБЯЗАТЕЛЬНО создаёт когнитивный снапшот.
"""
from __future__ import annotations

import time
from typing import Any

from .memory import Memory


def _table_exists(mem: Memory, name: str) -> bool:
    row = mem.store.one(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
        (name,),
    )
    return row is not None


def _check_fts(mem: Memory) -> tuple[bool, str]:
    if not _table_exists(mem, "memory_fts"):
        return True, "no_fts_table"
    try:
        with mem.store._lock:
            mem.store.conn.execute("INSERT INTO memory_fts(memory_fts) VALUES('integrity-check')")
            mem.store.conn.commit()     # проверка индекса начинает запись: без этого база оставалась занятой для других программ
        return True, "ok"
    except Exception as exc:
        mem.store.conn.rollback()
        return False, f"fts_error: {exc}"


def _count_dangling_links(mem: Memory) -> int:
    if not _table_exists(mem, "memory_link"):
        return 0
    row = mem.store.one(
        "SELECT COUNT(*) AS cnt FROM memory_link ml "
        "WHERE NOT EXISTS (SELECT 1 FROM memory m WHERE m.id = ml.src AND m.status != 'revoked') "
        "   OR NOT EXISTS (SELECT 1 FROM memory m WHERE m.id = ml.dst AND m.status != 'revoked')"
    )
    return int(row["cnt"]) if row else 0


def _count_missing_learned_at(mem: Memory) -> int:
    row = mem.store.one(
        "SELECT COUNT(*) AS cnt FROM memory WHERE learned_at IS NULL OR learned_at = ''"
    )
    return int(row["cnt"]) if row else 0


def run_doctor(mem: Memory, *, fix: bool = False) -> dict[str, Any]:
    """Выполняет глубокий аудит базы и при fix=True безопасно исправляет найденные дефекты."""
    with mem.store._lock:
        integrity_row = mem.store.conn.execute("PRAGMA integrity_check").fetchone()
        quick_row = mem.store.conn.execute("PRAGMA quick_check").fetchone()
        jmode_row = mem.store.conn.execute("PRAGMA journal_mode").fetchone()
        wal_auto_row = mem.store.conn.execute("PRAGMA wal_autocheckpoint").fetchone()
    integrity_val = str(integrity_row[0]) if integrity_row else "unknown"
    integrity_ok = integrity_val.lower() == "ok"
    quick_val = str(quick_row[0]) if quick_row else "unknown"
    quick_ok = quick_val.lower() == "ok"
    journal_mode = str(jmode_row[0]).lower() if jmode_row else "unknown"
    wal_autocheckpoint = int(wal_auto_row[0]) if wal_auto_row and wal_auto_row[0] is not None else 0

    fts_ok, fts_detail = _check_fts(mem)

    audit_chain: dict[str, Any] = {"ok": True, "checked": 0}
    if _table_exists(mem, "app_access_event"):
        from . import app_acl
        audit_chain = app_acl.verify_audit_chain(mem.store)

    from . import config
    dangling_links = _count_dangling_links(mem)
    missing_learned_at = _count_missing_learned_at(mem)
    bitemporal_on = config.mcp_bitemporal_enabled()
    audit_ok = bool(audit_chain.get("valid", audit_chain.get("ok", True)))

    needs_fix = (not fts_ok) or (dangling_links > 0) or (missing_learned_at > 0)
    snapshot_id: str | None = None
    actions: list[str] = []

    if fix and needs_fix:
        snap = mem.snapshot(
            name=f"pre-doctor-fix-{int(time.time())}",
            note="auto-snapshot before padam doctor --fix",
        )
        snapshot_id = snap.get("snapshot_id") or snap.get("id")

        if not fts_ok and _table_exists(mem, "memory_fts"):
            with mem.store._lock:
                mem.store.conn.execute("INSERT INTO memory_fts(memory_fts) VALUES('rebuild')")
                mem.store.conn.commit()
            actions.append("rebuilt_memory_fts")
            fts_ok, fts_detail = _check_fts(mem)

        if dangling_links > 0 and _table_exists(mem, "memory_link"):
            mem.store.execute(
                "DELETE FROM memory_link "
                "WHERE NOT EXISTS (SELECT 1 FROM memory m WHERE m.id = memory_link.src AND m.status != 'revoked') "
                "   OR NOT EXISTS (SELECT 1 FROM memory m WHERE m.id = memory_link.dst AND m.status != 'revoked')"
            )
            actions.append(f"removed_dangling_links:{dangling_links}")
            dangling_links = _count_dangling_links(mem)

        if missing_learned_at > 0:
            mem.store.execute(
                "UPDATE memory SET learned_at = created_at WHERE learned_at IS NULL OR learned_at = ''"
            )
            actions.append(f"backfilled_learned_at:{missing_learned_at}")
            missing_learned_at = _count_missing_learned_at(mem)

    issues_found = (
        (0 if integrity_ok else 1)
        + (0 if quick_ok else 1)
        + (0 if fts_ok else 1)
        + (0 if audit_ok else 1)
        + (1 if dangling_links > 0 else 0)
    )

    return {
        "ok": issues_found == 0,
        "issues_count": issues_found,
        "fix_applied": bool(fix and actions),
        "snapshot_id": snapshot_id,
        "actions": actions,
        "checks": {
            "sqlite_integrity": {"ok": integrity_ok, "result": integrity_val},
            "sqlite_quick_check": {"ok": quick_ok, "result": quick_val},
            "journal_mode": journal_mode,
            "wal_autocheckpoint": wal_autocheckpoint,
            "fts5": {"ok": fts_ok, "detail": fts_detail},
            "app_access_audit_chain": audit_chain,
            "dangling_links": dangling_links,
            "missing_learned_at": missing_learned_at,
        },
    }


def health_report(mem: Memory, *, truncate_wal: bool = False) -> dict[str, Any]:
    """Собирает единый отчёт здоровья базы, размеров файлов и журналов (с опцией TRUNCATE WAL)."""
    from pathlib import Path
    from . import __version__, audit_chain as _ac

    db_path = Path(str(mem.store.path)) if str(mem.store.path) != ":memory:" else None
    wal_truncated = False
    if truncate_wal and db_path is not None:
        with mem.store._lock:
            try:
                mem.store.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
                wal_truncated = True
            except Exception:
                wal_truncated = False

    def _fsize(p: Path | None) -> int:
        try:
            return int(p.stat().st_size) if p and p.exists() else 0
        except OSError:
            return 0

    wal_path = Path(f"{db_path}-wal") if db_path else None
    shm_path = Path(f"{db_path}-shm") if db_path else None

    deep = run_doctor(mem, fix=False)
    indexes = mem.store.verify_indexes()
    mem_audit = _ac.verify_audit_chain(mem)
    stats = mem.stats()
    return {
        "ok": bool(deep["ok"] and indexes["ok"] and mem_audit.get("ok", True)),
        "version": __version__,
        "db_path": str(db_path) if db_path else ":memory:",
        "files": {
            "db_bytes": _fsize(db_path),
            "wal_bytes": _fsize(wal_path),
            "shm_bytes": _fsize(shm_path),
            "wal_truncated": wal_truncated,
        },
        "indexes": indexes,
        "memory_audit_chain": mem_audit,
        "doctor": deep,
        "stats": stats,
    }


def run_full_doctor_and_privacy_report(
    mem: Memory,
    *,
    fix: bool = False,
    truncate_wal: bool = False,
) -> dict[str, Any]:
    """Объединённый чек-ап: глубокий аудит БД, опциональное автолечение и срез приватности."""
    from . import privacy_inventory

    doc_after_fix = run_doctor(mem, fix=fix) if fix else None
    rep = health_report(mem, truncate_wal=truncate_wal)
    priv = privacy_inventory.export_redacted_summary(mem)
    return {
        "ok": bool(rep["ok"] and priv["ok"]),
        "health": rep,
        "fix_report": doc_after_fix,
        "privacy": priv,
    }
