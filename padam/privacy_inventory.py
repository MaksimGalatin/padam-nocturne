# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""N8 дорожной карты Сестры (19.11.2026): опись личных данных — единый ответ на запрос «что вы обо мне храните».

Перечисляет таблицы базы, где есть колонка user_id, и сколько в каждой записей этого человека; где лежит файл
базы и ключ; что по умолчанию уходит с компьютера (ничего — заливка в Arweave только при явном включении).
Выгрузка всех данных — существующий `padam export`, удаление навсегда с квитанцией — `padam forget`."""
from __future__ import annotations

import os


def inventory(memory) -> dict:
    st = memory.store
    tables = []
    status_breakdown: dict[str, int] = {"active": 0, "quarantined": 0, "rejected": 0, "revoked": 0}
    tombstones_count = 0
    with st._lock:
        names = [r[0] for r in st.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '%_fts%'"
        ).fetchall()]
        for n in sorted(names):
            cols = {r[1] for r in st.conn.execute(f'PRAGMA table_info("{n}")').fetchall()}
            if "user_id" not in cols:
                continue
            cnt = st.conn.execute(f'SELECT COUNT(*) FROM "{n}" WHERE user_id = ?', (memory.user_id,)).fetchone()[0]
            if cnt:
                tables.append({"table": n, "rows": int(cnt)})
        if "memory" in names:
            for st_row in st.conn.execute(
                "SELECT status, COUNT(*) FROM memory WHERE user_id = ? GROUP BY status",
                (memory.user_id,),
            ).fetchall():
                key = str(st_row[0] or "active").lower()
                status_breakdown[key] = int(st_row[1] or 0)
            mem_cols = {r[1] for r in st.conn.execute('PRAGMA table_info("memory")').fetchall()}
            if "text_hash" in mem_cols:
                t_row = st.conn.execute(
                    "SELECT COUNT(*) FROM memory WHERE user_id = ? AND text_hash LIKE 't1:%'",
                    (memory.user_id,),
                ).fetchone()
                tombstones_count = int(t_row[0]) if t_row else 0
    return {
        "user_id": memory.user_id,
        "db_path": str(st.path),
        "tables_with_your_data": tables,
        "total_rows": sum(t["rows"] for t in tables),
        "status_breakdown": status_breakdown,
        "tombstoned_fingerprints_count": tombstones_count,
        "leaves_this_computer_by_default": [],
        "optional_outbound": {"arweave_mirror": os.environ.get("ARWEAVE_MIRROR") == "1"},
        "how_to_export": "padam export",
        "how_to_erase": "padam forget <id>  (crypto-shredding with receipt)",
    }


def export_redacted_summary(memory) -> dict:
    """Возвращает компактный паспорт приватности без раскрытия текста записей."""
    inv = inventory(memory)
    sb = inv.get("status_breakdown", {})
    revoked = int(sb.get("revoked", 0))
    tombstoned = int(inv.get("tombstoned_fingerprints_count", 0))
    erasure_ready = (revoked == 0) or (tombstoned >= revoked)
    return {
        "ok": True,
        "user_id": inv["user_id"],
        "tables_count": len(inv["tables_with_your_data"]),
        "total_rows": inv["total_rows"],
        "active_records": int(sb.get("active", 0)),
        "quarantined_records": int(sb.get("quarantined", 0)),
        "revoked_records": revoked,
        "tombstoned_fingerprints_count": tombstoned,
        "zero_telemetry_default": len(inv["leaves_this_computer_by_default"]) == 0,
        "erasure_hygiene_ok": erasure_ready,
    }
