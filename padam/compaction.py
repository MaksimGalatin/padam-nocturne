# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Иерархическая компакция старых эпизодов (Hierarchical Episode Compaction).

Локально ($0, без облачных LLM) сворачивает старые события (kind='event',
status='active', не карантинные) в плотные обобщённые факты (kind='fact')
со связями `derived` на исходные узлы и переводом исходников в `superseded`
с полной обратимостью по графу.

По умолчанию выключено (PADAM_COMPACTION=0).
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from . import config, safety
from .memory import Memory


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _summarize_events_locally(contents: list[str], scope: str) -> str:
    """Формирует компактную локальную сводку пачки событий без LLM ($0)."""
    seen: set[str] = set()
    points: list[str] = []
    for raw in contents:
        cleaned, _ = safety.redact(str(raw or ""))
        line = " ".join(cleaned.strip().splitlines())
        line = line[:160].strip()
        if not line:
            continue
        key = line.lower()
        if key in seen:
            continue
        seen.add(key)
        points.append(line)
        if len(points) >= 6:
            break
    joined = " ; ".join(points) if points else "compacted episode batch"
    return f"[Compacted {len(contents)} events in {scope}] {joined}"


def compact_events(
    mem: Memory,
    *,
    scope: str | None = None,
    min_age_days: int = 7,
    batch_size: int = 20,
    dry_run: bool = False,
    force: bool = False,
    actor: Any = None,
) -> dict[str, Any]:
    """Сворачивает старые события в обобщённые факты со связями derived."""
    if actor is not None:
        from . import roles as _roles
        _roles.check_write(actor, "fact", None)
    if not force and not config.mcp_compaction_enabled():
        return {
            "enabled": False,
            "compacted_groups": 0,
            "events_superseded": 0,
            "summary_ids": [],
        }

    cutoff = (_utc_now() - timedelta(days=max(0, int(min_age_days)))).isoformat()
    sql = (
        "SELECT id, scope, content, created_at, COALESCE(visibility, 'private') AS visibility, workspace_id, origin FROM memory "
        "WHERE user_id = ? AND kind = 'event' AND status = 'active' "
        "AND (quarantine_reason IS NULL OR quarantine_reason = '') "
        "AND created_at <= ? "
    )
    params: list[Any] = [mem.user_id, cutoff]
    if scope is not None:
        sql += "AND scope = ? "
        params.append(scope)
    sql += "ORDER BY created_at ASC"

    rows = [dict(r) for r in mem.store.query(sql, tuple(params))]
    by_bucket: dict[tuple[str, str, str | None], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        vis_val = str(r.get("visibility") or "private")
        ws_val = r.get("workspace_id")
        by_bucket[(str(r["scope"] or "global"), vis_val, ws_val)].append(r)

    eff_batch = max(2, int(batch_size))
    summary_ids: list[str] = []
    compacted_groups = 0
    events_superseded = 0
    now_iso = _utc_now().isoformat()

    for (sc, vis_val, ws_val), items in by_bucket.items():
        for i in range(0, len(items), eff_batch):
            chunk = items[i : i + eff_batch]
            if len(chunk) < 2:
                continue
            src_ids = [c["id"] for c in chunk]
            summary_text = _summarize_events_locally([c["content"] for c in chunk], sc)
            compacted_groups += 1
            events_superseded += len(chunk)
            if dry_run:
                continue

            # Не понижаем origin внешнего или агентского содержимого до user.
            origins = {str(c.get("origin") or "agent") for c in chunk}
            if "external" in origins:
                sum_origin = "external"
            elif origins == {"user"} and (actor is None or getattr(actor, "is_owner", True)):
                sum_origin = "user"
            else:
                sum_origin = "agent"

            _, sum_id = mem.remember(
                summary_text,
                kind="fact",
                importance=0.6,
                scope=sc,
                origin=sum_origin,
                guarded=sum_origin != "user",
                visibility=vis_val,
                workspace_id=ws_val,
                derived_from=src_ids,
            )
            summary_ids.append(sum_id)
            placeholders = ",".join("?" * len(src_ids))
            mem.store.execute(
                f"UPDATE memory SET status = 'superseded', invalidated_at = ?, superseded_by = ? "
                f"WHERE id IN ({placeholders})",
                tuple([now_iso, sum_id, *src_ids]),
            )
            for sid in src_ids:
                mem.store.execute(
                    "INSERT OR IGNORE INTO memory_link (src, dst, relation, created_at) VALUES (?, ?, 'derived', ?)",
                    (sid, sum_id, now_iso),
                )

    return {
        "enabled": True,
        "dry_run": bool(dry_run),
        "scope": scope,
        "min_age_days": int(min_age_days),
        "compacted_groups": compacted_groups,
        "events_superseded": events_superseded,
        "summary_ids": summary_ids,
    }


def deduplicate_exact_active(
    mem: Memory,
    *,
    scope: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Безопасно переводит точные активные дубликаты (один scope + content_hash) в superseded.

    Из каждой группы близнецов сохраняет самую ценную запись: с подписью владельца ->
    не карантинную -> с большей важностью/уверенностью -> самую свежую по подтверждению.
    """
    sql = (
        "SELECT scope, content_hash, COUNT(*) AS n FROM memory "
        "WHERE user_id = ? AND status = 'active' AND content_hash IS NOT NULL "
    )
    params: list[Any] = [mem.user_id]
    if scope is not None:
        sql += "AND scope = ? "
        params.append(scope)
    sql += "GROUP BY scope, content_hash HAVING n > 1"
    groups = mem.store.query(sql, tuple(params))

    now_iso = _utc_now().isoformat()
    merged_groups = 0
    deduplicated = 0
    kept_ids: list[str] = []
    superseded_ids: list[str] = []

    for grp in groups:
        sc = str(grp["scope"] or "global")
        ch = grp["content_hash"]
        rows = mem.store.query(
            """SELECT id, content, owner_sig, quarantine_reason, importance, confidence,
                      last_confirmed_at, created_at
               FROM memory
               WHERE user_id = ? AND scope = ? AND status = 'active' AND content_hash = ?""",
            (mem.user_id, sc, ch),
        )
        if len(rows) < 2:
            continue
        # Защита от редкой коллизии или разного текста — группируем строго по байтовому content
        by_text: dict[str, list] = defaultdict(list)
        for r in rows:
            by_text[str(r["content"] or "")].append(r)
        for _txt, twins in by_text.items():
            if len(twins) < 2:
                continue
            twins.sort(
                key=lambda r: (
                    1 if r["owner_sig"] else 0,
                    0 if r["quarantine_reason"] else 1,
                    float(r["importance"] or 0.0),
                    float(r["confidence"] or 0.0),
                    str(r["last_confirmed_at"] or r["created_at"] or ""),
                    str(r["id"]),
                ),
                reverse=True,
            )
            keeper = twins[0]
            dups = twins[1:]
            merged_groups += 1
            kept_ids.append(str(keeper["id"]))
            superseded_ids.extend(str(d["id"]) for d in dups)
            deduplicated += len(dups)
            if dry_run:
                continue
            for d in dups:
                did = str(d["id"])
                kid = str(keeper["id"])
                mem.store.atomic([
                    ("UPDATE memory SET status = 'superseded', invalidated_at = ?, superseded_by = ? WHERE id = ?",
                     (now_iso, kid, did)),
                    ("INSERT OR IGNORE INTO memory_link (src, dst, relation, created_at) VALUES (?, ?, 'supersedes', ?)",
                     (kid, did, now_iso)),
                ])

    return {
        "dry_run": bool(dry_run),
        "scope": scope,
        "groups": merged_groups,
        "deduplicated": deduplicated,
        "kept_ids": kept_ids,
        "superseded_ids": superseded_ids,
    }
