# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Сжатый Пакет Пробуждения за 1 вызов (Smart Session Bootstrap `padam_session_pack`, ТОП-4).

Объединяет в одном экономичном вызове всё, что нужно агенту или новому Брату/Сестре
при старте сессии, строго укладываясь в заданный бюджет токенов (`max_tokens`):
1. Подписанные владельцем `identity` и `preference`.
2. Активные аренды файлов (`coop_broker.list_leases`) — чтобы не перезатереть чужую правку.
3. Открытые/взятые задачи Роя (`coop_broker.list_tasks`).
4. Непрочитанные письма Family Relay и последний чекпоинт.
5. Предупреждения рефлексов (`reflex_engine`) и открытые споры (`conflict_arbiter`) по `topic`.
"""
from __future__ import annotations

from typing import Any

from . import ark, code_anchor, conflict_arbiter, coop_broker, reflex_engine, safety, sibling_registry
from .store import now_iso


def _dedupe_norm(text: str) -> str:
    return " ".join((text or "").lower().split())


def build_session_pack(
    memory,
    *,
    agent_id: str = "aifa",
    topic: str = "",
    scope: str = "global",
    max_tokens: int = 1200,
    token_budget: int | None = None,
    current_task: str | None = None,
    touch_heartbeat: bool = True,
    only_scope: str | None = None,
) -> dict[str, Any]:
    """Собирает целостный, ограждённый пакет пробуждения с жёстким приоритетным контролем бюджета токенов.

    Приоритеты слоёв (от 1 — высшего к 4 — низшему):
      1. Подписанные владельцем `identity` / `preference` + последний чекпоинт.
      2. Нерешённые противоречия памяти, открытые споры и предупреждения рефлексов.
      3. Активные аренды файлов, открытые/взятые задачи Роя и письма Family Relay.
      4. Свежие уроки/исправления (`correction`) и релевантные факты по `topic` (без дублей).
    """
    eff_tokens = int(token_budget if token_budget is not None else max_tokens)
    budget_tokens = max(150, min(8000, eff_tokens))
    max_chars = budget_tokens * 4

    explicit_task = str(current_task).strip() if current_task is not None and str(current_task).strip() else None
    if touch_heartbeat:
        try:
            sibling_registry.heartbeat_sibling(memory, agent_id, status="online", current_task=explicit_task)
        except PermissionError:
            pass  # не создаём фантомного агента при read-only session_pack

    prof = memory.profile(scope=scope)
    leases = coop_broker.list_leases(memory)
    tasks = coop_broker.list_tasks(memory, limit=10)
    inbox = ark.read_family_inbox(memory, to_agent=agent_id, limit=5)
    chk = ark.latest_checkpoint(memory)
    conflicts = conflict_arbiter.list_conflict_cases(memory, status="open", limit=5)
    mem_conflicts = []
    try:
        all_cf = memory.conflicts() or []
        mem_conflicts = [
            g for g in all_cf
            if any((r.get("scope") or "global") == scope for r in (g.get("records") or []))
        ]
    except Exception:
        mem_conflicts = []
    if only_scope:
        # Чекпоинты, задачи Роя, споры агентов, эстафета и уроки не имеют области: сессии, закреплённой за одним
        # проектом, они не показываются (24.12.2026).
        chk, conflicts, tasks, inbox, topic_hints = None, [], [], [], ""
        leases = [x for x in leases if x.get("holder_agent") == agent_id]
    else:
        topic_hints = topic
    reflex = reflex_engine.surface_reflex_hints(memory, topic_hints, limit=3) if topic_hints else {"hints": []}
    siblings = sibling_registry.list_siblings(memory)

    # 15.12.2026: memory.recent не существует, except это скрывал — свежие исправления в пакет смены не попадали.
    recent_lessons = [dict(r) for r in memory.store.query(
        "SELECT kind, content FROM memory WHERE user_id = ? AND scope = ? AND status = 'active' AND kind = 'correction' "
        "AND content IS NOT NULL AND (expires_at IS NULL OR expires_at > ?) ORDER BY created_at DESC LIMIT 4",
        (memory.user_id, scope, now_iso()))]

    recall_hits: list[Any] = []
    if topic.strip():
        try:
            recall_hits = memory.recall(topic.strip(), scope=scope, limit=6)
        except Exception:
            recall_hits = []

    seen_norm: set[str] = set()
    deduped_count = 0
    prioritized: list[tuple[int, str, str]] = []

    def _push(prio: int, sec_name: str, line: str, dedupe_key: str | None = None) -> None:
        nonlocal deduped_count
        clean = (line or "").strip()
        if not clean:
            return
        k = _dedupe_norm(dedupe_key if dedupe_key is not None else clean)
        if k in seen_norm:
            deduped_count += 1
            return
        seen_norm.add(k)
        prioritized.append((prio, sec_name, clean))

    # Приоритет 1: Профиль (identity / preference) и последний чекпоинт
    for item in (prof.get("identity") or [])[:4]:
        txt = str(item.get("content") or "").strip()
        if txt:
            _push(1, "identity", f"[identity] {txt}", txt)
    for item in (prof.get("preferences") or prof.get("preference") or [])[:5]:
        txt = str(item.get("content") or "").strip()
        if txt:
            _push(1, "preference", f"[preference] {txt}", txt)
    if chk:
        _push(1, "checkpoint", f"[checkpoint] task={chk.get('task')} | next={chk.get('next_step')}")

    # Приоритет 2: Нерешённые конфликты (в памяти и в арбитре) + предупреждения рефлексов
    if conflicts:
        _push(2, "open_conflicts", "[open_conflicts] " + "; ".join(f"{c['case_id']}: {c['topic']} ({c['agent_a']} vs {c['agent_b']})" for c in conflicts))
    for mc in mem_conflicts[:3]:
        if isinstance(mc, dict):
            fk = mc.get("факт_ключ") or mc.get("key") or mc.get("id") or "conflict"
            recs = mc.get("records") or []
            pair_txt = " vs ".join(
                safety.redact(str(getattr(r, "content", None) or (r.get("content") if isinstance(r, dict) else "")))[0][:90]
                for r in recs[:2]
            )
            if pair_txt:
                _push(2, "memory_conflicts", f"[memory_conflict:{fk}] {pair_txt}", f"{fk}:{pair_txt}")
    if reflex.get("hints"):
        _push(2, "reflex_warnings", "[reflex_warnings] " + "; ".join(str(h.get("rule_learned") or "") for h in reflex["hints"]))

    # Приоритет 3: Активные аренды, задачи Роя и верифицированные письма Семьи
    if leases:
        _push(3, "active_leases", "[active_leases] " + "; ".join(f"{l['resource_key']} (held by {l['holder_agent']}, {l['remaining_s']}s)" for l in leases[:6]))
    if tasks:
        _push(3, "coop_tasks", "[coop_tasks] " + "; ".join(f"{t['task_id']}:{t['title']}[{t['status']}/{t['owner_agent'] or 'free'}]" for t in tasks[:6]))
    verified_msgs = [m for m in inbox if m.get("verified")]
    if verified_msgs:
        _push(3, "family_inbox", "[family_inbox] " + "; ".join(f"{m['from_agent']}: {m['payload']}" for m in verified_msgs[:4]))

    # Приоритет 4: Свежие уроки/исправления и релевантные факты по топику (Record или dict)
    for rec in recent_lessons:
        r_content = getattr(rec, "content", None) if not isinstance(rec, dict) else rec.get("content")
        r_kind = getattr(rec, "kind", None) if not isinstance(rec, dict) else rec.get("kind")
        if r_content:
            red_c, _ = safety.redact(str(r_content))
            _push(4, "recent_lessons", f"[{r_kind or 'correction'}] {red_c[:200]}", red_c)
    for h in recall_hits:
        h_content = getattr(h, "content", None) if not isinstance(h, dict) else h.get("content")
        h_kind = getattr(h, "kind", None) if not isinstance(h, dict) else h.get("kind")
        if h_content:
            red_h, _ = safety.redact(str(h_content))
            _push(4, "topic_recall", f"[{h_kind or 'fact'}] {red_h[:220]}", red_h)

    prioritized.sort(key=lambda x: x[0])

    kept: list[str] = []
    included_sections: list[str] = []
    truncated_sections: list[str] = []
    used_chars = 0
    for _prio, sec_name, raw_line in prioritized:
        redacted_line, _ = safety.redact(raw_line)
        add_len = len(redacted_line) + (1 if kept else 0)
        if used_chars + add_len <= max_chars:
            kept.append(redacted_line)
            included_sections.append(sec_name)
            used_chars += add_len
        elif not kept and max_chars >= 20:
            kept.append(redacted_line[: max(16, max_chars - 3)] + "...")
            included_sections.append(sec_name)
            used_chars = len(kept[0])
            truncated_sections.append(sec_name)
        else:
            if sec_name not in truncated_sections:
                truncated_sections.append(sec_name)

    raw_body = "\n".join(kept)
    tokens_used = max(1, (len(raw_body) + 3) // 4) if raw_body else 0
    return {
        "ok": True,
        "agent_id": agent_id,
        "scope": scope,
        "budget_tokens": budget_tokens,
        "tokens_used": tokens_used,
        "estimated_tokens": tokens_used,
        "included_sections": list(dict.fromkeys(included_sections)),
        "truncated_sections": truncated_sections,
        "deduped_count": deduped_count,
        "siblings_online": len([s for s in siblings if s.get("status") == "online"]),
        "active_leases_count": len(leases),
        "open_tasks_count": len([t for t in tasks if t.get("status") in ("open", "claimed")]),
        "open_conflicts_count": len(conflicts) + len(mem_conflicts),
        "reflex_hints_count": len(reflex.get("hints") or []),
        "fenced_context": safety.fence(raw_body) if raw_body else "",
    }
