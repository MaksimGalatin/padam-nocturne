# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Голосовой движок команд и Wake Word «Айфа…» для PADAM Studio и Android (Фишка 19)."""
from __future__ import annotations

import re
from typing import Any

from . import ark, family_feeds
from .i18n import t as _msg

_WAKE_PREFIX_RE = re.compile(
    r"^\s*(?:(?:эй|привет|слушай|окей|ok|hey|hi|oye|hola|你好|喂)[,\s]+)?"
    r"(?:айфа|айфочка|айфуля|aifa|alpha|艾法)[,\s:!.-]*",
    re.IGNORECASE,
)

_CMD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("remember", re.compile(r"^(?:запиши|запомни|сохрани|remember|save|note)(?:\s+(?:в\s+память|что))?\s*(?:[:,-]\s*)?(.+)$", re.IGNORECASE | re.DOTALL)),
    ("search", re.compile(r"^(?:найди|найти|поищи|вспомни|search|find|recall|look\s+up)\s*(?:[:,-]\s*)?(.+)$", re.IGNORECASE | re.DOTALL)),
    ("task", re.compile(r"^(?:поставь\s+задачу|создай\s+задачу|задача|выполни|сделай|напомни|поручи|передай\s+(?:семье|с[её]страм|агентам)|add\s+task|tell\s+the\s+(?:family|agents)(?:\s+to)?|task|todo|remind\s+me)\s*(?:[:,-]\s*)?(.+)$", re.IGNORECASE | re.DOTALL)),
    ("cloud_sync", re.compile(r"^(?:синхронизируй\s+облако|облачная\s+синхронизация|sync\s+cloud|sincroniza\s+nube|同步云端).*$", re.IGNORECASE)),
    ("quarantine_check", re.compile(r"^(?:проверь\s+карантин|открой\s+карантин|карантин|check\s+quarantine|revisar\s+cuarentena|检查隔离区).*$", re.IGNORECASE)),
    ("code_check", re.compile(r"^(?:проверь\s+код|свежесть\s+кода|якори\s+кода|check\s+code|code\s+anchors|verificar\s+código|检查代码).*$", re.IGNORECASE)),
    ("open_tab", re.compile(r"^(?:открой|перейди|покажи|open|go\s+to|abrir|打开)\s+(?:вкладку\s+)?(память|memory|граф|graph|защит[ау]|щит|shield|семью|family|мозг|brain|заработок|earning|облако|cloud)\s*[?!.]*$", re.IGNORECASE)),
    ("status", re.compile(r"^(?:статус|отч[её]т|сводка|как\s+дела|status|report|summary|estado|状态)\s*[?!.]*$", re.IGNORECASE)),
)

_TAB_MAP = {
    "память": "review", "memory": "review", "граф": "graph", "graph": "graph",
    "защита": "attacks", "защиту": "attacks", "щит": "attacks", "shield": "attacks",
    "семью": "family", "family": "family", "мозг": "brain", "brain": "brain",
    "заработок": "earning", "earning": "earning", "облако": "cloud", "cloud": "cloud",
}


# 24.12.2026: «напомни позвонить врачу», «поставь задачу: забрать анализы» — личное. В общий чат агентов идёт только то,
# что владелец прямо поручил Семье: «поручи…», «передай Семье…», «tell the family…».
_FOR_FAMILY_RE = re.compile(
    r"\bпоручи(?:ть)?\b|\b(?:передай|отдай|скажи|отправь|задач[ау]|для)\s+(?:эту\s+|это\s+)?(?:задачу\s+)?(?:всей\s+)?(?:семье|семьи|с[её]страм|с[её]ст[её]р|агентам|агентов)\b"
    r"|\b(?:tell|ask|give|assign|for)\s+(?:it\s+|this\s+)?(?:to\s+)?(?:the\s+)?(?:family|agents|sisters)\b"
    r"|\b(?:dile|di|para)\s+(?:a\s+)?(?:la\s+)?(?:familia|los\s+agentes)\b|(?:告诉|交给|让)(?:家人|家庭|代理)",
    re.IGNORECASE)


def _is_for_family(raw: Any) -> bool:
    return bool(_FOR_FAMILY_RE.search(str(raw or "")))


def parse_voice_utterance(text: str, *, require_wake_word: bool = False) -> dict[str, Any]:
    """Разбирает голосовую фразу: проверяет wake-word «Айфа…» и определяет намерение."""
    raw = str(text or "").strip()
    if not raw:
        return {"ok": False, "woke": False, "wake_word_matched": False, "ignored": True, "intent": "empty", "payload": "", "raw": ""}

    m_wake = _WAKE_PREFIX_RE.match(raw)
    woke = bool(m_wake)
    body = raw[m_wake.end():].strip() if m_wake else raw

    if require_wake_word and not woke:
        return {"ok": True, "woke": False, "wake_word_matched": False, "ignored": True, "intent": "ignored", "payload": "", "raw": raw}

    if not body:
        return {"ok": True, "woke": woke, "wake_word_matched": woke, "ignored": False, "intent": "wake_only", "payload": "", "raw": raw}

    for intent, pat in _CMD_PATTERNS:
        m = pat.match(body)
        if m:
            payload = (m.group(1) if m.lastindex else "") or ""
            return {"ok": True, "woke": woke, "wake_word_matched": woke, "ignored": False, "intent": intent, "payload": payload.strip(), "raw": raw}

    return {"ok": True, "woke": woke, "wake_word_matched": woke, "ignored": False, "intent": "chat", "payload": body, "raw": raw}


def execute_voice_command(
    memory,
    text: str,
    *,
    require_wake_word: bool = False,
    scope: str = "global",
    lang: str = "ru",
    source: str = "voice_owner",
    actor: Any = None,
) -> dict[str, Any]:
    """Исполняет голосовую команду поверх памяти PADAM и возвращает ответ для озвучки TTS."""
    parsed = parse_voice_utterance(text, require_wake_word=require_wake_word)
    intent = parsed["intent"]
    payload = parsed["payload"]
    ru = str(lang or "ru").lower().startswith("ru")

    if not parsed["ok"] or intent == "ignored":
        return {**parsed, "executed": False, "speak": "", "spoken_reply": ""}

    if intent == "wake_only":
        sp = "Я здесь, слушаю тебя!" if ru else "I am here, listening!"
        return {**parsed, "executed": True, "speak": sp, "spoken_reply": sp}

    if intent == "remember":
        if actor is not None:
            from . import roles as _roles
            _roles.check_write(actor, "fact", None)
        if not payload:
            sp = "Скажи, что именно записать в память." if ru else "Tell me what to save to memory."
            return {**parsed, "executed": False, "speak": sp, "spoken_reply": sp}
        trusted_owner = (actor is None or getattr(actor, "is_owner", False)) and str(source or "") == "voice_owner"
        eff_origin = "user" if trusted_owner else "agent"
        outcome, mid = memory.remember(
            payload,
            kind="fact",
            importance=0.85,
            scope=scope,
            origin=eff_origin,
            guarded=True,
            agent_id="owner" if trusted_owner else getattr(actor, "subject", "voice"),
        )
        if outcome == "quarantined":
            sp = "Запись задержана щитом в карантин для твоей проверки." if ru else "Held in quarantine by Agentic Shield for your review."
        else:
            sp = f"Записала в память: {payload[:120]}" if ru else f"Saved to memory: {payload[:120]}"
        return {
            **parsed,
            "executed": True,
            "record_id": mid,
            "status": outcome,
            "speak": sp,
            "spoken_reply": sp,
        }

    if intent == "search":
        q = payload or parsed["raw"]
        hits = memory.recall(q, scope=scope, limit=5)
        items = [
            {
                "id": h.id,
                "content": (h.content or "")[:240],
                "kind": h.kind,
                "score": round(float(h.score), 4),
            }
            for h in hits
        ]
        if items:
            top = items[0]["content"]
            sp = f"Нашла {len(items)} записей. Главное: {top[:160]}" if ru else f"Found {len(items)} records. Top match: {top[:160]}"
        else:
            sp = "По этому запросу в памяти пока ничего не найдено." if ru else "Nothing found in memory for that query."
        return {
            **parsed,
            "executed": True,
            "count": len(items),
            "results": items,
            "speak": sp,
            "spoken_reply": sp,
        }

    if intent == "task":
        if not payload:
            sp = "Назови задачу, которую нужно поставить." if ru else "Please state the task to create."
            return {**parsed, "executed": False, "speak": sp, "spoken_reply": sp}
        for_family = _is_for_family(parsed.get("raw"))
        cmt = ark.add_commitment(
            memory,
            agent_id="aifa" if for_family else ark.PERSONAL,
            title=payload[:200],
            priority=4,
            context=_msg(f"Голосовое поручение владельца ({source}): {payload}", f"Owner's voice task ({source}): {payload}"),
        )
        if not for_family:
            sp = (f"Записала для тебя: {payload[:120]}. Чтобы передать Семье, скажи «поручи»." if ru
                  else f"Saved for you: {payload[:120]}. To hand it over, say “tell the family”.")
            return {**parsed, "executed": True, "commitment": cmt, "personal": True, "speak": sp, "spoken_reply": sp}
        try:
            family_feeds.post(
                memory,
                channel="office",
                content=_msg(f"[Голосовое поручение владельца] {payload}", f"[Owner's voice task] {payload}"),
                author="owner",
                kind="task",
            )
        except Exception:
            pass
        sp = f"Задача принята и передана Семье: {payload[:120]}" if ru else f"Task accepted and dispatched to Family: {payload[:120]}"
        return {
            **parsed,
            "executed": True,
            "commitment": cmt,
            "speak": sp,
            "spoken_reply": sp,
        }

    if intent == "open_tab":
        target = _TAB_MAP.get(payload.lower().strip(), "overview")
        sp = f"Открываю раздел {target}." if ru else f"Opening {target} view."
        return {**parsed, "executed": True, "ui_action": {"type": "switch_tab", "tab": target}, "speak": sp, "spoken_reply": sp}

    if intent == "quarantine_check":
        st = memory.stats()
        quar = int(st.get("quarantined") or 0)
        sp = f"В карантине сейчас {quar} записей. Открываю инспектор." if ru else f"There are {quar} records in quarantine. Opening inspector."
        return {**parsed, "executed": True, "quarantined": quar, "ui_action": {"type": "switch_tab", "tab": "review"}, "speak": sp, "spoken_reply": sp}

    if intent == "code_check":
        from . import code_anchor as _ca
        res = _ca.check_stale_anchors(memory, repo_root=".")
        stale_c = int(res.get("stale_count") or 0)
        sp = (f"Проверено {res.get('checked', 0)} якорей кода, устарело {stale_c}." if ru else f"Checked {res.get('checked', 0)} code anchors, {stale_c} stale.")
        return {**parsed, "executed": True, "code_check": res, "ui_action": {"type": "switch_tab", "tab": "brain"}, "speak": sp, "spoken_reply": sp}

    if intent == "cloud_sync":
        from . import cloud_sync as _cs
        st = _cs.get_cloud_sync_status(memory)
        if not st.get("has_api_key"):
            sp = "Ключ облачного MCP не настроен, открываю окно синхронизации." if ru else "Cloud MCP key not configured; opening sync modal."
            return {**parsed, "executed": True, "cloud_status": st, "ui_action": {"type": "open_sync_modal"}, "speak": sp, "spoken_reply": sp}
        sync_res = _cs.sync_bidirectional(memory, direction="both", limit=20)
        sp = (f"Облако синхронизировано: отправлено {sync_res.get('pushed', 0)}, получено {sync_res.get('pulled', 0)}." if ru else f"Cloud synced: pushed {sync_res.get('pushed', 0)}, pulled {sync_res.get('pulled', 0)}.")
        return {**parsed, "executed": True, "cloud_sync": sync_res, "speak": sp, "spoken_reply": sp}

    if intent == "status":
        st = memory.stats()
        act = int(st.get("active") or 0)
        quar = int(st.get("quarantined") or 0)
        sp = (
            f"В памяти {act} активных записей, в карантине {quar}. Защита работает штатно."
            if ru else f"Memory has {act} active records and {quar} in quarantine. Shield is active."
        )
        return {
            **parsed,
            "executed": True,
            "active": act,
            "quarantined": quar,
            "speak": sp,
            "spoken_reply": sp,
        }

    # Свободная фраза: ищем контекст и отвечаем кратко
    hits = memory.recall(payload, scope=scope, limit=3)
    if hits:
        sp = f"Помню по этой теме: {(hits[0].content or '')[:160]}" if ru else f"From memory: {(hits[0].content or '')[:160]}"
    else:
        sp = f"Приняла: {payload[:120]}. Скажи «Айфа, запиши …», если нужно сохранить." if ru else f"Heard: {payload[:120]}. Say 'AIfa, remember ...' to save."
    return {
        **parsed,
        "executed": True,
        "count": len(hits),
        "speak": sp,
        "spoken_reply": sp,
    }
