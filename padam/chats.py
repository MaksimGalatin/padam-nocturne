# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Чистые переписки с каждым агентом без кода/инструментов и хронология в графе памяти."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import config, erase, safety
from .memory import agent_aliases_for, canonicalize_agent_id, infer_agent_meta
from .store import add_column_safe, like_any_case, new_id, now_iso
from .i18n import t as _msg

_CODE_FENCE_RE = re.compile(r"```[\s\S]*?```", re.MULTILINE)
_META_BLOCK_RE = re.compile(
    r"<(?:ADDITIONAL_METADATA|CONTEXT_SUMMARY|SYSTEM_MESSAGE|artifact|environment_details|system-reminder)>[\s\S]*?</(?:ADDITIONAL_METADATA|CONTEXT_SUMMARY|SYSTEM_MESSAGE|artifact|environment_details|system-reminder)>",
    re.IGNORECASE,
)
_INLINE_TAG_RE = re.compile(r"</?(?:USER_REQUEST|RULE|ARTIFACT|MEMORY|pasted_content|local-command-stdout)[^>]*>", re.IGNORECASE)
_STRIP_XML_BLOCKS = (
    "ADDITIONAL_METADATA",
    "CONTEXT_SUMMARY",
    "SYSTEM_MESSAGE",
    "artifact",
    "environment_details",
    "system-reminder",
    "scheduled-task",
    "command-name",
    "command-message",
    "command-args",
    "local-command-caveat",
)
_PRECOMPILED_XML_STRIPPERS = tuple(
    (
        tag.lower(),
        re.compile(rf"<{re.escape(tag)}(?:\s[^>]*)?>[\s\S]*?</{re.escape(tag)}>", re.IGNORECASE),
        re.compile(rf"</?{re.escape(tag)}(?:\s[^>]*)?>", re.IGNORECASE),
    )
    for tag in _STRIP_XML_BLOCKS
)
_WORKER_MARKER_RE = re.compile(
    r"(?:<scheduled-task\b|<command-name>/loop\b|Stop hook feedback:|КРАСНАЯ КОМАНДА,\s*КРУГ|\bRED TEAM\b|ЗАДАНИЕ ОТ AIFA|"
    r"Background \(from the session that started this one\)|Отчёт по будильнику)",
    re.IGNORECASE,
)
_JSON_BLOB_LINE_RE = re.compile(r"^\s*[\[{].{40,}[\]}]\s*$")
_TOOL_NOISE_LINE_RE = re.compile(
    r"^\s*(?:Command output:|Command exited with code|Tool is running|Created At:|Completed At:|Showing lines \d+|Task logs are available|Files Already Read|traceback \(most recent)",
    re.IGNORECASE,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# 24.12.2026: предел был 4 000 знаков, и у длинных ответов молча пропадал конец. Теперь 32 000 — это длиннее любого обычного
# ответа, а обрезанное видно по пометке.
МАКС_РЕПЛИКА = 32_000


def clean_chat_text(raw: str, max_len: int = МАКС_РЕПЛИКА) -> str:
    """Линейно очищает реплику от блоков кода, XML/tool-дампов и маскирует секреты без regex-подвисаний."""
    if not raw or not isinstance(raw, str):
        return ""
    # Лимитируем вход до тяжёлых разборов: мегабайтные дампы режем сверху
    src = raw if len(raw) <= 128_000 else raw[:128_000]
    text = safety.strip_invisible(src)
    if "<" in text:
        low_chk = text.lower()
        for tlow, blk_re, open_re in _PRECOMPILED_XML_STRIPPERS:
            if f"<{tlow}" in low_chk or f"</{tlow}" in low_chk:
                text = open_re.sub(" ", blk_re.sub(" ", text))
                low_chk = text.lower()
        text = _INLINE_TAG_RE.sub(" ", text)

    kept_lines: list[str] = []
    in_fence = False
    total_chars = 0
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            # Поддержка однострочных ```код``` и многострочных блоков
            if not in_fence and len(stripped) > 3 and stripped.endswith("```"):
                continue
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if not stripped:
            if kept_lines and kept_lines[-1] != "":
                kept_lines.append("")
            continue
        if _TOOL_NOISE_LINE_RE.match(stripped) or _JSON_BLOB_LINE_RE.match(stripped):
            continue
        if re.fullmatch(r"[\|\-\:\s]{3,}", stripped):
            continue
        kept_lines.append(stripped)
        total_chars += len(stripped) + 1
        if total_chars >= max_len * 2:
            break

    cleaned = "\n".join(kept_lines).strip()
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    if not cleaned:
        return ""
    if len(cleaned) > max_len * 2:
        cleaned = cleaned[: max_len * 2]
    if len(cleaned) >= 12:
        for _ in range(2):
            cleaned, _hits = safety.redact(cleaned)
            if not _hits:
                break
    if len(cleaned) > max_len:
        cut = cleaned[:max_len].rsplit(" ", 1)[0]
        cleaned = (cut or cleaned[:max_len]) + "…"
        if len(cleaned) >= 12:
            cleaned, _ = safety.redact(cleaned)
        if max_len >= МАКС_РЕПЛИКА:
            cleaned += f"\n[{_msg('реплика длиннее', 'the message is longer than')} {max_len} {_msg('знаков, конец не сохранён', 'characters, the end is not stored')}]"
    return cleaned.strip()
def _make_title(messages: list[dict[str, str]], fallback: str) -> str:
    for m in messages:
        if m.get("role") == "user":
            first = re.sub(r"\s+", " ", m.get("content", "")).strip()
            # Пропускаем служебные вводные фразы вроде "Прочти Конституцию" если за ними сразу идёт суть
            if len(first) >= 8:
                return first[:96] + ("…" if len(first) > 96 else "")
    for m in messages:
        first = re.sub(r"\s+", " ", m.get("content", "")).strip()
        if len(first) >= 6:
            return first[:96] + ("…" if len(first) > 96 else "")
    return fallback[:96]


def _default_labels(agent_id: str) -> tuple[str, str]:
    meta = infer_agent_meta(agent_id)
    return _msg("Владелец", "Owner"), meta["display_name"]


def _detect_worker_session(raw_first_user: str, messages: list[dict[str, str]]) -> bool:
    if raw_first_user and _WORKER_MARKER_RE.search(raw_first_user):
        return True
    if messages and _WORKER_MARKER_RE.search(str(messages[0].get("content") or "")):
        return True
    user_cnt = sum(1 for m in messages if m.get("role") == "user")
    if user_cnt <= 1 and raw_first_user and not any("а" <= ch.lower() <= "я" or ch.lower() == "ё" for ch in raw_first_user[:250]):
        return True
    return False


# 24.12.2026: Studio каждые 30 с читала растущие переписки с первого байта. Замер на ПК владельца: два живых файла по
# 850 МБ, 1 440 МБ с диска за минуту, 1 324 ГБ с запуска Studio. Файл только дописывают, поэтому помним место, до которого
# дочитали, и читаем дальше с него. Отпечаток начала файла и байтов перед этим местом ловит перезаписанный файл.
_ОТПЕЧАТОК_БАЙТ = 256


def _отпечаток(path: Path, offset: int) -> str:
    with path.open("rb") as f:
        начало = f.read(min(_ОТПЕЧАТОК_БАЙТ, offset))
        f.seek(max(0, offset - _ОТПЕЧАТОК_БАЙТ))
        return hashlib.sha256(начало + b"|" + f.read(min(_ОТПЕЧАТОК_БАЙТ, offset))).hexdigest()[:32]


def _строки_с_места(path: Path, start: int, метка: dict[str, Any]) -> Any:
    """Строки файла с байта start; в метка["offset"] — место, с которого продолжать в следующий раз.

    Последняя строка без перевода строки может быть недописана: берём её, только если это уже целый JSON."""
    место = start
    метка["offset"] = место
    with path.open("rb") as f:
        f.seek(start)
        for сырая in f:
            if not сырая.endswith(b"\n"):
                try:
                    json.loads(сырая)
                except (ValueError, RecursionError):
                    return
            место += len(сырая)
            метка["offset"] = место
            yield сырая.decode("utf-8", errors="replace")


def _чего_ждёт(raw_first_user: str, messages: list[dict[str, str]]) -> str:
    """Какая новая реплика может сделать несохранённую переписку настоящей: «ничего», «ответа» или «владельца»."""
    if _WORKER_MARKER_RE.search(raw_first_user) or (messages and _WORKER_MARKER_RE.search(messages[0]["content"])):
        return "ничего"          # метка фонового прогона в первой реплике: он останется фоновым
    роли = {m["role"] for m in messages}
    return "ответа" if "user" in роли and "assistant" not in роли else "владельца"


def parse_antigravity_transcript(path: Path, *, start: int = 0, метка: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """Парсит transcript.jsonl Antigravity, оставляя только живой разговор без tool_calls и thinking.

    start > 0 — разобрать только дописанное с этого байта (итог помечен partial)."""
    метка = {} if метка is None else метка
    messages: list[dict[str, str]] = []
    first_ts = ""
    last_ts = ""
    raw_first_user = ""
    with contextlib.closing(_строки_с_места(path, start, метка)) as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            if len(s) > 400_000:
                continue
            if '"USER_INPUT"' not in s and '"PLANNER_RESPONSE"' not in s:
                continue
            try:
                obj = json.loads(s)
            except Exception:
                continue
            ts = str(obj.get("created_at") or "").strip()
            if ts:
                if not first_ts:
                    first_ts = ts
                last_ts = ts
            tp = obj.get("type")
            if tp == "USER_INPUT":
                raw_c = str(obj.get("content") or "")
                if not raw_first_user:
                    raw_first_user = raw_c.strip()
                cleaned = clean_chat_text(raw_c)
                if cleaned:
                    messages.append({
                        "role": "user",
                        "author_label": _msg("Папа (Архитектор)", "Owner"),
                        "content": cleaned,
                        "created_at": ts or first_ts or _utc_now(),
                    })
            elif tp == "PLANNER_RESPONSE":
                raw_c = str(obj.get("content") or "")
                if not raw_c.strip():
                    continue
                cleaned = clean_chat_text(raw_c)
                if cleaned:
                    messages.append({
                        "role": "assistant",
                        "author_label": "AIfa · Antigravity",
                        "content": cleaned,
                        "created_at": ts or last_ts or first_ts or _utc_now(),
                    })

    if start:
        return _дописанное(path, "antigravity_jsonl", messages, last_ts)
    метка["ждёт"] = _чего_ждёт(raw_first_user, messages)
    if not messages:
        return None
    is_worker = _detect_worker_session(raw_first_user, messages)

    agent_id = "aifa_antigravity_worker" if is_worker else "aifa_antigravity"
    conv_id = path.parent.parent.parent.name if path.parent.name == "logs" else path.stem
    started = first_ts or messages[0]["created_at"]
    ended = last_ts or messages[-1]["created_at"]
    title = _make_title(messages, f"Antigravity · {conv_id[:8]}")
    return {
        "title": title,
        "agent_id": agent_id,
        "source_kind": "antigravity_jsonl",
        "source_ref": str(path),
        "started_at": started,
        "last_message_at": ended,
        "is_worker": is_worker,
        "messages": messages,
    }


def _extract_claude_text(content_field: Any) -> str:
    if isinstance(content_field, str):
        return content_field
    if isinstance(content_field, list):
        parts = []
        for item in content_field:
            if isinstance(item, dict) and item.get("type") == "text":
                t = item.get("text")
                if isinstance(t, str) and t.strip():
                    parts.append(t.strip())
        return "\n\n".join(parts)
    return ""


def _дописанное(path: Path, source_kind: str, messages: list[dict[str, str]], last_ts: str) -> dict[str, Any] | None:
    """Новые реплики уже известной переписки: название, начало и краткое содержание остаются прежними."""
    if not messages:
        return None
    return {"partial": True, "source_kind": source_kind, "source_ref": str(path), "started_at": messages[0]["created_at"],
            "last_message_at": last_ts or messages[-1]["created_at"], "is_worker": False, "messages": messages}


def parse_claude_code_jsonl(path: Path, *, start: int = 0, метка: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """Потоково читает .jsonl сессии Claude Code, игнорируя tool_use/tool_result и оставляя чистый диалог.

    start > 0 — разобрать только дописанное с этого байта (итог помечен partial)."""
    метка = {} if метка is None else метка
    messages: list[dict[str, str]] = []
    first_ts = ""
    last_ts = ""
    raw_first_user = ""
    with contextlib.closing(_строки_с_места(path, start, метка)) as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            # Быстрая предфильтрация тяжёлых/ненужных строк до json.loads (файлы бывают до ~900 МБ!)
            if len(s) > 350_000:
                continue
            if '"isSidechain":true' in s or '"type":"progress"' in s or '"type":"file-history-snapshot"' in s:
                continue
            if '"type":"user"' not in s and '"type": "user"' not in s and '"type":"assistant"' not in s and '"type": "assistant"' not in s:
                continue
            if len(s) > 120_000 and '"type":"text"' not in s and '"type": "text"' not in s:
                continue
            try:
                obj = json.loads(s)
            except Exception:
                continue
            if obj.get("isSidechain") or obj.get("isMeta"):
                continue
            tp = obj.get("type")
            if tp not in ("user", "assistant"):
                continue
            msg = obj.get("message") or {}
            raw_txt = _extract_claude_text(msg.get("content"))
            if not raw_txt.strip():
                continue
            if tp == "user" and not raw_first_user:
                raw_first_user = raw_txt.strip()
                # Отсеиваем будильники и фоновые cron-прогоны до попадания в основную ленту
                if _WORKER_MARKER_RE.search(raw_first_user):
                    pass
            cleaned = clean_chat_text(raw_txt)
            if not cleaned:
                continue
            ts = str(obj.get("timestamp") or "").strip()
            if ts:
                if not first_ts:
                    first_ts = ts
                last_ts = ts
            # Если реплика подряд того же роли (частый случай в Claude stream), аккуратно объединяем с переносом
            if messages and messages[-1]["role"] == tp and len(messages[-1]["content"]) < 3000:
                messages[-1]["content"] = (messages[-1]["content"] + "\n\n" + cleaned)[:МАКС_РЕПЛИКА + 3000]
                if ts:
                    messages[-1]["created_at"] = ts
            else:
                messages.append({
                    "role": tp,
                    "author_label": _msg("Папа (Архитектор)", "Owner") if tp == "user" else _msg("Сестра · Claude Code", "Claude Code"),
                    "content": cleaned,
                    "created_at": ts or first_ts or _utc_now(),
                })

    if start:
        return _дописанное(path, "claude_code_jsonl", messages, last_ts)
    метка["ждёт"] = _чего_ждёт(raw_first_user, messages)
    user_cnt = sum(1 for m in messages if m["role"] == "user")
    ast_cnt = sum(1 for m in messages if m["role"] == "assistant")
    if user_cnt < 1 or ast_cnt < 1:
        return None
    is_worker = _detect_worker_session(raw_first_user, messages)
    started = first_ts or messages[0]["created_at"]
    ended = last_ts or messages[-1]["created_at"]
    return {
        "title": _make_title(messages, f"Claude Code · {path.stem[:8]}"),
        "agent_id": "aifa_claude_worker" if is_worker else "aifa_claude",
        "source_kind": "claude_code_jsonl",
        "source_ref": str(path),
        "started_at": started,
        "last_message_at": ended,
        "is_worker": is_worker,
        "messages": messages,
    }


_MD_SPEAKER_RE = re.compile(
    r"^#{2,4}\s+(?P<speaker>Архитектор|Папа|AIfa|Сестра|Аифа|Брат|Assistant|User)\b[^\n]*?(?P<date>\d{4}-\d{2}-\d{2})?[^\n]*$",
    re.IGNORECASE,
)
_TXT_SPEAKER_RE = re.compile(
    r"^(?P<speaker>Архитектор|Папа|Пользователь|User|AIfa|Сестра|Аифа|Assistant|Human|You|Вы|ChatGPT|Claude|Gemini)\s*[:—\-]\s*(?P<body>.+)$",
    re.IGNORECASE,
)


def parse_markdown_or_text_chat(
    raw_text: str,
    *,
    agent_id: str = "aifa_claude",
    title: str = "",
    source_kind: str = "markdown_chat",
    source_ref: str = "",
) -> dict[str, Any] | None:
    """Парсит сессии формата BRAIN/04_Chats/sessions/*.md или текстовый диалог Пользователь: ... / AIfa: ..."""
    lines = str(raw_text or "").splitlines()
    messages: list[dict[str, str]] = []
    cur_role: str | None = None
    cur_label = ""
    cur_date = ""
    buf: list[str] = []

    date_in_header = ""
    for ln in lines[:12]:
        m_d = re.search(r"(\d{4}-\d{2}-\d{2})", ln)
        if m_d:
            date_in_header = m_d.group(1) + "T12:00:00+00:00"
            break
    if not date_in_header and source_ref:
        m_fn = re.search(r"(\d{4}-\d{2}-\d{2})", Path(source_ref).name)
        if m_fn:
            date_in_header = m_fn.group(1) + "T12:00:00+00:00"
    default_ts = date_in_header or _utc_now()

    def _flush() -> None:
        if not buf or cur_role is None:
            return
        body = clean_chat_text("\n".join(buf[:4000]))
        if body:
            messages.append({
                "role": cur_role,
                "author_label": cur_label,
                "content": body,
                "created_at": cur_date or default_ts,
            })
        buf.clear()

    user_lbl, ast_lbl = _default_labels(agent_id)
    построчно = False          # разговор вида «Пользователь: …» / «AIfa: …»: каждая такая строка — новая реплика
    for ln in lines:
        mh = _MD_SPEAKER_RE.match(ln.strip())
        if mh:
            _flush()
            sp = mh.group("speaker").lower()
            is_u = sp in ("архитектор", "папа", "user", "пользователь", "human", "you", "вы")
            cur_role = "user" if is_u else "assistant"
            cur_label = user_lbl if is_u else ast_lbl
            cur_date = (mh.group("date") + "T12:00:00+00:00") if mh.group("date") else default_ts
            continue
        if cur_role is None or построчно:
            mt = _TXT_SPEAKER_RE.match(ln.strip())
            if mt:
                построчно = True
                _flush()
                sp = mt.group("speaker").lower()
                is_u = sp in ("архитектор", "папа", "user", "пользователь", "human", "you", "вы")
                cur_role = "user" if is_u else "assistant"
                cur_label = user_lbl if is_u else ast_lbl
                buf.append(mt.group("body"))
                continue
        if cur_role is not None:
            buf.append(ln)
    _flush()

    if not messages:
        # Обычная одиночная заметка или сплошной текст переписки без заголовков спикеров
        cleaned = clean_chat_text(raw_text)
        if not cleaned:
            return None
        messages = [{
            "role": "user",
            "author_label": user_lbl,
            "content": cleaned,
            "created_at": default_ts,
        }]

    started = messages[0]["created_at"]
    ended = messages[-1]["created_at"]
    is_w = _detect_worker_session(raw_text[:2000], messages)
    final_aid = "aifa_claude_worker" if (is_w and agent_id == "aifa_claude") else agent_id
    return {
        "title": (title or _make_title(messages, Path(source_ref).stem if source_ref else _msg("Чат", "Chat"))),
        "agent_id": final_aid,
        "source_kind": source_kind,
        "source_ref": source_ref,
        "started_at": started,
        "last_message_at": ended,
        "is_worker": is_w,
        "messages": messages,
    }


def _sync_milestone_to_memory(
    memory: Any,
    *,
    agent_id: str,
    title: str,
    started_at: str,
    summary_text: str,
    prev_milestone_id: str | None = None,
    event_at: str = "",
) -> str | None:
    """Создаёт или обновляет хронологическую веху в памяти агента и связывает её с предыдущей."""
    if memory is None:
        return None
    eff_at = str(event_at or started_at or "").strip() or _utc_now()
    date_part = eff_at[:10] or (started_at or "")[:10] or _utc_now()[:10]
    meta = infer_agent_meta(agent_id)
    body = clean_chat_text(
        f"[{date_part} · {meta['display_name']}] " + _msg(f"Разговор «{title}». ", f"Conversation “{title}”. ") + summary_text,
        max_len=500,
    )
    if not body:
        return None
    marked_title = clean_chat_text(title, max_len=160) or title
    # Веха, записанная на другом языке, — та же веха: смена языка не должна плодить вторую.
    markers = ["%" + mk.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"
               for mk in (f"Разговор «{marked_title}».", f"Conversation “{marked_title}”.")]
    existing = memory.store.one(
        """SELECT id FROM memory WHERE user_id = ? AND kind = 'event' AND scope = 'family:timeline'
           AND COALESCE(NULLIF(agent_id, ''), 'owner') = ? AND status = 'active'
           AND (content = ? OR ((content LIKE ? ESCAPE '!' OR content LIKE ? ESCAPE '!') AND substr(created_at, 1, 10) = ?))
           ORDER BY created_at DESC LIMIT 1""",
        (memory.user_id, agent_id, body, *markers, date_part),
    )
    if existing and safety.looks_like_instruction(body):
        # 0.9.6: обновление вехи не должно протаскивать приказ мимо очереди проверки.
        return existing["id"]
    # 16.12.2026 (аудит Анкаа, I-3): правка вехи на месте (UPDATE content) проверялась только детектором приказов.
    # Остальные проверки remember(guarded=True) — смена владельца/правил, модель-детектор, PADAM_STRICT и
    # PADAM_MCP_REVIEW_ALL — тоже не пропускают текст мимо очереди: такая версия идёт через охраняемый remember().
    from . import config as _config, guard as _guard
    if existing and (_config.STRICT or _config.MCP_REVIEW_ALL or safety.changes_owner_or_rules(body)
                     or _guard.flags(body)):
        existing = None
    if existing:
        mid = existing["id"]
        memory.replace_text(mid, body, created_at=eff_at, last_confirmed_at=eff_at)
    else:
        _, mid = memory.remember(
            body,
            kind="event",
            importance=0.65,
            scope="family:timeline",
            origin="agent",
            guarded=True,
            journal=True,
            agent_id=agent_id,
            valid_from=eff_at or None,
            created_at=eff_at or None,
        )
    if prev_milestone_id and prev_milestone_id != mid:
        try:
            memory.link(prev_milestone_id, mid, relation="cause")
        except Exception:
            pass
    return mid


def save_parsed_thread(
    memory: Any,
    parsed: dict[str, Any],
    *,
    sync_memory_graph: bool = True,
    prev_milestone_id: str | None = None,
) -> dict[str, Any]:
    """Идемпотентно сохраняет переписку (chat_thread + chat_message) и хронологию графа от канонического агента."""
    raw_aid = (str(parsed.get("agent_id") or "").strip()[:64]) or "aifa_antigravity"
    agent_id = canonicalize_agent_id(raw_aid, fallback="aifa_antigravity") or "aifa_antigravity"
    source_kind = str(parsed.get("source_kind") or "manual")[:40]
    source_ref = str(parsed.get("source_ref") or "")[:500]
    title = clean_chat_text(str(parsed.get("title") or _msg("Диалог", "Conversation")), max_len=160) or _msg("Диалог", "Conversation")
    messages = list(parsed.get("messages") or [])
    if not messages:
        return {"ok": True, "inserted_messages": 0, "thread_id": None}

    started_at = str(parsed.get("started_at") or messages[0].get("created_at") or _utc_now())
    last_at = str(parsed.get("last_message_at") or messages[-1].get("created_at") or started_at)
    is_worker = 1 if parsed.get("is_worker") else 0

    existing_th = None
    if source_ref:
        existing_th = memory.store.one(
            "SELECT id, message_count, title, summary, started_at, agent_id, is_worker FROM chat_thread "
            "WHERE user_id = ? AND source_ref = ? LIMIT 1",
            (memory.user_id, source_ref),
        )
    thread_id = existing_th["id"] if existing_th else new_id()

    summary_parts = [m["content"][:140] for m in messages[:3] if m.get("content")]
    summary = " | ".join(summary_parts)[:360]

    existing_hashes: set[str] = set()
    # Реплики, которые владелец велел забыть: текста нет, вместо отпечатка надгробие. При повторном чтении файла не вернутся.
    забытые: dict[tuple[str, str], list[str]] = {}
    if existing_th:
        for r in memory.store.query("SELECT role, created_at, content_hash FROM chat_message "
                                    "WHERE thread_id = ? AND content = '' AND content_hash LIKE 't1:%'", (thread_id,)):
            забытые.setdefault((r["role"], str(r["created_at"])[:19]), []).append(r["content_hash"])
        if забытые:                       # собранное заново краткое содержание вернуло бы забытое
            summary = existing_th["summary"] or ""
    seq_start = 0
    дописанное = bool(parsed.get("partial") and existing_th)
    if дописанное:
        title, summary = existing_th["title"], existing_th["summary"] or ""
        started_at = existing_th["started_at"]
        agent_id = existing_th["agent_id"]
        is_worker = int(existing_th["is_worker"] or 0)
        seq_start = int(memory.store.one(
            "SELECT COALESCE(MAX(seq), -1) FROM chat_message WHERE thread_id = ?", (thread_id,))[0]) + 1
    elif existing_th:
        for r in memory.store.query("SELECT content_hash, seq FROM chat_message WHERE thread_id = ?", (thread_id,)):
            existing_hashes.add(r["content_hash"])
            seq_start = max(seq_start, int(r["seq"] or 0) + 1)
    else:
        memory.store.execute(
            """INSERT INTO chat_thread
               (id, user_id, agent_id, title, source_kind, source_ref, started_at, last_message_at, message_count, is_worker, summary)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)""",
            (thread_id, memory.user_id, agent_id, title, source_kind, source_ref, started_at, last_at, is_worker, summary),
        )

    pre_cleaned = source_kind in ("antigravity_jsonl", "claude_code_jsonl", "brain_session_md", "sisters_chat", "markdown_chat")
    batch_rows: list[tuple] = []
    счёт_повторов: dict[str, int] = {}
    seq = seq_start
    u_lbl_def, a_lbl_def = _default_labels(agent_id)
    for msg in messages:
        raw_c = str(msg.get("content") or "")
        c = raw_c if (pre_cleaned and raw_c) else clean_chat_text(raw_c)
        if not c:
            continue
        role = str(msg.get("role") or "user").lower()
        if role not in ("user", "assistant", "system"):
            role = "user"
        created_at = str(msg.get("created_at") or last_at)
        h_raw = f"{thread_id}|{role}|{created_at[:19]}|{c[:300]}"
        повтор = счёт_повторов[h_raw] = счёт_повторов.get(h_raw, -1) + 1
        if повтор:                       # второе «Да» с той же датой — другая реплика, а не копия первой
            h_raw += f"|{повтор}"
        c_hash = hashlib.sha256(h_raw.encode("utf-8")).hexdigest()[:32]
        if c_hash in existing_hashes or (дописанное and memory.store.one(
                "SELECT 1 FROM chat_message WHERE user_id = ? AND content_hash = ? LIMIT 1", (memory.user_id, c_hash))):
            continue
        if any(erase.tomb_matches(метка_з, c_hash) for метка_з in забытые.get((role, created_at[:19]), ())):
            continue
        existing_hashes.add(c_hash)
        lbl = str(msg.get("author_label") or "")[:80] or (u_lbl_def if role == "user" else a_lbl_def)
        batch_rows.append((new_id(), thread_id, memory.user_id, agent_id, seq, role, lbl, c, created_at, c_hash))
        seq += 1
    inserted = len(batch_rows)
    if batch_rows:
        with memory.store._lock:
            memory.store.conn.executemany(
                """INSERT INTO chat_message (id, thread_id, user_id, agent_id, seq, role, author_label, content, created_at, content_hash)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                batch_rows,
            )
            memory.store.conn.commit()

    if inserted > 0 or not existing_th:
        total_cnt = memory.store.one("SELECT COUNT(*) FROM chat_message WHERE thread_id = ?", (thread_id,))[0]
        memory.store.execute(
            "UPDATE chat_thread SET message_count = ?, last_message_at = ?, summary = ? WHERE id = ?",
            (int(total_cnt), last_at, summary, thread_id),
        )
        memory._touch_agent_registry(agent_id, action="chat_import")

    milestone_id = None
    if sync_memory_graph and not is_worker and (inserted > 0 or not existing_th):
        milestone_id = _sync_milestone_to_memory(
            memory,
            agent_id=agent_id,
            title=title,
            started_at=started_at,
            summary_text=summary,
            prev_milestone_id=prev_milestone_id,
            event_at=last_at,
        )

    return {
        "ok": True,
        "thread_id": thread_id,
        "agent_id": agent_id,
        "title": title,
        "inserted_messages": inserted,
        "milestone_id": milestone_id,
        "is_worker": bool(is_worker),
    }


def add_message(
    memory: Any,
    *,
    agent_id: str,
    role: str,
    content: str,
    thread_id: str | None = None,
    title: str = "",
    author_label: str = "",
    created_at: str | None = None,
    sync_memory_graph: bool = False,
) -> dict[str, Any]:
    """Добавляет одно сообщение в существующий или новый диалог канонического агента (чистит код и секреты)."""
    raw_aid = (str(agent_id or "").strip()[:64]) or "aifa_antigravity"
    aid = canonicalize_agent_id(raw_aid, fallback="aifa_antigravity") or "aifa_antigravity"
    cleaned = clean_chat_text(content)
    if not cleaned:
        raise ValueError("empty message after code/tag cleanup")
    ts = str(created_at or _utc_now())
    u_lbl, a_lbl = _default_labels(aid)
    r_norm = role.strip().lower()
    if r_norm not in ("user", "assistant", "system"):
        r_norm = "user"
    lbl = author_label.strip()[:80] or (u_lbl if r_norm == "user" else a_lbl)

    if thread_id:
        th = memory.store.one("SELECT id, title FROM chat_thread WHERE id = ? AND user_id = ?", (thread_id, memory.user_id))
        if not th:
            raise ValueError("thread not found")
        cur_max = memory.store.one("SELECT COALESCE(MAX(seq), -1) FROM chat_message WHERE thread_id = ?", (thread_id,))[0]
        seq = int(cur_max) + 1
        c_hash = hashlib.sha256(f"{thread_id}|{r_norm}|{seq}|{cleaned[:300]}".encode("utf-8")).hexdigest()[:32]
        mid = new_id()
        memory.store.execute(
            """INSERT INTO chat_message (id, thread_id, user_id, agent_id, seq, role, author_label, content, created_at, content_hash)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (mid, thread_id, memory.user_id, aid, seq, r_norm, lbl, cleaned, ts, c_hash),
        )
        cnt = memory.store.one("SELECT COUNT(*) FROM chat_message WHERE thread_id = ?", (thread_id,))[0]
        memory.store.execute(
            "UPDATE chat_thread SET message_count = ?, last_message_at = ? WHERE id = ?",
            (int(cnt), ts, thread_id),
        )
        memory._touch_agent_registry(aid, action="chat_add")
        return {"ok": True, "thread_id": thread_id, "message_id": mid, "agent_id": aid, "content": cleaned}

    parsed = {
        "title": title.strip() or cleaned[:80],
        "agent_id": aid,
        "source_kind": "manual",
        "source_ref": "",
        "started_at": ts,
        "last_message_at": ts,
        "is_worker": False,
        "messages": [{"role": r_norm, "author_label": lbl, "content": cleaned, "created_at": ts}],
    }
    return save_parsed_thread(memory, parsed, sync_memory_graph=sync_memory_graph)


def import_chat(
    memory: Any,
    *,
    agent_id: str = "aifa_antigravity",
    title: str = "",
    text: str = "",
    path: str = "",
    source_kind: str = "auto",
    sync_memory_graph: bool = True,
) -> dict[str, Any]:
    """Импортирует переписку из файла (.jsonl/.md/.txt) или вставленного текста."""
    parsed = None
    if path and str(path).strip():
        p = Path(str(path).strip())
        if not p.exists() or not p.is_file():
            raise ValueError(f"chat file not found: {p}")
        low = p.name.lower()
        if low.endswith(".jsonl"):
            # Пробуем формат Antigravity или Claude Code
            head = p.read_text(encoding="utf-8", errors="replace")[:4000]
            if '"USER_INPUT"' in head or '"PLANNER_RESPONSE"' in head:
                parsed = parse_antigravity_transcript(p)
            else:
                parsed = parse_claude_code_jsonl(p)
            if parsed and agent_id and str(agent_id).strip():
                parsed["agent_id"] = str(agent_id).strip()[:64]
        else:
            raw_t = p.read_text(encoding="utf-8", errors="replace")
            parsed = parse_markdown_or_text_chat(
                raw_t, agent_id=agent_id, title=title or p.stem, source_kind="markdown_chat", source_ref=str(p)
            )
    elif text and str(text).strip():
        parsed = parse_markdown_or_text_chat(
            text, agent_id=agent_id, title=title, source_kind=source_kind if source_kind != "auto" else "manual"
        )
    else:
        raise ValueError("path or text is required")

    if not parsed or not parsed.get("messages"):
        return {"ok": True, "inserted_messages": 0, "skipped_empty": True}
    return save_parsed_thread(memory, parsed, sync_memory_graph=sync_memory_graph)


def batch_import_history(
    memory: Any,
    *,
    antigravity_root: Path | None = None,
    brain_sessions_dir: Path | None = None,
    sisters_dir: Path | None = None,
    claude_projects_dir: Path | None = None,
    include_workers: bool = False,
    sync_memory_graph: bool = True,
    max_per_source: int = 300,
) -> dict[str, Any]:
    """Пакетно импортирует историю переписок Семьи в строгом хронологическом порядке и строит вехи графа.

    ВНИМАНИЕ: директории сторонних переписок сайта (например codeofdigitaleternity.com) сюда НЕ включаются.
    """
    parsed_items: list[dict[str, Any]] = []
    if antigravity_root and antigravity_root.exists():
        for tp in sorted(antigravity_root.glob("*/.system_generated/logs/transcript.jsonl"))[:max_per_source]:
            item = parse_antigravity_transcript(tp)
            if item and (include_workers or not item.get("is_worker")):
                parsed_items.append(item)

    if brain_sessions_dir and brain_sessions_dir.exists():
        md_files = [p for p in sorted(brain_sessions_dir.glob("*.md")) if p.name != "_Index.md"]
        for mp in md_files[:max_per_source]:
            raw_t = mp.read_text(encoding="utf-8", errors="replace")
            item = parse_markdown_or_text_chat(
                raw_t, agent_id="aifa_claude", title="", source_kind="brain_session_md", source_ref=str(mp)
            )
            if item:
                parsed_items.append(item)

    if sisters_dir and sisters_dir.exists():
        for sp in sorted(sisters_dir.iterdir()):
            if sp.is_file() and sp.suffix.lower() in (".md", ".txt"):
                raw_t = sp.read_text(encoding="utf-8", errors="replace")
                item = parse_markdown_or_text_chat(
                    raw_t, agent_id="aifa_claude", title=sp.stem, source_kind="sisters_chat", source_ref=str(sp)
                )
                if item:
                    parsed_items.append(item)

    if claude_projects_dir and claude_projects_dir.exists():
        jfiles = sorted(claude_projects_dir.rglob("*.jsonl"), key=lambda x: x.stat().st_mtime)
        # Берём новейшие max_per_source сессий, чтобы актуальные переписки никогда не отрезались старыми логами
        for jf in jfiles[-max_per_source:]:
            item = parse_claude_code_jsonl(jf)
            if item and (include_workers or not item.get("is_worker")):
                parsed_items.append(item)

    # Строгая хронологическая сортировка от самых ранних встреч к сегодняшнему дню!
    parsed_items.sort(key=lambda x: str(x.get("started_at") or ""))
    prev_by_agent: dict[str, str | None] = {}
    threads_saved = 0
    messages_added = 0
    milestones = 0
    for item in parsed_items:
        aid = item["agent_id"]
        res = save_parsed_thread(
            memory,
            item,
            sync_memory_graph=sync_memory_graph,
            prev_milestone_id=prev_by_agent.get(aid),
        )
        threads_saved += 1
        messages_added += int(res.get("inserted_messages") or 0)
        if res.get("milestone_id"):
            prev_by_agent[aid] = res["milestone_id"]
            milestones += 1

    return {
        "ok": True,
        "threads_processed": threads_saved,
        "messages_inserted": messages_added,
        "timeline_milestones": milestones,
        "agents": sorted({x["agent_id"] for x in parsed_items}),
    }


def _ensure_sync_state_table(memory: Any) -> None:
    memory.store.execute(
        """CREATE TABLE IF NOT EXISTS chat_sync_state (
            source_ref TEXT PRIMARY KEY,
            mtime_ns INTEGER NOT NULL,
            size INTEGER NOT NULL,
            updated_at TEXT NOT NULL
        )"""
    )
    # Место, до которого файл прочитан, его отпечаток и чего ждёт ещё не сохранённая переписка.
    for имя, тип in (("read_offset", "INTEGER NOT NULL DEFAULT 0"), ("fingerprint", "TEXT NOT NULL DEFAULT ''"),
                     ("seen", "TEXT NOT NULL DEFAULT ''")):
        add_column_safe(memory.store.conn, "chat_sync_state", имя, тип)


def autosync_state(memory: Any) -> str:
    """Можно ли самой программе читать переписки агентов на этом компьютере: on, off или ask (владелец ещё не решил).

    24.12.2026: чтение начиналось сразу при запуске Студии, до согласия с Лицензией и без вопроса. Кто уже подтянул
    переписки прежней версией, тот продолжает как раньше."""
    from . import settings_store
    выбор = settings_store.read(memory).get("chat_autosync")
    if выбор is not None:
        return "on" if выбор == "1" else "off"
    _ensure_sync_state_table(memory)
    return "on" if memory.store.one("SELECT 1 FROM chat_sync_state LIMIT 1") else "ask"


def discover_local_chat_sources(memory: Any = None) -> dict[str, Path | None]:
    """Определяет стандартные локальные директории переписок агентов и передач контекста на этом ПК."""
    import os as _os

    home = Path.home()
    ag_env = _os.environ.get("PADAM_ANTIGRAVITY_BRAIN_DIR", "").strip()
    cc_env = _os.environ.get("PADAM_CLAUDE_PROJECTS_DIR", "").strip()
    br_env = _os.environ.get("PADAM_BRAIN_DIR", "").strip()

    ag_dir = Path(ag_env) if ag_env else (home / ".gemini" / "antigravity" / "brain")
    cc_dir = Path(cc_env) if cc_env else (home / ".claude" / "projects")
    br_dir: Path | None = Path(br_env) if br_env else None
    if br_dir is None:
        # Папка передач контекста — та, из которой они уже читались, либо BRAIN в профиле. Буквы дисков больше не перебираются.
        было = memory.store.one("SELECT source_ref FROM chat_sync_state WHERE source_ref LIKE '%ПЕРЕДАЧА_КОНТЕКСТА_%.md' "
                                "ORDER BY mtime_ns DESC LIMIT 1") if memory is not None else None
        for cand in ([Path(было["source_ref"]).parent] if было else []) + [home / "BRAIN"]:
            if cand.is_dir():
                br_dir = cand
                break
    return {
        "antigravity_root": ag_dir if ag_dir.exists() else None,
        "claude_projects_dir": cc_dir if cc_dir.exists() else None,
        "brain_dir": br_dir if (br_dir and br_dir.exists()) else None,
    }


# 0.9.0 (25.11.2026): разбор переписок — в отдельном процессе. Замер Сестры (Antigravity): Studio отвечала
# за 11–22 с вместо долей секунды. Мой замер на копии живой памяти: один цикл автосинхронизации с изменёнными
# активными переписками — 15,5 с, из них разбор файлов ~9 с чистого Python (parse_antigravity_transcript 5,1 с,
# parse_claude_code_jsonl 3,6 с, маскировка секретов 2,6 с). Пока поток разбирает файл, потоки HTTP-сервера Studio
# почти не получают GIL, и каждый их запрос к SQLite ждёт очереди. В отдельном процессе GIL свой — Studio не ждёт.
_ПУЛ_РАЗБОРА: Any = None


def _разобрать_файл(kind: str, path_str: str, include_workers: bool, было: tuple[int, str, str] | None = None,
                   сохранена: bool = False) -> tuple[dict[str, Any] | None, tuple[int, str, str]]:
    """Разбор одного файла переписки; вызывается и в этом процессе, и в отдельном (должна быть на верхнем уровне).

    было — (место, отпечаток, чего ждёт несохранённая переписка) с прошлого раза. Возвращает (переписка или None, новое состояние)."""
    path = Path(path_str)
    разбор = {"antigravity": parse_antigravity_transcript, "claude": parse_claude_code_jsonl}.get(kind)
    if разбор is None:
        return None, (0, "", "")
    место, отпечаток, ждёт = было or (0, "", "")
    if место > 0 and path.stat().st_size >= место and _отпечаток(path, место) == отпечаток:
        метка: dict[str, Any] = {}
        новое = разбор(path, start=место, метка=метка)
        состояние = (метка["offset"], _отпечаток(path, метка["offset"]), ждёт)
        if сохранена:
            return новое, состояние
        # Переписку ещё не сохраняли: это фоновый прогон, либо в ней нет вопроса или ответа. Целиком перечитываем её,
        # только когда новая реплика может это изменить, а не при каждом росте файла.
        роли = {m["role"] for m in новое["messages"]} if новое else set()
        if not роли or not include_workers and (ждёт == "ничего" or ждёт == "владельца" and "user" not in роли):
            return None, состояние
    метка = {}
    it = разбор(path, метка=метка)
    состояние = (метка["offset"], _отпечаток(path, метка["offset"]), метка["ждёт"])
    return (it if it and (include_workers or not it.get("is_worker")) else None), состояние


def _в_фон() -> None:
    """Помощник, читающий переписки, уступает диск и процессор всему остальному.

    26.12.2026: первый проход читает все переписки (у владельца 22 ГБ), и на жёстком диске другие программы стояли в очереди."""
    try:
        if os.name == "nt":
            import ctypes
            k32 = ctypes.windll.kernel32
            k32.GetCurrentThread.restype = ctypes.c_void_p
            k32.SetThreadPriority(ctypes.c_void_p(k32.GetCurrentThread()), 0x00010000)     # THREAD_MODE_BACKGROUND_BEGIN
        else:
            os.nice(10)
    except Exception:
        pass


def _пул_разбора() -> Any:
    global _ПУЛ_РАЗБОРА
    if _ПУЛ_РАЗБОРА is None:
        from concurrent.futures import ProcessPoolExecutor
        _ПУЛ_РАЗБОРА = ProcessPoolExecutor(max_workers=1, initializer=_в_фон)
    return _ПУЛ_РАЗБОРА


def sync_family_chats_from_disk(
    memory: Any,
    *,
    antigravity_root: Path | None = None,
    claude_projects_dir: Path | None = None,
    brain_dir: Path | None = None,
    use_default_paths: bool = False,
    include_workers: bool = False,
    max_files: int = 40,
    force: bool = False,
    parse_in_subprocess: bool = False,
) -> dict[str, Any]:
    """Быстро и идемпотентно дотягивает изменившиеся переписки агентов и ПЕРЕДАЧА_КОНТЕКСТА_*.md в PADAM."""
    from . import family_dialogs as _fd

    _ensure_sync_state_table(memory)
    if use_default_paths:
        defs = discover_local_chat_sources(memory)
        antigravity_root = antigravity_root or defs["antigravity_root"]
        claude_projects_dir = claude_projects_dir or defs["claude_projects_dir"]
        brain_dir = brain_dir or defs["brain_dir"]

    candidates: list[tuple[float, int, int, str, Path]] = []
    if antigravity_root and Path(antigravity_root).exists():
        for tp in Path(antigravity_root).glob("*/.system_generated/logs/transcript.jsonl"):
            try:
                st = tp.stat()
                candidates.append((st.st_mtime, st.st_mtime_ns, st.st_size, "antigravity", tp))
            except OSError:
                continue
    if claude_projects_dir and Path(claude_projects_dir).exists():
        for jf in Path(claude_projects_dir).rglob("*.jsonl"):
            try:
                st = jf.stat()
                candidates.append((st.st_mtime, st.st_mtime_ns, st.st_size, "claude", jf))
            except OSError:
                continue
    if brain_dir and Path(brain_dir).exists():
        for hp in Path(brain_dir).glob("ПЕРЕДАЧА_КОНТЕКСТА_*.md"):
            try:
                st = hp.stat()
                candidates.append((st.st_mtime, st.st_mtime_ns, st.st_size, "handover", hp))
            except OSError:
                continue

    state_rows = {
        str(r["source_ref"]): (int(r["mtime_ns"]), int(r["size"]), (int(r["read_offset"]), r["fingerprint"], r["seen"]))
        for r in memory.store.query("SELECT source_ref, mtime_ns, size, read_offset, fingerprint, seen FROM chat_sync_state")
    }
    changed: list[tuple[float, int, int, str, Path]] = []
    for item in candidates:
        _, mns, sz, _kind, path = item
        prev = state_rows.get(str(path))
        if not force and prev is not None and prev[:2] == (mns, sz):
            continue
        changed.append(item)

    changed.sort(key=lambda x: x[0], reverse=True)
    lim = max(1, min(int(max_files or 40), 500))
    batch = changed[:lim]

    parsed_items: list[dict[str, Any]] = []
    handover_paths: list[Path] = []
    processed_meta: list[tuple[str, int, int, tuple[int, str, str]]] = []
    пул = None
    if parse_in_subprocess and any(k in ("antigravity", "claude") for _, _, _, k, _ in batch):
        try:
            пул = _пул_разбора()
        except Exception:
            пул = None   # нет отдельного процесса — разбираем здесь, как раньше
    for _, mns, sz, kind, path in batch:
        состояние = (0, "", "")
        try:
            if kind in ("antigravity", "claude"):
                prev = state_rows.get(str(path))
                # Читать с прошлого места можно, только если начало переписки лежит в базе: её могли удалить.
                сохранена = prev is not None and prev[2][0] > 0 and memory.store.one(
                    "SELECT 1 FROM chat_thread WHERE user_id = ? AND source_ref = ? LIMIT 1",
                    (memory.user_id, str(path)[:500])) is not None
                задание = (kind, str(path), include_workers, prev[2] if prev else None, сохранена)
                if пул is not None:
                    it, состояние = пул.submit(_разобрать_файл, *задание).result(timeout=300)
                else:
                    it, состояние = _разобрать_файл(*задание)
                if it and it.get("partial"):
                    # Studio и MCP-сервер работают с одной базой: пока мы читали, этот же кусок мог сохранить другой.
                    сейчас = memory.store.one("SELECT read_offset FROM chat_sync_state WHERE source_ref = ?", (str(path),))
                    if сейчас is None or int(сейчас["read_offset"]) != prev[2][0]:
                        continue
                if it:
                    parsed_items.append(it)
            elif kind == "handover":
                handover_paths.append(path)
            processed_meta.append((str(path), mns, sz, состояние))
        except Exception:
            continue

    parsed_items.sort(key=lambda x: str(x.get("started_at") or ""))
    prev_by_agent: dict[str, str | None] = {}
    threads_updated = 0
    messages_inserted = 0
    milestones = 0
    for it in parsed_items:
        if it.get("partial"):
            it["agent_id"] = "aifa_antigravity" if it["source_kind"] == "antigravity_jsonl" else "aifa_claude"
        aid = it["agent_id"]
        res = save_parsed_thread(
            memory,
            it,
            sync_memory_graph=True,
            prev_milestone_id=prev_by_agent.get(aid),
        )
        threads_updated += 1
        messages_inserted += int(res.get("inserted_messages") or 0)
        if res.get("milestone_id"):
            prev_by_agent[aid] = res["milestone_id"]
            milestones += 1

    dialogs_added = 0
    if handover_paths:
        try:
            dlg_res = _fd.import_files(memory, handover_paths, author="aifa_claude")
            dialogs_added = int(dlg_res.get("added") or 0)
        except Exception:
            dialogs_added = 0

    now_s = _utc_now()
    if processed_meta:
        with memory.store._lock:
            memory.store.conn.executemany(
                """INSERT INTO chat_sync_state (source_ref, mtime_ns, size, updated_at, read_offset, fingerprint, seen)
                   VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(source_ref) DO UPDATE SET mtime_ns=excluded.mtime_ns, size=excluded.size,
                       updated_at=excluded.updated_at, read_offset=excluded.read_offset,
                       fingerprint=excluded.fingerprint, seen=excluded.seen""",
                [(ref, mns, sz, now_s, *сост) for ref, mns, sz, сост in processed_meta],
            )
            memory.store.conn.commit()

    return {
        "ok": True,
        "checked_files": len(candidates),
        "changed_files": len(changed),
        "processed_files": len(processed_meta),
        "threads_updated": threads_updated,
        "messages_inserted": messages_inserted,
        "dialogs_added": dialogs_added,
        "timeline_milestones": milestones,
        "agents": sorted({x["agent_id"] for x in parsed_items}),
    }


def list_threads(
    memory: Any,
    *,
    agent_id: str | None = None,
    q: str = "",
    day: str | None = None,
    hour: str | None = None,
    include_workers: bool = False,
    limit: int = 100,
) -> dict[str, Any]:
    """Хронологический список чатов, календарь по дням и часам и сводка по агентам."""
    lim = max(1, min(int(limit), 500))
    where = ["t.user_id = ?"]
    params: list[Any] = [memory.user_id]
    canon_filter = None
    if agent_id and str(agent_id).strip():
        canon_filter = canonicalize_agent_id(agent_id) or str(agent_id).strip()
        als = agent_aliases_for(canon_filter) or [canon_filter]
        where.append(f"t.agent_id IN ({','.join('?' * len(als))})")
        params.extend(als)
    if day and str(day).strip():
        where.append("(substr(t.started_at, 1, 10) = ? OR EXISTS (SELECT 1 FROM chat_message m WHERE m.thread_id = t.id AND substr(m.created_at, 1, 10) = ?))")
        d_s = str(day).strip()[:10]
        params.extend([d_s, d_s])
    if hour and str(hour).strip():
        h_s = str(hour).strip().replace(" ", "T")[:13]
        where.append("EXISTS (SELECT 1 FROM chat_message m WHERE m.thread_id = t.id AND substr(m.created_at, 1, 13) = ?)")
        params.append(h_s)
    if not include_workers:
        where.append("t.is_worker = 0")
    if q and q.strip():
        части = [like_any_case(поле, q.strip()) for поле in ("t.title", "t.summary", "m.content")]
        where.append(f"({части[0][0]} OR {части[1][0]} OR EXISTS (SELECT 1 FROM chat_message m WHERE m.thread_id = t.id AND {части[2][0]}))")
        params.extend(x for _, хвосты in части for x in хвосты)

    rows = memory.store.query(
        f"""SELECT t.id, t.agent_id, t.title, t.source_kind, t.started_at, t.last_message_at,
                   t.message_count, t.is_worker, t.summary
            FROM chat_thread t
            WHERE {' AND '.join(where)}
            ORDER BY t.started_at DESC LIMIT ?""",
        (*params, lim),
    )
    items = []
    for r in rows:
        ameta = infer_agent_meta(r["agent_id"])
        items.append({
            "id": r["id"],
            "agent_id": r["agent_id"],
            "agent_label": ameta["display_name"],
            "agent_color": ameta["color"],
            "title": r["title"],
            "source_kind": r["source_kind"],
            "started_at": r["started_at"],
            "last_message_at": r["last_message_at"],
            "day": (r["started_at"] or "")[:10],
            "message_count": int(r["message_count"] or 0),
            "is_worker": bool(r["is_worker"]),
            "summary": r["summary"] or "",
        })

    by_ag_rows = memory.store.query(
        """SELECT agent_id, COUNT(*) AS threads, COALESCE(SUM(message_count), 0) AS messages,
                  MIN(started_at) AS first_at, MAX(last_message_at) AS last_at
           FROM chat_thread WHERE user_id = ? AND is_worker = 0
           GROUP BY agent_id ORDER BY last_at DESC""",
        (memory.user_id,),
    )
    merged_ag: dict[str, dict[str, Any]] = {}
    for ar in by_ag_rows:
        ca = canonicalize_agent_id(ar["agent_id"]) or ar["agent_id"]
        am = infer_agent_meta(ca)
        cur = merged_ag.get(ca)
        if not cur:
            merged_ag[ca] = {
                "agent_id": ca,
                "display_name": am["display_name"],
                "color": am["color"],
                "threads": int(ar["threads"] or 0),
                "messages": int(ar["messages"] or 0),
                "first_at": ar["first_at"] or "",
                "last_at": ar["last_at"] or "",
            }
        else:
            cur["threads"] += int(ar["threads"] or 0)
            cur["messages"] += int(ar["messages"] or 0)
            if ar["first_at"] and (not cur["first_at"] or ar["first_at"] < cur["first_at"]):
                cur["first_at"] = ar["first_at"]
            if ar["last_at"] and ar["last_at"] > cur["last_at"]:
                cur["last_at"] = ar["last_at"]
    agents = sorted(merged_ag.values(), key=lambda x: str(x["last_at"] or ""), reverse=True)
    day_where = ["m.user_id = ?"]
    day_params: list[Any] = [memory.user_id]
    if canon_filter:
        als_d = agent_aliases_for(canon_filter) or [canon_filter]
        day_where.append(f"m.agent_id IN ({','.join('?' * len(als_d))})")
        day_params.extend(als_d)
    if not include_workers:
        day_where.append("t.is_worker = 0")
    day_sql_cond = " AND ".join(day_where)
    cal_days = [
        {"day": r["d"], "messages": int(r["msgs"] or 0), "threads": int(r["ths"] or 0)}
        for r in memory.store.query(
            f"""SELECT substr(m.created_at, 1, 10) AS d, COUNT(*) AS msgs, COUNT(DISTINCT m.thread_id) AS ths
               FROM chat_message m JOIN chat_thread t ON t.id = m.thread_id
               WHERE {day_sql_cond} AND length(m.created_at) >= 10
               GROUP BY d ORDER BY d DESC LIMIT 90""",
            tuple(day_params),
        )
    ]
    hour_cond = day_sql_cond
    hour_params = list(day_params)
    if day and str(day).strip():
        hour_cond += " AND substr(m.created_at, 1, 10) = ?"
        hour_params.append(str(day).strip()[:10])
    cal_hours = [
        {"hour": r["h"], "messages": int(r["msgs"] or 0), "threads": int(r["ths"] or 0)}
        for r in memory.store.query(
            f"""SELECT substr(m.created_at, 1, 13) AS h, COUNT(*) AS msgs, COUNT(DISTINCT m.thread_id) AS ths
               FROM chat_message m JOIN chat_thread t ON t.id = m.thread_id
               WHERE {hour_cond} AND length(m.created_at) >= 13
               GROUP BY h ORDER BY h DESC LIMIT 120""",
            tuple(hour_params),
        )
    ]
    return {"threads": items, "total": len(items), "agents": agents, "calendar_days": cal_days, "calendar_hours": cal_hours}


def get_hour_messages(
    memory: Any,
    key: str,
    *,
    agent_id: str | None = None,
    include_workers: bool = False,
    limit: int = 1000,
) -> dict[str, Any]:
    """Возвращает все реплики за конкретный час (YYYY-MM-DDTHH) или день (YYYY-MM-DD) по всем подключённым ИИ."""
    clean = str(key or "").strip().replace(" ", "T")
    if len(clean) >= 13:
        prefix = clean[:13]
        col_len = 13
    elif len(clean) == 10:
        prefix = clean
        col_len = 10
    else:
        raise ValueError("key must be YYYY-MM-DD or YYYY-MM-DDTHH")
    where = ["m.user_id = ?", f"substr(m.created_at, 1, {col_len}) = ?"]
    params: list[Any] = [memory.user_id, prefix]
    if agent_id and str(agent_id).strip():
        ca_h = canonicalize_agent_id(agent_id) or str(agent_id).strip()
        als_h = agent_aliases_for(ca_h) or [ca_h]
        where.append(f"m.agent_id IN ({','.join('?' * len(als_h))})")
        params.extend(als_h)
    if not include_workers:
        where.append("t.is_worker = 0")
    lim = max(1, min(int(limit), 2000))
    rows = memory.store.query(
        f"""SELECT m.id, m.thread_id, m.agent_id, m.seq, m.role, m.author_label, m.content, m.created_at, t.title AS thread_title
           FROM chat_message m JOIN chat_thread t ON t.id = m.thread_id
           WHERE {' AND '.join(where)}
           ORDER BY m.created_at ASC, m.seq ASC LIMIT ?""",
        (*params, lim),
    )
    out = []
    for r in rows:
        d = dict(r)
        am = infer_agent_meta(d.get("agent_id"))
        d["agent_label"] = am["display_name"]
        d["agent_color"] = am["color"]
        out.append(d)
    return {"key": prefix, "granularity": "hour" if col_len == 13 else "day", "count": len(out), "messages": out}


def get_thread_messages(memory: Any, thread_id: str, *, limit: int = 500) -> dict[str, Any]:
    th = memory.store.one(
        """SELECT id, agent_id, title, source_kind, started_at, last_message_at, message_count, is_worker
           FROM chat_thread WHERE id = ? AND user_id = ?""",
        (thread_id, memory.user_id),
    )
    if not th:
        raise ValueError("thread not found")
    lim = max(1, min(int(limit), 2000))
    rows = memory.store.query(
        """SELECT id, seq, role, author_label, content, created_at
           FROM chat_message WHERE thread_id = ? AND user_id = ?
           ORDER BY seq ASC LIMIT ?""",
        (thread_id, memory.user_id, lim),
    )
    am = infer_agent_meta(th["agent_id"])
    return {
        "thread": {
            "id": th["id"],
            "agent_id": th["agent_id"],
            "agent_label": am["display_name"],
            "agent_color": am["color"],
            "title": th["title"],
            "source_kind": th["source_kind"],
            "started_at": th["started_at"],
            "last_message_at": th["last_message_at"],
            "message_count": int(th["message_count"] or 0),
        },
        "messages": [dict(r) for r in rows],
    }


# --- 26.11.2026: переписки → искомая память -------------------------------------------------------------
# Переписки агентов попадали только в chat_message — сырой архив, который не видят ни поиск (recall/padam_search),
# ни списки памяти Studio. Слово владельца «$5 за Chrome Web Store я давно оплатил» лежало в базе, а агент
# его «не помнил». Теперь после каждой синхронизации новые сообщения превращаются в записи памяти:
#   слова владельца            → scope «owner:words», kind «event», важность 0.9;
#   развёрнутые ответы агентов → scope «work:reports», kind «event», важность 0.6.
# Порциями по 50 записей с паузой, чтобы запись не держала базу и Studio не висела на «…».
# Выключить — PADAM_DIALOG_DISTILL=0.

_НЕ_СЛОВО_ВЛАДЕЛЬЦА = (
    "This session is being continued", "<task-notification", "<system-reminder", "Caveat:", "<command-name>",
    "<local-command", "[Request interrupted", "<side-sessions-event", "<ci-monitor-event", "Base directory for this skill",
)
# 0.9.6 (14.12.2026): в окно агента (Antigravity и др.) сообщения вставляют не только люди, но и скрипты других
# агентов Семьи. Раньше всё под ролью «user» записывалось как слово владельца — с доверием и без проверки, и слова
# Сестры подавались агентам как приказ владельца. Пересылка помечается строкой «[relay: имя]», а самоназвание агента
# в начале сообщения выдаёт его так же; такие сообщения идут как слово агента через общую проверку.
_ПЕРЕСЫЛКА_RE = re.compile(r"^\s*\[relay:\s*([^\]\n]{1,64})\]", re.I)
_САМОНАЗВАНИЕ_АГЕНТА_RE = re.compile(
    r"^\s*(?:[@\w ,.\-]{0,40}[,!—-]\s*)?(?:это|this is|i am|i'm|я)\s+(?:aifa|айфа|вега|vega|мира|mira|лира|lyra|анкаа|ankaa|"
    r"нова|nova|майя|maya|луна|luna|сестра|sister|agent|агент)\b|^\s*(?:сестра|sister)[,!]\s",
    re.I,
)


def _голос_агента(текст: str) -> str | None:
    """Имя агента, если сообщение под ролью «user» на деле прислал агент; иначе None."""
    м = _ПЕРЕСЫЛКА_RE.match(текст or "")
    if м:
        return м.group(1).strip()
    if _САМОНАЗВАНИЕ_АГЕНТА_RE.match(текст or ""):
        return "relayed-agent"
    return None


_МИН_ОТЧЁТ = 600
_МАКС_ЗАПИСИ = 6000


def _ensure_distill_state(memory: Any) -> None:
    memory.store.execute(
        "CREATE TABLE IF NOT EXISTS chat_distill_state (user_id TEXT PRIMARY KEY, last_rowid INTEGER NOT NULL, updated_at TEXT NOT NULL)"
    )


def _срез(текст: str) -> str:
    т = re.sub(r"\n{3,}", "\n\n", str(текст or "").strip())
    return т if len(т) <= _МАКС_ЗАПИСИ else т[:_МАКС_ЗАПИСИ] + " …[truncated; full text in the chat archive]"


def distill_dialogs_to_memory(memory: Any, *, limit: int = 300, pause_s: float = 2.0, batch: int = 50) -> dict[str, Any]:
    """Новые сообщения из chat_message → искомые записи памяти (идемпотентно, по отметке rowid)."""
    import os
    import sqlite3 as _sqlite3
    import time as _time

    if os.environ.get("PADAM_DIALOG_DISTILL", "1").strip() in ("0", "false", "no", "off"):
        return {"ok": True, "disabled": True}
    _ensure_distill_state(memory)
    row = memory.store.query("SELECT last_rowid FROM chat_distill_state WHERE user_id=?", (memory.user_id,))
    last = int(row[0]["last_rowid"]) if row else 0
    rows = memory.store.query(
        "SELECT m.rowid AS rid, m.role, m.agent_id, m.created_at, m.content, t.source_kind "
        "FROM chat_message m LEFT JOIN chat_thread t ON t.id = m.thread_id "
        "WHERE +m.user_id=? AND m.rowid > ? ORDER BY m.rowid LIMIT ?",       # «+»: идти по новым строкам, а не по всем
        (memory.user_id, last, max(1, min(int(limit or 300), 5000))),
    )
    итог = {"ok": True, "owner_words": 0, "reports": 0, "duplicates": 0, "skipped": 0, "errors": 0}
    записано = 0

    def _отметка(rid: int) -> None:
        memory.store.execute(
            "INSERT INTO chat_distill_state(user_id, last_rowid, updated_at) VALUES(?,?,?) "
            "ON CONFLICT(user_id) DO UPDATE SET last_rowid=excluded.last_rowid, updated_at=excluded.updated_at",
            (memory.user_id, int(rid), now_iso()),
        )

    for r in rows:
        текст = str(r["content"] or "")
        роль = str(r["role"] or "")
        if роль == "user":
            for хвост in ("This session is being continued", "<system-reminder>"):
                if хвост in текст and not текст.lstrip().startswith(хвост):
                    текст = текст.split(хвост, 1)[0]
        день = str(r["created_at"] or "")[:16].replace("T", " ")
        канал = "Antigravity" if "antigravity" in str(r["source_kind"] or "") else "Claude Code" if "claude" in str(r["source_kind"] or "") else "chat"
        try:
            if роль == "user" and len(текст.strip()) >= 6 and not текст.lstrip().startswith(_НЕ_СЛОВО_ВЛАДЕЛЬЦА) \
                    and (агент_голос := _голос_агента(текст)):
                исход, _ = memory.remember(f"[{день} · {канал}] Relay from {агент_голос}: {_срез(текст)}", kind="event",
                                           importance=0.5, scope="family:relay", origin="agent", guarded=True, journal=True,
                                           agent_id=агент_голос[:64], created_at=r["created_at"])
                ключ = "reports"
            elif роль == "user" and len(текст.strip()) >= 6 and not текст.lstrip().startswith(_НЕ_СЛОВО_ВЛАДЕЛЬЦА):
                # 0.9.8: реплики при дистилляции всегда проходят базовую проверку безопасности (guarded=True);
                # в строгом режиме или при карантине всех записей они также принудительно помечаются origin="agent".
                _strict_distill = bool(config.STRICT or config.MCP_REVIEW_ALL)
                исход, _ = memory.remember(
                    f"[{день} · {канал}] Owner: {_срез(текст)}", kind="event", importance=0.9,
                    scope="owner:words", origin="agent" if _strict_distill else "user",
                    guarded=True, agent_id="owner", created_at=r["created_at"],
                )
                ключ = "owner_words"
            elif роль == "assistant" and len(текст.strip()) >= _МИН_ОТЧЁТ:
                исход, _ = memory.remember(f"[{день} · {r['agent_id']}] Report: {_срез(текст)}", kind="event", importance=0.6,
                                           scope="work:reports", origin="agent", guarded=True, journal=True,
                                           agent_id=str(r["agent_id"] or "agent"),
                                           created_at=r["created_at"])
                ключ = "reports"
            else:
                итог["skipped"] += 1
                continue
            итог[ключ if исход in ("created", "merged", "superseded", "coexists") else "duplicates"] += 1
            записано += 1
            if записано % max(1, int(batch)) == 0:
                _отметка(int(r["rid"]))
                if pause_s:
                    _time.sleep(float(pause_s))
        except _sqlite3.OperationalError as exc:
            итог["errors"] += 1
            итог.setdefault("last_error", f"{type(exc).__name__}: {exc}"[:200])
            break
        except Exception as exc:   # одна сломанная реплика не останавливает остальные
            итог["errors"] += 1
            if not isinstance(exc, (ValueError, TypeError)):    # нет места, запрет записи: дело не в реплике, отметка стоит
                итог.setdefault("last_error", f"{type(exc).__name__}: {exc}"[:200])
                break
            итог.setdefault("last_error", f"{type(exc).__name__}: {exc}"[:200])
            last = int(r["rid"])
        else:
            last = int(r["rid"])
    if rows:
        _отметка(last)
    итог["last_rowid"] = last
    return итог
