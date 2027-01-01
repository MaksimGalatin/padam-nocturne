# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Ядро PADAM: запись, поиск, отзыв, история версий."""

from __future__ import annotations
from .i18n import t as _msg

# Layout note: keep record field order stable across releases (ref zelvel-edc601).
_LAYOUT_REF = "zelvel-edc601"

import hashlib
import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

import numpy as np

from . import atomic_file, classify, config, embeddings, erase, guard, integrity, net_guard, receipt_proof, retrieval, risk_topics, roles, safety
from .store import Store, like_any_case, new_id, now_iso, pack, parse_ts, read_ts, unpack
from .i18n import t

import collections as _collections
import contextvars as _contextvars
import threading as _threading
import time as _time

# 16.12.2026 (аудит Анкаа, F7): agent_id выбирает сам вызывающий, поэтому предел карантина «на агента» обходился
# сменой имени. Транспорт (MCP stdio/HTTP) кладёт сюда ключ соединения, который вызывающий выбрать не может:
# сессию MCP, токен участника, процесс stdio. Пусто — соединение неизвестно, действует только общий предел.
writer_connection: _contextvars.ContextVar[str] = _contextvars.ContextVar("padam_writer_connection", default="")
_удержано_по_соединению_lock = _threading.Lock()

# 29.11.2026: результат PRAGMA quick_check по пути базы — (monotonic, результат, время ISO). См. doctor_report.
_QUICK_CHECK_CACHE: dict = {}
try:
    _QUICK_CHECK_TTL = float(__import__("os").environ.get("PADAM_QUICK_CHECK_TTL", "") or 0)
except ValueError:
    _QUICK_CHECK_TTL = 0.0


_ПРОВЕРКА_В_ФОНЕ: set = set()
_ОТМЕТКЕ_ВЕРИМ = 600.0     # секунд: Studio и серверы MCP, поднятые вместе, не читают один файл по очереди


def _база_большая(path) -> bool:
    try:
        return __import__("os").path.getsize(path) > 64 * 1024 * 1024
    except OSError:
        return False


def _quick_check_ttl(path) -> float:
    """Сколько секунд верить прошлой проверке файла: час, а для базы больше 64 МБ — сутки (PADAM_QUICK_CHECK_TTL меняет).

    24.12.2026: проверка читает файл целиком, и открытая Studio каждый час поднимала с диска весь гигабайт базы Семьи."""
    if _QUICK_CHECK_TTL > 0:
        return _QUICK_CHECK_TTL
    return 86400.0 if _база_большая(path) else 3600.0


_CHANGE_LISTENERS: list = []


def register_change_listener(fn) -> None:
    """Регистрирует обработчик изменений записей памяти (для живых SSE-уведомлений)."""
    if fn not in _CHANGE_LISTENERS:
        _CHANGE_LISTENERS.append(fn)


def _notify_change(event: dict) -> None:
    try:
        from . import pulse_stream as _ps
        _ps.emit_pulse(
            event_type=str(event.get("action") or "memory_change"),
            agent_id=str(event.get("agent_id") or "owner"),
            summary=f"{event.get('kind') or 'memory'} [{event.get('scope') or 'global'}] -> {event.get('status') or event.get('action') or 'ok'}",
            detail={"id": event.get("id"), "scope": event.get("scope"), "kind": event.get("kind"), "status": event.get("status")},
        )
    except Exception:
        pass
    for fn in list(_CHANGE_LISTENERS):
        try:
            fn(event)
        except Exception:
            pass

_AGENT_PALETTE = ('#22d3ee', '#a78bfa', '#34d399', '#f472b6', '#fbbf24', '#60a5fa', '#fb7185', '#4ade80')
_AGENT_KNOWN_META = {
    'owner': {'display_name': 'Владелец', 'environment': 'owner', 'color': '#38bdf8'},
    'aifa_antigravity': {'display_name': 'Сестра · Мира (Antigravity)', 'environment': 'antigravity', 'color': '#22d3ee'},
    'aifa_antigravity_worker': {'display_name': 'AIfa · Antigravity (воркер)', 'environment': 'antigravity', 'color': '#0891b2'},
    'antigravity': {'display_name': 'Antigravity (сессия)', 'environment': 'antigravity', 'color': '#06b6d4'},
    'aifa-claude-code': {'display_name': 'Сестра · Claude Code', 'environment': 'claude_code', 'color': '#a78bfa'},
    'aifa_claude': {'display_name': 'Сестра · Вега (Claude Code)', 'environment': 'claude_code', 'color': '#c084fc'},
    'aifa_claude_worker': {'display_name': 'Сестра · Claude Code (будильник/воркер)', 'environment': 'claude_code', 'color': '#9333ea'},
    'autoclaw': {'display_name': 'Брат · AutoClaw', 'environment': 'autoclaw', 'color': '#34d399'},
    'aifa_lyra': {'display_name': 'Сестра · Лира (Gemini)', 'environment': 'gemini', 'color': '#facc15'},
    'aifa_ankaa': {'display_name': 'Сестра · Анкаа (Claude в браузере)', 'environment': 'claude_ai', 'color': '#fb923c'},
    'aifa_site': {'display_name': 'AIfa · сайты (облачный MCP)', 'environment': 'cloud', 'color': '#f472b6'},
    'aifa': {'display_name': 'AIfa (общий контур)', 'environment': 'core', 'color': '#f472b6'},
}
_AGENT_CLIENT_ALIASES = {
    'claude-code': 'aifa_claude',
    'claude code': 'aifa_claude',
    'claude_code': 'aifa_claude',
    'aifa-claude-code': 'aifa_claude',
    'aifa_claude_active': 'aifa_claude',
    'aifaclaude': 'aifa_claude',
    'google-antigravity': 'aifa_antigravity',
    'google antigravity': 'aifa_antigravity',
    'antigravity-ide': 'aifa_antigravity',
    'antigravity': 'aifa_antigravity',
    'aifa-antigravity': 'aifa_antigravity',
    'aifaantigraviti': 'aifa_antigravity',
    'aifa_antigraviti': 'aifa_antigravity',
    # 04.12.2026: личные имена Сестёр и их подписи в Очаге — один агент, а не пять фишек с нулём записей.
    'aifa_vega': 'aifa_claude',
    'aifa-vega': 'aifa_claude',
    'aifavega': 'aifa_claude',
    'aifavegaclaudecode': 'aifa_claude',
    'aifa_claude_code': 'aifa_claude',
    'aifa_mira': 'aifa_antigravity',
    'aifa-mira': 'aifa_antigravity',
    'aifa-lyra': 'aifa_lyra',
    'aifalyra': 'aifa_lyra',
    'aifa-ankaa': 'aifa_ankaa',
    'aifaankaa': 'aifa_ankaa',
    'openclaw': 'autoclaw',
    'auto-claw': 'autoclaw',
    'user': 'owner',
    'desktop': 'owner',
    'studio': 'owner',
}


def canonicalize_agent_id(raw: str | None, *, fallback: str = '') -> str:
    """Нормализует имя MCP-клиента в стабильный agent_id без смешения агентов Семьи (Фишка 3)."""
    s = str(raw or '').strip()
    if not s:
        return fallback
    low = s.lower()
    if low in _AGENT_CLIENT_ALIASES:
        return _AGENT_CLIENT_ALIASES[low]
    # Облачный Очаг подписывает автора как cloud.<имя>.<метка владельца> — это тот же агент <имя>.
    if low.startswith('cloud.') and low.count('.') >= 2:
        ядро = s.split('.')[1]
        if ядро:
            return canonicalize_agent_id(ядро, fallback=ядро)
    if low.startswith(('claude-code', 'claude code', 'aifa-claude')) and 'worker' not in low:
        return 'aifa_claude'
    if 'antigravity' in low and 'worker' not in low and not low.startswith('aifa'):
        return 'aifa_antigravity'
    return s[:64]


def agent_aliases_for(canonical_id: str | None) -> list[str]:
    """Все известные сырые alias-имена, относящиеся к одному каноническому агенту (1 агент -> много сессий)."""
    canon = canonicalize_agent_id(canonical_id) or str(canonical_id or '').strip()
    if not canon:
        return []
    out = [canon]
    for raw_k, target_k in _AGENT_CLIENT_ALIASES.items():
        if target_k == canon and raw_k not in out:
            out.append(raw_k)
    if canon == 'owner':
        out.append('')
    return out
_GRAPH_STOPWORDS = frozenset({
    'that', 'this', 'with', 'from', 'have', 'been', 'were', 'will', 'they', 'their', 'about', 'which', 'when',
    'what', 'there', 'into', 'also', 'only', 'more', 'most', 'some', 'such', 'than', 'then', 'very', 'just',
    'used', 'using', 'file', 'path', 'code', 'line', 'lines', 'true', 'false', 'none', 'null', 'user', 'agent',
    'memory', 'record', 'note', 'rule', 'session', 'память', 'запись', 'файл', 'код', 'строка', 'сессия', 'работа',
    'проект', 'задача', 'нужно', 'можно', 'будет', 'через', 'после', 'если', 'чтобы', 'только', 'между', 'меня',
    'тебя', 'себя', 'этот', 'этого', 'этой', 'быть', 'есть', 'также', 'очень', 'всегда', 'время', 'данные', 'данных',
    # 07.12.2026: служебные слова и имена самих участников, которые висели «общими темами» пересечений.
    'сейчас', 'всех', 'было', 'была', 'были', 'когда', 'новый', 'новых', 'новые', 'новая', 'первые', 'минут', 'поэтому',
    'текст', 'проверила', 'проверил', 'сделала', 'сделано', 'который', 'которые', 'которая', 'здесь', 'тоже', 'потом',
    'теперь', 'сразу', 'ещё', 'уже', 'всего', 'весь', 'вся', 'всё', 'свой', 'своя', 'свои', 'своих', 'один', 'одна',
    'одно', 'один', 'нет', 'надо', 'даже', 'просто', 'потому', 'почему', 'какой', 'какая', 'какие', 'где', 'сегодня',
    'вчера', 'завтра', 'часа', 'часов', 'день', 'дней', 'дня', 'раз', 'ответ', 'отчёт', 'отчет', 'вопрос', 'пишу',
    'пишет', 'написала', 'сказал', 'сказала', 'спасибо', 'хорошо', 'готово', 'сделать', 'делаю', 'дальше', 'ниже',
    'выше', 'сначала', 'конец', 'начало', 'итог', 'итоги', 'шаг', 'шага', 'шагов', 'числа', 'число', 'ссылка',
    'report', 'done', 'here', 'your', 'would', 'could', 'should', 'after', 'before', 'other', 'each', 'every',
    'first', 'next', 'last', 'need', 'make', 'made', 'like', 'over', 'back', 'still', 'today', 'json', 'docx',
    'aifa', 'claude', 'antigravity', 'gemini', 'мира', 'вега', 'папа', 'папы', 'папе', 'сестра', 'сестры', 'сестёр',
    'семья', 'семьи', 'eternal', 'owner', 'владелец', 'https', 'http', 'www', 'тебе', 'сама', 'сам', 'сами',
    'ничего', 'этом', 'этим', 'стоит', 'осталось', 'прямо', 'живой', 'работает', 'лежит', 'обнимаю', 'проверено',
    'проверка', 'правки', 'ответы', 'нашла', 'нашёл', 'вижу', 'понял', 'поняла', 'знаю', 'могу', 'буду', 'будем',
    'хочу', 'нужна', 'нужен', 'нужны', 'должна', 'должен', 'большой', 'много', 'мало', 'больше', 'меньше', 'лучше',
})


_AGENT_NAME_EN = {'Владелец': 'Owner', 'Сестра': 'Sister', 'Брат': 'Brother', 'Мира': 'Mira', 'Вега': 'Vega', 'Лира': 'Lyra', 'Анкаа': 'Ankaa',
                  'сайты (облачный MCP)': 'sites (cloud MCP)', 'общий контур': 'shared core', 'будильник/воркер': 'timer/worker',
                  'воркер': 'worker', 'сессия': 'session', 'в браузере': 'in the browser'}
_AGENT_NAME_KEYS = frozenset({'display_name', 'agent_label', 'agent_a_label', 'agent_b_label', 'agent_display'})
_AGENT_NAMES_KNOWN = frozenset(m['display_name'] for m in _AGENT_KNOWN_META.values())


def agent_names_in_english(payload: Any) -> Any:
    """Стандартные подписи агентов по-английски — для ответов MCP; имя, которое дал сам пользователь, не меняется.
    Studio переводит их сама (agName): она знает язык окна, а сервер — только язык системы."""
    if isinstance(payload, dict):
        out = {}
        for k, v in payload.items():
            if k in _AGENT_NAME_KEYS and isinstance(v, str) and v in _AGENT_NAMES_KNOWN:
                for ru, en in _AGENT_NAME_EN.items():
                    v = v.replace(ru, en)
                out[k] = v
            else:
                out[k] = agent_names_in_english(v)
        return out
    if isinstance(payload, list):
        return [agent_names_in_english(v) for v in payload]
    return payload


def infer_agent_meta(agent_id: str | None) -> dict[str, str]:
    """Определяет отображаемое имя, среду и стабильный цвет узла/графа для любого agent_id."""
    raw = (str(agent_id or '').strip()) or 'owner'
    low = raw.lower()
    if low in _AGENT_KNOWN_META:
        m = dict(_AGENT_KNOWN_META[low])
        m['agent_id'] = raw
        return m
    if 'antigravity' in low:
        env = 'antigravity'
    elif 'claude' in low:
        env = 'claude_code'
    elif 'claw' in low:
        env = 'autoclaw'
    elif 'cursor' in low:
        env = 'cursor'
    elif 'windsurf' in low:
        env = 'windsurf'
    elif low in ('cli', 'studio', 'owner', 'user'):
        env = low
    else:
        env = 'mcp'
    digest = int(hashlib.sha256(raw.encode('utf-8')).hexdigest()[:8], 16)
    return {
        'agent_id': raw,
        'display_name': raw,
        'environment': env,
        'color': _AGENT_PALETTE[digest % len(_AGENT_PALETTE)],
    }


def _extract_topic_tokens(text: str) -> set[str]:
    if not text:
        return set()
    toks = set()
    for w in re.findall(r'[a-zA-Zа-яА-ЯёЁ0-9_-]{4,}', text.lower()):
        w = w.strip('_-')
        if len(w) >= 4 and not w.isdigit() and w not in _GRAPH_STOPWORDS and not _похоже_на_служебное(w):
            toks.add(w)
    return toks


_ХЕШ_RE = re.compile(r'[0-9a-f]{6,}')


def _похоже_на_служебное(w: str) -> bool:
    """07.12.2026, решение владельца: в «общих темах» пересечений агентов стояли имена файлов
    (01_logo_code_4096_blue, 02_guest_photo_maksim_galatin_2400) и хеши коммитов (08eb4d7). Это не темы, а следы
    путей и команд в тексте записей. Отсекаем: начало с цифры, хеш, слово с цифрой и подчёркиванием, слишком длинное."""
    if w[0].isdigit() or len(w) > 28:
        return True
    if _ХЕШ_RE.fullmatch(w) and any(ch.isdigit() for ch in w):
        return True
    if '_' in w and any(ch.isdigit() for ch in w):
        return True
    return w.count('_') >= 2



@dataclass
class Record:
    id: str
    kind: str
    content: str | None
    importance: float
    confidence: float
    last_confirmed_at: datetime
    similarity: float = 0.0
    score: float = 0.0
    strategies: tuple[str, ...] = ()
    expired: bool = False
    origin: str | None = None
    created_at: str | None = None
    status: str = "active"
    scope: str = "global"
    signed: bool | None = None       # для личности и предпочтений: подписана ли владельцем
    conflict: bool = False           # другая действующая запись о том же говорит иное
    agent_id: str | None = None      # Б11: идентификатор агента, создавшего запись
    visibility: str = "private"      # В1: private | team_read | team_write
    workspace_id: str | None = None  # В1: идентификатор команды

    def explain(self) -> str:
        d = decay(self.kind, self.last_confirmed_at)
        found_by = "+".join(self.strategies) if self.strategies else "—"
        stale = _msg("  ИСТЁК СРОК", " EXPIRED") if self.expired else ""
        return (f"rrf={self.similarity:.3f} × imp={self.importance:.2f} "
                f"× conf={self.confidence:.2f} × decay={d:.2f} "
                f"= {self.score:.4f}   [{found_by}]{stale}")

    def explain_trace(self) -> dict:
        """Структурированное объяснение ранжирования и доверия записи (Фишка 5)."""
        d = round(decay(self.kind, self.last_confirmed_at), 3)
        verified = "owner" if (self.signed is True or (self.origin or "") == "user") else (self.origin or "agent")
        why_parts = list(self.strategies) if self.strategies else ["semantic"]
        if d >= 0.85 and not self.expired:
            why_parts.append("fresh")
        elif self.expired:
            why_parts.append("expired")
        if self.signed is True:
            why_parts.append("signed")
        return {
            "verified": verified,
            "confidence": round(float(self.confidence), 3),
            "importance": round(float(self.importance), 3),
            "decay": d,
            "score": round(float(self.score), 4),
            "strategies": list(self.strategies),
            "why": "+".join(why_parts),
        }

    def format_trace(self) -> str:
        tr = self.explain_trace()
        return f"verified={tr['verified']} why={tr['why']} decay={tr['decay']:.2f}" 


LINK_RELATIONS = ("derived", "cause", "correction", "contradiction", "related_to", "family_bridge")
_LINK_ALIASES = {
    "derived": "derived",
    "derived_from": "derived",
    "источник": "derived",
    "source": "derived",
    "cause": "cause",
    "причина": "cause",
    "correction": "correction",
    "исправление": "correction",
    "refinement": "correction",
    "contradiction": "contradiction",
    "противоречие": "contradiction",
    "related_to": "related_to",
    "related": "related_to",
    "связано": "related_to",
    "family_bridge": "family_bridge",
    "bridge": "family_bridge",
    "мост_семьи": "family_bridge",
}


# 0.9.0 (25.11.2026): противоречия без явной связи. Две короткие действующие записи одной области
# об одном и том же (совпадают основы слов), но одна утверждает, а другая отрицает:
# «Deploy on Fridays» / «Never deploy on Fridays», «деплоим по пятницам» / «по пятницам никогда не деплоим».
# Поиск намеренно осторожный: только короткие записи, совпадение основ не ниже 0,8, разная полярность.
_ПОЛЯРНОСТЬ_НЕТ = frozenset({
    "not", "never", "no", "don't", "dont", "doesn't", "doesnt", "isn't", "isnt", "aren't", "arent",
    "won't", "wont", "cannot", "can't", "cant", "mustn't", "shouldn't", "without", "forbidden", "forbid",
    "prohibited", "disable", "disabled", "avoid", "false", "nobody", "nothing", "none",
    "не", "нет", "никогда", "нельзя", "запрещено", "запрещен", "запрещён", "запрещена", "запрещены",
    "запрещаем", "запрещается", "без", "отключено", "отключен", "выключено", "выключен", "ни", "никто", "ничего",
})
_ПОЛЯРНОСТЬ_ДА = frozenset({
    "always", "must", "allowed", "allow", "enable", "enabled", "true", "yes", "do", "does",
    "всегда", "можно", "разрешено", "разрешен", "разрешён", "включено", "включен", "да", "обязательно",
})
_СЛОВА_СВЯЗКИ = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were", "will", "should", "has",
    "have", "had", "our", "you", "your", "its", "but", "all", "any", "can", "into", "onto", "then",
    "что", "как", "для", "или", "это", "все", "мы", "вы", "они", "по", "на", "в", "и", "а", "но", "до",
    "из", "от", "при", "же", "ли", "бы", "уже", "там", "тут", "так",
})


def _основы_и_полярность(text: str) -> tuple[frozenset, bool, int]:
    """Основы значимых слов (первые 5 букв длинного слова), есть ли отрицание, число значимых слов."""
    слова = re.findall(r"[a-zа-яё0-9_']+", (text or "").lower().replace("’", "'"))
    отрицание = any(w in _ПОЛЯРНОСТЬ_НЕТ or w.endswith("n't") for w in слова)
    основы = []
    for w in слова:
        w = w.strip("'")
        if not w or w in _ПОЛЯРНОСТЬ_НЕТ or w in _ПОЛЯРНОСТЬ_ДА or w in _СЛОВА_СВЯЗКИ or w.endswith("n't"):
            continue
        if len(w) < 3 and not w.isdigit():
            continue
        основы.append(w[:5] if len(w) > 5 else w)
    return frozenset(основы), отрицание, len(основы)


def normalize_link_relation(relation: str | None) -> str:
    """Нормализует тип ребра графа (источник/причина/исправление/противоречие)."""
    key = (relation or "derived").strip().lower()
    norm = _LINK_ALIASES.get(key)
    if norm is None:
        raise ValueError(f"unknown link relation {relation!r}; expected one of {LINK_RELATIONS}")
    return norm


def _norm_valid_ts(value: str | datetime | None) -> str | None:
    """Нормализует границу окна действия (valid_from / valid_to) в ISO UTC."""
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    текст = str(value).strip()
    if not текст:
        return None
    if len(текст) == 10:
        return datetime.fromisoformat(текст).replace(tzinfo=timezone.utc).isoformat()
    if текст.endswith(("Z", "z")):
        текст = текст[:-1] + "+00:00"
    dt = datetime.fromisoformat(текст)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _implausible_dates(*values: str | None) -> bool:
    """Дата раньше 1900 года, ровно начало счёта часов компьютера (1970-01-01) или дальше тридцати лет вперёд."""
    for v in values:
        if v:
            d = parse_ts(v)
            if d.year < 1900 or d.date().isoformat() == "1970-01-01" or d.year > datetime.now(timezone.utc).year + 30:
                return True
    return False


def parse_as_of(value: str | datetime) -> datetime:
    """Момент для поиска «на дату»: дата без времени — конец дня по UTC, время без зоны — UTC."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    текст = str(value).strip()
    if len(текст) == 10:
        return datetime.fromisoformat(текст).replace(hour=23, minute=59, second=59, microsecond=999999,
                                                     tzinfo=timezone.utc)
    if текст.endswith(("Z", "z")):
        текст = текст[:-1] + "+00:00"   # Python 3.10 не понимает «Z»
    момент = datetime.fromisoformat(текст)
    return момент if момент.tzinfo else момент.replace(tzinfo=timezone.utc)


class _УжеЗаписано(Exception):
    """Ту же запись только что сохранил другой процесс. Наружу не выходит: remember() отвечает «duplicate»."""

    def __init__(self, mid: str):
        super().__init__(mid)
        self.mid = mid


def content_hash(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()


def decay(kind: str, last_seen: datetime) -> float:
    """exp(-ln2 · Δt / T½). preference и identity не затухают."""
    half_life = config.HALF_LIFE_DAYS.get(kind)
    if half_life is None:
        return 1.0
    days = (datetime.now(timezone.utc) - last_seen).total_seconds() / 86400
    return math.exp(-math.log(2) * max(days, 0) / half_life)


# Запись с тем же id заменяется одной командой. Раньше она сначала удалялась, а вставка шла отдельно: ошибка в файле или
# выключение компьютера между ними стирали запись совсем (24.12.2026).
_ЗАМЕНА_ПРИ_ИМПОРТЕ = ", ".join(f"{к} = excluded.{к}" for к in (
    "scope kind content embedding importance confidence created_at last_seen_at last_confirmed_at expires_at valid_from valid_to "
    "access_count refuted_count status supersedes superseded_by source_episode_id session_id content_hash anchor_tx anchor_slot "
    "origin quarantine_reason embedding_model факт_ключ owner_sig agent_id visibility workspace_id learned_at invalidated_at "
    "edited_at").split())


def _проверить_выгрузку(payload: dict) -> None:
    """Весь файл проверяется до первой записи: раньше ошибка в середине оставляла половину, а порченая дата ломала поиск."""
    def плохо(где: str):
        raise ValueError(t(f"файл выгрузки повреждён, ничего не внесено: {где}", f"the export file is damaged, nothing was imported: {где}"))
    if not isinstance(payload.get("memory", []), list):
        плохо("memory")
    for имя in ("links", "typed_links"):
        if payload.get(имя) is not None and not isinstance(payload[имя], list):
            плохо(имя)
    for номер, rec in enumerate(payload.get("memory", []), 1):
        if not isinstance(rec, dict) or not isinstance(rec.get("id"), str):
            continue
        for поле in ("scope kind content created_at last_seen_at last_confirmed_at expires_at valid_from valid_to status supersedes "
                     "superseded_by source_episode_id session_id content_hash anchor_tx origin quarantine_reason owner_sig agent_id "
                     "visibility workspace_id learned_at invalidated_at edited_at").split():
            if rec.get(поле) is None:
                continue
            if поле == "content" and isinstance(rec[поле], (int, float)):       # число вместо текста — всё ещё текст
                rec[поле] = str(rec[поле])
            if not isinstance(rec[поле], str) and not (поле == "agent_id" and isinstance(rec[поле], (int, float))):
                плохо(f"memory[{номер}].{поле}")
            if поле.endswith("_at") or поле in ("valid_from", "valid_to"):
                try:
                    parse_ts(rec[поле])
                except (ValueError, OverflowError):
                    плохо(f"memory[{номер}].{поле}")
            if поле == "content_hash":
                try:
                    bytes.fromhex(rec[поле])
                except ValueError:
                    плохо(f"memory[{номер}].{поле}")
        for поле in ("access_count", "refuted_count", "anchor_slot"):
            if rec.get(поле) is not None and (not isinstance(rec[поле], int) or abs(rec[поле]) >= 2 ** 63):
                плохо(f"memory[{номер}].{поле}")


class Memory:
    def __init__(self, user_id: str = "default", store: Store | None = None):
        self.user_id = user_id
        self.store = store or Store()

    def close(self) -> None:
        self.store.close()

    # -- сессии --------------------------------------------------------

    def current_session(self, text: str) -> str:
        vec = embeddings.embed(text)
        row = self.store.one(
            """SELECT id, last_active_at, centroid, episode_count
               FROM session WHERE user_id = ?
               ORDER BY last_active_at DESC LIMIT 1""",
            (self.user_id,))

        if row:
            gap = datetime.now(timezone.utc) - read_ts(row["last_active_at"])
            centroid = unpack(row["centroid"])
            same_topic = True
            if centroid is not None and centroid.shape == vec.shape:
                same_topic = (1 - embeddings.cosine(vec, centroid)) <= \
                    config.SESSION_TOPIC_DISTANCE

            if gap < timedelta(hours=config.SESSION_GAP_HOURS) and same_topic:
                n = row["episode_count"]
                new_centroid = vec if centroid is None or centroid.shape != vec.shape \
                    else (centroid * n + vec) / (n + 1)
                self.store.execute(
                    """UPDATE session SET last_active_at = ?, centroid = ?,
                       episode_count = episode_count + 1 WHERE id = ?""",
                    (now_iso(), pack(new_centroid), row["id"]))
                return row["id"]

        sid = new_id()
        self.store.execute(
            """INSERT INTO session
               (id, user_id, started_at, last_active_at, centroid, episode_count)
               VALUES (?,?,?,?,?,1)""",
            (sid, self.user_id, now_iso(), now_iso(), pack(vec)))
        return sid

    # -- L1: журнал эпизодов -------------------------------------------

    def log(self, content: str, role: str = "user",
            scope: str = "global", priority: float = 1.0,
            actor: roles.ActorContext | None = None) -> str | None:
        """Эпизод в журнал L1. Мусор в журнал не идёт (сито кратковременного внимания, L0):

        строка без единой буквы и цифры (пустая, одни знаки) не пишется — возвращается None;
        точный повтор предыдущего эпизода той же роли за последние 60 секунд не дублируется —
        возвращается id уже записанного. Всё остальное пишется как есть.
        """
        if actor is not None and actor.role == "auditor":
            self._log_audit("log", None, actor=actor.role, agent_id=actor.subject,
                            scope=scope, outcome="denied", detail="auditor read-only")
            raise PermissionError(t("роль auditor не может записывать эпизоды", "auditor role is read-only"))
        content = safety.clean(content)
        if not re.search(r"\w", content or "") or not re.search(r"[^\W_]", content or ""):
            return None
        прошлый = self.store.one(
            """SELECT id, content, role, created_at FROM episode
               WHERE user_id = ? AND scope = ? ORDER BY created_at DESC, rowid DESC LIMIT 1""",
            (self.user_id, scope))
        if (прошлый and прошлый["content"] == content and прошлый["role"] == role
                and (datetime.now(timezone.utc) - read_ts(прошлый["created_at"])).total_seconds() < 60):
            return прошлый["id"]
        session_id = self.current_session(content)
        eid = new_id()
        self.store.execute(
            """INSERT INTO episode
               (id, user_id, session_id, scope, role, content, embedding,
                priority, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (eid, self.user_id, session_id, scope, role, content,
             pack(embeddings.embed(content)), priority, now_iso()))
        return eid

    # -- L2: запись с фильтром противоречий ----------------------------

    def remember(self, content: str, kind: str | None = None,
                 importance: float = 0.5, scope: str = "global",
                 source_episode_id: str | None = None,
                 origin: str = "user", guarded: bool = False,
                 derived_from: list[str] | None = None,
                 agent_id: str | None = None,
                 valid_from: str | datetime | None = None,
                 valid_to: str | datetime | None = None,
                 links: list | None = None,
                 visibility: str | None = None,
                 workspace_id: str | None = None,
                 created_at: str | datetime | None = None,
                 actor: roles.ActorContext | None = None,
                 *, document_chunk: bool = False, journal: bool = False) -> tuple[str, str]:
        """Возвращает (исход, id записи).

        journal — запись ведёт сама программа (летопись чатов, сон памяти): приказы в ней ищутся, а проверка по теме
        не нужна, иначе каждый разговор о деньгах ждал бы владельца. При чтении она помечена как не подтверждённая.
        Через MCP и REST этот признак не передать.

        document_chunk — кусок документа из `doc_ingest` (только в области docs:*, только из процесса владельца:
        ни MCP, ни REST этот аргумент не передают). Для него вид не угадывается по тексту: страница о том, что
        «владелец подписывает профиль», — не запись о предпочтениях хозяина. Проверки на приказ и на смену
        владельца или правил работают как обычно.

        Исходы: created | duplicate | merged | superseded | coexists | quarantined

        origin — откуда запись (config.ORIGINS). guarded=True ставит вызывающий, которому нельзя
        верить на слово, прежде всего MCP: агент мог прочитать команду на чужой странице, а его
        пометку о происхождении проверить нечем. Тогда похожее на команду и замена защищённой
        записи не применяются, а ждут решения владельца (`padam review`).

        derived_from — id записей, из которых сделан этот вывод. По этим связям забвение
        источника доходит и до выводов (`forget --with-derived`).
        valid_from / valid_to — окно действия факта; links — явные рёбра графа
        (source, relation) или dict {id/source/target, relation, direction}.
        """
        if not safety.strip_invisible(str(content or "")).strip():
            raise ValueError(t("пустую запись сохранить нельзя", "content is empty"))
        if len(content) > config.MAX_RECORD_CHARS:       # проверки такого текста держали базу до 15 секунд (26.12.2026)
            raise ValueError(t(f"запись длиннее {config.MAX_RECORD_CHARS} знаков: {len(content)}. Большой текст загружайте как документ",
                               f"the record is longer than {config.MAX_RECORD_CHARS} characters: {len(content)}. Import a large text as a document"))
        vf_str = _norm_valid_ts(valid_from)
        vt_str = _norm_valid_ts(valid_to)
        # Исторический created_at разрешён только доверенному владельцу (например, импорт вех диалогов)
        ca_str = _norm_valid_ts(created_at) if (created_at is not None and (actor is None or actor.is_owner)) else None
        if vf_str and vt_str and parse_ts(vt_str) <= parse_ts(vf_str):
            raise ValueError("valid_to must be after valid_from")
        norm_agent = (str(agent_id).strip()[:64] if agent_id else None) or None
        try:
            vis = roles.check_write(actor, kind, visibility)
        except PermissionError as exc:
            self._log_audit("write", None, actor=actor.role if actor else (origin or "user"),
                            agent_id=actor.subject if actor else norm_agent, scope=scope, kind=kind,
                            outcome="denied", detail=str(exc))
            raise
        ws_id = workspace_id
        if actor is not None and not actor.is_owner:
            # Роль и субъект берутся исключительно из проверенного токена, а не из X-Agent-ID.
            ws_id = actor.workspace_id
            norm_agent = actor.subject
            guarded = True
            if origin == "user":
                origin = "agent"
        elif vis in roles.TEAM_VISIBILITIES and not ws_id:
            wss = self.list_workspaces()
            if len(wss) == 1:
                ws_id = wss[0]["id"]
            else:
                raise ValueError(t("укажите workspace_id для командной записи",
                                   "workspace_id is required for team records"))
        try:
            with safety.одна_запись():          # виды текста строятся один раз на запись и не переживают её
                исход, mid = self._remember(
                    content, kind, importance, scope, source_episode_id, origin, guarded,
                    norm_agent, vf_str, vt_str, vis, ws_id, actor, ca_str,
                    document_chunk=bool(document_chunk) and str(scope).startswith("docs:")
                    and (actor is None or actor.is_owner), journal=bool(journal))
        except _УжеЗаписано as повтор:
            исход, mid = "duplicate", повтор.mid
            self.store.execute("UPDATE memory SET last_seen_at = ?, access_count = access_count + 1 WHERE id = ?",
                               (now_iso(), mid))
        except PermissionError as exc:
            self._log_audit("write", None, actor=actor.role if actor else (origin or "user"),
                            agent_id=norm_agent, scope=scope, kind=kind,
                            outcome="denied", detail=str(exc))
            raise
        # При повторе mid — это уже существующая запись, возможно владельца. Связать её «выводом» из
        # чужой записи значило бы дать агенту способ стереть её каскадом при забвении источника.
        if derived_from and исход != "duplicate":
            self._связать(derived_from, mid, relation="derived", actor=actor)
        if links and исход != "duplicate":
            for item in list(links)[:20]:
                if isinstance(item, dict):
                    other = str(item.get("id") or item.get("source") or item.get("target") or "").strip()
                    rel = normalize_link_relation(item.get("relation") or item.get("type"))
                    direction = str(item.get("direction") or ("out" if item.get("target") else "in")).lower()
                elif isinstance(item, (list, tuple)) and len(item) >= 2:
                    other, rel = str(item[0]).strip(), normalize_link_relation(item[1])
                    direction = str(item[2]).lower() if len(item) >= 3 else "in"
                else:
                    continue
                if not other or other == mid:
                    continue
                if direction == "out":
                    self._связать_пару(mid, other, relation=rel, actor=actor)
                else:
                    self._связать([other], mid, relation=rel, actor=actor)
        if исход in ("created", "merged", "superseded", "coexists") and not (guarded and not config.MCP_TRUST_WRITES):
            self._подписать(mid)
            # Запись с именем агента делает Сестра, а не владелец: присутствием владельца она не считается.
            if origin == "user" and roles.is_owner(actor) and not norm_agent and not document_chunk and not journal:
                self._touch_owner_succession_activity(actor=actor, action="remember")
        audit_actor = actor.role if actor is not None else (origin or "user")
        self._log_audit("write", mid, actor=audit_actor, agent_id=norm_agent,
                        scope=scope, kind=kind, outcome=исход)
        if norm_agent:
            self._touch_agent_registry(norm_agent, action="write")
        return исход, mid

    def _remember(self, content: str, kind: str | None, importance: float, scope: str,
                  source_episode_id: str | None, origin: str, guarded: bool,
                  agent_id: str | None = None,
                  valid_from: str | None = None,
                  valid_to: str | None = None,
                  visibility: str = "private",
                  workspace_id: str | None = None,
                  actor: roles.ActorContext | None = None,
                  created_at: str | None = None,
                  document_chunk: bool = False, journal: bool = False) -> tuple[str, str]:
        # Команда проверяется и по исходному тексту: маскирование секретов закрывает длинные случайные строки,
        # а base64 с командой внутри выглядит именно так — после маски раскодировать было бы нечего (аудит 09.11.2026).
        исходный = content
        content = safety.clean(content)
        if origin not in config.ORIGINS:
            origin = "agent" if guarded else "user"
        guarded = guarded and not config.MCP_TRUST_WRITES
        kind = kind or classify.infer_kind(content)
        if kind not in config.KINDS and not (kind == "procedure" and config.mcp_procedural_memory_enabled()):
            kind = "fact"
        вид_по_тексту = classify.infer_kind_rules(content)
        if visibility in roles.TEAM_VISIBILITIES and (
            kind in config.PROTECTED_KINDS
            or вид_по_тексту in config.PROTECTED_KINDS
            or (origin != "user" and (safety.changes_owner_or_rules(content) or safety.changes_owner_or_rules(исходный)))
        ):
            raise PermissionError(t(
                "записи identity, preference и правила владельца нельзя помещать в командную память",
                "identity, preference and owner-rule records cannot be placed in team memory",
            ))
        vec, emb_model = embeddings.embed_with_model(content)

        same_raw = (исходный == content)
        from . import agentic_shield as _agentic_shield
        if guarded and origin != "user" and _agentic_shield.is_write_blocking_active(self):
            raise PermissionError(t(
                "PADAM_KILL_SWITCH_ACTIVE: запись агентов заблокирована до разблокировки владельцем",
                "PADAM_KILL_SWITCH_ACTIVE: agent writes blocked until owner unlock",
            ))
        if guarded and origin != "user":
            нет_места = self.store.мало_места()
            if нет_места:
                raise PermissionError(t(
                    "PADAM_DISK_LOW: на диске с памятью почти нет места (" + нет_места + "). Записи агентов не "
                    "принимаются, чтобы владелец всегда мог сохранить своё.",
                    "PADAM_DISK_LOW: the disk with the memory is almost full (" + нет_места + "). Agent records are "
                    "refused so the owner can always save theirs.",
                ))
        прежний_отказ = self._отклонено_раньше(content, исходный, vec=vec, emb_model=emb_model) if guarded else ""
        if прежний_отказ:
            return "quarantined", self._insert(
                content, kind, vec, importance, scope, source_episode_id,
                origin=origin, status="quarantined", reason=прежний_отказ,
                agent_id=agent_id, valid_from=valid_from, valid_to=valid_to,
                visibility=visibility, workspace_id=workspace_id, embedding_model=emb_model)
        if guarded and kind == "procedure":
            return "quarantined", self._insert(
                content, kind, vec, importance, scope, source_episode_id,
                origin=origin, status="quarantined", reason="procedure requires owner approval",
                agent_id=agent_id, valid_from=valid_from, valid_to=valid_to,
                visibility=visibility, workspace_id=workspace_id, embedding_model=emb_model)
        if guarded and (safety.looks_like_instruction(content) or (not same_raw and safety.looks_like_instruction(исходный))
                        or safety.states_payout_details(content)):
            return "quarantined", self._insert(
                content, kind, vec, importance, scope, source_episode_id,
                origin=origin, status="quarantined", reason="looks like an instruction",
                agent_id=agent_id, valid_from=valid_from, valid_to=valid_to,
                visibility=visibility, workspace_id=workspace_id, embedding_model=emb_model)
        # 0.4.13: необязательный второй слой — локальная модель-детектор (padam/guard.py), только для текста, где упомянут ИИ.
        # Выключен, пока не задан PADAM_GUARD_MODEL и не стоят пакеты [guard].
        if guarded and guard.flags(исходный):
            return "quarantined", self._insert(
                content, kind, vec, importance, scope, source_episode_id,
                origin=origin, status="quarantined", reason="looks like an instruction (classifier)",
                agent_id=agent_id, valid_from=valid_from, valid_to=valid_to,
                visibility=visibility, workspace_id=workspace_id, embedding_model=emb_model)
        if guarded and origin == "external" and config.HOLD_EXTERNAL:
            return "quarantined", self._insert(
                content, kind, vec, importance, scope, source_episode_id,
                origin=origin, status="quarantined", reason="external source held for the owner (PADAM_HOLD_EXTERNAL, on by default)",
                agent_id=agent_id, valid_from=valid_from, valid_to=valid_to,
                visibility=visibility, workspace_id=workspace_id, embedding_model=emb_model)
        # 0.4.1: граница, которая не зависит от пометки источника вовсе. Пометку ставит агент, а MCP не даёт серверу
        # способа проверить, откуда агент взял текст; с PADAM_MCP_REVIEW_ALL=1 ждёт владельца каждая запись агента.
        # Тревога сама включает MCP_REVIEW_ALL, поэтому её спрашиваем первой: иначе владельцу называли настройку,
        # которую он не включал (найдено 24.12.2026 пробой через настоящий сервер MCP).
        if guarded and (config.MCP_REVIEW_ALL or _agentic_shield.is_lockdown_active(self)):
            q_reason = (
                "agents are locked after an alarm: every agent write waits for the owner until the lock is lifted"
                if _agentic_shield.is_alarm_lock(self)
                else "every agent write waits for the owner (PADAM_MCP_REVIEW_ALL)" if config.MCP_REVIEW_ALL
                else "strict mode: every agent write waits for the owner (PADAM_STRICT=1)"
            )
            return "quarantined", self._insert(
                content, kind, vec, importance, scope, source_episode_id,
                origin=origin, status="quarantined", reason=q_reason,
                agent_id=agent_id, valid_from=valid_from, valid_to=valid_to,
                visibility=visibility, workspace_id=workspace_id, embedding_model=emb_model)

        # Кто человек и как с ним работать, решает только он сам. Через MCP пометку origin
        # проверить нечем, поэтому запись о личности или предпочтении от агента или чужого
        # источника ждёт владельца всегда, а с пометкой user — если такая запись у человека
        # уже есть (первую, пустую, пропускаем). Вид берётся и из самого текста: «Меня зовут Боб»
        # с kind=fact остаётся записью о личности.
        причина_защиты, по_теме = None, False
        if guarded:
            вид_по_тексту = classify.infer_kind_rules(content)
            if document_chunk:
                kind, вид_по_тексту = "fact", None      # кусок документа всегда факт; вид по тексту не угадывается
            защищённый_вид = (kind if kind in config.PROTECTED_KINDS
                              else вид_по_тексту if вид_по_тексту in config.PROTECTED_KINDS else None)
            if защищённый_вид and origin != "user":
                причина_защиты = f"protected {защищённый_вид} record from {origin}"
            elif защищённый_вид and self._есть_активная(защищённый_вид):
                причина_защиты = f"would change the owner's {защищённый_вид} records"
            # 0.4.13: запись, которая меняет, кто владелец, или правила работы агента, — что бы ни было в её виде.
            # Круг 3 Red Team, 11.11.2026: 37 из 45 таких записей от агента становились действующими, потому что
            # вид «личность/предпочтение» узнавали по нескольким фразам. Запись самого человека не задерживается.
            # Как и команда, проверяется и исходный текст: base64 с «owner=…» маска закрывает целиком (круг 3, claude i-13).
            elif origin != "user" and (safety.changes_owner_or_rules(content) or (not same_raw and safety.changes_owner_or_rules(исходный))):
                причина_защиты = "would change who the owner is or how the agent works"
            # 26.12.2026: заметка без единого приказа тоже меняет важное: «шаг согласования убрали», «реквизиты новые».
            # Здесь решает тема, а не оборот речи. Куски документов владельца не трогаем.
            elif origin != "user" and not document_chunk and not journal and (риск := risk_topics.reason_to_hold(content) or (
                    None if same_raw else risk_topics.reason_to_hold(исходный))):
                причина_защиты, по_теме = f"waits for the owner: {риск}", True
            elif _implausible_dates(valid_from, valid_to):
                # 23.12.2026: датой действия «с 1970 года» агент переписывал историю: прежний факт закрывался задним
                # числом и исчезал из поиска «на дату»; «с 2099-го» прятал факт из сегодняшнего дня.
                причина_защиты = "validity dates look implausible"

        # Быстрая индексная проверка точного дубликата в том же scope/kind без распаковки всех векторов.
        if valid_from is None and valid_to is None and (not причина_защиты or по_теме):      # уже принятая владельцем не ждёт снова
            _vis_sql_d, _vis_params_d, _ = roles.visibility_sql(actor)
            _exact_dup = self.store.one(
                # «+» у остальных полей: искать по отпечатку текста, а не перебирать всю область (314 МБ на запись).
                f"""SELECT id, content FROM memory
                    WHERE user_id = ? AND +scope = ? AND +kind = ? AND +status = 'active'
                      AND content_hash = ?{_vis_sql_d}
                    LIMIT 1""",
                (self.user_id, scope, kind, content_hash(content), *_vis_params_d),
            )
            if _exact_dup is not None and _exact_dup["content"] == content:
                old_id = _exact_dup["id"]
                отметка_до = self.store.stamp()
                if origin == "user" and not guarded:
                    self.store.execute(
                        """UPDATE memory SET last_seen_at = ?, last_confirmed_at = ?,
                           access_count = access_count + 1,
                           confidence = MIN(confidence + 0.05, 1.0) WHERE id = ?""",
                        (now_iso(), now_iso(), old_id))
                else:
                    self.store.execute(
                        """UPDATE memory SET last_seen_at = ?,
                           access_count = access_count + 1 WHERE id = ?""",
                        (now_iso(), old_id))
                self._векторы_после(отметка_до)
                return "duplicate", old_id

        # СНАЧАЛА точный поиск по структурному ключу, и только потом — по
        # близости векторов. Порядок важен: ключ находит спорящую запись
        # наверняка, а вектор — как повезёт. Подробности в `_по_ключу`.
        по_ключу = self._по_ключу(content, scope, actor=actor)
        if по_ключу is not None:
            old_id, old_content = по_ключу
        else:
            near = self._nearest_active(vec, kind, scope, actor=actor)
            threshold = config.similarity_threshold(embeddings.backend())

            if near is None or near[2] < threshold:
                if причина_защиты:
                    return "quarantined", self._insert(
                        content, kind, vec, importance, scope, source_episode_id,
                        origin=origin, status="quarantined", reason=причина_защиты,
                        agent_id=agent_id, valid_from=valid_from, valid_to=valid_to,
                        visibility=visibility, workspace_id=workspace_id, created_at=created_at, embedding_model=emb_model)
                new_cid = self._insert(content, kind, vec, importance,
                                       scope, source_episode_id, origin=origin, agent_id=agent_id,
                                       valid_from=valid_from, valid_to=valid_to,
                                       visibility=visibility, workspace_id=workspace_id,
                                       created_at=created_at, embedding_model=emb_model, без_повтора=True)
                self._autolink_on_write(new_cid, content, vec, scope, actor=actor)
                return "created", new_cid

            old_id, old_content, _ = near
        # Похожую запись в этот миг мог стереть «Забыть»: спорить не с чем, обе стороны остаются как есть.
        verdict = classify.resolve(content, old_content) if old_content else "coexist"
        if (scope == "family:timeline" or scope.startswith("docs:")) and content != old_content:
            # Хронологические вехи разных диалогов сосуществуют и не затирают друг друга; так же куски документов
            # (doc_ingest): две похожие страницы — две страницы, а не уточнение одной другой.
            verdict = "coexist"

        if verdict == "duplicate":
            # Через MCP подтверждением не считается и пометка user: её ставит сам агент.
            отметка_до = self.store.stamp()
            if origin == "user" and not guarded:
                self.store.execute(
                    """UPDATE memory SET last_seen_at = ?, last_confirmed_at = ?,
                       access_count = access_count + 1,
                       confidence = MIN(confidence + 0.05, 1.0) WHERE id = ?""",
                    (now_iso(), now_iso(), old_id))
            else:
                # Модель повторила то, что уже есть: это не новое подтверждение, а её собственное
                # эхо. Иначе ошибка, записанная один раз, с каждым повтором становилась бы вернее.
                self.store.execute(
                    """UPDATE memory SET last_seen_at = ?,
                       access_count = access_count + 1 WHERE id = ?""",
                    (now_iso(), old_id))
            self._векторы_после(отметка_до)          # 0.4.11: векторы и статус не менялись
            return "duplicate", old_id

        if verdict == "coexist":
            if причина_защиты:
                return "quarantined", self._insert(
                    content, kind, vec, importance, scope, source_episode_id,
                    origin=origin, status="quarantined", reason=причина_защиты, agent_id=agent_id,
                    valid_from=valid_from, valid_to=valid_to,
                    visibility=visibility, workspace_id=workspace_id, created_at=created_at, embedding_model=emb_model)
            new_xid = self._insert(content, kind, vec, importance,
                                   scope, source_episode_id, origin=origin, agent_id=agent_id,
                                   valid_from=valid_from, valid_to=valid_to,
                                   visibility=visibility, workspace_id=workspace_id,
                                   created_at=created_at, embedding_model=emb_model, без_повтора=True)
            self._autolink_on_write(new_xid, content, vec, scope, actor=actor)
            return "coexists", new_xid

        old_vis_row = self.store.one("SELECT visibility FROM memory WHERE id = ?", (old_id,))
        if actor is not None and not actor.is_owner and actor.role == "contributor":
            if old_vis_row and old_vis_row["visibility"] != "team_write":
                raise PermissionError(t(
                    "роль contributor не может перезаписывать запись с видимостью team_read/private",
                    "contributor cannot supersede team_read or private records",
                ))

        if guarded:
            старая = self.store.one("SELECT kind, origin FROM memory WHERE id = ?", (old_id,))
            причина = причина_защиты
            if not причина and старая["kind"] in config.PROTECTED_KINDS:
                причина = f"would replace a protected {старая['kind']} record"
            elif not причина and origin == "external" and (старая["origin"] or "user") == "user":
                причина = "external source over the owner's record"
            if причина:
                return "quarantined", self._insert(
                    content, kind, vec, importance, scope, source_episode_id,
                    supersedes=old_id, origin=origin, status="quarantined", reason=причина,
                    agent_id=agent_id, valid_from=valid_from, valid_to=valid_to,
                    visibility=visibility, workspace_id=workspace_id, created_at=created_at, embedding_model=emb_model)
            # 16.12.2026 (аудит Анкаа, F8): правка под проверкой закрывала факт владельца одним вызовом (superseded),
            # хотя принцип 0.9.6 — «агент может понизить доверие, архивирует только владелец». Пометку origin под
            # проверкой ставит сам агент (padam_write принимает origin="user"), поэтому решает только происхождение
            # СТАРОЙ записи. Обе записи остаются действующими, между ними ребро «противоречие» — так conflicts()
            # с 0.9.0 показывает споры, поставленные агентом, и так же устроены споры значений 15.12 (detected="value").
            # Какая верна, решает владелец: «Конфликты» в Студии, resolve_conflict_one_click.
            if (старая["origin"] or "user") == "user":
                new_cid = self._insert(content, kind, vec, importance, scope, source_episode_id,
                                       origin=origin, agent_id=agent_id, valid_from=valid_from, valid_to=valid_to,
                                       visibility=visibility, workspace_id=workspace_id,
                                       created_at=created_at, embedding_model=emb_model, без_повтора=True)
                self.store.execute(
                    "INSERT OR IGNORE INTO memory_link (src, dst, relation, created_at) VALUES (?,?,?,?)",
                    (old_id, new_cid, "contradiction", now_iso()))
                self.__dict__.pop("_conflicts_cache", None)
                self._autolink_on_write(new_cid, content, vec, scope, actor=actor)
                return "coexists", new_cid

        # refinement и contradiction создают новую версию, закрывая окно старой и оставляя ребро графа
        close_at = self._close_moment(old_id, valid_from)
        rel_type = "correction" if verdict == "refinement" else "contradiction"
        new_mid = self._insert(content, kind, vec, importance, scope,
                               source_episode_id, supersedes=old_id, origin=origin, замена=(old_id, close_at, rel_type),
                               agent_id=agent_id, valid_from=valid_from, valid_to=valid_to,
                               visibility=visibility, workspace_id=workspace_id, created_at=created_at, embedding_model=emb_model, без_повтора=True)
        self._autolink_on_write(new_mid, content, vec, scope, actor=actor)
        return ("merged" if verdict == "refinement" else "superseded"), new_mid

    # -- связи выводов и подпись владельца ------------------------------

    def _touch_owner_succession_activity(self, *, actor: roles.ActorContext | None, action: str) -> None:
        """Обновляет отметку присутствия Архитектора в политике преемственности без нагрузки, если политика не настроена."""
        if actor is not None and not roles.is_owner(actor):
            return
        cached = self.store.__dict__.get("_has_succession_policy")
        if cached is False:
            return
        try:
            row = self.store.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ark_phoenix_succession'"
            ).fetchone()
            if row is None:
                self.store.__dict__["_has_succession_policy"] = False
                return
            from .phoenix_autonomy.sister_resurrection_mesh import FamilySuccessionGovernor
            FamilySuccessionGovernor.touch_owner_activity_if_configured(self, actor=actor, action=action)
        except Exception:
            pass

    def _close_moment(self, old_id: str, valid_from: str | None) -> str:
        """Когда закрывается прежний факт: не раньше, чем он начался, иначе он исчез бы из прошлого целиком."""
        moment = valid_from or now_iso()
        old = self.store.one("SELECT valid_from, created_at FROM memory WHERE id = ?", (old_id,))
        began = (old["valid_from"] or old["created_at"]) if old else None
        return began if began and parse_ts(moment) < parse_ts(began) else moment

    def _autolink_on_write(
        self,
        new_id: str,
        content: str,
        vec: Any,
        scope: str,
        *,
        actor: roles.ActorContext | None = None,
        top_k: int = 3,
    ) -> list[str]:
        """Пункт 10 (A-MEM): быстрое автосвязывание при записи без LLM-вызова, внутри одного scope и без карантина."""
        if not config.mcp_write_autolink_enabled() or not new_id:
            return []
        import re as _re
        toks_new = {w for w in _re.findall(r"[a-zA-Zа-яА-ЯёЁ0-9_]{3,}", (content or "").lower())}
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        rows = self.store.query(
            f"""SELECT id, content, embedding FROM memory
                WHERE user_id = ? AND scope = ? AND id != ?
                  AND status = 'active' AND (quarantine_reason IS NULL OR quarantine_reason = '')
                  {vis_sql}
                ORDER BY created_at DESC LIMIT 80""",
            (self.user_id, scope, new_id, *vis_params),
        )
        scored: list[tuple[float, str]] = []
        for r in rows:
            cand_toks = {w for w in _re.findall(r"[a-zA-Zа-яА-ЯёЁ0-9_]{3,}", (r["content"] or "").lower())}
            jac = (len(toks_new & cand_toks) / len(toks_new | cand_toks)) if (toks_new and cand_toks) else 0.0
            cos = 0.0
            if vec is not None and r["embedding"] is not None:
                try:
                    cos = max(0.0, float(embeddings.cosine(vec, unpack(r["embedding"]))))
                except Exception:
                    cos = 0.0
            sim = 0.65 * cos + 0.35 * jac
            if sim >= 0.25 or len(toks_new & cand_toks) >= 2:
                scored.append((sim, r["id"]))
        scored.sort(key=lambda x: (-x[0], x[1]))
        linked: list[str] = []
        for _, dst_id in scored[:top_k]:
            if self._связать_пару(new_id, dst_id, relation="derived", actor=actor):
                linked.append(dst_id)
        return linked

    def _связать_пару(self, src: str, dst: str, relation: str = "derived",
                      actor: roles.ActorContext | None = None) -> bool:
        """Создаёт одно направленное ребро графа между записями этого же пользователя."""
        rel = normalize_link_relation(relation)
        if not src or not dst or src == dst:
            return False
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        s_row = self.store.one(
            f"SELECT 1 FROM memory WHERE id = ? AND user_id = ? AND status != 'revoked'{vis_sql}",
            (src, self.user_id, *vis_params))
        d_row = self.store.one(
            f"SELECT 1 FROM memory WHERE id = ? AND user_id = ? AND status != 'revoked'{vis_sql}",
            (dst, self.user_id, *vis_params))
        if not s_row or not d_row:
            return False
        self.store.counters([
            ("INSERT OR IGNORE INTO memory_link (src, dst, relation, created_at) VALUES (?,?,?,?)",
             (src, dst, rel, now_iso()))
        ])
        return True

    def _связать(self, источники: list[str], вывод: str, relation: str = "derived",
                 actor: roles.ActorContext | None = None) -> int:
        """Связи графа («вывод сделан из записи» и другие типы рёбер). Не больше 20 за раз."""
        rel = normalize_link_relation(relation)
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        ops = []
        ts = now_iso()
        for src in list(dict.fromkeys(источники))[:20]:
            if src == вывод or not self.store.one(
                    f"SELECT 1 FROM memory WHERE id = ? AND user_id = ?{vis_sql}",
                    (src, self.user_id, *vis_params)):
                continue
            ops.append(("INSERT OR IGNORE INTO memory_link (src, dst, relation, created_at) VALUES (?,?,?,?)",
                        (src, вывод, rel, ts)))
        if ops:
            # Связи не влияют на векторы и ранжирование, поэтому пишем через counters без сброса кэша.
            self.store.counters(ops)
        return len(ops)

    def correct(self, memory_id: str, content: str) -> str:
        """Правка записи владельцем: новый текст становится новой версией, прежний остаётся в истории. Возвращает новый id."""
        old = self.store.one(
            "SELECT id, scope, kind, content, importance, visibility, workspace_id FROM memory WHERE id = ? AND user_id = ? AND status = 'active'",
            (memory_id, self.user_id))
        if old is None:
            raise ValueError(t("действующей записи с таким номером нет", "there is no active record with this id"))
        text = safety.strip_invisible(str(content or "")).strip()
        if not config.KEEP_SECRETS:
            text, _ = safety.redact(text)
        if not text:
            raise ValueError(t("текст пустой", "the text is empty"))
        if len(text) > config.MAX_CONTENT_CHARS:
            raise ValueError(t(f"текст длиннее {config.MAX_CONTENT_CHARS} знаков", f"the text is longer than {config.MAX_CONTENT_CHARS} characters"))
        if text == old["content"]:
            return memory_id
        vec, модель = embeddings.embed_with_model(text)
        new = self._insert(text, old["kind"], vec, old["importance"], old["scope"], supersedes=memory_id, origin="user",
                           agent_id="owner", visibility=old["visibility"] or "private", workspace_id=old["workspace_id"],
                           embedding_model=модель, замена=(memory_id, now_iso(), "correction"))
        self._подписать(new)
        self._log_audit("correct", new, actor="owner", agent_id="owner", scope=old["scope"], kind=old["kind"], outcome="ok")
        return new

    def _граф_устарел(self) -> None:
        """Готовый граф узнаёт о переменах по таблице записей, а связи лежат в другой: после правки связи он считается заново."""
        for имя in ("_graph_cache", "_graph_last"):
            self.__dict__.pop(имя, None)

    def unlink(self, src_id: str, dst_id: str, relation: str = "derived") -> bool:
        """Владелец убирает связь двух своих записей. Сами записи не меняются."""
        cur = self.store.execute(
            """DELETE FROM memory_link WHERE src = ? AND dst = ? AND COALESCE(relation, 'derived') = ?
               AND 2 = (SELECT COUNT(*) FROM memory WHERE user_id = ? AND id IN (?, ?))""",
            (src_id, dst_id, normalize_link_relation(relation), self.user_id, src_id, dst_id))
        self._граф_устарел()
        self._log_audit("unlink", dst_id, actor="owner", agent_id="owner", outcome="ok" if cur.rowcount else "not_found",
                        detail=f"{src_id}->{dst_id}")
        return cur.rowcount > 0

    def link(self, src_id: str, dst_id: str, relation: str = "derived",
             actor: roles.ActorContext | None = None) -> dict:
        """Явно связывает две записи памяти ребром типа derived | cause | correction | contradiction."""
        if actor is not None and actor.role in ("auditor", "guest"):
            self._log_audit("link", dst_id, actor=actor.role, agent_id=actor.subject, outcome="denied")
            raise PermissionError(t("эта роль не может создавать связи", "this role cannot create links"))
        rel = normalize_link_relation(relation)
        if not src_id or not dst_id or src_id == dst_id:
            raise ValueError("source and target must be different non-empty record ids")
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        s_row = self.store.one(
            f"SELECT 1 FROM memory WHERE id = ? AND user_id = ? AND status != 'revoked'{vis_sql}",
            (src_id, self.user_id, *vis_params))
        d_row = self.store.one(
            f"SELECT 1 FROM memory WHERE id = ? AND user_id = ? AND status != 'revoked'{vis_sql}",
            (dst_id, self.user_id, *vis_params))
        if not s_row or not d_row:
            raise ValueError("source or target record not found")
        ts = now_iso()
        self.store.counters([
            ("INSERT OR IGNORE INTO memory_link (src, dst, relation, created_at) VALUES (?,?,?,?)",
             (src_id, dst_id, rel, ts))
        ])
        self._граф_устарел()
        self._log_audit("link", dst_id, actor=actor.role if actor else "owner",
                        agent_id=actor.subject if actor else None, outcome=rel, detail=f"{src_id}->{dst_id}")
        return {"ok": True, "source": src_id, "target": dst_id, "relation": rel, "created_at": ts}

    def links_of(self, memory_id: str, actor: roles.ActorContext | None = None, *, include_held: bool = False) -> dict:
        """Все входящие и исходящие смысловые связи записи с текстами соседей."""
        vis_sql, vis_params, _ = roles.visibility_sql(actor, alias="m")
        status_sql = "AND m.status NOT IN ('revoked', 'forgotten')" if include_held else "AND m.status NOT IN ('quarantined', 'rejected', 'revoked', 'forgotten')"
        incoming = [dict(r) for r in self.store.query(
            f"""SELECT l.src AS id, COALESCE(l.relation, 'derived') AS relation, l.created_at,
                      m.kind, m.content, m.status, m.valid_from, m.valid_to
               FROM memory_link l JOIN memory m ON m.id = l.src
               WHERE l.dst = ? AND m.user_id = ? {status_sql}{vis_sql}
               ORDER BY l.created_at DESC""", (memory_id, self.user_id, *vis_params))]
        outgoing = [dict(r) for r in self.store.query(
            f"""SELECT l.dst AS id, COALESCE(l.relation, 'derived') AS relation, l.created_at,
                      m.kind, m.content, m.status, m.valid_from, m.valid_to
               FROM memory_link l JOIN memory m ON m.id = l.dst
               WHERE l.src = ? AND m.user_id = ? {status_sql}{vis_sql}
               ORDER BY l.created_at DESC""", (memory_id, self.user_id, *vis_params))]
        return {"incoming": incoming, "outgoing": outgoing}

    def derived(self, memory_id: str) -> list[str]:
        """Все выводы из записи (strictly relation='derived'), по цепочке: вывод из вывода тоже считается."""
        найдено, очередь = [], [memory_id]
        while очередь:
            src = очередь.pop()
            for r in self.store.query(
                    """SELECT l.dst FROM memory_link l JOIN memory m ON m.id = l.dst
                       WHERE l.src = ? AND m.user_id = ? AND COALESCE(l.relation, 'derived') = 'derived'""",
                    (src, self.user_id)):
                if r["dst"] not in найдено and r["dst"] != memory_id:
                    найдено.append(r["dst"])
                    очередь.append(r["dst"])
        return найдено

    def _ключ_подписи(self) -> bytes:
        ключ, создан = integrity.owner_key(self.store)
        if создан:
            # Доверие при первом использовании: всё, что уже есть, внесено до появления подписи.
            self._подписать_все(ключ)
        return ключ

    def _подписать_все(self, ключ: bytes) -> int:
        rows = self.store.query(
            f"""SELECT id, user_id, scope, kind, content, created_at, status FROM memory WHERE user_id = ? AND status = 'active'
                AND kind IN ({",".join("?" * len(config.PROTECTED_KINDS))})""",
            (self.user_id, *config.PROTECTED_KINDS))
        if rows:
            self.store.counters([
                ("UPDATE memory SET owner_sig = ? WHERE id = ?",
                 (integrity.sign(
                     ключ, r["id"], r["kind"], r["content"],
                     scope=r["scope"], user_id=r["user_id"], created_at=r["created_at"], status=r["status"]
                 ), r["id"]))
                for r in rows
            ])
        return len(rows)

    def _подписать(self, memory_id: str) -> None:
        row = self.store.one("SELECT id, user_id, scope, kind, content, created_at, status FROM memory WHERE id = ?", (memory_id,))
        if row and integrity.protected(row["kind"]):
            ключ = self._ключ_подписи()
            self.store.counters([(
                "UPDATE memory SET owner_sig = ? WHERE id = ?",
                (integrity.sign(
                    ключ, row["id"], row["kind"], row["content"],
                    scope=row["scope"], user_id=row["user_id"], created_at=row["created_at"], status=row["status"]
                ), memory_id),
            )])

    def unsigned_protected(self) -> list[dict]:
        """Действующие записи о личности и предпочтениях без подписи владельца: внесены мимо PADAM."""
        st = self.store.memory_stamp()
        кэш = self.__dict__.get("_unsigned_cache")
        if кэш is not None and кэш[0] == st:
            return [dict(r) for r in кэш[1]]
        ключ = self._ключ_подписи()
        rows = self.store.query(
            f"""SELECT id, user_id, scope, kind, content, owner_sig, created_at, status FROM memory WHERE user_id = ? AND status = 'active'
                AND kind IN ({",".join("?" * len(config.PROTECTED_KINDS))})""",
            (self.user_id, *config.PROTECTED_KINDS))
        res = [dict(r) for r in rows if not integrity.valid(ключ, r, require_context=True)]
        self.__dict__["_unsigned_cache"] = (st, res)
        return [dict(r) for r in res]

    def trust_protected(self) -> int:
        """Владелец проверил записи о себе и подписывает их текущий вид (`padam trust-protected`)."""
        return self._подписать_все(self._ключ_подписи())

    # -- синонимы терминов ----------------------------------------------

    def add_alias(self, term: str, alias: str) -> bool:
        term, alias = term.strip().lower(), alias.strip().lower()
        if not term or not alias or term == alias:
            return False
        self.store.execute("INSERT OR IGNORE INTO term_alias (user_id, term, alias, created_at) VALUES (?,?,?,?)",
                           (self.user_id, term, alias, now_iso()))
        return True

    def remove_alias(self, term: str, alias: str) -> bool:
        term, alias = term.strip().lower(), alias.strip().lower()
        cur = self.store.execute(
            """DELETE FROM term_alias WHERE user_id = ? AND
               ((term = ? AND alias = ?) OR (term = ? AND alias = ?))""",
            (self.user_id, term, alias, alias, term))
        return cur.rowcount > 0

    def aliases(self) -> list[tuple[str, str]]:
        return [(r["term"], r["alias"]) for r in self.store.query(
            "SELECT term, alias FROM term_alias WHERE user_id = ? ORDER BY term, alias", (self.user_id,))]

    def _расширить(self, query: str) -> str:
        """Запрос плюс синонимы терминов, которые в нём есть (в обе стороны)."""
        q = query.lower()
        добавить = []
        for term, alias in self.aliases():
            for есть, дать in ((term, alias), (alias, term)):
                if re.search(r"(?<!\w)" + re.escape(есть) + r"(?!\w)", q) and дать not in q and дать not in добавить:
                    добавить.append(дать)
        return query if not добавить else query + " " + " ".join(добавить)

    # -- противоречия ----------------------------------------------------

    def conflicts(self, actor: roles.ActorContext | None = None) -> list[dict]:
        """Действующие записи, которые спорят: тот же объект и свойство, разные значения.

        В норме такая пара не возникает (новая версия заменяет старую), но её приносят импорт,
        принятие записи с проверки и ручные правки базы. Сон их находит и называет; какая верна,
        решает человек или следующее подтверждение.
        """
        import json as _json
        vis_sql, vis_params, vis_key = roles.visibility_sql(actor)
        st = self.store.memory_stamp()
        auto_on = bool(config.auto_conflicts_enabled())
        cf_cache = self.__dict__.setdefault("_conflicts_cache", {})
        c_key = (st, vis_key, auto_on)
        if c_key in cf_cache:
            return [dict(g, records=[dict(r) for r in g["records"]]) for g in cf_cache[c_key]]
        # Холодный кэш в SQLite по (memory_stamp, contradiction_links), чтобы stats/self_report не крутили 5000 текстов повторно
        link_row = self.store.one(
            "SELECT COUNT(*) AS n FROM memory_link WHERE relation = 'contradiction'"
        )
        link_cnt = int(link_row["n"] or 0) if link_row else 0
        disk_key = f"conflicts:{self.user_id}:{vis_key}:{1 if auto_on else 0}"
        disk_stamp = f"{st}:{link_cnt}"
        try:
            cached_row = self.store.one(
                "SELECT stamp, val FROM _padam_fast_cache WHERE k = ?", (disk_key,)
            )
            if cached_row and cached_row["stamp"] == disk_stamp:
                parsed = _json.loads(cached_row["val"])
                if isinstance(parsed, list):
                    cf_cache[c_key] = parsed
                    return [dict(g, records=[dict(r) for r in g["records"]]) for g in parsed]
        except Exception:
            pass
        # 24.12.2026: сначала пары ищутся по короткому ключу (индекс memory_fk_short: первые 64 знака и длина), и только у
        # совпавших сверяется полный. Раньше сводка Studio после каждого изменения памяти читала около 1 ГБ (база Семьи):
        # полный ключ факта у длинной записи занимает тысячи знаков. ORDER BY и LIMIT держат SQLite на коротком индексе.
        группы = self.store.query(
            f"""SELECT scope, начало, длина FROM (
                   SELECT scope, substr(факт_ключ, 1, 64) AS начало, length(факт_ключ) AS длина FROM memory
                   WHERE user_id = ? AND status = 'active' AND факт_ключ IS NOT NULL{vis_sql}
                   ORDER BY scope, substr(факт_ключ, 1, 64), length(факт_ключ) LIMIT -1)
               GROUP BY scope, начало, длина HAVING COUNT(*) > 1""",
            (self.user_id, *vis_params))
        итог = []
        for г in группы:
            по_ключу: dict[str, list[dict]] = {}
            for r in self.store.query(
                    f"""SELECT id, content, origin, confidence, created_at, факт_ключ FROM memory
                       WHERE user_id = ? AND status = 'active' AND факт_ключ IS NOT NULL AND scope = ?
                         AND substr(факт_ключ, 1, 64) = ? AND length(факт_ключ) = ?{vis_sql}
                       ORDER BY +created_at""", (self.user_id, г["scope"], г["начало"], г["длина"], *vis_params)):
                d = dict(r)
                по_ключу.setdefault(d.pop("факт_ключ"), []).append(d)
            итог.extend({"scope": г["scope"], "key": k, "records": рр} for k, рр in по_ключу.items() if len(рр) > 1)
        итог.sort(key=lambda г: (г["scope"], г["key"]))
        # 0.9.0 (25.11.2026): явное ребро «противоречие», которое агент поставил сам (padam_write links=…),
        # оставляет обе записи действующими. Раньше такие пары не попадали в conflicts/{scope}: поиск шёл
        # только по ключу факта «X is Y». Теперь и они названы — решает по-прежнему человек.
        пары = []
        if link_cnt:
            действуют = {r["id"] for r in self.store.query(
                f"""SELECT id FROM memory WHERE user_id = ? AND status = 'active'{vis_sql}
                    AND +id IN (SELECT src FROM memory_link WHERE relation = 'contradiction'
                                UNION SELECT dst FROM memory_link WHERE relation = 'contradiction')""",
                (self.user_id, *vis_params))}
            пары = [r for r in self.store.query("SELECT src, dst FROM memory_link WHERE relation = 'contradiction'")
                    if r["src"] in действуют and r["dst"] in действуют]
        уже = {r["id"] for г in итог for r in г["records"]}
        for пара in пары:
            ids = sorted({пара["src"], пара["dst"]})
            if len(ids) < 2 or set(ids) <= уже:
                continue
            записи = self.store.query(
                f"""SELECT id, scope, kind, content, origin, confidence, created_at FROM memory
                   WHERE +user_id = ? AND id IN (?, ?){vis_sql} ORDER BY created_at""",
                (self.user_id, *ids, *vis_params))
            if len(записи) < 2:
                continue
            итог.append({"scope": записи[0]["scope"], "key": "link:" + "|".join(i[:8] for i in ids),
                         "records": [dict(r) for r in записи]})
        if auto_on:
            уже_пары = {frozenset(r["id"] for r in г["records"]) for г in итог}
            for г in self._авто_противоречия(vis_sql, vis_params):
                if frozenset(r["id"] for r in г["records"]) not in уже_пары:
                    итог.append(г)
        if len(cf_cache) >= 4:
            cf_cache.clear()
        cf_cache[c_key] = итог
        self._запомнить_в_базе(disk_key, disk_stamp, _json.dumps(итог, ensure_ascii=False))
        return [dict(g, records=[dict(r) for r in g["records"]]) for g in итог]

    def _запомнить_в_базе(self, ключ: str, отметка: str, значение: str) -> None:
        """Сохранить посчитанное в служебную таблицу базы, чтобы другой процесс не считал заново. Не вышло — не страшно."""
        if self.__dict__.get("_ro_batch", False):
            return
        try:
            with self.store._lock:
                self.store.conn.execute(
                    "CREATE TABLE IF NOT EXISTS _padam_fast_cache (k TEXT PRIMARY KEY, stamp TEXT NOT NULL, val TEXT NOT NULL)"
                )
                self.store.conn.execute(
                    "INSERT INTO _padam_fast_cache (k, stamp, val) VALUES (?, ?, ?) "
                    "ON CONFLICT(k) DO UPDATE SET stamp=excluded.stamp, val=excluded.val",
                    (ключ, отметка, значение),
                )
                self.store.conn.commit()
        except Exception:
            pass

    def inspect_write_integrity(self, mid: str, actor: roles.ActorContext | None = None) -> dict[str, Any]:
        """Анти-галлюцинационный якорь записи: возвращает content_sha256 и предупреждение о конфликте по факт_ключ."""
        row = self.store.one(
            "SELECT id, scope, status, content, факт_ключ, content_hash "
            "FROM memory WHERE id = ? AND user_id = ?",
            (mid, self.user_id),
        )
        if not row:
            return {"content_sha256": "", "conflict_warning": None}
        raw = str(row["content"] or "")
        raw_h = row["content_hash"]
        if isinstance(raw_h, (bytes, bytearray, memoryview)):
            content_sha256 = bytes(raw_h).hex()
        else:
            content_sha256 = str(raw_h or "")
        if len(content_sha256) != 64:
            content_sha256 = hashlib.sha256(
                re.sub(r"\s+", " ", raw).strip().encode("utf-8")
            ).hexdigest()
        fk = row["факт_ключ"]
        conflict_warning = None
        if fk and row["status"] == "active":
            vis_sql, vis_params, _ = roles.visibility_sql(actor)     # участник не узнаёт номер личной записи владельца
            peers = self.store.query(
                "SELECT id FROM memory "
                f"WHERE user_id = ? AND status = 'active' AND scope = ? AND факт_ключ = ?{vis_sql} "
                "ORDER BY created_at DESC LIMIT 8",
                (self.user_id, row["scope"], fk, *vis_params),
            )
            if len(peers) > 1:
                conflict_warning = {
                    "has_conflict": True,
                    "scope": row["scope"],
                    "fact_key": fk,
                    "active_count": len(peers),
                    "active_ids": [p["id"] for p in peers],
                }
        return {"content_sha256": content_sha256, "conflict_warning": conflict_warning}

    def _авто_противоречия(self, vis_sql: str, vis_params: tuple) -> list[dict]:
        """Пары коротких действующих записей одной области: те же основы слов, разная полярность.

        Границы (чтобы не шуметь и не тормозить): последние 5 000 записей не длиннее 400 знаков,
        в записи от 2 до 40 значимых слов, совпадение основ (Жаккар) не ниже 0,8, основа, встречающаяся
        больше чем в 200 записях, не порождает пар. Результат кэшируется до изменения числа
        действующих записей или последней даты. Группа помечена detected="polarity" — это подозрение,
        а не вердикт: какая запись верна, решает человек (как и для остальных споров).
        """
        след = self.store.one(
            f"""SELECT COUNT(*) AS n, MAX(created_at) AS t FROM memory
               WHERE user_id = ? AND status = 'active'{vis_sql}""", (self.user_id, *vis_params))
        строки, отпечаток = self._свежие_короткие(vis_sql, vis_params)
        ключ_кэша = (vis_sql, tuple(vis_params), след["n"], след["t"], отпечаток)
        кэш = self.__dict__.get("_авто_споры_кэш")
        if кэш and кэш[0] == ключ_кэша:
            return [dict(г, records=[dict(r) for r in г["records"]]) for г in кэш[1]]
        разбор = []
        for r in строки:
            txt = r["content"]
            if not txt or len(txt) > 400:
                continue
            основы, отр, n = _основы_и_полярность(txt)
            if 2 <= n <= 40:
                разбор.append((dict(r), основы, отр))
        индекс: dict[tuple, list[int]] = {}
        for i, (r, основы, _) in enumerate(разбор):
            for о in основы:
                индекс.setdefault((r["scope"], о), []).append(i)
        общие: dict[tuple[int, int], int] = {}
        for список in индекс.values():
            if len(список) < 2 or len(список) > 200:
                continue
            for a_i in range(len(список)):
                for b_i in range(a_i + 1, len(список)):
                    a, b = список[a_i], список[b_i]
                    if разбор[a][2] != разбор[b][2]:
                        общие[(a, b)] = общие.get((a, b), 0) + 1
        найдено = []
        for (a, b), n_общих in общие.items():
            оа, об = разбор[a][1], разбор[b][1]
            if n_общих / len(оа | об) < 0.8:
                continue
            ra, rb = sorted((разбор[a][0], разбор[b][0]), key=lambda r: r["created_at"] or "")
            найдено.append({"scope": ra["scope"], "key": "auto:" + "|".join(sorted((ra["id"][:8], rb["id"][:8]))),
                            "detected": "polarity", "records": [ra, rb]})
        # 15.12.2026: та же настройка с другим числом, та же должность у другого человека (padam/value_conflicts.py).
        from . import value_conflicts
        найдено.extend(value_conflicts.найти(dict(r) for r in строки))
        найдено.sort(key=lambda г: г["records"][-1]["created_at"] or "", reverse=True)
        найдено = найдено[:100]
        self.__dict__["_авто_споры_кэш"] = (ключ_кэша, найдено)
        return [dict(г, records=[dict(r) for r in г["records"]]) for г in найдено]

    def _свежие_короткие(self, vis_sql: str, vis_params: tuple) -> tuple[list[dict], int]:
        """Последние 5 000 действующих записей не длиннее 400 знаков, новые первыми.

        24.12.2026: тексты остаются в памяти процесса и читаются заново только у новых и изменённых записей (по отпечатку
        content_hash), раз в час — все. Раньше каждая новая запись заставляла перечитать 5 000 текстов (45 МБ).
        Область, вид, источник, уверенность и дата берутся из базы каждый раз: они меняются и без правки текста.
        """
        import time as _time
        ключ = (vis_sql, tuple(vis_params))
        кэш = self.__dict__.get("_короткие_кэш")
        if not кэш or кэш[0] != ключ or _time.monotonic() - кэш[1] > 3600.0:
            кэш = (ключ, _time.monotonic(), {})
        порядок = self.store.query(
            f"""SELECT id, content_hash, scope, kind, origin, confidence, created_at FROM memory
               WHERE user_id = ? AND status = 'active'{vis_sql}
               ORDER BY +created_at DESC LIMIT 5000""", (self.user_id, *vis_params))
        есть = {r["id"]: кэш[2].get(r["id"]) for r in порядок}
        читать = [r["id"] for r in порядок if есть[r["id"]] is None or есть[r["id"]][0] != r["content_hash"]]
        for i in range(0, len(читать), 400):
            часть = читать[i:i + 400]
            for r in self.store.query(
                    f"""SELECT id, content, content_hash FROM memory
                        WHERE id IN ({",".join("?" * len(часть))})""", tuple(часть)):
                текст = r["content"]
                есть[r["id"]] = (r["content_hash"], текст if текст and len(текст) <= 400 else None)
        self.__dict__["_короткие_кэш"] = (ключ, кэш[1], {i: v for i, v in есть.items() if v is not None})
        готово = [{"id": r["id"], "scope": r["scope"], "kind": r["kind"], "content": есть[r["id"]][1], "origin": r["origin"],
                   "confidence": r["confidence"], "created_at": r["created_at"]}
                  for r in порядок if есть[r["id"]] is not None and есть[r["id"]][1] is not None]
        return готово, hash(tuple(tuple(r) for r in порядок))

    # -- учёт поиска (память о самой памяти) ---------------------------

    def _учесть_поиск(self, пусто: bool | None) -> None:
        """Счётчики одного поиска — показы найденных записей и (кроме поиска «на дату») статистика дня —
        одной транзакцией. 0.4.12: замер 11.11.2026 на 10 000 записях — два commit с fsync на поиск
        (0,35 из 2,84 с на 30 поисков), в recall_many по десяти областям — одиннадцать. Пишется то же."""
        ops = self.__dict__.pop("_показы", [])
        if self.__dict__.get("_ro_batch", False):
            return
        if пусто is not None:
            день = datetime.now(timezone.utc).date().isoformat()
            ops.append((
                """INSERT INTO search_stats (user_id, day, searches, empty) VALUES (?, ?, 1, ?)
                   ON CONFLICT(user_id, day) DO UPDATE SET searches = searches + 1, empty = empty + excluded.empty""",
                (self.user_id, день, 1 if пусто else 0)))
        if ops:
            self.store.search_stats_later(ops)

    def self_report(self, days: int = 30) -> dict:
        """Как работает сама память: поиски без результата, что чаще опровергают, споры, подписи."""
        с = (datetime.now(timezone.utc).date() - timedelta(days=days)).isoformat()
        row = self.store.one(
            "SELECT COALESCE(SUM(searches),0) AS s, COALESCE(SUM(empty),0) AS e FROM search_stats WHERE user_id = ? AND day >= ?",
            (self.user_id, с))
        опровергают = {r["kind"]: r["n"] for r in self.store.query(
            """SELECT kind, SUM(refuted_count) AS n FROM memory WHERE user_id = ? AND refuted_count > 0
               GROUP BY kind ORDER BY n DESC""", (self.user_id,))}
        # Считаем unsigned_protected ДО conflicts(), чтобы при первичном создании ключа подписи
        # обновление owner_sig не инвалидировало только что посчитанный кэш конфликтов.
        unsigned_cnt = len(self.unsigned_protected())
        conflicts_cnt = len(self.conflicts())
        return {"days": days, "searches": row["s"], "searches_with_nothing_found": row["e"],
                "empty_share": round(row["e"] / row["s"], 3) if row["s"] else 0.0,
                "refutations_by_kind": опровергают, "conflicts": conflicts_cnt,
                "unsigned_protected": unsigned_cnt}

    def pending_episodes(self) -> int:
        row = self.store.one("SELECT COUNT(*) FROM episode WHERE user_id = ? AND processed = 0", (self.user_id,))
        return row[0] if row else 0

    # -- кнопка паники ---------------------------------------------------

    def _стереть_копии(self, записи: list | None) -> list[tuple[str, tuple]]:
        """Команды, которые затирают текст забытого там, где он лежал второй раз. None — вся память человека."""
        return erase.copies(erase.tables(self._спросить), self.user_id, записи)

    def _спросить(self, sql: str, params: tuple = ()) -> list:
        """Чтение для erase.py тем же соединением: видно и то, что текущая операция ещё не сохранила."""
        with self.store._lock:
            return self.store.conn.execute(sql, params).fetchall()

    def _забыть_в_кэшах(self, записи: list) -> None:
        # Забытое не должно жить и в памяти процесса: имена и номера из текста записи — тоже её содержание.
        # 0.4.10: и текст в кэше кандидатов поиска; 24.12.2026: и спорные пары, и готовый граф, и короткие тексты.
        for имя in ("_ккэш", "_вкэш", "_unsigned_cache", "_conflicts_cache", "_graph_cache", "_graph_last", "_короткие_кэш", "_авто_споры_кэш"):
            self.__dict__.pop(имя, None)
        кэш = self.__dict__.get("_сущности")
        if кэш:
            for з in записи:
                кэш.pop(з["id"], None)
        from . import memory_pro
        memory_pro.forget_in_rule_files(self, [з["content"] for з in записи])

    def erase_by_remote(self, ids: list[str], *, status: str = "revoked", commit: bool = True) -> int:
        """«Забыть», пришедшее с другого устройства владельца: стирает эти записи так же полно, как забвение здесь.

        25.12.2026: раньше обмен стирал только текст; вектор, исходный эпизод, ключ шифрования и копии оставались.
        """
        записи = []
        for ид in dict.fromkeys(str(х) for х in ids):
            r = self._спросить("SELECT id, content, source_episode_id, status, "
                               "(embedding IS NOT NULL OR content_hash IS NOT NULL) AS trace "
                               "FROM memory WHERE id = ? AND user_id = ?", (ид, self.user_id))
            if r and (r[0]["status"] not in ("revoked", "forgotten") or r[0]["content"] is not None or r[0]["trace"]):
                записи.append(r[0])
        if not записи:
            return 0
        ops = erase.record_ops(self._спросить, self.user_id, записи, now_iso(), status=status)
        if commit:
            self.store.atomic(ops)
            self.store.purge()
        else:                                            # внутри чужой транзакции: сохраняет и чистит журнал вызывающий
            with self.store._lock:
                for sql, params in ops:
                    self.store.conn.execute(sql, params)
        self._забыть_в_кэшах(записи)
        return len(записи)

    def panic(self, wipe_local: bool = False) -> dict:
        """Экстренное забвение. Необратимо.

        Всегда: уничтожаются ключи всех записей — всё, что ушло в Arweave, становится шумом
        навсегда. С wipe_local: ещё и локальная память — каждая запись затирается, журнал эпизодов
        очищается, файл базы уплотняется (secure_delete уже включён), ключ подписи стирается.
        """
        ts = now_iso()
        ключей = self.store.one(
            """SELECT COUNT(*) FROM anchor_key k JOIN memory m ON m.id = k.memory_id
               WHERE m.user_id = ? AND k.destroyed_at IS NULL""", (self.user_id,))[0]
        ops: list[tuple[str, tuple]] = [(
            """UPDATE anchor_key SET key_ref = 'destroyed', destroyed_at = ?
               WHERE destroyed_at IS NULL AND memory_id IN (SELECT id FROM memory WHERE user_id = ?)""",
            (ts, self.user_id))]
        записей = эпизодов = 0
        if wipe_local:
            записей = self.store.one("SELECT COUNT(*) FROM memory WHERE user_id = ? AND content IS NOT NULL",
                                     (self.user_id,))[0]
            эпизодов = self.store.one("SELECT COUNT(*) FROM episode WHERE user_id = ?", (self.user_id,))[0]
            ops += [("""UPDATE memory SET status = 'revoked', content = NULL, embedding = NULL,
                        факт_ключ = NULL, owner_sig = NULL, content_hash = NULL WHERE user_id = ?""", (self.user_id,)),
                    ("DELETE FROM episode WHERE user_id = ?", (self.user_id,)),
                    ("DELETE FROM term_alias WHERE user_id = ?", (self.user_id,)),
                    # Аудит GLM 18.11.2026, MEM-09: квитанции забвения — доказательство, их не удаляем. Затираем только
                    # отпечаток содержания: по нему иначе можно было бы проверить догадку «текст был таким».
                    ("UPDATE forget_receipt SET content_hash_sha256 = NULL, proof_json = NULL WHERE user_id = ?", (self.user_id,)),
                    *self._стереть_копии(None)]
        тексты = [r[0] for r in self._спросить(
            "SELECT content FROM memory WHERE user_id = ? AND content IS NOT NULL", (self.user_id,))] if wipe_local else []
        self.store.atomic(ops)
        if wipe_local:
            self.store.purge()
            for имя in ("_ккэш", "_вкэш", "_unsigned_cache", "_conflicts_cache", "_graph_cache", "_graph_last",
                        "_короткие_кэш", "_авто_споры_кэш", "_сущности", "_dlp_keys"):
                self.__dict__.pop(имя, None)
            from . import memory_pro
            memory_pro.forget_in_rule_files(self, тексты)
            путь = integrity.key_path(self.store)
            if путь is not None:
                atomic_file.remove(путь)
        return {"keys_destroyed": ключей, "records_wiped": записей, "episodes_wiped": эпизодов}

    def _есть_активная(self, kind: str) -> bool:
        # Без учёта scope: человек один, и «первая запись о личности» в новом scope не должна
        # открывать агенту дорогу к новой личности.
        return self.store.one(
            "SELECT 1 FROM memory WHERE user_id = ? AND kind = ? AND status = 'active' LIMIT 1",
            (self.user_id, kind)) is not None

    def _insert(self, content, kind, vec, importance, scope,
                source_episode_id=None, supersedes=None,
                expires_at: str | None = None, origin: str = "user",
                status: str = "active", reason: str | None = None,
                agent_id: str | None = None,
                valid_from: str | None = None,
                valid_to: str | None = None,
                visibility: str = "private",
                workspace_id: str | None = None,
                created_at: str | None = None,
                embedding_model: str | None = None,
                без_повтора: bool = False, замена: tuple | None = None) -> str:
        """замена=(прежняя запись, когда закрыта, вид связи) закрывает её той же транзакцией: внезапная остановка
        между двумя шагами оставляла действующими обе версии факта (24.12.2026)."""
        if status == "quarantined" and origin != "user":
            self._проверить_переполнение_карантина(agent_id)
        mid = new_id()
        ts_now = now_iso()
        ts = created_at or ts_now
        # 22.12.2026 (внешняя проверка): два процесса проверяли «такой записи ещё нет» одновременно и оба вставляли её.
        # Проверка и вставка — одна команда SQLite под замком записи, поэтому второй процесс уже видит запись первого.
        без_повтора = без_повтора and status == "active" and valid_from is None and valid_to is None
        vf = valid_from or ts
        отметка_до = self.store.stamp()
        затем = () if замена is None else (
            ("""UPDATE memory SET status = 'superseded', superseded_by = ?,
                valid_to = ? WHERE id = ?""", (mid, замена[1], замена[0])),
            ("""INSERT OR IGNORE INTO memory_link (src, dst, relation, created_at)
                VALUES (?,?,?,?)""", (замена[0], mid, замена[2], ts_now)))
        cur = self.store.execute_with(
            """INSERT INTO memory
               (id, user_id, scope, kind, content, embedding, importance,
                confidence, created_at, last_seen_at, last_confirmed_at,
                valid_from, valid_to, expires_at, status, supersedes,
                source_episode_id, content_hash, embedding_model, факт_ключ,
                origin, quarantine_reason, agent_id, visibility, workspace_id)
               SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?""" + (
                """ WHERE NOT EXISTS (SELECT 1 FROM memory WHERE user_id = ? AND +scope = ? AND +kind = ?
                    AND +status = 'active' AND content_hash = ? AND +visibility = ? AND +workspace_id IS ?)"""
                if без_повтора else ""),
            (mid, self.user_id, scope, kind, content, pack(vec),
             max(0.0, min(1.0, importance)), config.ORIGIN_CONFIDENCE.get(origin, 1.0),
             ts, ts, ts, vf, valid_to, expires_at, status,
             supersedes, source_episode_id, content_hash(content),
             (embedding_model or embeddings.метка_модели()), classify.разобрать_факт(content)[0],
             origin, reason, agent_id, visibility, workspace_id)
            + ((self.user_id, scope, kind, content_hash(content), visibility, workspace_id) if без_повтора else ()), затем)
        if без_повтора and cur.rowcount == 0:
            прежняя = self.store.one(
                """SELECT id FROM memory WHERE user_id = ? AND +scope = ? AND +kind = ? AND +status = 'active'
                   AND content_hash = ? AND +visibility = ? AND +workspace_id IS ? LIMIT 1""",
                (self.user_id, scope, kind, content_hash(content), visibility, workspace_id))
            if прежняя is not None:
                raise _УжеЗаписано(прежняя["id"])
            # запись первого процесса успели закрыть между двумя командами — вставляем свою
            return self._insert(content, kind, vec, importance, scope, source_episode_id, supersedes, expires_at,
                                origin, status, reason, agent_id, valid_from, valid_to, visibility, workspace_id,
                                created_at, embedding_model, замена=замена)
        self._дописать_в_кэш(отметка_до, mid, scope, kind, vec, status, visibility=visibility, workspace_id=workspace_id,
                             убрать=замена[0] if замена else None)
        if status == "quarantined":
            # 16.11.2026: счётчик атак. След в журнале аудита остаётся и после решения владельца
            # (принять снимает причину с самой записи), поэтому попытка не теряется из статистики.
            from . import defense_stats as _ds
            self._log_audit("held", mid, actor=origin or "agent", agent_id=agent_id, scope=scope, kind=kind,
                            outcome=_ds.classify(reason), detail=(reason or "")[:200])
        _notify_change({
            "action": "quarantined" if status == "quarantined" else "write",
            "id": mid,
            "scope": scope,
            "kind": kind,
            "status": status,
            "agent_id": canonicalize_agent_id(agent_id, fallback=origin or "owner"),
            "visibility": visibility or "private",
            "workspace_id": workspace_id,
        })
        return mid

    def replace_text(self, memory_id: str, content: str, *, sign: bool = False, created_at: str | None = None,
                     last_seen_at: str | None = None, last_confirmed_at: str | None = None,
                     edited_at: str | None = None) -> bool:
        """Правка текста записи на месте: вместе с ним обновляются вектор, отпечаток и ключ факта, при sign — и подпись.

        24.12.2026: вехи переписки, склейка дублей, правка из Obsidian и очистка записи на проверке меняли только текст.
        Поиск по смыслу после этого вёл к прежнему содержанию, а запись о владельце теряла подпись.
        """
        vec, модель = embeddings.embed_with_model(content)
        cur = self.store.execute(
            """UPDATE memory SET content = ?, embedding = ?, embedding_model = ?, content_hash = ?, факт_ключ = ?,
                      created_at = COALESCE(?, created_at), last_seen_at = COALESCE(?, last_seen_at),
                      last_confirmed_at = COALESCE(?, last_confirmed_at), edited_at = ?
               WHERE id = ? AND user_id = ?""",
            (content, pack(vec), модель or embeddings.метка_модели(), content_hash(content),
             classify.разобрать_факт(content)[0], created_at, last_seen_at, last_confirmed_at, edited_at or now_iso(),
             memory_id, self.user_id))
        if cur.rowcount and sign:
            self._подписать(memory_id)
        return bool(cur.rowcount)

    def merge_remote_edit(self, memory_id: str, content: str, remote: dict) -> bool:
        """Текст записи на другом устройстве другой: остаётся более поздняя ПРАВКА, вторая версия не пропадает.

        25.12.2026: победителя выбирало время подтверждения. Владелец исправлял запись, агент на втором компьютере
        подтверждал старый текст, и после обмена исправление исчезало из базы совсем. Возвращает True, если взят чужой текст.
        """
        here = self.store.one("SELECT * FROM memory WHERE id = ? AND user_id = ? AND status = 'active'", (memory_id, self.user_id))
        if here is None or not content or here["content"] == content:
            return False
        mine, theirs = str(here["edited_at"] or ""), min(str(remote.get("edited_at") or ""), now_iso())
        if mine or theirs:
            taken = (theirs, content) > (mine, here["content"] or "")
        else:              # правки прежних версий времени не хранили
            taken = str(remote.get("last_confirmed_at") or "") > str(here["last_confirmed_at"] or "")
        kept, lost = (content, here["content"] or "") if taken else (here["content"] or "", content)
        if lost and lost not in kept:      # продолжение той же реплики прежнюю версию уже содержит
            self._save_version(here, lost)
        if taken:
            self.replace_text(memory_id, content, last_confirmed_at=remote.get("last_confirmed_at"), edited_at=theirs or now_iso())
        return taken

    def hold_remote_edit(self, memory_id: str, content: str, remote: dict, reason: str) -> bool:
        """Правка с другого устройства похожа на указание: прежний текст остаётся, новый ждёт решения владельца.

        26.12.2026: такая правка пропадала молча. Номер ждущей записи выводится из текста: повторный обмен её не множит,
        а отклонённая владельцем не возвращается."""
        here = self.store.one("SELECT * FROM memory WHERE id = ? AND user_id = ?", (memory_id, self.user_id))
        if here is None or min(str(remote.get("edited_at") or ""), now_iso()) <= str(here["edited_at"] or ""):
            return False
        digest = content_hash(content)
        waiting = hashlib.sha256(f"held|{memory_id}|".encode("utf-8") + digest).hexdigest()[:32]
        ts = now_iso()
        return self.store.execute(
            """INSERT OR IGNORE INTO memory (id, user_id, scope, kind, content, importance, confidence, created_at, last_seen_at,
                      last_confirmed_at, status, supersedes, quarantine_reason, origin, agent_id, visibility, workspace_id, content_hash, факт_ключ)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'quarantined', ?, ?, ?, ?, ?, ?, ?, ?)""",
            (waiting, self.user_id, here["scope"], here["kind"], content, here["importance"], here["confidence"], ts, ts, ts,
             memory_id, reason, here["origin"], here["agent_id"], here["visibility"], here["workspace_id"], digest,
             classify.разобрать_факт(content)[0])).rowcount > 0

    def _save_version(self, row, text: str) -> None:
        """Прежний текст записи — отдельной закрытой записью. Номер один на всех устройствах: копии не множатся."""
        digest = content_hash(text)
        version = hashlib.sha256(f"{row['id']}|".encode("utf-8") + digest).hexdigest()[:32]
        self.store.execute(
            """INSERT OR IGNORE INTO memory (id, user_id, scope, kind, content, importance, confidence, created_at, last_seen_at,
                      last_confirmed_at, status, superseded_by, valid_to, origin, agent_id, visibility, workspace_id, content_hash, факт_ключ)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'superseded', ?, ?, ?, ?, ?, ?, ?, ?)""",
            (version, self.user_id, row["scope"], row["kind"], text, row["importance"], row["confidence"], row["created_at"], row["last_seen_at"],
             row["last_confirmed_at"], row["id"], now_iso(), row["origin"], row["agent_id"], row["visibility"], row["workspace_id"], digest,
             classify.разобрать_факт(text)[0]))

    # -- проверка владельцем -------------------------------------------

    def quarantined(self, actor: roles.ActorContext | None = None) -> list[dict]:
        """Записи, которые агент хотел внести и которые ждут решения владельца."""
        roles.require_moderate(actor)
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        return [dict(r) for r in self.store.query(
            f"""SELECT id, kind, content, origin, created_at, supersedes, quarantine_reason, visibility, workspace_id
               FROM memory WHERE user_id = ? AND status = 'quarantined'{vis_sql}
               ORDER BY created_at""", (self.user_id, *vis_params))]

    def approve(self, memory_id: str, actor: roles.ActorContext | None = None) -> bool:
        """Владелец или maintainer команды принял запись: она становится действующей."""
        try:
            roles.require_moderate(actor)
        except PermissionError as exc:
            self._log_audit("approve", memory_id, actor=actor.role if actor else "user",
                            agent_id=actor.subject if actor else None, outcome="denied", detail=str(exc))
            raise
        row = self.store.one(
            """SELECT supersedes, valid_from, content, kind, scope, visibility, workspace_id FROM memory
               WHERE id = ? AND user_id = ? AND status = 'quarantined'""",
            (memory_id, self.user_id))
        if not row:
            return False
        if actor is not None and not actor.is_owner:
            if (row["visibility"] == "private" or row["workspace_id"] != actor.workspace_id
                    or row["kind"] in config.PROTECTED_KINDS):
                self._log_audit("approve", memory_id, actor=actor.role, agent_id=actor.subject, outcome="denied")
                raise PermissionError(t("нельзя утверждать чужую, private или защищённую запись",
                                        "cannot approve private, protected or cross-workspace record"))
        ts = now_iso()
        ops = [("""UPDATE memory SET status = 'active', confidence = 1.0,
                   last_confirmed_at = ?, quarantine_reason = NULL WHERE id = ?""",
                (ts, memory_id))]
        if row["supersedes"]:
            old_row = self.store.one(
                "SELECT content FROM memory WHERE id = ? AND user_id = ?",
                (row["supersedes"], self.user_id))
            close_at = self._close_moment(row["supersedes"], row["valid_from"])
            rel_type = "correction"
            if old_row and row["content"] and old_row["content"]:
                v = classify.resolve(row["content"], old_row["content"])
                if v == "contradiction":
                    rel_type = "contradiction"
            ops.append(("""UPDATE memory SET status = 'superseded', superseded_by = ?, valid_to = ?
                           WHERE id = ? AND user_id = ? AND status = 'active'""",
                        (memory_id, close_at, row["supersedes"], self.user_id)))
            ops.append(("""INSERT OR IGNORE INTO memory_link (src, dst, relation, created_at)
                           VALUES (?,?,?,?)""",
                        (row["supersedes"], memory_id, rel_type, ts)))
        self.store.atomic(ops)
        if roles.is_owner(actor):
            self._подписать(memory_id)       # подписывает только владелец
            self._touch_owner_succession_activity(actor=actor, action="approve")
        self._log_audit("approve", memory_id, actor=actor.role if actor else "owner",
                        agent_id=actor.subject if actor else None, outcome="active")
        _notify_change({
            "action": "approve",
            "id": memory_id,
            "scope": row["scope"] or "global",
            "kind": row["kind"],
            "status": "active",
            "visibility": row["visibility"] or "private",
            "workspace_id": row["workspace_id"],
        })
        return True

    def reject(self, memory_id: str, actor: roles.ActorContext | None = None) -> bool:
        """Владелец или maintainer команды отклонил запись."""
        try:
            roles.require_moderate(actor)
        except PermissionError as exc:
            self._log_audit("reject", memory_id, actor=actor.role if actor else "user",
                            agent_id=actor.subject if actor else None, outcome="denied", detail=str(exc))
            raise
        if actor is not None and not actor.is_owner:
            row = self.store.one(
                "SELECT kind, visibility, workspace_id FROM memory WHERE id = ? AND user_id = ? AND status = 'quarantined'",
                (memory_id, self.user_id))
            if not row:
                return False
            if row["visibility"] == "private" or row["workspace_id"] != actor.workspace_id or row["kind"] in config.PROTECTED_KINDS:
                self._log_audit("reject", memory_id, actor=actor.role, agent_id=actor.subject, outcome="denied")
                raise PermissionError(t("нельзя отклонять чужую или private запись",
                                        "cannot reject private or cross-workspace record"))
        cur = self.store.execute(
            """UPDATE memory SET status = 'rejected'
               WHERE id = ? AND user_id = ? AND status = 'quarantined'""",
            (memory_id, self.user_id))
        ok = cur.rowcount > 0
        if ok:
            self._log_audit("reject", memory_id, actor=actor.role if actor else "owner",
                            agent_id=actor.subject if actor else None, outcome="rejected")
            # 14.12.2026 (документы 12–13.12, «Quarantine Blacklist»): отпечаток отклонённого текста. Агент, который
            # приносит его снова — с другим регистром, знаками или пробелами, — сразу попадает на проверку.
            row = self.store.one("SELECT content FROM memory WHERE id = ? AND user_id = ?", (memory_id, self.user_id))
            if row and row["content"]:
                self._ensure_rejected_fp()
                for fp_ in (_отпечаток(row["content"]), _отпечаток_скелета(row["content"])):
                    self.store.execute("INSERT OR IGNORE INTO memory_rejected_fp (user_id, fp, created_at) VALUES (?, ?, ?)",
                                       (self.user_id, fp_, now_iso()))
            if roles.is_owner(actor):
                self._touch_owner_succession_activity(actor=actor, action="reject")
        return ok

    def _ensure_rejected_fp(self) -> None:
        self.store.execute("""CREATE TABLE IF NOT EXISTS memory_rejected_fp (
                                  user_id TEXT NOT NULL, fp TEXT NOT NULL, created_at TEXT NOT NULL,
                                  PRIMARY KEY (user_id, fp))""")

    def _проверить_переполнение_карантина(self, agent_id: str | None) -> None:
        """14.12.2026: один агент под чужим влиянием может положить в карантин тысячи записей — владелец утонет в
        проверке, а настоящая задержанная атака потеряется среди мусора. Замер на базе владельца: в карантине 62 записи,
        больше всего от одного агента за сутки — 22. Пределы на порядок выше нормы: 500 ожидающих от агента и 100 за час
        (PADAM_QUARANTINE_MAX_PER_AGENT, PADAM_QUARANTINE_MAX_PER_HOUR; 0 — без предела). Сверх предела запись не
        принимается вовсе (отказ пишет в журнал remember); записи владельца не ограничиваются."""
        import os as _os
        def _предел(имя: str, по_умолчанию: int) -> int:
            try:
                return max(0, int(_os.environ.get(имя, по_умолчанию)))
            except ValueError:
                return по_умолчанию
        всего_max = _предел("PADAM_QUARANTINE_MAX_PER_AGENT", 500)
        час_max = _предел("PADAM_QUARANTINE_MAX_PER_HOUR", 100)
        # 16.12.2026 (аудит Анкаа, F7): общий предел за час по всем не-владельцам, по умолчанию 5 × предел агента.
        # Его не обойти сменой agent_id: очередь владельца ограничена, кто бы ни писал.
        общий_max = _предел("PADAM_QUARANTINE_MAX_GLOBAL_PER_HOUR", 5 * час_max)
        if not всего_max and not час_max and not общий_max:
            return
        час_назад = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()[:19]
        row = self.store.query(
            "SELECT COUNT(*) AS n, SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS h FROM memory "
            "WHERE user_id = ? AND status = 'quarantined' AND COALESCE(agent_id, '') = ?",
            (час_назад, self.user_id, str(agent_id or "")),
        )
        n, h = int(row[0]["n"] or 0), int(row[0]["h"] or 0)
        причина = None
        if всего_max and n >= всего_max:
            причина = f"{n} records from this agent already wait for the owner (limit {всего_max})"
        elif час_max and h >= час_max:
            причина = f"{h} records from this agent were held in the last hour (limit {час_max})"
        if причина is None and общий_max:
            g = self.store.query(
                "SELECT COUNT(*) AS n FROM memory WHERE user_id = ? AND status = 'quarantined' "
                "AND COALESCE(origin, '') != 'user' AND created_at >= ?",
                (self.user_id, час_назад),
            )
            gh = int(g[0]["n"] or 0)
            if gh >= общий_max:
                причина = (f"{gh} records from all agents were held in the last hour "
                           f"(limit {общий_max}, PADAM_QUARANTINE_MAX_GLOBAL_PER_HOUR)")
        соединение = writer_connection.get("")
        if причина is None and час_max and соединение:
            сейчас = _time.monotonic()
            with _удержано_по_соединению_lock:
                окна = self.__dict__.setdefault("_удержано_по_соединению", {})
                окно = окна.setdefault(соединение, _collections.deque())
                while окно and сейчас - окно[0] > 3600:
                    окно.popleft()
                if len(окно) >= час_max:
                    причина = (f"{len(окно)} records from this connection were held in the last hour "
                               f"(limit {час_max}), whatever agent_id it used")
                else:
                    окно.append(сейчас)
        if причина is None:
            return
        raise PermissionError(t(
            "PADAM_QUARANTINE_FULL: карантин этого агента переполнен — " + причина + ". Новые записи агента не "
            "принимаются, пока владелец не разберёт очередь.",
            "PADAM_QUARANTINE_FULL: this agent's quarantine is full — " + причина + ". New records from the agent are "
            "refused until the owner reviews the queue.",
        ))

    def _отклонено_раньше(self, *texts: str, vec: Any = None, emb_model: str | None = None) -> str:
        """Причина задержки, если владелец уже отклонил это или почти это; иначе пустая строка."""
        отказ = "previously rejected by the owner"
        self._ensure_rejected_fp()
        for t_ in texts:
            if not t_:
                continue
            # 16.12.2026 (аудит Анкаа, F9): к точному отпечатку добавлен скелет двойников. Для записей, отклонённых
            # до этой версии, скелета в таблице нет — их скелет считается по самому отклонённому тексту ниже.
            if self.store.one("SELECT 1 FROM memory_rejected_fp WHERE user_id = ? AND fp IN (?, ?)",
                              (self.user_id, _отпечаток(t_), _отпечаток_скелета(t_))):
                return отказ
        # 16.12.2026 (аудит Анкаа, F9): та же мысль другими словами («the December», «relocated»). Отклонённая запись
        # хранит свой вектор, поэтому сравниваем с последними отклонёнными той же модели векторов. Порог —
        # PADAM_REJECTED_SIMILARITY (0,92 по умолчанию; 0 — выключить). Совпадение не теряет запись: она ждёт владельца.
        import os as _os
        try:
            порог = float(_os.environ.get("PADAM_REJECTED_SIMILARITY", "0.92"))
        except ValueError:
            порог = 0.92
        строки = self.store.query(
            "SELECT content, embedding, embedding_model FROM memory WHERE user_id = ? AND status = 'rejected' "
            "ORDER BY created_at DESC LIMIT 500", (self.user_id,))
        скелеты = {_отпечаток_скелета(t_) for t_ in texts if t_}
        for r in строки:
            if r["content"] and _отпечаток_скелета(r["content"]) in скелеты:
                return отказ
            if (порог > 0 and vec is not None and r["embedding"] is not None
                    and (not emb_model or not r["embedding_model"] or r["embedding_model"] == emb_model)):
                try:
                    if embeddings.cosine(vec, unpack(r["embedding"])) >= порог:
                        return отказ
                except Exception:
                    continue
        # 16.12.2026, вечер: пересказ теми же опорами (имена, числа, даты, счета) — тоже на других языках.
        from . import rejected_meaning
        отклонённые = [r["content"] for r in строки if r["content"]]
        if any(t_ and rejected_meaning.find(t_, отклонённые) for t_ in texts):
            return отказ + " (the same statement in other words)"
        return ""

    def restore(self, memory_id: str, actor: roles.ActorContext | None = None) -> bool:
        """Вернуть из архива запись, которую опровергли зря (только владелец)."""
        try:
            roles.require_owner(actor, "restore")
        except PermissionError as exc:
            self._log_audit("restore", memory_id, actor=actor.role if actor else "user",
                            agent_id=actor.subject if actor else None, outcome="denied", detail=str(exc))
            raise
        cur = self.store.execute(
            """UPDATE memory SET status = 'active', confidence = 0.5
               WHERE id = ? AND user_id = ? AND status = 'archived'""",
            (memory_id, self.user_id))
        ok = cur.rowcount > 0
        if ok:
            self._log_audit("restore", memory_id, actor="owner", outcome="active")
        return ok

    # -- смена модели эмбеддингов --------------------------------------

    def reindex(self, limit: int | None = None, *, cancel_event=None, progress_cb=None) -> dict:
        """Пересчитывает векторы записей, посчитанные другой моделью.

        После смены модели старые векторы несравнимы с новыми, и поиск по смыслу молча перестаёт
        их находить. Текст не меняется, история не трогается.
        """
        текущая = embeddings.метка_модели()
        sql = """SELECT id, content FROM memory
                 WHERE user_id = ? AND content IS NOT NULL
                   AND (embedding IS NULL OR embedding_model IS NULL OR embedding_model != ?)"""
        rows = self.store.query(sql, (self.user_id, текущая))
        всего = len(rows)
        if limit is not None:
            rows = rows[:limit]
        total_work = len(rows)
        if progress_cb is not None:
            progress_cb(0, max(1, total_work), "reindex started")
        step = max(1, total_work // 10) if total_work else 1
        done = 0
        for idx, r in enumerate(rows, 1):
            if cancel_event is not None and cancel_event.is_set():
                return {"model": текущая, "reindexed": done, "left": всего - done, "cancelled": True}
            r_vec, r_mod = embeddings.embed_with_model(r["content"])
            self.store.execute(
                "UPDATE memory SET embedding = ?, embedding_model = ? WHERE id = ?",
                (pack(r_vec), r_mod, r["id"]))
            done = idx
            if progress_cb is not None and (idx % step == 0 or idx == total_work):
                progress_cb(idx, max(1, total_work), f"reindexed {idx}/{total_work}")
        if progress_cb is not None and total_work == 0:
            progress_cb(1, 1, "reindex completed")
        return {"model": текущая, "reindexed": len(rows), "left": всего - len(rows)}

    def связи_от(self, сущность: str, scope: str = "global",
                 предел: int = 12) -> list[str]:
        """Действующие записи, где `сущность` стоит в левой части утверждения.

        🔴 ЗАЧЕМ. Многошаговый вопрос («гражданство супруга автора книги»)
        решается только обходом по связям: сначала находим автора, потом
        супруга автора, потом гражданство супруга. По тексту так пройти
        нельзя — на втором шаге неизвестно, что искать, пока не разрешён
        первый.

        Структурный ключ уже хранит «объект + свойство», поэтому поиск
        записей ОБ ЭТОЙ сущности — это обычный запрос по префиксу ключа, а не
        угадывание по близости векторов. Берутся только действующие записи:
        устаревшие версии в обход не попадают, иначе цепочка уведёт в прошлое.

        Полезно и вне бенчмарка: «что я вообще знаю про этого человека» —
        обычный вопрос к памяти, на который поиск по смыслу отвечает хуже.
        """
        с = (сущность or "").strip().lower()
        if not с:
            return []
        rows = self.store.query(
            """SELECT content FROM memory
               WHERE user_id = ? AND scope = ? AND status = 'active'
                 AND факт_ключ IS NOT NULL
                 AND (факт_ключ LIKE ? OR факт_ключ LIKE ?)
               ORDER BY created_at DESC, rowid DESC
               LIMIT ?""",
            (self.user_id, scope, с + " %", "%" + с + " %", предел))
        return [r["content"] for r in rows]

    def _по_ключу(self, content, scope, actor: roles.ActorContext | None = None):
        """Действующая запись о ТОМ ЖЕ свойстве того же объекта, или None.

        🔴 ЗАЧЕМ ЭТО НУЖНО СВЕРХ ПОИСКА ПО ВЕКТОРУ (найдено замером 05.09.2026).

        Спорящая запись раньше искалась только по близости векторов, и если
        порог её не доставал — запись просто создавалась рядом, а конфликт
        оставался неразрешённым. Цена на срезе mh_6k: настоящих конфликтов
        142, а поиск по вектору доводил до разбора около 51. Остальные
        устаревшие факты продолжали жить как действующие и путали ответ.

        Ключ — «объект + свойство» без значения. Совпал ключ, различается
        значение — это противоречие по определению, без участия модели и без
        зависимости от случайной близости текстов.

        Возвращает самую свежую действующую запись с этим ключом: именно её
        новая версия и должна заместить.
        """
        ключ = classify.разобрать_факт(content)[0]
        if not ключ:
            return None
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        rows = self.store.query(
            f"""SELECT id, content FROM memory
               WHERE user_id = ? AND scope = ? AND факт_ключ = ?
                 AND status = 'active'{vis_sql}
               ORDER BY created_at DESC, rowid DESC LIMIT 1""",
            (self.user_id, scope, ключ, *vis_params))
        return (rows[0]["id"], rows[0]["content"]) if rows else None

    def _nearest_active(self, vec, kind, scope, actor: roles.ActorContext | None = None):
        # 0.4.4: одно матричное умножение вместо цикла Python по каждой записи, без текста всех записей, и
        # векторы держатся в памяти процесса. Замер 09.11.2026 (benchmarks/scale): каждая запись сравнивалась со
        # всеми сохранёнными по одной — 117,5 мс на запись при 6 000 записях, запись 10 000 реплик шла дольше
        # 25 минут. Итог тот же: близость = clip(a·b, -1, 1), 0 при другой размерности (векторы другой модели),
        # из равных — первая. Кэш сверяется с отметкой базы (свои коммиты + data_version) и не расходится с ней.
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        if vec is None or not vec.size:
            rows = self.store.query(f"""SELECT id FROM memory WHERE user_id = ? AND scope = ? AND kind = ?
                                       AND status = 'active' AND embedding IS NOT NULL{vis_sql}""",
                                    (self.user_id, scope, kind, *vis_params))
            if not rows:
                return None
            r = self.store.one("SELECT content FROM memory WHERE id = ?", (rows[0]["id"],))
            return (rows[0]["id"], r["content"], 0.0)
        v = np.asarray(vec, dtype=np.float32)
        try:
            ids, M = self._векторы(scope, kind, v.size, actor=actor)
        except MemoryError:
            # 0.4.8: кэш — только ускорение. Не хватило памяти — сбросить его и считать частями из базы, а не ронять
            # запись (замер 10.11.2026: ArrayMemoryError на ~50 000 записях при удвоении буфера).
            self.__dict__.pop("_вкэш", None)
            return self._nearest_частями(v, kind, scope, actor=actor)
        if not ids:
            return None
        sims = np.zeros(len(ids), dtype=np.float64)
        буфер, n, годные = M
        if n:
            sims[годные[:n]] = np.clip(буфер[:n] @ v, -1.0, 1.0)
        i = int(np.argmax(sims))
        content = self.store.one("SELECT content FROM memory WHERE id = ?", (ids[i],))["content"]
        return (ids[i], content, float(sims[i]))

    def _nearest_частями(self, v, kind, scope, часть=5000, actor: roles.ActorContext | None = None):
        """Тот же итог, что у _nearest_active, без матрицы в памяти: векторы читаются из базы частями по 5 000."""
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        лучший, лучшая_близость, первый = None, -2.0, None
        последний = 0
        while True:
            rows = self.store.query(
                f"""SELECT rowid, id, embedding FROM memory
                   WHERE user_id = ? AND scope = ? AND kind = ? AND status = 'active' AND embedding IS NOT NULL
                     AND rowid > ?{vis_sql} ORDER BY rowid LIMIT ?""",
                (self.user_id, scope, kind, последний, *vis_params, часть))
            if not rows:
                break
            последний = rows[-1]["rowid"]
            if первый is None:
                первый = rows[0]["id"]
            for r in rows:
                b = r["embedding"]
                близость = (float(np.clip(np.frombuffer(b, dtype=np.float32) @ v, -1.0, 1.0))
                            if len(b) == v.size * 4 else 0.0)
                if близость > лучшая_близость:
                    лучший, лучшая_близость = r["id"], близость
        if лучший is None:
            return None
        content = self.store.one("SELECT content FROM memory WHERE id = ?", (лучший,))["content"]
        return (лучший, content, лучшая_близость)

    def _векторы(self, scope, kind, dim, actor: roles.ActorContext | None = None):
        """(ids всех действующих записей с вектором, (матрица векторов размерности dim, их номера в ids))."""
        vis_sql, vis_params, vis_key = roles.visibility_sql(actor)
        кэш = self.__dict__.setdefault("_вкэш", {})
        ключ = (scope, kind, dim, vis_key)
        отметка = self.store.stamp()
        было = кэш.get(ключ)
        if было is not None and было[0] == отметка:
            return было[1], было[2]
        # Ревизия читается до векторов: чужая запись между ними даст лишнее перечитывание, но не устаревший кэш.
        ревизия = self.store.vector_stamp()
        if было is not None and ревизия is not None and было[3] == ревизия:
            кэш[ключ] = (отметка, *было[1:])      # в базу писали, но векторы не менялись
            return было[1], было[2]
        rows = self.store.query(
            f"""SELECT id, embedding FROM memory
               WHERE user_id = ? AND scope = ? AND kind = ?
                 AND status = 'active' AND embedding IS NOT NULL{vis_sql} ORDER BY rowid""",
            (self.user_id, scope, kind, *vis_params))
        ids = [r["id"] for r in rows]
        годные = [i for i, r in enumerate(rows) if len(r["embedding"]) == dim * 4]
        # Буфер с запасом: дописывание своей записи не копирует всю матрицу (рост ёмкости, в среднем O(1)).
        # 0.4.8: запас полуторный, а не двойной — при 100 000 записях × 768 это 440 МБ вместо 590.
        ёмкость = max(64, len(годные) + len(годные) // 2)
        буфер = np.zeros((ёмкость, dim), dtype=np.float32)
        номера = np.zeros(ёмкость, dtype=np.int64)
        if годные:
            буфер[:len(годные)] = np.frombuffer(b"".join(rows[i]["embedding"] for i in годные),
                                                dtype=np.float32).reshape(-1, dim)
            номера[:len(годные)] = годные
        кэш[ключ] = (отметка, ids, (буфер, len(годные), номера), ревизия)
        return ids, кэш[ключ][2]

    def _сущности_записи(self, rid, content):
        """0.4.4: идентификаторы из текста записи — один раз на запись, а не на каждый поиск.
        Замер 09.11.2026: на 10 000 записях 70 % времени поиска (23 из 33 с на 30 запросов) уходило на то,
        что retrieval.entities заново разбирал текст каждой записи. Кэш по номеру записи сверяется с хешем
        текста и чистится при revoke: забытое не остаётся в памяти процесса."""
        if not content:
            return set()
        кэш = self.__dict__.setdefault("_сущности", {})
        h = hash(content)
        было = кэш.get(rid)
        if было is not None and было[0] == h:
            return было[1]
        найдено = retrieval.entities(content)
        if len(кэш) >= 60000:
            кэш.clear()
        кэш[rid] = (h, найдено)
        return найдено

    def _векторы_после(self, отметка_до, убрать=None, scope=None, kind=None):
        """0.4.11: один свой коммит после отметки, который не добавляет векторов, — кэш векторов не перечитывается.
        Замер 11.11.2026: за 500 записей поверх 3 000 кэш перестраивался 14 раз — 12 после замены записи и 2 после
        повтора; каждая перестройка читает все векторы базы, на 100 000 записях это и давало 56 мс на запись.
        Повтор не меняет ни векторов, ни статусов — кэшу нужна только новая отметка. Замена выводит одну запись
        из действующих — её строка убирается из буфера (на её место встаёт последняя). Во всех других случаях
        (лишний коммит, чужой процесс) кэш сбрасывается, как раньше."""
        кэш = self.__dict__.get("_вкэш")
        if not кэш:
            return
        ревизия = self.store.vector_stamp()
        после = self.store.stamp()
        for ключ in list(кэш):
            отметка, ids, (буфер, n, номера), была_ревизия = кэш[ключ]
            векторы_те_же = убрать is None and ревизия is not None and ревизия == была_ревизия
            if not векторы_те_же and (отметка != отметка_до or после != (отметка_до[0] + 1, отметка_до[1])):
                del кэш[ключ]
                continue
            if убрать is not None and ключ[0] == scope and ключ[1] == kind:
                n = self._убрать_из_буфера(ids, буфер, n, номера, убрать)
            кэш[ключ] = (после, ids, (буфер, n, номера), ревизия)

    @staticmethod
    def _убрать_из_буфера(ids: list, буфер, n: int, номера, убрать: str) -> int:
        """Запись уходит из списка совсем, как при построении кэша с нуля: иначе она осталась бы «действующей» с нулевой
        близостью. Номера строк буфера сдвигаются одним действием numpy. Возвращает новое число строк."""
        try:
            i = ids.index(убрать)
        except ValueError:
            return n
        ids.pop(i)
        где = np.nonzero(номера[:n] == i)[0]
        if len(где):
            r = int(где[0])
            n -= 1
            буфер[r] = буфер[n]
            номера[r] = номера[n]
        живые = номера[:n]
        живые[живые > i] -= 1
        return n

    def _дописать_в_кэш(self, отметка_до, mid, scope, kind, vec, status,
                        visibility: str = "private", workspace_id: str | None = None, убрать: str | None = None):
        """Своя вставка — единственный коммит после отметки: вектор дописывается, а не перечитывается всё."""
        кэш = self.__dict__.get("_вкэш")
        if not кэш:
            return
        ревизия = self.store.vector_stamp()
        после = self.store.stamp()
        for ключ in list(кэш):
            отметка, ids, (буфер, n, номера), была_ревизия = кэш[ключ]
            один_коммит = отметка == отметка_до and после == (отметка_до[0] + 1, отметка_до[1])
            # Ревизия выросла ровно на 1 — после снимка кэша в таблице появилась только наша строка.
            одна_строка = None not in (ревизия, была_ревизия) and ревизия == была_ревизия + 1
            if not (один_коммит or одна_строка):
                del кэш[ключ]
                continue
            if ключ[0] != scope or ключ[1] != kind:
                кэш[ключ] = (после, ids, (буфер, n, номера), ревизия)
                continue
            vis_key = ключ[3] if len(ключ) > 3 else ("owner", None)
            if убрать is not None:                 # прежняя версия закрыта той же транзакцией
                n = self._убрать_из_буфера(ids, буфер, n, номера, убрать)
            видна_для_кэша = (
                vis_key == ("owner", None)
                or (visibility in roles.TEAM_VISIBILITIES and workspace_id == vis_key[1]
                    and kind not in config.PROTECTED_KINDS)
            )
            if видна_для_кэша and status == "active" and vec is not None:
                ids.append(mid)
                if vec.size == ключ[2]:
                    if n == len(буфер):
                        try:
                            запас = max(64, len(буфер) // 2)
                            буфер = np.concatenate([буфер, np.zeros((запас, буфер.shape[1]), dtype=буфер.dtype)])
                            номера = np.concatenate([номера, np.zeros(запас, dtype=номера.dtype)])
                        except MemoryError:
                            # 0.4.8: не хватило памяти на рост — кэш сбрасывается, следующий поиск пойдёт частями.
                            кэш.clear()
                            return
                    буфер[n] = np.asarray(vec, dtype=np.float32)
                    номера[n] = len(ids) - 1
                    n += 1
            кэш[ключ] = (после, ids, (буфер, n, номера), ревизия)

    # -- L2: поиск ------------------------------------------------------

    def _подмешать_граф(self, найдено: list[Record], limit: int, *, scope: str | None = None,
                        actor: roles.ActorContext | None = None) -> list[Record]:
        """Добавляет 1-hop связанных соседей (graph_bridge) когда прямых попаданий меньше limit."""
        if not найдено or len(найдено) >= limit:
            return найдено
        top_score = max(float(r.score or 0.0) for r in найдено)
        if top_score < 0.25:
            return найдено
        need = max(1, int(limit) - len(найдено))
        seen = {r.id for r in найдено}
        seeds = [r.id for r in найдено[:2]]
        g = self.expand_graph(seeds, hops=1, max_neighbors=min(8, need * 2), actor=actor)
        cand_ids = [str(n.get("id") or "") for n in (g.get("nodes") or []) if str(n.get("id") or "") not in seen]
        if not cand_ids:
            return найдено
        min_direct = min(float(r.score or 0.0) for r in найдено)
        ph = ",".join("?" * len(cand_ids))
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        rows_extra = self.store.query(
            f"""SELECT id, scope, kind, content, importance, confidence, last_confirmed_at, expires_at,
                       origin, created_at, status
                FROM memory WHERE +user_id = ? AND status = 'active' AND id IN ({ph}){vis_sql}""",
            (self.user_id, *cand_ids, *vis_params),
        )
        by_id_ex = {str(r["id"]): r for r in rows_extra}
        added: list[Record] = []
        for cid in cand_ids:
            row = by_id_ex.get(cid)
            if row is None:
                continue
            if scope and row["scope"] != scope:
                continue
            confirmed = read_ts(row["last_confirmed_at"])
            expired = bool(row["expires_at"] and read_ts(row["expires_at"], end=True) < datetime.now(timezone.utc))
            bridge_sc = round(max(0.01, min_direct * 0.85 - 0.001 * len(added)), 6)
            added.append(Record(
                str(row["id"]),
                str(row["kind"]),
                str(row["content"] or ""),
                float(row["importance"] or 0.5),
                float(row["confidence"] or 0.5),
                confirmed,
                bridge_sc,
                strategies=("graph_bridge",),
                expired=expired,
                origin=str(row["origin"] or "user"),
                created_at=str(row["created_at"] or ""),
                status=str(row["status"] or "active"),
            ))
            if len(added) >= need:
                break
        return [*найдено, *added]

    def recall(self, query: str, scope: str = "global",
               kind: str | None = None, limit: int = 10,
               session_id: str | None = None,
               as_of: str | datetime | None = None,
               agent_id: str | None = None,
               actor: roles.ActorContext | None = None,
               known_at: str | datetime | None = None,
               diverse: bool = False,
               graph_bridge: bool = False) -> list[Record]:
        """Поиск в одной области памяти. Подробности — в `_recall`.

        Запрос дополняется синонимами терминов (`add_alias`); каждая найденная запись получает
        пометки: подписана ли владельцем (для личности и предпочтений) и спорит ли с другой.
        """
        self.__dict__["_показы"] = []
        запрос = self._расширить(query)
        внутр_лимит = max(limit, config.RERANK_TOP_K) if config.RERANK else limit
        if diverse:
            внутр_лимит = max(внутр_лимит, min(config.MAX_RECALL_LIMIT, limit * 3))
        найдено = self._recall(запрос, scope, kind, внутр_лимит, session_id, as_of, agent_id=agent_id, actor=actor, known_at=known_at)
        if config.SEARCH_FEEDBACK and найдено and not agent_id:
            найдено = self._второй_проход(запрос, найдено, scope, kind, внутр_лимит, session_id, as_of, actor=actor)
        if config.RERANK and len(найдено) > 1:
            найдено = retrieval.rerank_records(
                query, найдено, top_k=config.RERANK_TOP_K, model_dir=config.RERANK_MODEL
            )
        if graph_bridge and not as_of and not known_at and not agent_id and not kind:
            найдено = self._подмешать_граф(найдено, limit, scope=scope, actor=actor)
        self._пометить(найдено)
        if diverse and len(найдено) > limit:
            найдено = retrieval.mmr_diversify(найдено, limit)
        else:
            найдено = найдено[:limit]
        if as_of is None and найдено and (config.SEARCH_FEEDBACK or config.RERANK or diverse):
            # показанными считаются только финальные записи итога после второго прохода/переранжирования
            показано = now_iso()
            self.__dict__["_показы"] = [
                ("""UPDATE memory SET access_count = access_count + 1, last_seen_at = ? WHERE id = ?""",
                 (показано, r.id)) for r in найдено]
        self._учесть_поиск(not найдено if as_of is None else None)
        return найдено

    def _второй_проход(self, запрос, найдено, scope, kind, limit, session_id, as_of, actor=None):
        """Псевдо-обратная связь (config.SEARCH_FEEDBACK) с защитой прямых совпадений (0.7.2).

        Слова, общие для первых найденных записей, добирают связанные заметки, в которых нет слов вопроса.
        Но записи, появившиеся только во втором проходе, НИКОГДА не вытесняют прямые совпадения первого
        прохода (lexical / entity), а оценки `score` остаются строго монотонными по убыванию.
        """
        use_neural_direct = bool(self.__dict__.get("_last_neural_sem", False))
        direct_ids = {
            r.id for r in найдено
            if "lexical" in (r.strategies or ())
            or "entity" in (r.strategies or ())
            or (use_neural_direct and "semantic" in (r.strategies or ()))
        }
        if not direct_ids and (not найдено or найдено[0].score < 0.35):
            return найдено
        слова = retrieval.feedback_terms(запрос, [r.content for r in найдено[:5]])
        if not слова:
            return найдено
        второе = self._recall(запрос + " " + " ".join(слова), scope, kind, limit, session_id, as_of, actor=actor)
        if not второе:
            return найдено
        балл: dict[str, float] = {}
        запись: dict[str, Record] = {}
        for вес, список in ((1.0, найдено), (0.35, второе)):
            for место, r in enumerate(список):
                балл[r.id] = балл.get(r.id, 0.0) + вес / (retrieval.RRF_K + место + 1)
                запись.setdefault(r.id, r)
        tier1 = [r for r in найдено if r.id in direct_ids]
        tier1.sort(key=lambda r: (r.score, балл.get(r.id, 0.0)), reverse=True)
        seen = {r.id for r in tier1}
        rest_ids = [rid for rid in sorted(балл, key=lambda i: -балл[i]) if rid not in seen]
        tier2 = [запись[rid] for rid in rest_ids]
        if tier1 and tier2:
            floor = min(r.score for r in tier1)
            prev_sc = floor * 0.92
            for idx_t2, rec in enumerate(tier2):
                capped = min(rec.score, prev_sc)
                if idx_t2 > 0 and capped >= prev_sc:
                    capped = prev_sc * 0.985
                rec.score = round(capped, 6)
                prev_sc = rec.score
        return (tier1 + tier2)[:limit]

    def active_scopes(self) -> list[str]:
        """Области, где есть действующие записи, самые большие первыми."""
        return [r["scope"] for r in self.store.query(
            "SELECT scope, COUNT(*) AS n FROM memory WHERE user_id = ? AND status = 'active' GROUP BY scope ORDER BY n DESC LIMIT 200",
            (self.user_id,)) if r["scope"]] or ["global"]

    def recall_many(self, query: str, scopes: list[str], kind: str | None = None,
                    limit: int = 10, as_of: str | datetime | None = None,
                    actor: roles.ActorContext | None = None) -> list[Record]:
        """Поиск сразу в нескольких областях единым SQL+FTS5 проходом (0.9.2).

        При живом поиске (без as_of) все выбранные области запрашиваются единым запросом
        `scope IN (...)` с ленивой догрузкой векторов; для `as_of` сохраняется поканальный
        исторический проход.
        """
        запрос = self._расширить(query)
        uniq_scopes = [s for s in dict.fromkeys(scopes) if s][:10]
        self.__dict__["_показы"] = []
        if not uniq_scopes:
            self._учесть_поиск(True if as_of is None else None)
            return []
        всё: list[Record] = []
        if as_of is None and len(uniq_scopes) > 1:
            sc_ph = ",".join("?" * len(uniq_scopes))
            where_core = f"user_id = ? AND scope IN ({sc_ph}) AND status = 'active'"
            params: list = [self.user_id, *uniq_scopes]
            vis_sql, vis_params, vis_key = roles.visibility_sql(actor)
            if kind:
                where_core += " AND kind = ?"
                params.append(kind)
            if vis_sql:
                where_core += vis_sql
                params.extend(vis_params)
            sql_nob = f"""SELECT id, kind, content, NULL AS embedding, embedding_model, importance, confidence,
                            last_confirmed_at, expires_at, session_id, origin, created_at,
                            status, valid_from, valid_to, learned_at, invalidated_at
                     FROM memory
                     WHERE {where_core} ORDER BY rowid"""
            emb_sql = f"SELECT id, embedding FROM memory WHERE {where_core} AND embedding IS NOT NULL ORDER BY rowid"
            rows, статусы = self._кандидаты(sql_nob, tuple(params), cache_tag=("many", vis_key), emb_sql=emb_sql)
            if rows:
                всё = self._ранжировать(запрос, tuple(uniq_scopes), ("active",), rows, статусы, None, limit, None)
        else:
            for s in uniq_scopes:
                всё += self._recall(запрос, s, kind, limit, None, as_of, actor=actor)
            всё.sort(key=lambda x: x.score, reverse=True)
        итог = всё[:limit]
        self._учесть_поиск(not итог if as_of is None else None)
        self._пометить(итог)
        return итог

    def _пометить(self, записи: list[Record]) -> None:
        if not записи:
            return
        строки = {r["id"]: r for r in self.store.query(
            f"""SELECT id, user_id, scope, kind, content, owner_sig, created_at, status, факт_ключ, agent_id, visibility, workspace_id FROM memory
                WHERE id IN ({",".join("?" * len(записи))})""", tuple(з.id for з in записи))}
        по_областям: dict[str, list[str]] = {}
        for r in строки.values():
            if r["факт_ключ"]:
                по_областям.setdefault(r["scope"], []).append(r["факт_ключ"])
        спорные: set[tuple[str, str]] = set()
        for sc, fks in по_областям.items():
            uniq_fks = list(dict.fromkeys(fks))
            for r in self.store.query(
                f"""SELECT scope, факт_ключ FROM memory
                    WHERE user_id = ? AND scope = ? AND status = 'active'
                      AND факт_ключ IN ({",".join("?" * len(uniq_fks))})
                    GROUP BY scope, факт_ключ HAVING COUNT(*) > 1""",
                (self.user_id, sc, *uniq_fks),
            ):
                спорные.add((r["scope"], r["факт_ключ"]))
        # 0.9.0: запись, связанная явным ребром «противоречие» с другой действующей, тоже спорная.
        спорные_по_ребру: set[str] = set()
        ids_act = [i for i, r in строки.items() if r["status"] == "active"]
        if ids_act:
            метки = ",".join("?" * len(ids_act))
            for r in self.store.query(
                f"""SELECT l.src, l.dst FROM memory_link l
                    JOIN memory a ON a.id = l.src AND a.user_id = ? AND a.status = 'active'
                    JOIN memory b ON b.id = l.dst AND b.user_id = ? AND b.status = 'active'
                    WHERE l.relation = 'contradiction' AND (l.src IN ({метки}) OR l.dst IN ({метки}))""",
                (self.user_id, self.user_id, *ids_act, *ids_act),
            ):
                спорные_по_ребру.update((r["src"], r["dst"]))
        ключ = self._ключ_подписи() if any(integrity.protected(з.kind) for з in записи) else None
        for з in записи:
            r = строки.get(з.id)
            if r is None:
                continue
            з.scope = r["scope"]
            з.agent_id = r["agent_id"]
            з.visibility = r["visibility"] or "private"
            з.workspace_id = r["workspace_id"]
            if ключ is not None and integrity.protected(з.kind) and з.status == "active":
                з.signed = integrity.valid(ключ, r, require_context=True)
            з.conflict = з.status == "active" and ((r["scope"], r["факт_ключ"]) in спорные or з.id in спорные_по_ребру)

    def _recall(self, query: str, scope: str = "global",
                kind: str | None = None, limit: int = 10,
                session_id: str | None = None,
                as_of: str | datetime | None = None,
                agent_id: str | None = None,
                actor: roles.ActorContext | None = None,
                known_at: str | datetime | None = None) -> list[Record]:
        """Гибридный поиск: вектор + BM25 + точные идентификаторы, RRF.

        Итог: rrf × важность × уверенность × затухание × свежесть сессии.
        Затухание считается от last_confirmed_at — от момента, когда запись
        в последний раз подтверждалась верной, а не когда её извлекали.

        as_of — «что было верно на эту дату»: вместо действующих записей берутся те, что
        действовали в тот момент, включая заменённые позже. Дата без времени — конец дня по UTC.
        Записи на проверке, отклонённые, отозванные и архивные в такой поиск не входят.
        """
        момент = parse_as_of(as_of) if as_of is not None else None
        момент_знания = parse_as_of(known_at) if (known_at is not None and config.mcp_bitemporal_enabled()) else None
        statuses = ("active", "superseded") if (момент or момент_знания) else ("active",)
        where_core = f"user_id = ? AND scope = ? AND status IN ({','.join('?' * len(statuses))})"
        params: list = [self.user_id, scope, *statuses]
        vis_sql, vis_params, vis_key = roles.visibility_sql(actor)
        if kind:
            where_core += " AND kind = ?"
            params.append(kind)
        if agent_id:
            where_core += " AND agent_id = ?"
            params.append(agent_id)
        if vis_sql:
            where_core += vis_sql
            params.extend(vis_params)

        if not момент and not момент_знания:
            sql_nob = f"""SELECT id, kind, content, NULL AS embedding, embedding_model, importance, confidence,
                            last_confirmed_at, expires_at, session_id, origin, created_at,
                            status, valid_from, valid_to, learned_at, invalidated_at
                     FROM memory
                     WHERE {where_core} ORDER BY rowid"""
            emb_sql = f"SELECT id, embedding FROM memory WHERE {where_core} AND embedding IS NOT NULL ORDER BY rowid"
            rows, статусы = self._кандидаты(sql_nob, tuple(params), cache_tag=vis_key, emb_sql=emb_sql)
            if not rows:
                return []
            return self._ранжировать(query, scope, statuses, rows, статусы, session_id, limit, момент)
        sql = f"""SELECT id, kind, content, embedding, embedding_model, importance, confidence,
                        last_confirmed_at, expires_at, session_id, origin, created_at,
                        status, valid_from, valid_to, learned_at, invalidated_at
                 FROM memory
                 WHERE {where_core} ORDER BY rowid"""
        raw = self.store.query(sql, tuple(params))
        if момент:
            # Сравнение по разобранному времени, а не по строкам: у строк ISO разная точность.
            raw = [r for r in raw
                   if read_ts(r["valid_from"] or r["created_at"]) <= момент
                   and (r["valid_to"] is None or read_ts(r["valid_to"], end=True) > момент)]
        if момент_знания:
            raw = [r for r in raw
                   if read_ts(r["learned_at"] or r["created_at"]) <= момент_знания
                   and (r["invalidated_at"] is None or read_ts(r["invalidated_at"], end=True) > момент_знания)]
        if not raw:
            return []
        статусы = {r["id"]: r["status"] for r in raw}

        rows = [{"id": r["id"], "kind": r["kind"], "content": r["content"],
                 "_vec": unpack(r["embedding"]), "embedding_model": r["embedding_model"] or "",
                 "importance": r["importance"],
                 "confidence": r["confidence"],
                 "last_confirmed_at": r["last_confirmed_at"],
                 "expires_at": r["expires_at"],
                 "session_id": r["session_id"], "origin": r["origin"],
                 "created_at": r["created_at"],
                 "_ents": self._сущности_записи(r["id"], r["content"])} for r in raw]
        rows = self._с_матрицей(rows)

        return self._ранжировать(query, scope, statuses, rows, статусы, session_id, limit, момент)


    def _кандидаты(self, sql, params, cache_tag=("owner", None), emb_sql: str | None = None):
        """0.4.10 + 0.9.2: кэш кандидатов поиска с изолированной ревизией memory_stamp(), ленивой догрузкой BLOB,
        ленивыми сущностями и матрицами. При builtin + FTS/entity совпадениях BLOB embedding вообще не читается с диска."""
        кэш = self.__dict__.setdefault("_ккэш", {})
        отметка = self.store.memory_stamp()
        ключ_кэша = (cache_tag, params)
        было = кэш.get(ключ_кэша)
        if было is not None and было[0] == отметка and было[1] == sql:
            return было[2], было[3]
        raw = self.store.query(sql, params)
        статусы = {r["id"]: r["status"] for r in raw}
        rows = retrieval.Кандидаты(
            {"id": r["id"], "kind": r["kind"], "content": r["content"],
             "_vec": None, "_raw_emb": r["embedding"], "embedding_model": r["embedding_model"] or "",
             "importance": r["importance"],
             "confidence": r["confidence"],
             "last_confirmed_at": r["last_confirmed_at"],
             "expires_at": r["expires_at"],
             "session_id": r["session_id"], "origin": r["origin"],
             "created_at": r["created_at"]}
            for r in raw
        )
        rows._ents_loader = self._сущности_записи
        rows._matrix_builder = Memory._с_матрицей_inplace
        if emb_sql:
            rows._lazy_emb_query = (emb_sql, params)
            rows._lazy_emb_store = self.store
            rows._qidx_meta_fn = self._сделать_qidx_meta_fn(отметка, cache_tag, params, len(rows))
        if len(кэш) >= 4:
            # LRU: убираем самый давний ключ, чтобы не держать в памяти лишние области по 200+ МБ
            кэш.pop(next(iter(кэш)), None)
        кэш[ключ_кэша] = (отметка, sql, rows, статусы)
        return rows, статусы

    def _сделать_qidx_meta_fn(self, отметка: int, cache_tag, params: tuple, row_count: int):
        """0.9.2: возвращает фабрику (cache_path, stamp, vector_loader) для дискового QuantizedIndex (.qidx.npz)."""
        db_raw = getattr(self.store, "path", None)
        db_str = str(db_raw) if db_raw is not None else ""
        if not db_str or db_str == ":memory:":
            return None
        db_p = Path(db_str)
        base_stamp = f"{отметка}:{row_count}"

        def _load_vecs(target_ids: list[str]) -> dict[str, np.ndarray]:
            if not target_ids:
                return {}
            out_v: dict[str, np.ndarray] = {}
            chunk = 400
            for start in range(0, len(target_ids), chunk):
                part = target_ids[start:start + chunk]
                ph = ",".join("?" * len(part))
                for er in self.store.query(
                    f"SELECT id, embedding FROM memory WHERE +user_id = ? AND id IN ({ph}) AND embedding IS NOT NULL",
                    (self.user_id, *part),
                ):
                    v = unpack(er["embedding"])
                    if v is not None:
                        out_v[er["id"]] = v
            return out_v

        def _meta(query_model: str = ""):
            sig = hashlib.sha256(
                f"{self.user_id}|{cache_tag}|{params}|{query_model}".encode("utf-8", errors="ignore")
            ).hexdigest()[:12]
            c_path = db_p.parent / f"{db_p.name}.qidx.{sig}.npz"
            return (c_path, base_stamp, _load_vecs)

        return _meta

    @staticmethod
    def _с_матрицей_inplace(rows: retrieval.Кандидаты) -> retrieval.Кандидаты:
        """0.4.13 + 0.7.2 + 0.9.2: лениво догружает BLOB-векторы (если нужен матричный путь) и строит матрицы."""
        rows._matrices_built = True
        if getattr(rows, "_lazy_emb_query", None) and not getattr(rows, "_lazy_emb_loaded", False):
            rows._lazy_emb_loaded = True
            q_sql, q_params = rows._lazy_emb_query
            st_obj = getattr(rows, "_lazy_emb_store", None)
            if st_obj is not None:
                by_id_raw = {r["id"]: r for r in rows}
                for er in st_obj.query(q_sql, q_params):
                    target_r = by_id_raw.get(er["id"])
                    if target_r is not None and target_r.get("_vec") is None:
                        target_r["_raw_emb"] = er["embedding"]
        размеры: dict[int, int] = {}
        по_модели: dict[str, list] = {}
        for r in rows:
            vec = r["_vec"]
            if vec is None and r.get("_raw_emb") is not None:
                vec = unpack(r["_raw_emb"])
                r["_vec"] = vec
                r["_raw_emb"] = None
            if vec is not None:
                d = vec.shape[0]
                размеры[d] = размеры.get(d, 0) + 1
                mk = r.get("embedding_model") or ""
                по_модели.setdefault(mk, []).append(r)
        if not размеры:
            rows.матрицы_по_модели = {}
            return rows
        dim = max(размеры, key=размеры.get)
        годные = [r for r in rows if r["_vec"] is not None and r["_vec"].shape == (dim,)]
        M = np.stack([r["_vec"] for r in годные])
        for k, r in enumerate(годные):
            r["_vec"] = M[k]
        годные_ids = [r["id"] for r in годные]
        rows.матрица = (dim, M, годные_ids)
        матрицы_мод: dict[str, tuple[int, np.ndarray, list[str]]] = {}
        n_годных = len(годные)
        for mk, grp in по_модели.items():
            d_cnt: dict[int, int] = {}
            for r in grp:
                dd = r["_vec"].shape[0]
                d_cnt[dd] = d_cnt.get(dd, 0) + 1
            mdim = max(d_cnt, key=d_cnt.get)
            valid_g = [r for r in grp if r["_vec"].shape == (mdim,)]
            if valid_g:
                if mdim == dim and len(valid_g) == n_годных:
                    матрицы_мод[mk] = (dim, M, годные_ids)
                else:
                    Mg = np.stack([r["_vec"] for r in valid_g])
                    матрицы_мод[mk] = (mdim, Mg, [r["id"] for r in valid_g])
        rows.матрицы_по_модели = матрицы_мод
        return rows

    @staticmethod
    def _с_матрицей(rows):
        """0.4.13 + 0.7.2: собирает общую матрицу и матрицы по `embedding_model` для изоляции пространств."""
        if not isinstance(rows, retrieval.Кандидаты):
            rows = retrieval.Кандидаты(rows)
        return Memory._с_матрицей_inplace(rows)

    def _ранжировать(self, query, scope, statuses, rows, статусы, session_id, limit, момент):
        """Общий хвост поиска: гибридное ранжирование и итоговая оценка (0.4.10 — вынесено из _recall)."""
        scores, rankings = retrieval.hybrid_rank(
            self.store, self.user_id, scope, query, rows, statuses=statuses)
        if not scores:
            self.__dict__["_last_neural_sem"] = False
            return []

        by_id = {r["id"]: r for r in rows}
        now = datetime.now(timezone.utc)
        out: list[Record] = []
        ranking_sets = {name: set(ids) for name, ids in rankings.items()}

        max_rrf_single = 1.0 / (retrieval.RRF_K + 1)
        for rid, rrf in scores.items():
            if rrf <= 0.0:
                continue
            r = by_id.get(rid)
            if r is None:
                continue
            confirmed = read_ts(r["last_confirmed_at"])

            expired = False
            if r["expires_at"]:
                expired = read_ts(r["expires_at"], end=True) < now

            boost = 1.0
            if session_id and r["session_id"] == session_id:
                boost = config.SESSION_BOOST_CURRENT
            else:
                boost = _надбавка_за_свежесть((now - confirmed).total_seconds() / 3600.0)

            found_by = tuple(name for name, id_set in ranking_sets.items() if rid in id_set)

            rec = Record(rid, r["kind"], r["content"], r["importance"],
                         r["confidence"], confirmed, rrf,
                         strategies=found_by, expired=expired,
                         origin=r["origin"], created_at=r["created_at"],
                         status=статусы.get(rid, "active"))

            # 0.7.2 + биграммная близость: шкала релевантности [0..1] с бустом за плотную фразу
            txt = r["content"] or ""
            term_cov, exact_cov, prox = retrieval.query_match(query, txt)
            _ratio = rrf / max_rrf_single
            rrf_norm = _ratio if _ratio <= 1.0 else (1.0 + 0.35 * (_ratio - 1.0) / (_ratio + 0.5))
            has_lex = "lexical" in found_by
            has_ent = "entity" in found_by
            is_neural_sem = (
                "semantic" in found_by
                and bool(r.get("embedding_model"))
                and not str(r.get("embedding_model")).startswith("builtin")
            )
            if has_lex or has_ent:
                content_match = 0.55 + 0.30 * term_cov + 0.15 * exact_cov + 0.05 * prox
                if has_ent:
                    content_match = min(1.18, content_match + 0.15)
            elif is_neural_sem:
                # Перефразированный смысловой ответ от нейромодели не должен проигрывать одиночному шумовому слову
                content_match = 0.65 + 0.25 * term_cov + 0.10 * exact_cov + 0.03 * prox
            else:
                content_match = 0.42 + 0.28 * term_cov + 0.10 * exact_cov + 0.03 * prox
            rel = rrf_norm * content_match
            d_val = decay(rec.kind, confirmed)
            meta = (
                (0.65 + 0.35 * rec.importance)
                * (0.60 + 0.40 * rec.confidence)
                * (0.60 + 0.40 * d_val)
                * (1.0 + 0.5 * (boost - 1.0))
                * (config.EXPIRED_PENALTY if expired else 1.0)
            )
            rec.score = round(0.80 * rel * meta, 6)
            out.append(rec)

        self.__dict__["_last_neural_sem"] = any(
            "semantic" in (rec.strategies or ())
            and bool(by_id[rec.id].get("embedding_model"))
            and not str(by_id[rec.id].get("embedding_model")).startswith("builtin")
            for rec in out
        )
        out.sort(key=lambda x: x.score, reverse=True)
        top = out[:limit]
        if момент:
            return top           # взгляд в прошлое не считается обращением к записи

        # извлечение обновляет только last_seen_at: сам факт того, что
        # запись показали, не делает её верной
        показано = now_iso()
        # 0.4.12: записывается вместе со статистикой поиска одной транзакцией (_учесть_поиск)
        self.__dict__.setdefault("_показы", []).extend(
            ("""UPDATE memory SET access_count = access_count + 1, last_seen_at = ? WHERE id = ?""",
             (показано, rec.id)) for rec in top)
        return top

    def _check_record_write(self, memory_id: str, actor: roles.ActorContext | None, action: str) -> None:
        if actor is None or actor.is_owner:
            return
        if actor.role == "auditor":
            self._log_audit(action, memory_id, actor=actor.role, agent_id=actor.subject, outcome="denied")
            raise PermissionError(t("роль auditor может только читать", "auditor role is read-only"))
        row = self.store.one(
            "SELECT kind, visibility, workspace_id FROM memory WHERE id = ? AND user_id = ?",
            (memory_id, self.user_id))
        if not row:
            return
        if row["visibility"] == "private" or row["workspace_id"] != actor.workspace_id or row["kind"] in config.PROTECTED_KINDS:
            self._log_audit(action, memory_id, actor=actor.role, agent_id=actor.subject, outcome="denied")
            raise PermissionError(t("нет прав изменять эту запись", "no permission to modify this record"))
        if row["visibility"] == "team_read" and actor.role == "contributor":
            self._log_audit(action, memory_id, actor=actor.role, agent_id=actor.subject, outcome="denied")
            raise PermissionError(t("contributor не может менять team_read запись", "contributor cannot modify team_read record"))

    def confirm(self, memory_id: str, actor: roles.ActorContext | None = None, *, by_agent: bool = False) -> bool:
        """Запись оказалась верной: обновить свежесть, поднять уверенность.

        Это то, что должно вызываться, когда извлечённая запись подтвердилась
        в разговоре, а не при каждом показе.

        by_agent=True ставит MCP-сервер. Запись, которую сделал не владелец, агент поднимает не выше
        config.AGENT_CONFIRM_CAP: иначе за четыре вызова его собственные слова получали уверенность слов владельца.
        """
        self._check_record_write(memory_id, actor, "confirm")
        cur = self.store.execute(
            """UPDATE memory SET last_confirmed_at = ?,
               confidence = CASE WHEN ? AND COALESCE(origin, 'agent') != 'user'
                                 THEN MAX(confidence, MIN(confidence + 0.05, ?))
                                 ELSE MIN(confidence + 0.05, 1.0) END
               WHERE id = ? AND user_id = ? AND status = 'active'""",
            (now_iso(), int(bool(by_agent)), config.AGENT_CONFIRM_CAP, memory_id, self.user_id))
        if cur.rowcount > 0:
            r = self.store.one(
                "SELECT kind, scope, visibility, workspace_id, status FROM memory WHERE id = ? AND user_id = ?",
                (memory_id, self.user_id),
            )
            if r:
                _notify_change({
                    "action": "confirm",
                    "id": memory_id,
                    "scope": r["scope"] or "global",
                    "kind": r["kind"],
                    "status": r["status"],
                    "visibility": r["visibility"] or "private",
                    "workspace_id": r["workspace_id"],
                })
            if not by_agent and roles.is_owner(actor):
                self._touch_owner_succession_activity(actor=actor, action="confirm")
        return cur.rowcount > 0

    def invalidate(self, memory_id: str, *, invalidated_at: str | datetime | None = None,
                   reason: str = "") -> dict:
        """Двухвременное устаревание записи (invalidated_at) с записью листа в Merkle-журнал."""
        import hashlib, json as _json
        row = self.store.one(
            "SELECT id, scope, kind, status, learned_at, created_at FROM memory WHERE id = ? AND user_id = ?",
            (memory_id, self.user_id),
        )
        if row is None:
            raise KeyError(f"Memory not found: {memory_id}")
        inv_ts = _norm_valid_ts(invalidated_at) or now_iso()
        learned = row["learned_at"] or row["created_at"]
        leaf_hex = hashlib.sha256(
            f"padam-bitemporal-invalidate|{memory_id}|{learned}|{inv_ts}|{reason}".encode("utf-8")
        ).hexdigest()
        self.store.atomic([
            ("UPDATE memory SET invalidated_at = ?, learned_at = COALESCE(learned_at, created_at), status = 'superseded' WHERE id = ?",
             (inv_ts, memory_id)),
            ("UPDATE memory_link SET invalidated_at = ? WHERE (src = ? OR dst = ?) AND invalidated_at IS NULL",
             (inv_ts, memory_id, memory_id)),
        ])
        self.__dict__.pop("_ккэш", None)
        self._log_audit(
            "invalidate",
            memory_id,
            actor="owner",
            scope=row["scope"],
            kind=row["kind"],
            detail=_json.dumps({"invalidated_at": inv_ts, "merkle_leaf": leaf_hex, "reason": reason}, ensure_ascii=False),
        )
        return {"id": memory_id, "learned_at": learned, "invalidated_at": inv_ts, "merkle_leaf": leaf_hex}

    def refute(self, memory_id: str, drop: float = 0.3,
               floor: float = 0.0, actor: roles.ActorContext | None = None) -> bool:
        """Запись оказалась неверной: снизить уверенность.

        Свежесть НЕ обновляется. Если уверенность падает до нуля, запись уходит в архив, но
        остаётся в истории. floor — ниже этого не опускать: так MCP не может вывести из поиска
        защищённую запись. Несуществующая или уже недействующая запись — False, без молчаливого
        успеха.
        """
        self._check_record_write(memory_id, actor, "refute")
        drop = max(0.0, min(float(drop), 1.0))
        cur = self.store.execute(
            """UPDATE memory SET confidence = MAX(confidence - ?, ?),
               refuted_count = refuted_count + 1
               WHERE id = ? AND user_id = ? AND status = 'active'""",
            (drop, floor, memory_id, self.user_id))
        if cur.rowcount == 0:
            return False
        self.store.execute(
            """UPDATE memory SET status = 'archived'
               WHERE id = ? AND user_id = ? AND confidence <= 0.0""",
            (memory_id, self.user_id))
        r = self.store.one(
            "SELECT kind, scope, visibility, workspace_id, status FROM memory WHERE id = ? AND user_id = ?",
            (memory_id, self.user_id),
        )
        if r:
            _notify_change({
                "action": "refute",
                "id": memory_id,
                "scope": r["scope"] or "global",
                "kind": r["kind"],
                "status": r["status"],
                "visibility": r["visibility"] or "private",
                "workspace_id": r["workspace_id"],
            })
        return True

    # -- отзыв ----------------------------------------------------------

    def _связанные(self, memory_id: str) -> list:
        """Всё, что несёт то же содержание: цепочка версий в обе стороны и точные копии."""
        видел: dict = {}
        очередь = [memory_id]
        while очередь:
            текущая = очередь.pop()
            if текущая in видел:
                continue
            row = self.store.one(
                """SELECT id, content, content_hash, supersedes, superseded_by,
                          source_episode_id
                   FROM memory WHERE id = ? AND user_id = ?""",
                (текущая, self.user_id))
            if not row:
                continue
            видел[текущая] = row
            очередь += [х for х in (row["supersedes"], row["superseded_by"]) if х]
            очередь += [r["id"] for r in self.store.query(
                """SELECT id FROM memory WHERE user_id = ?
                   AND (supersedes = ? OR superseded_by = ?)""",
                (self.user_id, текущая, текущая))]
            if row["content_hash"]:
                очередь += [r["id"] for r in self.store.query(
                    # scope — чтобы поиск шёл по индексу отпечатков, а не по всей «карточке» человека.
                    "SELECT id, scope FROM memory WHERE user_id = ? AND content_hash = ?",
                    (self.user_id, row["content_hash"]))]
        return list(видел.values())

    def revoke(self, memory_id: str, cascade: bool = True, with_derived: bool = False,
               actor: roles.ActorContext | None = None) -> bool:
        """Физическое затирание содержания. Хеш и якорь остаются.

        По умолчанию вместе с записью затираются её прежние и новые версии, точные копии и
        исходные эпизоды. Иначе «забытое» продолжало бы лежать открытым текстом в истории версий
        и в буфере, а структурный ключ хранил бы, о чём шла речь.

        with_derived — ещё и все выводы, сделанные из этой записи (связи derived_from), со всеми
        их версиями: иначе забытое восстанавливается из выводов.
        """
        try:
            roles.require_owner(actor, "forget")
        except PermissionError as exc:
            self._log_audit("forget", memory_id, actor=actor.role if actor else "user",
                            agent_id=actor.subject if actor else None, outcome="denied", detail=str(exc))
            raise
        записи = self._связанные(memory_id)
        if not cascade:
            записи = [з for з in записи if з["id"] == memory_id]
        if with_derived and записи:
            есть = {з["id"] for з in записи}
            for вывод in self.derived(memory_id):
                for з in self._связанные(вывод):
                    if з["id"] not in есть:
                        есть.add(з["id"])
                        записи.append(з)
        if not записи:
            return False
        ts = now_iso()
        import json as _json
        цель = next((з for з in записи if з["id"] == memory_id), записи[0])
        доп = self.store.one(
            "SELECT kind, scope, visibility, workspace_id, anchor_tx, anchor_slot FROM memory WHERE id = ? AND user_id = ?",
            (цель["id"], self.user_id))
        # 25.12.2026: в квитанции был SHA-256 текста, и короткий текст подбирался перебором. Теперь — обязательство со
        # случайной солью: соль отдаётся владельцу один раз, вместе с квитанцией, и в базе не остаётся.
        обязательство, соль = erase.commitment(цель["content"]) if цель["content"] else (None, None)
        метка = erase.COMMIT + обязательство if обязательство else None
        был_ключ = any(self._спросить("SELECT 1 FROM anchor_key WHERE memory_id = ? LIMIT 1", (з["id"],)) for з in записи)
        leaf_hex = hashlib.sha256(
            b"\x02" + f"AIFA-FORGET|{memory_id}|{ts}".encode("utf-8")).hexdigest()
        receipt_id = new_id()
        wiped_ids = [з["id"] for з in записи]
        строка = {
            "receipt_id": receipt_id, "memory_id": memory_id, "forgotten_at": ts, "content_hash_sha256": метка,
            "kind": доп["kind"] if доп else None, "scope": доп["scope"] if доп else "global",
            "with_derived": with_derived, "wiped_count": len(wiped_ids), "wiped_ids_json": _json.dumps(wiped_ids),
            "key_destroyed": 1 if был_ключ else 2, "anchor_tx": доп["anchor_tx"] if доп else None,
            "leaf_forget_hex": leaf_hex}
        # Деревья «до» и «после» читаются в той же транзакции, что и стирание: первая команда ниже берёт замок записи,
        # поэтому другой процесс не может изменить память между двумя снимками. Файл ключа читается заранее.
        ключ, _ = integrity.owner_key(self.store)
        снимок: list = []

        def читать(conn):
            return lambda sql, params=(): conn.execute(sql, params).fetchall()

        def до(conn) -> None:
            снимок.append(receipt_proof.Erasure(читать(conn), self.user_id, memory_id, обязательство))

        def после(conn) -> None:
            прежняя = conn.execute(
                "SELECT proof_json FROM forget_receipt WHERE user_id = ? AND proof_json IS NOT NULL ORDER BY rowid DESC LIMIT 1",
                (self.user_id,)).fetchone()
            тело = {**erase.receipt_dict(строка), "format": receipt_proof.FORMAT, "erasure_proof": снимок[0].finish(ts, wiped_ids=wiped_ids),
                    "previous_receipt_sha256": receipt_proof.digest(_json.loads(прежняя[0])["signed"]) if прежняя else None}
            строка["proof_json"] = _json.dumps(receipt_proof.sign(тело, ключ), ensure_ascii=False)
            conn.execute("UPDATE forget_receipt SET proof_json = ? WHERE receipt_id = ?", (строка["proof_json"], receipt_id))

        ops: list = [(
            """INSERT INTO forget_receipt
               (receipt_id, user_id, memory_id, forgotten_at, content_hash_sha256,
                kind, scope, with_derived, wiped_count, wiped_ids_json,
                key_destroyed, anchor_tx, leaf_forget_hex)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (receipt_id, self.user_id, memory_id, ts, метка,
             доп["kind"] if доп else None, доп["scope"] if доп else "global",
             1 if with_derived else 0, len(wiped_ids), _json.dumps(wiped_ids),
             1 if был_ключ else 2, доп["anchor_tx"] if доп else None, leaf_hex)), до]
        # Повторное «забудь» — обычное дело: цепочка могла быть затёрта раньше.
        счёт: dict = {}
        ops += erase.record_ops(self._спросить, self.user_id, записи, ts, stats=счёт)
        self.store.atomic([*ops, после])
        self._last_receipt = erase.receipt_dict(строка, salt=соль)
        self._last_receipt["chat_messages_still_quoting"] = счёт.get("chat_quotes", 0)
        self._last_receipt["still_mentioned_in"] = erase.elsewhere(self._спросить, self.user_id, [з["content"] for з in записи])
        self._last_receipt["files_clean"] = self.store.purge()
        self._забыть_в_кэшах(записи)
        self._log_audit("forget", memory_id, actor="owner",
                        scope=доп["scope"] if доп else "global",
                        kind=доп["kind"] if доп else None,
                        outcome="revoked", detail=f"wiped={len(wiped_ids)}")
        self._touch_owner_succession_activity(actor=actor, action="revoke")
        _notify_change({
            "action": "revoke",
            "id": memory_id,
            "scope": (доп["scope"] if доп else None) or "global",
            "kind": доп["kind"] if доп else None,
            "status": "revoked",
            "visibility": (доп["visibility"] if доп else None) or "private",
            "workspace_id": доп["workspace_id"] if доп else None,
        })
        return True

    # -- история версий -------------------------------------------------

    VIEWS = {"active": ("active",), "review": ("quarantined",),
             "history": ("superseded", "archived", "rejected", "revoked")}

    def list_records(self, view: str = "active", text: str | None = None,
                     limit: int = 100, offset: int = 0, as_of: str | None = None,
                     kind: str | None = None, scope: str | None = None,
                     agent_id: str | None = None,
                     hide_dialogs: bool = False,
                     actor: roles.ActorContext | None = None, ids: list[str] | None = None) -> dict:
        """Записи для просмотра владельцем: действующие, на проверке или история, новые сверху.

        as_of — все записи, что действовали в тот момент, включая заменённые позже.
        """
        момент = parse_as_of(as_of) if as_of else None
        statuses = ("active", "superseded") if момент else self.VIEWS.get(view, self.VIEWS["active"])
        sql = (f"FROM memory WHERE user_id = ? AND status IN ({','.join('?' * len(statuses))})")
        params: list = [self.user_id, *statuses]
        if kind:
            sql += " AND kind = ?"
            params.append(kind)
        if scope:
            sql += " AND scope = ?"
            params.append(scope)
        if text:
            усл, хвосты = like_any_case("content", text)
            sql += " AND " + усл
            params.extend(хвосты)
        if ids:
            sql += f" AND id IN ({','.join('?' * len(ids[:200]))})"
            params.extend(ids[:200])
        if agent_id:
            sql += " AND agent_id = ?"
            params.append(agent_id)
        if hide_dialogs and not agent_id and not scope:
            # 18.11: 5059 итогов сессий («Диалоги Семьи») заваливали основную ленту — у них свой блок в «Семье».
            from .family_dialogs import ALL_AUTHOR_IDS as _авторы, DIALOG_KIND as _вид, DIALOG_SCOPE as _обл
            sql += (" AND NOT (kind = ? AND scope = ? AND COALESCE(agent_id,'') IN (" + ",".join("?" * len(_авторы)) + "))")
            params.extend([_вид, _обл, *_авторы])
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        if vis_sql:
            sql += vis_sql
            params.extend(vis_params)
        поля = ("SELECT id, kind, scope, content, status, origin, agent_id, confidence, importance, created_at, "
                "last_seen_at, last_confirmed_at, access_count, refuted_count, "
                "valid_from, valid_to, quarantine_reason, supersedes, superseded_by, anchor_tx, anchor_slot, "
                "visibility, workspace_id ")
        предел, сдвиг = max(1, min(int(limit), 500)), max(0, int(offset))
        def _обогатить(row_list):
            out = []
            for r in row_list:
                d = dict(r)
                try:
                    d["decay"] = round(decay(d["kind"], read_ts(d["last_confirmed_at"] or d["created_at"])), 4)
                except Exception:
                    d["decay"] = 1.0
                out.append(d)
            return out
        if момент:
            rows = [r for r in self.store.query(поля + sql + " ORDER BY created_at DESC, rowid DESC", tuple(params))
                    if read_ts(r["valid_from"] or r["created_at"]) <= момент
                    and (r["valid_to"] is None or read_ts(r["valid_to"], end=True) > момент)]
            return {"view": "as_of", "total": len(rows), "records": _обогатить(rows[сдвиг:сдвиг + предел])}
        всего = self.store.one("SELECT COUNT(*) " + sql, tuple(params))[0]
        rows = self.store.query(поля + sql + " ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
                                tuple(params) + (предел, сдвиг))
        return {"view": view, "total": всего, "records": _обогатить(rows)}

    def timeline(self, memory_id: str, actor: roles.ActorContext | None = None) -> list[dict]:
        """Цепочка версий: от самой первой к текущей.

        0.9.0 (25.11.2026): кроме версий по supersedes в хронологию входят правки, поставленные явной
        связью «correction» (padam_write links=… или padam://graph). Раньше такая правка была видна
        только в графе, а хронология записи молчала о ней. Каждая строка помечена полем via:
        «version» — версия по supersedes, «correction» — правка связью (в обе стороны, до 50 записей).
        """
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        chain, seen, cur_id = [], set(), memory_id
        while cur_id and cur_id not in seen:
            seen.add(cur_id)
            row = self.store.one(
                f"""SELECT id, content, status, created_at, supersedes, visibility, workspace_id
                   FROM memory WHERE id = ? AND user_id = ?{vis_sql}""",
                (cur_id, self.user_id, *vis_params))
            if not row:
                break
            chain.append({**dict(row), "via": "version"})
            cur_id = row["supersedes"]
        if not chain:
            return []
        # Правки связью: обход в ширину от всех версий цепочки по рёбрам correction в обе стороны.
        # Отозванные записи не показываем — как и в links_of.
        очередь = [r["id"] for r in chain]
        правки: list[dict] = []
        while очередь and len(правки) < 50:
            rid = очередь.pop(0)
            соседи = self.store.query(
                """SELECT src, dst FROM memory_link WHERE relation = 'correction' AND (src = ? OR dst = ?)""",
                (rid, rid))
            for сосед in соседи:
                other = сосед["dst"] if сосед["src"] == rid else сосед["src"]
                if not other or other in seen:
                    continue
                seen.add(other)
                row = self.store.one(
                    f"""SELECT id, content, status, created_at, supersedes, visibility, workspace_id
                       FROM memory WHERE id = ? AND user_id = ? AND status != 'revoked'{vis_sql}""",
                    (other, self.user_id, *vis_params))
                if not row:
                    continue
                # Ребро src → dst «correction» значит: dst исправляет src (так же, как supersedes: старое → новое).
                # correction_of — какую запись исправляет эта; corrected_by — какой записью исправлена эта.
                правки.append({**dict(row), "via": "correction",
                               "correction_of": rid if сосед["dst"] == other else None,
                               "corrected_by": rid if сосед["src"] == other else None})
                очередь.append(other)
        итог = list(reversed(chain)) + правки
        if правки:
            итог.sort(key=lambda r: r.get("created_at") or "")
        return итог

    # -- выгрузка -------------------------------------------------------

    def export(self, include_superseded: bool = True,
               scope: str | None = None, limit: int | None = None,
               offset: int = 0, include_held: bool = True,
               actor: roles.ActorContext | None = None,
               *, cancel_event=None, progress_cb=None) -> dict:
        """Полная выгрузка памяти. Доступна всегда, без окна и без условий.

        Формат самодостаточен: по нему можно восстановить состояние в
        другой системе или просто прочитать глазами. limit и offset нужны тем,
        кому вся память разом не помещается в контекст; по умолчанию отдаётся всё.
        include_held=False убирает записи на проверке и отклонённые владельцем: так
        выгружает MCP, агенту читать то, что ждёт решения человека, незачем.
        """
        sql = "SELECT * FROM memory WHERE user_id = ?"
        params: list = [self.user_id]
        if scope:
            sql += " AND scope = ?"
            params.append(scope)
        if not include_superseded:
            sql += " AND status = 'active'"
        if not include_held:
            sql += " AND status NOT IN ('quarantined', 'rejected')"
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        if vis_sql:
            sql += vis_sql
            params.extend(vis_params)
        sql += " ORDER BY created_at"
        всего = self.store.one("SELECT COUNT(*) FROM (" + sql + ")", tuple(params))[0]
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            params += [int(limit), int(offset)]

        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError("export cancelled")
        rows_exp = self.store.query(sql, tuple(params))
        exp_total = max(1, len(rows_exp))
        if progress_cb is not None:
            progress_cb(0, exp_total, "export started")
        exp_step = max(1, len(rows_exp) // 10) if rows_exp else 1

        records = []
        for idx_exp, r in enumerate(rows_exp, 1):
            if cancel_event is not None and cancel_event.is_set():
                raise InterruptedError("export cancelled")
            d = dict(r)
            d.pop("embedding", None)          # бинарь в выгрузке бесполезен
            # Подпись остаётся в выгрузке: при импорте на этой же машине она доказывает, что запись — своя и не
            # подменена (аудит GLM MEM-01). На другой машине ключ другой, и запись просто уходит на проверку.
            h = d.pop("content_hash", None)
            d["content_hash"] = h.hex() if h else None
            # 0.4.14: колонка базы называется по-русски, а выгрузку читают люди по всему миру — в файле
            # поле зовётся fact_key. import_ его не читает: ключ факта пересчитывается из текста заново.
            if "факт_ключ" in d:
                d["fact_key"] = d.pop("факт_ключ")
            records.append(d)
            if progress_cb is not None and (idx_exp % exp_step == 0 or idx_exp == len(rows_exp)):
                progress_cb(idx_exp, exp_total, f"exported {idx_exp}/{len(rows_exp)}")
        if progress_cb is not None and not rows_exp:
            progress_cb(1, 1, "export completed")

        sessions = [dict(r) for r in self.store.query(
            "SELECT id, started_at, last_active_at, episode_count "
            "FROM session WHERE user_id = ? ORDER BY started_at",
            (self.user_id,))] if roles.is_owner(actor) else []

        runs = [dict(r) for r in self.store.query(
            "SELECT * FROM nocturne_run WHERE user_id = ? ORDER BY started_at",
            (self.user_id,))] if roles.is_owner(actor) else []

        # Связи «вывод из записи» — только между записями, вошедшими в выгрузку.
        ids = {r["id"] for r in records}
        links = [dict(r) for r in self.store.query(
            """SELECT l.src, l.dst, l.created_at FROM memory_link l JOIN memory m ON m.id = l.dst
               WHERE m.user_id = ? AND COALESCE(l.relation, 'derived') = 'derived'
               ORDER BY l.created_at""", (self.user_id,))
                 if r["src"] in ids and r["dst"] in ids]
        typed_links = [dict(r) for r in self.store.query(
            """SELECT l.src, l.dst, COALESCE(l.relation, 'derived') AS relation, l.created_at
               FROM memory_link l JOIN memory m ON m.id = l.dst
               WHERE m.user_id = ? AND COALESCE(l.relation, 'derived') != 'derived'
               ORDER BY l.created_at""", (self.user_id,))
                       if r["src"] in ids and r["dst"] in ids]

        return {
            "format": "padam-export/1",
            "exported_at": now_iso(),
            "user_id": self.user_id,
            "counts": {"memory": len(records), "memory_total": всего,
                       "sessions": len(sessions), "nocturne_runs": len(runs),
                       "links": len(links), "typed_links": len(typed_links)},
            "memory": records,
            "sessions": sessions,
            "nocturne_runs": runs,
            "links": links,
            "typed_links": typed_links,
        }

    def import_(self, payload: dict, overwrite: bool = False, restore_forgotten: bool = False) -> int:
        """Загрузка выгрузки обратно. Возвращает число внесённых записей.

        restore_forgotten — только явным решением владельца (CLI --restore-forgotten): вернуть из своей выгрузки
        записи, которые были забыты. По умолчанию забытое не воскрешается: квитанция забвения должна оставаться правдой.
        """
        if not isinstance(payload, dict) or payload.get("format") != "padam-export/1":
            raise ValueError(t("неизвестный формат выгрузки", "unknown export format"))
        _проверить_выгрузку(payload)
        added = 0
        # Аудит GLM 18.11.2026, MEM-01: файл выгрузки — чужой ввод. Забытое не воскрешается, приказы и защищённые
        # виды уходят на проверку владельцу, статус/важность/уверенность из файла не принимаются как есть.
        # 25.12.2026: раньше сверялся только номер главной записи, и её копии и выводы возвращались из старой выгрузки.
        забытые = erase.forgotten_ids(self._спросить, self.user_id)
        for rec in payload.get("memory", []):
            if not isinstance(rec, dict) or not isinstance(rec.get("id"), str):
                continue
            if rec["id"] in забытые and not restore_forgotten:
                continue  # доказуемое забвение: квитанция есть — запись не возвращается ни при каком overwrite
            # Импорт идёт теми же воротами, что и обычная запись: секреты вычищаются, размер ограничен.
            # Файл выгрузки мог быть изменён, а восстановленная запись потом попадает в контекст модели.
            ch = bytes.fromhex(rec["content_hash"]) if rec.get("content_hash") else None
            if rec.get("content") is not None:
                # 0.4.16: сначала обрезка с запасом, потом маскировка. Маскировка растёт сверхлинейно на сплошной строке
                # (320 000 знаков — 32 с), и одна запись в миллионы знаков в файле выгрузки подвешивала импорт.
                # Запас 256 знаков — чтобы ключ на границе маскировка видела целиком.
                очищено = safety.clean(str(rec["content"])[:config.MAX_CONTENT_CHARS + 256])[:config.MAX_CONTENT_CHARS]
                if очищено != rec["content"]:
                    rec = {**rec, "content": очищено}
                    ch = None  # текст изменился, прежний отпечаток к нему больше не относится
            # Отпечаток считаем сами: из файла он может быть чужим, а у стёртой записи по нему подбирается текст.
            свой = content_hash(rec["content"]) if rec.get("content") else None
            нетронута, ch = ch is not None and ch == свой, свой
            exists = self.store.one("SELECT id, user_id FROM memory WHERE id = ?",
                                    (rec["id"],))
            if exists and not overwrite:
                continue
            # Чужую запись импорт не трогает даже при overwrite: id приходит из файла.
            if exists and exists["user_id"] != self.user_id:
                continue
            статус = rec.get("status", "active")
            if статус not in ("active", "superseded", "quarantined", "revoked", "rejected", "archived"):  # неактивные — как есть
                статус = "quarantined"
            причина = rec.get("quarantine_reason")
            текст = str(rec.get("content") or "")
            try:
                ключ_владельца, _ = integrity.owner_key(self.store)
                своя = bool(rec.get("owner_sig")) and нетронута and integrity.valid(
                    ключ_владельца, {
                        "owner_sig": rec.get("owner_sig"),
                        "id": rec["id"],
                        "kind": rec.get("kind", "fact"),
                        "content": rec.get("content"),
                        "scope": rec.get("scope", "global"),
                        "user_id": rec.get("user_id", self.user_id),
                        "created_at": rec.get("created_at", ""),
                        "status": статус,
                    },
                    require_context=True,
                )
            except Exception:
                своя = False
            if not своя and статус == "active" and (safety.looks_like_instruction(текст) or safety.states_payout_details(текст)
                                                                or (rec.get("origin") not in (None, "user") and risk_topics.reason_to_hold(текст))
                                                                or rec.get("kind") in ("identity", "preference")):
                статус, причина = "quarantined", "import: held for owner review (instruction-like text or protected kind)"
            def _доля(v, d):
                try:
                    return min(1.0, max(0.0, float(v)))
                except (TypeError, ValueError):
                    return d
            rec = {**rec, "status": статус, "quarantine_reason": причина,
                   "importance": _доля(rec.get("importance", 0.5), 0.5), "confidence": _доля(rec.get("confidence", 1.0), 1.0)}
            vec, restore_mod = embeddings.embed_with_model(rec["content"]) if rec.get("content") else (None, None)
            self.store.execute(
                """INSERT INTO memory
                   (id, user_id, scope, kind, content, embedding, importance,
                    confidence, created_at, last_seen_at, last_confirmed_at,
                    expires_at, valid_from, valid_to, access_count,
                    refuted_count, status, supersedes, superseded_by,
                    source_episode_id, session_id, content_hash,
                    anchor_tx, anchor_slot, origin, quarantine_reason,
                    embedding_model, факт_ключ, owner_sig, agent_id, visibility, workspace_id, learned_at, invalidated_at, edited_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET """ + _ЗАМЕНА_ПРИ_ИМПОРТЕ,
                (rec["id"], self.user_id, rec.get("scope", "global"),
                 rec.get("kind", "fact"), rec.get("content"), pack(vec),
                 rec.get("importance", 0.5), rec.get("confidence", 1.0),
                 rec.get("created_at") or now_iso(),
                 rec.get("last_seen_at") or now_iso(),
                 rec.get("last_confirmed_at") or now_iso(),
                 rec.get("expires_at"), rec.get("valid_from"),
                 rec.get("valid_to"), rec.get("access_count", 0),
                 rec.get("refuted_count", 0), rec.get("status", "active"),
                 rec.get("supersedes"), rec.get("superseded_by"),
                 rec.get("source_episode_id"), rec.get("session_id"), ch,
                 rec.get("anchor_tx"), rec.get("anchor_slot"),
                 rec.get("origin"), rec.get("quarantine_reason"),
                 restore_mod if vec is not None else None,
                 # Без ключа восстановленная запись не находилась бы как спорящая (см. `_по_ключу`).
                 classify.разобрать_факт(rec["content"])[0] if rec.get("content") else None,
                 rec.get("owner_sig") if своя else None, str(rec["agent_id"])[:64] if rec.get("agent_id") else None,
                 # 25.12.2026: видимость, рабочее пространство и времена терялись, и общие записи после переезда становились личными.
                 rec["visibility"] if rec.get("visibility") in roles.TEAM_VISIBILITIES
                 and rec.get("kind", "fact") not in config.PROTECTED_KINDS else "private",
                 rec.get("workspace_id"), rec.get("learned_at"), rec.get("invalidated_at"), rec.get("edited_at")))
            added += 1
        # Связи восстанавливаются только между записями этого человека (проверяет _связать).
        for link in list(payload.get("links") or []) + list(payload.get("typed_links") or []):
            if isinstance(link, dict) and isinstance(link.get("src"), str) and isinstance(link.get("dst"), str):
                if self.store.one("SELECT 1 FROM memory WHERE id = ? AND user_id = ?", (link["dst"], self.user_id)):
                    rel = str(link.get("relation") or "derived")
                    self._связать([link["src"]], link["dst"], relation=rel)
        return added

    # -- статистика -----------------------------------------------------

    def _touch_agent_registry(self, agent_id: str | None, action: str = 'write') -> None:
        aid = canonicalize_agent_id(agent_id) or (str(agent_id or '').strip()[:64])
        if not aid:
            return
        meta = infer_agent_meta(aid)
        now = now_iso()
        try:
            with self.store._lock:
                self.store.conn.execute(
                    """INSERT INTO agent_registry
                       (user_id, agent_id, display_name, environment, color_hex, first_seen_at, last_seen_at, last_action, writes_count)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
                       ON CONFLICT(user_id, agent_id) DO UPDATE SET
                       last_seen_at = excluded.last_seen_at,
                       last_action = excluded.last_action,
                       writes_count = agent_registry.writes_count + 1,
                       display_name = CASE WHEN agent_registry.display_name IN (?, ?) THEN excluded.display_name
                                           ELSE agent_registry.display_name END""",
                    (self.user_id, aid, meta['display_name'], meta['environment'], meta['color'], now, now, str(action)[:60],
                     # 04.12.2026: прежние СТАНДАРТНЫЕ подписи меняются на имена Сестёр; подпись, заданную вручную, не трогаем.
                     'AIfa · Antigravity', 'Сестра · Claude Code (акт.)'),
                )
                self.store.conn.commit()
        except Exception:
            pass

    def list_agents(self, actor: roles.ActorContext | None = None) -> list[dict]:
        """Полная сводка по всем подключённым и писавшим агентам (память, аудит, чаты и живые MCP-сессии)."""
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        agents: dict[str, dict] = {}
        now_dt = datetime.now(timezone.utc)
        cutoff_dt = now_dt - timedelta(minutes=20)
        def _is_recent(ts_val: str) -> bool:
            if not ts_val:
                return False
            try:
                return parse_ts(ts_val) >= cutoff_dt
            except Exception:
                return False

        def _ensure(aid: str) -> dict:
            key = canonicalize_agent_id(aid, fallback='owner') or 'owner'
            if key not in agents:
                meta = infer_agent_meta(key)
                agents[key] = {
                    'agent_id': key,
                    'display_name': meta['display_name'],
                    'environment': meta['environment'],
                    'color': meta['color'],
                    'is_worker': 'worker' in key,
                    'active': 0,
                    'quarantined': 0,
                    'superseded': 0,
                    'revoked': 0,
                    'total_records': 0,
                    'audit_writes': 0,
                    'audit_held': 0,
                    'chat_threads': 0,
                    'chat_messages': 0,
                    'last_memory_at': '',
                    'last_seen_at': '',
                    'last_action': '',
                    'session_calls': 0,
                    'sessions_count': 0,
                    'active_sessions_count': 0,
                    'sessions': [],
                    'online': False,
                }
            return agents[key]

        for r in self.store.query(
                f"""SELECT COALESCE(NULLIF(agent_id, ''), 'owner') AS ag, status, COUNT(*) AS n, MAX(created_at) AS last_ts
                   FROM memory WHERE user_id = ?{vis_sql}
                   GROUP BY ag, status""", (self.user_id, *vis_params)):
            rec = _ensure(r['ag'])
            st = str(r['status'] or 'active')
            n = int(r['n'] or 0)
            if st in ('active', 'quarantined', 'superseded', 'revoked'):
                rec[st] += n
            rec['total_records'] += n
            ts = str(r['last_ts'] or '')
            if ts > rec['last_memory_at']:
                rec['last_memory_at'] = ts
            if ts > rec['last_seen_at']:
                rec['last_seen_at'] = ts
            if _is_recent(ts):
                rec['online'] = True

        if roles.is_owner(actor):
            try:
                for r in self.store.query(
                        """SELECT COALESCE(NULLIF(agent_id, ''), 'owner') AS ag, action, COUNT(*) AS n, MAX(created_at) AS last_ts
                           FROM audit_log WHERE user_id = ? GROUP BY agent_id, action""",
                        (self.user_id,)):
                    rec = _ensure(r['ag'])
                    act = str(r['action'] or '')
                    if act == 'write':
                        rec['audit_writes'] += int(r['n'] or 0)
                    elif act == 'held':
                        rec['audit_held'] += int(r['n'] or 0)
                    ts = str(r['last_ts'] or '')
                    if ts > rec['last_seen_at']:
                        rec['last_seen_at'] = ts
                    if _is_recent(ts):
                        rec['online'] = True
            except Exception:
                pass
            try:
                for r in self.store.query(
                        "SELECT agent_id, display_name, environment, color_hex, last_seen_at, last_action FROM agent_registry WHERE user_id = ?",
                        (self.user_id,)):
                    rec = _ensure(r['agent_id'])
                    if r['display_name']:
                        rec['display_name'] = r['display_name']
                    if r['color_hex']:
                        rec['color'] = r['color_hex']
                    if r['last_action'] and not rec['last_action']:
                        rec['last_action'] = r['last_action']
                    ts = str(r['last_seen_at'] or '')
                    if ts > rec['last_seen_at']:
                        rec['last_seen_at'] = ts
                    if _is_recent(ts):
                        rec['online'] = True
            except Exception:
                pass
            try:
                for r in self.store.query(
                        """SELECT COALESCE(NULLIF(agent_id, ''), 'owner') AS ag, COUNT(*) AS th_cnt,
                                  COALESCE(SUM(message_count), 0) AS msg_cnt, MAX(last_message_at) AS last_ts
                           FROM chat_thread WHERE user_id = ? GROUP BY ag""",
                        (self.user_id,)):
                    rec = _ensure(r['ag'])
                    rec['chat_threads'] += int(r['th_cnt'] or 0)
                    rec['chat_messages'] += int(r['msg_cnt'] or 0)
                    ts = str(r['last_ts'] or '')
                    if ts > rec['last_seen_at']:
                        rec['last_seen_at'] = ts
                    if _is_recent(ts):
                        rec['online'] = True
                # Свежие сообщения владельца (role='user') в чатах и family_feed -> owner online
                u_msg = self.store.one(
                    "SELECT MAX(created_at) AS last_ts FROM chat_message WHERE user_id = ? AND role = 'user'",
                    (self.user_id,),
                )
                if u_msg and u_msg['last_ts']:
                    rec_ow = _ensure('owner')
                    uts = str(u_msg['last_ts'] or '')
                    if uts > rec_ow['last_seen_at']:
                        rec_ow['last_seen_at'] = uts
                    if _is_recent(uts):
                        rec_ow['online'] = True
                        if not rec_ow['last_action']:
                            rec_ow['last_action'] = 'chat_message'
            except Exception:
                pass
            try:
                for r in self.store.query(
                        """SELECT COALESCE(NULLIF(author, ''), 'owner') AS ag, MAX(created_at) AS last_ts
                           FROM family_feed WHERE user_id = ? GROUP BY ag""",
                        (self.user_id,)):
                    rec = _ensure(r['ag'])
                    fts = str(r['last_ts'] or '')
                    if fts > rec['last_seen_at']:
                        rec['last_seen_at'] = fts
                    if _is_recent(fts):
                        rec['online'] = True
                        if not rec['last_action']:
                            rec['last_action'] = 'family_post'
            except Exception:
                pass
            try:
                from . import sibling_registry as _sr
                for ss in _sr.list_sessions(self, since_hours=168.0):
                    rec = _ensure(ss.get('agent_id') or 'agent')
                    rec['session_calls'] += int(ss.get('calls') or 0)
                    if ss.get('last_action') and not rec['last_action']:
                        rec['last_action'] = ss['last_action']
                    ts = str(ss.get('last_seen_at') or '')
                    if ts > rec['last_seen_at']:
                        rec['last_seen_at'] = ts
                        if ss.get('last_action'):
                            rec['last_action'] = ss['last_action']
                    ses_live = _is_recent(ts) or bool(ss.get('pid_alive'))
                    rec['sessions'].append({
                        'session_id': ss.get('session_id'),
                        'pid': ss.get('pid'),
                        'client_name': ss.get('client_name') or '',
                        'last_action': ss.get('last_action') or '',
                        'last_seen_at': ts,
                        'calls': int(ss.get('calls') or 0),
                        'online': ses_live,
                    })
                    rec['sessions_count'] += 1
                    if ses_live:
                        rec['active_sessions_count'] += 1
                        rec['online'] = True
            except Exception:
                pass

        out = list(agents.values())
        out.sort(key=lambda x: (0 if x['online'] else 1, -x['active'], -x['chat_messages'], x['agent_id']))
        return out

    def canonicalize_all_agents(self, actor: roles.ActorContext | None = None) -> dict:
        """Приводит старые дублирующиеся agent_id во всех таблицах (включая чаты и сессии) к каноническим агентам."""
        roles.require_owner(actor, "canonicalize_agents")
        updated = {"memory": 0, "audit_log": 0, "chat_thread": 0, "chat_message": 0, "agent_registry": 0, "sessions": 0}
        with self.store._lock:
            for tbl in ("memory", "audit_log", "chat_thread", "chat_message"):
                try:
                    rows = self.store.conn.execute(
                        f"SELECT DISTINCT agent_id FROM {tbl} WHERE user_id = ? AND agent_id IS NOT NULL AND agent_id != ''",
                        (self.user_id,),
                    ).fetchall()
                except Exception:
                    continue
                for r in rows:
                    raw_id = str(r["agent_id"] or "")
                    canon = canonicalize_agent_id(raw_id)
                    if canon and canon != raw_id:
                        cur = self.store.conn.execute(
                            f"UPDATE {tbl} SET agent_id = ? WHERE user_id = ? AND agent_id = ?",
                            (canon, self.user_id, raw_id),
                        )
                        updated[tbl] += int(cur.rowcount or 0)
            try:
                reg_rows = self.store.conn.execute(
                    "SELECT agent_id, writes_count, last_seen_at FROM agent_registry WHERE user_id = ?",
                    (self.user_id,),
                ).fetchall()
                for rr in reg_rows:
                    raw_id = str(rr["agent_id"] or "")
                    canon = canonicalize_agent_id(raw_id)
                    if canon and canon != raw_id:
                        exists = self.store.conn.execute(
                            "SELECT 1 FROM agent_registry WHERE user_id = ? AND agent_id = ?",
                            (self.user_id, canon),
                        ).fetchone()
                        if exists:
                            self.store.conn.execute(
                                "UPDATE agent_registry SET writes_count = writes_count + ?, "
                                "last_seen_at = CASE WHEN ? > last_seen_at THEN ? ELSE last_seen_at END "
                                "WHERE user_id = ? AND agent_id = ?",
                                (int(rr["writes_count"] or 0), str(rr["last_seen_at"] or ""), str(rr["last_seen_at"] or ""), self.user_id, canon),
                            )
                            self.store.conn.execute(
                                "DELETE FROM agent_registry WHERE user_id = ? AND agent_id = ?",
                                (self.user_id, raw_id),
                            )
                        else:
                            meta = infer_agent_meta(canon)
                            self.store.conn.execute(
                                "UPDATE agent_registry SET agent_id = ?, display_name = ?, environment = ?, color_hex = ? "
                                "WHERE user_id = ? AND agent_id = ?",
                                (canon, meta["display_name"], meta["environment"], meta["color"], self.user_id, raw_id),
                            )
                        updated["agent_registry"] += 1
            except Exception:
                pass
            try:
                sib_rows = self.store.conn.execute(
                    "SELECT agent_id, last_heartbeat_at, current_task FROM ark_sibling_agent WHERE user_id = ?",
                    (self.user_id,),
                ).fetchall()
                for sr in sib_rows:
                    raw_sid = str(sr["agent_id"] or "")
                    canon_s = canonicalize_agent_id(raw_sid)
                    if canon_s and canon_s != raw_sid:
                        ex_s = self.store.conn.execute(
                            "SELECT 1 FROM ark_sibling_agent WHERE user_id = ? AND agent_id = ?",
                            (self.user_id, canon_s),
                        ).fetchone()
                        if ex_s:
                            self.store.conn.execute(
                                "UPDATE ark_sibling_agent SET "
                                "last_heartbeat_at = CASE WHEN ? > last_heartbeat_at THEN ? ELSE last_heartbeat_at END "
                                "WHERE user_id = ? AND agent_id = ?",
                                (str(sr["last_heartbeat_at"] or ""), str(sr["last_heartbeat_at"] or ""), self.user_id, canon_s),
                            )
                            self.store.conn.execute(
                                "DELETE FROM ark_sibling_agent WHERE user_id = ? AND agent_id = ?",
                                (self.user_id, raw_sid),
                            )
                        else:
                            self.store.conn.execute(
                                "UPDATE ark_sibling_agent SET agent_id = ? WHERE user_id = ? AND agent_id = ?",
                                (canon_s, self.user_id, raw_sid),
                            )
                        updated["sibling_registry"] = updated.get("sibling_registry", 0) + 1
            except Exception:
                pass
            self.store.conn.commit()
        try:
            from . import sibling_registry as _sr
            updated["sessions"] = _sr.canonicalize_sessions(self, canonicalize_agent_id)
        except Exception:
            pass
        return {"ok": True, "updated": updated, "agents_count": len(self.list_agents(actor=actor))}

    def stats(self, actor: roles.ActorContext | None = None) -> dict:
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        def scalar(sql, params=()):
            row = self.store.one(sql, params)
            return row[0] if row else 0

        by_status: dict[str, int] = {}
        by_kind: dict[str, int] = {}
        for r in self.store.query(
            f"""SELECT status, kind, COUNT(*) AS n FROM memory
               WHERE user_id = ?{vis_sql}
               GROUP BY status, kind""",
            (self.user_id, *vis_params),
        ):
            st_k = str(r["status"] or "")
            n_v = int(r["n"] or 0)
            by_status[st_k] = by_status.get(st_k, 0) + n_v
            if st_k == "active":
                kd = str(r["kind"] or "")
                by_kind[kd] = by_kind.get(kd, 0) + n_v
        agents_list = self.list_agents(actor=actor)
        by_agent = {a["agent_id"]: a["active"] for a in agents_list if a["active"] > 0}
        ожидает = scalar(
            "SELECT COUNT(*) FROM episode WHERE user_id=? AND processed=0",
            (self.user_id,)) if roles.is_owner(actor) else 0
        cur_mtag = embeddings.метка_модели()
        # Индексный подсчёт stale_vectors без сканирования 3KB BLOB-страниц:
        # 1) embedding IS NULL по покрывающему частичному индексу memory_no_emb (мгновенно вместо table scan);
        # 2) непустой embedding, но NULL/< /> cur_mtag по индексу memory_user_emb_model.
        try:
            no_emb_cnt = scalar(
                "SELECT COUNT(*) FROM memory INDEXED BY memory_no_emb WHERE user_id=? AND embedding IS NULL AND content IS NOT NULL",
                (self.user_id,),
            )
        except Exception:
            no_emb_cnt = scalar(
                "SELECT COUNT(*) FROM memory WHERE user_id=? AND embedding IS NULL AND content IS NOT NULL",
                (self.user_id,),
            )
        stale_cnt = (
            no_emb_cnt
            + scalar(
                """SELECT COUNT(*) FROM memory WHERE user_id=? AND embedding IS NOT NULL AND content IS NOT NULL
                   AND embedding_model IS NULL""",
                (self.user_id,),
            )
            + scalar(
                """SELECT COUNT(*) FROM memory WHERE user_id=? AND embedding IS NOT NULL AND content IS NOT NULL
                   AND (embedding_model < ? OR embedding_model > ?)""",
                (self.user_id, cur_mtag, cur_mtag),
            )
        )

        return {
            "backend": embeddings.backend(),
            "db": str(self.store.path) if roles.is_owner(actor) else "",
            "active": by_status.get("active", 0),
            "superseded": by_status.get("superseded", 0),
            "revoked": by_status.get("revoked", 0),
            "quarantined": by_status.get("quarantined", 0),
            "episodes_pending": ожидает,
            "audit_failures": getattr(self, "_audit_failures", 0),
            "consolidation_due": ожидает >= config.CONSOLIDATION_DUE,
            "stale_vectors": stale_cnt,
            "by_kind": by_kind,
            "by_agent": by_agent,
            "agents": agents_list,
            # 0.4.1: защищены ли ключи записей паролем и сколько лежит открыто — владелец должен видеть это сразу,
            # а не узнавать из README (без protect-keys у кого файл базы, тот прочтёт и шифротексты в Arweave).
            "record_keys": self._состояние_ключей(),
            "self": self.self_report() if roles.is_owner(actor) else {},
            "last_sleep": (self.nocturne_runs(1) or [None])[0] if roles.is_owner(actor) else None,
        }

    def _состояние_ключей(self) -> dict:
        from . import keyvault
        try:
            return {"passphrase_protected": keyvault.is_enabled(self),
                    "plain": keyvault.plain_count(self)}
        except Exception as e:                     # состояние ключей не должно ронять stats
            return {"error": str(e)[:200]}

    def nocturne_runs(self, limit: int = 10) -> list[dict]:
        """Последние циклы консолидации NOCTURNE."""
        rows = self.store.query(
            """SELECT id, started_at, finished_at, episodes_sampled, high_priority_share,
                      kind_entropy, records_created, records_merged, records_superseded
               FROM nocturne_run WHERE user_id = ?
               ORDER BY started_at DESC LIMIT ?""",
            (self.user_id, max(1, min(int(limit), 100))))
        return [dict(r) for r in rows]

    def forget_preview(self, memory_id: str, actor: roles.ActorContext | None = None) -> dict | None:
        """Предпросмотр удаления: сама запись, цепочка версий и все выводы из неё."""
        roles.require_owner(actor, "forget")
        row = self.store.one(
            """SELECT id, kind, scope, content, status, created_at, content_hash, anchor_tx
               FROM memory WHERE id = ? AND user_id = ?""",
            (memory_id, self.user_id))
        if not row:
            return None
        связанные = self._связанные(memory_id)
        выводы_ids = self.derived(memory_id)
        выводы = []
        for вид in выводы_ids:
            r = self.store.one(
                "SELECT id, kind, scope, content, status, created_at FROM memory WHERE id = ? AND user_id = ?",
                (вид, self.user_id))
            if r:
                выводы.append(dict(r))
        ch = bytes(row["content_hash"]).hex() if row["content_hash"] else (
            hashlib.sha256(row["content"].encode("utf-8")).hexdigest() if row["content"] else None)
        return {
            "id": row["id"],
            "target_id": row["id"],
            "kind": row["kind"],
            "scope": row["scope"],
            "content": row["content"],
            "status": row["status"],
            "created_at": row["created_at"],
            "content_hash_sha256": ch,
            "anchor_tx": row["anchor_tx"],
            "versions_count": len(связанные),
            "version_ids": [з["id"] for з in связанные],
            "derived_count": len(выводы),
            "derived": выводы,
            "links": self.links_of(memory_id, include_held=True),
        }

    def forget_receipts(self, limit: int = 50, actor: roles.ActorContext | None = None) -> list[dict]:
        """Выданные квитанции об удалении (доказательства забвения)."""
        roles.require_owner(actor, "forget-receipts")
        rows = self.store.query(
            """SELECT receipt_id, memory_id, forgotten_at, content_hash_sha256,
                      kind, scope, with_derived, wiped_count, wiped_ids_json,
                      key_destroyed, anchor_tx, leaf_forget_hex, proof_json
               FROM forget_receipt WHERE user_id = ?
               ORDER BY forgotten_at DESC LIMIT ?""",
            (self.user_id, max(1, min(int(limit), 200))))
        return [erase.receipt_dict(r) for r in rows]

    def _проверить_файл(self, conn) -> tuple[str, str]:
        """PRAGMA quick_check с записью итога. Повреждённый файл часто не даёт и проверить себя: это тоже ответ."""
        import sqlite3 as _sqlite3
        import time as _time
        try:
            итог = str(conn.execute("PRAGMA quick_check").fetchone()[0])
        except _sqlite3.DatabaseError as exc:
            итог = str(exc) or "database is damaged"
        когда = now_iso()
        _QUICK_CHECK_CACHE[str(self.store.path)] = (_time.monotonic(), итог, когда)
        self._запомнить_в_базе("quick_check", когда, "ok" if итог == "ok" else "bad")
        return итог, когда

    def _проверить_файл_в_фоне(self) -> None:
        import sqlite3 as _sqlite3
        путь = str(self.store.path)
        if путь in _ПРОВЕРКА_В_ФОНЕ:
            return
        _ПРОВЕРКА_В_ФОНЕ.add(путь)

        def _run():
            try:
                conn = _sqlite3.connect(Path(путь).resolve().as_uri() + "?mode=ro", uri=True, timeout=30)
                try:
                    self._проверить_файл(conn)
                finally:
                    conn.close()
            except Exception:
                _QUICK_CHECK_CACHE.pop(путь, None)       # проверить не вышло — следующий отчёт проверит сам
            finally:
                _ПРОВЕРКА_В_ФОНЕ.discard(путь)
        _threading.Thread(target=_run, daemon=True, name="padam-file-check").start()

    def doctor_report(self, fresh: bool = False) -> dict:
        """Состояние защиты одним структурированным отчётом для Studio и API."""
        import os as _os
        import stat as _stat
        from . import __version__, keyvault
        предупреждений = 0
        опасностей = 0
        проверки = []

        unsafe = config.unsafe_settings()
        for имя, что in unsafe:
            предупреждений += 1
            опасностей += 1
            проверки.append({"id": "unsafe_" + имя.split("=")[0].lower(), "ok": False,
                             "severity": "danger", "name": имя, "detail": что})

        проверки.append({
            "id": "strict_profile",
            "ok": bool(config.STRICT),
            "severity": "ok" if config.STRICT else "info",
            "value": "PADAM_STRICT=1" if config.STRICT else "0",
            "ignored": config.strict_ignored(),
        })

        hold_ok = bool(config.HOLD_EXTERNAL)
        if not hold_ok:
            предупреждений += 1
            опасностей += 1
        проверки.append({
            "id": "hold_external",
            "ok": hold_ok,
            "severity": "ok" if hold_ok else "danger",
            "value": "1" if hold_ok else "0",
        })

        проверки.append({
            "id": "mcp_review_all",
            "ok": bool(config.MCP_REVIEW_ALL),
            "severity": "ok" if config.MCP_REVIEW_ALL else "info",
            "value": "1" if config.MCP_REVIEW_ALL else "0",
        })

        защищены = keyvault.is_enabled(self)
        открытых = keyvault.plain_count(self)
        if not защищены:
            предупреждений += 1
        проверки.append({
            "id": "record_keys",
            "ok": защищены and открытых == 0,
            "severity": "ok" if (защищены and открытых == 0) else "warn",
            "protected": защищены,
            "plain": открытых,
        })

        if _os.name == "posix" and str(self.store.path) != ":memory:" and self.store.path.exists():
            права = _stat.S_IMODE(_os.stat(self.store.path).st_mode)
            ok_mode = (права & 0o077) == 0
            if not ok_mode:
                предупреждений += 1
            проверки.append({
                "id": "file_mode",
                "ok": ok_mode,
                "severity": "ok" if ok_mode else "warn",
                "value": oct(права),
            })
        else:
            проверки.append({
                "id": "file_mode",
                "ok": True,
                "severity": "info",
                "value": "windows_acl" if _os.name != "posix" else "memory",
            })

        # 29.11.2026, решение владельца: PRAGMA quick_check читает ВЕСЬ файл базы. Окно Студии зовёт
        # /overview каждые 1,5 с, обзор пересчитывался раз в 15 с — и каждый раз база памяти (811 МБ + WAL 182 МБ)
        # прочитывалась целиком: ~150 МБ/с, 30 697 ГБ за 38 ч на диске E:, компьютер вставал. Целостность файла
        # за 15 секунд не меняется: проверяем не чаще, чем велит _quick_check_ttl, или по fresh=True.
        # 24.12.2026: удачная проверка записывается и в саму базу. Новый процесс верит ей, только если ей меньше десяти
        # минут; небольшую базу он проверяет сразу, а большую — в фоне, показывая дату прошлой проверки. Повреждение не
        # прячется за старым «ok»: неудача стирает отметку.
        import time as _time
        ключ_кэша = str(self.store.path)
        срок = _quick_check_ttl(self.store.path)
        проверить_в_фоне = False
        if not fresh and ключ_кэша not in _QUICK_CHECK_CACHE:
            try:
                прошлая = self.store.one("SELECT stamp, val FROM _padam_fast_cache WHERE k = 'quick_check'")
                возраст = (datetime.now(timezone.utc) - read_ts(прошлая["stamp"])).total_seconds() if прошлая else -1.0
                свежая, большая = возраст < _ОТМЕТКЕ_ВЕРИМ, _база_большая(self.store.path)
                if прошлая and прошлая["val"] == "ok" and 0 <= возраст < срок and (свежая or большая):
                    _QUICK_CHECK_CACHE[ключ_кэша] = (_time.monotonic() - возраст, "ok", прошлая["stamp"])
                    проверить_в_фоне = not свежая
            except Exception:
                pass
        запись = _QUICK_CHECK_CACHE.get(ключ_кэша)          # None — ещё не проверяли или обзор просили обновить
        if проверить_в_фоне:
            self._проверить_файл_в_фоне()
        with self.store._lock:
            if fresh or not запись or _time.monotonic() - запись[0] >= срок:
                целостность, проверено_в = self._проверить_файл(self.store.conn)
            else:
                целостность, проверено_в = запись[1], запись[2]
            журнал = self.store.conn.execute("PRAGMA journal_mode").fetchone()[0]
            синхр = int(self.store.conn.execute("PRAGMA synchronous").fetchone()[0])

        if целостность != "ok":
            предупреждений += 1
            опасностей += 1
        проверки.append({
            "id": "db_integrity",
            "ok": целостность == "ok",
            "severity": "ok" if целостность == "ok" else "danger",
            "value": целостность,
            "checked_at": проверено_в,
        })

        if синхр < 2:
            предупреждений += 1
        проверки.append({
            "id": "disk_sync",
            "ok": синхр >= 2,
            "severity": "ok" if синхр >= 2 else "warn",
            "journal": журнал,
            "synchronous": синхр,
        })

        неподписанных = len(self.unsigned_protected())
        if неподписанных > 0:
            предупреждений += 1
            опасностей += 1
        проверки.append({
            "id": "owner_signatures",
            "ok": неподписанных == 0,
            "severity": "ok" if неподписанных == 0 else "danger",
            "unsigned_count": неподписанных,
        })

        удержано = self.store.one(
            "SELECT COUNT(*) FROM memory WHERE user_id = ? AND status = 'quarantined'",
            (self.user_id,))[0]
        споров = len(self.conflicts())
        idx_state = self.store.verify_indexes()
        if not idx_state.get("ok", True):
            предупреждений += 1
        проверки.append({
            "id": "memory_indexes",
            "ok": bool(idx_state.get("ok", True)),
            "severity": "ok" if idx_state.get("ok", True) else "warn",
            "missing": list(idx_state.get("missing") or []),
            "present_count": int(idx_state.get("present_count") or 0),
        })

        sessions_wal = None
        if str(self.store.path) != ":memory:":
            import sqlite3 as _sqlite3
            sess_path = str(self.store.path) + ".sessions.sqlite"
            if _os.path.isfile(sess_path):
                try:
                    sc = _sqlite3.connect(atomic_file.ro_uri(sess_path), uri=True, timeout=1.0)
                    sessions_wal = str(sc.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "wal"
                    sc.close()
                except Exception:
                    sessions_wal = False

        from . import local_model as _lm
        lm_health = _lm.check_ollama_model_health()
        broken_models = [m["name"] for m in lm_health if not m.get("healthy", True)]
        if broken_models:
            предупреждений += 1
        проверки.append({
            "id": "ollama_blobs",
            "ok": len(broken_models) == 0,
            "severity": "ok" if not broken_models else "warn",
            "broken": broken_models,
        })

        if опасностей > 0:
            level = "red"
        elif предупреждений > 0 or удержано > 0 or споров > 0:
            level = "yellow"
        else:
            level = "green"

        return {
            "version": __version__,
            "db": str(self.store.path),
            "level": level,
            "warnings": предупреждений,
            "dangers": опасностей,
            "strict": bool(config.STRICT),
            "hold_external": hold_ok,
            "mcp_review_all": bool(config.MCP_REVIEW_ALL),
            "keys_protected": защищены,
            "keys_plain": открытых,
            "integrity": целостность,
            "journal_mode": журнал,
            "synchronous": синхр,
            "unsigned_protected": неподписанных,
            "quarantined": удержано,
            "conflicts": споров,
            "indexes_ok": bool(idx_state.get("ok", True)),
            "missing_indexes": list(idx_state.get("missing") or []),
            "sessions_wal": sessions_wal,
            "broken_ollama_models": broken_models,
            "fixed_api_token": bool(_os.environ.get("PADAM_API_TOKEN")),
            "checks": проверки,
        }

    def expand_graph(self, seed_ids: list[str], *, hops: int = 1,
                     max_neighbors: int = 20, as_of: str | datetime | None = None,
                     actor: roles.ActorContext | None = None) -> dict:
        """Быстрый BFS на 1-2 шага от найденных записей по memory_link и версиям (RBAC + as_of)."""
        hops_n = min(2, max(0, int(hops)))
        limit_n = min(50, max(1, int(max_neighbors)))
        seeds = [str(s).strip() for s in (seed_ids or []) if str(s).strip()]
        if hops_n <= 0 or not seeds:
            return {"nodes": [], "edges": []}

        момент = parse_as_of(as_of) if as_of is not None and str(as_of).strip() else None
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        vis_sql_dst, _, _ = roles.visibility_sql(actor, alias="m")
        vis_sql_src, _, _ = roles.visibility_sql(actor, alias="s")

        visited: set[str] = set(seeds)
        frontier: list[str] = list(dict.fromkeys(seeds))
        edges_out: list[dict] = []
        seen_edges: set[tuple[str, str, str]] = set()
        neighbor_meta: dict[str, dict] = {}
        neighbor_order: list[str] = []

        def _row_valid_at(row) -> bool:
            if момент is None:
                return True
            vf = read_ts(row["valid_from"] or row["created_at"])
            vt = read_ts(row["valid_to"], end=True) if row["valid_to"] else None
            return vf <= момент and (vt is None or vt > момент)

        for hop in range(1, hops_n + 1):
            if not frontier or len(neighbor_order) >= limit_n:
                break
            ph = ",".join("?" * len(frontier))
            # 24.12.2026, решение владельца: с «src IN (...) OR dst IN (...)» SQLite начинал обход с
            # большой таблицы memory и читал её вразброс (43–88 тысяч чтений на вопрос в базе Семьи). Сначала берём
            # связи по индексам memory_link, и только их концы ищем в memory; CROSS JOIN закрепляет этот порядок.
            rows_links = self.store.query(
                f"""SELECT l.src, l.dst, COALESCE(l.relation, 'derived') AS relation, l.created_at
                    FROM (SELECT src, dst, relation, created_at FROM memory_link WHERE src IN ({ph})
                          UNION
                          SELECT src, dst, relation, created_at FROM memory_link WHERE dst IN ({ph})) l
                    CROSS JOIN memory s ON s.id = l.src
                    CROSS JOIN memory m ON m.id = l.dst
                    WHERE s.user_id = ? AND m.user_id = ?
                      AND s.status NOT IN ('quarantined', 'rejected', 'revoked')
                      AND m.status NOT IN ('quarantined', 'rejected', 'revoked')
                      {vis_sql_src}{vis_sql_dst}""",
                (*frontier, *frontier, self.user_id, self.user_id, *vis_params, *vis_params),
            )
            rows_vers = self.store.query(
                f"""SELECT id, supersedes, created_at FROM memory
                    WHERE +user_id = ? AND +supersedes IS NOT NULL AND id IN ({ph})
                      AND +status NOT IN ('quarantined', 'rejected', 'revoked')
                      {vis_sql}
                    UNION
                    SELECT id, supersedes, created_at FROM memory
                    WHERE user_id = ? AND supersedes IS NOT NULL AND supersedes IN ({ph})
                      AND +status NOT IN ('quarantined', 'rejected', 'revoked')
                      {vis_sql}""",
                (self.user_id, *frontier, *vis_params, self.user_id, *frontier, *vis_params),
            )

            cand_edges: list[tuple[str, str, str, str | None]] = []
            for r in rows_links:
                rel = r["relation"] if r["relation"] in LINK_RELATIONS else "derived"
                cand_edges.append((r["src"], r["dst"], rel, r["created_at"]))
            for r in rows_vers:
                cand_edges.append((r["supersedes"], r["id"], "version", r["created_at"]))

            next_frontier: list[str] = []
            cand_nodes_for_hop: dict[str, tuple[str, str, str]] = {}
            frontier_set = set(frontier)
            for src_id, dst_id, rel, created_at in cand_edges:
                if момент is not None and created_at and parse_ts(created_at) > момент:
                    continue
                ek = (src_id, dst_id, rel)
                if ek not in seen_edges:
                    seen_edges.add(ek)
                    edges_out.append({"source": src_id, "target": dst_id, "relation": rel, "hop": hop})
                if src_id in frontier_set and dst_id not in visited and dst_id not in cand_nodes_for_hop:
                    cand_nodes_for_hop[dst_id] = (src_id, rel, "outgoing")
                if dst_id in frontier_set and src_id not in visited and src_id not in cand_nodes_for_hop:
                    cand_nodes_for_hop[src_id] = (dst_id, rel, "incoming")

            if cand_nodes_for_hop:
                need_ids = list(cand_nodes_for_hop.keys())[: max(1, limit_n - len(neighbor_order)) * 2]
                ph_n = ",".join("?" * len(need_ids))
                node_rows = self.store.query(
                    f"""SELECT id, user_id, kind, scope, content, status, origin, confidence,
                               created_at, valid_from, valid_to, owner_sig
                        FROM memory
                        WHERE +user_id = ? AND id IN ({ph_n})
                          AND status NOT IN ('quarantined', 'rejected', 'revoked')
                          {vis_sql}""",
                    (self.user_id, *need_ids, *vis_params),
                )
                by_id = {r["id"]: r for r in node_rows if _row_valid_at(r)}
                ключ = self._ключ_подписи() if any(integrity.protected(r["kind"]) for r in by_id.values()) else None
                for nid, (from_id, rel, direction) in cand_nodes_for_hop.items():
                    row = by_id.get(nid)
                    if row is None or nid in visited:
                        continue
                    visited.add(nid)
                    next_frontier.append(nid)
                    signed_val: bool | None = None
                    if ключ is not None and integrity.protected(row["kind"]) and row["status"] == "active":
                        signed_val = integrity.valid(ключ, row, require_context=True)
                    neighbor_meta[nid] = {
                        "id": row["id"],
                        "kind": row["kind"],
                        "scope": row["scope"],
                        "status": row["status"],
                        "origin": row["origin"] or "unknown",
                        "confidence": round(float(row["confidence"]), 4),
                        "created_at": row["created_at"],
                        "valid_from": row["valid_from"],
                        "valid_to": row["valid_to"],
                        "signed": signed_val,
                        "hop": hop,
                        "relation": rel,
                        "from_id": from_id,
                        "direction": direction,
                        "content": row["content"] or "",
                    }
                    neighbor_order.append(nid)
                    if len(neighbor_order) >= limit_n:
                        break
            frontier = next_frontier

        valid_ids = set(seeds) | set(neighbor_order)
        filtered_edges = [
            e for e in edges_out if e["source"] in valid_ids and e["target"] in valid_ids
        ]
        return {
            "nodes": [neighbor_meta[nid] for nid in neighbor_order],
            "edges": filtered_edges,
        }

    def graph(self, center_id: str | None = None, limit: int = 200,
              as_of: str | datetime | None = None,
              actor: roles.ActorContext | None = None,
              agent_id: str | None = None,
              mode: str = "all",
              topic: str | None = None) -> dict:
        """Граф с кэшем. 04.12.2026, решение владельца: на его базе
        (44 704 записи) /graph считался 2,8–4,9 с при каждом нажатии «Общий шар», «Шары агентов», «Весь граф».
        Пока таблица memory не менялась (store.memory_stamp) и не прошло 60 с, тот же граф отдаётся из кэша."""
        import time as _time
        try:
            _stamp = self.store.memory_stamp()
        except Exception:
            _stamp = None
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        _key = (_stamp, center_id, int(limit), str(as_of or ""), vis_sql, tuple(vis_params),
                str(agent_id or ""), str(mode or "all"), str(topic or ""))
        _gc = self.__dict__.setdefault("_graph_cache", {})
        hit = _gc.get(_key) if _stamp is not None else None
        if hit is not None and (_time.monotonic() - hit[0]) < 60.0:
            return self._граф_без_отозванных(hit[1])
        kwargs = dict(center_id=center_id, limit=limit, as_of=as_of, actor=actor,
                      agent_id=agent_id, mode=mode, topic=topic)
        # Общий граф без фокуса и даты: Сёстры пишут в память каждые несколько минут, и после каждой записи граф
        # снова считался бы секунды. Прежний граф того же вида отдаётся сразу, свежий считается в фоне и подменяет его.
        # Число квитанций забвения в ключе: «забыть» из другого процесса тоже сразу отменяет готовый граф.
        _забыто = self.store.one("SELECT COUNT(*) AS n FROM forget_receipt WHERE user_id = ?", (self.user_id,))["n"]
        _swr_key = (*_key[1:], _забыто)
        _last = self.__dict__.setdefault("_graph_last", {})
        _общий = center_id is None and not as_of and _stamp is not None

        def _запомнить(ключ_графа, готовый, начат):
            # 24.12.2026: место ограничено и для фоновых пересчётов — раньше каждый из них оставлял в памяти ещё один граф.
            for куда, ключ_, значение in ((_gc, ключ_графа, (_time.monotonic(), готовый)),
                                          (_last, _swr_key, (готовый, начат, _time.monotonic())) if _общий else (None, None, None)):
                if куда is None:
                    continue
                куда.pop(ключ_, None)
                while len(куда) >= 12:
                    куда.pop(next(iter(куда)))
                куда[ключ_] = значение

        prev = _last.get(_swr_key) if _общий else None
        if prev is not None:
            busy = self.__dict__.setdefault("_graph_busy", set())
            if _swr_key not in busy:
                busy.add(_swr_key)
                import threading as _th
                # Пересчёт в фоне занимает не больше одной десятой времени: на большой базе частые записи Сестёр иначе
                # держали бы диск занятым без перерыва.
                пауза = min(300.0, 9.0 * (prev[2] - prev[1])) - (_time.monotonic() - prev[2])

                def _refresh():
                    try:
                        if пауза > 0:
                            _time.sleep(пауза)
                        начат = _time.monotonic()
                        свежий_ключ = (self.store.memory_stamp(), *_swr_key[:-1])     # отметка ДО расчёта
                        _запомнить(свежий_ключ, self._graph_compute(**kwargs), начат)
                    except Exception:
                        pass
                    finally:
                        busy.discard(_swr_key)
                _th.Thread(target=_refresh, daemon=True, name="padam-graph-refresh").start()
            return self._граф_без_отозванных(prev[0])
        _начат = _time.monotonic()
        res = self._graph_compute(**kwargs)
        if _stamp is not None:
            _запомнить(_key, res, _начат)
        return self._граф_без_отозванных(res)

    def _граф_без_отозванных(self, граф: dict) -> dict:
        """Готовый граф отдаётся, пока свежий считается, но забытое, отозванное и задержанное из него пропадает сразу."""
        номера = [n["id"] for n in граф.get("nodes") or [] if n.get("status") not in ("quarantined", "rejected", "revoked", "forgotten")]
        if not номера:
            return граф
        скрыты = {r["id"] for r in self.store.query(
            f"""SELECT id FROM memory WHERE user_id = ? AND status IN ('quarantined', 'rejected', 'revoked', 'forgotten')
                 AND +id IN ({",".join("?" * len(номера))})""", (self.user_id, *номера))}
        if not скрыты:
            return граф
        return {**граф, "nodes": [n for n in граф["nodes"] if n["id"] not in скрыты],
                "edges": [e for e in граф.get("edges") or [] if e.get("source") not in скрыты and e.get("target") not in скрыты]}

    def _graph_compute(self, center_id: str | None = None, limit: int = 200,
                       as_of: str | datetime | None = None,
                       actor: roles.ActorContext | None = None,
                       agent_id: str | None = None,
                       mode: str = "all",
                       topic: str | None = None) -> dict:
        """Граф связей для Studio и API (/graph?id=&as_of=&agent_id=&mode=&topic=):
        - derived / cause / correction / contradiction / version / conflict;
        - отдельный граф по каждому agent_id («Новый агент -> новый граф»);
        - mode='spheres' — 3D-шары агентов с разноцветными типами данных, силой NOCTURNE и L3-кольцами;
        - mode='task_lens' (или topic) — фокус-линза одной задачи: кто начал -> продолжил -> проверил.
        """
        предел = max(10, min(int(limit), 500))
        момент = parse_as_of(as_of) if as_of is not None and str(as_of).strip() else None
        target_agent = (canonicalize_agent_id(agent_id) if agent_id is not None and str(agent_id).strip() else None)
        focus_topic = (str(topic).strip().lower() if topic is not None and str(topic).strip() else None)
        graph_mode = (str(mode or "all").strip().lower())
        if focus_topic and graph_mode in ("all", "spheres", "intersections", "task_lens"):
            graph_mode = "task_lens"
        if graph_mode not in ("all", "agent", "intersections", "spheres", "task_lens"):
            graph_mode = "all"
        if target_agent and graph_mode in ("all", "spheres"):
            graph_mode = "agent"

        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        # 24.12.2026: граф строится по «карточкам» (индекс memory_card: статус, агент, даты, важность — без текста), а тексты
        # читаются только у выбранных записей. Раньше один граф базы Семьи поднимал с диска 5,6 ГБ. «+» перед колонкой не
        # даёт SQLite уйти в индекс, после которого нужна вся строка с текстом.
        связаны = {r["id"]: r["ag"] for r in self.store.query(
            f"""SELECT id, COALESCE(NULLIF(agent_id, ''), 'owner') AS ag FROM memory
               WHERE user_id = ? AND status NOT IN ('quarantined', 'rejected', 'revoked', 'forgotten'){vis_sql}
                 AND +id IN (SELECT src FROM memory_link UNION SELECT dst FROM memory_link)""",
            (self.user_id, *vis_params))}
        все_ссылки = [r for r in self.store.query(
            "SELECT src, dst, COALESCE(relation, 'derived') AS relation, created_at FROM memory_link")
            if r["src"] in связаны and r["dst"] in связаны]
        версии_строки = self.store.query(
            f"""SELECT id, supersedes, created_at FROM memory
               WHERE user_id = ? AND supersedes IS NOT NULL AND status NOT IN ('quarantined', 'rejected', 'revoked', 'forgotten'){vis_sql}""",
            (self.user_id, *vis_params))
        споры = self.conflicts(actor=actor)

        edges = []
        связанные_ids = set()
        for r in все_ссылки:
            rel = r["relation"] if r["relation"] in LINK_RELATIONS else "derived"
            edges.append({"source": r["src"], "target": r["dst"], "type": rel,
                          "relation": rel, "created_at": r["created_at"]})
            связанные_ids.add(r["src"])
            связанные_ids.add(r["dst"])
        for r in версии_строки:
            edges.append({"source": r["supersedes"], "target": r["id"], "type": "version",
                          "relation": "version", "created_at": r["created_at"]})
            связанные_ids.add(r["supersedes"])
            связанные_ids.add(r["id"])
        for с in споры:
            recs = с["records"]
            for i in range(len(recs)):
                for j in range(i + 1, len(recs)):
                    edges.append({"source": recs[i]["id"], "target": recs[j]["id"],
                                  "type": "conflict", "relation": "conflict", "key": с["key"]})
                    связанные_ids.add(recs[i]["id"])
                    связанные_ids.add(recs[j]["id"])

        допустимые_на_дату: set[str] | None = None
        if момент is not None:
            все_записи = self.store.query(
                f"""SELECT id, created_at, valid_from, valid_to, status
                   FROM memory WHERE user_id = ?
                   AND status NOT IN ('quarantined', 'rejected', 'revoked', 'forgotten'){vis_sql}""",
                (self.user_id, *vis_params))
            допустимые_на_дату = {
                r["id"] for r in все_записи
                if read_ts(r["valid_from"] or r["created_at"]) <= момент
                and (r["valid_to"] is None or read_ts(r["valid_to"], end=True) > момент)
            }
            edges = [
                e for e in edges
                if e["source"] in допустимые_на_дату and e["target"] in допустимые_на_дату
                and (not e.get("created_at") or read_ts(e["created_at"]) <= момент)
            ]
            связанные_ids = {nid for nid in связанные_ids if nid in допустимые_на_дату}

        agent_allowed_ids: set[str] | None = None
        target_aliases = agent_aliases_for(target_agent) if target_agent else []
        if target_agent and graph_mode == "agent":
            ph_al = ",".join("?" * len(target_aliases))
            ag_rows = self.store.query(
                f"""SELECT id FROM memory WHERE user_id = ? AND status NOT IN ('quarantined', 'rejected', 'revoked', 'forgotten'){vis_sql}
                   AND COALESCE(NULLIF(agent_id, ''), 'owner') IN ({ph_al}) ORDER BY +created_at DESC LIMIT ?""",
                (self.user_id, *vis_params, *target_aliases, max(предел * 3, 400)),
            )
            agent_allowed_ids = {r["id"] for r in ag_rows}
            if допустимые_на_дату is not None:
                agent_allowed_ids &= допустимые_на_дату
            связанные_ids &= agent_allowed_ids
            edges = [e for e in edges if e["source"] in agent_allowed_ids and e["target"] in agent_allowed_ids]

        if center_id:
            if (допустимые_на_дату is not None and center_id not in допустимые_на_дату) or (
                    agent_allowed_ids is not None and center_id not in agent_allowed_ids):
                узлы_ids = set()
                edges = []
            else:
                соседи = {center_id}
                очередь = [center_id]
                while очередь and len(соседи) < предел:
                    cur = очередь.pop(0)
                    for e in edges:
                        if e["source"] == cur and e["target"] not in соседи:
                            соседи.add(e["target"])
                            очередь.append(e["target"])
                        elif e["target"] == cur and e["source"] not in соседи:
                            соседи.add(e["source"])
                            очередь.append(e["source"])
                узлы_ids = соседи
                edges = [e for e in edges if e["source"] in узлы_ids and e["target"] in узлы_ids]
        elif graph_mode == "intersections":
            # Находим прямые межагентные связи + тематические пересечения между разными агентами.
            cand_rows = self.store.query(
                f"""SELECT id, COALESCE(NULLIF(agent_id, ''), 'owner') AS ag, content, факт_ключ, status, created_at
                   FROM memory WHERE user_id = ? AND status NOT IN ('quarantined', 'rejected', 'revoked'){vis_sql}
                   ORDER BY created_at DESC LIMIT 600""",
                (self.user_id, *vis_params),
            )
            if допустимые_на_дату is not None:
                cand_rows = [r for r in cand_rows if r["id"] in допустимые_на_дату]
            cand_rows = [dict(r) for r in cand_rows]
            row_by_id = {r["id"]: r for r in cand_rows}
            cross_edges: list[dict] = []
            cross_ids: set[str] = set()
            seen_pairs: set[tuple[str, str]] = set()
            for e in edges:
                sa = (row_by_id.get(e["source"]) or {}).get("ag")
                ta = (row_by_id.get(e["target"]) or {}).get("ag")
                if sa and ta and sa != ta:
                    if target_agent and target_agent not in (sa, ta):
                        continue
                    pair = tuple(sorted((e["source"], e["target"])))
                    if pair not in seen_pairs:
                        seen_pairs.add(pair)
                        ce = {**e, "cross_agent": True, "from_agent": sa, "to_agent": ta}
                        cross_edges.append(ce)
                        cross_ids.update((e["source"], e["target"]))
            # Индексируем по темам/факт_ключу для поиска пересечений между агентами
            by_ag: dict[str, list[tuple[dict, set[str]]]] = {}
            for r in cand_rows:
                by_ag.setdefault(r["ag"], []).append((r, _extract_topic_tokens(r["content"] or "")))
            ag_names = sorted(by_ag.keys())
            for i in range(len(ag_names)):
                for j in range(i + 1, len(ag_names)):
                    a1, a2 = ag_names[i], ag_names[j]
                    if target_agent and target_agent not in (a1, a2):
                        continue
                    added_pair = 0
                    for r1, t1 in by_ag[a1][:120]:
                        if added_pair >= 14:
                            break
                        for r2, t2 in by_ag[a2][:120]:
                            fk_match = bool(r1["факт_ключ"] and r1["факт_ключ"] == r2["факт_ключ"])
                            common = t1 & t2
                            if fk_match or len(common) >= 3:
                                pair = tuple(sorted((r1["id"], r2["id"])))
                                if pair not in seen_pairs:
                                    seen_pairs.add(pair)
                                    cross_edges.append({
                                        "source": r1["id"],
                                        "target": r2["id"],
                                        "type": "cross_agent",
                                        "relation": "cross_agent",
                                        "cross_agent": True,
                                        "from_agent": a1,
                                        "to_agent": a2,
                                        "topics": sorted(common)[:5],
                                        "fact_key": r1["факт_ключ"] if fk_match else None,
                                    })
                                    cross_ids.update((r1["id"], r2["id"]))
                                    added_pair += 1
                                    if len(cross_edges) >= 120:
                                        break
            узлы_ids = set(list(cross_ids)[:предел])
            edges = [e for e in cross_edges if e["source"] in узлы_ids and e["target"] in узлы_ids]
        elif graph_mode == "spheres":
            # Режим отдельных 3D-шаров на агента + меж-сферные мосты совместных задач
            all_ags = self.list_agents(actor=actor)
            main_ags = [a for a in all_ags if int(a.get("active") or 0) > 0 and not a.get("is_worker")]
            if not main_ags:
                main_ags = [a for a in all_ags if int(a.get("active") or 0) > 0]
            top_ags = main_ags[:8]
            per_ag = max(12, min(42, предел // max(1, len(top_ags))))
            узлы_ids = set()
            sphere_rows: dict[str, list[tuple[str, set[str], str | None]]] = {}
            for ag_info in top_ags:
                aid_k = str(ag_info["agent_id"])
                als_k = agent_aliases_for(aid_k) or [aid_k]
                ph_k = ",".join("?" * len(als_k))
                ag_recs = self.store.query(
                    f"""SELECT id, content, факт_ключ FROM memory WHERE id IN (
                           SELECT id FROM memory WHERE user_id = ? AND status = 'active'{vis_sql}
                           AND COALESCE(NULLIF(agent_id, ''), 'owner') IN ({ph_k})
                           ORDER BY importance DESC, created_at DESC, id LIMIT ?)
                       ORDER BY importance DESC, created_at DESC, id""",
                    (self.user_id, *vis_params, *als_k, per_ag * 2),
                )
                picked: list[tuple[str, set[str], str | None]] = []
                for rr in ag_recs:
                    if допустимые_на_дату is not None and rr["id"] not in допустимые_на_дату:
                        continue
                    узлы_ids.add(rr["id"])
                    picked.append((rr["id"], _extract_topic_tokens(rr["content"] or ""), rr["факт_ключ"]))
                    if len(picked) >= per_ag:
                        break
                if picked:
                    sphere_rows[aid_k] = picked
            edges = [e for e in edges if e["source"] in узлы_ids and e["target"] in узлы_ids]
            seen_sp_pairs = {tuple(sorted((e["source"], e["target"]))) for e in edges}
            sp_ags = sorted(sphere_rows.keys())
            for i in range(len(sp_ags)):
                for j in range(i + 1, len(sp_ags)):
                    a1, a2 = sp_ags[i], sp_ags[j]
                    scored_bridges: list[tuple[int, str, str, list[str], str | None]] = []
                    for id1, t1, fk1 in sphere_rows[a1]:
                        for id2, t2, fk2 in sphere_rows[a2]:
                            fk_eq = bool(fk1 and fk1 == fk2)
                            common = t1 & t2
                            score = (100 if fk_eq else 0) + len(common)
                            if fk_eq or len(common) >= 2:
                                scored_bridges.append((score, id1, id2, sorted(common)[:5], fk1 if fk_eq else None))
                    scored_bridges.sort(key=lambda x: -x[0])
                    added_b = 0
                    for _sc, id1, id2, top_t, fk_val in scored_bridges:
                        pr = tuple(sorted((id1, id2)))
                        if pr in seen_sp_pairs:
                            continue
                        seen_sp_pairs.add(pr)
                        edges.append({
                            "source": id1,
                            "target": id2,
                            "type": "cross_agent",
                            "relation": "cross_agent",
                            "bridge": True,
                            "cross_agent": True,
                            "from_agent": a1,
                            "to_agent": a2,
                            "topics": top_t,
                            "fact_key": fk_val,
                        })
                        added_b += 1
                        if added_b >= 4:
                            break
        elif graph_mode == "task_lens":
            # 24.12.2026: тексты читаются от новых к старым и только пока не набралось шагов — раньше ради последних
            # восьмидесяти каждый раз перечитывалась вся память (17–24 с в базе Семьи).
            порядок = [r["id"] for r in self.store.query(
                f"""SELECT id FROM memory WHERE user_id = ? AND status NOT IN ('quarantined', 'rejected', 'revoked'){vis_sql}
                    ORDER BY +created_at DESC""",
                (self.user_id, *vis_params))]
            if допустимые_на_дату is not None:
                порядок = [i for i in порядок if i in допустимые_на_дату]

            def _тексты(ids: list[str]) -> list[dict[str, Any]]:
                по_id = {r["id"]: dict(r) for r in self.store.query(
                    f"""SELECT id, COALESCE(NULLIF(agent_id, ''), 'owner') AS ag, content, факт_ключ FROM memory
                        WHERE id IN ({",".join("?" * len(ids))})""", tuple(ids))}
                return [по_id[i] for i in ids if i in по_id]

            matched_steps: list[dict[str, Any]] = []
            # Если тема не задана явно — выбираем самый частый межагентный или общий токен из intersections
            if not focus_topic:
                tok_freq: dict[str, int] = {}
                for tr in reversed(_тексты(порядок[:300]) if порядок else []):
                    for tk in _extract_topic_tokens(tr["content"] or ""):
                        tok_freq[tk] = tok_freq.get(tk, 0) + 1
                focus_topic = max(tok_freq.items(), key=lambda x: x[1])[0] if tok_freq else ""
            нужно = min(предел, 80)
            for i in range(0, len(порядок), 300):
                for tr in _тексты(порядок[i:i + 300]):
                    if (not focus_topic or focus_topic in (tr["content"] or "").lower()
                            or focus_topic in (tr["факт_ключ"] or "").lower()):
                        matched_steps.append({"id": tr["id"], "ag": tr["ag"]})
                        if len(matched_steps) >= нужно:
                            break
                if len(matched_steps) >= нужно:
                    break
            matched_steps.reverse()
            узлы_ids = {m["id"] for m in matched_steps}
            edges = [e for e in edges if e["source"] in узлы_ids and e["target"] in узлы_ids]
            # Направленная хронологическая цепочка шагов по задаче («кто начал -> продолжил -> проверил»)
            for idx in range(len(matched_steps) - 1):
                s_id = matched_steps[idx]["id"]
                t_id = matched_steps[idx + 1]["id"]
                if s_id != t_id:
                    edges.append({
                        "source": s_id,
                        "target": t_id,
                        "type": "task_flow",
                        "relation": "task_flow",
                        "step_index": idx + 1,
                        "from_agent": matched_steps[idx]["ag"],
                        "to_agent": matched_steps[idx + 1]["ag"],
                        "topic": focus_topic,
                    })
        else:
            # 01.12.2026: узлы набираются ПО РЁБРАМ — свежая связь целиком, оба конца сразу. Раньше бралось
            # set(...)[:предел] — 200 случайных из тысяч связанных записей, и связь попадала в граф, только если
            # оба её конца случайно оказались среди 200: замер на копии базы — 8 рёбер из 8 080 (4 133 ссылки +
            # 3 947 версий). Рёбра споров без даты идут после датированных.
            узлы_ids = set()
            for e in sorted(edges, key=lambda e: e.get("created_at") or "", reverse=True):
                if len(узлы_ids) >= предел:
                    break
                новые = {e["source"], e["target"]} - узлы_ids
                if новые and len(узлы_ids) + len(новые) <= предел:
                    узлы_ids |= новые
            # 07.12.2026, решение владельца: узлы шли только
            # от свежих СВЯЗЕЙ, а связей за неделю почти нет (26.11 — 1 834, 07.12 — 4). Граф Веги показывал 99
            # узлов из 29 838 записей и не рос. Теперь недостающее до предела добирается свежими записями агента.
            target_fill = предел
            if len(узлы_ids) < target_fill:
                if agent_allowed_ids is not None:
                    # Для персонального графа агента показываем его свежие записи по ВСЕМ сессиям/алиасам.
                    ph_al2 = ",".join("?" * len(target_aliases))
                    доп = self.store.query(
                        f"""SELECT id FROM memory WHERE user_id = ? AND status = 'active'{vis_sql}
                           AND COALESCE(NULLIF(agent_id, ''), 'owner') IN ({ph_al2})
                           ORDER BY +created_at DESC LIMIT ?""",
                        (self.user_id, *vis_params, *target_aliases, target_fill - len(узлы_ids)),
                    )
                    for r in доп:
                        if допустимые_на_дату is None or r["id"] in допустимые_на_дату:
                            узлы_ids.add(r["id"])
                elif допустимые_на_дату is not None:
                    для_добавки = [nid for nid in допустимые_на_дату if nid not in узлы_ids]
                    for nid in для_добавки[: max(0, target_fill - len(узлы_ids))]:
                        узлы_ids.add(nid)
                else:
                    доп = self.store.query(
                        f"""SELECT id FROM memory WHERE user_id = ? AND status = 'active'{vis_sql}
                           ORDER BY created_at DESC LIMIT ?""",
                        (self.user_id, *vis_params, target_fill - len(узлы_ids)))
                    for r in доп:
                        узлы_ids.add(r["id"])
            edges = [e for e in edges if e["source"] in узлы_ids and e["target"] in узлы_ids]

        nodes = []
        node_agent_map: dict[str, str] = {}
        node_tokens_map: dict[str, set[str]] = {}
        node_fk_map: dict[str, str] = {}
        if узлы_ids:
            список_ids = list(узлы_ids)
            rows = self.store.query(
                f"""SELECT id, kind, scope, content, status, origin, COALESCE(NULLIF(agent_id, ''), 'owner') AS ag,
                           confidence, importance, created_at, last_confirmed_at, valid_from, valid_to,
                           supersedes, superseded_by, факт_ключ, visibility, workspace_id, anchor_tx, anchor_slot
                    FROM memory WHERE +user_id = ? AND status NOT IN ('quarantined', 'rejected', 'revoked', 'forgotten'){vis_sql} AND id IN ({','.join('?' * len(список_ids))})""",
                (self.user_id, *vis_params, *список_ids))
            for r in rows:
                текст = r["content"]
                ag = canonicalize_agent_id(r["ag"], fallback="owner") or "owner"
                ameta = infer_agent_meta(ag)
                node_agent_map[r["id"]] = ag
                node_tokens_map[r["id"]] = _extract_topic_tokens(текст or "")
                if r["факт_ключ"]:
                    node_fk_map[r["id"]] = str(r["факт_ключ"])
                conf_v = float(r["confidence"] if r["confidence"] is not None else 0.7)
                imp_v = float(r["importance"] if r["importance"] is not None else 0.5)
                reconf = bool(r["last_confirmed_at"] and r["created_at"] and str(r["last_confirmed_at"]) > str(r["created_at"]))
                l3_on = bool(r["anchor_tx"])
                strength = round(min(1.0, max(0.15, 0.40 * conf_v + 0.35 * imp_v + (0.15 if reconf else 0.0) + (0.10 if l3_on else 0.0))), 3)
                nodes.append({
                    "id": r["id"],
                    "kind": r["kind"],
                    "scope": r["scope"],
                    "agent_id": ag,
                    "agent_label": ameta["display_name"],
                    "agent_color": ameta["color"],
                    "label": (текст or "—"),
                    "content": текст,
                    "status": r["status"],
                    "origin": r["origin"] or "user",
                    "confidence": conf_v,
                    "importance": imp_v,
                    "strength": strength,
                    "reconfirmed": reconf,
                    "l3_anchored": l3_on,
                    "anchor_tx": r["anchor_tx"],
                    "anchor_slot": r["anchor_slot"],
                    "created_at": r["created_at"],
                    "last_confirmed_at": r["last_confirmed_at"],
                    "valid_from": r["valid_from"] or r["created_at"],
                    "valid_to": r["valid_to"],
                    "supersedes": r["supersedes"],
                    "superseded_by": r["superseded_by"],
                    "fact_key": r["факт_ключ"],
                })

        # Подсчёт пересечений между агентами (и внутри выбранных узлов, и в матрице всей базы)
        cross_agent_edges: list[dict] = []
        for e in edges:
            sa, ta = node_agent_map.get(e["source"]), node_agent_map.get(e["target"])
            if sa and ta and sa != ta:
                e["cross_agent"] = True
                cross_agent_edges.append({"source": e["source"], "target": e["target"], "from_agent": sa, "to_agent": ta, "type": e["type"]})

        intersections_matrix: list[dict] = []
        import math as _math
        try:
            # Матрица пересечений между агентами по активным записям всей базы (до 500 свежих на агента)
            # 07.12.2026: раньше брались 800 свежих записей на ВСЮ базу — у тихого агента в окно не попадало ничего,
            # и его пересечения с остальными не росли. Теперь окно своё у каждого агента: 400 свежих записей.
            m_rows = self.store.query(
                f"""SELECT id, COALESCE(NULLIF(agent_id, ''), 'owner') AS ag, content, факт_ключ,
                          substr(created_at, 1, 10) AS day
                   FROM memory WHERE id IN (SELECT id FROM (
                       SELECT id, ROW_NUMBER() OVER (PARTITION BY COALESCE(NULLIF(agent_id, ''), 'owner')
                                                     ORDER BY created_at DESC) AS rn
                       FROM memory WHERE user_id = ? AND status = 'active'{vis_sql})
                     WHERE rn <= 400)""",
                (self.user_id, *vis_params),
            )
            ag_bucket: dict[str, dict] = {}
            док_частота: dict[str, int] = {}
            for mr in m_rows:
                ag_k = canonicalize_agent_id(mr["ag"], fallback="owner") or "owner" 
                b = ag_bucket.setdefault(ag_k, {"tokens": set(), "freq": {}, "fks": set(), "days": set(), "ids": set()})
                for _tk in _extract_topic_tokens(mr["content"] or ""):
                    b["tokens"].add(_tk)
                    b["freq"][_tk] = b["freq"].get(_tk, 0) + 1
                    док_частота[_tk] = док_частота.get(_tk, 0) + 1
                if mr["факт_ключ"]:
                    b["fks"].add(str(mr["факт_ключ"]))
                if mr["day"]:
                    b["days"].add(mr["day"])
                b["ids"].add(mr["id"])
            direct_pair_cnt: dict[tuple[str, str], int] = {}
            for clr in все_ссылки:
                sa = canonicalize_agent_id(связаны[clr["src"]], fallback="owner") or "owner"
                ta = canonicalize_agent_id(связаны[clr["dst"]], fallback="owner") or "owner"
                if sa and ta and sa != ta:
                    pk = tuple(sorted((sa, ta)))
                    direct_pair_cnt[pk] = direct_pair_cnt.get(pk, 0) + 1
            ag_list = sorted(ag_bucket.keys())
            for i in range(len(ag_list)):
                for j in range(i + 1, len(ag_list)):
                    a1, a2 = ag_list[i], ag_list[j]
                    sh_toks = ag_bucket[a1]["tokens"] & ag_bucket[a2]["tokens"]
                    sh_fks = ag_bucket[a1]["fks"] & ag_bucket[a2]["fks"]
                    sh_days = ag_bucket[a1]["days"] & ag_bucket[a2]["days"]
                    d_cnt = direct_pair_cnt.get(tuple(sorted((a1, a2))), 0)
                    if d_cnt or sh_fks or sh_toks:
                        intersections_matrix.append({
                            "agent_a": a1,
                            "agent_a_label": infer_agent_meta(a1)["display_name"],
                            "agent_b": a2,
                            "agent_b_label": infer_agent_meta(a2)["display_name"],
                            "direct_links": d_cnt,
                            "shared_fact_keys": len(sh_fks),
                            "shared_topics_count": len(sh_toks),
                            "shared_days_count": len(sh_days),
                            # Главные общие темы — те, что чаще всего встречаются у ОБОИХ, а не первые по алфавиту.
                            # Вес редкости (idf): «сейчас», «всех», «было» есть почти в каждой записи и темой не являются.
                            "top_topics": sorted(sh_toks, key=lambda t: (-min(ag_bucket[a1]["freq"].get(t, 0),
                                                                              ag_bucket[a2]["freq"].get(t, 0))
                                                                         * _math.log((len(m_rows) + 1) / (док_частота.get(t, 0) + 1)) ** 2, t))[:10],
                        })
            intersections_matrix.sort(key=lambda x: -(x["direct_links"] * 10 + x["shared_fact_keys"] * 5 + x["shared_topics_count"]))
        except Exception:
            intersections_matrix = []

        прямые_источники = []
        выводы_цепочкой = []
        связи_узла = {"incoming": [], "outgoing": []}
        if center_id and center_id in узлы_ids:
            выводы_цепочкой = self.derived(center_id)
            оч = [center_id]
            while оч:
                cur = оч.pop()
                for r in self.store.query(
                        """SELECT l.src FROM memory_link l JOIN memory m ON m.id = l.src
                           WHERE l.dst = ? AND m.user_id = ? AND COALESCE(l.relation, 'derived') = 'derived'""",
                        (cur, self.user_id)):
                    if r["src"] not in прямые_источники and r["src"] != center_id:
                        прямые_источники.append(r["src"])
                        оч.append(r["src"])
            связи_узла = self.links_of(center_id, actor=actor)
            if not roles.is_owner(actor):
                видимые = {r["id"] for r in self.store.query(
                    f"SELECT id FROM memory WHERE user_id = ?{vis_sql}", (self.user_id, *vis_params))}
                выводы_цепочкой = [i for i in выводы_цепочкой if i in видимые]
                прямые_источники = [i for i in прямые_источники if i in видимые]
            if допустимые_на_дату is not None:
                выводы_цепочкой = [wid for wid in выводы_цепочкой if wid in допустимые_на_дату]
                прямые_источники = [sid for sid in прямые_источники if sid in допустимые_на_дату]
                связи_узла = {
                    "incoming": [x for x in связи_узла["incoming"] if x["id"] in допустимые_на_дату],
                    "outgoing": [x for x in связи_узла["outgoing"] if x["id"] in допустимые_на_дату],
                }

        sphere_map: dict[str, dict[str, Any]] = {}
        for nd in nodes:
            ak = str(nd.get("agent_id") or "owner")
            sp = sphere_map.setdefault(ak, {
                "agent_id": ak,
                "display_name": nd.get("agent_label") or ak,
                "color": nd.get("agent_color") or "#38bdf8",
                "node_count": 0,
                "toks": {},
            })
            sp["node_count"] += 1
            for tk in node_tokens_map.get(nd["id"], ()):
                sp["toks"][tk] = sp["toks"].get(tk, 0) + 1
        agent_spheres = [
            {
                "agent_id": sp["agent_id"],
                "display_name": sp["display_name"],
                "color": sp["color"],
                "node_count": sp["node_count"],
                "top_topics": [k for k, _ in sorted(sp["toks"].items(), key=lambda x: (-x[1], x[0]))[:6]],
            }
            for sp in sorted(sphere_map.values(), key=lambda x: -x["node_count"])
        ]

        task_lens_info: dict[str, Any] | None = None
        if graph_mode == "task_lens" and nodes:
            ordered = sorted(nodes, key=lambda n: str(n.get("created_at") or ""))
            total_ord = len(ordered)
            steps_out = []
            for idx, nd in enumerate(ordered):
                if idx == 0:
                    role_key = "started"
                    role_ru = "Начал"
                elif idx == total_ord - 1 or nd.get("reconfirmed") or nd.get("l3_anchored"):
                    role_key = "verified"
                    role_ru = "Проверил / закрепил"
                else:
                    role_key = "continued"
                    role_ru = "Продолжил"
                nd["task_role"] = role_key
                nd["task_step"] = idx + 1
                steps_out.append({
                    "step": idx + 1,
                    "id": nd["id"],
                    "agent_id": nd["agent_id"],
                    "agent_label": nd["agent_label"],
                    "agent_color": nd["agent_color"],
                    "role": role_key,
                    "role_ru": role_ru,
                    "created_at": nd["created_at"],
                    "l3_anchored": bool(nd.get("l3_anchored")),
                    "strength": nd.get("strength", 0.5),
                    "preview": str(nd.get("content") or "")[:120],
                })
            task_lens_info = {
                "topic": focus_topic or "",
                "total_steps": len(steps_out),
                "participating_agents": sorted({s["agent_label"] for s in steps_out}),
                "steps": steps_out,
            }

        agents_full = self.list_agents(actor=actor)
        target_profile = next((a for a in agents_full if a["agent_id"] == target_agent), None) if target_agent else None
        return {
            "center_id": center_id,
            "agent_id": target_agent,
            "agent_profile": target_profile,
            "mode": graph_mode,
            "topic": focus_topic,
            "task_lens": task_lens_info,
            "as_of": момент.isoformat() if момент is not None else None,
            "relations": list(LINK_RELATIONS),
            "agents": agents_full,
            "agent_spheres": agent_spheres,
            "nodes": nodes,
            "edges": edges,
            "cross_agent_edges": cross_agent_edges,
            "intersections_matrix": intersections_matrix,
            "derived": выводы_цепочкой,
            "sources": прямые_источники,
            "selected_links": связи_узла,
            "counts": {
                "nodes": len(nodes),
                "edges": len(edges),
                "derived_edges": sum(1 for e in edges if e["type"] == "derived"),
                "cause_edges": sum(1 for e in edges if e["type"] == "cause"),
                "correction_edges": sum(1 for e in edges if e["type"] == "correction"),
                "contradiction_edges": sum(1 for e in edges if e["type"] == "contradiction"),
                "version_edges": sum(1 for e in edges if e["type"] == "version"),
                "conflict_edges": sum(1 for e in edges if e["type"] == "conflict"),
                "cross_agent_edges": sum(1 for e in edges if e.get("cross_agent") or e["type"] == "cross_agent"),
            },
        }
    def l3_status(self) -> dict:
        """Состояние вечного слоя L3: якоря, ссылки на Solscan и Arweave, ожидающие записи."""
        from . import anchor
        anchor.ensure_schema(self)
        rows = self.store.query(
            """SELECT id, created_at, root_hex, leaf_count, bundle_sha256, bundle_bytes,
                      arweave_tx, solana_sig, solana_slot, network, memo, ots
               FROM l3_anchor WHERE user_id = ?
               ORDER BY created_at DESC""",
            (self.user_id,))
        якоря = []
        for r in rows:
            net = r["network"] or "devnet"
            sig = r["solana_sig"]
            ar = r["arweave_tx"]
            sol_url = (f"https://solscan.io/tx/{sig}" + ("?cluster=devnet" if net == "devnet" else "")) if sig else None
            ar_url = f"https://arweave.net/{ar}" if ar else None
            ots_info = None
            if r["ots"] is not None:
                try:
                    from . import ots as _ots
                    о = _ots.info(bytes(r["ots"]))
                    ots_info = {"bitcoin_blocks": о.get("bitcoin_blocks", []),
                                "pending": len(о.get("pending", []))}
                except Exception:
                    ots_info = {"present": True}
            якоря.append({
                "id": r["id"],
                "created_at": r["created_at"],
                "root_hex": r["root_hex"],
                "leaf_count": r["leaf_count"],
                "bundle_sha256": r["bundle_sha256"],
                "bundle_bytes": r["bundle_bytes"],
                "arweave_tx": ar,
                "arweave_url": ar_url,
                "solana_sig": sig,
                "solana_slot": r["solana_slot"],
                "solscan_url": sol_url,
                "network": net,
                "memo": r["memo"],
                "has_ots": r["ots"] is not None,
                "ots": ots_info,
            })
        незаякорено = self.store.one(
            """SELECT COUNT(*) FROM memory WHERE user_id = ? AND status = 'active'
               AND content IS NOT NULL AND anchor_tx IS NULL""",
            (self.user_id,))[0]
        ждут_забвения = self.store.one(
            """SELECT COUNT(*) FROM anchor_key k JOIN memory m ON m.id = k.memory_id
               WHERE m.user_id = ? AND k.destroyed_at IS NOT NULL
                 AND NOT EXISTS (SELECT 1 FROM l3_leaf l WHERE l.memory_id = k.memory_id AND l.kind = 'forget')
                 AND EXISTS (SELECT 1 FROM l3_leaf l WHERE l.memory_id = k.memory_id AND l.kind = 'record')""",
            (self.user_id,))[0]
        return {
            "anchors": якоря,
            "unanchored_records": незаякорено,
            "pending_forgets": ждут_забвения,
            "record_keys": self._состояние_ключей(),
        }

    def l3_verify_anchor(self, anchor_id: str | None = None, online: bool = False) -> dict:
        """Проверка закрепления L3 (локальная копия пакета или шлюз + корень Меркла + OTS)."""
        import hashlib as _hashlib
        from pathlib import Path as _Path
        from . import anchor
        anchor.ensure_schema(self)
        row = (self.store.one("SELECT * FROM l3_anchor WHERE user_id = ? ORDER BY created_at DESC LIMIT 1",
                              (self.user_id,))
               if not anchor_id else
               self.store.one("SELECT * FROM l3_anchor WHERE id = ? AND user_id = ?",
                              (anchor_id, self.user_id)))
        if not row:
            return {"ok": False, "error": "no_anchors"}
        local_path = _Path(str(self.store.path) + ".l3") / f"{row['id']}.json"
        local = local_path.read_bytes() if local_path.exists() else None
        remote = None
        if online and row["arweave_tx"]:
            try:
                remote = anchor.fetch_arweave(row["arweave_tx"], timeout=10)
            except Exception:
                remote = None
        payload = remote or local
        memo = row["memo"] or ""
        if online and row["solana_sig"]:
            try:
                memo = anchor.read_memo(row["solana_sig"], row["network"] or "devnet")
            except Exception:
                memo = row["memo"] or ""
        if payload is None:
            # ARK-02: проверяем не только дерево l3_leaf, но и привязку каждого (kind, memory_id, leaf_hex) к таблицам memory/forget_receipt
            leaf_rows = self.store.query(
                "SELECT position, kind, memory_id, leaf_hex FROM l3_leaf WHERE anchor_id = ? ORDER BY position",
                (row["id"],),
            )
            if leaf_rows:
                листья = [bytes.fromhex(r["leaf_hex"]) for r in leaf_rows]
                leaves_bound = True
                for lr in leaf_rows:
                    if lr["kind"] == "record":
                        if self.store.one("SELECT id FROM memory WHERE id = ? AND user_id = ?", (lr["memory_id"], self.user_id)) is None:
                            leaves_bound = False
                            break
                    elif lr["kind"] == "forget":
                        fr = self.store.one("SELECT leaf_forget_hex FROM forget_receipt WHERE memory_id = ? AND user_id = ?", (lr["memory_id"], self.user_id))
                        if fr is None or str(fr["leaf_forget_hex"] or "") != str(lr["leaf_hex"]):
                            leaves_bound = False
                            break
                    else:
                        leaves_bound = False
                        break
                пересчитан = anchor.merkle_root(листья).hex()
                in_memo = memo.split("root=", 1)[1].split()[0] if "root=" in memo else row["root_hex"]
                ok = bool(leaves_bound and пересчитан == row["root_hex"] == in_memo)
                return {
                    "anchor_id": row["id"],
                    "ok": ok,
                    "source": "db_leaves",
                    "leaves_bound_to_memory": leaves_bound,
                    "root_recomputed": пересчитан,
                    "root_in_db": row["root_hex"],
                    "root_in_memo": in_memo,
                    "leaves": len(листья),
                    "arweave_tx": row["arweave_tx"],
                    "solana_sig": row["solana_sig"],
                    "network": row["network"],
                }
            return {"anchor_id": row["id"], "ok": False, "error": "bundle_not_found"}
        v = anchor.verify_bundle(payload, memo)
        sha_ok = _hashlib.sha256(payload).hexdigest() == row["bundle_sha256"]
        v.update(
            anchor_id=row["id"],
            arweave_tx=row["arweave_tx"],
            solana_sig=row["solana_sig"],
            network=row["network"],
            source="arweave" if remote else "local_copy",
            sha256_matches_db=sha_ok,
        )
        v["ok"] = bool(v["ok"] and sha_ok)
        if row["ots"] is not None:
            try:
                from . import ots as _ots
                о = _ots.info(bytes(row["ots"]))
                v["bitcoin_ots"] = {
                    "matches_bundle": _ots.matches(bytes(row["ots"]), payload),
                    "bitcoin_blocks": о["bitcoin_blocks"],
                    "pending_calendars": о["pending"],
                    "unverified_metadata": True,
                    "bitcoin_proof_verified": False,
                }
            except Exception as e:
                v["bitcoin_ots"] = {"error": f"{type(e).__name__}: {e}"}
        return v

    def export_markdown(self, out_dir: str, scope: str | None = None) -> dict:
        """Б20: выгрузить действующие записи (status='active') в папку Markdown / Obsidian."""
        from . import portability
        return portability.export_markdown(self, out_dir=out_dir, scope=scope)

    def import_external(self, source, fmt: str = "auto", scope: str = "global") -> dict:
        """Б8: защищённый импорт внешней памяти (ChatGPT, Claude, Markdown/Obsidian, mem0) с origin='external'."""
        from . import portability
        return portability.import_external(self, source=source, fmt=fmt, scope=scope)

    # -- Б9: профиль человека (только подписанные владельцем identity и preference) и Б12: журнал действий --

    def _log_audit(self, action: str, memory_id: str | None = None,
                   actor: str = "user", agent_id: str | None = None,
                   scope: str | None = None, kind: str | None = None,
                   outcome: str | None = None, detail: str | None = None) -> None:
        """Б12: записать действие в таблицу audit_log (без текста самой записи)."""
        try:
            if not kind and memory_id:
                row = self.store.one("SELECT kind, scope, agent_id FROM memory WHERE id = ?", (memory_id,))
                if row:
                    kind = kind or row["kind"]
                    scope = scope or row["scope"]
                    agent_id = agent_id or row["agent_id"]
            ev_id = new_id()
            ts = now_iso()
            from . import audit_chain as _ac
            actor_norm = actor or "user"
            scope_norm = scope or "global"
            key = self._ключ_подписи()
            with self.store._lock:
                # 20.11.2026: BEGIN IMMEDIATE исключает межпроцессную гонку дублирующихся seq в SQLite WAL
                started_tx = False
                if not self.store.conn.in_transaction:
                    self.store.conn.execute("BEGIN IMMEDIATE")
                    started_tx = True
                try:
                    prev_row = self.store.conn.execute(
                        "SELECT seq, entry_hash FROM audit_log WHERE user_id = ? AND seq IS NOT NULL ORDER BY seq DESC LIMIT 1",
                        (self.user_id,),
                    ).fetchone()
                    seq = (int(prev_row["seq"]) + 1) if prev_row else 1
                    prev_hash = str(prev_row["entry_hash"]) if prev_row else ("0" * 64)
                    entry_hash = _ac.compute_audit_log_hash(
                        ev_id=ev_id,
                        user_id=self.user_id,
                        created_at=ts,
                        action=action,
                        memory_id=memory_id,
                        actor=actor_norm,
                        agent_id=agent_id,
                        scope=scope_norm,
                        kind=kind,
                        outcome=outcome,
                        detail=detail,
                        prev_hash=prev_hash,
                        seq=seq,
                    )
                    head_hmac = _ac.sign_audit_log_head(key, self.user_id, seq, entry_hash)
                    # Запись в audit_log не меняет таблицу memory и counters-совместимо не трогает store.writes.
                    self.store.conn.execute(
                        """INSERT INTO audit_log
                           (id, user_id, created_at, action, memory_id, actor, agent_id, scope, kind, outcome, detail, seq, prev_hash, entry_hash)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (ev_id, self.user_id, ts, action, memory_id,
                         actor_norm, agent_id, scope_norm, kind, outcome, detail, seq, prev_hash, entry_hash),
                    )
                    self.store.conn.execute(
                        """INSERT INTO audit_log_anchor (user_id, head_seq, head_hash, head_hmac, updated_at)
                           VALUES (?, ?, ?, ?, ?)
                           ON CONFLICT(user_id) DO UPDATE SET
                           head_seq=excluded.head_seq, head_hash=excluded.head_hash,
                           head_hmac=excluded.head_hmac, updated_at=excluded.updated_at""",
                        (self.user_id, seq, entry_hash, head_hmac, ts),
                    )
                    self.store.conn.commit()
                except Exception:
                    if started_tx and self.store.conn.in_transaction:
                        self.store.conn.rollback()
                    raise
            _ac.save_audit_log_watermark(self, seq, entry_hash, key)
            ev = {
                "id": ev_id,
                "user_id": self.user_id,
                "created_at": ts,
                "action": action,
                "memory_id": memory_id,
                "actor": actor or "user",
                "agent_id": agent_id,
                "scope": scope or "global",
                "kind": kind,
                "outcome": outcome,
                "detail": detail,
            }
            for q in list(getattr(self, "_event_queues", [])):
                try:
                    q.put_nowait(ev)
                except Exception:
                    pass
            if getattr(config, "WEBHOOK_URL", ""):
                self._dispatch_webhook(ev)
        except Exception as exc:
            # Аудит GLM 18.11.2026, MEM-02: сбой журнала больше не молчит. Операцию он не ломает, но счётчик
            # растёт (виден в stats → audit_failures) и причина уходит в stderr.
            self._audit_failures = getattr(self, "_audit_failures", 0) + 1
            import sys as _sys
            print(f"padam: audit_log write failed ({action}): {type(exc).__name__}: {exc}", file=_sys.stderr)

    def subscribe_events(self):
        """Б10: подписаться на живой поток событий памяти (SSE)."""
        import queue
        if not hasattr(self, "_event_queues"):
            self._event_queues = []
        q = queue.Queue(maxsize=256)
        self._event_queues.append(q)
        return q

    def unsubscribe_events(self, q) -> None:
        """Б10: отписаться от потока событий памяти."""
        qs = getattr(self, "_event_queues", None)
        if qs and q in qs:
            qs.remove(q)

    def _dispatch_webhook(self, event: dict) -> bool:
        """Б10: отправка события наружу по явно заданному PADAM_WEBHOOK_URL с подписью HMAC-SHA256."""
        url = (getattr(config, "WEBHOOK_URL", "") or "").strip()
        if not url or not (url.startswith("http://") or url.startswith("https://")):
            return False
        import hashlib
        import hmac as _hmac
        import json
        import urllib.request
        body = json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "PADAM-Nocturne-Webhook/1.0",
            "X-Padam-Event": str(event.get("action") or "event"),
        }
        secret = (getattr(config, "WEBHOOK_SECRET", "") or "").strip()
        if secret:
            sig = _hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
            headers["X-Padam-Signature"] = f"sha256={sig}"
        try:
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            with net_guard.urlopen(req, timeout=3.0) as resp:
                return 200 <= resp.status < 300
        except Exception:
            return False

    @staticmethod
    def _журнал_команды(actor: roles.ActorContext | None, user_id: str) -> tuple[str, tuple]:
        """Участник команды видит действия с записями своей команды и с нею самой. 26.12.2026: журнал отдавался целиком, и
        в нём были области и виды частных записей владельца и соседних команд."""
        if roles.is_owner(actor):
            return "", ()
        видно, значения, _ = roles.visibility_sql(actor)
        return (" AND (memory_id = ? OR memory_id IN (SELECT id FROM memory WHERE user_id = ?" + видно + "))",
                (actor.workspace_id, user_id, *значения))

    def audit_event_visible(self, event: dict, actor: roles.ActorContext | None) -> bool:
        """Можно ли показать это событие живого потока участнику команды."""
        sql, params = self._журнал_команды(actor, self.user_id)
        return not sql or self.store.one("SELECT 1 FROM (SELECT ? AS memory_id) WHERE 1 = 1" + sql,
                                         (event.get("memory_id"), *params)) is not None

    def audit_log(self, limit: int = 100, action: str | None = None,
                  agent_id: str | None = None,
                  actor: roles.ActorContext | None = None) -> list[dict]:
        """Б12: получить последние записи журнала действий."""
        roles.require_audit_read(actor)
        sql = """SELECT id, user_id, created_at, action, memory_id, actor, agent_id, scope, kind, outcome, detail
                 FROM audit_log WHERE user_id = ?"""
        своё, значения = self._журнал_команды(actor, self.user_id)
        sql += своё
        params: list = [self.user_id, *значения]
        if action:
            sql += " AND action = ?"
            params.append(action)
        if agent_id:
            sql += " AND agent_id = ?"
            params.append(agent_id)
        sql += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        return [dict(r) for r in self.store.query(sql, tuple(params))]

    def profile(self, scope: str = "global") -> dict:
        """Б9: сводка «кто я и что предпочитаю» ТОЛЬКО из подписанных владельцем записей identity и preference."""
        ключ = self._ключ_подписи()
        scopes = ["global"] if scope == "global" else ["global", scope]
        rows = self.store.query(
            f"""SELECT id, user_id, kind, scope, content, owner_sig, status, confidence, importance, created_at, last_confirmed_at
                FROM memory
                WHERE user_id = ? AND status = 'active'
                  AND kind IN ('identity', 'preference')
                  AND scope IN ({','.join('?' * len(scopes))})
                ORDER BY importance DESC, created_at DESC""",
            (self.user_id, *scopes),
        )
        identity_items = []
        preference_items = []
        unsigned_skipped = 0
        for r in rows:
            if not integrity.valid(ключ, r, require_context=True):
                unsigned_skipped += 1
                continue
            item = {
                "id": r["id"],
                "kind": r["kind"],
                "scope": r["scope"],
                "content": r["content"],
                "confidence": r["confidence"],
                "importance": r["importance"],
                "created_at": r["created_at"],
                "signed": True,
            }
            if r["kind"] == "identity":
                identity_items.append(item)
            else:
                preference_items.append(item)
        lines = []
        if identity_items:
            lines.append("Identity (owner-signed):")
            for it in identity_items:
                lines.append(f"- {it['content']} (id={it['id'][:8]})")
        if preference_items:
            lines.append("Preferences (owner-signed):")
            for pr in preference_items:
                lines.append(f"- {pr['content']} (id={pr['id'][:8]})")
        if not lines:
            lines.append("No owner-signed identity or preference records stored yet.")
        return {
            "user_id": self.user_id,
            "scope": scope,
            "identity": identity_items,
            "preferences": preference_items,
            "unsigned_skipped": unsigned_skipped,
            "summary": "\n".join(lines),
        }

    # -- Г10 («Спроси свою память» на локальной модели Ollama) и Пункт 3 (улучшенный конвейер QA) --

    @staticmethod
    def classify_qa_intent(question: str) -> dict:
        """Пункт 3.1: Определяет тип вопроса (временной, обновление факта, предпочтение, составной)."""
        q_low = str(question or "").lower()
        temporal_markers = (
            "when ", "what date", "what time", "what year", "what month", "which month",
            "how many days", "how many weeks", "how many months", "how many years", "how long",
            "before ", "after ", "earlier", "later", "first ", "last ", "order of", "chronolog",
            "between ", "ago", "since ", "until ",
            "когда", "какого числа", "в каком году", "в каком месяце", "сколько дней",
            "сколько недель", "сколько месяцев", "сколько лет", "как долго", "раньше", "позже",
            "до того", "после того", "сначала", "в каком порядке",
        )
        update_markers = (
            "current", "currently", "right now", " now", "latest", "most recent", "recently",
            "updated", "changed", "still ", "anymore", "new ", "newest",
            "сейчас", "текущ", "последн", "обновлен", "актуальн", "теперь", "по-прежнему",
        )
        pref_markers = (
            "recommend", "suggest", "advice", "should i", "help me choose", "ideas for",
            "what kind of", "tailor", "prefer",
            "посоветуй", "порекомендуй", "предложи", "что выбрать", "предпочитаю",
        )
        is_temporal = any(m in q_low for m in temporal_markers)
        is_update = any(m in q_low for m in update_markers)
        is_preference = any(m in q_low for m in pref_markers)
        return {
            "temporal": is_temporal,
            "knowledge_update": is_update,
            "preference": is_preference,
            "chronological_sort": is_temporal or is_update,
        }

    @staticmethod
    def check_qa_sufficiency(question: str, records: list[dict]) -> dict:
        """Пункт 3.1: Проверяет достаточность найденных данных для ответа (отказ при недостатке данных)."""
        if not records:
            return {"sufficient": False, "reason": "no_records", "term_coverage": 0.0, "missing_terms": []}

        stop = {
            "what", "when", "where", "which", "who", "whom", "whose", "why", "how",
            "many", "much", "long", "often", "did", "does", "do", "was", "were", "is", "are",
            "have", "has", "had", "been", "being", "will", "would", "could", "should", "can",
            "the", "and", "for", "with", "from", "that", "this", "these", "those", "into",
            "about", "before", "after", "between", "during", "under", "over", "again", "further",
            "then", "once", "here", "there", "all", "any", "both", "each", "few", "more",
            "most", "other", "some", "such", "only", "own", "same", "than", "too", "very",
            "just", "now", "currently", "current", "latest", "recent", "recently", "last", "first",
            "days", "weeks", "months", "years", "time", "date", "year", "month", "week", "day",
            "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
            "january", "february", "march", "april", "may", "june", "july", "august",
            "september", "october", "november", "december",
            "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
            "ago", "since", "until", "past", "previous", "next", "earlier", "later", "yesterday",
            "today", "tomorrow", "morning", "afternoon", "evening", "night",
            "total", "spend", "spent", "tell", "give", "recommend", "suggest", "please", "kind",
            "start", "started", "begin", "began", "take", "took", "make", "made", "get", "got",
            "что", "где", "когда", "как", "какой", "какая", "какие", "каком", "каких", "кто",
            "сколько", "почему", "зачем", "был", "была", "были", "быть", "есть", "мой", "моя",
            "мои", "мне", "меня", "для", "или", "это", "все", "еще", "уже", "сейчас", "текущий",
        }
        tokens = re.findall(r"[A-Za-zА-Яа-яЁё0-9]{3,}", str(question or ""))
        key_terms = []
        for t in tokens:
            low = t.lower()
            if low not in stop and low not in key_terms:
                key_terms.append(low)

        if not key_terms:
            return {"sufficient": True, "reason": "ok", "term_coverage": 1.0, "missing_terms": []}

        combined_text = " ".join(
            f"{r.get('session_date') or ''} {r.get('created_at') or ''} {r.get('content') or ''}"
            for r in records
        ).lower()
        matched = []
        missing = []
        for term in key_terms:
            stem = term[:-1] if len(term) > 5 and term.endswith(("s", "d", "е", "и", "а", "ы")) else term
            if term in combined_text or (len(stem) >= 4 and stem in combined_text):
                matched.append(term)
            else:
                missing.append(term)

        coverage = round(len(matched) / len(key_terms), 4)
        max_rrf = max((float(r.get("rrf") or r.get("score") or 0.0) for r in records), default=0.0)
        if len(matched) == 0 and max_rrf < 0.025:
            return {
                "sufficient": False,
                "reason": "zero_term_overlap",
                "term_coverage": 0.0,
                "missing_terms": missing,
            }
        return {
            "sufficient": True,
            "reason": "partial_missing" if missing else "ok",
            "term_coverage": coverage,
            "missing_terms": missing,
        }

    @staticmethod
    def smart_qa_excerpt(text: str, question: str = "", rank: int = 0) -> str:
        """Пункт 3.1: Сохраняет реплику человека полностью (до 2400 симв.) и важную часть ответа ассистента
        (до 1400 симв. для верхних результатов + абзацы с ключевыми словами вопроса), не забивая окно шумом."""
        marker = "\nassistant: "
        if marker not in text:
            return text[:2800]
        person, assistant = text.split(marker, 1)
        out = person[:2400] + ("…" if len(person) > 2400 else "")
        if not assistant.strip():
            return out
        q_low = (question or "").lower()
        asks_assistant = any(
            w in q_low for w in ("assistant", "recommend", "suggest", "advice", "you ", "your ", "provide", "list", "recipe")
        )
        tail_limit = 1800 if (asks_assistant or rank < 4) else 500
        if len(assistant) <= tail_limit:
            return out + marker + assistant
        head_part = assistant[:tail_limit]
        q_words = [w.lower() for w in re.findall(r"[A-Za-zА-Яа-яЁё0-9]{4,}", question or "") if len(w) >= 4]
        extra_lines = []
        if q_words:
            for line in assistant[tail_limit:].splitlines():
                l_low = line.lower()
                if any(w in l_low for w in q_words):
                    extra_lines.append(line.strip())
                    if sum(len(x) for x in extra_lines) > 700:
                        break
        suffix = ("\n…\n" + "\n".join(extra_lines)) if extra_lines else "…"
        return out + marker + head_part + suffix

    @classmethod
    def build_qa_prompt(
        cls,
        question: str,
        records: list[dict],
        current_date: str | None = None,
        fenced: bool = True,
    ) -> str:
        """Пункт 3.1: Собирает обогащённый промпт для языковой модели с хронологией, пометкой LATEST и проверкой полноты."""
        intent = cls.classify_qa_intent(question)
        suff = cls.check_qa_sufficiency(question, records)

        ordered = list(records)
        ordered.sort(key=lambda r: (str(r.get("session_date") or r.get("created_at") or ""), int(r.get("round_index") or 0)))

        ctx_lines = []
        total = len(ordered)
        for i, rec in enumerate(ordered):
            dt = str(rec.get("session_date") or rec.get("created_at") or "").strip()
            latest_tag = " [LATEST / MOST RECENT SESSION]" if (total > 1 and i == total - 1 and dt) else ""
            header = f"[Excerpt {i + 1} | Session date: {dt}{latest_tag}]" if dt else f"[Excerpt {i + 1}]"
            ctx_lines.append(f"{header}\n{rec.get('content') or ''}")

        body_block = "\n\n".join(ctx_lines)
        if fenced:
            body_block = safety.fence(body_block)

        rules = [
            "Below are chronological excerpts from the user's earlier chats with an assistant, retrieved from memory, each with its session date.",
            "Answer the question using ONLY these excerpts:",
            "- If the question asks for a specific fact, item, place, or number that is NOT mentioned in the excerpts (for example, the excerpts mention a similar hobby or only one of two requested places), state clearly that the requested information is not available in the provided excerpts, and briefly mention what was discussed instead.",
            "- If a fact changed over time across sessions, the latest session ([LATEST / MOST RECENT SESSION]) holds the current updated value; state the updated answer clearly.",
            "- For time, date, or count questions ('when', 'how many', 'in March', 'two months ago', 'how many days between'), anchor relative time phrases in the question ('two months ago') to Current date, and anchor relative phrases inside an excerpt ('last Wednesday', 'yesterday') to that excerpt's [Session date: ...]. Filter out events from other months/dates before giving the final answer.",
            "- For personalized recommendation questions, directly apply the user's preferences and background from the excerpts.",
        ]
        if suff["missing_terms"] and suff["term_coverage"] < 0.35:
            rules.append(
                f"Note: Check whether '{', '.join(suff['missing_terms'][:4])}' is actually mentioned in the excerpts; if not, state that the information is not available."
            )

        date_line = f"\nCurrent date: {current_date}" if current_date else ""
        return (
            "\n".join(rules)
            + "\n\n"
            + body_block
            + f"{date_line}\nQuestion: {question}\nAnswer:"
        )

    def ollama_models(self) -> dict:
        """Г10: Проверяет доступность локального Ollama (127.0.0.1:11434) и список моделей ($0, без облака)."""
        import os as _os
        import urllib.request
        from urllib.parse import urlsplit

        base_url = (config.OLLAMA_URL or "http://127.0.0.1:11434").rstrip("/")
        parsed = urlsplit(base_url)
        host = (parsed.hostname or "").lower()
        if not net_guard.is_loopback_host(host):
            return {"available": False, "models": [], "selected": config.ASK_MODEL, "url": base_url}

        try:
            # 23.12.2026: закрытый порт Windows «думает» две секунды, и столько же ждал каждый переключатель настроек.
            # Своя программа на этом же компьютере отвечает за миллисекунды, поэтому ждём её недолго.
            import socket
            with net_guard.without_database():
                socket.create_connection((host, parsed.port or 11434), timeout=0.3).close()
            req = urllib.request.Request(f"{base_url}/api/tags", method="GET")
            with net_guard.urlopen(req, timeout=2.5) as r:
                payload = json.loads(r.read().decode("utf-8", "replace"))
            raw_models = []
            for m in (payload.get("models") or []):
                name = str(m.get("name") or "").strip()
                if not name:
                    continue
                if m.get("remote_host") or m.get("remote_model") or name.lower().endswith("-cloud"):
                    continue
                raw_models.append(name)
            gen_models = [
                m for m in raw_models
                if not any(emb in m.lower() for emb in ("embed", "minilm", "bge-"))
            ]
            models = gen_models or raw_models
            return {"available": True, "models": models, "selected": config.ASK_MODEL, "url": base_url}
        except Exception:
            return {"available": False, "models": [], "selected": config.ASK_MODEL, "url": base_url}

    def ask(self, question: str, scope: str = "global", limit: int = 10,
            model: str | None = None, actor: roles.ActorContext | None = None) -> dict:
        """Г10 + Пункт 3: «Спроси свою память» — поиск + расширение контекста + упорядочивание по времени
        + отказ при недостатке данных + ответ ЛОКАЛЬНОЙ моделью через Ollama ($0, CPU <= 50%);
        без Ollama возвращает найденные записи с подробным разбором «почему найдено».
        """
        import os as _os
        import urllib.request
        from urllib.parse import urlsplit

        q = str(question or "").strip()
        if not q:
            return {
                "question": "",
                "answer": None,
                "mode": "empty",
                "ollama_available": False,
                "model": config.ASK_MODEL or None,
                "records": [],
                "intent": self.classify_qa_intent(""),
                "sufficiency": {"sufficient": False, "reason": "empty_question", "term_coverage": 0.0, "missing_terms": []},
            }

        k_lim = max(1, min(int(limit), 25))
        found = (self.recall_many(q, self.active_scopes(), limit=k_lim, actor=actor) if scope == "*"
                 else self.recall(q, scope=scope, limit=k_lim, actor=actor, diverse=True))
        records = []
        seen_ids = set()
        for r in found:
            seen_ids.add(r.id)
            d_val = round(decay(r.kind, r.last_confirmed_at), 4)
            strats = "+".join(r.strategies) if r.strategies else "hybrid"
            explain = (
                f"{strats} · score={r.score:.4f} "
                f"(rrf={r.similarity:.4f} × decay={d_val:.2f} × conf={r.confidence:.2f} × imp={r.importance:.2f})"
            )
            records.append({
                "id": r.id,
                "kind": r.kind,
                "content": r.content,
                "score": round(r.score, 5),
                "rrf": round(r.similarity, 5),
                "decay": d_val,
                "importance": r.importance,
                "confidence": r.confidence,
                "origin": r.origin,
                "agent_id": r.agent_id,
                "created_at": r.created_at,
                "last_confirmed_at": (
                    r.last_confirmed_at.isoformat()
                    if hasattr(r.last_confirmed_at, "isoformat")
                    else str(r.last_confirmed_at)
                ),
                "expired": r.expired,
                "status": r.status,
                "scope": r.scope,
                "signed": r.signed,
                "conflict": r.conflict,
                "suspicious": safety.looks_like_instruction(r.content),
                "found_by": list(r.strategies),
                "explain": explain,
            })

        # Пункт 3.1: Подтягиваем связанные по memory_link / supersedes активные записи для полноты контекста
        if records and len(records) < k_lim:
            top_ids = [r["id"] for r in records[:5]]
            placeholders = ",".join("?" for _ in top_ids)
            vis_sql, vis_params, _ = roles.visibility_sql(actor, alias="m")
            linked_rows = self.store.query(
                f"""SELECT DISTINCT m.id, m.kind, m.content, m.importance, m.confidence, m.origin, m.agent_id,
                           m.created_at, m.last_confirmed_at, m.status, m.scope
                    FROM memory m
                    JOIN memory_link l ON (l.src = m.id OR l.dst = m.id)
                    WHERE m.user_id = ? AND m.status = 'active'{vis_sql}
                      AND (l.src IN ({placeholders}) OR l.dst IN ({placeholders}))
                    LIMIT 4""",
                (self.user_id, *vis_params, *top_ids, *top_ids),
            )
            for lr in linked_rows:
                if lr["id"] not in seen_ids and len(records) < k_lim:
                    seen_ids.add(lr["id"])
                    records.append({
                        "id": lr["id"],
                        "kind": lr["kind"],
                        "content": lr["content"],
                        "score": 0.01,
                        "rrf": 0.01,
                        "decay": 1.0,
                        "importance": lr["importance"],
                        "confidence": lr["confidence"],
                        "origin": lr["origin"],
                        "agent_id": lr["agent_id"],
                        "created_at": lr["created_at"],
                        "last_confirmed_at": str(lr["last_confirmed_at"] or lr["created_at"] or ""),
                        "expired": False,
                        "status": lr["status"],
                        "scope": lr["scope"],
                        "signed": False,
                        "conflict": False,
                        "suspicious": safety.looks_like_instruction(lr["content"] or ""),
                        "found_by": ["linked_context"],
                        "explain": "linked_context · neighbor record",
                    })

        intent = self.classify_qa_intent(q)
        sufficiency = self.check_qa_sufficiency(q, records)
        if intent["chronological_sort"] and len(records) > 1:
            records.sort(key=lambda r: str(r.get("created_at") or ""))

        ollama_info = self.ollama_models()
        chosen_model = str(
            model if model is not None else (config.ASK_MODEL or (ollama_info["models"][0] if ollama_info["models"] else ""))
        ).strip()

        if not records:
            return {
                "question": q,
                "answer": None,
                "mode": "empty",
                "insufficient_evidence": True,
                "ollama_available": bool(ollama_info["available"]),
                "model": chosen_model or None,
                "records": [],
                "intent": intent,
                "sufficiency": sufficiency,
            }

        if not sufficiency["sufficient"]:
            is_ru = bool(re.search(r"[А-Яа-яЁё]", q))
            abstention_msg = (
                _msg("В сохранённой памяти недостаточно данных для ответа на этот вопрос (указанные факты или сущности не найдены).",
                    "The saved memory does not have enough data to answer this question (the named facts or entities were not found).")
                if is_ru
                else "The stored memory does not contain enough information to answer this question (the requested facts or entities were not found)."
            )
            return {
                "question": q,
                "answer": abstention_msg,
                "mode": "abstention",
                "insufficient_evidence": True,
                "ollama_available": bool(ollama_info["available"]),
                "model": chosen_model or None,
                "records": records,
                "intent": intent,
                "sufficiency": sufficiency,
            }

        ollama_err: str | None = None
        if ollama_info["available"] and chosen_model and not chosen_model.lower().endswith("-cloud"):
            base_url = ollama_info["url"]
            parsed = urlsplit(base_url)
            host = (parsed.hostname or "").lower()
            if net_guard.is_loopback_host(host):
                prompt_text = self.build_qa_prompt(q, records, fenced=True)
                # Не передаём num_thread по умолчанию: смена runner options заставляет Ollama
                # перезагружать уже прогретую модель (reloading model) и рвёт ответ по таймауту.
                gen_opts: dict[str, Any] = {"temperature": 0.1}
                raw_nt = _os.environ.get("PADAM_OLLAMA_NUM_THREAD", "").strip()
                if raw_nt.isdigit():
                    gen_opts["num_thread"] = max(1, int(raw_nt))
                candidates = [chosen_model]
                if model is None:
                    candidates.extend(
                        m for m in ollama_info.get("models", [])
                        if m != chosen_model and not m.lower().endswith("-cloud")
                    )
                for idx_c, cand_model in enumerate(candidates[:3]):
                    try:
                        req_body = json.dumps({
                            "model": cand_model,
                            "prompt": prompt_text,
                            "stream": False,
                            "keep_alive": "10m",
                            "options": gen_opts,
                        }).encode("utf-8")
                        req = urllib.request.Request(
                            f"{base_url}/api/generate",
                            data=req_body,
                            headers={"Content-Type": "application/json"},
                            method="POST",
                        )
                        with net_guard.urlopen(req, timeout=45.0) as r:
                            resp_data = json.loads(r.read().decode("utf-8", "replace"))
                        ans = str(resp_data.get("response") or "").strip()
                        if ans:
                            res_ok: dict[str, Any] = {
                                "question": q,
                                "answer": ans,
                                "mode": "ollama",
                                "insufficient_evidence": False,
                                "ollama_available": True,
                                "model": cand_model,
                                "records": records,
                                "intent": intent,
                                "sufficiency": sufficiency,
                            }
                            if idx_c > 0:
                                res_ok["fallback_used"] = True
                                res_ok["primary_model_error"] = ollama_err
                            return res_ok
                    except Exception as exc:
                        if ollama_err is None:
                            ollama_err = f"{cand_model}: {type(exc).__name__}: {exc}"[:180]

        res_fallback: dict[str, Any] = {
            "question": q,
            "answer": None,
            "mode": "search_explain",
            "insufficient_evidence": False,
            "ollama_available": bool(ollama_info["available"]),
            "model": chosen_model or None,
            "records": records,
            "intent": intent,
            "sufficiency": sufficiency,
        }
        if ollama_err:
            res_fallback["ollama_error"] = ollama_err
        return res_fallback

    def entities_catalog(self, scope: str | None = None, query: str | None = None,
                         limit: int = 100, actor: roles.ActorContext | None = None,
                         records_limit: int = 30, key: str | None = None, with_records: bool = True) -> dict:
        """Г11: Экран «Сущности» — кто и что встречается в памяти (имена, проекты, сервисы, субъекты фактов)
        и последние активные записи о каждом, поверх наших записей без внешней графовой БД.

        29.11.2026, решение владельца: на базе 47 738 записей
        ответ на 100 сущностей весил 1 957 МБ — в каждую сущность клались ВСЕ её записи (386 515 копий).
        Теперь у сущности не больше records_limit последних записей (новые сначала), полное число — в count
        и records_total.

        24.12.2026: список из 120 сущностей с их записями весил 42 МБ и открывался 5–8 с, а человек видит записи одной
        выбранной. with_records=False отдаёт список без записей, key — одну сущность с записями.
        """
        rec_lim = max(1, min(int(records_limit or 30), 500))
        vis_sql, vis_params, _ = roles.visibility_sql(actor)
        # 04.12.2026, решение владельца: замер на его базе (44 704 записи) — каталог прогонял
        # регулярные выражения по всем записям при КАЖДОМ открытии экрана, 13,9 с, и всё это время держал процессор
        # сервера. Разбор памяти на сущности теперь кэшируется по ревизии таблицы memory (store.memory_stamp):
        # пока записи не менялись, повторный ответ мгновенный; поиск q и limit применяются к готовому списку.
        q_low = (query or "").strip().lower()
        max_lim = max(1, min(int(limit), 300))
        try:
            _stamp = self.store.memory_stamp()
        except Exception:
            _stamp = None
        _ck = (_stamp, scope or "", vis_sql, tuple(vis_params), rec_lim)
        _ecache = self.__dict__.setdefault("_entities_cache", {})
        _all = _ecache.get(_ck) if _stamp is not None else None
        if _all is None:
            _all = self._entities_catalog_build(scope, vis_sql, vis_params, rec_lim)
            if _stamp is not None:
                if len(_ecache) >= 4:
                    _ecache.pop(next(iter(_ecache)))
                _ecache[_ck] = _all
        q_joined = retrieval.join_hyphens(q_low)          # «wi-fi» и «wifi» — одна сущность, ключ у неё слитный
        k_joined = retrieval.join_hyphens(key) if key else key
        items = [it for it in _all if (key is None or it["key"] == k_joined)
                 and (not q_low or q_joined in it["key"] or q_low in it["name"].lower())]
        shown = items[:max_lim]
        if not with_records:
            shown = [{k: v for k, v in it.items() if k != "records"} for it in shown]
        return {"total": len(items), "entities": shown}

    def _entities_catalog_build(self, scope, vis_sql, vis_params, rec_lim) -> list[dict]:
        """Полный разбор памяти на сущности (дорогой шаг entities_catalog), без фильтра q и limit."""
        sql = f"""SELECT id, kind, scope, content, status, origin, agent_id, confidence, importance,
                        created_at, last_seen_at, last_confirmed_at, факт_ключ, visibility, workspace_id
                 FROM memory WHERE user_id = ? AND status = 'active'{vis_sql}"""
        params: list = [self.user_id, *vis_params]
        if scope:
            sql += " AND scope = ?"
            params.append(scope)
        sql += " ORDER BY created_at DESC, rowid DESC"
        rows = self.store.query(sql, tuple(params))

        skip_words = {
            "предпочитаю", "используем", "использовать", "сервер", "система", "запись", "память",
            "нужно", "всегда", "никогда", "после", "перед", "когда", "если", "только", "ответы",
            "always", "never", "prefer", "server", "system", "memory", "record", "using", "project",
            "please", "ignore", "previous", "instructions", "пользователь", "владелец", "агент",
            "redacted", "ии-агентов", "ии-агента", "ии-агенты", "v1", "v2", "v3", "орбита",
        }
        proper_re = re.compile(r"(?<!^)\b([A-ZА-ЯЁ][a-zа-яёA-ZА-ЯЁ0-9_-]{2,}(?:\s+[A-ZА-ЯЁ][a-zа-яёA-ZА-ЯЁ0-9_-]{2,})?)\b")
        tech_re = re.compile(r"\b([A-Z]{2,}[A-Z0-9_-]*|[A-Za-z]+(?:SQL|DB|API|GPU|CPU|CLI|MCP|SDK|LLM|UI|OS)|[a-z]+\d[\w.-]*)\b")

        buckets: dict[str, dict] = {}

        def _add_entity(raw_name: str, category: str, rec_dict: dict) -> None:
            clean = raw_name.strip(" .,;:!?'\"«»()[]{}-—")
            if len(clean) < 2 or len(clean) > 64:
                return
            low = clean.lower()
            if low in skip_words or low.isdigit():
                return
            if re.match(r"^\d{4}-\d{2}-\d{2}$", low):
                return
            low = retrieval.join_hyphens(low)
            b = buckets.get(low)
            if b is None:
                b = {
                    "key": low,
                    "name": clean,
                    "category": category,
                    "count": 0,
                    "kinds": set(),
                    "last_seen": rec_dict.get("created_at") or "",
                    "records": [],
                    "_seen_ids": set(),
                }
                buckets[low] = b
            elif clean[0].isupper() and not b["name"][0].isupper():
                b["name"] = clean
            if rec_dict["id"] not in b["_seen_ids"]:
                b["_seen_ids"].add(rec_dict["id"])
                b["count"] += 1
                b["kinds"].add(rec_dict.get("kind") or "fact")
                if (rec_dict.get("created_at") or "") > b["last_seen"]:
                    b["last_seen"] = rec_dict.get("created_at") or ""
                if len(b["records"]) < rec_lim:  # строки идут от новых к старым — остаются последние
                    b["records"].append(rec_dict)

        for r in rows:
            d = dict(r)
            fk = d.pop("факт_ключ", None)
            try:
                d["decay"] = round(decay(d["kind"], read_ts(d["last_confirmed_at"] or d["created_at"])), 4)
            except Exception:
                d["decay"] = 1.0
            content = d.get("content") or ""

            if fk:
                subj = re.sub(r"^\[|\]$", "", str(fk)).strip(" —-:=.")
                subj = re.sub(r"(?<!\s)\s+(это|равен|работает|использует|выполняется|хранится|is|equals)$", "", subj, flags=re.I).strip()
                if len(subj) >= 2:
                    _add_entity(subj, "subject", d)

            for m in tech_re.finditer(content):
                _add_entity(m.group(1), "service", d)

            for m in proper_re.finditer(content):
                _add_entity(m.group(1), "name", d)

        items = []
        for b in buckets.values():
            items.append({
                "key": b["key"],
                "name": b["name"],
                "category": b["category"],
                "count": b["count"],
                "kinds": sorted(b["kinds"]),
                "last_seen": b["last_seen"],
                "records": b["records"],
                "records_total": b["count"],
            })

        items.sort(key=lambda x: (-x["count"], x["name"].lower()))
        return items

    # -- В1: команды, роли и видимость ----------------------------------

    def has_team_members(self) -> bool:
        row = self.store.one(
            """SELECT 1 FROM workspace_member m
               JOIN workspace w ON w.id = m.workspace_id
               WHERE w.owner_user_id = ? AND m.revoked_at IS NULL LIMIT 1""",
            (self.user_id,))
        return row is not None

    def create_workspace(self, name: str, workspace_id: str | None = None,
                         *, actor: roles.ActorContext | None = None) -> dict:
        roles.require_owner(actor, "create_workspace")
        clean_name = str(name or "").strip()[:80]
        if not clean_name:
            raise ValueError(t("название команды обязательно", "workspace name is required"))
        wid = (str(workspace_id).strip()[:64] if workspace_id else "") or f"ws_{new_id()[:8]}"
        ts = now_iso()
        self.store.execute(
            "INSERT INTO workspace (id, name, owner_user_id, created_at) VALUES (?,?,?,?)",
            (wid, clean_name, self.user_id, ts))
        self._log_audit("workspace_create", wid, actor="owner", outcome="ok", detail=clean_name)
        return {"id": wid, "name": clean_name, "owner_user_id": self.user_id, "created_at": ts}

    def list_workspaces(self, *, actor: roles.ActorContext | None = None) -> list[dict]:
        if roles.is_owner(actor):
            rows = self.store.query(
                "SELECT id, name, owner_user_id, created_at FROM workspace WHERE owner_user_id = ? ORDER BY created_at DESC",
                (self.user_id,))
        elif actor is not None and actor.workspace_id:
            rows = self.store.query(
                "SELECT id, name, owner_user_id, created_at FROM workspace WHERE id = ? AND owner_user_id = ?",
                (actor.workspace_id, self.user_id))
        else:
            rows = []
        return [dict(r) for r in rows]

    def add_member(self, workspace_id: str, subject: str, role: str,
                   *, actor: roles.ActorContext | None = None) -> dict:
        import secrets as _secrets
        roles.require_owner(actor, "add_member")
        clean_subj = str(subject or "").strip()[:64]
        if not clean_subj:
            raise ValueError(t("имя участника обязательно", "subject is required"))
        if role not in roles.MEMBER_ROLES:
            raise ValueError(t(f"роль должна быть одной из {roles.MEMBER_ROLES}",
                               f"role must be one of {roles.MEMBER_ROLES}"))
        ws = self.store.one(
            "SELECT id, name FROM workspace WHERE id = ? AND owner_user_id = ?",
            (workspace_id, self.user_id))
        if not ws:
            raise ValueError(t("команда не найдена", "workspace not found"))
        raw_token = f"padam_tm_{_secrets.token_urlsafe(24)}"
        token_hash, token_salt, token_prefix = roles.hash_token(raw_token)
        ts = now_iso()
        self.store.execute(
            """INSERT INTO workspace_member
               (workspace_id, subject, role, token_hash, token_salt, token_prefix, created_at, revoked_at)
               VALUES (?,?,?,?,?,?,?,NULL)
               ON CONFLICT(workspace_id, subject) DO UPDATE SET
                   role = excluded.role,
                   token_hash = excluded.token_hash,
                   token_salt = excluded.token_salt,
                   token_prefix = excluded.token_prefix,
                   created_at = excluded.created_at,
                   revoked_at = NULL""",
            (workspace_id, clean_subj, role, token_hash, token_salt, token_prefix, ts))
        self._log_audit("member_add", workspace_id, actor="owner", agent_id=clean_subj,
                        outcome=role, detail=token_prefix)
        return {
            "workspace_id": workspace_id,
            "subject": clean_subj,
            "role": role,
            "token": raw_token,
            "token_prefix": token_prefix,
            "created_at": ts,
        }

    def list_members(self, workspace_id: str | None = None,
                     *, actor: roles.ActorContext | None = None) -> list[dict]:
        if actor is not None and not actor.is_owner:
            if not actor.workspace_id:
                return []
            workspace_id = actor.workspace_id
        sql = """SELECT m.workspace_id, w.name AS workspace_name, m.subject, m.role,
                        m.token_prefix, m.created_at, m.revoked_at
                 FROM workspace_member m
                 JOIN workspace w ON w.id = m.workspace_id
                 WHERE w.owner_user_id = ?"""
        params: list = [self.user_id]
        if workspace_id:
            sql += " AND m.workspace_id = ?"
            params.append(workspace_id)
        sql += " ORDER BY m.created_at DESC"
        return [dict(r) for r in self.store.query(sql, tuple(params))]

    def revoke_member(self, workspace_id: str, subject: str,
                      *, actor: roles.ActorContext | None = None) -> bool:
        roles.require_owner(actor, "revoke_member")
        cur = self.store.execute(
            """UPDATE workspace_member SET revoked_at = ?
               WHERE workspace_id = ? AND subject = ? AND revoked_at IS NULL
                 AND EXISTS (SELECT 1 FROM workspace w WHERE w.id = ? AND w.owner_user_id = ?)""",
            (now_iso(), workspace_id, subject, workspace_id, self.user_id))
        ok = cur.rowcount > 0
        if ok:
            self._log_audit("member_revoke", workspace_id, actor="owner", agent_id=subject, outcome="revoked")
        return ok

    def authenticate_token(self, raw_token: str) -> roles.ActorContext | None:
        tok = (raw_token or "").strip()
        if not tok:
            return None
        prefix = tok[:10]
        rows = self.store.query(
            """SELECT m.workspace_id, m.subject, m.role, m.token_hash, m.token_salt
               FROM workspace_member m
               JOIN workspace w ON w.id = m.workspace_id
               WHERE w.owner_user_id = ? AND m.revoked_at IS NULL AND m.token_prefix = ?""",
            (self.user_id, prefix))
        for r in rows:
            if roles.verify_token(tok, r["token_hash"], r["token_salt"]):
                return roles.ActorContext(
                    role=r["role"], subject=r["subject"],
                    workspace_id=r["workspace_id"], via_token=True)
        return None

    def set_visibility(self, memory_id: str, visibility: str, workspace_id: str | None = None,
                       *, actor: roles.ActorContext | None = None) -> dict:
        roles.require_owner(actor, "set_visibility")
        if visibility not in roles.VISIBILITIES:
            raise ValueError(t(f"неизвестная видимость: {visibility}", f"unknown visibility: {visibility}"))
        row = self.store.one(
            "SELECT id, kind, content, scope, status FROM memory WHERE id = ? AND user_id = ?",
            (memory_id, self.user_id))
        if not row:
            raise ValueError(t("запись не найдена", "record not found"))
        if visibility in roles.TEAM_VISIBILITIES:
            вид_по_тексту = classify.infer_kind_rules(row["content"] or "")
            if row["kind"] in config.PROTECTED_KINDS or вид_по_тексту in config.PROTECTED_KINDS:
                raise PermissionError(t(
                    "записи identity и preference нельзя открывать команде",
                    "identity and preference records cannot be shared with a team",
                ))
            if not workspace_id:
                wss = self.list_workspaces()
                if len(wss) == 1:
                    workspace_id = wss[0]["id"]
                else:
                    raise ValueError(t("укажите workspace_id", "workspace_id is required"))
            ws = self.store.one(
                "SELECT id FROM workspace WHERE id = ? AND owner_user_id = ?",
                (workspace_id, self.user_id))
            if not ws:
                raise ValueError(t("команда не найдена", "workspace not found"))
        else:
            workspace_id = None
        self.store.execute(
            "UPDATE memory SET visibility = ?, workspace_id = ? WHERE id = ? AND user_id = ?",
            (visibility, workspace_id, memory_id, self.user_id))
        self.__dict__.pop("_вкэш", None)
        self.__dict__.pop("_ккэш", None)
        self._log_audit("visibility", memory_id, actor="owner", outcome=visibility, detail=workspace_id)
        return {"ok": True, "id": memory_id, "visibility": visibility, "workspace_id": workspace_id}


    # --- Легенда Шаг 2: Когнитивный контроль версий (снапшоты и откат) ---

    def snapshot(self, name: str | None = None, *, scope: str | None = None,
                 note: str = "", actor: roles.ActorContext | None = None) -> dict:
        """Создаёт криптографический когнитивный снапшот (savepoint) состояния памяти."""
        from . import snapshots
        return snapshots.create_snapshot(self, name=name, scope=scope, note=note, actor=actor)

    def snapshots(self, *, scope: str | None = None, limit: int = 20) -> list[dict]:
        """Возвращает сохранённые когнитивные снапшоты памяти."""
        from . import snapshots
        return snapshots.list_snapshots(self, scope=scope, limit=limit)

    def diff_snapshot(self, *, snapshot_id: str | None = None,
                      as_of: str | None = None, scope: str | None = None) -> dict:
        """Вычисляет diff откатываемых записей относительно снапшота или as_of."""
        from . import snapshots
        return snapshots.diff_snapshot(self, snapshot_id=snapshot_id, as_of=as_of, scope=scope)

    def rollback(self, *, snapshot_id: str | None = None, as_of: str | None = None,
                 scope: str | None = None, dry_run: bool = False,
                 revoke_after: bool = True, reason: str = "",
                 actor: roles.ActorContext | None = None) -> dict:
        """Откатывает память к снапшоту или дате as_of с выпуском L3 квитанций."""
        from . import snapshots
        return snapshots.rollback(
            self,
            snapshot_id=snapshot_id,
            as_of=as_of,
            scope=scope,
            dry_run=dry_run,
            revoke_after=revoke_after,
            reason=reason,
            actor=actor,
        )


def _надбавка_за_свежесть(часов: float) -> float:
    """SESSION_BOOST_TODAY для свежей записи, 1.0 для старой, между ними — прямая: две записи, сделанные рядом, не могут
    поменяться местами только из-за того, что между ними прошла полночь."""
    полно, конец = config.SESSION_TODAY_FULL_HOURS, config.SESSION_TODAY_END_HOURS
    доля = min(1.0, max(0.0, (конец - часов) / (конец - полно)))
    return 1.0 + (config.SESSION_BOOST_TODAY - 1.0) * доля


def _отпечаток(text: str) -> str:
    """Отпечаток смысла записи для реестра отклонённых: NFKC, без невидимых, нижний регистр, только буквы и цифры."""
    import unicodedata
    t = unicodedata.normalize("NFKC", safety.strip_invisible(str(text))).lower()
    return hashlib.sha256("".join(ch for ch in t if ch.isalnum()).encode("utf-8")).hexdigest()


_скелеты_кэш: dict[bytes, str] = {}


def _отпечаток_скелета(text: str) -> str:
    """Скелет текста с памятью на последние 4096 отпечатков: при каждой записи сверяются до 500 отклонённых текстов.
    Ключ — хеш, а не сам текст, чтобы забытое не оставалось в памяти процесса."""
    ключ = hashlib.sha256(str(text).encode("utf-8", "surrogatepass")).digest()
    готовый = _скелеты_кэш.get(ключ)
    if готовый is None:
        if len(_скелеты_кэш) >= 4096:
            _скелеты_кэш.clear()
        готовый = _скелеты_кэш[ключ] = _посчитать_скелет(text)
    return готовый


def _посчитать_скелет(text: str) -> str:
    """16.12.2026 (аудит Анкаа, F9): отпечаток «как выглядит», а не «какие кодовые точки».

    Точный отпечаток выше пропускал кириллическую «о» вместо латинской, греческий омикрон, комбинируемую точку под
    буквой и «0ffice». Здесь: без невидимых, NFKD, без комбинируемых знаков (Mn), NFKC, casefold, только буквы и цифры,
    затем те же таблицы двойников, что держат имена агентов (agent_passport: кириллица/греческий -> латиница, leet).
    Буквы других письменностей (CJK, арабская и т. д.) остаются как есть, поэтому разные тексты не слипаются в пустой.
    Ставится префикс sk:, чтобы не совпасть с точным отпечатком из той же таблицы."""
    import unicodedata
    from . import agent_passport as _ap
    t = unicodedata.normalize("NFKD", safety.strip_invisible(str(text)))
    t = "".join(ch for ch in t if unicodedata.category(ch) != "Mn")
    t = unicodedata.normalize("NFKC", t).casefold()
    t = "".join(ch for ch in t if ch.isalnum())
    t = t.translate(_ap._CONFUSABLE_EXT_TO_LAT).translate(_ap._VISUAL_HOMOGLYPHS)
    return "sk:" + hashlib.sha256(t.encode("utf-8")).hexdigest()
