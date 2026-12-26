# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Споры о значении: та же настройка с другим числом, та же должность у другого человека (15.12.2026).

До этого автоматический поиск противоречий видел только «делаем» / «не делаем». «The server runs on port 8080» и
«…on port 9090», «Alice leads Orion» и «Bob leads Orion» жили рядом как две верные записи. Здесь такая пара только
НАЗЫВАЕТСЯ (detected="value"): обе записи остаются действующими, какая верна — решает человек.

Чтобы не шуметь, сравниваются лишь короткие записи одной области и лишь то, что бывает одно:
число после слова «порт», «лимит», «тайм-аут»… при дословно том же остальном тексте, и роли «ведёт», «возглавляет»,
«CEO of» — у одного и того же предмета. Номера версий, даты, счётчики и имена в других фразах не сравниваются.
"""
from __future__ import annotations

import re
from typing import Any, Iterable

МАКС_ЗНАКОВ = 200
_НАСТРОЙКА = re.compile(
    r"(?<!\w)(port|timeout|time-out|limit|ttl|threshold|quota|"
    r"порт\w{0,3}|лимит\w{0,3}|тайм-?аут\w{0,3}|порог\w{0,3}|квот\w{1,3}|"
    r"puerto|límite|umbral|cuota|端口|超时|限额|上限)"
    r"((?:\s+[^\W\d]+){0,2}?(?:\s+(?:is|of|to|=|равен|равна|es|de|为|是)|\s*[:=])?\s*)(\d+(?:[.,]\d+)?)(?![\w.]*\d)", re.I)

# роль, у которой бывает один человек: «X <роль> Y»
_ИМЯ = r"[^\s,;:.!?](?:[^,;:.!?]{0,38}[^\s,;:.!?])?"
_РОЛИ = tuple((имя, re.compile(р, re.I)) for имя, р in (
    ("lead", rf"^(?P<кто>{_ИМЯ})\s+(?:leads|heads|is the (?:lead|leader|head) of)\s+(?P<что>{_ИМЯ})[.!]?$"),
    ("ceo", rf"^(?P<кто>{_ИМЯ})\s+is the (?:ceo|cto|cfo|director|president) of\s+(?P<что>{_ИМЯ})[.!]?$"),
    ("lead", rf"^(?:the\s+)?(?:lead|leader|head) of\s+(?P<что>{_ИМЯ})\s+is\s+(?P<кто>{_ИМЯ})[.!]?$"),
    ("lead", rf"^(?P<кто>{_ИМЯ})\s+(?:возглавляет|ведёт|ведет)\s+(?P<что>{_ИМЯ})[.!]?$"),
    ("lead", rf"^(?P<что>{_ИМЯ}(?:ом|ем|ём|ой|ей|ью|ами|ями))\s+(?:управляет|руководит)\s+(?P<кто>{_ИМЯ})[.!]?$"),
    ("lead", rf"^(?P<кто>{_ИМЯ})\s+(?:управляет|руководит)\s+(?P<что>{_ИМЯ}(?:ом|ем|ём|ой|ей|ью|ами|ями))[.!]?$"),
    ("lead", rf"^(?P<кто>{_ИМЯ})\s+(?:lidera|dirige|es (?:el|la) (?:líder|jefe|jefa|director|directora) de)\s+(?P<что>{_ИМЯ})[.!]?$"),
    ("lead", r"^(?P<что>[^，。,.]{1,30}?)的?(?:负责人|领导)是(?P<кто>[^，。,.]{1,20})[。.]?$"),
))
# дешёвый отсев: без слова-роли разбирать фразу незачем
_ЕСТЬ_РОЛЬ = re.compile(r"lead|head|\b(?:ceo|cto|cfo|director|president) of|возглавляет|вед[её]т|управляет|руководит|"
                        r"lidera|dirige|líder de|jef[ea] de|director|负责人|领导", re.I)
_АРТИКЛЬ = re.compile(r"^(?:the|a|an|el|la|los|las|проект\w{0,2}|project)\s+", re.I)
# «временно», «раньше», «вместе» — не спор о настоящем
_НЕ_СПОР = re.compile(r"(?<!\w)(?:was|were|used to|former|previously|together|also|and|both|раньше|был\w{0,2}|бывш\w+|"
                      r"вместе|тоже|также|и|antes|era|también|juntos|y|以前|曾|和)(?!\w)", re.I)


def _норма(s: str) -> str:
    s = re.sub(r"\s+", " ", s).strip(" .!?。").casefold().replace("ё", "е")
    return _АРТИКЛЬ.sub("", s)


def ключи(text: str) -> list[tuple[str, str]]:
    """[(ключ предмета, значение)] — записи с одним ключом и разными значениями спорят."""
    text = str(text or "")
    if len(text) > 2 * МАКС_ЗНАКОВ:                   # длинные записи не сравниваются — и не тратят время
        return []
    t = re.sub(r"\s+", " ", text).strip()
    if not 5 <= len(t) <= МАКС_ЗНАКОВ:
        return []
    out = []
    ms = list(_НАСТРОЙКА.finditer(t))
    if len(ms) == 1 and len(re.findall(r"\d+(?:[.,]\d+)?", t)) == 1:
        m = ms[0]
        остальное = _норма(t[:m.start(3)] + "#" + t[m.end(3):])
        if остальное.replace("#", "").strip() and len(остальное.split()) >= 2:
            out.append(("число:" + остальное, m.group(3).replace(",", ".")))
    if _ЕСТЬ_РОЛЬ.search(t) and not _НЕ_СПОР.search(t):
        for имя, r in _РОЛИ:
            m = r.match(t)
            if m and _норма(m["кто"]) != _норма(m["что"]):
                out.append((f"роль:{имя}:" + _норма(m["что"]), _норма(m["кто"])))
                break
    return out


def найти(записи: Iterable[dict[str, Any]], предел: int = 100) -> list[dict[str, Any]]:
    """Группы спорящих записей одной области. `записи` — словари с id, scope, content, created_at."""
    по_ключу: dict[tuple, dict[str, dict]] = {}
    for r in записи:
        for ключ, значение in ключи(r.get("content")):
            группа = по_ключу.setdefault((r.get("scope"), ключ), {})
            старая = группа.get(значение)
            if старая is None or (r.get("created_at") or "") > (старая.get("created_at") or ""):
                группа[значение] = r                  # на одно значение — самая свежая запись
    out = []
    for (scope, _), группа in по_ключу.items():
        if len(группа) < 2 or len(группа) > 5:        # больше пяти значений — это журнал, а не спор
            continue
        рр = sorted((dict(r) for r in группа.values()), key=lambda r: r.get("created_at") or "")
        out.append({"scope": scope, "key": "auto:" + "|".join(sorted(str(r["id"])[:8] for r in рр)),
                    "detected": "value", "records": рр})
    out.sort(key=lambda g: g["records"][-1].get("created_at") or "", reverse=True)
    return out[:предел]
