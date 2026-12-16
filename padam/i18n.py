# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""Язык командной строки и REST-консоли: английский или русский.

PADAM_LANG=en|ru задаёт язык явно. Без неё — язык системы: переменные LC_ALL / LC_MESSAGES / LANG / LANGUAGE,
затем локаль Python. Всё, кроме русского, — английский.

Зачем (12.10.2026): README и судьи хакатона — по-английски, а CLI отвечал только по-русски. Ответы MCP-сервера
от этого не зависят: они всегда английские, их читает модель.
"""

from __future__ import annotations

import contextlib
import contextvars
import locale
import os
import re


def _system_is_russian() -> bool:
    for var in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        value = os.environ.get(var, "")
        if value:
            return value.lower().startswith("ru")
    # На Windows локаль приходит как ('Russian_Russia', '1251'), в Linux/macOS — ('ru_RU', 'UTF-8').
    try:
        return (locale.getlocale()[0] or "").lower().startswith("ru")
    except (ValueError, TypeError):
        return False


_once: contextvars.ContextVar[str] = contextvars.ContextVar("padam_lang_once", default="")


@contextlib.contextmanager
def using_lang(code: str):
    """Язык на время одного действия: отчёт заказчику пишется на его языке, а не на языке системы владельца."""
    token = _once.set(code if code in ("ru", "en", "es", "zh") else "")
    try:
        yield
    finally:
        _once.reset(token)


def lang() -> str:
    """'ru', 'en', 'es' или 'zh'. Аудит фазы 3, SM-09: PADAM_LANG=es/zh раньше молча отбрасывался.
    Сообщения командной строки пока двуязычные: t() для es/zh отдаёт английский текст."""
    once = _once.get()
    if once:
        return once
    forced = os.environ.get("PADAM_LANG", "").strip().lower()
    if forced in ("ru", "en", "es", "zh"):
        return forced
    return "ru" if _system_is_russian() else "en"


def is_russian(*texts: object) -> bool:
    """Написан ли текст собеседника по-русски: на его языке ему и отвечаем, а не на языке системы владельца."""
    буквы = [ch for x in texts for ch in str(x or "") if ch.isalpha()]
    return bool(буквы) and sum("а" <= ch.lower() <= "я" or ch in "ёЁ" for ch in буквы) / len(буквы) >= 0.3


def report(text: str, пары: dict[str, str]) -> str:
    """Отчёт, собранный по-русски, на английском: заменяются только наши постоянные фразы, длинные — раньше коротких."""
    if lang() == "ru":
        return text
    for ru in sorted(пары, key=len, reverse=True):
        text = text.replace(ru, пары[ru])
    return text.replace("lang='ru'", "lang='en'").replace('lang="ru"', 'lang="en"')


def t(ru: str, en: str) -> str:
    """Строка на языке пользователя."""
    return ru if lang() == "ru" else en


def input_error(e: BaseException) -> str:
    """Ошибка ввода словами человека: вместо «invalid literal for int() with base 10» — что именно не так (15.12.2026)."""
    s = str(e)
    m = re.match(r"(?:invalid literal for int\(\) with base \d+|could not convert string to float): (.*)", s, re.S)
    if m:
        return t(f"нужно число, а пришло {m[1][:60]}", f"a number is expected, got {m[1][:60]}")
    return s
