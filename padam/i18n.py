# SPDX-License-Identifier: LicenseRef-PADAM-1.3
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
    t() для es/zh берёт перевод из i18n_answers, а чего там нет — отдаёт по-английски."""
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
    язык = lang()
    if язык in ("es", "zh"):
        from .i18n_answers import translate
        return translate(en, язык)
    return ru if язык == "ru" else en


def input_error(e: BaseException) -> str:
    """Ошибка ввода словами человека: вместо «invalid literal for int() with base 10» — что именно не так (15.12.2026)."""
    s = str(e)
    m = re.match(r"(?:invalid literal for int\(\) with base \d+|could not convert string to float): (.*)", s, re.S)
    if m:
        return t(f"нужно число, а пришло {m[1][:60]}", f"a number is expected, got {m[1][:60]}")
    return s


# Отказы, которые человек видит в окне Студии. В коде они английские, потому что их читают и модели; окно показывает
# их на языке человека и сразу говорит, что сделать (24.12.2026). Ключ — начало английского текста, хвост сохраняется.
_ERRORS: dict[str, tuple[str, str, str, str]] = {
    "quarantined record not found": (
        "Записи на проверке с таким номером нет: возможно, она уже разобрана. Обновите список.",
        "There is no held record with this id: it may already be reviewed. Refresh the list.",
        "No hay ningún registro retenido con ese id: quizá ya se revisó. Actualice la lista.",
        "没有此编号的待审记录：可能已处理。请刷新列表。"),
    "reason or valid quarantined id is required": (
        "Выберите запись на проверке: отклоняются записи, задержанные по той же причине.",
        "Choose a held record: records held for the same reason are rejected.",
        "Elija un registro retenido: se rechazan los retenidos por el mismo motivo.",
        "请选择一条待审记录：将拒绝因相同原因被拦下的记录。"),
    "database is locked": (
        "База занята другой программой PADAM. Подождите несколько секунд и повторите.",
        "The database is busy with another PADAM program. Wait a few seconds and try again.",
        "Otro programa de PADAM está usando la base. Espere unos segundos e inténtelo de nuevo.",
        "数据库正被另一个 PADAM 程序使用。请等待几秒后重试。"),
    "Provide either snapshot_id or as_of": (
        "Укажите дату или номер снимка, с которым нужно сравнить память.",
        "Enter a date or a snapshot id to compare the memory with.",
        "Indique una fecha o el id de una instantánea para comparar la memoria.",
        "请输入日期或快照编号，以便与记忆进行比较。"),
    "Target paired peer_id is required": (
        "Сначала укажите сопряжённое устройство: изменения передаются только ему.",
        "Choose a paired device first: changes are sent only to it.",
        "Elija primero un dispositivo emparejado: los cambios se envían solo a él.",
        "请先选择已配对的设备：更改只发送给它。"),
    "encrypted PQC envelope required": (
        "Вставьте зашифрованный пакет, полученный с другого вашего устройства.",
        "Paste the encrypted package received from your other device.",
        "Pegue el paquete cifrado recibido de su otro dispositivo.",
        "请粘贴从您另一台设备收到的加密包。"),
    "Pairing code of an older version": (
        "Приглашение создала прежняя версия PADAM с коротким кодом. Обновите PADAM на обоих устройствах и создайте приглашение заново.",
        "This invitation was created by an older PADAM version with a short code. Update PADAM on both devices and create a new invitation.",
        "Esta invitación la creó una versión anterior de PADAM con un código corto. Actualice PADAM en ambos dispositivos y cree otra invitación.",
        "此邀请由旧版 PADAM 使用短代码创建。请在两台设备上更新 PADAM，然后重新创建邀请。"),
    "SAS verification code mismatch": (
        "Код сверки не совпал. Сравните коды на обоих устройствах и введите код ещё раз; если они разные, не подтверждайте.",
        "The verification code does not match. Compare the codes on both devices and enter it again; if they differ, do not confirm.",
        "El código de verificación no coincide. Compare los códigos en ambos dispositivos e introdúzcalo de nuevo; si difieren, no confirme.",
        "校验码不匹配。请比较两台设备上的代码后重新输入；如果代码不同，请不要确认。"),
    "claim must be non-empty": (
        "Введите утверждение, которое нужно проверить.",
        "Enter the statement to check.",
        "Escriba la afirmación que desea comprobar.",
        "请输入需要核实的陈述。"),
    "Arweave/Solana restore is locked by default": (
        "Восстановление из Arweave и Solana по умолчанию закрыто. Чтобы открыть его, запустите PADAM с переменной PADAM_ARWEAVE_RESTORE=1.",
        "Restore from Arweave and Solana is locked by default. To unlock it, start PADAM with PADAM_ARWEAVE_RESTORE=1.",
        "La restauración desde Arweave y Solana está bloqueada de forma predeterminada. Para habilitarla, inicie PADAM con PADAM_ARWEAVE_RESTORE=1.",
        "从 Arweave 和 Solana 恢复默认处于锁定状态。如需启用，请使用 PADAM_ARWEAVE_RESTORE=1 启动 PADAM。"),
    "Treasury autopay is locked by default": (
        "Оплата из казны по умолчанию закрыта: деньги не уходят без вас. Чтобы открыть её, запустите PADAM с переменной PADAM_TREASURY_AUTOPAY=1 и подтвердите оплату.",
        "Treasury payments are locked by default: no money leaves without you. To unlock them, start PADAM with PADAM_TREASURY_AUTOPAY=1 and confirm the payment.",
        "Los pagos de tesorería están bloqueados de forma predeterminada: no sale dinero sin usted. Para habilitarlos, inicie PADAM con PADAM_TREASURY_AUTOPAY=1 y confirme el pago.",
        "金库付款默认处于锁定状态：没有您的确认，资金不会转出。如需启用，请使用 PADAM_TREASURY_AUTOPAY=1 启动 PADAM 并确认付款。"),
    "PADAM_AIFA_MCP_TOKEN is not set": (
        "Ключ кабинета ещё не сохранён. Создайте его на https://aifa.works/mcp и сохраните в поле этого блока.",
        "The cabinet key is not saved yet. Create it at https://aifa.works/mcp and save it in the field of this block.",
        "La clave del gabinete aún no está guardada. Créela en https://aifa.works/mcp y guárdela en el campo de este bloque.",
        "尚未保存账户密钥。请在 https://aifa.works/mcp 创建密钥，并保存到本区块的输入框中。"),
    "the cabinet key starts with amcp_": (
        "Ключ кабинета начинается с amcp_. Создайте его на https://aifa.works/mcp и вставьте целиком.",
        "The cabinet key starts with amcp_. Create it at https://aifa.works/mcp and paste it in full.",
        "La clave del gabinete empieza por amcp_. Créela en https://aifa.works/mcp y péguela completa.",
        "账户密钥以 amcp_ 开头。请在 https://aifa.works/mcp 创建并完整粘贴。"),
    "Anchor file not found": (
        "Такого файла нет. Укажите путь к файлу внутри проекта.",
        "There is no such file. Enter the path of a file inside the project.",
        "Ese archivo no existe. Indique la ruta de un archivo dentro del proyecto.",
        "找不到该文件。请输入项目内文件的路径。"),
    "no memory record to anchor": (
        "Привязывать пока нечего: в памяти нет ни одной записи.",
        "There is nothing to anchor yet: the memory has no records.",
        "Aún no hay nada que vincular: la memoria no tiene registros.",
        "暂时没有可关联的内容：记忆中还没有记录。"),
}


def human_error(text: str) -> str:
    """Отказ сервера словами человека на его языке. Незнакомый текст возвращается без изменений."""
    for start, words in _ERRORS.items():
        if text.startswith(start):
            return words[("ru", "en", "es", "zh").index(lang())]
    return text
