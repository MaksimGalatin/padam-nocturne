# SPDX-License-Identifier: LicenseRef-PADAM-1.2
# -*- coding: utf-8 -*-
# Copyright (c) 2026 Maksim Valentinovich Galatin · CODE Eternal LLC
"""Разбор срабатываний сканера: 22 фильтра ложных тревог и 2 новых правила.

Правила отбора сняты с ручного чтения кода 28 открытых проектов (21.12.2026).
Ничего не теряется молча: отложенное срабатывание уходит в отдельный список с причиной.
"""

from __future__ import annotations

import re

from ..i18n import t

_TEST_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|e2e|examples?|docs?|fixtures|mocks?|demos?|benchmarks?)/|[._-](?:test|spec|mock|проверка)s?\.|(?:^|/)test_|(?:^|/)conftest\.",
    re.I,
)
_VENDOR_RE = re.compile(r"(?:^|/)(?:third_party|public/js/libs|www/assets|static/vendor|bower_components|generated|gen|idl)/|(?:^|/)bundle\.js$|\.pb\.go$", re.I)
_EMOJI_ZWJ_RE = re.compile("[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F]\u200d[\U0001F000-\U0001FAFF\u2600-\u27BF]")
_INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_SECRET_WORD_RE = re.compile(r"api_?key|secret|passw|token|private|mnemonic|seed|nonce|auth|session|signature|otp", re.I)
_DELAY_RE = re.compile(r"sleep|delay|jitter|backoff|user_?agent|retry|shuffle|heartbeat", re.I)
_EVAL_DECL_RE = re.compile(r"^\s*(?:async\s+)?(?:public\s+|private\s+)?eval\s*\([^)]*\)\s*[:{]|\.\s*eval\s*\(\s*[A-Z_]{4,}|\bpattern\s*:\s*/|/\\b(?:eval|Function)")
_CONST_IMPORT_RE = re.compile(r"__import__\(\s*['\"][\w.]+['\"]\s*\)")
_GH_UNSAFE_RE = re.compile(r"github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit|commits)[\w.\[\]*]*\.(?:title|body|ref|message|label|name|email)\b|github\.head_ref")
_REQUEST_URL_RE = re.compile(r"\b(?:req|request|ctx\.request|searchParams)\b")
_HTML_CONST_RE = re.compile(r"\.innerHTML\s*=\s*(?:''|\"\"|``|'[^'$]*'|\"[^\"$]*\")\s*;?\s*$")
_HTTP_DOC_RE = re.compile(r"apache\.org/licenses|www\.gnu\.org|DTD |schemas?\.|/xmlns|docs\.|w3\.org", re.I)
_PEM_TEMPLATE_RE = re.compile(r"BEGIN [A-Z ]*PRIVATE KEY-----.{0,4}(?:\$\{|\{|%s|\"\s*\+)")
_HARMLESS_COMPARE_RE = re.compile(r"(?:==|!=)=?\s*(?:None|null|undefined|''|\"\"|true|false|\d+)|\blen\s*\(|typeof\s")
_SALT_VAR_RE = re.compile(r"pbkdf2\w*\s*\(\s*[^,'\"]+,\s*[\w.]+\s*,")
_SQL_NAME_SLOT_RE = re.compile(r"(?:SELECT|FROM|INTO|UPDATE|TABLE|EXISTS|WHERE|AND|SET|lower\()\s*\$\{\s*[\w.\u0400-\u04FF]+\s*\}|\$\{\s*[\w.\u0400-\u04FF]+\s*\}\s*(?:=\s*\$\d|`)", re.I)
_SLOT_RE = re.compile(r"\$\{[^}]*\}")
_FAIL_OPEN_RE = re.compile(
    r"if\s*\(?\s*(?:!|not\s+)\s*(?:(?:self|this|process\.env|import\.meta\.env|env|config|settings|cfg)\.)?_?([A-Za-z_]*(?:token|secret|api_?key|authkey|password)[A-Za-z_]*)\s*\)?\s*[:{]?\s*$", re.I
)
_ALLOW_RE = re.compile(r"^\s*(?:return\s+)?(?:next\(\)|True|true)\s*;?\s*$|^\s*return\s+(?:next\(\)|True|true)\s*;?")
_AMOUNT_EXP_RE = re.compile(r"\*\s*(?:1e1[5-9]|1e2\d|10\s*\*\*\s*1[5-9])\s*\)\s*\.toString\s*\(\s*\)")

NEW_RULES = {
    "OMEGA-AUTH-06": ("high", "Проверка входа отключается сама, если секрет не задан: запрос пропускают вместо отказа."),
    "OMEGA-AMT-01": ("medium", "Сумма переводится в строку через дробное число: большие значения превращаются в запись вида 1e+21."),
}
_FIX = {
    "OMEGA-AUTH-06": "Без заданного секрета отказывайте в доступе или не запускайте сервис.",
    "OMEGA-AMT-01": "Считайте суммы в целых минимальных единицах (BigInt, parseUnits с decimals токена).",
}
_ALWAYS_KEEP = frozenset({"OMEGA-001", "OMEGA-CFG-01", "OMEGA-GIT-01"})


def file_context(path: str, source: str) -> str:
    """Определить, что это за файл: prod, test, vendor или minified."""
    p = path.replace("\\", "/")
    lines = source.splitlines() or [""]
    longest = max(map(len, lines))
    if longest > 5000 or (len(lines) > 3 and len(source) / len(lines) > 400):
        return "minified"
    if _VENDOR_RE.search(p):
        return "vendor"
    if _TEST_RE.search(p):
        return "test"
    return "prod"


def _reason(rule: str, text: str, around: str, context: str, source: str) -> str | None:
    """Вернуть причину, по которой срабатывание не требует внимания, или None."""
    if rule == "OMEGA-001" and _PEM_TEMPLATE_RE.search(text):
        return "T15: заголовок ключа с переменной внутри, самого ключа в коде нет"
    if rule in _ALWAYS_KEEP:
        return None
    if context == "minified":
        return "T01: сжатый или собранный файл"
    if context == "vendor":
        return "T02: чужая библиотека внутри проекта"
    if context == "test":
        return "T03: тест, пример или документация"
    if rule == "OMEGA-UNI-01" and not _INVISIBLE_RE.search(_EMOJI_ZWJ_RE.sub("", text)):
        return "T04: составной эмодзи, а не скрытый символ"
    if rule in ("OMEGA-AST-10", "OMEGA-CRYPTO-01") and not _SECRET_WORD_RE.search(text):
        return "T05: md5/sha1 как метка кэша или id, без секрета"
    if rule in ("OMEGA-AST-06", "OMEGA-JS-04") and "random" in text and _DELAY_RE.search(around) and not _SECRET_WORD_RE.search(text):
        return "T06: случайность для паузы или повтора, а не для ключа"
    if rule == "OMEGA-DESER-01" and re.search(r"(?:this|self)\.unserialize\s*\(|\bunserialize\s*\([^)]*\)\s*(?::[^{]+)?\{", text):
        return "T07: собственный метод с таким именем"
    if rule == "OMEGA-JS-01" and _EVAL_DECL_RE.search(text):
        return "T08: объявление метода, Redis-скрипт или образец поиска, а не запуск кода"
    if rule == "OMEGA-AST-01" and _CONST_IMPORT_RE.search(text) and "eval" not in text:
        return "T09: импорт модуля с постоянным именем"
    if rule == "OMEGA-CFG-02" and "github.event" in text and not _GH_UNSAFE_RE.search(text):
        return "T10: поле события, которое посторонний не задаёт"
    if rule == "OMEGA-CFG-02" and "pull_request_target" in text and "actions/checkout" not in source:
        return "T11: код из чужого запроса не скачивается"
    if rule == "OMEGA-NET-01" and "fetch" in text and not _REQUEST_URL_RE.search(text):
        return "T12: адрес из настроек, а не из запроса пользователя"
    if rule == "OMEGA-JS-08" and _HTML_CONST_RE.search(text.strip()):
        return "T13: в страницу вставляется постоянный текст"
    if rule == "OMEGA-018" and (_HTTP_DOC_RE.search(around) or text.lstrip().startswith(("#", "//", "*", '"""'))):
        return "T14: адрес в лицензии, комментарии или схеме"
    if rule in ("OMEGA-AST-02", "OMEGA-JS-04") and _HARMLESS_COMPARE_RE.search(text) and "random" not in text:
        return "T16: сравнение с пустотой, числом или длиной, а не с секретом"
    if rule == "OMEGA-CRYPTO-03" and _SALT_VAR_RE.search(text):
        return "T19: соль приходит из переменной, в кавычках стоит имя алгоритма"
    if rule == "OMEGA-JS-03" and not _REQUEST_URL_RE.search(around) and (re.search(r"\$\d", text) or "ADD COLUMN" in text) and not _SLOT_RE.search(_SQL_NAME_SLOT_RE.sub("", text)):
        return "T20: подставляется имя таблицы или столбца, значения идут параметрами"
    if rule == "OMEGA-JS-01" and "Function (" in text and not re.search(r"\beval\s*\(|new\s+Function|dangerously", text):
        return "T21: слово Function в обычном тексте"
    if rule == "OMEGA-JS-01" and "dangerouslySetInnerHTML" in text and "ld+json" in around:
        return "T22: разметка для поисковиков, а не ввод пользователя"
    if rule == "OMEGA-AST-05" and "timeout" in around and "https://" in source:
        return "T18: у запроса задано время ожидания"
    return None


def new_findings(source: str, path: str, make) -> list[dict]:
    """Два правила, которых не было: открытый вход без секрета и сумма через дробное число."""
    out: list[dict] = []
    lines = source.splitlines()
    for i, text in enumerate(lines):
        stripped = text.split("//", 1)[0].rstrip()
        m = _FAIL_OPEN_RE.search(stripped)
        if m:
            body = [ln for ln in lines[i + 1:i + 5] if ln.strip() and not ln.lstrip().startswith(("//", "#", "*"))]
            body = [ln for ln in body if not re.search(r"\b(?:log|debug|info|warn|print|console)\w*[.(]", ln)]
            if body and _ALLOW_RE.search(body[0]):
                out.append(make("OMEGA-AUTH-06", path, i + 1, f"нет «{m.group(1)}» → проверка пройдена", NEW_RULES, _FIX))
        if _AMOUNT_EXP_RE.search(text):
            out.append(make("OMEGA-AMT-01", path, i + 1, "умножение на 1e18 и toString()", NEW_RULES, _FIX))
    return out


def make_new(rule: str, path: str, line: int, detail: str, rules: dict, fixes: dict) -> dict:
    severity, text = rules[rule]
    return {"rule_id": rule, "severity": severity, "file": path, "line": line, "message": f"{text} ({detail})", "remediation": fixes[rule]}


def triage(findings: list[dict], source: str, path: str) -> tuple[list[dict], list[dict]]:
    """Разделить срабатывания одного файла на «смотреть» и «отложено с причиной»."""
    context = file_context(path, source)
    lines = source.splitlines()
    keep: list[dict] = []
    aside: list[dict] = []
    unwraps: list[dict] = []
    merged = list(findings) + (new_findings(source, path, make_new) if context == "prod" else [])
    for item in merged:
        n = item["line"] - 1
        text = lines[n] if 0 <= n < len(lines) else ""
        around = "\n".join(lines[max(0, n - 2):n + 3])
        why = _reason(item["rule_id"], text, around, context, source)
        if why:
            aside.append({**item, "context": context, "triage_reason": why})
        elif item["rule_id"] == "OMEGA-RS-02":
            unwraps.append(item)
        else:
            keep.append({**item, "context": context})
    if unwraps:
        first = unwraps[0]
        keep.append({**first, "severity": "medium", "context": context, "message": first["message"] + t(f" — всего в файле: {len(unwraps)}", f" — {len(unwraps)} in this file")})
        aside.extend({**u, "context": context, "triage_reason": "T17: повтор .unwrap()/.expect() в том же файле"} for u in unwraps[1:])
    return keep, aside
