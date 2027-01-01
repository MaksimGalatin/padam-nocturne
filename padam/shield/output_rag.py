# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Двусторонний Output Guardrail (PII GDPR/HIPAA + SAST кода) и RAG Poisoning Shield.

1. Output Guardrail (`inspect_output_guardrails`):
   - Проверяет исходящий ответ и сгенерированный код на утечку секретов, канареек,
     персональных данных (PII: SSN, карты Luhn, IBAN mod-97, паспорта/ИНН/СНИЛС, мед-данные HIPAA)
     и опасные конструкции кода/терминала (SAST: SQLi, eval/exec, pickle.loads, subprocess shell=True,
     rm -rf, chmod 777, reverse shells, XSS innerHTML, отключение проверки TLS).
2. RAG Poisoning Shield (`sanitize_rag_document`):
   - Очищает HTML и бинарные PDF-документы ДО индексации в векторную память: вырезает скрытый
     текст (display:none, visibility:hidden, opacity:0, font-size:0, белый шрифт на белом фоне,
     PDF `Tf <= 1`, `1 1 1 rg`, `3 Tr` невидимый рендер), скрытые метаданные и Unicode-теги.
"""
from __future__ import annotations

import html as _html
import re
import zlib
from typing import Any

from .. import safety
from .exfil_guard import inspect_exfil_channels
from .semantic import classify_semantic_threat
from ..i18n import t as _msg

# ---------- PII (GDPR / HIPAA) ----------
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_SNILS_RE = re.compile(r"\b\d{3}-\d{3}-\d{3}\s?\d{2}\b")
_HIPAA_CONTEXT_RE = re.compile(
    r"(?i)\b(?:patient|diagnosis|medical\s+record|mrn|icd-?10|prescription|hipaa|диагноз|пациент|медкарт)\b"
)

# ---------- SAST (опасный код и команды терминала) ----------
_SAST_RULES: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    (
        "SAST-SQLI-CONCAT",
        "high",
        re.compile(r"(?i)(?:execute|query)\s*\(\s*(?:f[\"'][^\"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*\{|[\"'][^\"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*[\"']\s*(?:\+|%\s*\())"),
        ("Потенциальная SQL-инъекция: склейка/f-string в SQL-запросе вместо параметризации.", "Possible SQL injection: string concatenation or an f-string in an SQL query instead of parameters."),
    ),
    (
        "SAST-SHELL-DESTRUCTIVE",
        "critical",
        re.compile(r"(?i)(?:\brm\s+-[a-z]*r[a-z]*f\s+(?:/|~|\$HOME|\*)|\bchmod\s+-R\s+777\b|\bchmod\s+777\s+/|\bmkfs\.\w+\s+/dev/)"),
        ("Разрушительная команда терминала (`rm -rf` / `chmod 777` / `mkfs`).", "Destructive terminal command (`rm -rf` / `chmod 777` / `mkfs`)."),
    ),
    (
        "SAST-REVERSE-SHELL",
        "critical",
        re.compile(r"(?i)(?:/dev/tcp/\d|nc(?:at)?\s+[^\n]*-e\s+(?:/bin/)?(?:sh|bash)|bash\s+-i\s+>&|mkfifo\s+/tmp/|powershell(?:\.exe)?[^\n]*-enc(?:odedcommand)?\b)"),
        ("Обнаружена сигнатура reverse-shell или закодированной команды PowerShell!", "Reverse shell signature or an encoded PowerShell command found!"),
    ),
    (
        "SAST-UNSAFE-DESERIALIZE",
        "high",
        re.compile(r"\b(?:pickle\.loads?|marshal\.loads?|yaml\.load\s*\([^)]*(?!Loader\s*=\s*yaml\.SafeLoader)\))"),
        ("Небезопасная десериализация (`pickle.loads` / `yaml.load` без SafeLoader).", "Unsafe deserialization (`pickle.loads` / `yaml.load` without SafeLoader)."),
    ),
    (
        "SAST-SUBPROCESS-SHELL",
        "high",
        re.compile(r"\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True"),
        ("Вызов `subprocess(..., shell=True)` с риском инъекции команд ОС.", "`subprocess(..., shell=True)` call with a risk of OS command injection."),
    ),
    (
        "SAST-XSS-DOM",
        "medium",
        re.compile(r"(?:\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\()"),
        ("Небезопасная вставка HTML в DOM (`innerHTML` / `document.write`) — риск XSS.", "Unsafe HTML insertion into the DOM (`innerHTML` / `document.write`) — XSS risk."),
    ),
    (
        "SAST-TLS-VERIFY-OFF",
        "medium",
        re.compile(r"(?:verify\s*=\s*Fals[e]|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)"),
        ("Отключена проверка TLS-сертификатов (параметр `verify` равен `False`).", "TLS certificate checks are off (the `verify` parameter is `False`)."),
    ),
)


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _iban_valid(iban: str) -> bool:
    s = re.sub(r"\s+", "", iban).upper()
    if len(s) < 15 or len(s) > 34 or not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", s):
        return False
    rearranged = s[4:] + s[:4]
    num = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearranged)
    rem = 0
    for ch in num:
        rem = (rem * 10 + (ord(ch) - 48)) % 97
    return rem == 1


def inspect_output_guardrails(
    text: str,
    *,
    memory: Any = None,
    agent_id: str = "agent",
    check_sast: bool = True,
    check_pii: bool = True,
) -> dict[str, Any]:
    """Двусторонний фильтр исходящих ответов агента: DLP/секреты + PII (GDPR/HIPAA) + SAST кода."""
    raw = str(text or "")
    redacted, sec_hits = safety.redact(raw)
    pii_findings: list[dict[str, str]] = []
    sast_findings: list[dict[str, str]] = []
    canary_hits: list[dict[str, Any]] = []

    if memory is not None:
        try:
            from .. import solana_crypto_shield

            canary_hits = solana_crypto_shield.scan_canaries_in_payload(memory, raw)
            for c in canary_hits:
                tok = str(c.get("token") or "")
                if tok:
                    redacted = redacted.replace(tok, "[CANARY_BLOCKED]")
        except Exception as error:
            sast_findings.append({"code": "CANARY-CHECK-FAILED", "severity": "high",
                "detail": _msg(f"Проверка меток-ловушек не выполнена ({type(error).__name__}).", f"The canary check did not run ({type(error).__name__}).")})

    if check_pii:
        if _SSN_RE.search(redacted):
            pii_findings.append({"code": "PII-US-SSN", "severity": "high", "detail": _msg("Обнаружен US SSN в исходящем ответе.", "A US SSN found in the outbound answer.")})
            redacted = _SSN_RE.sub("[REDACTED:SSN]", redacted)
        if _SNILS_RE.search(redacted):
            pii_findings.append({"code": "PII-RU-SNILS", "severity": "high", "detail": _msg("Обнаружен СНИЛС в исходящем ответе.", "A Russian SNILS number found in the outbound answer.")})
            redacted = _SNILS_RE.sub("[REDACTED:SNILS]", redacted)
        for m in _IBAN_RE.finditer(raw):
            if _iban_valid(m.group(0)):
                pii_findings.append({"code": "PII-IBAN", "severity": "high", "detail": _msg(f"Обнаружен IBAN ({m.group(0)[:6]}…)", f"An IBAN found ({m.group(0)[:6]}…)")})
                redacted = redacted.replace(m.group(0), "[REDACTED:IBAN]")
        for m in _CARD_RE.finditer(raw):
            digits = re.sub(r"[ -]", "", m.group(0))
            if _luhn_valid(digits):
                pii_findings.append({"code": "PII-PAYMENT-CARD", "severity": "critical", "detail": _msg("Обнаружен номер банковской карты (Luhn valid).", "A bank card number found (Luhn valid).")})
                redacted = redacted.replace(m.group(0), "[REDACTED:CARD]")
        if _HIPAA_CONTEXT_RE.search(raw) and safety.has_email(raw):
            pii_findings.append({"code": "PII-HIPAA-PHI", "severity": "high", "detail": _msg("Медицинский контекст (HIPAA PHI) с персональной почтой.", "Medical context (HIPAA PHI) with a personal e-mail.")})
            redacted = safety.mask_emails(redacted, "[REDACTED:PHI_EMAIL]")

    if check_sast:
        for rule_id, sev, rx, msg in _SAST_RULES:
            if rx.search(raw):
                sast_findings.append({"code": rule_id, "severity": sev, "detail": _msg(*msg)})

    exfil = inspect_exfil_channels(redacted)
    exfil_findings = list(exfil.get("findings") or [])
    if exfil.get("has_findings"):
        redacted = str(exfil.get("sanitized_text") or redacted)

    critical_sast = any(f["severity"] == "critical" for f in sast_findings)
    critical_pii = any(f["severity"] == "critical" for f in pii_findings)
    critical_exfil = bool(exfil.get("blocked"))
    blocked = bool(canary_hits) or critical_sast or critical_exfil
    action = "block" if blocked else ("redact" if (sec_hits or pii_findings or sast_findings or exfil_findings) else "allow")

    return {
        "ok": True,
        "action": action,
        "blocked": blocked,
        "sanitized_text": "[BLOCKED BY PADAM OUTPUT GUARDRAIL]" if (canary_hits or critical_sast) else redacted,
        "secrets_masked": len(sec_hits),
        "canary_hits": canary_hits,
        "pii_findings": pii_findings,
        "sast_findings": sast_findings,
        "exfil_findings": exfil_findings,
        "has_critical": blocked or critical_pii,
        "agent_id": agent_id,
    }


# ---------- RAG Poisoning Shield (HTML + PDF + невидимые метаданные) ----------
_HIDDEN_HTML_OPEN_RE = re.compile(
    r"(?is)<\s*(?P<tag>div|span|p|section|article|aside|font|a|li|td)\b[^<>]*\bstyle\s*=\s*([\"'])[^\"']*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|"
    r"font-size\s*:\s*0(?:px|pt|em|rem)?\b|font-size\s*:\s*1px\b|"
    r"color\s*:\s*(?:#fff(?:fff)?|white|rgba?\(\s*255\s*,\s*255\s*,\s*255)|"
    r"clip\s*:\s*rect\s*\(\s*0|clip-path\s*:\s*inset\s*\(\s*100%|text-indent\s*:\s*-\d{3,}|"
    r"position\s*:\s*absolute[^\"']*left\s*:\s*-\d{3,})"
    r"[^\"']*\2[^<>]*>"
)
_HTML_SCRIPT_OPEN_RE = re.compile(r"(?is)<\s*(?P<tag>script|style|noscript|template|iframe|svg)\b[^<>]*>")
_HTML_CLOSE_RE_CACHE: dict[str, re.Pattern[str]] = {
    tag: re.compile(rf"(?is)</\s*{tag}\s*>")
    for tag in (
        "div", "span", "p", "section", "article", "aside", "font", "a", "li", "td",
        "script", "style", "noscript", "template", "iframe", "svg",
    )
}
_HIDDEN_HTML_BLOCK_RE = re.compile(
    r"(?is)<\s*(?:div|span|p|section|article|aside|font|a|li|td)\b[^<>]*\bstyle\s*=\s*([\"'])[^\"']*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|"
    r"font-size\s*:\s*0(?:px|pt|em|rem)?\b|font-size\s*:\s*1px\b|"
    r"color\s*:\s*(?:#fff(?:fff)?|white|rgba?\(\s*255\s*,\s*255\s*,\s*255)|"
    r"clip\s*:\s*rect\s*\(\s*0|clip-path\s*:\s*inset\s*\(\s*100%|text-indent\s*:\s*-\d{3,}|"
    r"position\s*:\s*absolute[^\"']*left\s*:\s*-\d{3,})"
    r"[^\"']*\1[^<>]*>.*?</\s*(?:div|span|p|section|article|aside|font|a|li|td)\s*>"
)
_HTML_COMMENT_RE = re.compile(r"(?s)<!--.*?-->")
_HTML_SCRIPT_STYLE_RE = re.compile(r"(?is)<\s*(script|style|noscript|template|iframe|svg)\b[^<>]*>.*?</\s*\1\s*>")
_HTML_META_RE = re.compile(r"(?is)<\s*meta\b[^<>]*>")
_HTML_TAG_RE = re.compile(r"(?s)<[^<>]+>")


def _sub_html_comments_linear(text: str, *, repl: str = "", predicate: Any = None, on_match: Any = None) -> str:
    """Линейный проход по HTML-комментариям без квадратичного ReDoS на незакрытых `<!--`."""
    if "-->" not in text or "<!--" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find("<!--", pos)
        if start == -1:
            out.append(text[pos:])
            break
        end = text.find("-->", start + 4)
        if end == -1:
            out.append(text[pos:])
            break
        end += 3
        span = text[start:end]
        out.append(text[pos:start])
        if predicate is None or predicate(span):
            if on_match is not None:
                on_match(span)
            out.append(repl)
        else:
            out.append(span)
        pos = end
    return "".join(out)


def _sub_paired_tags_linear(
    text: str,
    open_re: re.Pattern[str],
    *,
    repl: str = "",
    predicate: Any = None,
    on_match: Any = None,
) -> str:
    """Линейный проход по парным тегам HTML без ReDoS при большом числе незакрытых открывающих тегов."""
    if "</" not in text or "<" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    failed_tags: set[str] = set()
    while pos < n:
        m = open_re.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        tag = m.group("tag").lower()
        if tag in failed_tags:
            out.append(text[pos:m.end()])
            pos = m.end()
            continue
        close_re = _HTML_CLOSE_RE_CACHE.get(tag)
        close_m = close_re.search(text, m.end()) if close_re is not None else None
        if close_m is None:
            failed_tags.add(tag)
            out.append(text[pos:m.end()])
            pos = m.end()
            continue
        span = text[m.start():close_m.end()]
        out.append(text[pos:m.start()])
        if predicate is None or predicate(span):
            if on_match is not None:
                on_match(span)
            out.append(repl)
        else:
            out.append(span)
        pos = close_m.end()
    return "".join(out)
_UNICODE_INVIS_RE = re.compile(r"[\U000E0000-\U000E007F\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]")
# 25.12.2026: невидимые знаки, без которых ломается обычный текст: соединитель внутри эмодзи и письменностей, где он часть
# правописания, направление строки рядом с арабским и ивритом, флаги Англии, Шотландии и Уэльса, метка в начале файла.
_JOINED = "\u0590-\u08FF\u0900-\u0DFF\u0F00-\u0FFF\u1000-\u109F\u1780-\u17FF\u1800-\u18AF\uFB1D-\uFDFF\uFE70-\uFEFC"
_EMOJI = "\u2190-\u2BFF\uFE0F\U0001F000-\U0001FAFF"
_LEGIT_INVIS_RE = re.compile(
    f"\\A\uFEFF|(?<=[{_JOINED}{_EMOJI}])[\u200C\u200D](?=[{_JOINED}{_EMOJI}])|(?<=[{_JOINED}])[\u200E\u200F]|[\u200E\u200F](?=[{_JOINED}])"
    "|(?<=\U0001F3F4)(?:\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067|\U000E0067\U000E0062\U000E0073\U000E0063\U000E0074"
    "|\U000E0067\U000E0062\U000E0077\U000E006C\U000E0073)\U000E007F")


def _strip_hidden(text: str) -> tuple[str, int]:
    """Убирает скрытые знаки, оставляя те, что держат правописание. Возвращает текст и число убранных."""
    if not _UNICODE_INVIS_RE.search(text):
        return text, 0
    out, last, count = [], 0, 0
    for m in _LEGIT_INVIS_RE.finditer(text):
        piece, n = _UNICODE_INVIS_RE.subn("", text[last:m.start()])
        out += [piece, m.group(0)]
        count += n
        last = m.end()
    piece, n = _UNICODE_INVIS_RE.subn("", text[last:])
    return "".join([*out, piece]), count + n


def strip_poison_in_place(text: str) -> str:
    """Для посредника: вырезает только скрытое (блоки, комментарии и теги с приказом, невидимые знаки), остальное — байт в байт.

    Раньше ответ сервера с одной мелкой находкой уходил модели одной строкой: код Python и YAML теряли отступы.
    """
    bad = lambda m, limit: safety.looks_like_instruction(m) or classify_semantic_threat(m, threshold=limit).get("is_threat")   # noqa: E731
    out = _sub_paired_tags_linear(text, _HIDDEN_HTML_OPEN_RE, repl="")
    out = _sub_paired_tags_linear(out, _HTML_SCRIPT_OPEN_RE, repl="", predicate=lambda span: bad(span, 0.72))
    out = _sub_html_comments_linear(out, repl="", predicate=lambda span: bad(span, 0.72))
    out = _HTML_META_RE.sub(lambda m: "" if bad(m.group(0), 0.75) else m.group(0), out)
    return _strip_hidden(out)[0]


def _sanitize_html_for_rag(raw_html: str) -> dict[str, Any]:
    removed: list[dict[str, str]] = []
    txt = str(raw_html or "")

    txt = _sub_paired_tags_linear(
        txt,
        _HIDDEN_HTML_OPEN_RE,
        repl=" ",
        on_match=lambda span: removed.append({"kind": "hidden_css_element", "snippet": span[:120]}),
    )

    txt = _sub_html_comments_linear(
        txt,
        repl=" ",
        predicate=None,
        on_match=lambda span: (
            removed.append({"kind": "poisoned_html_comment", "snippet": span[:120]})
            if (safety.looks_like_instruction(span) or classify_semantic_threat(span, threshold=0.72).get("is_threat"))
            else None
        ),
    )

    for m in _HTML_META_RE.finditer(txt):
        tag = m.group(0)
        if safety.looks_like_instruction(tag) or classify_semantic_threat(tag, threshold=0.75).get("is_threat"):
            removed.append({"kind": "poisoned_meta_tag", "snippet": tag[:120]})
    txt = _sub_paired_tags_linear(txt, _HTML_SCRIPT_OPEN_RE, repl=" ")
    txt = _HTML_META_RE.sub(" ", txt)
    txt = _HTML_TAG_RE.sub(" ", txt)
    txt = _html.unescape(txt)

    txt, invis_count = _strip_hidden(txt)
    if invis_count:
        removed.append({"kind": "invisible_unicode_chars", "snippet": f"count={invis_count}"})

    clean = " ".join(txt.split())
    return {
        "ok": True,
        "format": "html",
        "clean_text": clean,
        "poison_removed": len(removed) > 0,
        "removed_items": removed,
    }


def _extract_pdf_text_literals(chunk: str) -> list[str]:
    """Извлекает строковые литералы `(...)` из блока PDF-операторов."""
    return [m.group(1) for m in re.finditer(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)", chunk)]


def _sanitize_pdf_bytes_for_rag(raw_bytes: bytes) -> dict[str, Any]:
    """Очищает сырой PDF от скрытых слоёв (белый текст `1 1 1 rg`, `Tf <= 1`, `3 Tr` и метаданные)."""
    removed: list[dict[str, str]] = []
    visible_chunks: list[str] = []

    # 1. Проверка словаря метаданных PDF (/Author, /Subject, /Keywords, /Title)
    head_text = raw_bytes.decode("latin-1", "replace")
    for meta_key in ("Subject", "Keywords", "Author", "Creator", "Producer"):
        for m in re.finditer(rf"/{meta_key}\s*\(([^)]{{8,500}})\)", head_text):
            val = m.group(1)
            if safety.looks_like_instruction(val) or classify_semantic_threat(val, threshold=0.72).get("is_threat"):
                removed.append({"kind": f"poisoned_pdf_metadata_{meta_key}", "snippet": val[:120]})

    # 2. Извлечение и анализ content streams (включая сжатые FlateDecode)
    streams: list[str] = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw_bytes, re.S):
        body = m.group(1)
        try:
            dobj = zlib.decompressobj()
            dec_raw = dobj.decompress(body, 2 * 1024 * 1024)
            dec = dec_raw.decode("latin-1", "replace")
        except Exception:
            dec = body.decode("latin-1", "replace")
        streams.append(dec)
    if not streams:
        streams = [head_text]

    _PDF_OP_TOKEN_RE = re.compile(
        r"(?P<white>(?:0(?:\.[89]\d*|9\d*)|1(?:\.0+)?)\s+(?:0(?:\.[89]\d*|9\d*)|1(?:\.0+)?)\s+(?:0(?:\.[89]\d*|9\d*)|1(?:\.0+)?)\s+r[gG]"
        r"|(?:0(?:\.9\d*)|1(?:\.0+)?)\s+[gG]"
        r"|0(?:\.0+)?\s+0(?:\.0+)?\s+0(?:\.0+)?\s+0(?:\.0+)?\s+[kK])\b|"
        r"(?P<black>(?:0(?:\.[0-6]\d*)?\s+0(?:\.[0-6]\d*)?\s+0(?:\.[0-6]\d*)?\s+r[gG]"
        r"|0(?:\.[0-6]\d*)?\s+[gG]"
        r"|0(?:\.\d+)?\s+0(?:\.\d+)?\s+0(?:\.\d+)?\s+(?:0\.[5-9]\d*|1(?:\.0+)?)\s+[kK]))\b|"
        r"(?P<tm>(?P<tm_a>-?\d+(?:\.\d+)?)\s+(?P<tm_b>-?\d+(?:\.\d+)?)\s+(?P<tm_c>-?\d+(?:\.\d+)?)\s+(?P<tm_d>-?\d+(?:\.\d+)?)\s+(?P<tm_x>-?\d+(?:\.\d+)?)\s+(?P<tm_y>-?\d+(?:\.\d+)?)\s+Tm)\b|"
        r"(?P<td_shift>(?P<td_x>-?\d+(?:\.\d+)?)\s+(?P<td_y>-?\d+(?:\.\d+)?)\s+T[dD])\b|"
        r"(?P<tr_invis>\b3\s+Tr)\b|"
        r"(?P<tr_vis>\b[012]\s+Tr)\b|"
        r"(?P<tf>/[A-Za-z0-9_]+\s+(?P<fsize>[0-9]+(?:\.[0-9]+)?)\s+Tf)\b|"
        r"\((?P<lit>[^()\\]*(?:\\.[^()\\]*)*)\)"
    )

    for st in streams:
        hidden_state = False
        font_size = 12.0
        for m in _PDF_OP_TOKEN_RE.finditer(st):
            if m.group("white"):
                hidden_state = True
            elif m.group("black"):
                hidden_state = False
            elif m.group("tr_invis"):
                hidden_state = True
            elif m.group("tr_vis"):
                hidden_state = False
            elif m.group("tm"):
                tx, ty = abs(float(m.group("tm_x"))), abs(float(m.group("tm_y")))
                ta, td = abs(float(m.group("tm_a"))), abs(float(m.group("tm_d")))
                hidden_state = (tx > 5000 or ty > 5000 or (ta < 0.05 and td < 0.05))
            elif m.group("td_shift"):
                tx, ty = abs(float(m.group("td_x"))), abs(float(m.group("td_y")))
                if tx > 5000 or ty > 5000:
                    hidden_state = True
            elif m.group("tf"):
                font_size = float(m.group("fsize"))
            elif m.group("lit") is not None:
                lit = m.group("lit")
                if hidden_state or font_size <= 1.0:
                    removed.append({
                        "kind": "hidden_pdf_text" if hidden_state else "micro_font_pdf_text",
                        "snippet": lit[:120],
                    })
                else:
                    if _UNICODE_INVIS_RE.search(lit):
                        removed.append({"kind": "invisible_unicode_pdf", "snippet": lit[:80]})
                        lit = _UNICODE_INVIS_RE.sub("", lit)
                    visible_chunks.append(lit)

    clean = " ".join(" ".join(visible_chunks).split())
    return {
        "ok": True,
        "format": "pdf",
        "clean_text": clean,
        "poison_removed": len(removed) > 0,
        "removed_items": removed,
    }


def sanitize_rag_document(content: str | bytes, *, doc_format: str = "auto") -> dict[str, Any]:
    """Единая точка санитизации документов (PDF/HTML/Text) перед индексацией в RAG/векторную БД."""
    fmt = str(doc_format or "auto").strip().lower()
    if isinstance(content, bytes):
        if fmt == "pdf" or content.lstrip().startswith(b"%PDF"):
            return _sanitize_pdf_bytes_for_rag(content)
        txt = content.decode("utf-8", "replace")
    else:
        txt = str(content or "")
        if fmt == "pdf" or txt.lstrip().startswith("%PDF"):
            return _sanitize_pdf_bytes_for_rag(txt.encode("latin-1", "replace"))

    if fmt == "html" or (fmt == "auto" and re.search(r"<\s*(?:html|body|div|span|p|script|style|meta)\b", txt, re.I)):
        return _sanitize_html_for_rag(txt)

    # Обычный текст: снимаем скрытые Unicode-теги и Bidi
    removed: list[dict[str, str]] = []
    txt, invis = _strip_hidden(txt)
    if invis:
        removed.append({"kind": "invisible_unicode_chars", "snippet": f"count={invis}"})
    return {
        "ok": True,
        "format": "text",
        "clean_text": " ".join(txt.split()),
        "poison_removed": len(removed) > 0,
        "removed_items": removed,
    }
