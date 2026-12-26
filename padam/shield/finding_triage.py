# SPDX-License-Identifier: LicenseRef-PADAM-1.3
# -*- coding: utf-8 -*-
# Copyright (c) 2026 Maksim Valentinovich Galatin · CODE Eternal LLC
"""Разбор срабатываний сканера: 28 фильтров ложных тревог и 2 новых правила.

Правила отбора сняты с ручного чтения кода 28 открытых проектов (21.12.2026).
Ничего не теряется молча: отложенное срабатывание уходит в отдельный список с причиной.
"""

from __future__ import annotations

import re

from ..i18n import t

_TEST_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|e2e|examples?|docs?|fixtures|mocks?|demos?|benchmarks?|evals?|certora)/|[._-](?:test|spec|mock|проверка)s?\.|(?:^|/)test_|(?:^|/)conftest\.",
    re.I,
)
_VENDOR_RE = re.compile(
    r"(?:^|/)(?:third_party|public/js/libs|www/assets|static/vendor|bower_components|generated|gen|idl)/|"
    r"(?:^|/)(?:tinymce|ckeditor|codemirror|monaco-editor|ace-builds)/|"
    r"(?:^|/)bundle\.js$|\.pb\.go$",
    re.I,
)
_EMOJI_ZWJ_RE = re.compile("[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F]\u200d[\U0001F000-\U0001FAFF\u2600-\u27BF]")
_INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_SECRET_WORD_RE = re.compile(r"api_?key|secret|passw|token|private|mnemonic|seed|nonce|auth|session|signature|otp", re.I)
_DELAY_RE = re.compile(r"sleep|delay|jitter|backoff|user_?agent|retry|shuffle|heartbeat", re.I)
# T25: случайность для игры, картинки или научного расчёта узнаётся по форме вызова: номер из списка, монетка, генератор с
# заданным зерном. Рядом не должно быть ни секрета, ни денег, ни кода, ни номера: иначе находка остаётся на виду.
_PLAY_RANDOM_RE = re.compile(
    r"Math\.floor\s*\(\s*Math\.random\s*\(\s*\)\s*\*\s*(?:\(?\s*[\w.]+(?:\s*[-+]\s*[\w.]+){0,3}\s*\)?)\s*\)|Math\.random\s*\(\s*\)\s*(?:[<>]=?|-)\s*0?\.\d+|"
    r"\bnp\.random\.(?:RandomState|default_rng|seed)\s*\(|\brandom\.(?:seed|uniform|gauss|shuffle)\s*\(|\brandom\.choice\s*\(\s*\[\s*-?\d")
_RISKY_NEAR_RANDOM_RE = re.compile(
    r"api_?key|secret|passw|token|private|mnemonic|nonce|session|signature|otp|csrf|salt|cipher|encrypt|wallet|payment|payout|invoice|amount|balance|"
    r"coupon|promo|voucher|invite|referral|captcha|winner|lottery|raffle|prize|airdrop|uuid|hash|address|toString\s*\(|\bpin\b|\bcode\b|\bid\b|[a-z]Id\b|_id\b|"
    r"ключ|парол|токен|кошел|плат[её]ж|розыгрыш|приз|промокод|\bкод\b", re.I)
_BIG_NUMBER_RE = re.compile(r"\b\d{4,}\b|\b\d+e[3-9]\b")
# T26: адрес в перечне данных: вся строка — одна пара «поле: адрес», и таких строк в файле много.
_URL_ENTRY_RE = re.compile(r"^\s*(?:[\"']?[\w.-]+[\"']?\s*:\s*)?[\"']http://[^\"'\s]+[\"']\s*,?\s*$")
_URL_ENTRY_ALL_RE = re.compile(_URL_ENTRY_RE.pattern, re.M)
_URL_CHECK_RE = re.compile(r"(?:startswith|startsWith|includes|indexOf|replace|replaceAll|removeprefix|split)\s*\(\s*[\"']http://[\"']|[\"']http://[^\"']*[\"']\s+(?:not\s+)?in\s+\w+")
_CALL_WORD_RE = re.compile(r"rpc|api|webhook|callback|endpoint|gateway|\bpay|wallet|oauth|token", re.I)
_OWN_PAGE_FETCH_RE = re.compile(r"\bfetch\s*\(\s*[`\"']/(?!/)")
_OWN_JSON_RE = re.compile(r"json\.loads\s*\(\s*(?:json\.dumps\s*\(|(?:\w+\.)*\w+(?:\([^()]*\))?\.read_text\s*\(|(?:row|r|d|rec|record)\s*(?:\[|\.get\s*\()\s*[\"']\w+_json[\"'])")
_EVAL_DECL_RE = re.compile(r"^\s*(?:async\s+)?(?:public\s+|private\s+)?eval\s*\([^)]*\)\s*[:{]|\.\s*eval\s*\(\s*[A-Z_]{4,}|\bpattern\s*:\s*/|/\\b(?:eval|Function)")
_CONST_IMPORT_RE = re.compile(r"__import__\(\s*['\"][\w.]+['\"]\s*\)")
_GH_UNSAFE_RE = re.compile(r"github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit|commits)[\w.\[\]*]*\.(?:title|body|ref|message|label|name|email)\b|github\.head_ref")
_REQUEST_URL_RE = re.compile(r"\b(?:req|request|ctx\.request|searchParams)\b")
_HTML_CONST_RE = re.compile(r"\.innerHTML\s*=\s*(?:''|\"\"|``|'[^'$]*'|\"[^\"$]*\")\s*;?\s*$")
_HTTP_DOC_RE = re.compile(r"apache\.org/licenses|www\.gnu\.org|DTD |schemas?\.|/xmlns|docs\.|w3\.org", re.I)
_PEM_TEMPLATE_RE = re.compile(r"BEGIN [A-Z ]*PRIVATE KEY-----.{0,4}(?:\$\{|\{|%s|\"\s*\+)")
_PEM_HEADER_CHECK_RE = re.compile(
    r"(?:HasPrefix|startsWith|starts_with|Contains|includes|IndexOf|ReplaceAll|replace)\s*\([^)]*-----BEGIN [A-Z ]*KEY-----|"
    r"-----BEGIN [A-Z ]*KEY-----\s*[\"']\s*(?:[,);\]]|$)",
)
# Тело ключа может лежать в следующих строках массива или склейки: сама шапка в кавычках ещё не значит, что ключа нет.
_PEM_BODY_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/=]{24,}(?![A-Za-z0-9+/=])")
_MIGRATION_RE = re.compile(r"(?:^|/)(?:migrations?|migrate)/", re.I)
_SQL_DDL_RE = re.compile(
    r"\b(?:ALTER\s+TABLE|CREATE\s+(?:UNIQUE\s+)?(?:TABLE|INDEX)|DROP\s+(?:TABLE|INDEX)|TRUNCATE\s+TABLE|SET\s+LOCAL\s+statement_timeout)\b",
    re.I,
)
_SQL_BIND_RE = re.compile(r"=\s*(?:\?|\$\d+\b|:[A-Za-z_]\w*)|\bVALUES\s*\(\s*(?:\?|\$\d+|:[A-Za-z_])|db\.timestamp_placeholder\s*\(", re.I)
# Место подстановки по языку: Go — %s, JS — ${…}, Python — {имя}. Обычные скобки кода и словарь параметров не считаются.
_SQL_SLOT = {"OMEGA-GO-01": r"%[svdq]", "OMEGA-JS-03": r"\$\{[^}]*\}"}
_SQL_SLOT_PY = r"\{[A-Za-z_][^{}\n\"':]*\}"
_SQL_INPUT_RE = re.compile(
    r"\b(?:req|request|ctx\.(?:request|query|params)|searchParams|params)\b|\.URL\b|\.Query\(\)|FormValue\s*\(|PostForm\s*\(|"
    r"\bc\.(?:Query|Param|Params|PostForm|DefaultQuery)\s*\(|\binput\s*\(|sys\.argv", re.I)
_BEARER_ENV_CMP_RE = re.compile(r"===?\s*`Bearer\s+\$\{\s*(process\.env\.([A-Za-z0-9_]+))\s*\}`")
_APIKEY_BYPASS_RE = re.compile(r"if\s*\(\s*!\s*([A-Za-z_]*apiKey[A-Za-z_]*|[A-Za-z_]*authToken[A-Za-z_]*)\s*\)\s*\{")
_AUTH_MIDDLEWARE_CALL_RE = re.compile(r"\b\w*auth\w*middleware\w*\s*\(|\bverifyAuth\s*\(", re.I)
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


_RUST_NOISE_RE = re.compile(r"r(#*)\".*?\"\1|\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\[^']+|[^'\\\\\n])'|//[^\n]*|/\*.*?\*/", re.S)
_RUST_CFG_TEST_RE = re.compile(r"#\[cfg\(\s*(?:all\(\s*)?test\b[^\]]*\]")


def _sql_names_only(statement: str, slot: str) -> bool:
    """Все подстановки в запросе стоят на месте имени таблицы или столбца, а значения идут параметрами.

    Считается каждая подстановка: одно «= ?» рядом с «LIKE '%s'» запрос безопасным не делает.
    """
    q = r"[\"'`\[]?"
    names = (r"\b(?:FROM|INTO|UPDATE|TABLE|JOIN|INDEX|COLUMN|CONSTRAINT|EXISTS|REFERENCES|SCHEMA|TYPE|ON|RENAME|TO)\s+" + q + slot + r"[\"'`\]]?(?:\s*\.\s*" + q + slot + r"[\"'`\]]?)?"
             r"(?=\s|\(|\)|,|;|\"|'|`|$)")
    columns = r"\b(?:WHERE|AND|OR|SET)\s+" + q + slot + r"[\"'`\]]?\s*(?:=|<>|!=|<=|>=|<|>)\s*(?:\?|\$\d+|:[A-Za-z_]\w*)"
    rest = re.sub(columns, " ", re.sub(names, " ", statement, flags=re.I), flags=re.I)
    rest = re.sub(r"\bstatement_timeout\s*=\s*['\"]?" + slot, " ", rest, flags=re.I)
    return not re.search(slot, rest)


def _rust_test_lines(source: str) -> set[int]:
    """Вернуть множество номеров строк (1-based) внутри секций #[cfg(test)] в Rust-файле."""
    out: set[int] = set()
    # Строки, знаки и комментарии убираются до подсчёта скобок по всему файлу: «'{'» или многострочный r#"…"#
    # иначе сдвигают счёт, и боевой код после тестов уезжает в «тест».
    lines = _RUST_NOISE_RE.sub(lambda m: "\n" * m.group().count("\n"), source).splitlines()
    pending_test = False
    in_block = False
    depth = 0
    for idx, raw in enumerate(lines, 1):
        code = raw
        stripped = code.strip()
        if not in_block:
            mark = _RUST_CFG_TEST_RE.search(code)
            if mark:
                pending_test = True
                out.add(idx)
                code = code[mark.end():]
                stripped = code.strip()
                if not stripped:
                    continue
            if pending_test:
                out.add(idx)
                if not stripped or stripped.startswith("#["):
                    continue
                opens = code.count("{")
                closes = code.count("}")
                if opens > 0:
                    depth = opens - closes
                    if depth > 0:
                        in_block = True
                    pending_test = False
                elif stripped.endswith(";"):
                    pending_test = False
        else:
            out.add(idx)
            depth += code.count("{") - code.count("}")
            if depth <= 0:
                in_block = False
                depth = 0
    return out


def _reason(rule: str, text: str, around: str, context: str, source: str, sql_block: str = "",
            path: str = "", near: str = "") -> str | None:
    """Вернуть причину, по которой срабатывание не требует внимания, или None."""
    if rule == "OMEGA-001" and (_PEM_TEMPLATE_RE.search(text) or (_PEM_HEADER_CHECK_RE.search(text) and not _PEM_BODY_RE.search(sql_block or around))):
        return "T15: заголовок ключа или проверка формата PEM, самого ключа в коде нет"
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
    if rule in ("OMEGA-AST-06", "OMEGA-JS-04") and _PLAY_RANDOM_RE.search(text) and not _RISKY_NEAR_RANDOM_RE.search(near or around) \
            and not _BIG_NUMBER_RE.search(text) and not _RISKY_NEAR_RANDOM_RE.search(path.replace("\\", "/").rsplit("/", 1)[-1]):
        return "T25: случайность для игры, картинки или расчёта: рядом нет ни секрета, ни денег, ни кода"
    if rule == "OMEGA-018" and _URL_CHECK_RE.search(text):
        return "T26: адрес сравнивают с образцом, по нему не обращаются"
    if rule == "OMEGA-018" and _URL_ENTRY_RE.match(text) and not _CALL_WORD_RE.search(text) and len(_URL_ENTRY_ALL_RE.findall(source)) >= 20:
        return "T26: адрес в списке данных, а не обращение по нему"
    if rule == "OMEGA-HTTP-01" and _OWN_PAGE_FETCH_RE.search(text) and path.lower().endswith((".tsx", ".jsx", ".vue", ".svelte")):
        return "T27: страница обращается к своему же сайту, ждёт браузер, а не сервер"
    if rule == "OMEGA-AST-04" and _OWN_JSON_RE.search(text):
        return "T28: свой файл или своя запись базы, а не данные от посторонних"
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
    sql_win = sql_block or around
    if rule == "OMEGA-JS-03" and not _REQUEST_URL_RE.search(sql_win):
        if (re.search(r"\$\d", text) or "ADD COLUMN" in text) and not _SLOT_RE.search(_SQL_NAME_SLOT_RE.sub("", text)):
            return "T20: подставляется имя таблицы или столбца, значения идут параметрами"
    if rule in ("OMEGA-GO-01", "OMEGA-JS-03", "OMEGA-AST-08", "OMEGA-PY-14") and not _SQL_INPUT_RE.search(sql_win):
        # Запрос в несколько строк смотрим целиком, однострочный — только его строку: соседний запрос ничего не доказывает.
        one_line = text.count('"') + text.count("`") >= 2 and '"""' not in text
        statement = re.sub(r"\{db\.timestamp_placeholder\([^)]*\)\}", ":_ts", text if one_line else sql_win)
        slot = _SQL_SLOT.get(rule, _SQL_SLOT_PY)
        glued = re.search(r"[\"'`]\s*\+\s*[A-Za-z_]|[A-Za-z_\])]\s*\+\s*[\"'`]|[\"']\s*%\s*[(A-Za-z_]", statement)
        if not glued and re.search(slot + "|:_ts", statement) and _sql_names_only(statement, slot):
            if _SQL_DDL_RE.search(statement) or _MIGRATION_RE.search(path.replace("\\", "/")):
                return "T20: DDL-миграция схемы, подставляются только имена таблиц и столбцов"
            if _SQL_BIND_RE.search(sql_win):
                return "T20: в SQL подставляется имя таблицы или столбца, значения переданы параметрами"
    if rule == "OMEGA-JS-01" and "Function (" in text and not re.search(r"\beval\s*\(|new\s+Function|dangerously", text):
        return "T21: слово Function в обычном тексте"
    if rule == "OMEGA-JS-01" and "dangerouslySetInnerHTML" in text and "ld+json" in around:
        return "T22: разметка для поисковиков, а не ввод пользователя"
    if rule == "OMEGA-AST-05" and "timeout" in around and "https://" in source:
        return "T18: у запроса задано время ожидания"
    if re.match(r"^\s*(?:import\s+|from\s+[\w.]+\s+import\s+|type\s+\w+|interface\s+\w+)", text or ""):
        return "T23: строка импорта или объявления типа, а не исполняемый вызов"
    if rule in ("OMEGA-AST-05", "OMEGA-AST-09", "OMEGA-HTTP-01") and "httpx." in text and "timeout=None" not in text:
        return "T24: httpx уже имеет встроенный таймаут 5 с по умолчанию"
    return None


def new_findings(source: str, path: str, make) -> list[dict]:
    """Правила логического обхода входа и искажения сумм через float."""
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
        mb = _BEARER_ENV_CMP_RE.search(stripped)
        if mb:
            env_expr = mb.group(1)
            prev_win = "\n".join(lines[max(0, i - 10):i + 1])
            if not re.search(rf"!\s*{re.escape(env_expr)}|if\s*\(\s*{re.escape(env_expr)}", prev_win):
                out.append(make("OMEGA-AUTH-06", path, i + 1, f"сравнение с Bearer ${{{env_expr}}} без проверки на пустой env", NEW_RULES, _FIX))
        mk = _APIKEY_BYPASS_RE.search(stripped)
        if mk:
            var_name = mk.group(1)
            block = "\n".join(lines[i + 1:i + 10])
            before = "\n".join(lines[max(0, i - 6):i])
            # Ключ проверяют ниже или он уже результат проверки — обхода нет.
            later = re.search(rf"\b{re.escape(var_name)}\b", "\n".join(lines[i + 1:i + 60]))
            checked = re.search(rf"\b{re.escape(var_name)}\s*=[^\n]*(?:valid|verif|check|authenticat)", before, re.I)
            if _AUTH_MIDDLEWARE_CALL_RE.search(block) and not re.search(r"\belse\b", block) and not later and not checked:
                out.append(make("OMEGA-AUTH-06", path, i + 1, f"auth middleware вызывается только при пустом «{var_name}»", NEW_RULES, _FIX))
        if _AMOUNT_EXP_RE.search(text):
            out.append(make("OMEGA-AMT-01", path, i + 1, "умножение на 1e18 и toString()", NEW_RULES, _FIX))
    return out


def make_new(rule: str, path: str, line: int, detail: str, rules: dict, fixes: dict) -> dict:
    severity, text = rules[rule]
    return {"rule_id": rule, "severity": severity, "file": path, "line": line, "message": f"{text} ({detail})", "remediation": fixes[rule]}


def triage(findings: list[dict], source: str, path: str) -> tuple[list[dict], list[dict]]:
    """Разделить срабатывания одного файла на «смотреть» и «отложено с причиной»."""
    context = file_context(path, source)
    rust_tests = _rust_test_lines(source) if path.lower().endswith(".rs") else set()
    lines = source.splitlines()
    keep: list[dict] = []
    aside: list[dict] = []
    unwraps: list[dict] = []
    merged = list(findings) + (new_findings(source, path, make_new) if context == "prod" else [])
    for item in merged:
        lineno = item["line"]
        n = lineno - 1
        text = lines[n] if 0 <= n < len(lines) else ""
        around = "\n".join(lines[max(0, n - 2):n + 3])
        sql_block = "\n".join(lines[max(0, n - 2):n + 8])
        near = "\n".join(lines[max(0, n - 6):n + 7])
        eff_context = "test" if (context == "prod" and lineno in rust_tests) else context
        why = _reason(item["rule_id"], text, around, eff_context, source, sql_block=sql_block, path=path, near=near)
        if why:
            aside.append({**item, "context": eff_context, "triage_reason": why})
        elif item["rule_id"] == "OMEGA-RS-02":
            unwraps.append(item)
        else:
            keep.append({**item, "context": eff_context})
    if unwraps:
        first = unwraps[0]
        keep.append({**first, "severity": "medium", "context": context, "message": first["message"] + t(f" — всего в файле: {len(unwraps)}", f" — {len(unwraps)} in this file")})
        aside.extend({**u, "context": context, "triage_reason": "T17: повтор .unwrap()/.expect() в том же файле"} for u in unwraps[1:])
    return keep, aside
