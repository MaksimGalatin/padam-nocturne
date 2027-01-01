# SPDX-License-Identifier: LicenseRef-PADAM-1.3
# -*- coding: utf-8 -*-
# Copyright (c) 2026 Maksim Valentinovich Galatin · CODE Eternal LLC
"""Проверка сайта или приложения по списку из 23 пунктов базовой защиты.

Каждый пункт связан с правилами сканера. Новые правила OMEGA-CHK-* закрывают пункты, которых раньше не было.
Правило указывает место для чтения человеком и не является доказательством уязвимости.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from ..safety import _PATTERNS as _SECRET_PATTERNS, strong_secret
from .finding_triage import file_context, triage


def _strict_pairs_hook(pairs: list[tuple[str, object]]) -> dict:
    """Повторяющийся ключ в JSON — ошибка, а не «победил последний»."""
    obj: dict = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def _strict_constant_hook(token: str):
    raise ValueError(f"Non-finite JSON constant: {token!r}")


# Чего бесплатный сканер PADAM не смотрит. Пункт с такими правилами не называется чистым: «проверено частично».
_OWN_RULES = frozenset({"OMEGA-001", "OMEGA-009", "OMEGA-018", "OMEGA-AUTH-06"})

EN = {
    "OMEGA-CHK-01": ("The endpoint changes data, but no login check is visible in the file.", "Check the login before any write, or mark the endpoint as public on purpose."),
    "OMEGA-CHK-02": ("An access key or password is written in the code.", "Move it to an environment variable and replace the key: anyone who saw the code has it."),
    "OMEGA-CHK-03": ("The database is open wider than it needs to be.", "Close the database port, enable RLS and per-user access rules."),
    "OMEGA-CHK-05": ("A password is stored or compared in plain text.", "Store only a hash: argon2, scrypt or bcrypt with a separate salt."),
    "OMEGA-CHK-06": ("Request data is used without a visible server-side check.", "Describe the expected fields with a schema and reject the rest."),
    "OMEGA-CHK-08": ("A failed login is not logged anywhere.", "Log failed logins without the password itself."),
    "OMEGA-CHK-09": ("An admin endpoint without a visible permission check.", "Check the role on the server at the start of every admin endpoint."),
    "OMEGA-CHK-11": ("A secret has a fallback value right in the code.", "Remove the fallback: the app must not start without the secret."),
    "OMEGA-CHK-12": ("Login, sign-up or password reset without a rate limit.", "Limit attempts per address and per account."),
    "OMEGA-CHK-13": ("Any website can call the API together with the user's cookies.", "List the allowed origins instead of '*' or reflecting Origin."),
    "OMEGA-CHK-14": ("A password reset link that never expires.", "Add an expiry and invalidate the link after first use."),
    "OMEGA-CHK-15": ("File upload without a type or size limit.", "Check the size and the real file type on the server."),
    "OMEGA-CHK-16": ("The price or amount is taken from the buyer's request.", "Take the price from your own database by product id."),
    "OMEGA-CHK-17": ("Source maps are enabled for the production site.", "Disable source maps or close access to them."),
    "OMEGA-CHK-18": ("A dependency with a known vulnerability.", "Update the package to the fixed version and rerun the tests."),
    "OMEGA-CHK-19": ("A package is listed in dependencies but not found in the code.", "Check the package by hand and remove it if it is not needed."),
    "OMEGA-AUTH-06": ("The login check switches itself off when the secret is not set: the request passes instead of being refused.", "Without the secret, refuse access or do not start the service."),
    "OMEGA-AMT-01": ("An amount becomes a string through a float: large values turn into something like 1e+21.", "Count amounts in whole minimal units (BigInt, parseUnits with token decimals)."),
    "OMEGA-001": ("A private key or secret is stored or logged in plain text.", "Move it to a secret store and rotate the key."),
    "OMEGA-009": ("Plain HTTP or an unchecked RPC address.", "Use HTTPS and a list of allowed addresses."),
    "OMEGA-018": ("HTTP redirects are allowed while authorization headers are sent.", "Forbid redirects for authorized requests."),
    "OMEGA-CHK-20": ("A file with secrets or a database copy is inside the project.", "Remove the file from the project and its history, rotate the keys in it."),
    "OMEGA-CHK-10": ("A database query is built by joining text with a variable.", "Pass values as query parameters; take table and column names from a fixed list."),
    "OMEGA-CHK-24": ("Any website can read the answers of this API.", "Fine for public data only. Otherwise list the allowed addresses instead of \"*\"."),
    "OMEGA-CHK-25": ("Debug mode is switched on in the code.", "Switch debug on only through an environment variable, off by default."),
}
TITLES_EN = (
    "User login", "API keys are hidden", "Database is closed", "HTTPS", "Passwords are hashed", "Forms are checked on the server",
    "Protection from foreign scripts", "Suspicious activity is logged", "Admin endpoints are closed", "Parameters in database queries",
    "Environment variables", "Rate limits", "CORS settings", "Password reset link expiry", "File uploads", "Prices are checked on the server",
    "Debug is off", "Vulnerable dependencies", "Unused packages", "Exposed files", "Secrets in Git history", "Rotation of leaked keys", "Full review and report",
)

CHK_RULES = {
    "OMEGA-CHK-01": ("medium", "Адрес меняет данные, а признаков проверки входа в файле нет."),
    "OMEGA-CHK-02": ("high", "Ключ доступа или пароль записан прямо в коде."),
    "OMEGA-CHK-03": ("high", "База данных открыта шире, чем нужно."),
    "OMEGA-CHK-05": ("high", "Пароль сохраняется или сравнивается открытым текстом."),
    "OMEGA-CHK-06": ("low", "Данные запроса берутся без видимой проверки на сервере."),
    "OMEGA-CHK-08": ("low", "Неудачный вход никуда не записывается."),
    "OMEGA-CHK-09": ("high", "Админский адрес без признаков проверки прав."),
    "OMEGA-CHK-11": ("high", "У секрета есть запасное значение прямо в коде."),
    "OMEGA-CHK-12": ("medium", "Вход, регистрация или сброс пароля без ограничения частоты."),
    "OMEGA-CHK-13": ("high", "Любой сайт может обращаться к API вместе с cookie пользователя."),
    "OMEGA-CHK-14": ("medium", "Ссылка сброса пароля без срока действия."),
    "OMEGA-CHK-15": ("medium", "Загрузка файла без ограничения типа или размера."),
    "OMEGA-CHK-16": ("high", "Цена или сумма берётся из запроса покупателя."),
    "OMEGA-CHK-17": ("low", "Карты исходного кода включены для рабочего сайта."),
    "OMEGA-CHK-18": ("high", "Зависимость с известной уязвимостью."),
    "OMEGA-CHK-19": ("low", "Пакет указан в зависимостях, но в коде не найден."),
    "OMEGA-CHK-20": ("high", "Файл с секретами или копией базы лежит в проекте."),
    "OMEGA-CHK-10": ("high", "Запрос к базе собирается склейкой текста с переменной."),
    "OMEGA-CHK-24": ("low", "Любой сайт может читать ответы этого API."),
    "OMEGA-CHK-25": ("medium", "Режим отладки включён прямо в коде."),
}
FIXES = {
    "OMEGA-CHK-01": "Проверяйте вход до любой записи или отметьте адрес как открытый намеренно.",
    "OMEGA-CHK-03": "Закройте порт базы, включите RLS и правила доступа по пользователю.",
    "OMEGA-CHK-05": "Храните только хеш: argon2, scrypt или bcrypt с отдельной солью.",
    "OMEGA-CHK-06": "Опишите ожидаемые поля схемой и отклоняйте остальное.",
    "OMEGA-CHK-08": "Пишите неудачные входы в журнал без самого пароля.",
    "OMEGA-CHK-09": "Проверяйте роль на сервере в начале каждого админского адреса.",
    "OMEGA-CHK-11": "Уберите запасное значение: без секрета приложение не должно запускаться.",
    "OMEGA-CHK-12": "Ограничьте число попыток по адресу и по учётной записи.",
    "OMEGA-CHK-13": "Перечислите разрешённые адреса вместо «*» и отражения Origin.",
    "OMEGA-CHK-14": "Добавьте срок действия и гасите ссылку после первого использования.",
    "OMEGA-CHK-15": "Проверяйте размер и настоящий тип файла на сервере.",
    "OMEGA-CHK-16": "Берите цену из своей базы по идентификатору товара.",
    "OMEGA-CHK-17": "Отключите карты исходного кода или закройте к ним доступ.",
    "OMEGA-CHK-18": "Обновите пакет до исправленной версии и повторите тесты.",
    "OMEGA-CHK-19": "Проверьте пакет вручную и удалите, если он не нужен.",
    "OMEGA-CHK-20": "Удалите файл из проекта и истории, ключи из него замените.",
    "OMEGA-CHK-02": "Перенесите в переменную окружения и замените ключ: его знает каждый, кто видел код.",
    "OMEGA-CHK-10": "Передавайте значения параметрами запроса, имена таблиц и столбцов берите из готового списка.",
    "OMEGA-CHK-24": "Годится только для открытых данных. Иначе перечислите разрешённые адреса вместо «*».",
    "OMEGA-CHK-25": "Включайте отладку только переменной окружения, по умолчанию она выключена.",
}

CHECKLIST = (
    (1, "Вход пользователей", ("OMEGA-CHK-01", "OMEGA-AUTH-01", "OMEGA-AUTH-04", "OMEGA-AUTH-06")),
    (2, "Ключи API спрятаны", ("OMEGA-CHK-02", "OMEGA-001", "OMEGA-ENT-01", "OMEGA-CFG-01", "OMEGA-WEB-03", "OMEGA-AUTH-05")),
    (3, "База данных закрыта", ("OMEGA-CHK-03",)),
    (4, "HTTPS", ("OMEGA-018", "OMEGA-009")),
    (5, "Пароли хешируются", ("OMEGA-CHK-05", "OMEGA-CRYPTO-03")),
    (6, "Формы проверяются на сервере", ("OMEGA-CHK-06", "OMEGA-API-01")),
    (7, "Защита от чужих скриптов", ("OMEGA-JS-01", "OMEGA-JS-08", "OMEGA-JS-09", "OMEGA-WEB-04")),
    (8, "Подозрительное записывается", ("OMEGA-CHK-08",)),
    (9, "Админские адреса закрыты", ("OMEGA-CHK-09",)),
    (10, "Параметры в запросах к базе", ("OMEGA-CHK-10", "OMEGA-AST-08", "OMEGA-JS-03", "OMEGA-DB-01", "OMEGA-GO-01")),
    (11, "Переменные окружения", ("OMEGA-CHK-11",)),
    (12, "Ограничение частоты", ("OMEGA-CHK-12",)),
    (13, "Настройки CORS", ("OMEGA-CHK-13", "OMEGA-CHK-24", "OMEGA-WEB-02")),
    (14, "Срок ссылки сброса пароля", ("OMEGA-CHK-14",)),
    (15, "Загрузка файлов", ("OMEGA-CHK-15", "OMEGA-FS-01")),
    (16, "Цены сверяются на сервере", ("OMEGA-CHK-16",)),
    (17, "Отладка выключена", ("OMEGA-INFRA-04", "OMEGA-CHK-17", "OMEGA-CHK-25")),
    (18, "Уязвимые зависимости", ("OMEGA-CHK-18",)),
    (19, "Неиспользуемые пакеты", ("OMEGA-CHK-19",)),
    (20, "Открытые файлы", ("OMEGA-CHK-20",)),
    (21, "Секреты в истории Git", ("OMEGA-GIT-01",)),
    (22, "Замена утёкших ключей", ()),
    (23, "Полный обзор и отчёт", ()),
)

_I = re.I
_CODE_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py")
_AUTH_RE = re.compile(r"session|authoriz|authentic|verify\w*\(|requireUser|requireAuth|requireAdmin|isAdmin|currentUser|current_user|getUser|login_required|Depends\(|CRON_SECRET|signature|hmac|x-api-key|api_?key|bearer|владел|секрет|войд|сесси|админ", _I)
_MUTATES_RE = re.compile(r"\.(?:create|insert|update|upsert|delete|deleteMany|save|findOneAndUpdate|updateOne|insertOne|deleteOne)\s*\(|\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b")
_JS_HANDLER_RE = re.compile(r"export\s+(?:async\s+function|const)\s+(?:POST|PUT|PATCH|DELETE)\b|\b(?:app|router|server)\.(?:post|put|patch|delete)\s*\(\s*['\"`]")
_PY_HANDLER_RE = re.compile(r"@\w+\.(?:post|put|patch|delete)\s*\(|@\w+\.route\([^)]*methods\s*=\s*\[[^\]]*(?:POST|PUT|DELETE)")
_PUBLIC_RE = re.compile(r"login|signin|sign-in|register|signup|sign-up|webhook|ipn|health|contact|subscribe|newsletter|oauth|/auth/(?:callback|session|csrf|\[)|callback|reset-?password|password-?reset|forgot|logout|track|analytics|scan|public", _I)
_AUTH_PATH_RE = re.compile(r"(?:^|/)(?:[\w.-]*)(?:login|signin|sign-in|register|signup|sign-up|forgot|reset-password|resetpassword|send-code|otp)[\w.-]*(?:/|\.)", _I)
_ADMIN_PATH_RE = re.compile(r"(?:^|/)(?:api|routes?|pages)/(?:[^/]+/)*admin(?:/|\.)", _I)
_RATE_RE = re.compile(r"rate.?limit|limiter|throttle|slowapi|429|too many|captcha|лимит|предел", _I)
_LOG_RE = re.compile(r"\blog(?:ger|ging)?\b|console\.(?:warn|error|log|info)|audit|sentry|журнал", _I)
_VALID_RE = re.compile(r"\bzod\b|\bz\.object|safeParse|\bjoi\b|\byup\b|ajv|express-validator|class-validator|superstruct|valibot|validate|sanitiz|typeof\s|BaseModel|pydantic|marshmallow|isinstance\(|String\(|Number\(|parseInt|\.slice\(|провер|срез", _I)
_BODY_RE = re.compile(r"\breq(?:uest)?\.body\b|await\s+req(?:uest)?\.json\(\)|request\.(?:get_json|json|form)\b")
_HASH_RE = re.compile(r"hash|bcrypt|scrypt|argon2|pbkdf2|verify_password|check_password|passlib", _I)
_PLAIN_CMP_RE = re.compile(r"\b(?:user|account|row|record|found|u|db_user)\w*(?:\.|\[['\"])password(?:['\"]\])?\s*(?:===?|!==?)\s*(?!null|undefined|None|''|\"\")[\w.\[\]'\"]+|\bpassword\s*(?:===?|!==?)\s*(?:user|account|row|record|found)\w*(?:\.|\[['\"])password")
_PLAIN_SAVE_RE = re.compile(r"\.(?:create|insertOne|insert|save)\s*\([^;]{0,300}?\bpassword\s*(?::\s*(?:req(?:uest)?\.body\.password|body\.password|password)\b|,|\})", re.S)
_FALLBACK_RE = re.compile(
    r"process\.env\.(\w*(?:SECRET|PRIVATE_KEY|API_KEY|TOKEN|PASSWORD|PASSPHRASE)\w*)\s*(?:\|\||\?\?)\s*['\"`]([^'\"`$]{4,})['\"`]"
    r"|os\.(?:environ\.get|getenv)\(\s*['\"](\w*(?:SECRET|PRIVATE_KEY|API_KEY|TOKEN|PASSWORD)\w*)['\"]\s*,\s*['\"]([^'\"]{4,})['\"]"
)
_FALLBACK_OK_RE = re.compile(r"^(?:https?://|/|\.|none$|null$|undefined$|\*+$)", _I)
_CORS_PY_RE = re.compile(r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]")
_CORS_JS_RE = re.compile(r"\bcors\s*\(\s*\{[^}]*\borigin\s*:\s*(?:true|['\"]\*['\"])[^}]*\}", re.S)
_EXPIRY_RE = re.compile(r"expir|expires|\bttl\b|maxAge|max_age|\bexp\b|setex|valid_until|срок", _I)
_RESET_RE = re.compile(r"reset[_-]?(?:password[_-]?)?token|password[_-]?reset|forgot[_-]?password", _I)
_UPLOAD_RE = re.compile(r"\bmulter\s*\(|\bUploadFile\b|request\.files\b|\bformidable\s*\(|\bnew\s+Busboy|\.arrayBuffer\(\)[^\n]*(?:write|put|upload)|formData\(\)[\s\S]{0,400}\.get\(\s*['\"](?:file|image|photo|avatar|document)")
_SIZE_RE = re.compile(r"\.size\b|fileSize|maxFileSize|max_size|MAX_(?:FILE|UPLOAD|BYTES)\w*|content-length|limits\s*:|MAX_CONTENT_LENGTH|byteLength", _I)
_TYPE_RE = re.compile(r"mimetype|content_type|\.type\b|fileFilter|allowedTypes|allowed_types|ALLOWED_EXT\w*|magic|endswith\(|extname", _I)
_PAY_PATH_RE = re.compile(r"checkout|payment|/pay/|/pay\.|order|purchase|charge|invoice|billing", _I)
_PRICE_RE = re.compile(r"\b(?:amount|price|total|unit_amount|price_amount)\s*:\s*(?:Number\(\s*)?(?:req(?:uest)?\.body|body|data)\.(?:amount|price|total)\b|\b(?:amount|price|total)\s*=\s*(?:float\(\s*)?request\.(?:json|form)(?:\.get\(|\[)\s*['\"](?:amount|price|total)")
_PRICE_OK_RE = re.compile(r"donat|tip\b|top.?up|deposit|пожертв", _I)
_MAPS_RE = re.compile(r"productionBrowserSourceMaps\s*:\s*true")
_DB_OPEN = (
    (re.compile(r"allow\s+(?:read|write|create|update|delete)[\w\s,]*:\s*if\s+true"), "правило Firebase разрешает всем"),
    (re.compile(r"['\"]\.(?:read|write)['\"]\s*:\s*(?:true|['\"]true['\"])"), "правило Firebase разрешает всем"),
    (re.compile(r"DISABLE\s+ROW\s+LEVEL\s+SECURITY", _I), "защита строк отключена"),
    (re.compile(r"^\s*host\s+\S+\s+\S+\s+(?:0\.0\.0\.0/0|::/0)\s+(?:trust|password|md5)", re.M), "PostgreSQL принимает подключения отовсюду"),
    (re.compile(r"^\s*-\s*['\"]?(?:0\.0\.0\.0:)?(?:5432|3306|27017|6379|9200):(?:5432|3306|27017|6379|9200)['\"]?\s*$", re.M), "порт базы открыт наружу контейнера"),
)
_DB_FILES = (".rules", ".sql", "pg_hba.conf", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml", "database.rules.json")
_LEAK_NAME_RE = re.compile(r"^(?:\.env(?:\.(?:local|production|prod|staging))?|id_rsa|id_ed25519|.*\.(?:pem|p12|pfx|keystore|jks)|(?:dump|backup|db|database)[\w.-]*\.(?:sql|sqlite|db|zip|tar|gz|bak)|serviceAccount(?:Key)?\.json)$", _I)
# Известные виды ключей берём из маскировки памяти; JWT и Bearer в коде сайта часто открытые, поэтому не берём.
_KEY_KINDS = tuple((name, rx) for name, rx in _SECRET_PATTERNS if name not in ("jwt", "bearer_token"))
_KEY_NAME_RE = re.compile(r"\b(\w*(?:SECRET|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|TOKEN|PASSWORD|PASSWD)\w*)['\"]?\s*(?::\s*(?:str|string)\s*)?[:=]\s*['\"`]([^'\"`\s$]{12,200})['\"`]", _I)
_KEY_PLACEHOLDER_RE = re.compile(r"your|example|sample|placeholder|change.?me|xxxx|\*{3}|dummy|fake|redacted|<|\{|^(?:https?|/)|test", _I)
_KEY_PUBLIC_RE = re.compile(r"public|publishable|anon|site_?key|csrf|_id$|_name$|_url$|_path$|header|cookie|label|placeholder|type$", _I)
_SQL = r"(?:SELECT\s[^'\"`]{0,400}?\sFROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM)\s"
_CALL = r"(?:execute|executemany|executescript|query|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*(?:<[^>()]{0,80}>)?\s*\(\s*(?:text\(\s*)?"
# Переменная стоит на месте значения. Имя таблицы или столбца из кода при значениях в параметрах — не находка.
_AT_VALUE = r"(?:[=<>(,]|\b(?:LIKE|ILIKE|IN|VALUES|LIMIT|OFFSET|BETWEEN)\b)\s*\(?\s*['\"%]{0,3}"
_SQL_JOIN = (
    # Заглавные имена (постоянные) и join(...) из знаков вопроса пропускаем.
    re.compile(_CALL + r"[rR]?[fF][rR]?(\"\"\"|\"|')\s*" + _SQL + r"(?:(?!\1)[\s\S]){0,600}?" + _AT_VALUE + r"\{(?!\{|[A-ZА-ЯЁ_]+\}|[^}\n]*join\()"),
    re.compile(_CALL + r"`\s*" + _SQL + r"[^`]{0,600}?" + _AT_VALUE + r"\$\{(?![A-ZА-ЯЁ_]+\}|[^}\n]*(?:join\(|\.length|\bi(?:dx)?\b))"),
    re.compile(_CALL + r"(\"|')\s*" + _SQL + r"(?:(?!\1)[^\n]){0,400}\1\s*(?:\+\s*[A-Za-z_]|%\s*[A-Za-z_(]|\.format\()"),
)
_SQL_JS_VALUE_RE = re.compile(_AT_VALUE + r"\$\{(?![A-ZА-ЯЁ_]+\}|[^}\n]*(?:join\(|\.length|\bi(?:dx)?\b))")
_SQL_JS_END_RE = re.compile(r"`\s*[,)]")
_SQL_HARMLESS_RE = re.compile(
    r"[^}?\n]*\?\s*\d+\s*:\s*\d+\s*\}"                       # LIMIT ${short ? 24 : 12}: оба числа записаны в коде
    r"|[\w.]+\}\s*\)\s*(?:=|<|>|!=|\bIN\b|\bI?LIKE\b|\bIS\b)", _I)   # lower(${column}) = $1: имя столбца
_SQL_COLUMNS_RE = re.compile(r"INSERT\s+INTO\s+\S+\s*\(\s*\$\{$", _I)     # INSERT INTO t (${columns})


def _sql_joined(source: str, m: re.Match) -> bool:
    """Есть ли в запросе подстановка на месте значения. Числа из кода и имена столбцов значениями не считаются."""
    if not m.group(0).endswith("${"):
        return True
    end = _SQL_JS_END_RE.search(source, m.end())
    stop = min(end.start() if end else len(source), m.start() + 1500)
    start = m.start()
    for v in _SQL_JS_VALUE_RE.finditer(source, m.start(), max(stop, m.end())):
        if not _SQL_HARMLESS_RE.match(source, v.end()) and not _SQL_COLUMNS_RE.search(source[start:v.end()]):
            return True
    return False


_WEAK_HASH_RE = re.compile(r"(?:md5|sha1)\s*\([^)\n]{0,60}passw|createHash\(\s*['\"](?:md5|sha1)['\"]\s*\)\s*\.update\(\s*[\w.]{0,40}passw", _I)
_CORS_ANY_RE = re.compile(r"Access-Control-Allow-Origin['\"]?\s*\]?\s*[,:=]\s*(?:value\s*:\s*)?['\"]\*['\"]|\bcors\(\s*\)|\bCORS\(\s*app\s*\)")
_DEBUG_RE = re.compile(r"\.run\([^)\n]{0,200}\bdebug\s*=\s*True|\b(?:Flask|FastAPI|Starlette)\([^)\n]{0,200}\bdebug\s*=\s*True|^DEBUG\s*=\s*True\b|\bapp\.debug\s*=\s*True|\bconfig\[['\"]DEBUG['\"]\]\s*=\s*True", re.M)
_ROUTE_RE = re.compile(r"@\w+\.(?:route|get|post|put|patch|delete)\(\s*['\"]([^'\"]*)['\"]|\b(?:app|router|server)\.(?:get|post|put|patch|delete|all)\(\s*['\"`]([^'\"`]*)['\"`]")
_FILE_GUARD_RE = re.compile(r"before_request|dependencies\s*=\s*\[|\b(?:app|router|server)\.use\([^\n]*(?:auth|admin|session|guard)", _I)
_SKIP = frozenset({"node_modules", ".git", "dist", "build", ".next", "venv", ".venv", "vendor", "__pycache__", "coverage", "target"})
_PIN_RE = re.compile(r"^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?==([A-Za-z0-9][\w.!+-]*)")
_TOOL_PKG_RE = re.compile(r"^@types/|eslint|prettier|typescript|babel|webpack|vite|jest|vitest|mocha|tailwind|postcss|autoprefixer|husky|lint|ts-node|tsx|nodemon|rimraf|turbo|sass|sharp|encoding|bufferutil|react-dom|-loader$|plugin|preset|^pg$|core-js")


def _finding(rule: str, path: str, line: int, detail: str) -> dict:
    severity, text = CHK_RULES[rule]
    return {"rule_id": rule, "severity": severity, "file": path, "line": line, "message": f"{text} ({detail})", "remediation": FIXES[rule]}


def _line_of(source: str, pos: int) -> int:
    return source.count("\n", 0, pos) + 1


def scan_web_file(source: str, path: str) -> list[dict]:
    """Проверить один файл кода по правилам OMEGA-CHK-*."""
    p = path.replace("\\", "/")
    out: list[dict] = []

    def add(rule: str, pos: int, detail: str) -> None:
        out.append(_finding(rule, path, _line_of(source, pos), detail))

    name = p.rsplit("/", 1)[-1].lower()
    if name.endswith(_DB_FILES):
        for pattern, detail in _DB_OPEN:
            m = pattern.search(source)
            if m:
                add("OMEGA-CHK-03", m.start(), detail)
        return out
    if not name.endswith(_CODE_EXT) or name.endswith(".d.ts"):
        return out

    m = _MAPS_RE.search(source)
    if m:
        add("OMEGA-CHK-17", m.start(), "productionBrowserSourceMaps: true")
    for m in _FALLBACK_RE.finditer(source):
        env, value = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        if not _FALLBACK_OK_RE.search(value) and "PUBLIC" not in env and not env.upper().endswith(("_PATH", "_FILE", "_URL", "_NAME")):
            add("OMEGA-CHK-11", m.start(), env)
    m = _PLAIN_CMP_RE.search(source)
    if m and not _HASH_RE.search(source):
        add("OMEGA-CHK-05", m.start(), "сравнение пароля без хеша")
    m = _PLAIN_SAVE_RE.search(source)
    if m and not _HASH_RE.search(source):
        add("OMEGA-CHK-05", m.start(), "сохранение пароля без хеша")
    m = _CORS_PY_RE.search(source)
    if m and re.search(r"allow_credentials\s*=\s*True", source):
        add("OMEGA-CHK-13", m.start(), "allow_origins=['*'] вместе с cookie")
    m = _CORS_JS_RE.search(source)
    if m and re.search(r"credentials\s*:\s*true", m.group(0)):
        add("OMEGA-CHK-13", m.start(), "origin для всех вместе с cookie")
    elif not m and (m := _CORS_ANY_RE.search(source)):
        add("OMEGA-CHK-24", m.start(), "адрес «*»")
    m = _WEAK_HASH_RE.search(source)
    if m:
        add("OMEGA-CHK-05", m.start(), "md5 и sha1 подбираются за секунды")
    m = _DEBUG_RE.search(source)
    if m:
        add("OMEGA-CHK-25", m.start(), "debug")
    for rx in _SQL_JOIN:
        for m in rx.finditer(source):
            if _sql_joined(source, m):
                add("OMEGA-CHK-10", m.start(), "SQL")
    # В сообщение идёт только вид ключа или имя переменной: само значение в отчёт не попадает.
    seen: set[int] = set()
    for kind, rx in _KEY_KINDS:
        for m in rx.finditer(source):
            line = _line_of(source, m.start())
            # sk-SK-… — ещё и название голоса озвучки; в настоящем ключе всегда есть цифры.
            if kind == "openai_key" and not re.search(r"\d", m.group(0)):
                continue
            if line not in seen and not _KEY_PLACEHOLDER_RE.search(m.group(0)):
                seen.add(line)
                add("OMEGA-CHK-02", m.start(), kind)
    for m in _KEY_NAME_RE.finditer(source):
        line = _line_of(source, m.start())
        if line not in seen and strong_secret(m.group(2), 12) and not _KEY_PLACEHOLDER_RE.search(m.group(2)) and not _KEY_PUBLIC_RE.search(m.group(1)):
            seen.add(line)
            add("OMEGA-CHK-02", m.start(), m.group(1))

    # Админский адрес внутри общего файла: смотрим только его кусок, проверка входа у соседа его не защищает.
    routes = list(_ROUTE_RE.finditer(source))
    if not _FILE_GUARD_RE.search(source):
        for k, m in enumerate(routes):
            if re.search(r"(?:^|/)admin(?:/|$)", m.group(1) or m.group(2) or "", _I):
                end = routes[k + 1].start() if k + 1 < len(routes) else len(source)
                if not _AUTH_RE.search(source[m.end():min(end, m.end() + 4000)]):
                    add("OMEGA-CHK-09", m.start(), m.group(1) or m.group(2))

    handler = _JS_HANDLER_RE.search(source) or _PY_HANDLER_RE.search(source)
    has_auth = bool(_AUTH_RE.search(source))
    is_admin = bool(_ADMIN_PATH_RE.search(p))
    server_side = handler or re.search(r"export\s+(?:async\s+function|const)\s+GET\b|@\w+\.get\(", source)
    if is_admin and server_side and not has_auth:
        add("OMEGA-CHK-09", (handler or server_side).start(), p.rsplit("/admin", 1)[-1] or "admin")
    if not handler:
        return out
    if not is_admin and not has_auth and _MUTATES_RE.search(source) and not _PUBLIC_RE.search(p):
        add("OMEGA-CHK-01", handler.start(), "запись в базу без проверки входа")
    body = _BODY_RE.search(source)
    if body and not _VALID_RE.search(source):
        add("OMEGA-CHK-06", body.start(), "нет схемы или приведения типов")
    if _AUTH_PATH_RE.search(p):
        if not _RATE_RE.search(source):
            add("OMEGA-CHK-12", handler.start(), "ограничения попыток не видно")
        if re.search(r"\b401\b|invalid (?:password|credentials)|wrong_password", source, _I) and not _LOG_RE.search(source):
            add("OMEGA-CHK-08", handler.start(), "неудачный вход не записан")
    m = _RESET_RE.search(source)
    if m and "token" in source.lower() and not _EXPIRY_RE.search(source):
        add("OMEGA-CHK-14", m.start(), "срок действия не найден")
    m = _UPLOAD_RE.search(source)
    if m:
        missing = [w for w, rx in (("размер", _SIZE_RE), ("тип", _TYPE_RE)) if not rx.search(source)]
        if missing:
            add("OMEGA-CHK-15", m.start(), "не проверяется " + " и ".join(missing))
    m = _PRICE_RE.search(source)
    if m and _PAY_PATH_RE.search(p) and not _PRICE_OK_RE.search(source):
        add("OMEGA-CHK-16", m.start(), m.group(0)[:60])
    return out


def _unused_packages(root: Path, sources: str, configs: str) -> list[dict]:
    manifest = root / "package.json"
    if not manifest.is_file():
        return []
    try:
        text = manifest.read_text(encoding="utf-8")
        deps = json.loads(text, object_pairs_hook=_strict_pairs_hook, parse_constant=_strict_constant_hook).get("dependencies") or {}
    except (ValueError, AttributeError, OSError, RecursionError):
        return []
    unused = [d for d in deps if not _TOOL_PKG_RE.search(d) and not re.search(rf"['\"`]{re.escape(d)}(?:/|['\"`])", sources + configs)]
    block = max(0, text.find('"dependencies"'))
    return [_finding("OMEGA-CHK-19", str(manifest), _line_of(text, max(0, text.find(f'"{d}"', block))), d) for d in sorted(unused)]


def installed_packages(root: Path) -> list[tuple[str, str]]:
    """Точные версии из package-lock.json (верхний уровень и вложенные)."""
    lock = root / "package-lock.json"
    if not lock.is_file():
        return []
    try:
        packages = json.loads(lock.read_text(encoding="utf-8"), object_pairs_hook=_strict_pairs_hook, parse_constant=_strict_constant_hook).get("packages") or {}
    except (ValueError, OSError, RecursionError):
        return []
    found = {(k.rsplit("node_modules/", 1)[1], v["version"]) for k, v in packages.items() if "node_modules/" in k and isinstance(v, dict) and v.get("version") and not v.get("dev")}
    return sorted(found)


def python_packages(root: Path) -> list[tuple[str, str]]:
    """Точно закреплённые версии (имя==версия) из requirements*.txt в корне проекта."""
    found = set()
    for path in sorted(root.glob("requirements*.txt")):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            m = _PIN_RE.match(line)
            if m:
                found.add((m.group(1), m.group(2)))
    return sorted(found)


def versions_readable(root) -> bool:
    """Есть ли файл версий, который проверка умеет читать. Без него пункт 18 не проверен, а не чист."""
    root = Path(root)
    return bool(installed_packages(root) or python_packages(root))


def known_vulnerabilities(root: Path, query) -> list[dict]:
    """Сверить версии с базой OSV. query получает тело запроса и возвращает ответ; наружу уходят только имена и версии пакетов."""
    packages = [("npm", n, v, "package-lock.json") for n, v in installed_packages(root)]
    packages += [("PyPI", n, v, "requirements.txt") for n, v in python_packages(root)]
    out: list[dict] = []
    for start in range(0, len(packages), 500):
        part = packages[start:start + 500]
        answer = query({"queries": [{"package": {"name": n, "ecosystem": eco}, "version": v} for eco, n, v, _ in part]})
        for (_, name, version, where), result in zip(part, answer.get("results") or [], strict=False):
            ids = [v["id"] for v in (result or {}).get("vulns") or []]
            if ids:
                out.append(_finding("OMEGA-CHK-18", str(root / where), 1, f"{name} {version}: {', '.join(ids[:4])}"))
    return out


def osv_query(body: dict) -> dict:
    """Запрос к api.osv.dev без перенаправлений и системного прокси."""
    from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

    class _NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    request = Request("https://api.osv.dev/v1/querybatch", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with build_opener(ProxyHandler({}), _NoRedirect).open(request, timeout=30) as response:
        return json.loads(response.read(20_000_000), object_pairs_hook=_strict_pairs_hook, parse_constant=_strict_constant_hook)


def scan_web_project(root: Path, *, online_deps: bool = False, query=osv_query) -> list[dict]:
    """Проверить весь проект: файлы кода, правила базы, лишние пакеты и открытые файлы."""
    root = Path(root)
    out: list[dict] = []
    sources: list[str] = []
    configs: list[str] = []
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP)
        for n in sorted(names):
            full = Path(folder) / n
            rel = full.relative_to(root).as_posix()
            if _LEAK_NAME_RE.match(n) and file_context(rel, "") == "prod" and full.stat().st_size > 0:
                out.append(_finding("OMEGA-CHK-20", str(full), 1, n))
                continue
            low = n.lower()
            is_code = low.endswith(_CODE_EXT)
            if not is_code and not low.endswith(_DB_FILES + (".json", ".html", ".css", ".vue", ".svelte", ".yml", ".yaml")):
                continue
            if full.stat().st_size > 1_500_000 or low.endswith("-lock.json"):
                continue
            text = full.read_text(encoding="utf-8", errors="replace")
            if n != "package.json":
                (sources if is_code else configs).append(text)
            if file_context(rel, text) == "prod":
                out.extend({**f, "file": str(full)} for f in scan_web_file(text, rel) if "padam-ignore:" not in (text.splitlines() or [""])[f["line"] - 1])
    out.extend(_unused_packages(root, "\n".join(sources), "\n".join(configs)))
    if online_deps:
        out.extend(known_vulnerabilities(root, query))
    return out


def checklist_report(findings: list[dict], *, online_deps: bool, lang: str = "ru", versions_read: bool = True) -> list[dict]:
    """Свести находки в 23 пункта. Непроверенное и проверенное частично так и называется."""
    ru = lang == "ru"
    rows = []
    for number, title, rules in CHECKLIST:
        hits = [f for f in findings if f["rule_id"] in rules]
        missing = [r for r in rules if not r.startswith("OMEGA-CHK-") and r not in _OWN_RULES]
        if number == 22:
            state, status = "manual", "делает человек: сканер находит ключ, но заменить его не может" if ru else "a person does this: the scanner can find a key but cannot rotate it"
        elif number == 23:
            state, status = "manual", "отчёт создан, вывод делает человек" if ru else "the report is ready, the conclusion is up to a person"
        elif hits:
            state, status = "look", f"посмотреть: {len(hits)}" if ru else f"look at: {len(hits)}"
        elif number == 18 and online_deps and not versions_read:
            state, status = "not_checked", "не проверялось: нет package-lock.json или requirements.txt с точными версиями" if ru else "not checked: no package-lock.json or requirements.txt with exact versions"
        elif number == 18 and not online_deps:
            state, status = "not_checked", "не проверялось: нужен ключ --online-deps" if ru else "not checked: add --online-deps"
        elif number == 21 or len(missing) == len(rules):
            state, status = "not_checked", "не проверялось: такого правила в этой команде нет" if ru else "not checked: this command has no rule for it"
        elif missing:
            state, status = "partial", "проверено частично, признаков проблемы не найдено" if ru else "partly checked, no sign of a problem found"
        else:
            state, status = "clear", "признаков проблемы не найдено" if ru else "no sign of a problem found"
        rows.append({"number": number, "title": title if ru else TITLES_EN[number - 1], "state": state, "findings": len(hits), "status": status})
    return rows


def run(target, *, online_deps: bool = False, lang: str = "ru", query=osv_query) -> dict:
    """Команда `padam web-checklist`: проверка папки проекта, файлы не меняются."""
    root = Path(target)
    if not root.is_dir():
        raise ValueError(f"not a folder: {root}")
    found = scan_web_project(root, online_deps=online_deps, query=query)
    aside: list[dict] = []
    from ..treasury_shield.auditor_linter import scan_python_source

    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP)
        for n in sorted(names):
            full = Path(folder) / n
            if not n.lower().endswith(_CODE_EXT) or full.is_symlink() or full.stat().st_size > 1_500_000:
                continue
            text = full.read_text(encoding="utf-8", errors="replace")
            rel = full.relative_to(root).as_posix()
            raw = []
            if n.lower().endswith(".py"):
                raw = [{**f.as_dict(), "message": f.detail} for f in scan_python_source(text, rel) if f.rule_id in _OWN_RULES]
            keep, put_aside = triage(raw, text, rel)
            found.extend({**f, "file": str(full)} for f in keep if "padam-ignore:" not in (text.splitlines() or [""])[f["line"] - 1])
            aside.extend(put_aside)
    if lang != "ru":
        for f in found:
            if f["rule_id"] in EN:
                # Имя пакета, номер уязвимости и адрес в скобках остаются: без них строка бесполезна. Русские слова — нет.
                detail = re.search(r" \(([^А-Яа-яЁё]+)\)$", f["message"])
                f["message"], f["remediation"] = EN[f["rule_id"]]
                f["message"] += detail[0] if detail else ""
    return {
        "target": str(root),
        "points": checklist_report(found, online_deps=online_deps, lang=lang, versions_read=versions_readable(root)),
        "findings": found,
        "set_aside": len(aside),
        "note": "Правило указывает место для чтения человеком и не доказывает уязвимость." if lang == "ru" else "A rule points to a place for a person to read; it does not prove a vulnerability.",
    }
