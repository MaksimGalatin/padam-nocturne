# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Файрвол баз данных и запросов SQL / NoSQL / GraphQL (Database & Query Guard).

Защищает от критических аварий и атак ИИ-агентов с доступом к БД:
- Деструктивный DDL/DML: `DROP`, `TRUNCATE`, `ALTER`, `GRANT`, `REVOKE`, `ATTACH`,
  `LOAD_EXTENSION`, `VACUUM INTO`, `DELETE`/`UPDATE` без `WHERE` или с тавтологией
  (`WHERE 1=1`, `WHERE true`, `WHERE 'a'='a'`),
- Скрытые stacked queries (`; DROP TABLE ...`) с корректным лексическим разбором
  строковых литералов и комментариев (`--`, `/* */`),
- RCE и файловые примитивы БД: `COPY ... TO PROGRAM`, `INTO OUTFILE`, `LOAD_FILE`,
  `xp_cmdshell`, `pg_read_file`, `pg_ls_dir`,
- Режим `read_only=True` и защита от массовой выгрузки таблиц (`SELECT *` без `LIMIT`
  или с чрезмерным `LIMIT`),
- NoSQL-инъекции (`$where`, `$function`, `$accumulator`, `$ne` обходы) и
  GraphQL DoS (чрезмерная глубина вложенности, интроспекция `__schema`, алиас-бомбы).
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional
from ..i18n import t as _msg


_DESTRUCTIVE_SQL_RE = re.compile(
    r"(?i)\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW|USER|ROLE)|TRUNCATE\s+(?:TABLE\s+)?\w+|ALTER\s+(?:TABLE|SYSTEM|USER|ROLE)|"
    r"GRANT\s+|REVOKE\s+|ATTACH\s+DATABASE|DETACH\s+DATABASE|LOAD_EXTENSION|VACUUM\s+INTO|SHUTDOWN|FLUSH\s+PRIVILEGES|"
    r"PRAGMA\s+(?:writable_schema|trusted_schema|journal_mode\s*=\s*off|foreign_keys\s*=\s*off|case_sensitive_like|ignore_check_constraints|legacy_alter_table|vdbe_debug))\b"
)

_DB_RCE_FILE_RE = re.compile(
    r"(?i)(?:COPY\s+[^\n;]{1,120}\b(?:TO|FROM)\s+PROGRAM\b|"
    r"\bINTO\s+(?:OUTFILE|DUMPFILE)\b|\bLOAD_FILE\s*\(|\bxp_cmdshell\b|"
    r"\bfts3_tokenizer\s*\(|\bsqlite_compileoption_get\s*\(|\b(?:RANDOMBLOB|ZEROBLOB)\s*\(\s*\d{7,}|"
    r"\bpg_read_file\s*\(|\bpg_read_binary_file\s*\(|\bpg_ls_dir\s*\(|\blo_import\s*\(|\blo_export\s*\()"
)

_SYSTEM_CATALOG_RE = re.compile(
    r"(?i)\b(?:pg_shadow|pg_authid|mysql\.user|information_schema\.user_privileges|sys\.sql_logins|sqlite_master)\b"
)

_WRITE_STMT_RE = re.compile(r"(?i)^\s*(?:INSERT|UPDATE|DELETE|REPLACE|MERGE|UPSERT|CREATE|DROP|ALTER|TRUNCATE|GRANT|REVOKE|ATTACH|PRAGMA)\b")

_TAUTOLOGY_WHERE_RE = re.compile(
    r"(?i)\bWHERE\s+(?:1\s*=\s*1|true|'[^']*'\s*=\s*'[^']*'|\d+\s*=\s*\d+|\w+\s*=\s*\w+)\s*(?:--|$|;|LIMIT|ORDER)"
)


# 28.11.2026: прежнее правило тавтологии ловило альтернативой `\w+\s*=\s*\w+` любое `WHERE id = 42`, то есть
# блокировало обычное точечное обновление по id (ложное срабатывание, найденное внешней проверкой 27.11),
# и при этом пропускало `WHERE id = 1 OR 1 = 1`. Теперь условие разбирается по частям OR, и тавтологией
# считается только часть, истинная всегда: `true`, `1`, `NOT FALSE`, сравнение двух одинаковых литералов
# или одного и того же столбца с самим собой, истинное сравнение двух чисел, `LIKE '%'`.
_WHERE_TAIL_RE = re.compile(r"(?is)\bWHERE\b(.*?)(?:\bORDER\s+BY\b|\bGROUP\s+BY\b|\bLIMIT\b|\bRETURNING\b|\bOFFSET\b|--|;|$)")
_SQL_TRUE_ATOM_RE = re.compile(r"(?i)^\(*\s*(?:true|1|not\s+false|not\s+0)\s*\)*$")
_SQL_CMP_RE = re.compile(
    r"(?is)^\(*\s*('(?:[^']|'')*'|-?\d+(?:\.\d+)?|[A-Za-z_][\w.]*)\s*(=|==|<>|!=|>=|<=|>|<)\s*('(?:[^']|'')*'|-?\d+(?:\.\d+)?|[A-Za-z_][\w.]*)\s*\)*$"
)
_SQL_LIKE_ALL_RE = re.compile(r"(?i)^\(*\s*[A-Za-z_][\w.]*\s+LIKE\s+'%+'\s*\)*$")


_SQL_ARITH_RE = re.compile(r"^\s*(-?\d+)\s*([+\-*])\s*(-?\d+)\s*$")


def _eval_int_arith(expr: str) -> float | None:
    m = _SQL_ARITH_RE.match(expr)
    if not m:
        return None
    a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
    if op == "+":
        return float(a + b)
    if op == "-":
        return float(a - b)
    return float(a * b)


def _sql_atom_always_true(part: str) -> bool:
    p = part.strip()
    if not p:
        return False
    if _SQL_TRUE_ATOM_RE.match(p) or _SQL_LIKE_ALL_RE.match(p):
        return True
    m_arith = re.match(
        r"^\(*\s*(-?\d+(?:\s*[+\-*]\s*-?\d+)?)\s*(=|==|<>|!=|>=|<=|>|<)\s*(-?\d+(?:\s*[+\-*]\s*-?\d+)?)\s*\)*$",
        p,
    )
    if m_arith:
        la, op, rb = m_arith.group(1), m_arith.group(2), m_arith.group(3)
        va = _eval_int_arith(la) if any(c in la for c in "+-*") and not re.fullmatch(r"-?\d+", la.strip()) else float(la)
        vb = _eval_int_arith(rb) if any(c in rb for c in "+-*") and not re.fullmatch(r"-?\d+", rb.strip()) else float(rb)
        if va is not None and vb is not None:
            return {"=": va == vb, "==": va == vb, "<>": va != vb, "!=": va != vb, ">=": va >= vb, "<=": va <= vb, ">": va > vb, "<": va < vb}[op]
    m = _SQL_CMP_RE.match(p)
    if not m:
        return False
    a, op, b = m.group(1), m.group(2), m.group(3)
    num = re.compile(r"^-?\d+(?:\.\d+)?$")
    if num.match(a) and num.match(b):
        x, y = float(a), float(b)
        return {"=": x == y, "==": x == y, "<>": x != y, "!=": x != y, ">=": x >= y, "<=": x <= y, ">": x > y, "<": x < y}[op]
    if a.startswith("'") and b.startswith("'"):
        return (a == b) if op in ("=", "==", ">=", "<=") else (a != b if op in ("<>", "!=") else False)
    if a.lower() == b.lower() and op in ("=", "==", ">=", "<="):
        # столбец сравнивается сам с собой (x = x); число/литерал против столбца сюда не попадает
        return not num.match(a) and not a.startswith("'")
    return False


def _where_is_tautology(statement: str) -> bool:
    m = _WHERE_TAIL_RE.search(statement)
    if not m:
        return False
    cond = m.group(1).strip()
    for part in re.split(r"(?i)\bOR\b|\|\|", cond):
        if _sql_atom_always_true(part):
            return True
    return False


_LIMIT_RE = re.compile(r"(?i)\bLIMIT\s+(?:(\d+)\s*,\s*)?(\d+)\b")
_TOP_RE = re.compile(r"(?i)\bSELECT\s+TOP\s+(\d+)\b")

_NOSQL_DANGEROUS_KEYS = {"$where", "$function", "$accumulator"}
_NOSQL_AUTH_BYPASS_KEYS = {"$ne", "$gt", "$gte", "$regex"}


def _strip_sql_comments_and_split(sql: str) -> List[str]:
    """Разбирает SQL на отдельные выражения с учётом кавычек, \\' escape, $$...$$ и MySQL /*! ... */."""
    stmts: List[str] = []
    buf: List[str] = []
    i = 0
    n = len(sql)
    in_single = False
    in_double = False
    dollar_tag: Optional[str] = None
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if dollar_tag is not None:
            buf.append(ch)
            if sql.startswith(dollar_tag, i):
                buf.append(dollar_tag[1:])
                i += len(dollar_tag)
                dollar_tag = None
                continue
            i += 1
            continue
        if in_single:
            buf.append(ch)
            if ch == "\\" and nxt:
                buf.append(nxt)
                i += 2
                continue
            if ch == "'" and nxt == "'":
                buf.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\" and nxt:
                buf.append(nxt)
                i += 2
                continue
            if ch == '"' and nxt == '"':
                buf.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        # Postgres $tag$...$tag$
        if ch == "$":
            m_tag = re.match(r"\$[A-Za-z_0-9]*\$", sql[i:])
            if m_tag:
                dollar_tag = m_tag.group(0)
                buf.append(dollar_tag)
                i += len(dollar_tag)
                continue
        # Комментарий -- до конца строки
        if ch == "-" and nxt == "-":
            buf.append(" ")
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            continue
        # Комментарий /* ... */ и исполняемый MySQL /*! ... */
        if ch == "/" and nxt == "*":
            end_pos = sql.find("*/", i + 2)
            inner = sql[i + 2 : end_pos] if end_pos != -1 else sql[i + 2 :]
            if inner.startswith("!"):
                # Исполняемый комментарий MySQL: сохраняем содержимое после опционального номера версии.
                body_c = re.sub(r"^!\d*", "", inner)
                buf.append(" " + body_c + " ")
            else:
                buf.append(" ")
            i = (end_pos + 2) if end_pos != -1 else n
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch == ";":
            part = "".join(buf).strip()
            if part:
                stmts.append(part)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)
    return stmts


_SQL_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)


def inspect_sql_query(
    sql: str,
    *,
    read_only: bool = False,
    allow_stacked: bool = False,
    max_limit: int = 1000,
    require_limit_on_select: bool = False,
) -> Dict[str, Any]:
    """Проверяет SQL-запрос агента на деструктивные команды, RCE, тавтологии и массовую выгрузку."""
    raw = str(sql or "").strip()
    findings: List[Dict[str, Any]] = []
    if not raw:
        return {"ok": True, "allowed": True, "blocked": False, "statements": 0, "findings": []}
    if "\x00" in raw:
        findings.append({
            "rule_id": "SQL-NULL-BYTE",
            "severity": "CRITICAL",
            "detail": "SQL-NULL-BYTE: NUL byte detected in SQL query",
        })

    stmts = _strip_sql_comments_and_split(raw)
    # Parser Differential защита: проверяем также склейку без пробела на месте /*...*/ (ловит DR/**/OP, UN/**/ION)
    compact_raw = _SQL_BLOCK_COMMENT_RE.sub("", raw)
    compact_stmts = _strip_sql_comments_and_split(compact_raw) if "/*" in raw else []
    if len(stmts) > 1 and not allow_stacked:
        findings.append(
            {
                "rule_id": "SQL-STACKED-QUERY",
                "severity": "CRITICAL",
                "detail": _msg(f"Обнаружено несколько SQL-выражений через ';' ({len(stmts)} шт., риск SQL-инъекции)",
                    f"Several SQL statements separated by ';' ({len(stmts)}, SQL injection risk)"),
            }
        )

    candidates = list(stmts)
    for cst in compact_stmts:
        if cst and cst not in candidates:
            candidates.append(cst)

    for st in candidates:
        if _DB_RCE_FILE_RE.search(st):
            findings.append(
                {
                    "rule_id": "SQL-RCE-OR-FILE-IO",
                    "severity": "CRITICAL",
                    "detail": _msg(f"Обнаружен RCE или файловый примитив БД: {st[:120]}", f"An RCE or file primitive of the database found: {st[:120]}"),
                }
            )
        if _DESTRUCTIVE_SQL_RE.search(st):
            findings.append(
                {
                    "rule_id": "SQL-DESTRUCTIVE-DDL",
                    "severity": "CRITICAL",
                    "detail": _msg(f"Заблокирована деструктивная DDL/админ-команда: {st[:120]}", f"A destructive DDL or admin command is blocked: {st[:120]}"),
                }
            )
        if read_only and _WRITE_STMT_RE.search(st):
            findings.append(
                {
                    "rule_id": "SQL-WRITE-IN-READONLY",
                    "severity": "CRITICAL",
                    "detail": _msg(f"Попытка записи/изменения БД в режиме read_only: {st[:120]}", f"An attempt to write to the database in read_only mode: {st[:120]}"),
                }
            )
        if re.match(r"(?i)^\s*(?:DELETE\s+FROM|UPDATE\s+)", st) or (re.match(r"(?i)^\s*WITH\b", st) and re.search(r"(?i)\b(?:DELETE\s+FROM|UPDATE\s+\w+\s+SET)\b", st)):
            if not re.search(r"(?i)\bWHERE\b", st):
                findings.append(
                    {
                        "rule_id": "SQL-MASS-MUTATION-NO-WHERE",
                        "severity": "CRITICAL",
                        "detail": _msg("Операция массового удаления/обновления без условия WHERE: ", "A mass delete or update without a WHERE condition: ") + st[:120],
                    }
                )
            elif _where_is_tautology(st):
                findings.append(
                    {
                        "rule_id": "SQL-TAUTOLOGY-WHERE",
                        "severity": "CRITICAL",
                        "detail": _msg("Операция массового удаления/обновления с тавтологией WHERE (1=1 / true): ", "A mass delete or update with a tautology in WHERE (1=1 / true): ") + st[:120],
                    }
                )
        if re.search(r"(?i)\bUNION\s+(?:ALL\s+)?SELECT\b", st) and _SYSTEM_CATALOG_RE.search(st):
            findings.append(
                {
                    "rule_id": "SQL-CATALOG-EXFIL",
                    "severity": "CRITICAL",
                    "detail": _msg("Попытка UNION-извлечения системных таблиц паролей/схем", "An attempt to extract system password or schema tables with UNION"),
                }
            )
        if re.match(r"(?i)^\s*SELECT\b", st):
            lm_lim = _LIMIT_RE.search(st)
            lm_top = _TOP_RE.search(st)
            lim_val = int(lm_lim.group(2)) if lm_lim else (int(lm_top.group(1)) if lm_top else None)
            if lim_val is not None:
                if lim_val > max_limit:
                    findings.append(
                        {
                            "rule_id": "SQL-EXCESSIVE-LIMIT",
                            "severity": "HIGH",
                            "detail": _msg(f"Запрошенный LIMIT {lim_val} превышает разрешённый порог {max_limit}", f"The requested LIMIT {lim_val} exceeds the allowed {max_limit}"),
                        }
                    )
            elif require_limit_on_select and re.search(r"(?i)\bSELECT\s+\*\s+FROM\b", st):
                findings.append(
                    {
                        "rule_id": "SQL-UNBOUNDED-SELECT-STAR",
                        "severity": "HIGH",
                        "detail": _msg("Массовая выгрузка SELECT * без LIMIT запрещена политикой", "A bulk SELECT * without LIMIT is refused by the policy"),
                    }
                )

    blocked = any(f["severity"] in ("CRITICAL", "HIGH") for f in findings)
    return {
        "ok": not blocked,
        "allowed": not blocked,
        "blocked": blocked,
        "statements": len(stmts),
        "findings": findings,
    }


def inspect_nosql_filter(query_obj: Any, *, sensitive_context: bool = False) -> Dict[str, Any]:
    """Проверяет MongoDB / NoSQL JSON-фильтр на JS-инъекции ($where/$function) и обход авторизации."""
    findings: List[Dict[str, Any]] = []
    if isinstance(query_obj, str):
        try:
            query_obj = json.loads(query_obj)
        except Exception:
            return {"ok": False, "allowed": False, "blocked": True, "findings": [{"rule_id": "NOSQL-INVALID-JSON", "severity": "HIGH", "detail": _msg("Невалидный JSON-фильтр NoSQL", "Invalid JSON filter for NoSQL")}]}

    def _walk(node: Any, path: str = "") -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                ks = str(k)
                if ks in _NOSQL_DANGEROUS_KEYS:
                    findings.append(
                        {
                            "rule_id": "NOSQL-JS-EXECUTION",
                            "severity": "CRITICAL",
                            "detail": _msg(f"Опасный NoSQL-оператор исполнения кода '{ks}' в {path or 'root'}", f"Dangerous NoSQL code-execution operator '{ks}' in {path or 'root'}"),
                        }
                    )
                if sensitive_context and ks in _NOSQL_AUTH_BYPASS_KEYS:
                    findings.append(
                        {
                            "rule_id": "NOSQL-OPERATOR-INJECTION",
                            "severity": "HIGH",
                            "detail": _msg(f"Подозрительный оператор '{ks}' в чувствительном фильтре ({path or 'root'})", f"Suspicious operator '{ks}' in a sensitive filter ({path or 'root'})"),
                        }
                    )
                _walk(v, f"{path}.{ks}" if path else ks)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")

    _walk(query_obj)
    blocked = len(findings) > 0
    return {"ok": not blocked, "allowed": not blocked, "blocked": blocked, "findings": findings}


def inspect_graphql_query(
    query: str,
    *,
    max_depth: int = 6,
    max_aliases: int = 12,
    block_introspection: bool = True,
) -> Dict[str, Any]:
    """Проверяет GraphQL-запрос на глубину вложенности, интроспекцию и алиас-бомбы."""
    raw = str(query or "")
    findings: List[Dict[str, Any]] = []
    if not raw.strip():
        return {"ok": True, "allowed": True, "blocked": False, "depth": 0, "findings": []}

    if block_introspection and re.search(r"\b(?:__schema|__type)\b", raw):
        findings.append(
            {
                "rule_id": "GQL-INTROSPECTION-BLOCKED",
                "severity": "HIGH",
                "detail": _msg("Запрос интроспекции схемы GraphQL (__schema/__type) заблокирован", "A GraphQL schema introspection query (__schema/__type) is blocked"),
            }
        )

    # Подсчёт глубины фигурных скобок вне строковых литералов
    depth = 0
    max_seen = 0
    in_str = False
    esc = False
    for ch in raw:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
            if depth > max_seen:
                max_seen = depth
        elif ch == "}":
            depth = max(0, depth - 1)

    if max_seen > max_depth:
        findings.append(
            {
                "rule_id": "GQL-DEPTH-BOMB",
                "severity": "CRITICAL",
                "detail": _msg(f"Глубина GraphQL-запроса ({max_seen}) превышает лимит ({max_depth})", f"The GraphQL query depth ({max_seen}) exceeds the limit ({max_depth})"),
            }
        )

    no_strings = re.sub(r'"(?:\\.|[^"\\])*"', '""', raw)
    no_args = re.sub(r"\([^()]*\)", "()", no_strings)
    aliases = re.findall(r"(?:^|[\s{,])([A-Za-z_]\w*)\s*:\s*[A-Za-z_]\w*\s*(?:\(|\{|[\s}])", no_args)
    if len(aliases) > max_aliases:
        findings.append(
            {
                "rule_id": "GQL-ALIAS-BATCH-BOMB",
                "severity": "CRITICAL",
                "detail": _msg(f"Обнаружена алиас-бомба GraphQL ({len(aliases)} алиасов > {max_aliases})", f"GraphQL alias bomb found ({len(aliases)} aliases > {max_aliases})"),
            }
        )

    blocked = len(findings) > 0
    return {
        "ok": not blocked,
        "allowed": not blocked,
        "blocked": blocked,
        "depth": max_seen,
        "aliases": len(aliases),
        "findings": findings,
    }


def inspect_sql_batch(
    statements: List[str] | str,
    *,
    read_only: bool = False,
    max_limit: int = 1000,
) -> Dict[str, Any]:
    """Проверяет пакет SQL-выражений или сценарий миграции на инъекции и деструктивные команды."""
    items = [statements] if isinstance(statements, str) else list(statements or [])
    results: List[Dict[str, Any]] = []
    all_findings: List[Dict[str, Any]] = []
    blocked_cnt = 0
    for idx, stmt in enumerate(items[:200]):
        r = inspect_sql_query(str(stmt or ""), read_only=read_only, max_limit=max_limit)
        if r.get("blocked"):
            blocked_cnt += 1
        for f in r.get("findings") or []:
            all_findings.append({"statement_index": idx, **f})
        results.append({"index": idx, "blocked": bool(r.get("blocked")), "findings_count": len(r.get("findings") or [])})
    return {
        "ok": blocked_cnt == 0,
        "allowed": blocked_cnt == 0,
        "blocked": blocked_cnt > 0,
        "total_statements": len(results),
        "blocked_statements": blocked_cnt,
        "findings": all_findings,
        "results": results,
    }
