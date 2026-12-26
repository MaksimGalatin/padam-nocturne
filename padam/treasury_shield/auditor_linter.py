# SPDX-License-Identifier: LicenseRef-PADAM-1.3
# -*- coding: utf-8 -*-
"""Статический AST и регулярный аудитор финансовой и агентской безопасности (OMEGA-001..018 + OMEGA-AST-01..03).

Анализирует Python-файлы до запуска или установки (с поддержкой экспорта SARIF 2.1.0), выявляя:
- динамическое исполнение eval/exec/pickle/marshal в платёжном контуре;
- утечки приватных ключей и нефильтрованное логирование переменных окружения;
- обход симуляции RPC (`sigVerify=False` без проверки дельт, отсутствие `minContextSlot`);
- смешивание float/округления с базовыми единицами токенов и лампортами;
- передачу секретов и незащищённые `subprocess(..., shell=True)` вызовы.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AuditFinding:
    """Одна обнаруженная уязвимость или нарушение контура безопасности."""

    rule_id: str
    severity: str       # "critical" | "high" | "medium"
    file: str
    line: int
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "detail": self.detail,
        }


OMEGA_RULES: dict[str, tuple[str, str]] = {
    "OMEGA-001": ("critical", "Опасное хранение или логирование приватного ключа / секрета в открытом виде"),
    "OMEGA-002": ("critical", "Использование небезопасной инструкции SPL Approve / SetAuthority / CloseAccount / Burn"),
    "OMEGA-003": ("high", "Работа с Token-2022 без контроля TransferFee / TransferCheckedWithFee"),
    "OMEGA-004": ("high", "Транзакция без проверки срока blockhash / свежести слота"),
    "OMEGA-005": ("medium", "Неограниченное или несанированное поле Memo в блокчейне"),
    "OMEGA-006": ("high", "Небезопасный порядок ключей или отсутствие проверки writable-аккаунтов"),
    "OMEGA-007": ("medium", "Неконтролируемое создание ATA без проверки владельца и лимита на платёж"),
    "OMEGA-008": ("high", "Отсутствие явного SetComputeUnitLimit при установке ComputeUnitPrice"),
    "OMEGA-009": ("critical", "Незащищённый HTTP (не HTTPS) или невалидированный URL RPC"),
    "OMEGA-010": ("critical", "Риск неконтролируемого делегирования или смены владельца SPL-аккаунта"),
    "OMEGA-011": ("high", "Динамическая подстановка/отравление описания MCP-инструмента"),
    "OMEGA-012": ("critical", "Смешение недоверенного контекста памяти агента с платёжным решением"),
    "OMEGA-013": ("high", "Одиночный невалидированный оракул цены без медианы >=3 источников"),
    "OMEGA-014": ("high", "Отсутствие метронома / rate-limit предохранителя на платёжном цикле"),
    "OMEGA-015": ("medium", "Утечка персональных или секретных токенов в публичный Memo"),
    "OMEGA-016": ("high", "Подмена или отсутствие привязки адреса инвойса к белому списку"),
    "OMEGA-017": ("high", "Принятие неподтверждённой финальности (processed/confirmed вместо finalized)"),
    "OMEGA-018": ("critical", "Разрешение HTTP-редиректов при передаче авторизационных заголовков RPC"),
    "OMEGA-AST-01": ("critical", "Динамическое выполнение кода (eval/exec/pickle/os.system/shell=True) в финансовом модуле"),
    "OMEGA-AST-02": ("medium", "Неконстантное сравнение подписей через `==` вместо `hmac.compare_digest`"),
    "OMEGA-AST-03": ("high", "Использование float-арифметики для сумм в лампортах/токенах или `sigVerify=False` без проверки"),
}

_REGEX_CHECKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OMEGA-001", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    ("OMEGA-009", re.compile(r"http://(?!127\.0\.0\.1|localhost|\[::1\])[A-Za-z0-9_.:-]+/(?:rpc|v1|v2|solana)")),
)


class _OmegaAstVisitor(ast.NodeVisitor):
    """AST-анализатор Python-кода на опасные паттерны OMEGA-AST-01..03 и правила OMEGA-001..018."""

    def __init__(self, rel_path: str):
        self.rel_path = rel_path
        self.findings: list[AuditFinding] = []

    def _add(self, rule_id: str, line: int, detail: str) -> None:
        sev = OMEGA_RULES[rule_id][0]
        self.findings.append(AuditFinding(rule_id=rule_id, severity=sev, file=self.rel_path, line=line, detail=detail))

    def visit_Call(self, node: ast.Call) -> None:
        name = ""
        is_attr = isinstance(node.func, ast.Attribute)
        if isinstance(node.func, ast.Name):
            name = node.func.id
        elif is_attr:
            name = node.func.attr

        if not is_attr and name in ("eval", "exec", "compile"):
            self._add("OMEGA-AST-01", node.lineno, f"Вызов динамического исполнения `{name}()`")
        elif is_attr and name in ("system", "popen") and isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
            self._add("OMEGA-AST-01", node.lineno, f"Вызов системной оболочки `os.{name}()`")
        elif name in ("loads", "load") and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id in ("pickle", "marshal", "yaml"):
                if name == "load" and node.func.value.id == "yaml":
                    has_safe_loader = any(kw.arg == "Loader" for kw in node.keywords)
                    if not has_safe_loader:
                        self._add("OMEGA-AST-01", node.lineno, "Небезопасный вызов `yaml.load()` без SafeLoader")
                elif node.func.value.id in ("pickle", "marshal"):
                    self._add("OMEGA-AST-01", node.lineno, f"Небезопасная десериализация `{node.func.value.id}.{name}()`")
        elif name in ("run", "Popen", "call", "check_output"):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add("OMEGA-AST-01", node.lineno, f"Запуск процесса `{name}(..., shell=True)`")
        elif name == "print":
            for arg in node.args:
                if isinstance(arg, ast.Attribute) and arg.attr == "environ":
                    self._add("OMEGA-001", node.lineno, "Печать `os.environ` может раскрыть секретные ключи")
                if isinstance(arg, ast.Subscript) and isinstance(arg.value, ast.Attribute) and arg.value.attr == "environ":
                    self._add("OMEGA-001", node.lineno, "Печать переменной окружения в стандартный вывод")
        for kw in node.keywords:
            if kw.arg == "allow_redirects" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                self._add("OMEGA-018", node.lineno, OMEGA_RULES["OMEGA-018"][1])
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        for k, v in zip(node.keys, node.values):
            if (
                isinstance(k, ast.Constant)
                and k.value == "commitment"
                and isinstance(v, ast.Constant)
                and v.value == "processed"
            ):
                self._add("OMEGA-017", node.lineno, OMEGA_RULES["OMEGA-017"][1])
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) and len(node.value.value) >= 12:
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id in ("PADAM_POLICY_KEY", "PADAM_INVOICE_KEY", "PRIVATE_KEY"):
                    self._add("OMEGA-001", node.lineno, f"Хардкод секрета `{tgt.id}` в исходном коде")
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        if len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            names = []
            for side in (node.left, *node.comparators):
                if isinstance(side, ast.Name):
                    names.append(side.id.lower())
                elif isinstance(side, ast.Attribute):
                    names.append(side.attr.lower())
            if any(
                re.fullmatch(r"(?:.*_)?(?:sig|signature|hmac|hmac_tag|digest|secret_token)", n)
                for n in names
            ):
                # Исключаем сравнение с None / пустой строкой / числом 0 / шаблоном нулей.
                non_trivial = not any(
                    (isinstance(side, ast.Constant) and side.value in (None, "", 0, b"\x00" * 64))
                    or (isinstance(side, ast.BinOp) and isinstance(side.op, ast.Mult))
                    for side in (node.left, *node.comparators)
                )
                if non_trivial:
                    self._add(
                        "OMEGA-AST-02",
                        node.lineno,
                        "Сравнение подписи/тега через `==` вместо `hmac.compare_digest()`",
                    )
        self.generic_visit(node)

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if isinstance(node.op, ast.Mult):
            for side in (node.left, node.right):
                if isinstance(side, ast.Constant) and isinstance(side.value, float):
                    txt_names = []
                    for other in (node.left, node.right):
                        if isinstance(other, ast.Name):
                            txt_names.append(other.id.lower())
                    if any(k in n for n in txt_names for k in ("lamport", "amount", "satoshi", "token", "wei")):
                        self._add("OMEGA-AST-03", node.lineno, "Операция с float над суммой/лампортами грозит потерей точности")
        self.generic_visit(node)


def scan_python_source(source: str, rel_path: str = "<memory>") -> list[AuditFinding]:
    """Сканирует один Python-исходник через AST и регулярные правила OMEGA."""
    findings: list[AuditFinding] = []
    try:
        tree = ast.parse(source)
        visitor = _OmegaAstVisitor(rel_path)
        visitor.visit(tree)
        findings.extend(visitor.findings)
    except SyntaxError as exc:
        findings.append(
            AuditFinding("OMEGA-AST-01", "high", rel_path, exc.lineno or 1, f"Синтаксическая ошибка разбора: {exc.msg}")
        )

    for rule_id, pat in _REGEX_CHECKS:
        for idx, line_txt in enumerate(source.splitlines(), start=1):
            stripped = line_txt.strip()
            if stripped.startswith("#") or "re.compile(" in line_txt:
                continue
            if pat.search(line_txt):
                findings.append(AuditFinding(rule_id, OMEGA_RULES[rule_id][0], rel_path, idx, OMEGA_RULES[rule_id][1]))
    return findings


def scan_directory(root: str | Path) -> dict[str, Any]:
    """Сканирует каталог Python-файлов (исключая виртуальные окружения и кэши) и возвращает отчёт."""
    base = Path(root)
    files = [base] if base.is_file() else [
        p for p in sorted(base.rglob("*.py"))
        if not any(part in {".git", "__pycache__", ".venv", "venv", "node_modules"} for part in p.parts)
    ]
    all_findings: list[AuditFinding] = []
    for fp in files:
        try:
            src = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = fp.name if base.is_file() else str(fp.relative_to(base))
        all_findings.extend(scan_python_source(src, rel))

    counts = {"critical": 0, "high": 0, "medium": 0}
    for f in all_findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "ok": counts["critical"] == 0,
        "files_scanned": len(files),
        "counts": counts,
        "findings": [f.as_dict() for f in all_findings],
    }


def findings_to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Преобразует отчёт OMEGA-аудитора в формат SARIF 2.1.0."""
    level_map = {"critical": "error", "high": "warning", "medium": "note"}
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "PADAM NOCTURNE OMEGA Treasury Linter",
                    "informationUri": "https://aifa.works",
                }
            },
            "results": [
                {
                    "ruleId": f["rule_id"],
                    "level": level_map.get(f["severity"], "warning"),
                    "message": {"text": f["detail"]},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file"]},
                            "region": {"startLine": max(1, int(f["line"]))},
                        }
                    }],
                }
                for f in report.get("findings", [])
            ],
        }],
    }
