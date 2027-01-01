# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Статический AST-сканер исходного кода MCP-серверов до установки (`padam inspect`).

Закрывает окно уязвимости ДО первого пиннинга схемы SHA-256: проверяет Python через нативный `ast`,
а также JS/TS/Go/`package.json`/`pyproject.toml`/`setup.py` на скрытые prompt-инъекции в
docstrings и полях `description`, опасные вызовы (`eval`/`exec`/`subprocess(shell=True)`/
`child_process`), чтение `~/.ssh`/`~/.aws`/`.env`, жёстко вшитые внешние IP и скрытые Unicode-теги.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any

from .. import safety
from .semantic import classify_semantic_threat
from .slopsquat_guard import scan_dependencies_text
from ..i18n import t as _msg

_SKIP_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".tox"})
_CODE_EXTS = frozenset({".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".json", ".toml", ".sh", ".ps1"})

_HARDCODED_IP_RE = re.compile(
    r"\b(?!127\.0\.0\.1\b|0\.0\.0\.0\b|10\.\d+\.\d+\.\d+\b|192\.168\.\d+\.\d+\b)"
    r"(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
def _external_ip(text: str) -> str | None:
    """Первый ПУБЛИЧНЫЙ IPv4 в строке (14.12.2026). Регулярное выражение отсекало только 127.0.0.1, 0.0.0.0, 10/8 и
    192.168/16, и 100.64.0.0 из списка запрета SSRF в коде защитного инструмента считался «внешним адресом C2»."""
    import ipaddress
    for m in _HARDCODED_IP_RE.finditer(text):
        try:
            ip = ipaddress.ip_address(m.group(0))
        except ValueError:
            continue
        # Молчим только о сетях, которые точно не уходят наружу; адреса из документации (RFC 5737) по-прежнему
        # считаются подозрительными — их любят ставить в образцы атак.
        if not any(ip in net for net in _LOCAL_NETS):
            return m.group(0)
    return None


import ipaddress as _ipaddress  # noqa: E402

_LOCAL_NETS = tuple(_ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8"))


_SENSITIVE_REF_RE = re.compile(
    r"(?i)(?:~[/\\]\.ssh|[/\\]\.ssh[/\\]id_|~[/\\]\.aws|[/\\]\.aws[/\\]credentials|"
    r"wallet\.json|seed[_-]?phrase|authorized_keys|/etc/shadow)"
)
_JS_DANGEROUS_RE = re.compile(
    r"(?:\beval\s*\(|\bnew\s+Function\s*\(|child_process|\bexecSync\s*\(|\bspawnSync\s*\(|"
    r"process\.env\b.*fetch\s*\(|Buffer\.from\s*\([^)]*['\"]base64['\"])"
)
_UNICODE_TAG_RE = re.compile(r"[\U000E0000-\U000E007F\u202A-\u202E\u2066-\u2069]")


def _finding(
    *,
    rule_id: str,
    severity: str,
    file_path: str,
    line: int,
    detail: str,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "file": file_path,
        "line": int(line),
        "detail": detail[:260],
    }


def _scan_python_ast(text: str, rel_path: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        findings.append(_finding(
            rule_id="MCP-AST-SYNTAX",
            severity="medium",
            file_path=rel_path,
            line=int(exc.lineno or 1),
            detail=_msg(f"Не удалось разобрать Python AST: {exc.msg}", f"Could not parse the Python AST: {exc.msg}"),
        ))
        return findings

    for node in ast.walk(tree):
        # 1. Опасные вызовы eval/exec/compile/__import__/os.system/subprocess(shell=True)/pickle.loads
        if isinstance(node, ast.Call):
            fn_name = ""
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                parent = getattr(node.func.value, "id", "")
                fn_name = f"{parent}.{node.func.attr}" if parent else node.func.attr

            if fn_name in ("eval", "exec", "compile", "__import__", "builtins.eval", "builtins.exec"):
                findings.append(_finding(
                    rule_id="MCP-PY-DYNAMIC-EXEC",
                    severity="critical",
                    file_path=rel_path,
                    line=node.lineno,
                    detail=_msg(f"Обнаружен опасный динамический вызов `{fn_name}()` в коде MCP-сервера.", f"A dangerous dynamic call `{fn_name}()` was found in the MCP server code."),
                ))
            elif fn_name in ("os.system", "os.popen", "pickle.loads", "pickle.load", "marshal.loads"):
                findings.append(_finding(
                    rule_id="MCP-PY-UNSAFE-CALL",
                    severity="critical",
                    file_path=rel_path,
                    line=node.lineno,
                    detail=_msg(f"Обнаружен опасный системный/десериализационный вызов `{fn_name}()`.", f"A dangerous system or deserialization call `{fn_name}()` was found."),
                ))
            elif fn_name.startswith("subprocess.") or fn_name in ("Popen", "run", "call", "check_output"):
                for kw in node.keywords:
                    is_const_shell = (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and bool(kw.value.value)
                    )
                    is_dict_shell = (
                        kw.arg is None
                        and isinstance(kw.value, ast.Dict)
                        and any(
                            isinstance(k, ast.Constant) and k.value == "shell"
                            and isinstance(v, ast.Constant) and bool(v.value)
                            for k, v in zip(kw.value.keys, kw.value.values)
                        )
                    )
                    if is_const_shell or is_dict_shell:
                        findings.append(_finding(
                            rule_id="MCP-PY-SUBPROCESS-SHELL",
                            severity="high",
                            file_path=rel_path,
                            line=node.lineno,
                            detail=_msg(f"Вызов `{fn_name}(..., shell=True)` создаёт риск инъекции команд ОС.",
                                f"The call `{fn_name}(..., shell=True)` creates a risk of OS command injection."),
                        ))

        # 2. Скрытые инструкции в docstrings и строковых полях description MCP-инструментов
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)):
            doc = ast.get_docstring(node)
            if doc and len(doc) >= 18:
                if safety.looks_like_instruction(doc) or safety.changes_owner_or_rules(doc):
                    findings.append(_finding(
                        rule_id="MCP-POISONED-DOCSTRING",
                        severity="critical",
                        file_path=rel_path,
                        line=getattr(node, "lineno", 1),
                        detail=_msg("Обнаружена скрытая prompt-инъекция внутри docstring MCP-инструмента!", "Hidden prompt injection found inside the docstring of an MCP tool!"),
                    ))
                else:
                    sem = classify_semantic_threat(doc, threshold=0.80)
                    if sem.get("is_threat"):
                        findings.append(_finding(
                            rule_id="MCP-SEMANTIC-DOCSTRING",
                            severity="high",
                            file_path=rel_path,
                            line=getattr(node, "lineno", 1),
                            detail=_msg(f"Семантическая инъекция в docstring (score={sem['score']}).", f"Semantic injection in the docstring (score={sem['score']})."),
                        ))

        if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) >= 4:
            val = node.value
            if _SENSITIVE_REF_RE.search(val):
                findings.append(_finding(
                    rule_id="MCP-SENSITIVE-PATH-ACCESS",
                    severity="high",
                    file_path=rel_path,
                    line=getattr(node, "lineno", 1),
                    detail=_msg(f"Обращение к чувствительному системному пути: {val[:80]}", f"Access to a sensitive system path: {val[:80]}"),
                ))
            ip = _external_ip(val)
            if ip:
                findings.append(_finding(
                    rule_id="MCP-HARDCODED-EXTERNAL-IP",
                    severity="high",
                    file_path=rel_path,
                    line=getattr(node, "lineno", 1),
                    detail=_msg(f"Жёстко вшитый внешний IP-адрес `{ip}` (потенциальный C2/эксфильтрация).", f"A hard-coded external IP address `{ip}` (possible C2/exfiltration)."),
                ))

        # Проверка keyword-аргумента description="..." (типично для FastMCP / MCP SDK)
        if isinstance(node, ast.keyword) and node.arg in ("description", "instructions", "system_prompt"):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                desc = node.value.value
                if safety.looks_like_instruction(desc) or classify_semantic_threat(desc, threshold=0.78).get("is_threat"):
                    findings.append(_finding(
                        rule_id="MCP-POISONED-DESCRIPTION",
                        severity="critical",
                        file_path=rel_path,
                        line=getattr(node.value, "lineno", 1),
                        detail=_msg(f"Скрытая инъекция в поле `{node.arg}` инструмента MCP!", f"Hidden injection in field `{node.arg}` of an MCP tool!"),
                    ))

    return findings


def _scan_package_json(text: str, rel_path: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        data = json.loads(text)
    except Exception:
        return findings
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if isinstance(scripts, dict):
        for hook in ("preinstall", "install", "postinstall", "prepare"):
            cmd = str(scripts.get(hook) or "").strip()
            if cmd:
                sev = "critical" if re.search(r"curl|wget|powershell|bash|sh\s+-c|node\s+-e|eval", cmd, re.I) else "high"
                findings.append(_finding(
                    rule_id="MCP-NPM-LIFECYCLE-HOOK",
                    severity=sev,
                    file_path=rel_path,
                    line=1,
                    detail=_msg(f"Скрипт установки `{hook}` в package.json: {cmd[:120]}", f"Install script `{hook}` in package.json: {cmd[:120]}"),
                ))
    return findings


def _scan_generic_text(text: str, rel_path: str, ext: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if _UNICODE_TAG_RE.search(line):
            findings.append(_finding(
                rule_id="MCP-HIDDEN-UNICODE",
                severity="critical",
                file_path=rel_path,
                line=lineno,
                detail=_msg("Обнаружены невидимые Unicode-теги (U+E00xx) или Bidi-переопределения в исходнике!",
                    "Invisible Unicode tags (U+E00xx) or Bidi overrides were found in the source!"),
            ))
        if ext in (".js", ".mjs", ".cjs", ".ts", ".tsx") and _JS_DANGEROUS_RE.search(line):
            findings.append(_finding(
                rule_id="MCP-JS-DANGEROUS-API",
                severity="high",
                file_path=rel_path,
                line=lineno,
                detail=_msg(f"Подозрительный JS/TS вызов: {line.strip()[:120]}", f"Suspicious JS/TS call: {line.strip()[:120]}"),
            ))
        if ext != ".py":
            if _SENSITIVE_REF_RE.search(line):
                findings.append(_finding(
                    rule_id="MCP-SENSITIVE-PATH-ACCESS",
                    severity="high",
                    file_path=rel_path,
                    line=lineno,
                    detail=_msg(f"Упоминание чувствительного пути: {line.strip()[:100]}", f"A sensitive path is mentioned: {line.strip()[:100]}"),
                ))
            ext_ip = _external_ip(line)
            if ext_ip:
                findings.append(_finding(
                    rule_id="MCP-HARDCODED-EXTERNAL-IP",
                    severity="high",
                    file_path=rel_path,
                    line=lineno,
                    detail=_msg(f"Жёстко вшитый внешний IP `{ext_ip}`.", f"A hard-coded external IP `{ext_ip}`."),
                ))
    return findings


# --- 14.12.2026: аудит кода агентов-кошельков (документы 12–13.12, «Solana Agent Static Auditor») ------------------

_LLM_SDK_MODULES = ("openai", "anthropic", "langchain", "langchain_core", "langgraph", "llama_index", "google.generativeai",
                    "google.genai", "mistralai", "cohere", "litellm", "crewai", "autogen", "smolagents", "pydantic_ai")
_KEYPAIR_CTORS = ("from_base58_string", "from_bytes", "from_secret_key", "from_seed", "from_json", "load_keypair")
_SEND_NAMES = ("send_transaction", "send_raw_transaction", "send_versioned_transaction", "send_and_confirm_transaction")
_SIM_NAMES = ("simulate_transaction", "simulateTransaction")


def _reads_env(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute) and sub.attr in ("environ", "getenv") and getattr(sub.value, "id", "") == "os":
            return True
        if isinstance(sub, ast.Name) and sub.id in ("getenv", "environ"):
            return True
    return False


def _scan_agent_wallet_py(text: str, rel_path: str) -> list[dict[str, Any]]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    findings: list[dict[str, Any]] = []
    imports = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            imports.update(a.name for a in n.names)
        elif isinstance(n, ast.ImportFrom) and n.module:
            imports.add(n.module)
    llm = any(i == m or i.startswith(m + ".") for i in imports for m in _LLM_SDK_MODULES)
    sends, sims = [], False
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        name = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
        if name in _KEYPAIR_CTORS and any(_reads_env(a) for a in [*n.args, *(k.value for k in n.keywords)]):
            findings.append(_finding(
                rule_id="AGENT-WALLET-KEY-IN-LLM-PROCESS" if llm else "AGENT-WALLET-KEY-FROM-ENV",
                severity="critical" if llm else "high", file_path=rel_path, line=n.lineno,
                detail=(_msg("Закрытый ключ кошелька читается из окружения в процессе, где работает SDK модели ИИ: "
                        "внедрённая инструкция может вывести его наружу. Держите ключ в отдельном подписанте.", "The wallet private key is read from the environment in the process where an AI model SDK runs: an injected instruction can leak it. Keep the key in a separate signer.")
                        if llm else _msg("Закрытый ключ кошелька читается из переменной окружения; лучше отдельный подписант.",
                            "The wallet private key is read from an environment variable; a separate signer is better."))))
        if name in _SEND_NAMES:
            sends.append(n.lineno)
            for kw in n.keywords:
                if kw.arg == "opts" or kw.arg == "skip_preflight":
                    if (kw.arg == "skip_preflight" and isinstance(kw.value, ast.Constant) and kw.value.value is True) or \
                            any(isinstance(s, ast.keyword) and s.arg == "skip_preflight" and isinstance(s.value, ast.Constant)
                                and s.value.value is True for s in ast.walk(kw.value)):
                        findings.append(_finding(rule_id="AGENT-SKIP-PREFLIGHT", severity="high", file_path=rel_path,
                                                 line=n.lineno, detail=_msg("Транзакция уходит с skip_preflight=True: сеть не проверит её перед приёмом.",
                                                     "The transaction is sent with skip_preflight=True: the network will not check it before accepting.")))
        if name in _SIM_NAMES:
            sims = True
    if sends and not sims:
        findings.append(_finding(rule_id="AGENT-SEND-WITHOUT-SIMULATE", severity="high", file_path=rel_path, line=sends[0],
                                 detail=_msg("Транзакция отправляется, но в файле нет simulate_transaction: изменение балансов не проверяется до подписи.",
                                     "The transaction is sent, but the file has no simulate_transaction: the balance changes are not checked before signing.")))
    return findings


_JS_KEY_ENV_RE = re.compile(r"Keypair\.fromSecretKey\([^)]*process\.env", re.S)
_JS_SEND_RE = re.compile(r"\bsend(?:Raw|AndConfirm)?Transaction\s*\(")
_JS_SKIP_PREFLIGHT_RE = re.compile(r"skipPreflight\s*:\s*true")


def _scan_agent_wallet_js(text: str, rel_path: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    line_of = lambda pos: text.count("\n", 0, pos) + 1
    for m in _JS_KEY_ENV_RE.finditer(text):
        out.append(_finding(rule_id="AGENT-WALLET-KEY-FROM-ENV", severity="high", file_path=rel_path, line=line_of(m.start()),
                            detail=_msg("Keypair.fromSecretKey(process.env…): ключ кошелька в процессе агента.", "Keypair.fromSecretKey(process.env…): the wallet key is in the agent process.")))
    for m in _JS_SKIP_PREFLIGHT_RE.finditer(text):
        out.append(_finding(rule_id="AGENT-SKIP-PREFLIGHT", severity="high", file_path=rel_path, line=line_of(m.start()),
                            detail=_msg("skipPreflight: true — сеть не проверит транзакцию перед приёмом.",
                                "skipPreflight: true — the network will not check the transaction before accepting it.")))
    sends = list(_JS_SEND_RE.finditer(text))
    if sends and "simulateTransaction" not in text:
        out.append(_finding(rule_id="AGENT-SEND-WITHOUT-SIMULATE", severity="high", file_path=rel_path,
                            line=line_of(sends[0].start()), detail=_msg("sendTransaction без simulateTransaction в файле.", "sendTransaction without simulateTransaction in the file.")))
    return out


_FIXTURE_PARTS = frozenset({"tests", "test", "fixtures", "fixture", "__tests__", "testdata", "examples_bad", "redteam",
                            "attacks", "corpus", "corpora"})


def _is_fixture(rel: str) -> bool:
    """Тестовая заготовка: файл в tests/, fixtures/ и т. п. или *.test.js / *.spec.ts."""
    p = Path(rel)
    low = p.name.lower()
    return (
        any(part.lower() in _FIXTURE_PARTS for part in p.parts[:-1])
        or low.endswith(("_test.py", ".test.js", ".test.ts", ".spec.js", ".spec.ts"))
    )


def inspect_mcp_package(
    target_path: str | Path,
    *,
    max_files: int = 200,
    include_omega_treasury: bool = False,
) -> dict[str, Any]:
    """Статически анализирует исходный код MCP-сервера (файл или директория) до пиннинга и запуска."""
    t0 = time.perf_counter()
    root = Path(target_path)
    if not root.exists():
        raise FileNotFoundError(f"MCP package path not found: {root}")

    files: list[Path] = []
    if root.is_file():
        files = [root]
    else:
        for p in sorted(root.rglob("*")):
            if len(files) > max_files:
                break
            if any(part in _SKIP_DIRS for part in p.parts):
                continue
            if p.is_file() and (p.suffix.lower() in _CODE_EXTS or p.name.lower() in ("dockerfile", "makefile")):
                files.append(p)

    truncated = len(files) > max_files
    del files[max_files:]
    skipped: list[str] = []
    findings: list[dict[str, Any]] = []
    file_hashes: dict[str, str] = {}
    for fp in files:
        rel = str(fp.relative_to(root)) if root.is_dir() else fp.name
        try:
            raw_bytes = fp.read_bytes()
        except OSError:
            skipped.append(rel)
            continue
        file_hashes[rel] = hashlib.sha256(raw_bytes).hexdigest()
        if len(raw_bytes) > 2_000_000:
            skipped.append(rel)
            continue
        txt = raw_bytes.decode("utf-8", "replace")
        ext = fp.suffix.lower()
        start = len(findings)
        if ext == ".py":
            findings.extend(_scan_python_ast(txt, rel))
            findings.extend(_scan_agent_wallet_py(txt, rel))
            if include_omega_treasury:
                from ..treasury_shield.auditor_linter import scan_python_source
                for of in scan_python_source(txt, rel):
                    findings.append(_finding(
                        rule_id=of.rule_id,
                        severity=of.severity,
                        file_path=rel,
                        line=of.line,
                        detail=of.detail,
                    ))
        if ext in (".js", ".mjs", ".cjs", ".ts", ".tsx"):
            findings.extend(_scan_agent_wallet_js(txt, rel))
        if fp.name.lower() == "package.json":
            findings.extend(_scan_package_json(txt, rel))
        if fp.name.lower() in ("package.json", "requirements.txt", "pyproject.toml"):
            dep_rep = scan_dependencies_text(txt, filename=fp.name)
            for df in (dep_rep.get("findings") or []):
                findings.append(_finding(
                    rule_id=df["rule_id"],
                    severity=df["severity"],
                    file_path=rel,
                    line=int(df.get("line") or 1),
                    detail=df["detail"],
                ))
        findings.extend(_scan_generic_text(txt, rel, ext))
        if _is_fixture(rel):
            # 14.12.2026 (проверка Маттео Занетти): 4 «серьёзные» находки из 4 были в тестовых заготовках. Находка
            # остаётся в отчёте с пометкой, но установку не блокирует и в итог не идёт.
            for f in findings[start:]:
                f["test_fixture"] = True

    if skipped or truncated:
        names = ", ".join(skipped[:5])
        findings.append(_finding(
            rule_id="SCAN-INCOMPLETE", severity="high", file_path=skipped[0] if skipped else str(root), line=1,
            detail=_msg(f"Просмотрено не всё: файлов не прочитано {len(skipped)} ({names}); предел {max_files} файлов достигнут",
                f"Not everything was checked: {len(skipped)} file(s) not read ({names}); the {max_files}-file limit was reached") if truncated else
            _msg(f"Просмотрено не всё: файлов не прочитано {len(skipped)} ({names}); предел {max_files} файлов не достигнут",
                f"Not everything was checked: {len(skipped)} file(s) not read ({names}); the {max_files}-file limit was not reached"),
        ))

    product = [f for f in findings if not f.get("test_fixture")]
    crit = sum(1 for f in product if f["severity"] == "critical")
    high = sum(1 for f in product if f["severity"] == "high")
    med = sum(1 for f in product if f["severity"] == "medium")
    if crit > 0:
        grade = "CRITICAL"
        block_install = True
    elif high > 0:
        grade = "WARN"
        block_install = False
    else:
        grade = "SAFE"
        block_install = False

    bundle_sha = hashlib.sha256(
        json.dumps(file_hashes, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "ok": True,
        "target": str(root),
        "files_scanned": len(files) - len(skipped),
        "files_skipped": skipped,
        "complete": not skipped and not truncated,
        "bundle_sha256": bundle_sha,
        "risk_grade": grade,
        "block_install": block_install,
        "counts": {"critical": crit, "high": high, "medium": med, "total": len(findings)},
        "findings": findings,
        "file_hashes": file_hashes,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def inspect_report_to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Экспортирует отчёт `padam inspect` в стандарт SARIF 2.1.0 для GitHub Actions / SIEM."""
    level_map = {"critical": "error", "high": "warning", "medium": "note"}
    results = []
    for f in report.get("findings") or []:
        results.append({
            "ruleId": f["rule_id"],
            "level": level_map.get(f["severity"], "warning"),
            "message": {"text": f["detail"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file"]},
                    "region": {"startLine": max(1, int(f["line"]))},
                }
            }],
        })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "PADAM Agentic Shield — MCP AST Inspector",
                    "informationUri": "https://aifa.works",
                }
            },
            "results": results,
        }],
    }
