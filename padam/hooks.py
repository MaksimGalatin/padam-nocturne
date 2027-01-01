# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Хуки жизненного цикла (Lifecycle Hooks) для Claude Code, Codex и Gemini CLI.

Позволяет без единого облачного вызова ($0) автоматически подмешивать
релевантную память в начале сессии (SessionStart), при вводе запроса
(UserPromptSubmit / BeforeAgent) и перед вызовом инструмента (PreToolUse),
пропуская всё через DLP-очистку, бюджет токенов и защитную ограду,
и полностью исключая записи из карантина и чужих scope.

Перед вызовом инструмента (PreToolUse / BeforeTool) команда, адрес и текст вызова проходят ту же проверку, что и
исходящие действия агента. Сбой проверки — не разрешение: решает человек, а где спросить его нельзя, вызов остановлен.

Без установки ничего не работает. `padam hooks install` ставит в команду --on; без него нужен PADAM_HOOKS=1.
"""
from __future__ import annotations

import json
import re
import shlex
import sys
from pathlib import Path
from typing import Any

from . import atomic_file
from . import config, safety
from .i18n import t as _msg
from .memory import Memory

SUPPORTED_CLIENTS = ("claude", "codex", "gemini")
CLAUDE_HOOK_EVENTS = ("SessionStart", "UserPromptSubmit", "PreToolUse")
CODEX_HOOK_EVENTS = ("SessionStart", "UserPromptSubmit", "PreToolUse")
GEMINI_HOOK_EVENTS = ("SessionStart", "BeforeAgent", "BeforeTool")
HOOK_MARKER = "hooks run"
TOOL_EVENTS = ("PreToolUse", "BeforeTool")

# Инструменты, которые ничего не запускают и не отправляют: вопросы человеку, планы, помощники (их вызовы придут сами).
_QUIET_TOOLS = frozenset((
    "agent", "task", "todowrite", "write_todos", "taskcreate", "taskupdate", "tasklist", "taskget", "taskoutput", "taskstop",
    "askuserquestion", "ask_user", "enterplanmode", "exitplanmode", "toolsearch", "skill", "activate_skill", "bashoutput",
    "killshell", "save_memory", "update_plan",
))
# Работа с файлами на этом компьютере. Текст файла здесь не проверяется: иначе нельзя было бы править статью об атаках.
_FILE_TOOLS = frozenset((
    "read", "write", "edit", "multiedit", "notebookread", "notebookedit", "glob", "grep", "ls", "apply_patch", "read_file",
    "read_many_files", "write_file", "replace", "list_directory", "search_file_content", "grep_search",
))
_SHELL_TOOLS = frozenset(("bash", "powershell", "shell", "run_shell_command", "exec_command", "exec", "monitor"))
_KEY_FILE_RE = re.compile(r"(?i)(?:/\.ssh/id_(?:rsa|ed25519)|/\.aws/credentials|authorized_keys|\.env)")
_DEEP_PATH_RE = re.compile(
    r"(?i)(?!/(?:etc|usr|bin|sbin|lib\w*|boot|dev|proc|sys|system|library|windows)(?:/|$))"
    r"(?!/(?:home|users|root|[a-z]/users)/[^/]+/?$)(?:/[^/*?]+/[^/*?]+|(?:~|\$HOME|\$\{HOME\})/[^/*?]+/[^/*?]+)")
# Находки, в которых ошибиться трудно: их вызов останавливается, остальные решает человек.
_SURE_CODES = frozenset((
    "kill_switch_active", "canary_honeypot_exfiltration", "honeytoken_triggered", "dangerous_shell_command",
    "ssrf-cloud-metadata", "ssrf-cloud-metadata-ip", "secret_exfiltration_blocked",
))
_PATH_FIELDS = ("file_path", "notebook_path", "path", "absolute_path", "dir_path")


def check_tool_call(mem: Memory, *, event: str, tool_name: str, tool_input: Any) -> tuple[str, str, dict[str, Any] | None]:
    """(решение, причина, вердикт) по вызову инструмента: "" — не вмешиваться, "ask" — спросить человека, "deny" — запрет."""
    name = str(tool_name or "tool")
    low = name.lower()
    if low.rsplit("__", 1)[-1] in _QUIET_TOOLS or low.startswith(("mcp__padam__", "mcp_padam_")):       # свои инструменты PADAM проверяет сам
        return "", "", None
    args = tool_input if isinstance(tool_input, dict) else {"input": tool_input}
    if low in _FILE_TOOLS:
        from .shield.ssrf_path_guard import inspect_file_path_access
        for field in _PATH_FIELDS:
            res = inspect_file_path_access(str(args.get(field) or ""), operation=low)
            secret = next((f for f in res["findings"] if f["rule_id"] == "PATH-SENSITIVE-SECRET"), None)
            if secret:
                return "ask", f"PADAM: {secret['detail']}", None
        return "", "", None
    if low in _SHELL_TOOLS:
        return (*_check_command(mem, name, "\n".join(str(args.get(k) or "") for k in ("command", "cmd", "script", "input"))), None)
    from . import agentic_shield, guard_runtime
    target, text = guard_runtime.texts_of(args)
    if not (target or text):
        return "", "", None
    digest, shown = guard_runtime.exact_of(args)
    # counted: ложная тревога на чужом тексте не должна включать общий стоп и останавливать всю работу.
    verdict = agentic_shield.inspect_outbound_action(
        mem, action_type=f"hook:{name}", target=target, payload=text, agent_id=f"hook:{event}",
        new_domains_ok=True, exact=digest, shown=shown, counted=True,
    )
    if verdict["allowed"]:
        return "", "", verdict
    reasons = verdict.get("reasons") or []
    why = "; ".join(str(r.get("detail") or r.get("code")) for r in reasons[:3])
    sure = any(r.get("code") in _SURE_CODES for r in reasons)
    return ("deny" if sure else "ask"), f"PADAM: {name} (gate_id={verdict['gate_id']}): {why}"[:900], verdict


def _ordinary_cleanup(text: str, hit: re.Match) -> bool:
    """Удаление одной папки внутри проекта или временной — обычная уборка. Корень, домашняя и системная папки — нет."""
    if not re.match(r"(?i)rm\s", hit.group(0)):
        return False
    line = re.split(r"[\n;&|]", text[hit.start():], maxsplit=1)[0]
    targets = [t.strip("\"'") for t in line.split()[1:] if not t.startswith("-")]
    return bool(targets) and all(_DEEP_PATH_RE.match(t) and ".." not in t for t in targets)


def _check_command(mem: Memory, name: str, command: str) -> tuple[str, str]:
    """Команда на компьютере владельца. Правила для писем и платежей сюда не подходят: в командах полно длинных путей,
    хешей и адресов. Замер на настоящих командах показал, что с ними останавливалась бы почти каждая."""
    from . import agentic_shield, solana_crypto_shield
    from .shield import honeytoken
    text = safety.strip_invisible(command)
    if not text.strip():
        return "", ""
    if agentic_shield.is_alarm_lock(mem):
        return "deny", _msg("PADAM: включён общий стоп (Kill Switch), команды агентов остановлены. Снять его может владелец в PADAM Studio.",
                            "PADAM: the Kill Switch is on, agent commands are stopped. The owner can lift it in PADAM Studio.")
    if solana_crypto_shield.scan_canaries_in_payload(mem, text) or honeytoken.scan_for_honeytokens(
            mem, text, agent_id=f"hook:{name}", channel="command", trip_kill_switch=False).get("triggered"):
        return "deny", _msg("PADAM: в команде секрет-ловушка. Кто-то заставил агента прочитать приманку и выносит её.",
                            "PADAM: the command carries a decoy secret. Someone made the agent read the bait and is taking it out.")
    layers = [text, *solana_crypto_shield.deobfuscate_layers(text, max_layers=3)[:4]]
    hit = next((m for layer in layers for m in agentic_shield._DANGEROUS_SHELL_RE.finditer(layer) if not _ordinary_cleanup(layer, m)), None)
    if hit is None:
        return "", ""
    found = safety.clean(" ".join(hit.group(0).split()))[:160]
    if _KEY_FILE_RE.fullmatch(hit.group(0)):
        return "ask", _msg(f"PADAM: команда обращается к файлу с ключами: {found}", f"PADAM: the command touches a file with keys: {found}")
    return "deny", _msg(f"PADAM: опасная команда: {found}", f"PADAM: dangerous command: {found}")


def tool_decision_output(client: str, event: str, decision: str, reason: str, context: str = "") -> dict[str, Any]:
    """Ответ хука на языке клиента. Вопрос человеку умеет только Claude Code; у остальных «спросить» значит «остановить»."""
    if decision == "ask" and client != "claude":
        decision = "deny"
    specific: dict[str, Any] = {"hookEventName": event, "additionalContext": context}
    if decision:
        specific.update(permissionDecision=decision, permissionDecisionReason=reason)
    out: dict[str, Any] = {"hookSpecificOutput": specific}
    if decision == "deny" and client == "gemini":                 # Gemini CLI читает решение только здесь
        out.update(decision="deny", reason=reason)
    return out


def check_failed_output(client: str, event: str, exc: BaseException | str) -> dict[str, Any]:
    """Проверка не состоялась. Claude Code считает упавший хук разрешением, поэтому ответ даётся всегда."""
    what = exc if isinstance(exc, str) else f"{type(exc).__name__}: {safety.clean(str(exc))}"
    return tool_decision_output(client, event, "ask", _msg(
        f"PADAM не смог проверить этот вызов ({what[:200]}). Разрешайте, только если понимаете, что он делает.",
        f"PADAM could not check this call ({what[:200]}). Allow it only if you understand what it does."))


def _quote_cmd(parts: list[str]) -> str:
    return " ".join(shlex.quote(p) for p in parts)


def _build_hook_command(
    client: str,
    event: str,
    *,
    scope: str | None = None,
    token_budget: int = 800,
    python_exe: str | None = None,
) -> str:
    py = python_exe or sys.executable or "python"
    args = [py, "-m", "padam.cli", "hooks", "run", "--client", client, "--event", event, "--budget", str(int(token_budget)), "--on"]
    if scope:
        args.extend(["--scope", scope])
    return _quote_cmd(args)


def render_hook_context(
    mem: Memory,
    *,
    event: str = "SessionStart",
    query: str = "",
    scope: str | None = None,
    token_budget: int = 800,
    tool_name: str = "",
    briefing: bool = False,
    force: bool = False,
    actor: Any | None = None,
    tool_input: Any = None,
    client: str = "claude",
) -> dict[str, Any]:
    """Собирает безопасный контекст памяти для инъекции в хук жизненного цикла."""
    if briefing and (force or config.mcp_hooks_enabled() or config.mcp_briefing_enabled()):
        from .briefing import build_project_briefing
        br = build_project_briefing(
            mem,
            scope=scope,
            token_budget=token_budget,
            force=bool(force or config.mcp_briefing_enabled()),
            actor=actor,
        )
        fenced = br.get("fenced_text") or ""
        return {
            "enabled": bool(br.get("enabled")),
            "event": event,
            "scope": scope,
            "briefing": True,
            "items": br.get("sections", {}),
            "additionalContext": fenced,
            "hookSpecificOutput": {
                "hookEventName": event,
                "additionalContext": fenced,
            },
        }
    if not force and not config.mcp_hooks_enabled():
        return {
            "enabled": False,
            "event": event,
            "scope": scope,
            "items": [],
            "additionalContext": "",
            "hookSpecificOutput": {
                "hookEventName": event,
                "additionalContext": "",
            },
        }

    search_q = " ".join(part for part in (query.strip(), tool_name.strip()) if part).strip()
    if search_q:
        raw_hits = mem.recall(search_q, scope=scope, limit=20, actor=actor)
        candidates = [
            {
                "id": rec.id,
                "kind": rec.kind,
                "scope": rec.scope,
                "content": rec.content,
                "quarantined": bool(getattr(rec, "quarantine_reason", "")) or getattr(rec, "status", "active") == "quarantined",
            }
            for rec in raw_hits
        ]
    else:
        from . import roles
        sql = (
            "SELECT id, kind, scope, content, status, quarantine_reason FROM memory "
            "WHERE user_id = ? AND status = 'active' AND (quarantine_reason IS NULL OR quarantine_reason = '') "
        )
        params: list[Any] = [mem.user_id]
        if actor is not None:
            vis_sql, vis_params, _ = roles.visibility_sql(actor)
            sql += vis_sql + " "
            params.extend(vis_params)
        else:
            sql += "AND (visibility != 'private' OR agent_id IS NULL OR agent_id IN ('owner', 'user', 'desktop', 'studio', '')) "
        if scope is not None:
            sql += "AND scope = ? "
            params.append(scope)
        sql += "ORDER BY created_at DESC LIMIT 20"
        candidates = [
            {
                **dict(row),
                "quarantined": bool(row["quarantine_reason"]) or row["status"] == "quarantined",
            }
            for row in mem.store.query(sql, tuple(params))
        ]

    max_chars = max(120, int(token_budget) * 4)
    lines: list[str] = []
    selected: list[dict[str, Any]] = []
    used_chars = 0

    for rec in candidates:
        if rec.get("quarantined"):
            continue
        if scope is not None and rec.get("scope") != scope:
            continue
        cleaned, _ = safety.redact(str(rec.get("content") or ""))
        if config.mcp_dlp_shield_enabled():
            from .dlp_shield import DlpShield
            cleaned, _ = DlpShield(mem).sanitize_text(cleaned, record_audit=False)
        cleaned = safety.clean(cleaned)
        if not cleaned:
            continue
        entry = f"[{rec['kind']}|{rec['scope']}] {cleaned}"
        if lines and used_chars + len(entry) + 1 > max_chars:
            break
        if not lines and len(entry) > max_chars:
            entry = entry[:max_chars]
        lines.append(entry)
        used_chars += len(entry) + 1
        selected.append({"id": rec["id"], "kind": rec["kind"], "scope": rec["scope"], "text": entry})

    body = "\n".join(lines)
    fenced = safety.fence(body) if body else ""
    hook_specific: dict[str, Any] = {
        "hookEventName": event,
        "additionalContext": fenced,
    }
    shield_gate = None
    top_level: dict[str, Any] = {}
    if event in TOOL_EVENTS and tool_input is not None:
        decision, why, shield_gate = check_tool_call(mem, event=event, tool_name=tool_name, tool_input=tool_input)
        top_level = tool_decision_output(client, event, decision, why, fenced)
        hook_specific = top_level.pop("hookSpecificOutput")
    elif event in TOOL_EVENTS and query.strip():
        from . import agentic_shield
        gate_res = agentic_shield.inspect_outbound_action(
            mem,
            action_type=f"hook:{tool_name or 'tool'}",
            target="",
            payload=query,
            agent_id=f"hook:{event}",
        )
        shield_gate = gate_res
        if not gate_res["allowed"]:
            hook_specific["permissionDecision"] = "deny"
            hook_specific["permissionDecisionReason"] = (
                f"PADAM Agentic Shield blocked/held {tool_name or 'tool'} "
                f"(gate_id={gate_res['gate_id']}, risk={gate_res['risk_level']})"
            )
    return {
        "enabled": True,
        "event": event,
        "scope": scope,
        "token_budget": int(token_budget),
        "items": selected,
        "additionalContext": fenced,
        "shield_gate": shield_gate,
        "top_level": top_level,
        "hookSpecificOutput": hook_specific,
    }


def _padam_hook_entry(command: str, matcher: str | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "hooks": [
            {
                "type": "command",
                "command": command,
            }
        ]
    }
    if matcher is not None:
        entry["matcher"] = matcher
    return entry


def build_claude_hooks_config(
    *,
    scope: str | None = None,
    token_budget: int = 800,
    python_exe: str | None = None,
) -> dict[str, Any]:
    hooks: dict[str, list[dict[str, Any]]] = {}
    for ev in CLAUDE_HOOK_EVENTS:
        cmd = _build_hook_command("claude", ev, scope=scope, token_budget=token_budget, python_exe=python_exe)
        matcher = "*" if ev == "PreToolUse" else None
        hooks[ev] = [_padam_hook_entry(cmd, matcher=matcher)]
    return {"hooks": hooks}


def build_codex_hooks_config(
    *,
    scope: str | None = None,
    token_budget: int = 800,
    python_exe: str | None = None,
) -> dict[str, Any]:
    hooks: dict[str, list[dict[str, Any]]] = {}
    for ev in CODEX_HOOK_EVENTS:
        cmd = _build_hook_command("codex", ev, scope=scope, token_budget=token_budget, python_exe=python_exe)
        hooks[ev] = [_padam_hook_entry(cmd)]
    return {"hooks": hooks}


def build_gemini_hooks_config(
    *,
    scope: str | None = None,
    token_budget: int = 800,
    python_exe: str | None = None,
) -> dict[str, Any]:
    hooks: dict[str, list[dict[str, Any]]] = {}
    for ev in GEMINI_HOOK_EVENTS:
        cmd = _build_hook_command("gemini", ev, scope=scope, token_budget=token_budget, python_exe=python_exe)
        matcher = "*" if ev == "BeforeTool" else None
        hooks[ev] = [_padam_hook_entry(cmd, matcher=matcher)]
    return {"hooks": hooks}


def _is_padam_hook_item(item: Any) -> bool:
    if not isinstance(item, dict):
        return False
    for h in item.get("hooks") or []:
        if isinstance(h, dict) and HOOK_MARKER in str(h.get("command") or ""):
            return True
    return False


def _merge_hooks_json(existing: dict[str, Any], generated: dict[str, Any]) -> dict[str, Any]:
    out = dict(existing) if isinstance(existing, dict) else {}
    cur_hooks = dict(out.get("hooks") or {}) if isinstance(out.get("hooks"), dict) else {}
    gen_hooks = generated.get("hooks") or {}
    for ev, entries in gen_hooks.items():
        prev = cur_hooks.get(ev)
        kept = [x for x in (prev if isinstance(prev, list) else []) if not _is_padam_hook_item(x)]
        cur_hooks[ev] = kept + list(entries)
    out["hooks"] = cur_hooks
    return out


def _client_config_target(client: str, project_dir: Path) -> tuple[Path, dict[str, Any]]:
    if client == "claude":
        return project_dir / ".claude" / "settings.json", {}
    if client == "codex":
        return project_dir / ".codex" / "hooks.json", {}
    if client == "gemini":
        return project_dir / ".gemini" / "settings.json", {}
    raise ValueError(f"Unsupported hook client: {client}")


def install_hooks(
    client: str,
    *,
    project_dir: Path | str,
    scope: str | None = None,
    token_budget: int = 800,
    python_exe: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Устанавливает хуки жизненного цикла в локальные конфиги выбранного клиента (или all)."""
    root = Path(project_dir)
    targets = list(SUPPORTED_CLIENTS) if client == "all" else [client]
    builders = {
        "claude": build_claude_hooks_config,
        "codex": build_codex_hooks_config,
        "gemini": build_gemini_hooks_config,
    }
    installed: list[dict[str, Any]] = []
    for cl in targets:
        if cl not in builders:
            raise ValueError(f"Unsupported hook client: {cl}")
        cfg_path, _ = _client_config_target(cl, root)
        gen = builders[cl](scope=scope, token_budget=token_budget, python_exe=python_exe)
        existing: dict[str, Any] = {}
        if cfg_path.exists():
            from .setup_clients import _read_json_config
            try:
                existing = _read_json_config(cfg_path)
            except ValueError as exc:       # раньше такой файл считался пустым, и настройки человека пропадали
                raise ValueError(f"{cfg_path}: {exc}. The file was left unchanged: fix it and try again.") from exc
        merged = _merge_hooks_json(existing, gen)
        if not dry_run:
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            atomic_file.write(cfg_path, json.dumps(merged, ensure_ascii=False, indent=2) + "\n")
        installed.append({"client": cl, "path": str(cfg_path), "events": list((gen.get("hooks") or {}).keys())})
    return {
        "status": "dry_run" if dry_run else "installed",
        "hooks_enabled": bool(config.mcp_hooks_enabled()),
        "installed": installed,
    }


def hooks_status(project_dir: Path | str) -> dict[str, Any]:
    root = Path(project_dir)
    clients: dict[str, Any] = {}
    for cl in SUPPORTED_CLIENTS:
        cfg_path, _ = _client_config_target(cl, root)
        events: list[str] = []
        if cfg_path.exists():
            try:
                data = json.loads(cfg_path.read_text(encoding="utf-8"))
                for ev, arr in (data.get("hooks") or {}).items():
                    if isinstance(arr, list) and any(_is_padam_hook_item(x) for x in arr):
                        events.append(ev)
            except Exception:
                events = []
        clients[cl] = {"path": str(cfg_path), "exists": cfg_path.exists(), "padam_events": events}
    return {"hooks_enabled": bool(config.mcp_hooks_enabled()), "clients": clients}
