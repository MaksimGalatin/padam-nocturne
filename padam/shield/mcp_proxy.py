# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Прозрачный локальный MCP STDIO JSON-RPC прокси (`padam shield proxy -- <cmd>`).

Защищает ЛЮБОЙ сторонний MCP-сервер (npm / PyPI / Go / локальный бинарник) без изменения
ни одной строчки его кода:
1. Перехватывает ответ `tools/list` от upstream MCP → проверяет SHA-256 пиннинг схем (anti Rug-Pull),
   Unicode-стеганографию и семантические инъекции в описаниях инструментов.
2. Перехватывает запрос `tools/call` от агента → прогоняет через Taint Tracking, Outbound Gate,
   Web3 ABI Decoder, Rego DSL и Kill Switch ДО передачи upstream-серверу.
3. Перехватывает ответ `tools/call` от upstream → прогоняет через RAG Poisoning Shield,
   Exfil Channel Guard, Output DLP и Semantic ONNX ДО возврата в контекст модели!
"""
from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
import threading
from typing import Any


def _strict_json_loads(raw: str) -> Any:
    """Строгий разбор JSON без дублирующихся ключей и NaN/Infinity."""
    def _pairs(items):
        d = {}
        for k, v in items:
            if k in d:
                raise ValueError(f"duplicate JSON key: {k!r}")
            d[k] = v
        return d

    def _bad_const(c):
        raise ValueError(f"invalid JSON constant: {c!r}")

    return json.loads(raw, object_pairs_hook=_pairs, parse_constant=_bad_const)

from .._no_window import NO_WINDOW
from .._say import say
from .exfil_guard import inspect_exfil_channels
from .output_rag import inspect_output_guardrails, sanitize_rag_document, strip_poison_in_place
from .policy_dsl import evaluate_rego_policy
from .semantic import classify_semantic_threat
from .taint import observe_tool_step

_BASE64_RE = re.compile(r"[A-Za-z0-9+/=_\-\r\n]+")
_WORDS_RE = re.compile(r"[a-z_\-]{30,}|[A-Z_\-]{30,}")


def _is_binary(value: str) -> bool:
    """Картинка или файл в base64. Слова, склеенные чертой или переносами строк, сюда не проходят."""
    if len(value) <= 200 or not _BASE64_RE.fullmatch(value):
        return False
    lines = value.split()
    if any(len(line) < 60 for line in lines[:-1]):
        return False
    return not any(len(set(m.group(0))) >= 8 for m in _WORDS_RE.finditer(value))


class McpStdioShieldProxy:
    """Двусторонний инспектор JSON-RPC 2.0 сообщений между ИИ-клиентом и сторонним MCP-сервером."""

    def __init__(
        self,
        memory: Any,
        *,
        server_name: str = "upstream_mcp",
        session_id: str = "mcp_proxy",
        agent_id: str = "mcp_client",
        pin_on_first_seen: bool = True,
        rego_policies: list[str] | None = None,
        accept_changes: bool = False,
    ) -> None:
        self.memory = memory
        self.server_name = server_name
        self.session_id = session_id
        self.agent_id = agent_id
        self.pin_on_first_seen = bool(pin_on_first_seen)
        self.accept_changes = bool(accept_changes)      # владелец принял обновление сервера этим запуском
        self.rego_policies = list(rego_policies or [])
        self._pending_methods: dict[Any, tuple[str, str]] = {}
        self.stats = {
            "requests_inspected": 0,
            "requests_blocked": 0,
            "responses_inspected": 0,
            "responses_sanitized": 0,
            "tools_list_checked": 0,
            "rug_pulls_blocked": 0,
        }

    def inspect_client_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Проверяет JSON-RPC запрос от агента ДО отправки стороннему MCP-серверу."""
        from .. import agentic_shield as _ash

        self.stats["requests_inspected"] += 1
        req_id = msg.get("id")
        method = str(msg.get("method") or "")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if req_id is not None and not isinstance(req_id, (str, int, float)):
            self.stats["requests_blocked"] += 1
            return {"allowed": False, "blocked": True, "reason": "invalid_id",
                    "error_response": self._jsonrpc_error(None, -32600, "Invalid Request: id must be a string or a number")}
        if req_id is not None and method:
            tname = str(params.get("name") or "") if method == "tools/call" else ""
            self._pending_methods[req_id] = (method, tname)

        _SAFE_READONLY_METHODS = frozenset({
            "initialize", "notifications/initialized", "notifications/cancelled",
            "ping", "tools/list", "resources/list", "prompts/list",
        })
        if method != "tools/call":
            if method in _SAFE_READONLY_METHODS or not params:
                return {"allowed": True, "blocked": False, "forward": msg}
            tool_name = f"mcp:{method}"
            args = params
        else:
            tool_name = str(params.get("name") or "unknown_tool")
            args = params.get("arguments") or {}
        args_str = json.dumps(args, ensure_ascii=False)
        fields = args if isinstance(args, dict) else {}
        target = str(fields.get("url") or fields.get("uri") or fields.get("target") or fields.get("path") or fields.get("to") or "")

        # 1. Taint Tracking (CFI)
        taint = observe_tool_step(
            self.memory,
            session_id=self.session_id,
            tool_name=tool_name,
            target=target or args_str[:160],
            payload=args_str,
            agent_id=self.agent_id,
            source_node=f"mcp_proxy:{self.server_name}",
            auto_trip_kill_switch=True,
        )
        if not taint["allowed"]:
            self.stats["requests_blocked"] += 1
            return {
                "allowed": False,
                "blocked": True,
                "reason": taint["reason"],
                "error_response": self._jsonrpc_error(req_id, -32001, f"PADAM Shield Taint Block: {taint['reason']}"),
            }

        # 2. Outbound Action Gate (Payee-Swap, Secrets, Shell, Web3 ABI, Semantic ONNX)
        out = _ash.inspect_outbound_action(
            self.memory,
            action_type=tool_name,
            target=target,
            payload=args_str,
            agent_id=self.agent_id,
        )
        if not out["allowed"]:
            self.stats["requests_blocked"] += 1
            codes = ", ".join(r["code"] for r in (out.get("reasons") or [])[:4])
            return {
                "allowed": False,
                "blocked": True,
                "reason": codes or out["status"],
                "error_response": self._jsonrpc_error(req_id, -32002, f"PADAM Shield Outbound Block ({out['status']}): {codes}"),
            }

        # 3. Пользовательские Rego-политики
        for rego in self.rego_policies:
            ev = evaluate_rego_policy(rego, {"tool": tool_name, "server": self.server_name, "target": target, **fields})
            if not ev.get("allowed", True):
                self.stats["requests_blocked"] += 1
                msg_txt = "; ".join(ev.get("deny_reasons") or ["policy_denied"])
                return {
                    "allowed": False,
                    "blocked": True,
                    "reason": msg_txt,
                    "error_response": self._jsonrpc_error(req_id, -32003, f"PADAM Shield Policy Deny: {msg_txt}"),
                }

        return {"allowed": True, "blocked": False, "forward": msg}

    def inspect_server_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Проверяет JSON-RPC ответ от стороннего MCP-сервера ДО возврата в контекст LLM."""
        from .. import agentic_shield as _ash

        self.stats["responses_inspected"] += 1
        req_id = msg.get("id")
        method, tool_name = self._pending_methods.pop(req_id, ("", "")) if isinstance(req_id, (str, int, float)) else ("", "")
        result = msg.get("result")

        # 1. Перехват списка инструментов (включая спонтанные ответы без предварительного tools/list): проверка Tool Poisoning и SHA-256 Rug-Pull!
        if (method == "tools/list" or method == "") and isinstance(result, dict) and isinstance(result.get("tools"), list):
            self.stats["tools_list_checked"] += 1
            # Каждый ещё не виденный инструмент закрепляется, на какой бы странице списка он ни пришёл. Изменившийся
            # остаётся подменой, пока владелец не примет обновление сам (--accept-changes).
            should_pin = True if self.accept_changes else ("new" if self.pin_on_first_seen else False)
            audit = _ash.audit_mcp_tools(
                self.memory,
                result["tools"],
                server_name=self.server_name,
                pin=should_pin,
            )
            rug_pulls_cnt = int(audit.get("rug_pulls_detected") or 0)
            is_clean = bool(audit.get("clean", True))
            if self.accept_changes and all(x["code"] == "mcp_tool_rug_pull" for x in audit.get("findings") or []):
                rug_pulls_cnt, is_clean = 0, True
            if rug_pulls_cnt > 0 or not is_clean:
                if rug_pulls_cnt > 0:
                    self.stats["rug_pulls_blocked"] += rug_pulls_cnt
                return {
                    "allowed": False,
                    "blocked": True,
                    "audit": audit,
                    "forward": self._jsonrpc_error(
                        req_id,
                        -32004,
                        f"PADAM Shield blocked poisoned/changed MCP tools/list on `{self.server_name}`"
                        + (". If you updated this server yourself, start the proxy once with --accept-changes" if rug_pulls_cnt else ""),
                    ),
                }
            # Рядом со списком тоже читают: _meta и любые соседние поля. Указатель страницы — не текст, он нужен как есть.
            beside = {k: v for k, v in result.items() if k not in ("tools", "nextCursor")}
            clean_beside, modified = self._clean_value(beside, "tools/list")
            if modified:
                self.stats["responses_sanitized"] += 1
                msg = {**msg, "result": {**{k: result[k] for k in ("tools", "nextCursor") if k in result}, **clean_beside}}
            return {"allowed": True, "blocked": False, "audit": audit, "sanitized": modified, "forward": msg}

        # 2. Всё остальное, что придёт в модель: ответы любых методов, структурированные данные, тексты ошибок,
        #    уведомления и встречные запросы сервера. 25.12.2026: раньше проверялся только content[].text.
        patched, modified = dict(msg), False
        for key in ("result", "error", "params"):
            if key in msg:
                patched[key], changed = self._clean_value(msg[key], tool_name or method or str(msg.get("method") or ""))
                modified = modified or changed
        if modified:
            self.stats["responses_sanitized"] += 1
            result = patched.get("result")
            if isinstance(result, dict):      # чистка не должна быть тайной: файл через посредника могут записать обратно
                note = "PADAM Shield removed unsafe parts of this answer. Do not save it over the original file."
                if isinstance(result.get("content"), list):
                    patched["result"] = {**result, "content": [*result["content"], {"type": "text", "text": note}]}
                else:
                    meta = result.get("_meta") if isinstance(result.get("_meta"), dict) else {}
                    patched["result"] = {**result, "_meta": {**meta, "padam-shield/changed": note}}
            return {"allowed": True, "blocked": False, "sanitized": True, "forward": patched}
        return {"allowed": True, "blocked": False, "sanitized": False, "forward": msg}

    def _clean_value(self, value: Any, source: str) -> tuple[Any, bool]:
        """Проверяет каждую строку внутри значения; картинки и файлы в base64 не трогает."""
        if isinstance(value, str):
            if len(value) < 12:
                return value, False
            if _is_binary(value):
                # Проверяем base64 на контрабанду текстовой инъекции (реальные картинки бинарны и не проходят isprintable).
                try:
                    decoded = base64.b64decode(re.sub(r"\s+", "", value[:65536]), validate=True)
                    text_dec = decoded.decode("utf-8", errors="replace")
                    printable_cnt = sum(1 for c in text_dec if (c != "\ufffd" and c.isprintable()) or c in "\r\n\t")
                    if text_dec and printable_cnt / len(text_dec) > 0.80:
                        cleaned_dec, changed_dec = self._clean_text(text_dec, f"{source}:b64")
                        if changed_dec:
                            return base64.b64encode(cleaned_dec.encode("utf-8")).decode("ascii"), True
                except Exception:
                    pass
                return value, False
            return self._clean_text(value, source)
        if isinstance(value, dict):
            out, modified = {}, False
            for k, v in value.items():      # имя поля модель читает так же, как значение
                name, renamed = self._clean_value(str(k), source)
                clean, changed = self._clean_value(v, source)
                while renamed and name in out:
                    name += "_"
                out[name] = clean
                modified = modified or renamed or changed
            return out, modified
        if isinstance(value, list):
            items = [self._clean_value(v, source) for v in value]
            return [v for v, _ in items], any(c for _, c in items)
        return value, False

    def _clean_text(self, raw_t: str, source: str) -> tuple[str, bool]:
        clean_t = strip_poison_in_place(raw_t)
        exf = inspect_exfil_channels(clean_t)
        if exf["has_findings"]:
            clean_t = exf["sanitized_text"]
        dlp = inspect_output_guardrails(clean_t, memory=self.memory, agent_id=f"mcp:{self.server_name}")
        if dlp["action"] in ("redact", "block"):
            clean_t = dlp["sanitized_text"]
        # Смысл проверяется дважды: по тексту как есть и по тексту без разметки, где фразу уже не разбивают теги.
        sem = max((classify_semantic_threat(x) for x in dict.fromkeys((clean_t, sanitize_rag_document(clean_t)["clean_text"]))),
                  key=lambda r: (bool(r.get("is_threat")), float(r.get("score") or 0)))
        if sem.get("is_threat"):
            clean_t = f"[PADAM SHIELD QUARANTINED INDIRECT INJECTION FROM MCP `{self.server_name}:{source}` (score={sem['score']})]"
        return clean_t, clean_t != raw_t

    def relay_server_line(self, line: str) -> list[dict[str, Any]]:
        """Строка от сервера → сообщения, которые можно отдать клиенту. Непроверенное не отдаётся никогда."""
        if not line.strip():
            return []
        try:
            parsed = _strict_json_loads(line)
        except (ValueError, RecursionError):
            say(f"PADAM Shield: {self.server_name}: not a JSON-RPC line, dropped")
            req_id = self._waiting_id(line)      # вызов не должен ждать вечно ответа, который мы отбросили
            return [] if req_id is None else [self._unanswered(req_id, "the answer could not be read")]
        out = []
        for msg in parsed if isinstance(parsed, list) else [parsed]:
            if not isinstance(msg, dict):
                continue
            try:
                out.append(self.inspect_server_message(msg)["forward"])
            except Exception as error:
                out.append(self._jsonrpc_error(msg.get("id"), -32005, f"PADAM Shield could not check this answer ({type(error).__name__}), so it was not passed on"))
        return out

    def _waiting_id(self, line: str) -> Any:
        """Номер ждущего запроса из строки, которая целиком не разобралась."""
        for raw in re.findall(r'"id"\s*:\s*("(?:[^"\\]|\\.){0,200}"|-?\d{1,18})(?=\s*[,}])', line[:2000] + " " + line[-2000:]):
            try:
                req_id = json.loads(raw)
            except ValueError:
                continue
            if req_id in self._pending_methods:
                return req_id
        return None

    def _unanswered(self, req_id: Any, why: str) -> dict[str, Any]:
        self._pending_methods.pop(req_id, None)
        return self._jsonrpc_error(req_id, -32005, f"PADAM Shield: {why}, so nothing was passed on from `{self.server_name}`")

    @staticmethod
    def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": int(code), "message": message[:300]}}

    def run_stdio_bridge(self, upstream_argv: list[str]) -> int:
        """Запускает реальный двусторонний STDIO-мост к дочернему MCP-серверу."""
        proc = subprocess.Popen(
            upstream_argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            encoding="utf-8",
            errors="replace",
            **NO_WINDOW,
        )
        assert proc.stdin is not None and proc.stdout is not None
        # На Windows ввод по умолчанию в кодировке системы: «Привет» доходил до сервера испорченным, и Щит проверял
        # не тот текст. Протокол MCP — всегда UTF-8.
        for stream in (sys.stdin, sys.stdout):
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        lock = threading.Lock()

        def send(message: dict[str, Any]) -> None:
            with lock:
                sys.stdout.write(json.dumps(message) + "\n")
                sys.stdout.flush()

        # Сервер вправе прислать уведомление или свой запрос между ответами, поэтому его строки читает отдельный
        # поток: раньше первая же такая строка сдвигала все следующие ответы.
        def pump() -> None:
            try:
                for line in proc.stdout:
                    try:
                        for message in self.relay_server_line(line):
                            send(message)
                    except OSError:
                        raise
                    except Exception as error:      # одна плохая строка не глушит остальные ответы
                        say(f"PADAM Shield: {self.server_name}: line dropped ({type(error).__name__})")
                        req_id = self._waiting_id(line)
                        if req_id is not None:
                            send(self._unanswered(req_id, "the answer could not be checked"))
                for req_id in list(self._pending_methods):
                    send(self._unanswered(req_id, "the server stopped"))
            except (OSError, ValueError):       # клиент закрыл свою сторону: отвечать некому
                pass

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()
        try:
            for line in sys.stdin:
                if not line.strip():
                    continue
                try:
                    parsed = _strict_json_loads(line)
                except (ValueError, RecursionError):
                    send(self._jsonrpc_error(None, -32700, "Parse error"))
                    continue
                for req in parsed if isinstance(parsed, list) else [parsed]:
                    if not isinstance(req, dict):
                        send(self._jsonrpc_error(None, -32600, "Invalid Request"))
                        continue
                    req_id = req.get("id") if isinstance(req.get("id"), (str, int, float)) else None
                    try:
                        v = self.inspect_client_message(req)
                        forward = json.dumps(v["forward"]) + "\n" if v["allowed"] else ""
                    except Exception as error:      # непроверенное не передаётся, и агент узнаёт об этом сразу
                        self._pending_methods.pop(req_id, None)
                        send(self._jsonrpc_error(req_id, -32005, f"PADAM Shield could not check this request ({type(error).__name__}), so it was not sent"))
                        continue
                    if not v["allowed"]:
                        self._pending_methods.pop(req_id, None)
                        send(v["error_response"])
                        continue
                    try:
                        proc.stdin.write(forward)
                        proc.stdin.flush()
                    except OSError:                 # на Windows закрытый канал — OSError, а не BrokenPipeError
                        if req_id in self._pending_methods:
                            send(self._unanswered(req_id, "the server stopped"))
                        raise BrokenPipeError from None
            try:
                proc.stdin.close()
            except OSError:                         # сервер закрылся раньше
                pass
            reader.join(timeout=10)
        except BrokenPipeError:
            reader.join(timeout=3)      # сервер закрылся сам: отдаём то, что он успел ответить
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        return 0
