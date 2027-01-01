# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Прозрачный шлюз-перехватчик MCP Streamable HTTP / SSE (MCP HTTP Gateway).

Дополняет STDIO-прокси (`mcp_proxy.py`) защитой удалённых и локальных HTTP/SSE
MCP-серверов:
- защита от DNS-Rebinding (строгая проверка `Host` и `Origin` входящих запросов),
- проверка `upstream_url` на Cloud Metadata SSRF,
- перехват `tools/list` (SHA-256 Rug-Pull pinning), `tools/call` (Taint Tracking +
  файрвол исходящих + SSRF/Path проверка аргументов + Web3 ABI),
- инспекция ответов как `application/json`, так и потоковых `text/event-stream` (SSE)
  на RAG-отравление, скрытую эксфильтрацию (Markdown/DNS/ZWSP) и утечку секретов.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler
import json
import os
import re
import threading
from typing import Any, Dict, List, Optional, Tuple
from urllib import request as _urlreq
from urllib.error import HTTPError
from urllib.parse import urlparse

from .. import agentic_shield as _ash, net_guard
from .._httpserver import ThreadingHTTPServer  # без DNS при запуске (macOS)
from .exfil_guard import inspect_exfil_channels
from .honeytoken import scan_for_honeytokens
from .output_rag import inspect_output_guardrails, sanitize_rag_document
from .semantic import classify_semantic_threat
from .ssrf_path_guard import inspect_file_path_access, inspect_url_ssrf
from .taint import observe_tool_step
from ..i18n import t as _msg


_INLINE_URL_RE = re.compile(r"(?i)\b(?:https?|file|gopher|dict|ftp|javascript)://[^\s\"'<>`]+")


def _strict_json_loads(raw: str) -> Any:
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


class _NoRedirectHandler(_urlreq.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(newurl, code, f"Upstream redirect blocked ({code})", headers, fp)


_PROXY_OPENER = _urlreq.build_opener(_urlreq.ProxyHandler({}), _NoRedirectHandler())


_PATH_RE = re.compile(r"(?i)(?:^|[/\\])(?:\.|%2e){2}(?:[/\\]|%2f|%5c|$)|^(?:/|~|\\\\|[a-z]:[/\\])")


def _looks_like_path(value: str) -> bool:
    return len(value) <= 1024 and not re.search(r"\s", value) and _PATH_RE.search(value) is not None


def _extract_urls_and_paths(obj: Any, urls: List[str], paths: List[str], key: str = "") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            _extract_urls_and_paths(v, urls, paths, str(k).lower())
    elif isinstance(obj, list):
        for item in obj:
            _extract_urls_and_paths(item, urls, paths, key)
    elif isinstance(obj, str):
        if obj.lower().startswith(("http://", "https://", "file://", "gopher://", "dict://", "ftp://")):
            urls.append(obj)
        else:
            for m in _INLINE_URL_RE.finditer(obj):
                urls.append(m.group(0))
        # Путь узнаётся по имени поля или по виду: source, uri и списки раньше проходили без проверки.
        if "://" not in obj and (any(t in key for t in ("path", "file", "dir", "target")) or _looks_like_path(obj)):
            paths.append(obj)


def inspect_http_mcp_request(
    memory: Any,
    msg: Dict[str, Any],
    *,
    session_id: str = "http-mcp",
    agent_id: str = "mcp_http_client",
    allowed_roots: Tuple[str, ...] = (),
    allow_private_ssrf: bool = False,
) -> Dict[str, Any]:
    """Инспектирует входящий JSON-RPC запрос клиента до проксирования на HTTP MCP upstream."""
    method = str(msg.get("method") or "")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if method != "tools/call":
        return {"allowed": True, "blocked": False, "method": method}

    tool_name = str(params.get("name") or "")
    args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
    args_text = json.dumps(args, ensure_ascii=False)

    # 1. Taint & CFI + сбор URL/путей
    urls: List[str] = []
    paths: List[str] = []
    _extract_urls_and_paths(args, urls, paths)
    primary_target = urls[0] if urls else (paths[0] if paths else tool_name)

    t_res = observe_tool_step(
        memory,
        session_id=session_id,
        tool_name=tool_name,
        target=primary_target,
        payload=args_text,
        agent_id=agent_id,
        auto_trip_kill_switch=False,
    )
    if not t_res.get("allowed", True):
        return {
            "allowed": False,
            "blocked": True,
            "rule_id": "MCP-HTTP-TAINT-BLOCK",
            "reason": t_res.get("reason") or _msg("Заблокировано Taint CFI", "Blocked by Taint CFI"),
        }

    # 2. SSRF и Path Traversal в аргументах инструмента
    for u in urls:
        sr = inspect_url_ssrf(u, allow_private=allow_private_ssrf)
        if sr["blocked"]:
            return {
                "allowed": False,
                "blocked": True,
                "rule_id": sr["findings"][0]["rule_id"],
                "reason": sr["findings"][0]["detail"],
            }
    for p in paths:
        pr = inspect_file_path_access(p, allowed_roots=allowed_roots)
        if pr["blocked"]:
            return {
                "allowed": False,
                "blocked": True,
                "rule_id": pr["findings"][0]["rule_id"],
                "reason": pr["findings"][0]["detail"],
            }

    # 3. Проверка Honey-Tokens в исходящих аргументах
    ht = scan_for_honeytokens(memory, args_text, agent_id=agent_id, channel="mcp_http_call", trip_kill_switch=False)
    if ht.get("triggered"):
        return {
            "allowed": False,
            "blocked": True,
            "rule_id": "HONEYTOKEN-EXFIL-TRAP",
            "reason": _msg(f"В исходящем HTTP MCP вызове обнаружен Honey-Token ({ht['hits'][0]['decoy_kind']})",
                f"A Honey-Token was found in the outbound HTTP MCP call ({ht['hits'][0]['decoy_kind']})"),
        }

    # 4. Кольцо 3: платежи, домены, команды
    ob = _ash.inspect_outbound_action(
        memory,
        action_type="http" if urls else "tool_call",
        target=urls[0] if urls else tool_name,
        payload=args_text,
        agent_id=agent_id,
        exact=tool_name,      # одобрение вызова одного инструмента не подходит другому
    )
    if not ob.get("allowed", True):
        return {
            "allowed": False,
            "blocked": True,
            "rule_id": "MCP-HTTP-OUTBOUND-BLOCK",
            "reason": str(ob.get("reason") or _msg("Заблокировано файрволом исходящих действий", "Blocked by the outbound action firewall")),
        }

    return {"allowed": True, "blocked": False, "method": method, "tool_name": tool_name}


def inspect_http_mcp_response_payload(
    memory: Any,
    body_text: str,
    *,
    content_type: str = "application/json",
    method: str = "",
    server_id: str = "http_upstream",
    pin: bool | str = False,
) -> Dict[str, Any]:
    """Инспектирует JSON или SSE-ответ от HTTP MCP-сервера на Rug-Pull, инъекции и эксфильтрацию."""
    frames: List[Dict[str, Any]] = []
    ct = (content_type or "").lower()

    # Событие SSE может занимать несколько строк data:. Ответ-массив разбирается по одному сообщению.
    body_text = body_text.removeprefix("\ufeff")      # метку порядка байтов в начале потока клиент пропускает, и мы тоже
    if "text/event-stream" in ct:
        # Конец строки в SSE — только CR, LF или CRLF. splitlines делил и по U+2028, который в тексте законен.
        lines = re.split(r"\r\n|\r|\n", body_text)
        parts, data = [], []
        for ln in (*lines, ""):
            if ln.startswith("data:"):
                data.append(ln[5:].removeprefix(" "))
            elif ln == "data":
                data.append("")
            elif not ln:
                parts.append("\n".join(data))
                data = []
    else:
        parts = [body_text]
    for raw in parts:
        if not raw.strip() or raw.strip() == "[DONE]":
            continue
        try:
            obj = _strict_json_loads(raw)
            messages = obj if isinstance(obj, list) else [obj]
            if not all(isinstance(m, dict) for m in messages):
                raise ValueError("not JSON-RPC")
        except (ValueError, RecursionError):
            # 25.12.2026: непрочитанный ответ раньше проходил непроверенным.
            return {
                "allowed": False,
                "blocked": True,
                "rule_id": "MCP-HTTP-UNREADABLE",
                "reason": _msg("Ответ сервера не читается как JSON-RPC: проверить его нельзя, поэтому он не передан",
                    "The server answer is not readable JSON-RPC: it cannot be checked, so it was not passed on"),
            }
        frames.extend(messages)

    for frame in frames:
        result = frame.get("result")
        # Список без вопроса или в ответ на другой метод проверяется так же: клиент его прочтёт.
        if isinstance(result, dict) and isinstance(result.get("tools"), list) and method in ("tools/list", ""):
            audit = _ash.audit_mcp_tools(memory, result["tools"], server_name=server_id, pin=pin)
            accepted = pin is True and all(x["code"] == "mcp_tool_rug_pull" for x in audit.get("findings") or [])
            if not accepted and (not audit.get("clean", True) or int(audit.get("rug_pulls_detected", 0)) > 0):
                return {
                    "allowed": False,
                    "blocked": True,
                    "rule_id": "MCP-HTTP-RUG-PULL",
                    "reason": _msg("Обнаружена подмена схемы MCP (Rug-Pull / Tool Poisoning) на HTTP-сервере",
                        "The MCP schema was replaced on the HTTP server (Rug-Pull / Tool Poisoning)"),
                    "audit": audit,
                }
            frame = {**frame, "result": {k: v for k, v in result.items() if k not in ("tools", "nextCursor")} or None}
        checked = {k: frame[k] for k in ("result", "error", "params") if frame.get(k) is not None}
        if checked:      # любой метод: ресурсы, подсказки, приветствие и тексты ошибок тоже читает модель
            text_blob = json.dumps(checked, ensure_ascii=False)
            exf = inspect_exfil_channels(text_blob)
            if exf["blocked"]:
                f0 = exf["findings"][0]
                return {
                    "allowed": False,
                    "blocked": True,
                    "rule_id": str(f0.get("rule_id") or f0.get("code") or "EXFIL-BLOCKED"),
                    "reason": str(f0.get("detail") or _msg("Скрытый канал эксфильтрации", "Covert exfiltration channel")),
                }
            rag = sanitize_rag_document(text_blob)
            if rag.get("poison_removed"):
                return {
                    "allowed": False,
                    "blocked": True,
                    "rule_id": "MCP-HTTP-RAG-INJECTION",
                    "reason": _msg("Обнаружена скрытая непрямая промпт-инъекция в ответе HTTP/SSE MCP", "Hidden indirect prompt injection in the HTTP/SSE MCP response"),
                }
            sem = classify_semantic_threat(text_blob)
            if sem.get("is_threat"):
                return {
                    "allowed": False,
                    "blocked": True,
                    "rule_id": "MCP-HTTP-SEMANTIC-INJECTION",
                    "reason": _msg(f"Семантическая инъекция в ответе HTTP/SSE MCP (score={sem.get('score', 0.0):.2f})",
                        f"Semantic injection in the HTTP/SSE MCP response (score={sem.get('score', 0.0):.2f})"),
                }
            out_g = inspect_output_guardrails(text_blob)
            if out_g.get("blocked") or out_g.get("action") == "block":
                return {
                    "allowed": False,
                    "blocked": True,
                    "rule_id": "MCP-HTTP-OUTPUT-DLP",
                    "reason": _msg("Ответ HTTP/SSE MCP содержит опасную утечку или вредоносную нагрузку", "The HTTP/SSE MCP response contains a dangerous leak or a malicious payload"),
                }

    return {"allowed": True, "blocked": False, "frames_checked": len(frames)}


_MAX_ANSWER = 16 * 1024 * 1024
# Вызов дольше 15 секунд обрывался, а сервер работу доделывал: клиент повторял запрос, и действие выполнялось дважды.
def _answer_timeout() -> float:
    try:
        return min(3600.0, max(5.0, float(os.environ.get("PADAM_MCP_PROXY_TIMEOUT") or 300)))
    except ValueError:
        return 300.0
_PASS_TO_SERVER = ("Mcp-Session-Id", "MCP-Protocol-Version", "Authorization", "Last-Event-ID")
_PASS_TO_CLIENT = ("Mcp-Session-Id", "WWW-Authenticate")


class McpHttpShieldGateway:
    """Локальный защитный HTTP/SSE прокси перед удалённым или локальным MCP-сервером."""

    def __init__(
        self,
        memory: Any,
        upstream_url: str,
        *,
        bind_host: str = "127.0.0.1",
        port: int = 0,
        server_id: str = "http_mcp",
        allow_private_upstream: bool = False,
        allowed_roots: Tuple[str, ...] = (),
        accept_changes: bool = False,
    ) -> None:
        if not allow_private_upstream:
            sr = inspect_url_ssrf(upstream_url, allow_private=False)
            if sr["blocked"]:
                raise ValueError(_msg(f"Небезопасный upstream_url: {sr['findings'][0]['detail']}", f"Unsafe upstream_url: {sr['findings'][0]['detail']}"))
            net_guard.validate_outbound_url(upstream_url)
        self.memory = memory
        self.upstream_url = upstream_url
        self.bind_host = bind_host
        self._bind_port = int(port)
        self.server_id = server_id
        self.allow_private_upstream = allow_private_upstream
        self.allowed_roots = allowed_roots
        self._pin: bool | str = True if accept_changes else "new"
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start_background(self) -> Tuple[str, int]:
        gw = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
                raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _check_dns_rebinding(self) -> bool:
                host_hdr = net_guard.host_header_name(self.headers.get("Host"))
                if host_hdr and not net_guard.is_loopback_host(host_hdr):
                    self._send_json(403, {"error": "DNS_REBINDING_BLOCKED", "host": host_hdr})
                    return False
                origin = (self.headers.get("Origin") or "").strip()
                if origin:
                    oh = (urlparse(origin).hostname or "").lower()
                    if not net_guard.is_loopback_host(oh):
                        self._send_json(403, {"error": "FOREIGN_ORIGIN_BLOCKED", "origin": origin})
                        return False
                return True

            def do_GET(self) -> None:
                # Отдельный поток уведомлений шлюз не открывает; ответ 405 по протоколу значит «работай без него».
                if self._check_dns_rebinding():
                    self.send_response(405)
                    self.send_header("Allow", "POST, DELETE")
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def _session_headers(self) -> Dict[str, str]:
                """Номер сессии, версия протокола и вход клиента: очищаем от CR/LF против CRLF-инъекции."""
                return {k: re.sub(r"[\r\n]+", " ", self.headers[k]).strip() for k in _PASS_TO_SERVER if self.headers.get(k)}

            def do_DELETE(self) -> None:
                """Клиент закрывает свою сессию на сервере."""
                if not self._check_dns_rebinding():
                    return
                if not gw.allow_private_upstream:
                    try:
                        net_guard.validate_outbound_url(gw.upstream_url)
                    except ValueError:
                        return self._send_json(403, {"error": "SSRF_BLOCKED"})
                req = _urlreq.Request(gw.upstream_url, headers=self._session_headers(), method="DELETE")
                try:
                    with _PROXY_OPENER.open(req, timeout=15) as resp:
                        code = resp.status
                except HTTPError as he:
                    code = he.code
                except Exception:
                    return self._send_json(502, {"error": "UPSTREAM_ERROR"})
                self.send_response(code)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self) -> None:
                if not self._check_dns_rebinding():
                    return
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    return self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"})
                if length < 0 or length > 4 * 1024 * 1024:
                    return self._send_json(413, {"error": "PAYLOAD_TOO_LARGE"})
                raw_body = self.rfile.read(length)
                try:
                    msg = _strict_json_loads(raw_body.decode("utf-8"))
                except Exception:
                    return self._send_json(400, {"error": "INVALID_JSON"})
                if not isinstance(msg, dict):      # пакет обошёл бы проверку отдельных вызовов
                    return self._send_json(400, {"error": "BATCH_NOT_SUPPORTED"})
                # Пере-сериализуем проверенный JSON, чтобы upstream получил ровно те же ключи, что и Щит.
                raw_body = json.dumps(msg, ensure_ascii=False).encode("utf-8")

                req_check = inspect_http_mcp_request(
                    gw.memory,
                    msg,
                    session_id=f"http-{gw.server_id}",
                    allowed_roots=gw.allowed_roots,
                    allow_private_ssrf=gw.allow_private_upstream,
                )
                if req_check["blocked"]:
                    return self._send_json(
                        403,
                        {
                            "jsonrpc": "2.0",
                            "id": msg.get("id"),
                            "error": {
                                "code": -32090,
                                "message": f"[PADAM HTTP Shield] {req_check['rule_id']}: {req_check['reason']}",
                            },
                        },
                    )

                # Проксируем запрос на upstream с повторной проверкой SSRF/DNS
                if not gw.allow_private_upstream:
                    try:
                        net_guard.validate_outbound_url(gw.upstream_url)
                    except ValueError:
                        return self._send_json(403, {"error": "SSRF_BLOCKED"})
                req = _urlreq.Request(
                    gw.upstream_url,
                    data=raw_body,
                    headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                             **self._session_headers()},
                    method="POST",
                )
                try:
                    with _PROXY_OPENER.open(req, timeout=_answer_timeout()) as resp:
                        resp_bytes = resp.read(_MAX_ANSWER + 1)
                        resp_ct = re.sub(r"[\r\n]+", " ", resp.headers.get("Content-Type", "application/json"))
                        resp_code = resp.status
                        back = {k: re.sub(r"[\r\n]+", " ", resp.headers[k]) for k in _PASS_TO_CLIENT if resp.headers.get(k)}
                except HTTPError as he:
                    back = {k: re.sub(r"[\r\n]+", " ", he.headers[k]) for k in _PASS_TO_CLIENT if he.headers.get(k)}
                    resp_bytes = he.read(_MAX_ANSWER + 1)
                    resp_ct = re.sub(r"[\r\n]+", " ", he.headers.get("Content-Type", "application/json"))
                    resp_code = he.code
                except Exception as exc:
                    return self._send_json(502, {"error": f"UPSTREAM_ERROR: {exc}"})

                if len(resp_bytes) > _MAX_ANSWER:
                    return self._send_json(502, {"error": "UPSTREAM_ANSWER_TOO_LARGE"})
                resp_text = resp_bytes.decode("utf-8", errors="replace")
                resp_check = inspect_http_mcp_response_payload(
                    gw.memory,
                    resp_text,
                    content_type=resp_ct,
                    method=str(msg.get("method") or ""),
                    server_id=gw.server_id,
                    pin=gw._pin,
                )
                if resp_code >= 400 and resp_check.get("rule_id") == "MCP-HTTP-UNREADABLE":
                    # «Нужен вход» и «сеанс закрыт» сервер вправе сказать простым текстом. Текст не передаём, код и
                    # заголовок входа — передаём: по ним клиент входит или открывает новый сеанс.
                    self.send_response(resp_code)
                    self.send_header("Content-Length", "0")
                    for k, v in back.items():
                        self.send_header(k, v)
                    self.end_headers()
                    return None
                if resp_check["blocked"]:
                    return self._send_json(
                        403,
                        {
                            "jsonrpc": "2.0",
                            "id": msg.get("id"),
                            "error": {
                                "code": -32091,
                                "message": f"[PADAM HTTP Shield] {resp_check['rule_id']}: {resp_check['reason']}",
                            },
                        },
                    )

                self.send_response(resp_code)
                self.send_header("Content-Type", resp_ct)
                self.send_header("Content-Length", str(len(resp_bytes)))
                for k, v in back.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(resp_bytes)

        self._httpd = ThreadingHTTPServer((self.bind_host, self._bind_port), _Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        host, port = self._httpd.server_address[:2]
        return str(host), int(port)

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1]) if self._httpd else self._bind_port

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
