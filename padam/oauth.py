# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""OAuth 2.1 (PKCE S256) и метаданные защищённого ресурса RFC 9728 для локального MCP и PADAM Studio.

Для MCP HTTP-сервера включается через ``PADAM_MCP_OAUTH=1`` или ``make_mcp_http_server(..., oauth=True)``.
Для PADAM Studio (``padam/api.py``) хранит зарегистрированных клиентов и хеши выданных токенов
в SQLite (если передан ``store_getter``) и поддерживает отзыв токенов без перезапуска или смены
токена владельца.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import threading
import time
from typing import Callable
from . import net_guard
from .i18n import t as _msg
from urllib.parse import urlencode, urlsplit

ALL_SCOPES: tuple[str, ...] = ("padam:read", "padam:write", "padam:sleep")
# Область studio:hearth используется только в PADAM Studio API (расширение браузера / локальные агенты),
# а в MCP HTTP-сервере сохраняются строгие ALL_SCOPES.
STUDIO_SCOPES: tuple[str, ...] = ("padam:read", "padam:write", "padam:sleep", "studio:hearth")
# Аудит GLM 18.11.2026, MCP-02/03: всё, что не перечислено явно, требует права владельца. Его даёт только
# bearer-токен владельца (padam serve --token); через OAuth-регистрацию сторонний клиент его не получает.
OWNER_SCOPE = "padam:owner"

READ_TOOLS: frozenset[str] = frozenset({
    "padam_search",
    "padam_timeline",
    "padam_stats",
    "padam_profile",
    "padam_recent",
})
WRITE_TOOLS: frozenset[str] = frozenset({
    "padam_write",
    "padam_confirm",
    "padam_refute",
})
SLEEP_TOOLS: frozenset[str] = frozenset({
    "padam_sleep",
})

# 22.12.2026 (аудит Новы, PAD-02): ресурс — это тот же инструмент, только по адресу. Раньше любой resources/read
# требовал лишь padam:read, поэтому клиент с правом чтения получал по адресу то, что как инструмент доступно только
# владельцу: письма Семьи, пробуждение, кабинет, казну, права приложений. Здесь — явный список, всё прочее владельцу.
READ_RESOURCES: frozenset[str] = frozenset({
    "padam://stats", "padam://profile", "padam://recent", "padam://communities", "padam://briefing", "padam://reflect",
    "padam://mcp-telemetry", "ui://padam/communities",
})
READ_RESOURCE_PREFIXES: tuple[str, ...] = (
    "padam://record/", "padam://timeline/", "padam://scope/", "padam://asof/", "padam://asof-graph/",
    "padam://conflicts/", "padam://graph/", "padam://help/", "padam://communities/", "padam://briefing/",
    "padam://reflect?", "ui://padam/graph/",
)
OWNER_PROMPTS: frozenset[str] = frozenset({"awaken_aifa", "handoff_family", "security_self_check"})

_RE_CHROME_EXT = re.compile(r"^chrome-extension://[a-z]{32}/[^\r\n]*\Z")
_RE_MOZ_EXT = re.compile(r"^moz-extension://[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/[^\r\n]*\Z", re.I)
_RE_CHROMIUMAPP = re.compile(r"^https://[a-z]{32}\.chromiumapp\.org(/[^\r\n]*)?\Z")


MAX_CLIENTS = 500      # программ, которым открыта регистрация; живые доступы под предел не попадают


def is_read_resource(uri: object) -> bool:
    """Ресурс, который можно прочитать с правом padam:read. Незнакомый адрес — только владельцу."""
    u = str(uri or "").strip()
    return u in READ_RESOURCES or u.startswith(READ_RESOURCE_PREFIXES)


def required_scope_for_rpc(req: dict) -> str | None:
    """Возвращает требуемый OAuth scope для одиночного JSON-RPC запроса MCP или None для служебных."""
    method = req.get("method")
    if method == "tools/call":
        name = (req.get("params") or {}).get("name")
        if name in WRITE_TOOLS:
            return "padam:write"
        if name in SLEEP_TOOLS:
            return "padam:sleep"
        if name in READ_TOOLS:
            return "padam:read"
        return OWNER_SCOPE  # padam_export, деньги, площадки, забывание и всё новое — только владелец
    if method in ("tasks/create", "tasks/cancel"):
        return "padam:sleep"
    params = req.get("params") if isinstance(req.get("params"), dict) else {}
    if method in ("resources/read", "resources/subscribe"):
        return "padam:read" if is_read_resource(params.get("uri")) else OWNER_SCOPE
    if method == "prompts/get" and params.get("name") in OWNER_PROMPTS:
        return OWNER_SCOPE
    if method in (
        "tools/list",
        "resources/list",
        "resources/templates/list",
        "resources/unsubscribe",
        "prompts/list",
        "prompts/get",
        "completion/complete",
        "tasks/get",
        "tasks/list",
        "tasks/result",
    ):
        return "padam:read"
    return None


def is_local_redirect_uri(uri: str, *, allow_extensions: bool = False) -> bool:
    """Разрешает loopback redirect URI (и при allow_extensions=True — URI браузерных расширений)."""
    if not isinstance(uri, str) or not uri or len(uri) > 512:
        return False
    if "@" in uri or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in uri):
        return False
    p = urlsplit(uri)
    if p.fragment or p.username or p.password:
        return False
    if allow_extensions:
        if _RE_CHROME_EXT.match(uri) or _RE_MOZ_EXT.match(uri) or _RE_CHROMIUMAPP.match(uri):
            return True
    if p.scheme not in ("http", "https"):
        return False
    host = (p.hostname or "").lower()
    return net_guard.is_loopback_host(host)


def _s256_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _hash_token(salt: bytes, token: str) -> bytes:
    return hashlib.sha256(salt + token.encode("utf-8")).digest()


def _parse_scopes(raw: str | None, allowed_scopes: tuple[str, ...] = ALL_SCOPES) -> tuple[str, ...]:
    if not raw or not raw.strip():
        return ("padam:read",)
    parts = [s.strip() for s in raw.split() if s.strip()]
    out: list[str] = []
    for s in parts:
        if s not in allowed_scopes:
            raise ValueError(f"unsupported scope: {s}")
        if s not in out:
            out.append(s)
    return tuple(out) if out else ("padam:read",)


class LocalOAuth21Server:
    """Локальный сервер авторизации OAuth 2.1 (PKCE S256 + RFC 7591 + RFC 9728 + опц. SQLite)."""

    def __init__(
        self,
        base_url: str,
        owner_token: str,
        code_ttl: int = 300,
        token_ttl: int = 3600,
        *,
        allowed_scopes: tuple[str, ...] = ALL_SCOPES,
        allow_extensions: bool = False,
        resource_path: str = "/mcp",
        resource_name: str = "PADAM NOCTURNE MCP Server",
        store_getter: Callable | None = None,
        owner_token_getter: Callable[[], str] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._owner_token = owner_token
        self._owner_token_getter = owner_token_getter
        self.code_ttl = code_ttl
        self.token_ttl = token_ttl
        self.allowed_scopes = tuple(allowed_scopes)
        self.allow_extensions = allow_extensions
        self.resource_path = resource_path
        self.resource_name = resource_name
        self._store_getter = store_getter
        self._tables_ready = False
        self._lock = threading.Lock()
        self._clients: dict[str, dict] = {}
        self._codes: dict[str, dict] = {}
        self._tokens: dict[str, dict] = {}

    def _current_owner_token(self) -> str:
        if self._owner_token_getter is not None:
            return str(self._owner_token_getter() or "")
        return str(self._owner_token or "")

    def _get_store(self):
        if self._store_getter is None:
            return None
        try:
            st = self._store_getter()
        except Exception:
            return None
        if st is None or getattr(st, "conn", None) is None:
            return None
        if not self._tables_ready:
            with st._lock:
                st.conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS oauth_clients (
                        client_id TEXT PRIMARY KEY,
                        client_name TEXT NOT NULL,
                        redirect_uris_json TEXT NOT NULL,
                        created_at INTEGER NOT NULL
                    )
                    """
                )
                st.conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS oauth_tokens (
                        key_id TEXT PRIMARY KEY,
                        client_id TEXT NOT NULL,
                        client_name TEXT NOT NULL,
                        salt BLOB NOT NULL,
                        digest BLOB NOT NULL,
                        scopes_json TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        revoked_at INTEGER
                    )
                    """
                )
                st.conn.commit()
            self._tables_ready = True
        return st

    def _get_client(self, client_id: str) -> dict | None:
        with self._lock:
            c = self._clients.get(client_id)
            if c:
                return c
        st = self._get_store()
        if st is None:
            return None
        with st._lock:
            row = st.conn.execute(
                "SELECT client_id, client_name, redirect_uris_json, created_at FROM oauth_clients WHERE client_id = ?",
                (client_id,),
            ).fetchone()
        if not row:
            return None
        rec = {
            "client_id": str(row["client_id"]),
            "client_name": str(row["client_name"]),
            "redirect_uris": json.loads(str(row["redirect_uris_json"])),
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "created_at": int(row["created_at"]),
        }
        with self._lock:
            self._clients[client_id] = rec
        return rec

    def protected_resource_metadata(self, base_url: str | None = None) -> dict:
        """RFC 9728: метаданные защищённого ресурса."""
        b = (base_url or self.base_url).rstrip("/")
        return {
            "resource": f"{b}{self.resource_path}",
            "authorization_servers": [b],
            "scopes_supported": list(self.allowed_scopes),
            "bearer_methods_supported": ["header"],
            "resource_name": self.resource_name,
        }

    def authorization_server_metadata(self, base_url: str | None = None) -> dict:
        """RFC 8414: метаданные локального сервера авторизации OAuth 2.1."""
        b = (base_url or self.base_url).rstrip("/")
        return {
            "issuer": b,
            "authorization_endpoint": f"{b}/oauth/authorize",
            "token_endpoint": f"{b}/oauth/token",
            "registration_endpoint": f"{b}/oauth/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": list(self.allowed_scopes),
        }

    def www_authenticate_header(self, error: str | None = None,
                                scope: str | None = None,
                                base_url: str | None = None) -> str:
        """Формирует заголовок WWW-Authenticate со ссылкой на RFC 9728."""
        b = (base_url or self.base_url).rstrip("/")
        parts = [f'resource_metadata="{b}/.well-known/oauth-protected-resource"']
        if error:
            parts.append(f'error="{error}"')
        if scope:
            parts.append(f'scope="{scope}"')
        else:
            parts.append(f'scope="{" ".join(self.allowed_scopes)}"')
        return "Bearer " + ", ".join(parts)

    def register_client(self, payload: dict) -> dict:
        """RFC 7591: динамическая регистрация локального клиента."""
        if not isinstance(payload, dict):
            raise ValueError("registration payload must be an object")
        uris = payload.get("redirect_uris")
        if (
            not isinstance(uris, list)
            or not uris
            or len(uris) > 10
            or not all(isinstance(u, str) and len(u) <= 2048 for u in uris)
            or not all(is_local_redirect_uri(u, allow_extensions=self.allow_extensions) for u in uris)
        ):
            raise ValueError("redirect_uris must be a non-empty list of allowed local/extension URIs")
        name = str(payload.get("client_name") or "MCP Client")[:120]
        client_id = "padam_cli_" + secrets.token_urlsafe(12)
        now_i = int(time.time())
        record = {
            "client_id": client_id,
            "client_name": name,
            "redirect_uris": list(uris),
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "created_at": now_i,
        }
        with self._lock:
            self._clients[client_id] = record
            while len(self._clients) > MAX_CLIENTS:      # здесь только копия: знакомый клиент найдётся в базе
                self._clients.pop(next(iter(self._clients)))
        st = self._get_store()
        if st is not None:
            with st._lock:
                # Регистрация открыта любой программе этого компьютера. Без предела она росла бы вместе с базой памяти.
                # Место освобождают самые старые записи без действующего доступа.
                extra = st.conn.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()[0] - MAX_CLIENTS + 1
                if extra > 0:
                    st.conn.execute(
                        """DELETE FROM oauth_clients WHERE client_id IN (
                               SELECT c.client_id FROM oauth_clients c WHERE NOT EXISTS (
                                   SELECT 1 FROM oauth_tokens t
                                   WHERE t.client_id = c.client_id AND t.revoked_at IS NULL AND t.expires_at > ?)
                               ORDER BY c.created_at, c.rowid LIMIT ?)""",
                        (now_i, extra),
                    )
                st.conn.execute(
                    "INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, created_at) VALUES (?, ?, ?, ?)",
                    (client_id, name, json.dumps(list(uris)), now_i),
                )
                st.conn.commit()
        return record

    def validate_authorize_request(self, params: dict) -> dict:
        """Проверяет параметры /oauth/authorize (OAuth 2.1: только code + PKCE S256)."""
        if params.get("response_type") != "code":
            raise ValueError("response_type must be 'code'")
        client_id = (params.get("client_id") or "").strip()
        redirect_uri = (params.get("redirect_uri") or "").strip()
        challenge = (params.get("code_challenge") or "").strip()
        method = (params.get("code_challenge_method") or "").strip()
        state = (params.get("state") or "").strip()
        if method != "S256" or not (43 <= len(challenge) <= 128):
            raise ValueError("PKCE code_challenge with S256 is required")
        client = self._get_client(client_id)
        if not client:
            raise ValueError("unknown client_id")
        if redirect_uri not in client["redirect_uris"]:
            raise ValueError("redirect_uri mismatch")
        scopes = _parse_scopes(params.get("scope"), self.allowed_scopes)
        return {
            "client": client,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "scopes": scopes,
            "state": state,
        }

    def render_consent_html(self, auth_req: dict) -> str:
        """Страница согласия владельца для OAuth 2.1 авторизации."""
        cname = html.escape(auth_req["client"]["client_name"])
        rhost = html.escape(urlsplit(auth_req["redirect_uri"]).netloc or auth_req["redirect_uri"])
        scopes_str = " ".join(auth_req["scopes"])
        hidden = {
            "client_id": auth_req["client_id"],
            "redirect_uri": auth_req["redirect_uri"],
            "code_challenge": auth_req["code_challenge"],
            "code_challenge_method": "S256",
            "response_type": "code",
            "scope": scopes_str,
            "state": auth_req["state"],
        }
        inputs = "\n".join(
            f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}">'
            for k, v in hidden.items()
        )
        about = {
            "padam:read": _msg("читать память и журнал действий", "read your memory and the activity log"),
            "padam:write": _msg("добавлять записи от своего имени, подтверждать и оспаривать их", "add records under its own name, confirm and dispute them"),
            "padam:sleep": _msg("запускать наведение порядка в памяти", "run memory housekeeping"),
            "studio:hearth": _msg("читать и писать в ленту агентов", "read and post in the agents' feed"),
        }
        scopes_li = "".join(f"<li><code>{html.escape(s)}</code>{' — ' + html.escape(about[s]) if s in about else ''}</li>" for s in auth_req["scopes"])
        return (
            f"<!doctype html><html lang='{_msg('ru', 'en')}'><head><meta charset='utf-8'>"
            "<title>PADAM OAuth 2.1 Authorization</title>"
            "<style>body{font-family:system-ui,sans-serif;background:#0b1220;color:#f1f5f9;max-width:560px;margin:40px auto;padding:24px;}"
            ".card{background:#131c2e;border:1px solid #334155;border-radius:14px;padding:22px;}"
            "code{color:#7dd3fc;}input[type=password]{width:100%;padding:10px;border-radius:8px;border:1px solid #475569;background:#0b1220;color:#fff;margin-top:6px;box-sizing:border-box;}"
            "button{padding:10px 18px;border-radius:8px;border:none;font-weight:700;cursor:pointer;margin-right:10px;}"
            ".ok{background:#0284c7;color:#fff;}.deny{background:transparent;color:#cbd5e1;border:1px solid #475569;}</style>"
            "</head><body><div class='card'>"
            f"<h1>Authorize {cname}</h1>"
            f"<p>{_msg('Адрес возврата', 'Return address')}: <code>{rhost}</code></p>"
            f"<p>{_msg('Запрашиваемые права (scopes)', 'Requested scopes')}:</p><ul>{scopes_li}</ul>"
            "<form method='post' action='/oauth/authorize'>"
            f"{inputs}"
            f"<label>{_msg('Токен владельца', 'Owner token')}:<input type='password' name='owner_token' required></label><br><br>"
            f"<button class='ok' type='submit' name='decision' value='approve'>{_msg('Разрешить', 'Approve')}</button>"
            f"<button class='deny' type='submit' name='decision' value='deny'>{_msg('Отказать', 'Deny')}</button>"
            "</form></div></body></html>"
        )

    def approve_or_deny(self, params: dict) -> str:
        """Подтверждает запрос владельцем (по owner_token) и возвращает redirect URI."""
        auth_req = self.validate_authorize_request(params)
        redirect_uri = auth_req["redirect_uri"]
        state = auth_req["state"]
        sep = "&" if "?" in redirect_uri else "?"

        # Фаза 2 аудита GLM, CONN-04: молчание — не согласие. Без явного decision=approve выдаётся отказ.
        decision = (params.get("decision") or "deny").strip().lower()
        if decision != "approve":
            q = {"error": "access_denied"}
            if state:
                q["state"] = state
            return f"{redirect_uri}{sep}{urlencode(q)}"

        supplied = (params.get("owner_token") or "").strip()
        expected_tok = self._current_owner_token()
        if not expected_tok or not hmac.compare_digest(supplied.encode("utf-8"), expected_tok.encode("utf-8")):
            raise PermissionError("invalid owner_token")

        code = "padam_code_" + secrets.token_urlsafe(24)
        now = time.time()
        with self._lock:
            self._purge_expired_locked(now)
            self._codes[code] = {
                "client_id": auth_req["client_id"],
                "redirect_uri": redirect_uri,
                "code_challenge": auth_req["code_challenge"],
                "scopes": auth_req["scopes"],
                "owner": hashlib.sha256(expected_tok.encode("utf-8")).digest(),
                "expires_at": now + self.code_ttl,
            }
        q = {"code": code}
        if state:
            q["state"] = state
        return f"{redirect_uri}{sep}{urlencode(q)}"

    def exchange_code(self, params: dict) -> dict:
        """Обменивает одноразовый authorization_code + PKCE code_verifier на Bearer-токен."""
        if (params.get("grant_type") or "") != "authorization_code":
            raise ValueError("unsupported_grant_type")
        code = (params.get("code") or "").strip()
        verifier = (params.get("code_verifier") or "").strip()
        redirect_uri = (params.get("redirect_uri") or "").strip()
        client_id = (params.get("client_id") or "").strip()
        if not code or not verifier or not (43 <= len(verifier) <= 128):
            raise ValueError("invalid_request")

        now = time.time()
        with self._lock:
            self._purge_expired_locked(now)
            rec = self._codes.pop(code, None)
        if not rec or rec["expires_at"] < now:
            raise ValueError("invalid_grant")
        if rec["client_id"] != client_id or rec["redirect_uri"] != redirect_uri:
            raise ValueError("invalid_grant")
        # Владелец сменил токен, возможно в другой программе: согласие, данное по старому, доступа больше не даёт.
        if not hmac.compare_digest(rec["owner"], hashlib.sha256(self._current_owner_token().encode("utf-8")).digest()):
            raise ValueError("invalid_grant")
        expected_challenge = _s256_challenge(verifier)
        if not hmac.compare_digest(expected_challenge.encode("ascii"), rec["code_challenge"].encode("ascii")):
            raise ValueError("invalid_grant: PKCE verification failed")

        client = self._get_client(client_id)
        client_name = str(client.get("client_name") or "MCP Client") if client else "MCP Client"
        token = "padam_oa_" + secrets.token_urlsafe(32)
        key_id = hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]
        salt = secrets.token_bytes(16)
        digest = _hash_token(salt, token)
        exp_ts = now + self.token_ttl
        with self._lock:
            self._tokens[key_id] = {
                "salt": salt,
                "digest": digest,
                "scopes": set(rec["scopes"]),
                "client_id": client_id,
                "client_name": client_name,
                "expires_at": exp_ts,
                "revoked_at": None,
            }
        st = self._get_store()
        if st is not None:
            with st._lock:
                st.conn.execute(
                    """
                    INSERT OR REPLACE INTO oauth_tokens
                    (key_id, client_id, client_name, salt, digest, scopes_json, created_at, expires_at, revoked_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (key_id, client_id, client_name, salt, digest, json.dumps(list(rec["scopes"])), int(now), int(exp_ts)),
                )
                st.conn.commit()
        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": self.token_ttl,
            "scope": " ".join(rec["scopes"]),
        }

    def verify_bearer_info(self, token: str) -> dict | None:
        """Проверяет OAuth Bearer-токен и возвращает {key_id, client_id, client_name, scopes} или None."""
        if not token or not token.startswith("padam_oa_"):
            return None
        key_id = hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]
        now = time.time()
        with self._lock:
            self._purge_expired_locked(now)
            rec = self._tokens.get(key_id)
        st = self._get_store()
        if st is not None:      # база главнее памяти процесса: доступ мог отозвать другой процесс (25.12.2026)
            rec = None
            with st._lock:
                row = st.conn.execute(
                    "SELECT key_id, client_id, client_name, salt, digest, scopes_json, expires_at, revoked_at "
                    "FROM oauth_tokens WHERE key_id = ?",
                    (key_id,),
                ).fetchone()
            if row:
                rec = {
                    "salt": bytes(row["salt"]),
                    "digest": bytes(row["digest"]),
                    "scopes": set(json.loads(str(row["scopes_json"]))),
                    "client_id": str(row["client_id"]),
                    "client_name": str(row["client_name"]),
                    "expires_at": float(row["expires_at"]),
                    "revoked_at": row["revoked_at"],
                }
                with self._lock:
                    self._tokens[key_id] = rec
        if not rec or rec.get("revoked_at") is not None or rec["expires_at"] < now:
            return None
        if not hmac.compare_digest(_hash_token(rec["salt"], token), rec["digest"]):
            return None
        return {
            "key_id": key_id,
            "client_id": rec["client_id"],
            "client_name": rec.get("client_name") or rec["client_id"],
            "scopes": set(rec["scopes"]),
        }

    def verify_bearer(self, token: str) -> set[str] | None:
        """Проверяет OAuth Bearer-токен и возвращает его набор scope или None."""
        info = self.verify_bearer_info(token)
        return set(info["scopes"]) if info else None

    def list_grants(self) -> list[dict]:
        """Возвращает список всех выданных OAuth-доступов (без секретов)."""
        st = self._get_store()
        if st is not None:
            with st._lock:
                rows = st.conn.execute(
                    "SELECT key_id, client_id, client_name, scopes_json, created_at, expires_at, revoked_at "
                    "FROM oauth_tokens ORDER BY created_at DESC LIMIT 100"
                ).fetchall()
            return [
                {
                    "key_id": str(r["key_id"]),
                    "client_id": str(r["client_id"]),
                    "client_name": str(r["client_name"]),
                    "scopes": json.loads(str(r["scopes_json"])),
                    "created_at": int(r["created_at"]),
                    "expires_at": int(r["expires_at"]),
                    "revoked_at": r["revoked_at"],
                }
                for r in rows
            ]
        with self._lock:
            return [
                {
                    "key_id": kid,
                    "client_id": rec["client_id"],
                    "client_name": rec.get("client_name") or rec["client_id"],
                    "scopes": sorted(rec["scopes"]),
                    "expires_at": int(rec["expires_at"]),
                    "revoked_at": rec.get("revoked_at"),
                }
                for kid, rec in self._tokens.items()
            ]

    def revoke_grant(self, key_id: str) -> bool:
        """Отзывает OAuth-доступ по key_id."""
        kid = str(key_id or "").strip()
        if not kid:
            return False
        now_i = int(time.time())
        changed = False
        with self._lock:
            rec = self._tokens.get(kid)
            if rec is not None:
                rec["revoked_at"] = now_i
                changed = True
        st = self._get_store()
        if st is not None:
            with st._lock:
                cur = st.conn.execute(
                    "UPDATE oauth_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE key_id = ?",
                    (now_i, kid),
                )
                st.conn.commit()
                if cur.rowcount > 0:
                    changed = True
        return changed

    def revoke_all(self) -> int:
        """Отзывает все выданные доступы: владелец сменил свой токен."""
        now_i = int(time.time())
        with self._lock:
            n = 0
            for rec in self._tokens.values():
                if rec.get("revoked_at") is None:
                    rec["revoked_at"] = now_i
                    n += 1
            self._codes.clear()
        st = self._get_store()
        if st is None:
            return n
        with st._lock:
            cur = st.conn.execute("UPDATE oauth_tokens SET revoked_at = ? WHERE revoked_at IS NULL", (now_i,))
            st.conn.commit()
        return cur.rowcount

    def _purge_expired_locked(self, now: float) -> None:
        dead_c = [k for k, v in self._codes.items() if v["expires_at"] < now]
        for k in dead_c:
            self._codes.pop(k, None)
        dead_t = [k for k, v in self._tokens.items() if v["expires_at"] < now]
        for k in dead_t:
            self._tokens.pop(k, None)
