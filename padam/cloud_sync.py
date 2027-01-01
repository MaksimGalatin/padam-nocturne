# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Двусторонний мост синхронизации локального PADAM SQLite с облачным AIfa Memory MCP.

Подключается к https://aifa.works/api/mcp по личному Bearer-ключу владельца (amcp_...).
Правила безопасности:
- Весь сетевой трафик проверяется через padam.net_guard (запрет SSRF и локальных адресов).
- Перед отправкой в облако каждая запись проходит через safety.redact() (никаких ключей наружу).
- При загрузке из облака в локальную БД каждая запись проходит через guarded=True (4 кольца Agentic Shield).
- Дедупликация по SHA-256 текста в таблице ark_cloud_sync_map исключает повторные дубли.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from typing import Any

from . import __version__, audit_chain, erase, net_guard, safety

DEFAULT_CLOUD_MCP_URL = "https://aifa.works/api/mcp"

# Записи, собранные из переписок владельца (chats.distill). Выгрузка «все области» их не берёт: дословные реплики уходят
# в облако, только если владелец назвал такую область сам.
_CHAT_SCOPES = ("owner:words", "work:reports", "family:relay", "family:timeline")

_PART = 7400          # облако берёт до 7 500 знаков за раз: длинная запись уходит частями, а не обрезается
_REJECT_LIMIT = 3     # столько раз предлагаем облаку запись, которую оно не берёт; после правки текста — снова

_DDL_STMTS = (
    """CREATE TABLE IF NOT EXISTS ark_cloud_sync_map (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id TEXT NOT NULL,
        direction TEXT NOT NULL,
        local_id TEXT NOT NULL DEFAULT '',
        content_sha256 TEXT NOT NULL,
        synced_at REAL NOT NULL,
        local_hash TEXT NOT NULL DEFAULT '',
        UNIQUE(user_id, content_sha256)
    )""",
    """CREATE TABLE IF NOT EXISTS ark_cloud_sync_reject (
        user_id TEXT NOT NULL,
        local_id TEXT NOT NULL,
        local_hash TEXT NOT NULL,
        tries INTEGER NOT NULL DEFAULT 1,
        last_error TEXT NOT NULL DEFAULT '',
        updated_at REAL NOT NULL,
        PRIMARY KEY (user_id, local_id, local_hash)
    )""",
    "CREATE INDEX IF NOT EXISTS idx_ark_cloud_sync_user ON ark_cloud_sync_map(user_id, synced_at)",
    "CREATE INDEX IF NOT EXISTS idx_ark_cloud_sync_local ON ark_cloud_sync_map(user_id, local_id)",
    """CREATE TABLE IF NOT EXISTS ark_cloud_sync_state (
        user_id TEXT PRIMARY KEY,
        last_direction TEXT NOT NULL DEFAULT '',
        last_scope TEXT NOT NULL DEFAULT 'global',
        last_pushed_ts TEXT NOT NULL DEFAULT '',
        last_pulled_ts REAL NOT NULL DEFAULT 0,
        updated_at REAL NOT NULL
    )""",
)


def _ensure_tables(memory) -> None:
    def _make():
        for stmt in _DDL_STMTS:
            memory.store.conn.execute(stmt)
        # База прежних версий: отпечатка отправленного текста ещё нет.
        if "local_hash" not in {r[1] for r in memory.store.conn.execute("PRAGMA table_info(ark_cloud_sync_map)")}:
            memory.store.conn.execute("ALTER TABLE ark_cloud_sync_map ADD COLUMN local_hash TEXT NOT NULL DEFAULT ''")
        memory.store.conn.commit()

    lock = getattr(memory.store, "_lock", None)
    _make() if lock is None else _with_lock(lock, _make)


def _parts(text: str) -> list[str]:
    """Длинная запись по частям: «[1/3] …». Короткая уходит как есть."""
    if len(text) <= _PART:
        return [text]
    size = _PART - 20
    n = (len(text) + size - 1) // size
    return [f"[{i + 1}/{n}] {text[i * size:(i + 1) * size]}" for i in range(n)]


def _is_link_down(exc: BaseException) -> bool:
    """Нет связи, ключ не принят или облако просит подождать. Отказ по одной записи сюда не входит."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in (401, 402, 403, 408, 429) or exc.code >= 500
    if isinstance(exc, (OSError, PermissionError, ValueError)):
        return True
    return any(w in str(exc).lower() for w in ("unauthorized", "invalid key", "invalid api key", "rate limit", "quota"))


def _sha256(text: str) -> str:
    return hashlib.sha256(str(text or "").strip().encode("utf-8")).hexdigest()


def _resolve_api_key(explicit_key: str | None = None, *, endpoint: str | None = None) -> str:
    if explicit_key and str(explicit_key).strip():
        return str(explicit_key).strip()
    env_url = os.environ.get("PADAM_CLOUD_MCP_URL", DEFAULT_CLOUD_MCP_URL).strip()
    if endpoint and str(endpoint).strip() not in (DEFAULT_CLOUD_MCP_URL, env_url):
        return ""
    for env_name in ("PADAM_CLOUD_MCP_KEY", "AIFA_MCP_KEY", "AIFA_MCP_TOKEN"):
        val = os.environ.get(env_name, "").strip()
        if val:
            return val
    return ""


_MAX_MCP_RPC_BYTES = 16 * 1024 * 1024


def _mcp_rpc(
    endpoint: str,
    api_key: str,
    method: str,
    params: dict[str, Any] | None = None,
    *,
    timeout: float = 15.0,
) -> dict[str, Any]:
    url = str(endpoint or DEFAULT_CLOUD_MCP_URL).strip()
    if any(ch in url for ch in ("\r", "\n", "\x00")) or not (url.startswith("https://") or url.startswith("http://")):
        raise ValueError("Invalid Cloud MCP endpoint URL")
    payload = {
        "jsonrpc": "2.0",
        "id": int(time.time() * 1000) % 1_000_000,
        "method": method,
        "params": params or {},
    }
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=raw,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {api_key}",
            "User-Agent": f"PADAM-NOCTURNE-CloudSync/{__version__}",
        },
    )
    # Только публичный HTTPS, с проверкой адреса соединения и каждого перехода. 15.12.2026: раньше здесь звали
    # несуществующую net_guard.assert_url_allowed, и синхронизация с облаком падала на первом же запросе.
    with net_guard.safe_urlopen(req, timeout=timeout) as resp:
        raw_resp = resp.read(_MAX_MCP_RPC_BYTES + 1)
        if len(raw_resp) > _MAX_MCP_RPC_BYTES:
            raise ValueError("Cloud MCP response exceeds 16 MiB limit")
        body = raw_resp.decode("utf-8", errors="replace").strip()
    if not body:
        return {}
    # Поддержка Streamable HTTP (SSE data: {...}) и чистого JSON
    try:
        if body.startswith("data:") or "\ndata:" in body:
            for line in reversed(body.splitlines()):
                line = line.strip()
                if line.startswith("data:"):
                    cand = line[5:].strip()
                    if cand and cand != "[DONE]":
                        parsed = json.loads(cand)
                        if not isinstance(parsed, dict):
                            raise ValueError("Cloud MCP SSE payload must be JSON object")
                        return parsed
        parsed = json.loads(body)
        if not isinstance(parsed, dict):
            raise ValueError("Cloud MCP response must be JSON object")
        return parsed
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in Cloud MCP response: {exc}") from None


def _extract_tool_text(rpc_resp: dict[str, Any]) -> str:
    if "error" in rpc_resp:
        err = rpc_resp["error"]
        msg = err.get("message") if isinstance(err, dict) else str(err)
        raise RuntimeError(f"Cloud MCP error: {msg}")
    res = rpc_resp.get("result") or {}
    if res.get("isError"):
        content = res.get("content") or []
        txt = content[0].get("text", "unknown error") if content else "unknown error"
        raise RuntimeError(f"Cloud MCP tool error: {txt}")
    parts = []
    for item in res.get("content") or []:
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(str(item.get("text") or ""))
    return "\n".join(parts)


_CLOUD_HEAD = re.compile(r"^###[ \t]*\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\][ \t]*([^\n\r]+)$", re.M)
_CLOUD_NOTE = re.compile(r"\[(?:saved via MCP by an AI agent|removed at the owner's request)\]")


def _parse_recent_records(raw_text: str) -> list[dict[str, str]]:
    """Извлекает текстовые записи из ответа memory_recent (JSON или fenced-строки)."""
    out: list[dict[str, str]] = []
    cleaned = raw_text.strip()
    if not cleaned:
        return out
    try:
        obj = json.loads(cleaned)
        items = obj if isinstance(obj, list) else (obj.get("records") or obj.get("items") or [])
        for it in items:
            if isinstance(it, dict):
                txt = str(it.get("content") or it.get("text") or "").strip()
                if txt:
                    out.append({"text": txt, "role": str(it.get("role") or "assistant")})
            elif isinstance(it, str) and it.strip():
                out.append({"text": it.strip(), "role": "assistant"})
        if out:
            return out
    except Exception:
        pass
    # Настоящий вид ответа облака: «### [дата] Кто», ниже — реплика целиком. 25.12.2026: раньше она резалась по строкам,
    # и в память падали заголовки, служебные пометки и обрывки списков.
    heads = list(_CLOUD_HEAD.finditer(cleaned))
    for i, head in enumerate(heads):
        body = cleaned[head.end():heads[i + 1].start() if i + 1 < len(heads) else len(cleaned)]
        body = re.sub(r"</?memory-data[^>]*>\s*$", "", body.strip()).strip()
        body = body[:-3].strip() if body.endswith("---") else body
        if len(body) >= 8 and not _CLOUD_NOTE.fullmatch(body):
            out.append({"text": body, "role": "assistant" if head[1].strip() in ("AIfa", "assistant") else "user"})
    if heads:
        return out
    # Разбор текстового/маркдаун-формата (пропускаем теги ограждения <memory-data>)
    for line in cleaned.splitlines():
        s = line.strip()
        if not s or s.startswith("<memory-data") or s.startswith("</memory-data"):
            continue
        if s.startswith("Everything between the memory-data"):
            continue
        if s.startswith("- "):
            s = s[2:].strip()
        if len(s) >= 8:
            out.append({"text": s, "role": "assistant"})
    return out


def sync_status(memory) -> dict[str, Any]:
    """Возвращает состояние моста Local <-> Cloud Sync без сетевых вызовов."""
    _ensure_tables(memory)
    lock = getattr(memory.store, "_lock", None)

    def _read():
        row = memory.store.conn.execute(
            "SELECT COUNT(*) AS total, "
            "SUM(CASE WHEN direction='push' THEN 1 ELSE 0 END) AS pushed, "
            "SUM(CASE WHEN direction='pull' THEN 1 ELSE 0 END) AS pulled, "
            "MAX(synced_at) AS last_sync "
            "FROM ark_cloud_sync_map WHERE user_id = ? AND content_sha256 NOT LIKE 'same:%' AND direction <> 'push_part'",
            (memory.user_id,),
        ).fetchone()
        return dict(row) if row else {}

    def _read_state():
        r = memory.store.conn.execute(
            "SELECT last_direction, last_scope, last_pushed_ts, last_pulled_ts FROM ark_cloud_sync_state WHERE user_id = ?",
            (memory.user_id,),
        ).fetchone()
        return dict(r) if r else {}
    data = _read() if lock is None else _with_lock(lock, _read)
    st_meta = _read_state() if lock is None else _with_lock(lock, _read_state)
    has_key = bool(_resolve_api_key())
    return {
        "ok": True,
        "endpoint": os.environ.get("PADAM_CLOUD_MCP_URL", DEFAULT_CLOUD_MCP_URL),
        "key_configured": has_key,
        "total_synced": int(data.get("total") or 0),
        "pushed_count": int(data.get("pushed") or 0),
        "pulled_count": int(data.get("pulled") or 0),
        "last_sync_ts": float(data.get("last_sync") or 0.0),
        "last_direction": str(st_meta.get("last_direction") or ""),
        "last_scope": str(st_meta.get("last_scope") or "global"),
        "last_pushed_ts": str(st_meta.get("last_pushed_ts") or ""),
    }


def _with_lock(lock, fn):
    with lock:
        return fn()


def sync_bidirectional(
    memory,
    *,
    api_key: str | None = None,
    endpoint: str | None = None,
    direction: str = "both",
    scope: str = "global",
    kind: str | None = None,
    limit: int = 20,
    dry_run: bool = False,
    rpc_fn=None,
) -> dict[str, Any]:
    """Выполняет безопасную двустороннюю синхронизацию Local SQLite <-> AIfa Memory Cloud MCP."""
    _ensure_tables(memory)
    url = str(endpoint or os.environ.get("PADAM_CLOUD_MCP_URL") or DEFAULT_CLOUD_MCP_URL).strip()
    key = _resolve_api_key(api_key, endpoint=url)
    if not key and not dry_run:
        return {
            "ok": False,
            "error": "Cloud MCP key missing (pass api_key or set PADAM_CLOUD_MCP_KEY)",
            "endpoint": url,
        }
    direction = str(direction or "both").lower()
    if direction not in ("both", "push", "pull"):
        raise ValueError("direction must be one of: both, push, pull")
    lim = max(1, min(int(limit or 20), 50))
    call_rpc = rpc_fn or _mcp_rpc

    pushed = 0
    pulled = 0
    skipped = 0
    quarantined_pull = 0
    redacted_secrets_count = 0
    errors: list[str] = []

    lock = getattr(memory.store, "_lock", None)

    def _already_synced(digest: str) -> bool:
        def _q():
            r = memory.store.conn.execute(
                "SELECT 1 FROM ark_cloud_sync_map WHERE user_id = ? AND content_sha256 = ?",
                (memory.user_id, digest),
            ).fetchone()
            if r is not None:
                return True
            # Забытое здесь хранит в сверке надгробие вместо отпечатка: проверяем все солёные надгробия t1:%.
            tomb_rows = _rows(
                "SELECT DISTINCT content_sha256 FROM ark_cloud_sync_map WHERE user_id = ? AND content_sha256 LIKE 't1:%'",
                (memory.user_id,),
            )
            return any(erase.tomb_matches(tr[0], digest) for tr in tomb_rows)
        return _q() if lock is None else _with_lock(lock, _q)

    def _rows(sql: str, params: tuple = ()) -> list:
        return memory.store.conn.execute(sql, params).fetchall()

    def _mark_synced(dir_name: str, local_id: str, digest: str, local_hash: str = "") -> None:
        if dry_run:
            return
        def _w():
            memory.store.conn.execute(
                "INSERT OR IGNORE INTO ark_cloud_sync_map (user_id, direction, local_id, content_sha256, synced_at, local_hash) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (memory.user_id, dir_name, str(local_id), digest, time.time(), local_hash),
            )
            memory.store.conn.commit()
        if lock is None:
            _w()
        else:
            _with_lock(lock, _w)

    def _reject(local_id: str, local_hash: str, why: str) -> None:
        def _w():
            memory.store.conn.execute(
                "INSERT INTO ark_cloud_sync_reject (user_id, local_id, local_hash, tries, last_error, updated_at) "
                "VALUES (?, ?, ?, 1, ?, ?) ON CONFLICT(user_id, local_id, local_hash) DO UPDATE SET "
                "tries = tries + 1, last_error = excluded.last_error, updated_at = excluded.updated_at",
                (memory.user_id, local_id, local_hash, why[:300], time.time()),
            )
            memory.store.conn.commit()
        _w() if lock is None else _with_lock(lock, _w)

    # 1. PUSH: Локальные активные записи -> Облачный AIfa Memory MCP
    latest_pushed_ts = ""
    push_remaining = 0
    push_rejected = 0
    if direction in ("both", "push"):
        flt = (" FROM memory WHERE user_id = ? AND status = 'active' AND content IS NOT NULL"
               " AND trim(content, char(32, 9, 10, 13)) <> ''")
        params_p: list[Any] = [memory.user_id]
        sc_clean = str(scope or "").strip()
        if sc_clean and sc_clean != "all":
            flt += " AND scope = ?"
            params_p.append(sc_clean)
        else:
            flt += " AND scope NOT IN (" + ", ".join("?" * len(_CHAT_SCOPES)) + ")"
            params_p.extend(_CHAT_SCOPES)
        k_clean = str(kind or "").strip()
        if k_clean:
            flt += " AND kind = ?"
            params_p.append(k_clean)
        cols = "SELECT id, content, kind, origin, created_at, COALESCE(hex(content_hash), '') AS local_hash"
        tail = " ORDER BY created_at DESC, id DESC LIMIT ?"
        # 24.12.2026: брались только самые свежие записи; когда они уже в облаке, до старых очередь не доходила
        # никогда, и память выгружалась не вся. Добираем ещё не отправленные — от новых к старым.
        # Отправленной считается запись с ТЕМ ЖЕ текстом: после правки она уходит снова. У отметок прежних версий
        # отпечатка нет; им верим, кроме длинных записей: их прежние версии обрезали до 7 500 знаков.
        unsent = (" AND NOT EXISTS (SELECT 1 FROM ark_cloud_sync_map s"
                  " WHERE s.user_id = memory.user_id AND s.local_id = memory.id"
                  " AND (s.local_hash = COALESCE(hex(memory.content_hash), '')"
                  "      OR (s.local_hash = '' AND length(memory.content) <= 7500)))")
        refused = (" EXISTS (SELECT 1 FROM ark_cloud_sync_reject x WHERE x.user_id = memory.user_id"
                   " AND x.local_id = memory.id AND x.local_hash = COALESCE(hex(memory.content_hash), '')"
                   f" AND x.tries >= {_REJECT_LIMIT})")
        waiting = unsent + " AND NOT" + refused

        def _queue():
            last: tuple[Any, ...] = ()
            for _ in range(20):
                after = " AND (created_at < ? OR (created_at = ? AND id < ?))" if last else ""
                part = memory.store.query(cols + flt + waiting + after + tail, (*params_p, *last, 100))
                yield from part
                if len(part) < 100:
                    return
                last = (part[-1]["created_at"], part[-1]["created_at"], part[-1]["id"])

        newest = memory.store.query("SELECT COUNT(*) AS n FROM (SELECT id" + flt + tail + ") w", (*params_p, lim))
        fresh_unsent = memory.store.query("SELECT COUNT(*) AS n FROM (SELECT memory.*" + flt + tail + ") memory WHERE 1=1" + unsent,
                                          (*params_p, lim))
        skipped += int(newest[0]["n"] or 0) - int(fresh_unsent[0]["n"] or 0)
        refusals = 0
        for r in _queue():
            if pushed >= lim or refusals >= lim:
                break
            rid, mark = str(r["id"]), str(r["local_hash"])
            redacted, _masked = safety.redact(str(r["content"]).strip())
            if _masked:
                redacted_secrets_count += sum(_masked.values()) if isinstance(_masked, dict) else int(_masked or 0)
            c_ts = str(r["created_at"] or "")
            if c_ts > latest_pushed_ts:
                latest_pushed_ts = c_ts
            pieces = _parts(redacted)
            digest = _sha256(redacted) if len(pieces) == 1 else "full:" + _sha256(redacted)
            if _already_synced(digest):
                skipped += 1
                _mark_synced("push", rid, f"same:{rid}:{mark}", mark)   # тот же текст уже в облаке: очередь не держит
                continue
            if dry_run:
                pushed += 1
                continue
            try:
                for piece in pieces:
                    if len(pieces) > 1 and _already_synced(_sha256(piece)):
                        continue          # эта часть ушла в прошлый раз, до обрыва
                    role_user = str(r["origin"] or "") == "user"
                    _extract_tool_text(call_rpc(url, key, "tools/call", {
                        "name": "memory_write",
                        "arguments": {"text": piece, "role": "user" if role_user else "assistant",
                                      "origin": "user" if role_user else "agent"},
                    }))
                    if len(pieces) > 1:
                        _mark_synced("push_part", "", _sha256(piece))
                _mark_synced("push", rid, digest, mark)
                pushed += 1
            except Exception as exc:
                errors.append(f"push:{rid}: {exc}")
                if _is_link_down(exc):
                    break                 # связи нет или ключ не принят: остальные записи ждут следующего раза
                refusals += 1
                _reject(rid, mark, str(exc))   # эту запись облако не берёт: очередь идёт дальше
        left = memory.store.query("SELECT COUNT(*) AS n" + flt + waiting, tuple(params_p))
        push_remaining = max(0, int(left[0]["n"] or 0) - (pushed if dry_run else 0))
        push_rejected = int(memory.store.query("SELECT COUNT(*) AS n" + flt + unsent + " AND" + refused, tuple(params_p))[0]["n"] or 0)

    # 2. PULL: Облачные свежие записи -> Локальный PADAM SQLite (через 4 кольца Agentic Shield)
    if direction in ("both", "pull"):
        if dry_run and not key:
            pass
        else:
            try:
                resp = call_rpc(
                    url,
                    key,
                    "tools/call",
                    {"name": "memory_recent", "arguments": {"limit": lim}},
                )
                raw_txt = _extract_tool_text(resp)
                for item in _parse_recent_records(raw_txt):
                    txt = item["text"]
                    digest = _sha256(txt)
                    if _already_synced(digest):
                        skipped += 1
                        continue
                    if dry_run:
                        pulled += 1
                        continue
                    outcome, new_id = memory.remember(
                        txt,
                        kind="fact",
                        scope="cloud_sync",
                        origin="agent",
                        guarded=True,
                        agent_id="aifa_cloud",
                    )
                    if outcome == "quarantined":
                        quarantined_pull += 1
                    else:
                        pulled += 1
                    mine = memory.store.one("SELECT content, COALESCE(hex(content_hash), '') AS h FROM memory WHERE id = ?", (new_id,))
                    same = bool(mine) and _sha256(mine["content"]) == digest      # похожая запись — ещё не эта же
                    _mark_synced("pull", str(new_id) if same else "", digest, str(mine["h"]) if same else "")
            except Exception as exc:
                errors.append(f"pull: {exc}")

    if not dry_run:
        def _upd_state():
            now_t = time.time()
            memory.store.conn.execute(
                "INSERT INTO ark_cloud_sync_state (user_id, last_direction, last_scope, last_pushed_ts, last_pulled_ts, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET "
                "last_direction=excluded.last_direction, last_scope=excluded.last_scope, "
                "last_pushed_ts=CASE WHEN excluded.last_pushed_ts!='' THEN excluded.last_pushed_ts ELSE ark_cloud_sync_state.last_pushed_ts END, "
                "last_pulled_ts=CASE WHEN excluded.last_pulled_ts>0 THEN excluded.last_pulled_ts ELSE ark_cloud_sync_state.last_pulled_ts END, "
                "updated_at=excluded.updated_at",
                (memory.user_id, direction, str(scope or "global"), latest_pushed_ts, now_t if pulled else 0.0, now_t),
            )
            memory.store.conn.commit()
        try:
            _upd_state() if lock is None else _with_lock(lock, _upd_state)
        except Exception:
            pass
    if not dry_run and (pushed or pulled):
        try:
            audit_chain.append_audit(
                memory,
                "cloud_sync",
                {
                    "direction": direction,
                    "pushed": pushed,
                    "pulled": pulled,
                    "quarantined_pull": quarantined_pull,
                    "skipped": skipped,
                    "errors": len(errors),
                },
                agent_id="cloud_sync",
            )
        except Exception:
            pass

    return {
        "ok": len(errors) == 0,
        "endpoint": url,
        "direction": direction,
        "dry_run": dry_run,
        "pushed": pushed,
        "pulled": pulled,
        "quarantined_pull": quarantined_pull,
        "skipped": skipped,
        "remaining": push_remaining,
        "rejected": push_rejected,
        "redacted_secrets_count": redacted_secrets_count,
        "scope": str(scope or "global"),
        "errors": errors,
    }


def get_cloud_sync_status(memory) -> dict[str, Any]:
    """Возвращает статус двустороннего облачного моста с совместимыми ключами для API/UI."""
    st = sync_status(memory)
    st["has_api_key"] = bool(st.get("key_configured"))
    st["synced_records"] = int(st.get("total_synced") or 0)
    return st


def push_local_to_cloud(
    memory,
    *,
    api_key: str | None = None,
    endpoint: str | None = None,
    scope: str = "global",
    limit: int = 20,
    dry_run: bool = False,
    rpc_fn=None,
) -> dict[str, Any]:
    clean_scope = "".join(ch for ch in str(scope or "global") if ord(ch) >= 32).strip()[:64] or "global"
    safe_limit = max(1, min(int(limit or 20), 200))
    res = sync_bidirectional(
        memory,
        api_key=api_key,
        endpoint=endpoint,
        direction="push",
        scope=clean_scope,
        limit=safe_limit,
        dry_run=dry_run,
        rpc_fn=rpc_fn,
    )
    if not res.get("ok") and "missing" in str(res.get("error") or "").lower():
        res["error"] = "missing_api_key"
    return res


def pull_cloud_to_local(
    memory,
    *,
    api_key: str | None = None,
    endpoint: str | None = None,
    scope: str = "global",
    limit: int = 20,
    dry_run: bool = False,
    rpc_fn=None,
) -> dict[str, Any]:
    clean_scope = "".join(ch for ch in str(scope or "global") if ord(ch) >= 32).strip()[:64] or "global"
    safe_limit = max(1, min(int(limit or 20), 200))
    res = sync_bidirectional(
        memory,
        api_key=api_key,
        endpoint=endpoint,
        direction="pull",
        scope=clean_scope,
        limit=safe_limit,
        dry_run=dry_run,
        rpc_fn=rpc_fn,
    )
    if not res.get("ok") and "missing" in str(res.get("error") or "").lower():
        res["error"] = "missing_api_key"
    return res
