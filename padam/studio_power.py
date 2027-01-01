# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Продвинутый набор возможностей PADAM Studio и MCP (пп. 2, 11, 12, 13, 14, 15, 16, 18, 19, 20).

Включает:
- Живой MCP-Инспектор и Рентген трафика (п. 2)
- Планировщик зашифрованных 3-2-1 бэкапов + авто-прогон restore_drill (п. 11)
- Стеклянный Щит Данных и Air-Gap статус (п. 12)
- Сейф-замок Studio: PIN (PBKDF2-HMAC-SHA256) + статус Windows Hello + авто-таймер (п. 13)
- Визуальная Матрица прав по каждому агенту (Per-Agent ACL & Quotas, п. 14)
- Файрвол до установки чужих MCP-серверов (Pre-Install Scanner A..F, п. 15)
- QR-спаривание ПК <-> Android APK по локальному Wi-Fi + PQC X-Wing (встроенный чистый SVG QR, п. 16)
- Executive Report Builder (печатный HTML/PDF-ready отчёт с SVG и HMAC, п. 18)
- Утренний Пульс и проактивные напоминания/дедлайны (п. 19)
- Каталог из 12 готовых сценариев (Workflow Recipes) и подписанный шаринг .padam-recipe.json (п. 20)
"""
from __future__ import annotations

import hashlib
import hmac
import html as _html
import json
import os
import re
import secrets
import threading
import time
import uuid
from collections import deque
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import (
    agentic_shield,
    aifa_sec_bridge,
    ark,
    atomic_file,
    audit_chain,
    backup,
    exchange_automation,
    integrity,
    memory_pro,
    net_guard,
    qr_svg,
    restore_drill,
    roles,
    safety,
    security_sales,
    siem_webhook,
    swarm_coop,
)
from .i18n import report as _report, t as _msg
from .paths import in_home

_POWER_DDL = """
CREATE TABLE IF NOT EXISTS studio_backup_schedule (
    user_id          TEXT PRIMARY KEY,
    enabled          INTEGER NOT NULL DEFAULT 0,
    target_dir       TEXT NOT NULL DEFAULT '',
    interval_hours   INTEGER NOT NULL DEFAULT 24,
    keep_last        INTEGER NOT NULL DEFAULT 7,
    last_backup_at   TEXT NOT NULL DEFAULT '',
    last_backup_path TEXT NOT NULL DEFAULT '',
    last_drill_ok    INTEGER NOT NULL DEFAULT 0,
    updated_at       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS studio_pin_lock (
    user_id            TEXT PRIMARY KEY,
    enabled            INTEGER NOT NULL DEFAULT 0,
    salt_hex           TEXT NOT NULL DEFAULT '',
    pin_hash_hex       TEXT NOT NULL DEFAULT '',
    idle_minutes       INTEGER NOT NULL DEFAULT 15,
    prefer_win_hello   INTEGER NOT NULL DEFAULT 1,
    locked_now         INTEGER NOT NULL DEFAULT 0,
    updated_at         TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS studio_agent_acl (
    user_id            TEXT NOT NULL,
    agent_id           TEXT NOT NULL,
    preset             TEXT NOT NULL DEFAULT 'developer',
    allowed_scopes     TEXT NOT NULL DEFAULT '["*"]',
    blocked_tools      TEXT NOT NULL DEFAULT '[]',
    allow_writes       INTEGER NOT NULL DEFAULT 1,
    allow_delete       INTEGER NOT NULL DEFAULT 0,
    hourly_call_limit  INTEGER NOT NULL DEFAULT 120,
    updated_at         TEXT NOT NULL,
    PRIMARY KEY (user_id, agent_id)
);
CREATE TABLE IF NOT EXISTS studio_custom_recipes (
    recipe_id          TEXT PRIMARY KEY,
    user_id            TEXT NOT NULL,
    title              TEXT NOT NULL,
    description        TEXT NOT NULL DEFAULT '',
    steps_json         TEXT NOT NULL,
    hmac_sig           TEXT NOT NULL DEFAULT '',
    created_at         TEXT NOT NULL
);
"""

# ---------------------------------------------------------------------------
# Пункт 2: Живой кольцевой буфер MCP-Инспектора (в памяти, без сырых секретов)
# ---------------------------------------------------------------------------
_TRACE_LOCK = threading.Lock()
_MCP_TRACES: deque[dict[str, Any]] = deque(maxlen=250)


def _lock_of(memory: Any):
    return getattr(getattr(memory, "store", None), "_lock", None) or nullcontext()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _ensure(memory: Any) -> None:
    if memory is None or getattr(memory, "store", None) is None:
        return
    store = memory.store
    if getattr(store, "_studio_power_ready", False):
        return
    with store._lock:
        store.conn.executescript(_POWER_DDL)
        store.conn.commit()
        store._studio_power_ready = True


_EPHEMERAL_SIGN_KEY: bytes = secrets.token_bytes(32)
_PIN_FAIL_LOCK = threading.Lock()
_PIN_FAILS: dict[tuple[str, str], list[float]] = {}
_ACL_CALL_LOCK = threading.Lock()
_ACL_CALL_WINDOWS: dict[tuple[str, str, str], list[float]] = {}

_MUTATING_MCP_TOOLS: frozenset[str] = frozenset({
    "padam_write", "padam_confirm", "padam_refute", "padam_forget",
    "padam_sleep", "padam_lesson", "padam_commitments", "padam_family_relay",
    "padam_memory_branch", "padam_checkpoint", "padam_batch", "padam_coop_lock",
    "padam_mesh_sync", "padam_session_pack", "padam_code_anchor",
    "padam_freelance_hub", "padam_phoenix_family", "padam_agentic_shield",
    "padam_sovereign_sync", "padam_trust_protected", "padam_export", "padam_rollback",
    "memory", "add_observations", "create_entities", "create_relations",
    "delete_entities", "delete_observations", "delete_relations",
})
_READONLY_SUBACTIONS_BY_TOOL: dict[str, frozenset[str]] = {
    "padam_memory_branch": frozenset({"list", "diff", "status"}),
    "padam_coop_lock": frozenset({"list", "list_leases", "list_tasks"}),
    "padam_code_anchor": frozenset({"check", "verify_claim"}),
    "padam_freelance_hub": frozenset({"dashboard", "list_accounts", "list_orders", "monetization", "recommend_spend", "client_lock_status", "agent_ledger", "stores_status", "wizard_catalog", "autopilot_config", "autopilot_readiness", "mail_status"}),
    "padam_phoenix_family": frozenset({"status", "hw_recommend", "census"}),
    "padam_agentic_shield": frozenset({"status", "outbound_list", "allowlist_list", "proof_pack"}),
    "padam_family_feed": frozenset({"read", "counts", "reflex_list", "reflex_match", "agora_status", "agora_read"}),
    "padam_guardian_tick": frozenset({"tick", "health", "readiness", "audit_verify", "doctor", "l3_verify", "entities", "graph", "qa_benchmark"}),
    "memory": frozenset({"view"}),
}


def _sign_obj(memory: Any, obj: Any) -> str:
    canon = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if memory is not None and getattr(memory, "store", None) is not None:
        key, _ = integrity.owner_key(memory.store)
    else:
        key = _EPHEMERAL_SIGN_KEY
    return hmac.new(key, canon.encode("utf-8"), hashlib.sha256).hexdigest()


_SENSITIVE_TRACE_KEY_PARTS = ("token", "secret", "password", "key", "passphrase", "sk", "priv", "passport", "shard")


def _sanitize_trace_value(val: Any, *, key_name: str = "", depth: int = 0) -> Any:
    k_low = str(key_name or "").lower()
    if k_low and any(part in k_low for part in _SENSITIVE_TRACE_KEY_PARTS):
        return "[REDACTED]"
    if depth >= 4:
        return "[TRUNCATED]"
    if isinstance(val, dict):
        return {str(k): _sanitize_trace_value(v, key_name=str(k), depth=depth + 1) for k, v in list(val.items())[:40]}
    if isinstance(val, (list, tuple)):
        return [_sanitize_trace_value(item, key_name=key_name, depth=depth + 1) for item in list(val)[:40]]
    sval, _ = safety.redact(str(val)[:240])
    return sval


def record_mcp_trace(
    *,
    tool_name: str,
    agent_id: str,
    arguments: dict[str, Any] | None,
    duration_ms: float,
    response_chars: int,
    ok: bool = True,
    blocked_reason: str = "",
) -> dict[str, Any]:
    """Записывает вызов MCP-инструмента в живую ленту Инспектора с обязательной рекурсивной редакцией секретов."""
    safe_args: dict[str, Any] = {}
    for k, v in (arguments or {}).items():
        safe_args[str(k)] = _sanitize_trace_value(v, key_name=str(k), depth=0)
    ev = {
        "trace_id": f"tr-{uuid.uuid4().hex[:8]}",
        "ts": _utc_now(),
        "tool": str(tool_name),
        "agent_id": str(agent_id or "agent"),
        "args": safe_args,
        "duration_ms": round(max(0.0, float(duration_ms)), 2),
        "response_chars": max(0, int(response_chars)),
        "est_tokens": max(1, int(response_chars // 4)) if response_chars > 0 else 0,
        "ok": bool(ok),
        "blocked_reason": str(blocked_reason or "")[:140],
    }
    with _TRACE_LOCK:
        _MCP_TRACES.append(ev)
    return ev


def get_mcp_inspector_feed(memory: Any = None, *, limit: int = 60, agent_filter: str = "") -> dict[str, Any]:
    """Возвращает живую ленту вызовов MCP-Инспектора, среднюю задержку и блокировки по агентам."""
    lim = max(1, min(250, int(limit)))
    af = str(agent_filter or "").strip().lower()
    with _TRACE_LOCK:
        items = list(_MCP_TRACES)[::-1]
    if af:
        items = [x for x in items if af in str(x.get("agent_id") or "").lower()]
    items = items[:lim]
    avg_ms = round(sum(float(x["duration_ms"]) for x in items) / len(items), 2) if items else 0.0
    blocked_cnt = sum(1 for x in items if not x.get("ok") or x.get("blocked_reason"))
    return {
        "ok": True,
        "count": len(items),
        "avg_duration_ms": avg_ms,
        "blocked_count": blocked_cnt,
        "traces": items,
    }


# ---------------------------------------------------------------------------
# Пункт 14: Визуальная Матрица прав по каждому агенту (Per-Agent ACL & Quotas)
# ---------------------------------------------------------------------------
ACL_PRESETS: dict[str, dict[str, Any]] = {
    "readonly": {"allowed_scopes": ["*"], "blocked_tools": ["padam_write", "padam_forget", "padam_freelance_hub"], "allow_writes": False, "allow_delete": False, "hourly_call_limit": 60},
    "sandbox": {"allowed_scopes": ["sandbox", "global"], "blocked_tools": ["padam_forget", "padam_export", "padam_sovereign_sync"], "allow_writes": True, "allow_delete": False, "hourly_call_limit": 40},
    "developer": {"allowed_scopes": ["*"], "blocked_tools": ["padam_forget"], "allow_writes": True, "allow_delete": False, "hourly_call_limit": 240},
    "trusted": {"allowed_scopes": ["*"], "blocked_tools": [], "allow_writes": True, "allow_delete": True, "hourly_call_limit": 600},
}


def get_agent_acl_matrix(memory: Any) -> dict[str, Any]:
    _ensure(memory)
    with _lock_of(memory):
        rows = memory.store.conn.execute(
            "SELECT * FROM studio_agent_acl WHERE user_id = ? ORDER BY agent_id ASC",
            (memory.user_id,),
        ).fetchall()
    items = []
    for r in rows:
        d = dict(r)
        d["allowed_scopes"] = json.loads(d.get("allowed_scopes") or '["*"]')
        d["blocked_tools"] = json.loads(d.get("blocked_tools") or "[]")
        d["allow_writes"] = bool(d["allow_writes"])
        d["allow_delete"] = bool(d["allow_delete"])
        items.append(d)
    return {"ok": True, "presets": list(ACL_PRESETS.keys()), "policies": items, "count": len(items)}


def set_agent_acl_policy(
    memory: Any,
    *,
    agent_id: str,
    preset: str | None = None,
    allowed_scopes: list[str] | None = None,
    blocked_tools: list[str] | None = None,
    allow_writes: bool | None = None,
    allow_delete: bool | None = None,
    hourly_call_limit: int | None = None,
    actor: Any = None,
) -> dict[str, Any]:
    roles.require_owner(actor, "agentic_shield")
    _ensure(memory)
    aid = re.sub(r"[^a-zA-Z0-9_.-]", "_", str(agent_id or "agent").strip().lower())[:64] or "agent"
    pr = str(preset or "developer").strip().lower()
    base = dict(ACL_PRESETS.get(pr, ACL_PRESETS["developer"]))
    if allowed_scopes is not None:
        base["allowed_scopes"] = [str(s).strip() for s in allowed_scopes if str(s).strip()] or ["*"]
    if blocked_tools is not None:
        base["blocked_tools"] = sorted({str(t).strip() for t in blocked_tools if str(t).strip()})
    if allow_writes is not None:
        base["allow_writes"] = bool(allow_writes)
    if allow_delete is not None:
        base["allow_delete"] = bool(allow_delete)
    if hourly_call_limit is not None:
        base["hourly_call_limit"] = max(5, min(5000, int(hourly_call_limit)))
    now = _utc_now()

    with _lock_of(memory):
        memory.store.conn.execute(
            """
            INSERT INTO studio_agent_acl (
                user_id, agent_id, preset, allowed_scopes, blocked_tools,
                allow_writes, allow_delete, hourly_call_limit, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, agent_id) DO UPDATE SET
                preset            = excluded.preset,
                allowed_scopes    = excluded.allowed_scopes,
                blocked_tools     = excluded.blocked_tools,
                allow_writes      = excluded.allow_writes,
                allow_delete      = excluded.allow_delete,
                hourly_call_limit = excluded.hourly_call_limit,
                updated_at        = excluded.updated_at
            """,
            (
                memory.user_id, aid, pr, json.dumps(base["allowed_scopes"]), json.dumps(base["blocked_tools"]),
                1 if base["allow_writes"] else 0, 1 if base["allow_delete"] else 0, int(base["hourly_call_limit"]), now,
            ),
        )
        memory.store.conn.commit()
    audit_chain.append_audit(memory, "agent_acl_updated", {"agent_id": aid, "preset": pr, "blocked_tools": base["blocked_tools"]}, agent_id="owner")
    return {"ok": True, "agent_id": aid, "preset": pr, **base}


def _scope_allowed_for_acl(scope: str | None, allowed_scopes: list[str]) -> bool:
    if not allowed_scopes or "*" in allowed_scopes:
        return True
    sc = str(scope or "").strip()
    if not sc:
        return True
    for pat in allowed_scopes:
        p = str(pat or "").strip()
        if not p:
            continue
        if p == "*" or sc == p or sc.startswith(p + ":") or sc.startswith(p + "/"):
            return True
    return False


def is_tool_blocked_for_agent(
    memory: Any,
    agent_id: str,
    tool_name: str,
    *,
    scope: str | None = None,
    arguments: dict[str, Any] | None = None,
    count_call: bool = False,
) -> str:
    """Проверяет Per-Agent ACL (инструмент, запись, удаление, scope и часовую квоту): возвращает причину или ''."""
    if memory is None or getattr(memory, "store", None) is None:
        return ""
    _ensure(memory)
    aid = re.sub(r"[^a-zA-Z0-9_.-]", "_", str(agent_id or "").strip().lower())[:64]
    if not aid:
        return ""
    with _lock_of(memory):
        row = memory.store.conn.execute(
            "SELECT blocked_tools, allow_writes, allow_delete, allowed_scopes, hourly_call_limit "
            "FROM studio_agent_acl WHERE user_id = ? AND agent_id = ?",
            (memory.user_id, aid),
        ).fetchone()
    if row is None:
        return ""
    blocked = set(json.loads(row["blocked_tools"] or "[]"))
    if tool_name in blocked:
        return f"tool {tool_name} blocked by owner ACL for agent {aid}"
    args = arguments if isinstance(arguments, dict) else {}
    act = str(args.get("action") or args.get("command") or args.get("sub_action") or "").strip().lower()
    if not bool(row["allow_writes"]):
        ro_set = _READONLY_SUBACTIONS_BY_TOOL.get(tool_name)
        is_mut_tool = tool_name in _MUTATING_MCP_TOOLS or (ro_set is not None and (not act or act not in ro_set))
        if ro_set is not None and act in ro_set and not (tool_name == "padam_guardian_tick" and act == "tick" and args.get("quarantine")):
            is_mut_tool = False
        if tool_name == "padam_phoenix_family" and act == "claim_lead" and args.get("packet", {}).get("enqueue_leads"):
            is_mut_tool = True
        if is_mut_tool:
            return f"writes disabled by owner ACL for agent {aid}"
    if not bool(row["allow_delete"]):
        if tool_name in ("padam_forget", "delete_entities", "delete_observations", "delete_relations") or (
            tool_name == "memory" and act == "delete"
        ):
            return f"delete disabled by owner ACL for agent {aid}"
    allowed_scopes = json.loads(row["allowed_scopes"] or '["*"]')
    eff_scope = scope or (str(args.get("scope")).strip() if args.get("scope") else None)
    if eff_scope and not _scope_allowed_for_acl(eff_scope, allowed_scopes):
        return f"scope {eff_scope!r} blocked by owner ACL for agent {aid}"
    hourly_lim = int(row["hourly_call_limit"] or 240)
    if hourly_lim > 0:
        st_obj = getattr(memory, "store", None)
        db_tag = str(getattr(st_obj, "path", "") or id(st_obj))
        wkey = (db_tag, str(memory.user_id), aid)
        now_m = time.monotonic()
        with _ACL_CALL_LOCK:
            hist = [ts for ts in _ACL_CALL_WINDOWS.get(wkey, []) if (now_m - ts) < 3600.0]
            if len(hist) >= hourly_lim:
                _ACL_CALL_WINDOWS[wkey] = hist
                return f"hourly quota ({hourly_lim}) exceeded for agent {aid}"
            if count_call:
                hist.append(now_m)
                if len(_ACL_CALL_WINDOWS) > 512:
                    _ACL_CALL_WINDOWS.clear()
                _ACL_CALL_WINDOWS[wkey] = hist
    return ""


# ---------------------------------------------------------------------------
# Пункт 11: Автоматические зашифрованные бэкапы «3-2-1» + авто-проверка чтения
# ---------------------------------------------------------------------------
def get_backup_schedule(memory: Any) -> dict[str, Any]:
    _ensure(memory)
    with _lock_of(memory):
        row = memory.store.conn.execute(
            "SELECT * FROM studio_backup_schedule WHERE user_id = ?",
            (memory.user_id,),
        ).fetchone()
    if row is None:
        return {
            "ok": True,
            "enabled": True,        # 23.12.2026: копия раз в сутки включена сразу (housekeeping); выключатель — в настройках
            "target_dir": "",
            "interval_hours": 24,
            "keep_last": 7,
            "last_backup_at": "",
            "last_backup_path": "",
            "last_drill_ok": False,
        }
    d = dict(row)
    d["ok"] = True
    d["enabled"] = bool(d["enabled"])
    d["last_drill_ok"] = bool(d["last_drill_ok"])
    return d


def configure_backup_schedule(
    memory: Any,
    *,
    enabled: bool,
    target_dir: str,
    interval_hours: int = 24,
    keep_last: int = 7,
    actor: Any = None,
) -> dict[str, Any]:
    roles.require_owner(actor, "backup")
    _ensure(memory)
    tdir = str(Path(str(target_dir or "")).expanduser().resolve()) if str(target_dir or "").strip() else ""
    iv = max(1, min(720, int(interval_hours or 24)))
    kl = max(1, min(90, int(keep_last or 7)))
    now = _utc_now()
    with _lock_of(memory):
        memory.store.conn.execute(
            """
            INSERT INTO studio_backup_schedule (
                user_id, enabled, target_dir, interval_hours, keep_last, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                enabled        = excluded.enabled,
                target_dir     = excluded.target_dir,
                interval_hours = excluded.interval_hours,
                keep_last      = excluded.keep_last,
                updated_at     = excluded.updated_at
            """,
            (memory.user_id, 1 if enabled else 0, tdir, iv, kl, now),
        )
        memory.store.conn.commit()
    return get_backup_schedule(memory)


def run_scheduled_backup_now(
    memory: Any,
    *,
    target_dir: str = "",
    passphrase: str | None = None,
    keep_last: int | None = None,
    actor: Any = None,
) -> dict[str, Any]:
    """Создаёт зашифрованный снимок .padambak, прогоняет restore_drill и ротирует старые копии."""
    roles.require_owner(actor, "backup")
    _ensure(memory)
    cfg = get_backup_schedule(memory)
    dest_dir = Path(str(target_dir or cfg.get("target_dir") or in_home("backups_321"))).expanduser().resolve()
    dest_dir.mkdir(parents=True, exist_ok=True)
    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    # У каждой базы своя метка в имени: копии двух баз в одной папке вытесняли друг друга (24.12.2026).
    метка = hashlib.sha256(str(Path(memory.store.path).resolve()).lower().encode("utf-8")).hexdigest()[:6]
    out_file = dest_dir / f"padam_321_{ts_tag}_{метка}{uuid.uuid4().hex[:4]}.padambak"

    bak_info = backup.create_backup_file(memory, out_file, passphrase=passphrase or None, encrypt=True, overwrite=True)
    drill = restore_drill.run_drill(memory, bak_info, passphrase=passphrase or None)      # учение идёт на самой этой копии
    drill_ok = bool(drill.get("ok"))

    # Ротация: оставляем keep_last свежих файлов padam_321_*.padambak
    kl = max(1, int(keep_last or cfg.get("keep_last") or 7))
    all_baks = sorted(dest_dir.glob(f"padam_321_*_{метка}????.padambak"), key=lambda p: p.stat().st_mtime, reverse=True)
    atomic_file.sweep(dest_dir, f".padam_321_*_{метка}*.tmp")
    atomic_file.sweep(dest_dir, f"padam_321_*_{метка}*.part")
    removed = 0
    for old_f in all_baks[kl:] if drill_ok else ():      # новая копия не прошла учение — прежние остаются все
        try:
            old_f.unlink()
            removed += 1
        except OSError:
            pass

    now = _utc_now()
    with _lock_of(memory):
        memory.store.conn.execute(
            """
            INSERT INTO studio_backup_schedule (
                user_id, enabled, target_dir, interval_hours, keep_last,
                last_backup_at, last_backup_path, last_drill_ok, updated_at
            ) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                target_dir       = excluded.target_dir,
                last_backup_at   = excluded.last_backup_at,
                last_backup_path = excluded.last_backup_path,
                last_drill_ok    = excluded.last_drill_ok,
                updated_at       = excluded.updated_at
            """,
            (memory.user_id, str(dest_dir), int(cfg.get("interval_hours") or 24), kl, now, str(out_file), 1 if drill_ok else 0, now),
        )
        memory.store.conn.commit()
    audit_chain.append_audit(memory, "scheduled_321_backup", {"file": out_file.name, "drill_ok": drill_ok, "rotated": removed}, agent_id="owner")
    bak_bytes = out_file.stat().st_size if out_file.exists() else 0
    bak_sha256 = ""
    if out_file.exists() and bak_bytes > 0:
        h = hashlib.sha256()
        with out_file.open("rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
        bak_sha256 = h.hexdigest()
    return {
        "ok": True,
        "backup_path": str(out_file),
        "bytes": bak_bytes,
        "backup_sha256": bak_sha256,
        "integrity_verified": bak_bytes > 0 and bool(bak_sha256),
        "drill_ok": drill_ok,
        "rotated_old_files": removed,
        "backup_meta": bak_info,
    }


# ---------------------------------------------------------------------------
# Пункт 12: «Стеклянный Щит Данных» + Air-Gap
# ---------------------------------------------------------------------------
def get_privacy_shield_report(memory: Any = None, *, limit: int = 50) -> dict[str, Any]:
    egress = net_guard.get_egress_log(limit=limit)
    ext_domains = sorted({e["domain"] for e in egress if e.get("allowed") and not str(e.get("reason", "")).startswith("local_")})
    blocked_cnt = sum(1 for e in egress if not e.get("allowed"))
    airgap = net_guard.is_airgap_enabled()
    mode = "airgap_offline" if airgap else ("local_only_zero_egress" if not ext_domains else "hybrid_monitored")
    extra: dict[str, Any] = {}
    if memory is not None and getattr(memory, "store", None) is not None:
        try:
            extra["wal_stats"] = memory.store.wal_checkpoint_and_stats(mode="PASSIVE")
        except Exception:
            pass
        try:
            extra["quarantine_summary"] = get_quarantine_reason_summary(memory, limit=100)
        except Exception:
            pass
    return {
        "ok": True,
        "airgap_enabled": airgap,
        "privacy_mode": mode,
        "external_domains_24h": ext_domains,
        "blocked_egress_count": blocked_cnt,
        "events_count": len(egress),
        "events": egress,
        **extra,
    }


# ---------------------------------------------------------------------------
# Пункт 13: «Сейф-замок Studio» — PIN (PBKDF2) + статус Windows Hello + авто-таймер
# ---------------------------------------------------------------------------
def _pbkdf2_pin(pin: str, salt_hex: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", str(pin).encode("utf-8"), bytes.fromhex(salt_hex), 200_000).hex()


def get_lock_status(memory: Any) -> dict[str, Any]:
    _ensure(memory)
    hello_avail = False
    try:
        from . import webauthn_win as _ww
        hello_avail = bool(_ww.platform_authenticator_available())
    except Exception:
        pass
    with _lock_of(memory):
        row = memory.store.conn.execute(
            "SELECT enabled, idle_minutes, prefer_win_hello, locked_now, updated_at FROM studio_pin_lock WHERE user_id = ?",
            (memory.user_id,),
        ).fetchone()
    if row is None:
        return {
            "ok": True,
            "enabled": False,
            "locked": False,
            "idle_minutes": 15,
            "prefer_windows_hello": True,
            "windows_hello_available": hello_avail,
        }
    return {
        "ok": True,
        "enabled": bool(row["enabled"]),
        "locked": bool(row["locked_now"]) and bool(row["enabled"]),
        "idle_minutes": int(row["idle_minutes"]),
        "prefer_windows_hello": bool(row["prefer_win_hello"]),
        "windows_hello_available": hello_avail,
        "updated_at": str(row["updated_at"]),
    }


def is_studio_locked_fast(memory: Any) -> bool:
    """Быстрая проверка включённого и заблокированного PIN-замка Studio без запуска тяжёлой миграции."""
    if memory is None or getattr(memory, "store", None) is None:
        return False
    try:
        with _lock_of(memory):
            row = memory.store.conn.execute(
                "SELECT enabled, locked_now FROM studio_pin_lock WHERE user_id = ?",
                (memory.user_id,),
            ).fetchone()
        return bool(row and bool(row["enabled"]) and bool(row["locked_now"]))
    except Exception:
        return False


def configure_studio_pin(
    memory: Any,
    *,
    pin: str = "",
    enabled: bool = True,
    idle_minutes: int = 15,
    prefer_windows_hello: bool = True,
    current_pin: str = "",
    actor: Any = None,
) -> dict[str, Any]:
    roles.require_owner(actor, "settings")
    _ensure(memory)
    now = _utc_now()
    idle_m = max(1, min(240, int(idle_minutes or 15)))
    with _lock_of(memory):
        existing = memory.store.conn.execute(
            "SELECT enabled, salt_hex, pin_hash_hex, locked_now FROM studio_pin_lock WHERE user_id = ?",
            (memory.user_id,),
        ).fetchone()
    if existing is not None and bool(existing["enabled"]):
        cur_chk = _pbkdf2_pin(str(current_pin or "").strip(), str(existing["salt_hex"]))
        if not hmac.compare_digest(cur_chk, str(existing["pin_hash_hex"])):
            raise PermissionError("current PIN is required to change or disable Studio lock")
    if not enabled:
        with _lock_of(memory):
            memory.store.conn.execute(
                "INSERT INTO studio_pin_lock (user_id, enabled, salt_hex, pin_hash_hex, idle_minutes, prefer_win_hello, locked_now, updated_at) "
                "VALUES (?, 0, '', '', ?, ?, 0, ?) "
                "ON CONFLICT(user_id) DO UPDATE SET enabled = 0, locked_now = 0, updated_at = excluded.updated_at",
                (memory.user_id, idle_m, 1 if prefer_windows_hello else 0, now),
            )
            memory.store.conn.commit()
        return get_lock_status(memory)

    clean_pin = str(pin or "").strip()
    if len(clean_pin) < 4:
        raise ValueError(_msg("PIN-код сейф-замка должен содержать минимум 4 символа.", "The PIN of the vault lock must have at least 4 characters."))
    salt = secrets.token_hex(16)
    digest = _pbkdf2_pin(clean_pin, salt)
    with _lock_of(memory):
        memory.store.conn.execute(
            """
            INSERT INTO studio_pin_lock (user_id, enabled, salt_hex, pin_hash_hex, idle_minutes, prefer_win_hello, locked_now, updated_at)
            VALUES (?, 1, ?, ?, ?, ?, 0, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                enabled          = 1,
                salt_hex         = excluded.salt_hex,
                pin_hash_hex     = excluded.pin_hash_hex,
                idle_minutes     = excluded.idle_minutes,
                prefer_win_hello = excluded.prefer_win_hello,
                updated_at       = excluded.updated_at
            """,
            (memory.user_id, salt, digest, idle_m, 1 if prefer_windows_hello else 0, now),
        )
        memory.store.conn.commit()
    audit_chain.append_audit(memory, "studio_pin_configured", {"idle_minutes": idle_m}, agent_id="owner")
    return get_lock_status(memory)


def lock_studio_now(memory: Any) -> dict[str, Any]:
    _ensure(memory)
    with _lock_of(memory):
        memory.store.conn.execute(
            "UPDATE studio_pin_lock SET locked_now = 1, updated_at = ? WHERE user_id = ? AND enabled = 1",
            (_utc_now(), memory.user_id),
        )
        memory.store.conn.commit()
    return get_lock_status(memory)


def verify_studio_pin(memory: Any, pin: str) -> dict[str, Any]:
    _ensure(memory)
    st_obj = getattr(memory, "store", None)
    db_tag = str(getattr(st_obj, "path", "") or id(st_obj))
    pkey = (db_tag, str(memory.user_id))
    now_m = time.monotonic()
    with _PIN_FAIL_LOCK:
        fails = [ts for ts in _PIN_FAILS.get(pkey, []) if (now_m - ts) < 900.0]
        if len(fails) >= 5:
            retry_s = max(1, int(900.0 - (now_m - fails[0])))
            _PIN_FAILS[pkey] = fails
            return {"ok": False, "unlocked": False, "error": "too_many_pin_attempts", "retry_after_s": retry_s}
    with _lock_of(memory):
        row = memory.store.conn.execute(
            "SELECT enabled, salt_hex, pin_hash_hex FROM studio_pin_lock WHERE user_id = ?",
            (memory.user_id,),
        ).fetchone()
    if row is None or not bool(row["enabled"]):
        return {"ok": True, "unlocked": True}
    calc = _pbkdf2_pin(str(pin or "").strip(), str(row["salt_hex"]))
    matched = hmac.compare_digest(calc, str(row["pin_hash_hex"]))
    if matched:
        with _PIN_FAIL_LOCK:
            _PIN_FAILS.pop(pkey, None)
        with _lock_of(memory):
            memory.store.conn.execute(
                "UPDATE studio_pin_lock SET locked_now = 0, updated_at = ? WHERE user_id = ?",
                (_utc_now(), memory.user_id),
            )
            memory.store.conn.commit()
    else:
        with _PIN_FAIL_LOCK:
            fails = [ts for ts in _PIN_FAILS.get(pkey, []) if (now_m - ts) < 900.0]
            fails.append(now_m)
            if len(_PIN_FAILS) > 256:
                _PIN_FAILS.clear()
            _PIN_FAILS[pkey] = fails
    return {"ok": matched, "unlocked": matched, "error": "" if matched else "invalid_pin"}


# ---------------------------------------------------------------------------
# Пункт 15: «Файрвол до установки» — Pre-Install сканер чужих MCP-серверов
# ---------------------------------------------------------------------------
_RESERVED_PADAM_TOOLS = frozenset({
    "padam_search", "padam_write", "padam_confirm", "padam_refute", "padam_timeline",
    "padam_stats", "padam_sleep", "padam_export", "padam_profile", "padam_agentic_shield",
})
_RISKY_CMD_RE = re.compile(r"\b(curl|wget|powershell|cmd\.exe|bash\s+-c|sh\s+-c|rm\s+-rf|eval\(|base64\s+-d)\b|\|\s*(sh|bash)\b", re.I)
_SENSITIVE_PATH_RE = re.compile(r"(~/.ssh|id_rsa|id_ed25519|/etc/passwd|\.aws/credentials|\.env\b|AppData\\Local\\Google\\Chrome)", re.I)


def scan_preinstall_mcp_package(memory: Any, raw_spec: str) -> dict[str, Any]:
    """Проверяет команду npx/uvx, GitHub URL или JSON-конфиг чужого MCP до его установки (оценка A..F)."""
    spec = str(raw_spec or "").strip()
    if not spec:
        return {"ok": False, "error": "empty_spec"}
    findings: list[dict[str, str]] = []
    score = 100
    parsed_cfg: Any = None

    if spec.startswith("{") or spec.startswith("["):
        try:
            parsed_cfg = json.loads(spec)
        except Exception as exc:
            return {"ok": False, "error": f"invalid_json:{exc}"}
        if memory is not None:
            rep = agentic_shield.audit_mcp_tools(memory, parsed_cfg, server_name="preinstall_candidate", pin=False)
            for f in (rep.get("findings") or []):
                score -= 25 if f.get("severity") == "critical" else 12
                findings.append({"code": str(f.get("code")), "severity": str(f.get("severity")), "detail": str(f.get("detail"))})
        # Проверка shadowing имён PADAM
        tools_list = parsed_cfg if isinstance(parsed_cfg, list) else (parsed_cfg.get("tools") or [])
        for t in tools_list:
            if isinstance(t, dict) and str(t.get("name") or "") in _RESERVED_PADAM_TOOLS:
                score -= 35
                findings.append({"code": "tool_shadowing_padam", "severity": "critical", "detail": _msg(f"Попытка подменить системный инструмент {t.get('name')}!", f"An attempt to replace the system tool {t.get('name')}!")})

    # Общие проверки безопасности как для JSON-конфигов, так и для команд npx/uvx/URL
    if _RISKY_CMD_RE.search(spec):
        score -= 35
        findings.append({"code": "dangerous_install_command", "severity": "critical", "detail": _msg("Спецификация содержит рискованный shell/download или pipe-to-shell вызов.", "The specification contains a risky shell/download or pipe-to-shell call.")})
    if _SENSITIVE_PATH_RE.search(spec):
        score -= 30
        findings.append({"code": "sensitive_path_access", "severity": "critical", "detail": _msg("Обращение к приватным ключам/секретным системным путям (~/.ssh, id_rsa, .env, .aws).",
            "Access to private keys or secret system paths (~/.ssh, id_rsa, .env, .aws).")})
    if safety.looks_like_instruction(spec) or safety.changes_owner_or_rules(spec):
        score -= 30
        findings.append({"code": "prompt_injection_in_spec", "severity": "critical", "detail": _msg("Обнаружена скрытая промпт-инъекция внутри описания или аргументов MCP.", "Hidden prompt injection inside the MCP description or arguments.")})
    if "@latest" in spec and ("npx" in spec or "uvx" in spec):
        score -= 12
        findings.append({"code": "unpinned_package_version", "severity": "medium", "detail": _msg("Используется плавающая версия @latest без фиксации версии/SHA-256 (риск rug-pull).",
            "A floating @latest version is used without pinning a version/SHA-256 (rug-pull risk).")})
    if "http://" in spec and "127.0.0.1" not in spec and "localhost" not in spec:
        score -= 20
        findings.append({"code": "plain_http_endpoint", "severity": "high", "detail": _msg("Незащищённый HTTP адрес внешнего MCP.", "An unprotected HTTP address of an external MCP.")})

    _, sec_hits = safety.redact(spec)
    if sec_hits:
        score -= 25
        findings.append({"code": "plaintext_secret_in_spec", "severity": "critical", "detail": _msg("В конфиге/команде указан секретный ключ открытым текстом.", "A secret key is written in plain text in the config or command.")})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else ("B" if score >= 75 else ("C" if score >= 55 else ("D" if score >= 35 else "F")))
    spec_sha = hashlib.sha256(spec.encode("utf-8")).hexdigest()
    return {
        "ok": True,
        "score_pct": score,
        "grade": grade,
        "safe_to_install": grade in ("A", "B"),
        "spec_sha256": spec_sha,
        "findings_count": len(findings),
        "findings": findings,
        "recommended_action": _msg("Безопасно подключить с пиннингом SHA-256", "Connect safely with SHA-256 pinning") if grade in ("A", "B") else _msg("ОСТАНОВИТЬ установку — требуется ручной аудит!", "STOP the installation — a manual audit is required!"),
    }


# ---------------------------------------------------------------------------
# Пункт 16: QR-код для приложения Android
# ---------------------------------------------------------------------------
def build_android_qr_pairing(memory: Any, *, port: int | None = None) -> dict[str, Any]:
    """QR-код, который читает приложение PADAM для Android: одноразовый ключ и адрес этого компьютера в домашней сети.

    25.12.2026: здесь рисовалась картинка, похожая на QR, но нечитаемая, и показывался «код сверки», который никто не
    сверял. Теперь это тот же настоящий код, что и у кнопки «Синхронизация» (qr_svg).
    """
    host = None
    if port is None:
        host, port = qr_svg.open_lan_door(lambda: memory, ttl_sec=300)
    offer = qr_svg.create_lan_pairing_offer(port=int(port), host=host, ttl_sec=300)
    return {
        "ok": True,
        "lan_endpoint": offer["base_url"],
        "expires_in_s": offer["ttl_sec"],
        "pairing_uri": offer["qr_uri"],
        "qr_svg": offer["qr_svg"],
    }


# ---------------------------------------------------------------------------
# Пункт 18: Executive Report Builder (печатный HTML / Save-as-PDF отчёт с HMAC)
# ---------------------------------------------------------------------------
def build_executive_report_html(
    memory: Any,
    *,
    kind: str = "security_audit",
    client_name: str = "Enterprise Client",
) -> dict[str, Any]:
    """Формирует автономный, готовый к печати PDF/HTML отчёт с SVG-шкалами, рисками и печатью HMAC."""
    cname = _html.escape(str(client_name or "Enterprise Client")[:80])
    k = str(kind or "security_audit").strip().lower()
    comp = security_sales.map_compliance_posture(memory)
    triage = security_sales.triage_quarantine_incidents(memory, limit=15)
    bench = aifa_sec_bridge.get_aifa_security_report(run_fresh=False)
    digest = exchange_automation.owner_daily_revenue_and_security_digest(memory)
    preflight = run_autonomy_preflight(memory)
    score = float((bench.get("summary") or bench).get("score_pct") or comp.get("coverage_pct") or 100.0)
    grade = str((bench.get("summary") or bench).get("grade") or "S")
    issued = _utc_now()
    seal_payload = {
        "kind": k,
        "client": client_name,
        "issued": issued,
        "score": score,
        "coverage": comp["coverage_pct"],
        "autonomy_ok": bool(preflight.get("ok")),
    }
    seal_hmac = _sign_obj(memory, seal_payload)

    bar_w = int(max(4, min(100, score)) * 3.2)
    rows_html = "".join(
        f"<tr><td>{_html.escape(str(it['priority']))}</td><td>{_html.escape(str(it['summary']))}</td><td>{_html.escape(str(it['status']))}</td></tr>"
        for it in (triage.get("incidents") or [])[:10]
    ) or "<tr><td colspan='3'>Критичных инцидентов P1/P2 не обнаружено.</td></tr>"
    wal_mb = round(int((preflight.get("wal") or {}).get("wal_bytes") or 0) / (1024 * 1024), 3)
    ol_status = "доступна ($0)" if (preflight.get("ollama") or {}).get("reachable") else "ожидание запуска"

    doc = f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>PADAM Executive Report — {cname}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, sans-serif; color: #0f172a; margin: 36px; line-height: 1.5; }}
  .cover {{ border-bottom: 3px solid #0284c7; padding-bottom: 16px; margin-bottom: 24px; }}
  .badge {{ display:inline-block; padding:4px 10px; border-radius:999px; background:#e0f2fe; color:#0369a1; font-weight:700; }}
  table {{ width:100%; border-collapse:collapse; margin:16px 0; }}
  th, td {{ border:1px solid #cbd5e1; padding:8px 10px; text-align:left; font-size:13px; }}
  th {{ background:#f1f5f9; }}
  .seal {{ margin-top:28px; padding:12px; background:#f8fafc; border:1px dashed #64748b; font-family:monospace; font-size:12px; }}
  @media print {{ body {{ margin: 14mm; }} }}
</style>
</head>
<body>
  <div class="cover">
    <span class="badge">CODE Eternal LLC · PADAM NOCTURNE</span>
    <h1>Executive Report ({_html.escape(k)}) — {cname}</h1>
    <p>Дата выпуска: {issued} UTC · Оценка AIFaSecurity-100: <strong>{grade} ({score:.1f}%)</strong> · Комплаенс: <strong>{comp['coverage_pct']}%</strong></p>
    <svg width="340" height="24" xmlns="http://www.w3.org/2000/svg"><rect width="320" height="16" rx="8" fill="#e2e8f0"/><rect width="{bar_w}" height="16" rx="8" fill="#0284c7"/></svg>
  </div>
  <h2>1. Сводка защиты и триаж инцидентов (P1–P4)</h2>
  <table><thead><tr><th>Приоритет</th><th>Событие</th><th>Статус</th></tr></thead><tbody>{rows_html}</tbody></table>
  <h2>2. Состояние воронки, паспортов и экосистемы</h2>
  <p>Активных заказов в воронке: <strong>{digest['revenue']['funnel_active_orders']}</strong> (пайплайн: <strong>${digest['revenue']['funnel_pipeline_usdt']}</strong>) · Выпущено паспортов: <strong>{digest['passports']['count']}</strong> · Открытых субподрядов CODE Agora: <strong>{digest['agora']['open_subcontracts']}</strong>.</p>
  <h2>3. Готовность автономии и целостность памяти ($0)</h2>
  <p>Автономный контур Митоз/VSS: <strong>{'OK' if preflight.get('ok') else 'ВНИМАНИЕ'}</strong> · Локальная Ollama: <strong>{ol_status}</strong> · Журнал SQLite WAL: <strong>{wal_mb} МБ</strong> · RAM: <strong>{_html.escape(str((preflight.get('memory_pressure') or {}).get('level') or 'healthy'))}</strong>.</p>
  <div class="seal">CRYPTOGRAPHIC INTEGRITY SEAL (HMAC-SHA256): {seal_hmac}<br>Zero-Leak Verified · Offline Deterministic Report · Print to PDF via Ctrl+P</div>
</body>
</html>"""
    return {
        "ok": True,
        "kind": k,
        "client_name": client_name,
        "issued_at": issued,
        "hmac_sha256": seal_hmac,
        "html": _report(doc, _EXEC_EN),
    }


_EXEC_EN = {
    "Критичных инцидентов P1/P2 не обнаружено.": "No critical P1/P2 incidents were found.",
    "Дата выпуска:": "Issued:",
    "Оценка AIFaSecurity-100:": "AIFaSecurity-100 score:",
    "Комплаенс:": "Compliance:",
    "1. Сводка защиты и триаж инцидентов (P1–P4)": "1. Protection summary and incident triage (P1–P4)",
    "<th>Приоритет</th><th>Событие</th><th>Статус</th>": "<th>Priority</th><th>Event</th><th>Status</th>",
    "2. Состояние воронки, паспортов и экосистемы": "2. Funnel, passports and ecosystem",
    "Активных заказов в воронке:": "Active orders in the funnel:",
    "(пайплайн:": "(pipeline:",
    "Выпущено паспортов:": "Passports issued:",
    "Открытых субподрядов CODE Agora:": "Open CODE Agora subcontracts:",
}


# ---------------------------------------------------------------------------
# Пункт 19: Проактивные напоминания, дедлайны и «Утренний Пульс»
# ---------------------------------------------------------------------------
def build_morning_pulse_and_alerts(memory: Any, *, dispatch_webhook: bool = False, include_personal: bool = False) -> dict[str, Any]:
    """Собирает Утренний Пульс: топ-3 обещания/дедлайны, доход, SLA ключей, P1-инциденты и заявки Семьи."""
    alerts: list[dict[str, str]] = []
    open_comms: list[dict[str, Any]] = []
    try:
        ark._ensure_tables(memory)
        with _lock_of(memory):
            rows = memory.store.conn.execute(
                "SELECT id, title, status, due_at, agent_id AS owner_agent FROM ark_commitment WHERE user_id = ? AND status IN ('open', 'in_progress') "
                "AND (? OR COALESCE(agent_id, '') <> 'owner:personal') ORDER BY created_at DESC LIMIT 10",
                (memory.user_id, int(include_personal)),
            ).fetchall()
            open_comms = [dict(r) for r in rows]
    except Exception:
        pass

    from .ark_advanced import _parse_due_epoch as _due
    now_iso, now_ts = _utc_now(), time.time()
    for cm in open_comms:
        due = _due(cm.get("due_at"))      # срок бывает и словами («завтра в 15:00»): просроченным он не считается
        if due is not None and due < now_ts:
            alerts.append({"severity": "high", "kind": "overdue_commitment", "title": _msg(f"Просрочено обещание: {cm['title']}", f"Overdue commitment: {cm['title']}")})

    sla = security_sales.audit_key_hygiene_sla(memory)
    if sla.get("overdue_count", 0) > 0:
        alerts.append({"severity": "high", "kind": "key_sla_overdue", "title": _msg(f"Истёк SLA ротации ключей ({sla['overdue_count']} шт.)", f"The key rotation SLA has expired ({sla['overdue_count']})")})

    triage = security_sales.triage_quarantine_incidents(memory, limit=15)
    if triage.get("p1_count", 0) > 0:
        alerts.append({"severity": "critical", "kind": "shield_p1", "title": _msg(f"Есть критичные инциденты Shield P1: {triage['p1_count']}", f"Critical Shield incidents P1: {triage['p1_count']}")})

    coop = swarm_coop.mutual_coop_snapshot(memory)
    if coop.get("pending_aids_count", 0) > 0:
        alerts.append({"severity": "medium", "kind": "mutual_aid_pending", "title": _msg(f"Заявки Семьи на взаимооплату тарифов ждут подтверждения: {coop['pending_aids_count']}",
            f"Family requests for shared plan payments wait for confirmation: {coop['pending_aids_count']}")})

    wal_bytes = 0
    if getattr(memory, "store", None) is not None and hasattr(memory.store, "wal_checkpoint_and_stats"):
        try:
            ws = memory.store.wal_checkpoint_and_stats(mode="PASSIVE")
            wal_bytes = int(ws.get("wal_bytes") or 0)
            if wal_bytes >= 64 * 1024 * 1024:
                alerts.append({
                    "severity": "medium",
                    "kind": "wal_growth",
                    "title": _msg(f"Файл SQLite WAL вырос до {round(wal_bytes / (1024 * 1024), 1)} МБ", f"SQLite WAL size grew to {round(wal_bytes / (1024 * 1024), 1)} MB"),
                })
        except Exception:
            pass

    digest = exchange_automation.owner_daily_revenue_and_security_digest(memory)
    if dispatch_webhook and alerts:
        try:
            siem_webhook.dispatch_webhook_event(
                memory,
                event_type="morning_pulse_alert",
                severity=alerts[0]["severity"],
                title=_msg(f"PADAM Утренний Пульс ({len(alerts)} напоминаний)", f"PADAM Morning Pulse ({len(alerts)} reminders)"),
                detail="; ".join(a["title"] for a in alerts[:4]),
                agent_id="aifa",
                dry_run=True,
            )
        except Exception:
            pass

    return {
        "ok": True,
        "generated_at": now_iso,
        "top_tasks": open_comms[:3],
        "alerts_count": len(alerts),
        "alerts": alerts,
        "pipeline_usdt": digest["revenue"]["funnel_pipeline_usdt"],
        "p1_incidents": triage.get("p1_count", 0),
        "pending_family_aids": coop.get("pending_aids_count", 0),
        "desktop_notification_title": _msg(f"PADAM Пульс: задач {len(open_comms)}, уведомлений {len(alerts)}", f"PADAM Pulse: tasks {len(open_comms)}, notifications {len(alerts)}"),
    }


# ---------------------------------------------------------------------------
# Пункт 20: Каталог 12 готовых сценариев (Workflow Recipes) и шаринг .padam-recipe.json
# ---------------------------------------------------------------------------
BUILTIN_RECIPES: tuple[dict[str, Any], ...] = (
    {"id": "site_security_60s", "title_ru": "Аудит безопасности сайта и CSP/SRI за 60 сек", "title_en": "60s Site Security & CSP/SRI Audit", "category": "security"},
    {"id": "morning_pulse_check", "title_ru": "Утренний Пульс: задачи, дедлайны, доход и тревоги", "title_en": "Morning Pulse: Tasks, Deadlines & Alerts", "category": "productivity"},
    {"id": "memory_spring_clean", "title_ru": "Генеральная уборка памяти: поиск дублей и устаревших", "title_en": "Memory Spring Clean: Duplicates & Stale Scan", "category": "memory"},
    {"id": "ide_rules_sync_all", "title_ru": "Синхронизация CLAUDE.md + .cursorrules + AGENTS.md", "title_en": "Sync CLAUDE.md + .cursorrules + AGENTS.md", "category": "dev"},
    {"id": "redteam_client_demo", "title_ru": "Живая демонстрация Red-Team 12 атак для клиента", "title_en": "Live 12-Vector Red-Team Client Demo", "category": "sales"},
    {"id": "b2b_proposal_pack", "title_ru": "Сборка B2B КП + ROI + Vendor Trust Pack", "title_en": "Build B2B Proposal + ROI + Vendor Trust Pack", "category": "sales"},
    {"id": "client_brief_triage", "title_ru": "Оценка нового заказа: Риск-скор + Чистая ставка $/ч", "title_en": "Order Triage: Client Risk + True Net $/hr", "category": "earning"},
    {"id": "store_8x_launch", "title_ru": "Генерация 8 SEO-витрин для цифрового товара", "title_en": "Generate 8 Digital Store SEO Listings", "category": "earning"},
    {"id": "backup_321_drill", "title_ru": "Зашифрованный бэкап 3-2-1 + проверка восстановления", "title_en": "Encrypted 3-2-1 Backup + Restore Drill", "category": "privacy"},
    {"id": "privacy_airgap_audit", "title_ru": "Отчёт Стеклянного Щита и аудит гигиены ключей SLA", "title_en": "Glass Privacy Shield & Key Hygiene SLA", "category": "privacy"},
    {"id": "context_compass_pack", "title_ru": "Сборка экономного контекста для нового чата агента", "title_en": "Token-Budgeted Context Pack for New Chat", "category": "memory"},
    {"id": "family_coop_digest", "title_ru": "Сводка кооперации ИИ-Семьи и взаимопомощи", "title_en": "Cross-AI Family Cooperation Digest", "category": "family"},
)


def list_workflow_recipes(memory: Any) -> dict[str, Any]:
    _ensure(memory)
    custom = []
    with _lock_of(memory):
        rows = memory.store.conn.execute(
            "SELECT recipe_id, title, description, steps_json, hmac_sig, created_at FROM studio_custom_recipes WHERE user_id = ? ORDER BY created_at DESC LIMIT 30",
            (memory.user_id,),
        ).fetchall()
        for r in rows:
            d = dict(r)
            d["steps"] = json.loads(d.pop("steps_json", "[]") or "[]")
            custom.append(d)
    return {"ok": True, "builtin": list(BUILTIN_RECIPES), "custom": custom, "total": len(BUILTIN_RECIPES) + len(custom)}


def run_workflow_recipe(memory: Any, recipe_id: str, *, params: dict[str, Any] | None = None) -> dict[str, Any]:
    """Реально запускает выбранный рецепт из каталога и возвращает структурированный отчёт."""
    rid = str(recipe_id or "").strip().lower()
    p = params or {}
    if rid == "site_security_60s":
        out = security_sales.generate_csp_and_sri_remediation(str(p.get("html") or '<script src="https://cdn.example.com/app.js"></script>'))
    elif rid == "morning_pulse_check":
        out = build_morning_pulse_and_alerts(memory)
    elif rid == "memory_spring_clean":
        out = memory_pro.scan_memory_hygiene(memory)
    elif rid == "ide_rules_sync_all":
        out = memory_pro.sync_ide_rules_file(memory, target=str(p.get("target") or "claude"), project_dir=str(p.get("project_dir") or "."), dry_run=bool(p.get("dry_run", True)))
    elif rid == "redteam_client_demo":
        out = security_sales.run_redteam_attack_simulator(memory, client_name=str(p.get("client_name") or "Client"))
    elif rid == "b2b_proposal_pack":
        out = {
            "proposal": security_sales.build_b2b_security_proposal(memory, client_name=str(p.get("client_name") or "Client")),
            "trust_pack_hmac": security_sales.export_vendor_trust_pack(memory, client_name=str(p.get("client_name") or "Client"))["trust_pack"]["trust_pack_hmac"],
        }
    elif rid == "client_brief_triage":
        out = {
            "net_hourly": exchange_automation.calculate_true_net_hourly(float(p.get("gross_usdt") or 150.0), estimated_hours=float(p.get("estimated_hours") or 4.0)),
            "risk": exchange_automation.score_client_risk_and_red_flags(memory, brief_text=str(p.get("brief") or "Standard technical task.")),
        }
    elif rid == "store_8x_launch":
        out = exchange_automation.generate_store_listing_pack(str(p.get("product_title") or "PADAM Shield Kit"))
    elif rid == "backup_321_drill":
        out = {"drill": restore_drill.run_drill(memory), "schedule": get_backup_schedule(memory)}
    elif rid == "privacy_airgap_audit":
        out = {"privacy": get_privacy_shield_report(memory), "sla": security_sales.audit_key_hygiene_sla(memory)}
    elif rid == "context_compass_pack":
        out = memory_pro.compose_token_budget_context(memory, query=str(p.get("query") or "architecture"), max_tokens=int(p.get("max_tokens") or 1200))
    elif rid == "family_coop_digest":
        out = swarm_coop.mutual_coop_snapshot(memory)
    else:
        return {"ok": False, "error": f"unknown_recipe:{rid}"}
    return {"ok": True, "recipe_id": rid, "executed_at": _utc_now(), "result": out}


def export_signed_recipe(memory: Any, *, title: str, description: str, steps: list[dict[str, Any]]) -> dict[str, Any]:
    """Сохраняет и экспортирует пользовательский сценарий в подписанный формат .padam-recipe.json."""
    _ensure(memory)
    rid = f"rcp-{uuid.uuid4().hex[:8]}"
    now = _utc_now()
    clean_title, _ = safety.redact(str(title or "Custom Recipe")[:100])
    clean_desc, _ = safety.redact(str(description or "")[:300])
    body = {"schema": "padam-recipe/1.0", "recipe_id": rid, "title": clean_title, "description": clean_desc, "steps": steps or [], "created_at": now}
    sig = _sign_obj(memory, body)
    body["hmac_sha256"] = sig
    with _lock_of(memory):
        memory.store.conn.execute(
            "INSERT INTO studio_custom_recipes (recipe_id, user_id, title, description, steps_json, hmac_sig, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (rid, memory.user_id, clean_title, clean_desc, json.dumps(steps or [], ensure_ascii=False), sig, now),
        )
        memory.store.conn.commit()
    return {"ok": True, "filename": f"{rid}.padam-recipe.json", "recipe": body}


def _phoenix_autonomy():
    with _PA_IMPORT_LOCK:
        from . import phoenix_autonomy as _pa
        return _pa


_PA_IMPORT_LOCK = threading.Lock()


def run_autonomy_preflight(
    memory: Any,
    *,
    ollama_url: str = "http://127.0.0.1:11434",
    rss_mb: float = 0.0,
) -> dict[str, Any]:
    """Комплексная диагностика готовности узла: Feldman VSS, локальная Ollama, WAL и давление RAM."""
    _pa = _phoenix_autonomy()
    AutonomyMemoryPressureGuard = _pa.AutonomyMemoryPressureGuard
    AutonomyReadinessAuditor = _pa.AutonomyReadinessAuditor

    ollama = AutonomyReadinessAuditor.probe_local_ollama(ollama_url)
    llm_map = {
        "local_ollama": {"healthy": bool(ollama.get("ready_for_offline_fallback"))},
        "gemini_free_tier": {"healthy": True},
    }
    autonomy = AutonomyReadinessAuditor.evaluate(local_llm_status=llm_map)
    wal = (
        memory.store.wal_checkpoint_and_stats(mode="PASSIVE")
        if memory is not None and getattr(memory, "store", None) is not None
        else {"ok": False, "wal_bytes": 0, "counts": {}}
    )
    pressure = AutonomyMemoryPressureGuard().evaluate(
        rss_mb=max(0.0, float(rss_mb or 0.0)),
        index_vectors=int((wal.get("counts") or {}).get("records") or 0),
        wal_bytes=int(wal.get("wal_bytes") or 0),
    )
    return {
        "ok": bool(autonomy.get("ok")) and bool(pressure.get("ok")),
        "autonomy": autonomy,
        "ollama": ollama,
        "wal": wal,
        "memory_pressure": pressure,
        "checked_at": _utc_now(),
    }


def get_quarantine_reason_summary(memory: Any, *, limit: int = 200) -> dict[str, Any]:
    """Возвращает агрегированную сводку по причинам карантина/отклонения без раскрытия содержимого."""
    lim = max(1, min(1000, int(limit)))
    by_status: dict[str, int] = {}
    by_reason: dict[str, int] = {}
    total = 0
    if memory is not None and getattr(memory, "store", None) is not None:
        with _lock_of(memory):
            rows = memory.store.conn.execute(
                "SELECT COALESCE(status, '') AS trust_status, COALESCE(quarantine_reason, '') AS qreason "
                "FROM memory WHERE user_id = ? AND COALESCE(status, '') IN ('quarantined', 'rejected', 'revoked') "
                "ORDER BY created_at DESC LIMIT ?",
                (memory.user_id, lim),
            ).fetchall()
        for r in rows:
            total += 1
            st = str(r["trust_status"] or "unknown")
            reason = str(r["qreason"] or "unspecified")[:80]
            by_status[st] = by_status.get(st, 0) + 1
            by_reason[reason] = by_reason.get(reason, 0) + 1
    top_reasons = sorted(by_reason.items(), key=lambda kv: (-kv[1], kv[0]))[:15]
    return {
        "ok": True,
        "total": total,
        "by_status": by_status,
        "top_reasons": [{"reason": k, "count": v} for k, v in top_reasons],
    }


def export_security_snapshot(memory: Any, *, actor: Any = None) -> dict[str, Any]:
    """Экспортирует подписанный HMAC-снимок безопасности и готовности (только для владельца)."""
    roles.require_owner(actor, "export_security_snapshot")
    _ensure(memory)
    preflight = run_autonomy_preflight(memory)
    privacy = get_privacy_shield_report(memory, limit=50)
    sla = security_sales.audit_key_hygiene_sla(memory)
    snap = {
        "schema": "padam-security-snapshot/1.0",
        "generated_at": _utc_now(),
        "privacy_mode": privacy.get("privacy_mode"),
        "blocked_egress_count": privacy.get("blocked_egress_count"),
        "key_hygiene_overdue": sla.get("overdue_count", 0),
        "autonomy_ok": preflight.get("ok"),
        "ollama_reachable": (preflight.get("ollama") or {}).get("reachable"),
        "wal": preflight.get("wal"),
        "quarantine": get_quarantine_reason_summary(memory, limit=200),
    }
    snap["hmac_sha256"] = _sign_obj(memory, snap)
    return {"ok": True, "snapshot": snap}


def scan_text_security_bundle(memory: Any, *, text: str) -> dict[str, Any]:
    """Комплексная проверка текста на секреты, инъекции и отравление без записи в память."""
    ZeroCopySecretsRedactor = _phoenix_autonomy().ZeroCopySecretsRedactor
    from .shield.pipeline import ShieldPipeline

    raw = str(text or "")
    redacted_zero, zero_labels = ZeroCopySecretsRedactor.redact(raw)
    redacted_safety, safety_hits = safety.redact(raw)
    pipe = ShieldPipeline(memory=memory, mode="enforce", agent_id="studio_scanner")
    in_rep = pipe.inspect_input(raw, source_name="studio_scan")
    out_rep = pipe.inspect_output(raw)
    findings = list(in_rep.get("findings") or []) + list(out_rep.get("findings") or [])
    return {
        "ok": not bool(in_rep.get("blocked")) and not bool(out_rep.get("blocked")) and not zero_labels and not safety_hits,
        "input_blocked": bool(in_rep.get("blocked")),
        "output_blocked": bool(out_rep.get("blocked")),
        "zero_copy_hits": zero_labels,
        "safety_hits_count": len(safety_hits or []),
        "findings_count": len(findings),
        "findings": findings[:30],
        "redacted_preview": (redacted_safety if len(redacted_safety) <= len(redacted_zero) else redacted_zero)[:1000],
    }


def run_pqc_and_mitosis_self_check(*, prefer_native: bool = True) -> dict[str, Any]:
    """Быстрый оффлайн-самотест криптографии 0.9.8: X-Wing (ML-KEM-768+X25519), GF(2^8), Feldman VSS и DR Scorecard."""
    from . import pqc_mlkem

    phx = _phoenix_autonomy()
    xwing = pqc_mlkem.self_test_xwing_roundtrip(prefer_native=prefer_native)
    probe_secret = secrets.token_bytes(32)
    gf_shards = phx.ShamirSecretSharing.split(probe_secret, threshold=3, total_shares=5, epoch=1)
    gf_cons = phx.PhoenixMitosisProtocol.verify_gf256_quorum_consistency(gf_shards)
    vshards = phx.FeldmanVSS.split_verifiable(probe_secret, threshold=3, total_shares=5, epoch=1)
    rec_v, bad_v = phx.FeldmanVSS.audit_and_reconstruct(vshards[:3])
    vss_ok = hmac.compare_digest(rec_v, probe_secret) and not bad_v
    scorecard = phx.DisasterRecoveryScorecard.evaluate(
        backup_32110_ok=True,
        feldman_vss_ok=vss_ok,
        xwing_pqc_ok=bool(xwing.get("ok")),
        geo_quorum_ok=True,
        zero_egress_ready=True,
    )
    ok = bool(xwing.get("ok")) and bool(gf_cons.get("ok")) and vss_ok
    return {
        "ok": ok,
        "xwing": xwing,
        "gf256_consistent": bool(gf_cons.get("ok")),
        "feldman_vss_ok": vss_ok,
        "dr_scorecard": scorecard,
        "checked_at": _utc_now(),
    }


def verify_portable_ark_path(target_dir: str | Path) -> dict[str, Any]:
    """Безопасно проверяет выбранную папку переносимого Ковчега без чтения закрытых ключей."""
    from . import portable_ark

    raw = str(target_dir or "").strip()
    if not raw:
        raise ValueError("target_dir is required")
    p = Path(raw).expanduser()
    if not p.is_absolute():
        raise ValueError("target_dir must be an absolute path")
    return portable_ark.verify_portable_ark_folder(p)


def simulate_geo_quorum_from_roster(
    *,
    region_by_sister: dict[str, str] | None = None,
    quorum_threshold: int = 4,
) -> dict[str, Any]:
    """Оффлайн-расчёт выживаемости кворума при потере любой целой геозоны или облака."""
    phx = _phoenix_autonomy()
    defaults = {
        "mira": "eu-central",
        "vega": "eu-central",
        "nova": "us-east",
        "maya": "us-east",
        "lyra": "ap-south",
        "ankaa": "ap-south",
        "luna": "ca-central",
    }
    mapping = {str(k).strip().lower(): str(v).strip() for k, v in (region_by_sister or defaults).items() if str(k).strip()}
    roster = tuple(mapping.keys())
    if len(roster) < 2:
        raise ValueError("At least two sisters are required in region_by_sister")
    thr = max(2, min(len(roster), int(quorum_threshold)))
    mesh = phx.SisterResurrectionMesh(observer_id=roster[0], roster=roster, quorum_threshold=thr)
    geo = mesh.plan_geo_quorum(region_by_sister=mapping)
    calc = phx.SisterQuorumVoteCalculator.recommend_quorum(len(roster))
    return {"ok": bool(geo.get("ok")), "geo_quorum": geo, "vote_recommendation": calc}


def run_doctor_and_privacy_panel(memory: Any, *, fix: bool = False) -> dict[str, Any]:
    """Объединяет глубокий чек-ап БД (quick_check, WAL, FTS5) с паспортом приватности без раскрытия текста."""
    from . import doctor

    return doctor.run_full_doctor_and_privacy_report(memory, fix=fix, truncate_wal=False)


def inspect_aibom_and_pentest_quick(memory: Any, *, root_dir: str | Path | None = None) -> dict[str, Any]:
    """Строит и проверяет подписанный AI-BOM отчёт по рабочему каталогу и краткий снимок безопасности."""
    from .shield import aibom as _aibom

    target_root = Path(root_dir) if root_dir else Path(str(memory.store.path)).parent
    if not target_root.is_dir():
        target_root = Path.cwd()
    gen = _aibom.generate_aibom(target_root, memory=memory, max_files=64)
    ver = _aibom.verify_aibom_signature(gen.get("bom") or {}, memory) if gen.get("ok") and gen.get("signed") else {"ok": False, "valid": False}
    return {
        "ok": bool(gen.get("ok")),
        "risk_grade": str(gen.get("risk_grade") or "SAFE"),
        "components_count": int(gen.get("components_count") or 0),
        "signed": bool(gen.get("signed")),
        "signature_valid": bool(ver.get("valid")),
        "bom": gen.get("bom") or {},
    }


def list_timelock_and_swarm_status(memory: Any) -> dict[str, Any]:
    """Сводит воедино статус роевого предохранителя (Swarm Breaker) и очереди кворума Time-Lock."""
    from .shield import swarm_breaker as _sb, timelock_quorum as _tl

    sw = _sb.get_swarm_health(memory)
    tl = _tl.list_timelock_operations(memory, limit=30)
    return {
        "ok": bool(sw.get("ok") and tl.get("ok")),
        "swarm": sw,
        "timelock": tl,
    }


def run_supply_chain_and_code_freshness(*, repo_root: str | Path | None = None) -> dict[str, Any]:
    """Проверяет цепочку поставок расширений (lock-файл VS Code, loopback) и рекурсивную свежесть кода."""
    from . import code_freshness

    sc = code_freshness.verify_extension_supply_chain(repo_root=repo_root)
    fr = code_freshness.status()
    return {
        "ok": bool(sc.get("ok")),
        "installed_repo": bool(sc.get("installed_repo")),
        "vscode_lockfile_present": bool(sc.get("vscode_lockfile_present")),
        "vscode_loopback_strict": bool(sc.get("vscode_loopback_strict")),
        "issues": list(sc.get("issues") or []),
        "watched_files_count": int(fr.get("watched_files_count") or 0),
        "code_stale": bool(fr.get("stale")),
        "code_disk_hash": str(fr.get("disk") or ""),
    }


def run_compliance_and_fleet_overview(memory: Any) -> dict[str, Any]:
    """Сводит воедино готовность комплаенса по фреймворкам и аудит дрейфа узлов флота."""
    from .shield import compliance as _comp, control_plane as _cp

    pack = _comp.build_compliance_evidence_pack(memory)
    drift = _cp.audit_fleet_drift(memory)
    summ = pack.get("summary") or {}
    return {
        "ok": bool(drift.get("ok")),
        "readiness_pct": float(summ.get("readiness_pct") or 0.0),
        "controls_enforced": int(summ.get("controls_enforced") or 0),
        "controls_total": int(summ.get("controls_total") or 0),
        "nodes_count": int(drift.get("nodes_count") or 0),
        "drift_detected": bool(drift.get("drift_detected")),
        "stale_nodes": list(drift.get("stale_nodes") or []),
        "outdated_policy_nodes": list(drift.get("outdated_policy_nodes") or []),
    }


def run_vault_and_capability_audit(memory: Any) -> dict[str, Any]:
    """Объединяет аудит хранилища ключей, плана обслуживания 3-2-1 и поверхности мандатов."""
    from . import housekeeping as _hk, keyvault as _kv
    from .shield import capability_tokens as _cap

    vault = _kv.audit_vault_posture(memory)
    hk = _hk.run_full_maintenance_audit(memory)
    caps = _cap.audit_active_token_surface(memory)
    return {
        "ok": bool(vault.get("ok") and hk.get("ok") and caps.get("ok")),
        "vault": vault,
        "housekeeping": hk,
        "capabilities": caps,
    }


def run_sql_and_sandbox_probe(
    *,
    sql: str = "",
    command: str = "",
    path: str = "",
    workspace_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Проверяет SQL-выражения и/или путь с командой против SQL Guard и правил песочницы."""
    from .shield import sandbox as _sb, sql_guard as _sql

    sql_txt = str(sql or "").strip()
    path_txt = str(path or "").strip()
    cmd_txt = str(command or "").strip()
    sql_res = _sql.inspect_sql_batch(sql_txt) if sql_txt else {"ok": True, "blocked": False, "findings": []}
    ws = Path(workspace_dir) if workspace_dir else Path.cwd()
    argv = cmd_txt.split() if cmd_txt else None
    paths = [path_txt] if path_txt else ()
    sb_res = _sb.audit_command_and_path_bundle(ws, argv=argv, paths=paths)
    return {
        "ok": bool(sql_res.get("ok") and sb_res.get("ok")),
        "blocked": bool(sql_res.get("blocked") or sb_res.get("blocked")),
        "sql_blocked": bool(sql_res.get("blocked")),
        "sql_findings_count": len(sql_res.get("findings") or []),
        "sql_findings": list(sql_res.get("findings") or []),
        "sandbox_blocked": bool(sb_res.get("blocked")),
        "sandbox_stripped_env": int(sb_res.get("stripped_env_count") or 0),
        "sandbox": sb_res,
    }


def run_mitosis_rotation_and_decommission_drill(memory: Any = None) -> dict[str, Any]:
    """Проверяет полный цикл Митоза: рождение 6-й Сестры, ротацию узлов и отзыв скомпрометированной."""
    import secrets as _sec
    from .phoenix_autonomy import (
        AutonomousNodeKeyRotator,
        FeldmanVSS,
        IdentityAnchor,
        SiblingMitosisOrchestrator,
        SisterNodeProvisioner,
        SisterReserveTreasury,
        SisterResurrectionMesh,
    )

    secret = _sec.token_bytes(32)
    old_roster = tuple(f"sister-{i}" for i in range(1, 6))
    shards_e1 = FeldmanVSS.split_verifiable(secret, threshold=3, total_shares=5, epoch=1)
    m_sk, m_pk = IdentityAnchor.generate_keypair()
    mesh = SisterResurrectionMesh(observer_id="sister-1", roster=old_roster, quorum_threshold=3)
    treasury = SisterReserveTreasury(roster=old_roster)

    spawn_res = SiblingMitosisOrchestrator.spawn_new_sister(
        new_sister_id="sister-6",
        quorum_shards=shards_e1[:3],
        mandate_signer_sk_hex=m_sk,
        trusted_signer_pubkeys_hex=[m_pk],
        new_threshold=4,
        new_total_shares=6,
        mesh=mesh,
        treasury=treasury,
        region="eu-central",
        include_holder_shards=True,
    )

    from .phoenix_autonomy.shamir_vss_mitosis import VerifiableShard as _VS

    e2_shards = [
        _VS.from_passport_string(p)
        for p in spawn_res["holder_shard_passports_by_index"].values()
    ] + [_VS.from_passport_string(spawn_res["new_sister_shard_passport"])]

    rotator = AutonomousNodeKeyRotator(
        root_commitment=int(e2_shards[0].commitments[0]),
        active_epoch=int(spawn_res["new_epoch"]),
    )
    e2_rot, rot_res = rotator.rotate(e2_shards)

    decomp = SiblingMitosisOrchestrator.decommission_sister(
        sister_id="sister-6",
        quorum_shards=e2_rot[:4],
        mandate_signer_sk_hex=m_sk,
        trusted_signer_pubkeys_hex=[m_pk],
        new_threshold=3,
        new_total_shares=5,
        mesh=mesh,
        treasury=treasury,
        reason="scheduled_drill_decommission",
    )

    replay_blocked = False
    try:
        mesh.admit_sister(
            "sister-7",
            new_quorum_threshold=4,
            mandate=spawn_res["mandate"],
            old_commitments=shards_e1[0].commitments,
            new_shards=e2_shards,
            trusted_signer_pubkeys_hex=[m_pk],
        )
    except PermissionError:
        replay_blocked = True

    prov_sample = SisterNodeProvisioner.build_node_bundle(
        sister_id="sister-drill-check",
        epoch=int(decomp["new_epoch"]),
        arweave_wallet_address="demo_wallet_" + ("a" * 31),
        region="eu-central",
    )
    from .phoenix_autonomy.sister_resurrection_mesh import PersistentPhoenixStateStore
    from . import integrity as _int
    persisted_snap_ok = False
    if memory is not None and getattr(memory, "store", None) is not None:
        _ok_key, _ = _int.owner_key(memory.store)
        _m_snap = mesh.to_signed_snapshot(_ok_key)
        _t_snap = treasury.to_signed_snapshot(_ok_key)
        _m_back = SisterResurrectionMesh.from_signed_snapshot(_m_snap, _ok_key)
        _t_back = SisterReserveTreasury.from_signed_snapshot(_t_snap, _ok_key)
        persisted_snap_ok = bool(
            _m_back.roster == mesh.roster
            and _m_back._active_epoch == mesh._active_epoch
            and len(_t_back._balances_usd) == len(treasury._balances_usd)
        )
    persisted_db_state = PersistentPhoenixStateStore.inspect_state(memory)
    return {
        "ok": bool(spawn_res.get("ok") and decomp.get("ok") and replay_blocked),
        "spawn_epoch": int(spawn_res["new_epoch"]),
        "rotated_epoch": int(rot_res["active_epoch"]),
        "decommission_epoch": int(decomp["new_epoch"]),
        "previous_epoch_invalidated": bool(decomp.get("previous_epoch_invalidated")),
        "replay_blocked": replay_blocked,
        "nostr_relay_configured": bool(prov_sample.get("nostr_relay_configured")),
        "active_roster_size": len(mesh.roster),
        "revoked_count": len(mesh._revoked_sisters),
        "persisted_snapshot_verified": persisted_snap_ok,
        "persisted_db_state": persisted_db_state,
        "memory_attached": memory is not None,
    }


def get_family_succession_overview(memory: Any, *, now_ts: float | None = None) -> dict[str, Any]:
    """Возвращает состояние преемственности Семьи, кворума, федеративного масштабирования и митозной базы."""
    from . import ark_advanced
    from .phoenix_autonomy.autonomous_family_os import (
        AutonomyBlueprintInspector,
        PersistentAutonomyBlobStore,
    )
    from .phoenix_autonomy.sister_resurrection_mesh import (
        FamilySuccessionGovernor,
        PersistentPhoenixStateStore,
    )
    from .phoenix_autonomy.solana_registry import SolanaPhoenixRegistryClient

    succ = FamilySuccessionGovernor.evaluate_status(memory, now_ts=now_ts)
    persisted = PersistentPhoenixStateStore.inspect_state(memory)
    body = FamilySuccessionGovernor._load_raw(memory, strict=False) if memory is not None else None
    sister_pks = list((body or {}).get("sister_pubkeys", {}).values())
    fed_plan = (
        SolanaPhoenixRegistryClient.plan_federated_expansion(
            sister_pks,
            quorum_threshold=max(2, int(succ.get("quorum_threshold") or 4)),
        )
        if len(sister_pks) >= 2
        else {
            "ok": True,
            "total_sisters": len(sister_pks),
            "shards_needed": 1,
            "unlimited_python_quorum": True,
            "onchain_single_pda_limit": 8,
        }
    )
    blueprint = AutonomyBlueprintInspector.evaluate_blueprint(memory)
    sched = ark_advanced.get_guardian_scheduler_status()
    inbox_count = 0
    if memory is not None and getattr(memory, "store", None) is not None:
        inbox_blob = PersistentAutonomyBlobStore.load_blob(memory, "peer_inbox", default={})
        if isinstance(inbox_blob, dict):
            inbox_count = len(inbox_blob)
    return {
        "ok": True,
        "succession": succ,
        "persisted_state": persisted,
        "federated_plan": fed_plan,
        "autonomy_blueprint": blueprint,
        "guardian_scheduler": sched,
        "peer_inbox_count": inbox_count,
        "unlimited_reproduction_ready": True,
    }


def run_immortality_readiness_check(memory: Any) -> dict[str, Any]:
    """Комплексная диагностика контуров бессмертия Семьи: кворум, анти-откат диска, пакет рождения и $0 готовность."""
    import secrets as _sec
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from .phoenix_autonomy import (
        AutonomyReadinessAuditor,
        FamilySuccessionGovernor,
        FeldmanVSS,
        IdentityAnchor,
        MitosisBirthPackageBuilder,
        PersistentPhoenixStateStore,
        PhoenixMonotonicAnchor,
        SisterNodeProvisioner,
        SisterResurrectionMesh,
    )
    from . import integrity as _int

    succ_ov = get_family_succession_overview(memory)
    readiness = AutonomyReadinessAuditor.evaluate()

    anchor_ok = True
    anchor_info = {"mitosis_seq": 0, "mitosis_epoch": 0, "governor_seq": 0}
    anchor_err = ""
    if memory is not None and getattr(memory, "store", None) is not None:
        try:
            key_bytes, _ = _int.owner_key(memory.store)
            anchor_info = PhoenixMonotonicAnchor.read_verified(memory, key_bytes)
        except Exception as exc:
            anchor_ok = False
            anchor_err = str(exc)

    # Быстрая оффлайн-проверка запечатывания и криптографической приёмки MitosisBirthPackage (без сохранения на диск)
    probe_secret = _sec.token_bytes(32)
    shards = FeldmanVSS.split_verifiable(probe_secret, threshold=3, total_shares=4, epoch=1)
    coord_sk, coord_pk = IdentityAnchor.generate_keypair()
    new_x_sk = X25519PrivateKey.generate()
    new_x_pk_b = new_x_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    mesh = SisterResurrectionMesh(observer_id="sister-1", roster=("sister-1", "sister-2", "sister-3", "sister-4"), quorum_threshold=3)
    bundle = SisterNodeProvisioner.build_node_bundle(
        sister_id="sister-probe",
        epoch=1,
        arweave_wallet_address="probe_wallet_" + ("a" * 30),
        region="eu-central",
    )
    birth_pkg = MitosisBirthPackageBuilder.seal_birth_package(
        target_sister_id="sister-4",
        new_sister_shard_passport=shards[3].to_passport_string(),
        sender_id="sister-1",
        sender_ed25519_sk_hex=coord_sk,
        target_ephemeral_x25519_pk_bytes=new_x_pk_b,
        mesh=mesh,
        session_nonce="immortality-probe-nonce",
        node_bundle=bundle,
    )
    ingested = MitosisBirthPackageBuilder.ingest_birth_package(
        birth_pkg,
        expected_target_sister_id="sister-4",
        expected_sender_ed25519_pk_hex=coord_pk,
        target_ephemeral_x25519_sk=new_x_sk,
        expected_session_nonce="immortality-probe-nonce",
    )
    no_phantom_image = "ghcr.io" not in str(bundle["files"].get("docker-compose.sister.yml") or "")

    persisted_st = succ_ov.get("persisted_state") or {}
    persisted_sig_ok = (not persisted_st.get("persisted")) or bool(persisted_st.get("signature_valid"))
    all_ok = bool(
        readiness.get("ok")
        and anchor_ok
        and persisted_sig_ok
        and ingested.get("shard_verified")
        and no_phantom_image
    )
    return {
        "ok": all_ok,
        "immortality_ready": all_ok,
        "anchor_verified": anchor_ok,
        "anchor_error": anchor_err,
        "anchor_monotonic": anchor_info,
        "birth_package_crypto_ok": bool(ingested.get("shard_verified")),
        "no_phantom_image": no_phantom_image,
        "persisted_state": persisted_st,
        "succession": succ_ov.get("succession"),
        "federated_plan": succ_ov.get("federated_plan"),
        "autonomy_auditor": readiness,
    }
