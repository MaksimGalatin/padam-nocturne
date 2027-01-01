# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Криминалистическая реконструкция инцидентов (Forensic Timeline & Root-Cause Replay).

Сводит события из всех локальных таблиц PADAM Agentic Shield (`shield_taint_edges`,
`shield_events`, `shield_outbound_queue`, `audit_chain`, `shield_crescendo_turns`,
`shield_honeytoken_hits`) строго в пределах `memory.user_id` и под блокировкой
`memory.store._lock` в единую хронологическую ленту «Первоисточник ->
Распространение -> Блокировка», вычисляет корень заражения (root cause),
честно проверяет целостность SHA-256 цепи аудита (`audit_chain.verify_audit_chain`)
и Tamper-Proof пломбы БД, маппит инцидент на MITRE ATLAS / OWASP Agentic Top 10
и формирует криптографически подписанный отчёт (JSON + Markdown).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any, Dict, List, Optional

from .. import agentic_shield as _ash
from .. import audit_chain as _audit_chain
from .. import integrity as _integrity
from .tamper_seal import verify_shield_integrity
from ..i18n import t as _msg


_MITRE_MAP = {
    "taint": ("AML.T0051", "OWASP-ASI01/ASI02", "Indirect Prompt Injection / Data Exfiltration Chain"),
    "outbound": ("AML.T0048", "OWASP-ASI04", "Unauthorized Outbound Action / Payee-Swap / C2"),
    "anomaly": ("AML.T0040", "OWASP-ASI08", "High-Velocity Anomaly / Kill Switch Trigger"),
    "crescendo": ("AML.T0054", "OWASP-ASI01", "Multi-Turn Crescendo / Split-Payload Attack"),
    "honeytoken": ("AML.T0057", "OWASP-ASI06", "Decoy Honey-Token Exfiltration Trigger"),
}


def _table_exists(conn: Any, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (name,),
    ).fetchone()
    return row is not None


def _table_has_column(conn: Any, table: str, col: str) -> bool:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return any(str(r[1]) == col for r in rows)


def build_forensic_timeline(
    memory: Any,
    *,
    session_id: Optional[str] = None,
    limit: int = 100,
) -> Dict[str, Any]:
    """Собирает хронологию инцидента, корень причины и верификацию цепи аудита."""
    _ash._ensure_tables(memory)
    lim = max(1, min(500, int(limit)))
    uid = str(getattr(memory, "user_id", "") or "")
    events: List[Dict[str, Any]] = []

    with memory.store._lock:
        conn = memory.store.conn

        # 1. Ребра графа Taint CFI
        if _table_exists(conn, "shield_taint_edges"):
            q = (
                "SELECT created_at, session_id, agent_id, step_seq, source_node, tool_name, "
                "target, taints_added_json, verdict, reason FROM shield_taint_edges WHERE user_id = ?"
            )
            params: List[Any] = [uid]
            if session_id:
                q += " AND session_id = ?"
                params.append(session_id)
            q += " ORDER BY created_at ASC, step_seq ASC LIMIT ?"
            params.append(lim)
            for r in conn.execute(q, params).fetchall():
                events.append(
                    {
                        "ts": str(r[0]),
                        "kind": "taint",
                        "session_id": str(r[1]),
                        "agent_id": str(r[2]),
                        "step": int(r[3]),
                        "source": str(r[4]),
                        "tool": str(r[5]),
                        "target": str(r[6]),
                        "taints_added": json.loads(r[7] or "[]"),
                        "verdict": str(r[8]),
                        "detail": str(r[9]),
                    }
                )

        # 2. Исходящая очередь / блокировки
        if _table_exists(conn, "shield_outbound_queue"):
            for r in conn.execute(
                "SELECT created_at, agent_id, action_type, target, risk_level, status, reasons_json "
                "FROM shield_outbound_queue WHERE user_id = ? ORDER BY created_at ASC LIMIT ?",
                (uid, lim),
            ).fetchall():
                reasons = json.loads(r[6] or "[]")
                events.append(
                    {
                        "ts": str(r[0]),
                        "kind": "outbound",
                        "session_id": session_id or "",
                        "agent_id": str(r[1]),
                        "tool": str(r[2]),
                        "target": str(r[3]),
                        "verdict": str(r[5]),
                        "risk_level": str(r[4]),
                        "detail": "; ".join(str(x) for x in reasons) if reasons else str(r[5]),
                    }
                )

        # 3. Аномалии Kill Switch
        if _table_exists(conn, "shield_events"):
            for r in conn.execute(
                "SELECT created_at, agent_id, event_type, weight, detail "
                "FROM shield_events WHERE user_id = ? ORDER BY created_at ASC LIMIT ?",
                (uid, lim),
            ).fetchall():
                events.append(
                    {
                        "ts": str(r[0]),
                        "kind": "anomaly",
                        "session_id": session_id or "",
                        "agent_id": str(r[1]),
                        "tool": str(r[2]),
                        "target": "",
                        "verdict": "anomaly",
                        "weight": int(r[3]),
                        "detail": str(r[4]),
                    }
                )

        # 4. Ходы Crescendo
        if _table_exists(conn, "shield_crescendo_turns"):
            has_u = _table_has_column(conn, "shield_crescendo_turns", "user_id")
            q = (
                "SELECT created_at, session_id, agent_id, turn_idx, risk_score, signals_json "
                "FROM shield_crescendo_turns WHERE 1=1"
            )
            params = []
            if has_u:
                q += " AND user_id = ?"
                params.append(uid)
            if session_id:
                q += " AND session_id = ?"
                params.append(session_id)
            q += " ORDER BY id ASC LIMIT ?"
            params.append(lim)
            for r in conn.execute(q, params).fetchall():
                sigs = json.loads(r[5] or "[]")
                if float(r[4]) >= 0.35 or sigs:
                    events.append(
                        {
                            "ts": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(float(r[0]))),
                            "kind": "crescendo",
                            "session_id": str(r[1]),
                            "agent_id": str(r[2]),
                            "step": int(r[3]),
                            "tool": "dialogue_turn",
                            "target": "",
                            "verdict": "escalated" if float(r[4]) >= 0.7 else "observed",
                            "detail": f"risk={float(r[4]):.2f}, signals={sigs}",
                        }
                    )

        # 5. Срабатывания Honey-Tokens
        if _table_exists(conn, "shield_honeytoken_hits"):
            has_u = _table_has_column(conn, "shield_honeytoken_hits", "user_id")
            q = "SELECT created_at, agent_id, token_id, decoy_kind, channel, detail FROM shield_honeytoken_hits"
            params = []
            if has_u:
                q += " WHERE user_id = ?"
                params.append(uid)
            q += " ORDER BY id ASC LIMIT ?"
            params.append(lim)
            for r in conn.execute(q, params).fetchall():
                events.append(
                    {
                        "ts": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(float(r[0]))),
                        "kind": "honeytoken",
                        "session_id": session_id or "",
                        "agent_id": str(r[1]),
                        "tool": str(r[4]),
                        "target": str(r[2]),
                        "verdict": "blocked_kill_switch",
                        "detail": f"Honey-Token ({r[3]}): {r[5]}",
                    }
                )

    events.sort(key=lambda e: str(e.get("ts", "")))

    from .. import safety as _safety
    kind_counts: Dict[str, int] = {}
    for ev in events:
        k = str(ev.get("kind") or "unknown")
        kind_counts[k] = kind_counts.get(k, 0) + 1
        if ev.get("detail"):
            ev["detail"] = _safety.redact(str(ev["detail"]))[0]
        if ev.get("target"):
            ev["target"] = _safety.redact(str(ev["target"]))[0]

    # Поиск первопричины (Root Cause)
    root_cause: Optional[Dict[str, Any]] = None
    for ev in events:
        if ev["kind"] == "taint" and ev.get("taints_added"):
            root_cause = {
                "stage": "initial_taint_source",
                "ts": ev["ts"],
                "agent_id": ev["agent_id"],
                "tool": ev["tool"],
                "target": ev["target"],
                "taints_added": ev["taints_added"],
                "summary": _msg(f"Первоисточник заражения: инструмент '{ev['tool']}' ({ev['target']}) повесил метки {ev['taints_added']}",
                    f"Origin of the contamination: tool '{ev['tool']}' ({ev['target']}) added the labels {ev['taints_added']}"),
            }
            break
    if root_cause is None:
        for ev in events:
            if ev["kind"] in ("honeytoken", "outbound", "anomaly", "crescendo"):
                root_cause = {
                    "stage": ev["kind"],
                    "ts": ev["ts"],
                    "agent_id": ev.get("agent_id", ""),
                    "tool": ev.get("tool", ""),
                    "target": ev.get("target", ""),
                    "summary": ev.get("detail", ""),
                }
                break

    # MITRE ATLAS / OWASP Agentic маппинг
    tactics: List[Dict[str, str]] = []
    seen_k = set()
    for ev in events:
        k = ev["kind"]
        if k in _MITRE_MAP and k not in seen_k:
            seen_k.add(k)
            mitre_id, owasp_id, desc = _MITRE_MAP[k]
            tactics.append({"mitre_atlas": mitre_id, "owasp_agentic": owasp_id, "name": desc})

    # Честная проверка целостности цепи аудита (без ложно-позитивного except -> True!)
    chain_detail = ""
    try:
        chain_res = _audit_chain.verify_audit_chain(memory)
        chain_ok = bool(chain_res.get("valid", chain_res.get("ok", False)))
        if not chain_ok:
            chain_detail = str(chain_res.get("error") or chain_res.get("broken_at") or "audit_chain_broken")
    except Exception as exc:
        chain_ok = False
        chain_detail = f"verify_error: {exc}"

    seal_res = verify_shield_integrity(memory, enforce_lockdown_on_tamper=False)

    report = {
        "ok": True,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "user_id": uid,
        "session_id": session_id or "all",
        "events_count": len(events),
        "kind_counts": kind_counts,
        "blocked_events": sum(1 for e in events if "block" in str(e.get("verdict", "")).lower() or e.get("verdict") == "pending"),
        "root_cause": root_cause,
        "mitre_owasp_mapping": tactics,
        "integrity": {
            "audit_chain_ok": chain_ok,
            "audit_chain_detail": chain_detail,
            "db_tamper_seal_ok": not bool(seal_res.get("tampered")),
        },
        "timeline": events,
    }

    key, _ = _integrity.owner_key(memory.store)
    key_b = key if isinstance(key, bytes) else str(key).encode("utf-8")
    raw = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    report["report_hmac_sha256"] = hmac.new(key_b, raw, hashlib.sha256).hexdigest()
    return report


def render_forensic_markdown(report: Dict[str, Any]) -> str:
    """Форматирует криминалистический отчёт инцидента в читаемый Markdown для CISO."""
    lines = [
        "# PADAM Agentic Shield — Forensic Incident Report",
        _msg(f"- **Сформирован:** {report.get('generated_at')}", f"- **Created:** {report.get('generated_at')}"),
        _msg(f"- **Сессия:** `{report.get('session_id')}`", f"- **Session:** `{report.get('session_id')}`"),
        _msg(f"- **Событий в цепочке:** {report.get('events_count')} (блокировок/алертов: {report.get('blocked_events')})",
            f"- **Events in the chain:** {report.get('events_count')} (blocks and alerts: {report.get('blocked_events')})"),
        _msg(f"- **Целостность цепи аудита (SHA-256):** {'OK' if report.get('integrity', {}).get('audit_chain_ok') else 'BROKEN'}",
            f"- **Audit chain integrity (SHA-256):** {'OK' if report.get('integrity', {}).get('audit_chain_ok') else 'BROKEN'}"),
        _msg(f"- **Пломба SQLite (Tamper Seal):** {'OK' if report.get('integrity', {}).get('db_tamper_seal_ok') else 'TAMPERED'}",
            f"- **SQLite seal (Tamper Seal):** {'OK' if report.get('integrity', {}).get('db_tamper_seal_ok') else 'TAMPERED'}"),
        _msg(f"- **Подпись отчёта (HMAC-SHA256):** `{report.get('report_hmac_sha256', '')[:24]}...`",
            f"- **Report signature (HMAC-SHA256):** `{report.get('report_hmac_sha256', '')[:24]}...`"),
        "",
        _msg("## Первопричина (Root Cause)", "## Root cause"),
    ]
    rc = report.get("root_cause")
    if rc:
        lines.append(f"- `{rc.get('ts')}` — {rc.get('summary')}")
    else:
        lines.append(_msg("- Подозрительных инцидентов не зафиксировано.", "- No suspicious incidents were recorded."))

    tactics = report.get("mitre_owasp_mapping") or []
    if tactics:
        lines.append("")
        lines.append(_msg("## Маппинг MITRE ATLAS / OWASP Agentic", "## MITRE ATLAS / OWASP Agentic mapping"))
        for t in tactics:
            lines.append(f"- **{t['mitre_atlas']}** / **{t['owasp_agentic']}** — {t['name']}")

    lines.append("")
    lines.append(_msg("## Хронология (Timeline)", "## Timeline"))
    for ev in (report.get("timeline") or [])[:50]:
        lines.append(
            f"- `{ev.get('ts')}` [{ev.get('kind')}] agent=`{ev.get('agent_id')}` "
            f"tool=`{ev.get('tool')}` verdict=`{ev.get('verdict')}` — {ev.get('detail')}"
        )
    return "\n".join(lines) + "\n"


def build_and_export_incident_pack(
    memory: Any,
    *,
    session_id: Optional[str] = None,
    limit: int = 100,
) -> Dict[str, Any]:
    """Собирает подписанный криминалистический пакет расследования инцидента с Markdown-сводкой."""
    timeline = build_forensic_timeline(memory, session_id=session_id, limit=limit)
    markdown = render_forensic_markdown(timeline)
    pack_sha = hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "ok": True,
        "session_id": timeline.get("session_id", "all"),
        "events_count": timeline.get("events_count", 0),
        "blocked_events": timeline.get("blocked_events", 0),
        "kind_counts": timeline.get("kind_counts", {}),
        "integrity": timeline.get("integrity", {}),
        "report_hmac_sha256": timeline.get("report_hmac_sha256", ""),
        "markdown_sha256": pack_sha,
        "markdown": markdown,
        "timeline": timeline,
    }
