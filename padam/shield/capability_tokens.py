# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Криптографические гранулярные мандаты возможностей (Attenuated Capability Tokens).

Закрывает атаку Confused Deputy (OWASP Agentic Top 10 #1): главный агент или
владелец выдаёт подписанный мандат с жёсткими рамками (инструменты, пути,
домены, лимит вызовов, бюджет в центах, TTL). Делегировать мандат субагенту
можно ТОЛЬКО сужая права (`attenuate_capability_token`): любая попытка
расширить список инструментов, пути, домены, бюджет или время жизни
криптографически отвергается. Расход вызовов и бюджета учитывается атомарно
по ВСЕЙ цепочке предков (закрыт обход Delegation Fan-Out Bypass), а отзыв
родителя каскадно отзывает всю ветку. Все операции изолированы по `user_id`
и защищены `memory.store._lock`.
"""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import json
import math
import posixpath
import secrets
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import unquote

from .. import integrity as _integrity
from ..store import add_column_safe
from ..i18n import t as _msg


TOKEN_PREFIX = "PADAMCAP1"


def _ensure_tables(memory: Any) -> None:
    with memory.store._lock:
        conn = memory.store.conn
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS shield_capabilities (
                token_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL DEFAULT '',
                parent_id TEXT,
                root_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                label TEXT NOT NULL DEFAULT '',
                scope_json TEXT NOT NULL,
                calls_used INTEGER NOT NULL DEFAULT 0,
                spent_cents REAL NOT NULL DEFAULT 0.0,
                revoked INTEGER NOT NULL DEFAULT 0,
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL,
                hmac_sig TEXT NOT NULL
            )
            """
        )
        add_column_safe(conn, "shield_capabilities", "user_id", "TEXT NOT NULL DEFAULT ''")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_shield_cap_parent ON shield_capabilities(parent_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_shield_cap_user ON shield_capabilities(user_id, root_id)"
        )
        conn.commit()


def _owner_key(memory: Any) -> bytes:
    key, _ = _integrity.owner_key(memory.store)
    return key if isinstance(key, bytes) else str(key).encode("utf-8")


def _sign_payload(memory: Any, payload_bytes: bytes) -> str:
    return hmac.new(_owner_key(memory), payload_bytes, hashlib.sha256).hexdigest()


def _norm_path(path: str) -> str:
    p = unquote(str(path or "")).strip().replace("\\", "/")
    while "//" in p:
        p = p.replace("//", "/")
    return p.lower()


def _norm_list(items: Optional[Iterable[str]], *, lower: bool = True) -> List[str]:
    if not items:
        return []
    out: List[str] = []
    seen = set()
    for x in items:
        s = str(x or "").strip()
        if not s:
            continue
        if lower:
            s = s.lower()
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _has_glob_wildcards(pat: str) -> bool:
    return any(ch in pat for ch in ("*", "?", "["))


def _pattern_covered_by(child_pat: str, parent_pats: Sequence[str]) -> bool:
    if not parent_pats:
        return False
    c = child_pat.strip().lower()
    for p in parent_pats:
        pp = p.strip().lower()
        if pp == "*" or pp == c:
            return True
        if pp.endswith("/**") and c.startswith(pp[:-2]):
            return True
        if pp.endswith("/*") and c.startswith(pp[:-1]):
            return True
        if not _has_glob_wildcards(c) and fnmatch.fnmatchcase(c, pp):
            return True
    return False


def _domain_covered_by(child_dom: str, parent_doms: Sequence[str]) -> bool:
    if not parent_doms:
        return False
    c = child_dom.strip().lower().lstrip(".")
    for p in parent_doms:
        pp = p.strip().lower().lstrip(".")
        if pp == "*" or pp == c:
            return True
        if pp.startswith("*.") and (c == pp[2:] or c.endswith("." + pp[2:])):
            return True
    return False


def _encode_token(payload: Dict[str, Any], sig: str) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return f"{TOKEN_PREFIX}.{b64}.{sig}"


def _decode_token(token: str) -> Tuple[Optional[Dict[str, Any]], Optional[bytes], Optional[str], str]:
    parts = str(token or "").strip().split(".")
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
        return None, None, None, _msg("Неверный формат токена возможностей (ожидается PADAMCAP1.<payload>.<sig>)", "Invalid capability token format (PADAMCAP1.<payload>.<sig> is expected)")
    b64, sig = parts[1], parts[2]
    pad = "=" * (-len(b64) % 4)
    try:
        raw = base64.urlsafe_b64decode(b64 + pad)
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            return None, None, None, _msg("Полезная нагрузка токена не является JSON-объектом", "The token payload is not a JSON object")
        return payload, raw, sig, ""
    except Exception as exc:
        return None, None, None, _msg(f"Ошибка декодирования токена: {exc}", f"Token decoding error: {exc}")


def _collect_chain_locked(conn: Any, uid: str, token_id: str) -> Tuple[Optional[List[Dict[str, Any]]], str]:
    """Читает цепочку мандатов от текущего до корневого под уже взятым `_lock`."""
    chain: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()
    cur = token_id
    depth = 0
    while cur and depth < 32:
        if cur in seen_ids:
            return None, "CAP-CHAIN-CYCLE"
        seen_ids.add(cur)
        row = conn.execute(
            "SELECT token_id, parent_id, root_id, agent_id, scope_json, calls_used, spent_cents, "
            "revoked, expires_at, hmac_sig FROM shield_capabilities WHERE token_id = ? AND user_id = ?",
            (cur, uid),
        ).fetchone()
        if not row:
            return None, "CAP-NOT-FOUND"
        chain.append(
            {
                "token_id": str(row[0]),
                "parent_id": row[1],
                "root_id": str(row[2]),
                "agent_id": str(row[3]),
                "scope": json.loads(row[4]),
                "calls_used": int(row[5]),
                "spent_cents": float(row[6]),
                "revoked": bool(row[7]),
                "expires_at": float(row[8]),
                "hmac_sig": str(row[9]),
            }
        )
        cur = row[1]
        depth += 1
    if cur:
        return None, "CAP-CHAIN-TOO-DEEP"
    return chain, ""


def issue_capability_token(
    memory: Any,
    *,
    agent_id: str,
    allowed_tools: Sequence[str],
    allowed_paths: Sequence[str] = (),
    allowed_domains: Sequence[str] = (),
    max_calls: int = 100,
    max_spend_cents: float = 1000.0,
    ttl_sec: int = 3600,
    label: str = "",
) -> Dict[str, Any]:
    """Выпускает корневой подписанный Capability Token для агента."""
    _ensure_tables(memory)
    if not math.isfinite(float(max_spend_cents)) or float(max_spend_cents) < 0:
        raise ValueError("max_spend_cents must be finite and >= 0")
    if int(ttl_sec) <= 0 or int(max_calls) <= 0:
        raise ValueError("ttl_sec and max_calls must be > 0")
    now = time.time()
    uid = str(getattr(memory, "user_id", "") or "")
    token_id = "cap_" + secrets.token_hex(8)
    expires_at = now + int(ttl_sec)
    clean_agent = "".join(ch for ch in str(agent_id or "default") if ord(ch) >= 32)[:96] or "default"
    clean_label = "".join(ch for ch in str(label or "") if ord(ch) >= 32)[:128]
    scope = {
        "allowed_tools": _norm_list(allowed_tools, lower=True),
        "allowed_paths": [_norm_path(p) for p in _norm_list(allowed_paths, lower=False)],
        "allowed_domains": _norm_list(allowed_domains, lower=True),
        "max_calls": int(max_calls),
        "max_spend_cents": round(float(max_spend_cents), 4),
    }
    payload = {
        "v": 1,
        "uid": uid,
        "token_id": token_id,
        "parent_id": None,
        "root_id": token_id,
        "agent_id": clean_agent,
        "scope": scope,
        "iat": round(now, 3),
        "exp": round(expires_at, 3),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    sig = _sign_payload(memory, raw)
    token_str = _encode_token(payload, sig)

    with memory.store._lock:
        conn = memory.store.conn
        conn.execute(
            """
            INSERT INTO shield_capabilities
                (token_id, user_id, parent_id, root_id, agent_id, label, scope_json,
                 calls_used, spent_cents, revoked, expires_at, created_at, hmac_sig)
            VALUES (?, ?, NULL, ?, ?, ?, ?, 0, 0.0, 0, ?, ?, ?)
            """,
            (
                token_id,
                uid,
                token_id,
                payload["agent_id"],
                clean_label,
                json.dumps(scope, ensure_ascii=False),
                expires_at,
                now,
                sig,
            ),
        )
        conn.commit()
    return {
        "ok": True,
        "token_id": token_id,
        "root_id": token_id,
        "parent_id": None,
        "agent_id": payload["agent_id"],
        "scope": scope,
        "expires_at": expires_at,
        "token": token_str,
    }


def attenuate_capability_token(
    memory: Any,
    *,
    parent_token: str,
    delegate_agent_id: str,
    allowed_tools: Optional[Sequence[str]] = None,
    allowed_paths: Optional[Sequence[str]] = None,
    allowed_domains: Optional[Sequence[str]] = None,
    max_calls: Optional[int] = None,
    max_spend_cents: Optional[float] = None,
    ttl_sec: Optional[int] = None,
    label: str = "",
) -> Dict[str, Any]:
    """Делегирует мандат субагенту со строгим монотонным сужением прав."""
    _ensure_tables(memory)
    uid = str(getattr(memory, "user_id", "") or "")
    payload, raw, sig, err = _decode_token(parent_token)
    if err or payload is None or raw is None or sig is None:
        return {"ok": False, "blocked": True, "rule_id": "CAP-INVALID-TOKEN", "reason": err}

    expected_sig = _sign_payload(memory, raw)
    if not hmac.compare_digest(expected_sig, sig):
        return {
            "ok": False,
            "blocked": True,
            "rule_id": "CAP-SIGNATURE-INVALID",
            "reason": _msg("Криптографическая подпись родительского мандата недействительна", "The cryptographic signature of the parent capability is invalid"),
        }

    parent_id = str(payload.get("token_id") or "")
    now = time.time()

    with memory.store._lock:
        conn = memory.store.conn
        chain, cerr = _collect_chain_locked(conn, uid, parent_id)
        if cerr or not chain:
            return {
                "ok": False,
                "blocked": True,
                "rule_id": "CAP-UNKNOWN-PARENT",
                "reason": _msg("Родительский мандат не найден у текущего владельца", "The parent capability was not found for the current owner"),
            }
        parent = chain[0]
        if not hmac.compare_digest(parent["hmac_sig"], sig):
            return {
                "ok": False,
                "blocked": True,
                "rule_id": "CAP-SIGNATURE-MISMATCH",
                "reason": _msg("Подпись родительского мандата не совпадает с реестром", "The signature of the parent capability does not match the registry"),
            }
        if any(node["revoked"] for node in chain):
            return {
                "ok": False,
                "blocked": True,
                "rule_id": "CAP-PARENT-REVOKED",
                "reason": _msg("Родительский мандат (или один из его предков) отозван", "The parent capability (or one of its ancestors) is revoked"),
            }
        if any(now >= node["expires_at"] for node in chain):
            return {
                "ok": False,
                "blocked": True,
                "rule_id": "CAP-EXPIRED",
                "reason": _msg("Срок действия родительского мандата истёк", "The parent capability has expired"),
            }

        p_scope = parent["scope"]
        violations: List[str] = []

        p_tools = p_scope.get("allowed_tools") or []
        c_tools = _norm_list(allowed_tools, lower=True) if allowed_tools is not None else list(p_tools)
        for t in c_tools:
            if not _pattern_covered_by(t, p_tools):
                violations.append(_msg(f"Попытка расширить инструменты: '{t}' не входит в {p_tools}", f"An attempt to widen the tools: '{t}' is not in {p_tools}"))

        p_paths = p_scope.get("allowed_paths") or []
        c_paths = [_norm_path(x) for x in _norm_list(allowed_paths, lower=False)] if allowed_paths is not None else list(p_paths)
        if p_paths:
            if not c_paths:
                violations.append(_msg("Нельзя снять ограничение на пути родительского мандата", "The path restriction of the parent capability cannot be removed"))
            else:
                for cp in c_paths:
                    if ".." in cp.split("/") or not _pattern_covered_by(cp, p_paths):
                        violations.append(_msg(f"Попытка расширить путь: '{cp}' выходит за {p_paths}", f"An attempt to widen the path: '{cp}' is outside {p_paths}"))

        p_doms = p_scope.get("allowed_domains") or []
        c_doms = _norm_list(allowed_domains, lower=True) if allowed_domains is not None else list(p_doms)
        if p_doms:
            if not c_doms:
                violations.append(_msg("Нельзя снять ограничение на домены родительского мандата", "The domain restriction of the parent capability cannot be removed"))
            else:
                for cd in c_doms:
                    if not _domain_covered_by(cd, p_doms):
                        violations.append(_msg(f"Попытка расширить домен: '{cd}' выходит за {p_doms}", f"An attempt to widen the domain: '{cd}' is outside {p_doms}"))

        rem_calls = min(max(0, int(n["scope"].get("max_calls", 0)) - n["calls_used"]) for n in chain)
        c_max_calls = int(max_calls) if max_calls is not None else rem_calls
        if c_max_calls > rem_calls or c_max_calls <= 0:
            violations.append(_msg(f"Лимит вызовов {c_max_calls} превышает остаток цепочки ({rem_calls})", f"The call limit {c_max_calls} exceeds the rest of the chain ({rem_calls})"))

        rem_spend = min(max(0.0, float(n["scope"].get("max_spend_cents", 0.0)) - n["spent_cents"]) for n in chain)
        c_max_spend = float(max_spend_cents) if max_spend_cents is not None else rem_spend
        if (not math.isfinite(c_max_spend)) or c_max_spend > rem_spend + 1e-6 or c_max_spend < 0:
            violations.append(_msg(f"Бюджет {c_max_spend:.2f}¢ превышает остаток цепочки ({rem_spend:.2f}¢)",
                f"The budget {c_max_spend:.2f}¢ exceeds the rest of the chain ({rem_spend:.2f}¢)"))

        min_exp = min(n["expires_at"] for n in chain)
        if ttl_sec is not None and int(ttl_sec) <= 0:
            violations.append("Child capability TTL must be > 0 seconds")
        c_exp = (now + int(ttl_sec)) if ttl_sec is not None else min_exp
        if (not math.isfinite(c_exp)) or c_exp > min_exp + 1.0:
            violations.append(_msg("Нельзя продлить TTL дочернего мандата дольше родительского", "A child capability cannot have a longer TTL than its parent"))

        if violations:
            return {
                "ok": False,
                "blocked": True,
                "rule_id": "CAP-ESCALATION-DENIED",
                "reason": "; ".join(violations),
                "violations": violations,
            }

        token_id = "cap_" + secrets.token_hex(8)
        c_scope = {
            "allowed_tools": c_tools,
            "allowed_paths": c_paths,
            "allowed_domains": c_doms,
            "max_calls": c_max_calls,
            "max_spend_cents": round(c_max_spend, 4),
        }
        child_payload = {
            "v": 1,
            "uid": uid,
            "token_id": token_id,
            "parent_id": parent_id,
            "root_id": parent["root_id"],
            "agent_id": "".join(ch for ch in str(delegate_agent_id or "subagent") if ord(ch) >= 32)[:96] or "subagent",
            "scope": c_scope,
            "iat": round(now, 3),
            "exp": round(c_exp, 3),
        }
        child_raw = json.dumps(child_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
        child_sig = _sign_payload(memory, child_raw)
        child_token = _encode_token(child_payload, child_sig)

        conn.execute(
            """
            INSERT INTO shield_capabilities
                (token_id, user_id, parent_id, root_id, agent_id, label, scope_json,
                 calls_used, spent_cents, revoked, expires_at, created_at, hmac_sig)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0.0, 0, ?, ?, ?)
            """,
            (
                token_id,
                uid,
                parent_id,
                parent["root_id"],
                child_payload["agent_id"],
                "".join(ch for ch in str(label or "") if ord(ch) >= 32)[:128],
                json.dumps(c_scope, ensure_ascii=False),
                c_exp,
                now,
                child_sig,
            ),
        )
        conn.commit()
    return {
        "ok": True,
        "blocked": False,
        "token_id": token_id,
        "parent_id": parent_id,
        "root_id": parent["root_id"],
        "agent_id": child_payload["agent_id"],
        "scope": c_scope,
        "expires_at": c_exp,
        "token": child_token,
    }


def verify_and_consume_capability(
    memory: Any,
    *,
    token: str,
    tool_name: str,
    path: str = "",
    domain: str = "",
    spend_cents: float = 0.0,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Проверяет всю цепочку делегирования и атомарно списывает 1 вызов и бюджет вверх до корня."""
    _ensure_tables(memory)
    uid = str(getattr(memory, "user_id", "") or "")
    payload, raw, sig, err = _decode_token(token)
    if err or payload is None or raw is None or sig is None:
        return {"ok": False, "allowed": False, "blocked": True, "rule_id": "CAP-INVALID-TOKEN", "reason": err}

    expected_sig = _sign_payload(memory, raw)
    if not hmac.compare_digest(expected_sig, sig):
        return {
            "ok": False,
            "allowed": False,
            "blocked": True,
            "rule_id": "CAP-SIGNATURE-INVALID",
            "reason": _msg("Подпись мандата не прошла HMAC-проверку (возможна подделка)", "The capability signature failed the HMAC check (possible forgery)"),
        }

    token_id = str(payload.get("token_id") or "")
    spend_raw = float(spend_cents)
    if not math.isfinite(spend_raw) or spend_raw < 0:
        return {"ok": False, "allowed": False, "blocked": True, "rule_id": "CAP-INVALID-SPEND", "reason": "spend_cents must be finite and non-negative"}
    spend = spend_raw
    now = time.time()

    with memory.store._lock:
        conn = memory.store.conn
        chain, cerr = _collect_chain_locked(conn, uid, token_id)
        if cerr or not chain:
            return {
                "ok": False,
                "allowed": False,
                "blocked": True,
                "rule_id": "CAP-NOT-FOUND",
                "reason": _msg("Мандат не найден у текущего владельца", "The capability was not found for the current owner"),
            }
        leaf = chain[0]
        if not hmac.compare_digest(leaf["hmac_sig"], sig):
            return {
                "ok": False,
                "allowed": False,
                "blocked": True,
                "rule_id": "CAP-SIGNATURE-MISMATCH",
                "reason": _msg("Подпись мандата не совпадает с сохранённой", "The capability signature does not match the stored one"),
            }
        if any(node["revoked"] for node in chain):
            return {
                "ok": False,
                "allowed": False,
                "blocked": True,
                "rule_id": "CAP-REVOKED",
                "reason": _msg("Мандат (или его родитель в цепочке делегирования) отозван", "The capability (or its parent in the delegation chain) is revoked"),
            }
        if any(now >= node["expires_at"] for node in chain):
            return {
                "ok": False,
                "allowed": False,
                "blocked": True,
                "rule_id": "CAP-EXPIRED",
                "reason": _msg("Срок действия мандата истёк", "The capability has expired"),
            }

        scope = leaf["scope"]
        tool_l = str(tool_name or "").strip().lower()
        if not _pattern_covered_by(tool_l, scope.get("allowed_tools") or []):
            return {
                "ok": False,
                "allowed": False,
                "blocked": True,
                "rule_id": "CAP-TOOL-DENIED",
                "reason": _msg(f"Инструмент '{tool_l}' запрещён мандатом (разрешены: {scope.get('allowed_tools')})",
                    f"Tool '{tool_l}' is refused by the capability (allowed: {scope.get('allowed_tools')})"),
            }

        if path and scope.get("allowed_paths"):
            norm_p = _norm_path(path)
            collapsed = posixpath.normpath(norm_p)
            if (
                ".." in norm_p.split("/")
                or collapsed.startswith("..")
                or not _pattern_covered_by(collapsed, scope["allowed_paths"])
            ):
                return {
                    "ok": False,
                    "allowed": False,
                    "blocked": True,
                    "rule_id": "CAP-PATH-DENIED",
                    "reason": _msg(f"Путь '{path}' выходит за границы мандата ({scope['allowed_paths']})", f"Path '{path}' is outside the capability ({scope['allowed_paths']})"),
                }

        if domain and scope.get("allowed_domains"):
            if not _domain_covered_by(domain, scope["allowed_domains"]):
                return {
                    "ok": False,
                    "allowed": False,
                    "blocked": True,
                    "rule_id": "CAP-DOMAIN-DENIED",
                    "reason": _msg(f"Домен '{domain}' не разрешён мандатом ({scope['allowed_domains']})",
                        f"Domain '{domain}' is not allowed by the capability ({scope['allowed_domains']})"),
                }

        # Проверка лимитов по ВСЕЙ цепочке предков (закрывает Delegation Fan-Out Bypass!)
        for node in chain:
            n_max_calls = int(node["scope"].get("max_calls", 0))
            if node["calls_used"] + 1 > n_max_calls:
                return {
                    "ok": False,
                    "allowed": False,
                    "blocked": True,
                    "rule_id": "CAP-CALL-LIMIT-EXCEEDED",
                    "reason": _msg(f"Исчерпан лимит вызовов в цепочке мандата {node['token_id']} ({node['calls_used']}/{n_max_calls})",
                        f"The call limit in the capability chain {node['token_id']} is used up ({node['calls_used']}/{n_max_calls})"),
                }
            n_max_spend = float(node["scope"].get("max_spend_cents", 0.0))
            if node["spent_cents"] + spend > n_max_spend + 1e-6:
                return {
                    "ok": False,
                    "allowed": False,
                    "blocked": True,
                    "rule_id": "CAP-BUDGET-EXCEEDED",
                    "reason": _msg(f"Превышен бюджет в цепочке мандата {node['token_id']} ({node['spent_cents'] + spend:.2f}¢ > {n_max_spend:.2f}¢)",
                        f"The budget in the capability chain {node['token_id']} is exceeded ({node['spent_cents'] + spend:.2f}¢ > {n_max_spend:.2f}¢)"),
                }

        if not dry_run:
            for node in chain:
                conn.execute(
                    "UPDATE shield_capabilities SET calls_used = calls_used + 1, spent_cents = ? "
                    "WHERE token_id = ? AND user_id = ?",
                    (round(node["spent_cents"] + spend, 4), node["token_id"], uid),
                )
            conn.commit()

    return {
        "ok": True,
        "allowed": True,
        "blocked": False,
        "token_id": token_id,
        "agent_id": leaf["agent_id"],
        "calls_used": leaf["calls_used"] + (0 if dry_run else 1),
        "max_calls": int(scope.get("max_calls", 0)),
        "spent_cents": round(leaf["spent_cents"] + (0.0 if dry_run else spend), 4),
        "max_spend_cents": float(scope.get("max_spend_cents", 0.0)),
    }


def revoke_capability_token(memory: Any, token_id: str, *, cascade: bool = True) -> Dict[str, Any]:
    """Отзывает мандат и (по умолчанию) каскадно все делегированные дочерние мандаты."""
    _ensure_tables(memory)
    uid = str(getattr(memory, "user_id", "") or "")
    to_revoke = [str(token_id)]
    revoked_ids: List[str] = []
    seen = set()
    with memory.store._lock:
        conn = memory.store.conn
        while to_revoke:
            cur = to_revoke.pop(0)
            if cur in seen:
                continue
            seen.add(cur)
            res = conn.execute(
                "UPDATE shield_capabilities SET revoked = 1 WHERE token_id = ? AND user_id = ?",
                (cur, uid),
            )
            if res.rowcount:
                revoked_ids.append(cur)
            if cascade:
                children = conn.execute(
                    "SELECT token_id FROM shield_capabilities WHERE parent_id = ? AND user_id = ?",
                    (cur, uid),
                ).fetchall()
                for (ch_id,) in children:
                    if ch_id not in seen:
                        to_revoke.append(str(ch_id))
        conn.commit()
    return {
        "ok": True,
        "token_id": str(token_id),
        "cascade": bool(cascade),
        "revoked_count": len(revoked_ids),
        "revoked_ids": revoked_ids,
    }


def list_capability_tokens(memory: Any, *, include_revoked: bool = False) -> Dict[str, Any]:
    """Возвращает список выданных мандатов текущего владельца."""
    _ensure_tables(memory)
    uid = str(getattr(memory, "user_id", "") or "")
    q = (
        "SELECT token_id, parent_id, root_id, agent_id, label, scope_json, "
        "calls_used, spent_cents, revoked, expires_at, created_at "
        "FROM shield_capabilities WHERE user_id = ?"
    )
    if not include_revoked:
        q += " AND revoked = 0"
    q += " ORDER BY created_at DESC LIMIT 200"
    with memory.store._lock:
        rows = memory.store.conn.execute(q, (uid,)).fetchall()
    items = []
    now = time.time()
    for r in rows:
        items.append(
            {
                "token_id": r[0],
                "parent_id": r[1],
                "root_id": r[2],
                "agent_id": r[3],
                "label": r[4],
                "scope": json.loads(r[5]),
                "calls_used": r[6],
                "spent_cents": r[7],
                "revoked": bool(r[8]),
                "expired": now >= float(r[9]),
                "expires_at": r[9],
                "created_at": r[10],
            }
        )
    return {"ok": True, "count": len(items), "items": items}


def audit_active_token_surface(memory: Any) -> Dict[str, Any]:
    """Оценивает поверхность активных мандатов: wildcard-права, истекшие токены и остаточный бюджет."""
    all_toks = list_capability_tokens(memory, include_revoked=True)["items"]
    active = [t for t in all_toks if not t["revoked"] and not t["expired"]]
    revoked_cnt = sum(1 for t in all_toks if t["revoked"])
    expired_cnt = sum(1 for t in all_toks if not t["revoked"] and t["expired"])
    wildcard_ids: list[str] = []
    remaining_spend = 0.0
    remaining_calls = 0

    for t in active:
        sc = t.get("scope") or {}
        tools = [str(x) for x in (sc.get("allowed_tools") or [])]
        if any(x == "*" or x.endswith(":*") for x in tools):
            wildcard_ids.append(str(t["token_id"]))
        remaining_spend += max(0.0, float(sc.get("max_spend_cents") or 0.0) - float(t.get("spent_cents") or 0.0))
        remaining_calls += max(0, int(sc.get("max_calls") or 0) - int(t.get("calls_used") or 0))

    return {
        "ok": True,
        "total_tokens": len(all_toks),
        "active_count": len(active),
        "revoked_count": revoked_cnt,
        "expired_count": expired_cnt,
        "wildcard_active_tokens": wildcard_ids,
        "wildcard_active_count": len(wildcard_ids),
        "remaining_spend_cents": round(remaining_spend, 2),
        "remaining_calls": remaining_calls,
    }
