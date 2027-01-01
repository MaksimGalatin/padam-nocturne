# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Живая мульти-устройственная синхронизация «Одна Душа на всех экранах» (Live PQC Multi-Device Mesh).

Архитектура безопасности (поправки приёмки 17.11):
1. Закрытые ключи узла (`mlkem_priv`, `x25519_priv`) и общие ключи синхронизации пиров (`sync_key`)
   НИКОГДА не хранятся в SQLite открытым текстом — они лежат в отдельном защищённом файле
   `<db>.node.key.json` (0600 на POSIX), дополнительно зашифрованном AES-256-GCM на ключе владельца.
   При наличии открытых ключей в старой таблице `ark_mesh_Identity` выполняется автоматическая миграция.
2. Разные устройства имеют разные `owner_key`, поэтому при первом знакомстве проводится
   криптографическое сопряжение (`initiate_pairing` -> `accept_pairing_invite` -> `confirm_peer_sas`)
   с обменом 32-байтного `sync_key` поверх X-Wing (ML-KEM-768 + X25519) и сверкой 16-значного кода.
   Несопряжённое устройство (`trusted = 0`) к обмену дельтами не допускается.
3. Подпись `HMAC-SHA256` общим `sync_key` проверяется ВСЕГДА (параметр отключения проверки удалён).
   Открытые (незашифрованные) дельты запрещены везде, кроме явного тестового режима.
4. Квитанции забывания (`forget_receipt` и статус `forgotten`/`revoked`) имеют абсолютный приоритет.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import platform
import secrets
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import atomic_file
from .store import add_column_safe as _acs, pack, parse_ts
from . import ark, audit_chain, classify, config, embeddings, erase, integrity, pqc_mlkem, risk_topics, safety

_MESH_DDL = """
CREATE TABLE IF NOT EXISTS ark_mesh_peer (
    peer_id      TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL,
    device_name  TEXT NOT NULL,
    device_type  TEXT NOT NULL DEFAULT 'pc',
    endpoint_url TEXT NOT NULL DEFAULT '',
    mlkem_pub    TEXT NOT NULL DEFAULT '',
    x25519_pub   TEXT NOT NULL DEFAULT '',
    trusted      INTEGER NOT NULL DEFAULT 0,
    sas_code     TEXT NOT NULL DEFAULT '',
    last_sync_at TEXT,
    created_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ark_mesh_Identity (
    user_id      TEXT PRIMARY KEY,
    node_id      TEXT NOT NULL,
    device_name  TEXT NOT NULL,
    device_type  TEXT NOT NULL,
    mlkem_priv   TEXT NOT NULL DEFAULT 'external',
    mlkem_pub    TEXT NOT NULL,
    x25519_priv  TEXT NOT NULL DEFAULT 'external',
    x25519_pub   TEXT NOT NULL,
    created_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ark_mesh_shared (
    user_id    TEXT NOT NULL,
    peer_id    TEXT NOT NULL,
    memory_id  TEXT NOT NULL,
    direction  TEXT NOT NULL DEFAULT 'outbound',
    shared_at  TEXT NOT NULL,
    PRIMARY KEY (user_id, peer_id, memory_id)
);
CREATE TABLE IF NOT EXISTS ark_mesh_forget_quarantine (
    user_id        TEXT NOT NULL,
    source_peer_id TEXT NOT NULL,
    memory_id      TEXT NOT NULL,
    reason         TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'pending',
    created_at     TEXT NOT NULL,
    decided_at     TEXT,
    PRIMARY KEY (user_id, source_peer_id, memory_id)
);
CREATE TABLE IF NOT EXISTS ark_mesh_replay_nonce (
    user_id     TEXT NOT NULL,
    peer_id     TEXT NOT NULL,
    delta_nonce TEXT NOT NULL,
    seen_at     TEXT NOT NULL,
    PRIMARY KEY (user_id, peer_id, delta_nonce)
);
"""

_MAX_FORGET_BATCH_DEFAULT = 100
_MAX_DELTA_AGE_S_DEFAULT = 3600

# 18.11.2026: кэш живёт на самом объекте хранилища, а не в словаре по id(): Python выдаёт тот же id новому объекту
# после сборки мусора, и новая база наследовала состояние умершей (Совет видел «цепь стёрта»).


def content_hash(text: str) -> bytes:
    from .memory import content_hash as _ch      # memory импортирует этот модуль позже
    return _ch(text)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _node_key_path(store) -> Path | None:
    if str(store.path) == ":memory:":
        return None
    return store.path.with_name(store.path.name + ".node.key.json")


def _wrap_aes_key(store, owner: bytes | None = None) -> bytes:
    raw_owner = owner or integrity.owner_key(store)[0]
    return hashlib.sha256(b"padam-mesh-node-secrets-v1|" + raw_owner).digest()


def _load_node_secrets(memory) -> dict[str, Any]:
    store = memory.store
    p = _node_key_path(store)
    if p is None:
        return dict(store.__dict__.get("_padam_node_secrets_mem") or {"peers": {}})
    if not p.exists():
        return {"peers": {}}
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        if raw.get("enc") == "aes256gcm-v1":
            nonce = base64.b64decode(raw["nonce_b64"])
            ct = base64.b64decode(raw["ct_b64"])
            pt = AESGCM(_wrap_aes_key(store)).decrypt(nonce, ct, b"padam-node-secrets")
            data = json.loads(pt.decode("utf-8"))
        else:
            data = dict(raw)
    except (InvalidTag, ValueError, KeyError, TypeError, AttributeError):
        integrity.set_aside(p)           # зашифрован ключом другого компьютера или повреждён: устройства сопрягаются заново
        return {"peers": {}}
    data.setdefault("peers", {})
    return data


def _save_node_secrets(memory, data: dict[str, Any], *, owner: bytes | None = None, to: Path | None = None) -> None:
    store = memory.store
    p = to or _node_key_path(store)
    if p is None:
        store.__dict__["_padam_node_secrets_mem"] = json.loads(json.dumps(data))
        return
    nonce = secrets.token_bytes(12)
    pt = json.dumps(data, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ct = AESGCM(_wrap_aes_key(store, owner)).encrypt(nonce, pt, b"padam-node-secrets")
    payload = {
        "enc": "aes256gcm-v1",
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ct_b64": base64.b64encode(ct).decode("ascii"),
    }
    atomic_file.write(p, json.dumps(payload, indent=2) + "\n", private=True)


def _ensure_mesh(memory) -> None:
    conn = memory.store.conn
    conn.executescript(_MESH_DDL)
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(ark_mesh_peer)").fetchall()}
    if "sas_code" not in cols:
        _acs(conn, "ark_mesh_peer", "sas_code", "TEXT NOT NULL DEFAULT ''")
    ark._ensure_tables(memory)
    # Миграция открытых ключей из старой таблицы ark_mesh_Identity в внешний шифрованный файл
    rows = conn.execute(
        "SELECT user_id, mlkem_priv, x25519_priv FROM ark_mesh_Identity WHERE mlkem_priv NOT IN ('', 'external') OR x25519_priv NOT IN ('', 'external')"
    ).fetchall()
    if rows:
        sec = _load_node_secrets(memory)
        for r in rows:
            if r["user_id"] == memory.user_id:
                if r["mlkem_priv"] not in ("", "external"):
                    sec["mlkem_priv_b64"] = r["mlkem_priv"]
                if r["x25519_priv"] not in ("", "external"):
                    sec["x25519_priv_b64"] = r["x25519_priv"]
            conn.execute(
                "UPDATE ark_mesh_Identity SET mlkem_priv = 'external', x25519_priv = 'external' WHERE user_id = ?",
                (r["user_id"],),
            )
        _save_node_secrets(memory, sec)
    conn.commit()


def _compute_sas_code(pk_a_ml: bytes, pk_a_x: bytes, pk_b_ml: bytes, pk_b_x: bytes, sync_key: bytes) -> str:
    pair_a = pk_a_ml + pk_a_x
    pair_b = pk_b_ml + pk_b_x
    first, second = (pair_a, pair_b) if pair_a <= pair_b else (pair_b, pair_a)
    digest = hashlib.sha256(b"padam-mesh-sas-v2|" + first + b"|" + second + b"|" + sync_key).digest()
    return pqc_mlkem.human_code(digest)


def get_or_create_node_identity(memory, *, device_name: str = "Primary-Node", device_type: str = "pc") -> dict[str, Any]:
    _ensure_mesh(memory)
    conn = memory.store.conn
    if device_name in ("", "Primary-Node"):
        # 25.12.2026: оба компьютера назывались одинаково, и в списке их было не различить. Имя видят только свои устройства.
        device_name = platform.node().strip()[:60] or "Primary-Node"
        conn.execute("UPDATE ark_mesh_Identity SET device_name = ? WHERE user_id = ? AND device_name = 'Primary-Node'",
                     (device_name, memory.user_id))
        conn.commit()
    row = conn.execute("SELECT * FROM ark_mesh_Identity WHERE user_id = ?", (memory.user_id,)).fetchone()
    sec = _load_node_secrets(memory)
    свой = False
    if row and sec.get("mlkem_priv_b64") and sec.get("x25519_priv_b64"):
        свой = base64.b64encode(x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(sec["x25519_priv_b64"])).public_key()
                                .public_bytes(Encoding.Raw, PublicFormat.Raw)).decode("ascii") == row["x25519_pub"]
    if свой:
        return {
            "node_id": row["node_id"],
            "device_name": row["device_name"],
            "device_type": row["device_type"],
            "mlkem_public_b64": row["mlkem_pub"],
            "x25519_public_b64": row["x25519_pub"],
        }

    kp = pqc_mlkem.generate_xwing_keypair()
    # Память из копии другого компьютера: номер узла свой, иначе два компьютера считали бы друг друга собой.
    node_id = f"node-{uuid.uuid4().hex[:12]}"
    now = _now()
    ml_priv_b64 = base64.b64encode(bytes(kp["mlkem_private"])).decode("ascii")
    ml_pub_b64 = base64.b64encode(bytes(kp["mlkem_public"])).decode("ascii")
    x_priv_b64 = base64.b64encode(bytes(kp["x25519_private"])).decode("ascii")
    x_pub_b64 = base64.b64encode(bytes(kp["x25519_public"])).decode("ascii")

    sec["mlkem_priv_b64"] = ml_priv_b64
    sec["x25519_priv_b64"] = x_priv_b64
    _save_node_secrets(memory, sec)

    conn.execute(
        "INSERT OR REPLACE INTO ark_mesh_Identity (user_id, node_id, device_name, device_type, mlkem_priv, mlkem_pub, x25519_priv, x25519_pub, created_at) "
        "VALUES (?, ?, ?, ?, 'external', ?, 'external', ?, ?)",
        (memory.user_id, node_id, device_name, device_type, ml_pub_b64, x_pub_b64, now),
    )
    # Узел новый (первый запуск, чужая копия или порченый файл ключей): прежние устройства знают другой ключ.
    conn.execute("UPDATE ark_mesh_peer SET trusted = 0 WHERE user_id = ? AND trusted = 1", (memory.user_id,))
    conn.commit()
    return {
        "node_id": node_id,
        "device_name": device_name,
        "device_type": device_type,
        "mlkem_public_b64": ml_pub_b64,
        "x25519_public_b64": x_pub_b64,
    }


def register_peer(
    memory,
    peer_id: str,
    device_name: str,
    *,
    device_type: str = "phone",
    endpoint_url: str = "",
    mlkem_public_b64: str = "",
    x25519_public_b64: str = "",
) -> dict[str, Any]:
    """Регистрирует устройство-пир со статусом `trusted = 0` до прохождения сопряжения SAS."""
    _ensure_mesh(memory)
    now = _now()
    memory.store.conn.execute(
        "INSERT INTO ark_mesh_peer (peer_id, user_id, device_name, device_type, endpoint_url, mlkem_pub, x25519_pub, trusted, sas_code, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 0, '', ?) "
        "ON CONFLICT(peer_id) DO UPDATE SET device_name=excluded.device_name, device_type=excluded.device_type, "
        "endpoint_url=excluded.endpoint_url, mlkem_pub=excluded.mlkem_pub, x25519_pub=excluded.x25519_pub",
        (peer_id, memory.user_id, device_name, device_type, endpoint_url, mlkem_public_b64, x25519_public_b64, now),
    )
    memory.store.conn.commit()
    audit_chain.append_audit(memory, "mesh_peer_register", {"peer_id": peer_id, "device_type": device_type, "trusted": False})
    return {"peer_id": peer_id, "device_name": device_name, "device_type": device_type, "trusted": False}


def initiate_pairing(memory, peer_identity: dict[str, Any], *, endpoint_url: str = "") -> dict[str, Any]:
    """Шаг 1 сопряжения: генерирует общий 32B `sync_key`, шифрует его по X-Wing для пира и выдаёт код сверки."""
    _ensure_mesh(memory)
    self_node = get_or_create_node_identity(memory)
    peer_id = str(peer_identity["node_id"])
    peer_name = str(peer_identity.get("device_name") or peer_id)
    peer_type = str(peer_identity.get("device_type") or "phone")
    peer_ml_pub_b64 = str(peer_identity["mlkem_public_b64"])
    peer_x_pub_b64 = str(peer_identity["x25519_public_b64"])

    sync_key = secrets.token_bytes(32)
    sas_code = _compute_sas_code(
        base64.b64decode(self_node["mlkem_public_b64"]),
        base64.b64decode(self_node["x25519_public_b64"]),
        base64.b64decode(peer_ml_pub_b64),
        base64.b64decode(peer_x_pub_b64),
        sync_key,
    )

    invite_payload = {
        "schema": "padam-mesh-pair-invite-v2",
        "initiator_node": self_node,
        "target_peer_id": peer_id,
        "sync_key_b64": base64.b64encode(sync_key).decode("ascii"),
        "created_at": _now(),
    }
    envelope = pqc_mlkem.pqc_seal_bytes(
        json.dumps(invite_payload, ensure_ascii=False, sort_keys=True).encode("utf-8"),
        base64.b64decode(peer_ml_pub_b64),
        base64.b64decode(peer_x_pub_b64),
    )

    sec = _load_node_secrets(memory)
    sec["peers"][peer_id] = {
        "pending_sync_key_b64": base64.b64encode(sync_key).decode("ascii"),
        "sas_code": sas_code,
    }
    _save_node_secrets(memory, sec)

    memory.store.conn.execute(
        "INSERT INTO ark_mesh_peer (peer_id, user_id, device_name, device_type, endpoint_url, mlkem_pub, x25519_pub, trusted, sas_code, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?) "
        "ON CONFLICT(peer_id) DO UPDATE SET device_name=excluded.device_name, device_type=excluded.device_type, "
        "endpoint_url=excluded.endpoint_url, mlkem_pub=excluded.mlkem_pub, x25519_pub=excluded.x25519_pub, trusted=0, sas_code=excluded.sas_code",
        (peer_id, memory.user_id, peer_name, peer_type, endpoint_url, peer_ml_pub_b64, peer_x_pub_b64, sas_code, _now()),
    )
    memory.store.conn.commit()
    audit_chain.append_audit(memory, "mesh_pairing_initiated", {"peer_id": peer_id})
    return {
        "ok": True,
        "peer_id": peer_id,
        "sas_code": sas_code,
        "trusted": False,
        "pairing_invite": {"from_node": self_node["node_id"], "envelope": envelope},
    }


def accept_pairing_invite(memory, pairing_invite: dict[str, Any], *, endpoint_url: str = "") -> dict[str, Any]:
    """Шаг 2 сопряжения на принимающем устройстве: расшифровывает приглашение и вычисляет код сверки."""
    _ensure_mesh(memory)
    self_node = get_or_create_node_identity(memory)
    sec = _load_node_secrets(memory)
    ml_priv = base64.b64decode(sec["mlkem_priv_b64"])
    x_priv = base64.b64decode(sec["x25519_priv_b64"])

    raw = pqc_mlkem.pqc_open_bytes(pairing_invite["envelope"], ml_priv, x_priv)
    payload = json.loads(raw.decode("utf-8"))
    if payload.get("schema") != "padam-mesh-pair-invite-v2":
        raise ValueError("Unsupported pairing invite schema")

    init_node = dict(payload["initiator_node"])
    peer_id = str(init_node["node_id"])
    sync_key = base64.b64decode(payload["sync_key_b64"])
    sas_code = _compute_sas_code(
        base64.b64decode(init_node["mlkem_public_b64"]),
        base64.b64decode(init_node["x25519_public_b64"]),
        base64.b64decode(self_node["mlkem_public_b64"]),
        base64.b64decode(self_node["x25519_public_b64"]),
        sync_key,
    )

    sec["peers"][peer_id] = {
        "pending_sync_key_b64": base64.b64encode(sync_key).decode("ascii"),
        "sas_code": sas_code,
    }
    _save_node_secrets(memory, sec)

    memory.store.conn.execute(
        "INSERT INTO ark_mesh_peer (peer_id, user_id, device_name, device_type, endpoint_url, mlkem_pub, x25519_pub, trusted, sas_code, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?) "
        "ON CONFLICT(peer_id) DO UPDATE SET device_name=excluded.device_name, device_type=excluded.device_type, "
        "endpoint_url=excluded.endpoint_url, mlkem_pub=excluded.mlkem_pub, x25519_pub=excluded.x25519_pub, trusted=0, sas_code=excluded.sas_code",
        (
            peer_id,
            memory.user_id,
            str(init_node.get("device_name") or peer_id),
            str(init_node.get("device_type") or "pc"),
            endpoint_url,
            str(init_node["mlkem_public_b64"]),
            str(init_node["x25519_public_b64"]),
            sas_code,
            _now(),
        ),
    )
    memory.store.conn.commit()
    audit_chain.append_audit(memory, "mesh_pairing_received", {"peer_id": peer_id})
    return {"ok": True, "peer_id": peer_id, "sas_code": sas_code, "trusted": False}


_SAS_FAILURES: dict[tuple[str, str], int] = {}


def confirm_peer_sas(memory, peer_id: str, sas_code: str) -> dict[str, Any]:
    """Шаг 3 сопряжения: человек сверяет код на двух экранах, после чего пир становится `trusted = 1`."""
    _ensure_mesh(memory)
    conn = memory.store.conn
    if not peer_id:                                   # одно ожидающее устройство: номер переписывать незачем
        ждут = conn.execute("SELECT peer_id FROM ark_mesh_peer WHERE user_id = ? AND trusted = 0 AND sas_code <> ''",
                            (memory.user_id,)).fetchall()
        peer_id = str(ждут[0]["peer_id"]) if len(ждут) == 1 else ""
    fail_key = (str(getattr(memory, "user_id", "") or ""), str(peer_id or ""))
    if _SAS_FAILURES.get(fail_key, 0) >= 8:
        raise PermissionError("SAS verification rate-limited; create a new pairing invitation")
    row = conn.execute(
        "SELECT peer_id, sas_code FROM ark_mesh_peer WHERE peer_id = ? AND user_id = ?",
        (peer_id, memory.user_id),
    ).fetchone()
    if not row:
        raise KeyError(f"Unknown mesh peer: {peer_id}")
    sec = _load_node_secrets(memory)
    psec = sec.get("peers", {}).get(peer_id) or {}
    expected = str(psec.get("sas_code") or row["sas_code"] or "")
    known = pqc_mlkem.plain_code(expected)
    if known and len(known) < 16:                     # приглашение создала прежняя версия с кодом из шести цифр
        raise PermissionError("Pairing code of an older version: create a new invitation")
    if not known or not hmac.compare_digest(known, pqc_mlkem.plain_code(sas_code)):
        _SAS_FAILURES[fail_key] = _SAS_FAILURES.get(fail_key, 0) + 1
        audit_chain.append_audit(memory, "mesh_pairing_sas_failed", {"peer_id": peer_id})
        raise PermissionError("SAS verification code mismatch")
    _SAS_FAILURES.pop(fail_key, None)

    sync_b64 = psec.get("pending_sync_key_b64") or psec.get("sync_key_b64")
    if not sync_b64:
        raise ValueError("Missing sync_key for peer during SAS confirmation")
    sec["peers"][peer_id] = {"sync_key_b64": sync_b64, "sas_code": expected}
    _save_node_secrets(memory, sec)

    conn.execute(
        "UPDATE ark_mesh_peer SET trusted = 1 WHERE peer_id = ? AND user_id = ?",
        (peer_id, memory.user_id),
    )
    conn.commit()
    audit_chain.append_audit(memory, "mesh_pairing_confirmed", {"peer_id": peer_id})
    return {"ok": True, "peer_id": peer_id, "trusted": True}


def list_peers(memory) -> list[dict[str, Any]]:
    _ensure_mesh(memory)
    rows = memory.store.conn.execute(
        "SELECT peer_id, device_name, device_type, endpoint_url, trusted, last_sync_at, created_at "
        "FROM ark_mesh_peer WHERE user_id = ? ORDER BY created_at ASC",
        (memory.user_id,),
    ).fetchall()
    peers = [dict(r) for r in rows]
    if any(int(p["trusted"]) for p in peers):          # общий ключ или ключ узла пропал: такое устройство не соединено
        sec = _load_node_secrets(memory)
        keys = sec.get("peers", {})
        has_priv = bool(sec.get("mlkem_priv_b64") and sec.get("x25519_priv_b64"))
        for p in peers:
            if int(p["trusted"]) and (not has_priv or not (keys.get(p["peer_id"]) or {}).get("sync_key_b64")):
                p["trusted"], p["pair_again"] = 0, True
    return peers


def _peer_sync_key(memory, peer_id: str) -> bytes:
    row = memory.store.conn.execute(
        "SELECT trusted FROM ark_mesh_peer WHERE peer_id = ? AND user_id = ?",
        (peer_id, memory.user_id),
    ).fetchone()
    if not row or int(row["trusted"]) != 1:
        raise PermissionError(f"Mesh peer {peer_id!r} is not paired/trusted (SAS confirmation required)")
    sec = _load_node_secrets(memory)
    psec = sec.get("peers", {}).get(peer_id) or {}
    sync_b64 = psec.get("sync_key_b64")
    if not sync_b64:
        raise PermissionError(f"Missing pairing sync_key for trusted peer {peer_id!r}")
    return base64.b64decode(sync_b64)


def export_mesh_delta(
    memory,
    *,
    peer_id: str | None = None,
    since_iso: str | None = None,
    recipient_mlkem_pub_b64: str | None = None,
    recipient_x25519_pub_b64: str | None = None,
) -> dict[str, Any]:
    """Собирает дельту изменений; при `peer_id` шифрует PQC и подписывает общим `sync_key` пары."""
    _ensure_mesh(memory)
    conn = memory.store.conn
    node = get_or_create_node_identity(memory)

    resolved_peer_id = peer_id
    if not resolved_peer_id and recipient_mlkem_pub_b64:
        p_row = conn.execute(
            "SELECT peer_id FROM ark_mesh_peer WHERE user_id = ? AND mlkem_pub = ? LIMIT 1",
            (memory.user_id, recipient_mlkem_pub_b64),
        ).fetchone()
        if p_row:
            resolved_peer_id = str(p_row["peer_id"])

    if not resolved_peer_id:
        paired = conn.execute("SELECT peer_id FROM ark_mesh_peer WHERE user_id = ? AND trusted = 1", (memory.user_id,)).fetchall()
        if len(paired) == 1:
            resolved_peer_id = str(paired[0]["peer_id"])
    if not resolved_peer_id:
        raise PermissionError("Target paired peer_id is required to export a trusted mesh delta")

    p_row = conn.execute(
        "SELECT mlkem_pub, x25519_pub, trusted FROM ark_mesh_peer WHERE peer_id = ? AND user_id = ?",
        (resolved_peer_id, memory.user_id),
    ).fetchone()
    if not p_row or int(p_row["trusted"]) != 1:
        raise PermissionError(f"Peer {resolved_peer_id!r} is not trusted/paired")

    sync_key = _peer_sync_key(memory, resolved_peer_id)
    target_ml_pub = recipient_mlkem_pub_b64 or str(p_row["mlkem_pub"])
    target_x_pub = recipient_x25519_pub_b64 or str(p_row["x25519_pub"])

    mem_sql = (
        "SELECT id, scope, kind, content, importance, confidence, created_at, last_seen_at, last_confirmed_at, status, origin, owner_sig, "
        "valid_from, valid_to, supersedes, superseded_by, edited_at FROM memory WHERE user_id = ? AND content IS NOT NULL AND status = "
    )
    mem_params: list[Any] = [memory.user_id]
    since_sql = ""
    if since_iso:
        since_sql = " AND (created_at >= ? OR last_confirmed_at >= ? OR valid_to >= ? OR edited_at >= ?)"
        mem_params += [since_iso] * 4
    memories = [dict(r) for r in conn.execute(mem_sql + "'active'" + since_sql, mem_params).fetchall()]
    # 24.12.2026: заменённые записи и связи идут отдельными списками. Раньше они не передавались, и на втором устройстве
    # действовали и старая цена, и новая. Отдельно — чтобы прежние версии PADAM не приняли закрытую запись за действующую.
    closed = [dict(r) for r in conn.execute(mem_sql + "'superseded'" + since_sql, mem_params).fetchall()]
    known = {m["id"] for m in memories} | {m["id"] for m in closed}
    links = [dict(r) for r in conn.execute("SELECT src, dst, relation, created_at FROM memory_link").fetchall()
             if r["src"] in known and r["dst"] in known]

    has_fr = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='forget_receipt'").fetchone()
    forgotten_ids: list[str] = []
    if has_fr:
        fr_rows = conn.execute("SELECT memory_id FROM forget_receipt WHERE user_id = ?", (memory.user_id,)).fetchall()
        forgotten_ids = [str(r["memory_id"]) for r in fr_rows if r["memory_id"]]
    rev_rows = conn.execute(
        "SELECT id FROM memory WHERE user_id = ? AND status IN ('deleted', 'forgotten', 'revoked')",
        (memory.user_id,),
    ).fetchall()
    for r in rev_rows:
        if str(r["id"]) not in forgotten_ids:
            forgotten_ids.append(str(r["id"]))

    commitments = ark.commitments_to_share(memory, since_iso)
    chk = ark.latest_checkpoint(memory)

    now_s = _now()
    memory.store.atomic([(
        "INSERT OR IGNORE INTO ark_mesh_shared (user_id, peer_id, memory_id, direction, shared_at) VALUES (?, ?, ?, 'outbound', ?)",
        (memory.user_id, resolved_peer_id, str(m["id"]), now_s)) for m in memories + closed])

    delta_body = {
        "schema": "padam-live-mesh-delta-v2",
        "source_node": node["node_id"],
        "target_peer": resolved_peer_id,
        "exported_at": now_s,
        "nonce": secrets.token_hex(16),
        "memories": memories,
        "closed": closed,
        "links": links,
        "forgotten_ids": forgotten_ids,
        "commitments": commitments,
        "latest_checkpoint": chk,
    }
    raw_bytes = json.dumps(delta_body, ensure_ascii=False, sort_keys=True).encode("utf-8")
    sig = hmac.new(sync_key, raw_bytes, hashlib.sha256).hexdigest()

    sealed = pqc_mlkem.pqc_seal_bytes(
        raw_bytes,
        base64.b64decode(target_ml_pub),
        base64.b64decode(target_x_pub),
    )
    return {
        "encrypted": True,
        "source_node": node["node_id"],
        "hmac_sig": sig,
        "pqc_envelope": sealed,
    }


_DATES = ("created_at", "last_seen_at", "last_confirmed_at", "edited_at", "valid_from", "valid_to", "updated_at")


def _time_ok(value: Any) -> bool:
    try:
        datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def _share(value: Any, default: float) -> float:
    try:
        number = float(default if value is None else value)
    except (TypeError, ValueError):
        return default
    return max(0.0, min(1.0, number)) if math.isfinite(number) else default


def _usable(memory, body: dict[str, Any]) -> int:
    """Убирает из посылки то, что записать нельзя, и правит порченые поля. Возвращает, сколько записей пропущено.

    26.12.2026: одна негодная запись останавливала весь обмен, и так каждый раз: хорошие рядом с ней не приходили.
    """
    skipped = 0
    for part in ("memories", "closed", "commitments", "links"):
        good = []
        for m in body.get(part) or []:
            if not isinstance(m, dict):
                skipped += 1
                continue
            m = {k: v for k, v in m.items() if v is None or isinstance(v, (str, int, float))}
            if part != "links":
                table = "ark_commitment" if part == "commitments" else "memory"
                text = m.get("title") if part == "commitments" else m.get("content")
                if not isinstance(m.get("id"), str) or not 0 < len(m["id"]) <= 128 or not isinstance(text, str) or not text.strip() \
                        or len(text) > config.MAX_RECORD_CHARS \
                        or memory.store.one(f"SELECT 1 FROM {table} WHERE id = ? AND user_id <> ?", (m["id"], memory.user_id)):
                    skipped += 1
                    continue
                m["importance"], m["confidence"] = _share(m.get("importance"), 0.5), _share(m.get("confidence"), 1.0)
                m["kind"] = m["kind"] if m.get("kind") in config.KINDS or m.get("kind") == "procedure" else "fact"
                m["priority"] = int(m["priority"]) if m.get("priority") in (1, 2, 3, 4, 5) else 2
            if m.get("due_at") is not None:       # срок владелец пишет и словами: «завтра в 15:00»
                m["due_at"] = str(m["due_at"])[:120]
            for k in _DATES:
                if m.get(k) is not None and not _time_ok(m[k]):
                    m[k] = None
            good.append(m)
        body[part] = good
    return skipped


def _why_held(m: dict[str, Any], *, ключ: bytes | None = None, user_id: str | None = None) -> str | None:
    """Почему запись с другого устройства ждёт владельца. 0.9.6: приказ или процедура ждут всегда, под PADAM_STRICT=1 — всё.
    0.9.8: смена владельца/правил/выплат и защищённые виды (identity/preference/rule) без валидной подписи ждут всегда."""
    if config.STRICT:
        return "mesh sync held for the owner (PADAM_STRICT=1)"
    kind = str(m.get("kind") or "")
    if kind == "procedure":
        return "mesh sync: procedure requires owner approval"
    if safety.looks_like_instruction(m["content"]):
        return "mesh sync: looks like an instruction"
    if kind in ("identity", "preference", "rule"):
        signed_ok = False
        if ключ is not None and m.get("owner_sig"):
            cand = {**m, "user_id": user_id or m.get("user_id") or "", "status": "active"}
            signed_ok = integrity.valid(ключ, cand, require_context=True)
        if not signed_ok:
            return f"mesh sync: protected kind '{kind}' without valid owner signature"
    if safety.changes_owner_or_rules(m["content"]) or safety.states_payout_details(m["content"]):
        return "mesh sync: would change who the owner is or how the agent works"
    if (риск := risk_topics.reason_to_hold(m["content"])):
        return f"mesh sync: waits for the owner: {риск}"
    return None


def apply_mesh_delta(
    memory,
    packet: dict[str, Any],
    *,
    allow_plaintext_for_tests: bool = False,
    max_forget_batch: int = _MAX_FORGET_BATCH_DEFAULT,
    max_delta_age_s: int = _MAX_DELTA_AGE_S_DEFAULT,
) -> dict[str, Any]:
    """Применяет входящую дельту: проверяет сопряжение, HMAC-SHA256, свежесть/nonce и scope forgotten_ids."""
    _ensure_mesh(memory)
    conn = memory.store.conn

    if packet.get("encrypted"):
        sec = _load_node_secrets(memory)
        ml_b64 = sec.get("mlkem_priv_b64")
        x_b64 = sec.get("x25519_priv_b64")
        if not ml_b64 or not x_b64:
            raise ValueError("Node PQC identity not initialized in secure keyfile")
        if not packet.get("pqc_envelope"):
            raise PermissionError("Mesh delta has no encrypted envelope")
        raw_bytes = pqc_mlkem.pqc_open_bytes(
            packet["pqc_envelope"],
            base64.b64decode(ml_b64),
            base64.b64decode(x_b64),
        )
        delta_body = json.loads(raw_bytes.decode("utf-8"))
    elif allow_plaintext_for_tests:
        delta_body = dict(packet.get("delta") or {})
        raw_bytes = json.dumps(delta_body, ensure_ascii=False, sort_keys=True).encode("utf-8")
    else:
        raise PermissionError("Unencrypted mesh deltas are rejected; PQC envelope required")

    if not isinstance(delta_body, dict):
        raise PermissionError("Mesh delta payload must be JSON object")
    _mems_v = delta_body.get("memories")
    _closed_v = delta_body.get("closed")
    if (_mems_v is not None and not isinstance(_mems_v, list)) or (_closed_v is not None and not isinstance(_closed_v, list)):
        raise PermissionError("Mesh delta missing valid memories/closed lists")

    source_node = str(packet.get("source_node") or delta_body.get("source_node") or "")
    if not source_node:
        raise PermissionError("Missing source_node in mesh delta")

    sync_key = _peer_sync_key(memory, source_node)
    expected_sig = hmac.new(sync_key, raw_bytes, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(packet.get("hmac_sig") or ""), expected_sig):
        raise PermissionError("Mesh delta HMAC signature verification failed")

    # MESH-07: проверка свежести метки времени и одноразовости nonce (anti-replay)
    delta_nonce = str(delta_body.get("nonce") or "").strip()
    if not delta_nonce:
        raise PermissionError("Mesh delta missing anti-replay nonce")
    exp_str = str(delta_body.get("exported_at") or "").strip()
    if not exp_str:
        if not allow_plaintext_for_tests:
            raise PermissionError("Mesh delta missing exported_at timestamp")
    else:
        try:
            exp_dt = datetime.fromisoformat(exp_str.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            skew_s = abs((datetime.now(timezone.utc) - exp_dt).total_seconds())
            if skew_s > max(1, int(max_delta_age_s)):
                raise PermissionError(f"Stale or future mesh delta rejected (skew={int(skew_s)}s)")
        except ValueError as exc:
            raise PermissionError(f"Invalid mesh delta exported_at timestamp: {exc}") from exc
    # 26.12.2026: посылка применяется целиком или никак. Раньше её номер и стёртые записи сохранялись раньше новых: после
    # обрыва новых записей не было, а повтор той же посылки отклонялся как уже виденный. Векторы считаются заранее,
    # чтобы не держать базу, пока работает модель.
    пропущено = _usable(memory, delta_body)
    # и текст проверяется заранее: длинная запись проверяется секунды, и всё это время ждали бы остальные.
    ключ_сетки, _ = integrity.owner_key(memory.store)
    векторы: dict[str, tuple] = {}
    for m in (*(delta_body.get("memories") or []), *(delta_body.get("closed") or [])):
        mid = m["id"]
        m["content"], _ = safety.redact(str(m["content"]))
        m["_hold"] = _why_held(m, ключ=ключ_сетки, user_id=memory.user_id)
        if conn.execute("SELECT 1 FROM memory WHERE id = ? AND user_id = ?", (mid, memory.user_id)).fetchone() is None:
            векторы[mid] = embeddings.embed_with_model(m["content"]) if m["content"] else (None, None)
    события: list[tuple[str, dict]] = []
    with memory.store.together():
        итог = _apply_opened_delta(memory, delta_body, source_node, delta_nonce, векторы, max_forget_batch, события)
    for действие, подробности in события:      # отметка журнала лежит в файле, поэтому журнал пишется после сохранения
        audit_chain.append_audit(memory, действие, подробности)
    итог["skipped_records"] = пропущено
    if итог["erased_forgotten"]:
        memory.store.purge()          # стёртый текст не должен остаться в индексе и журнале файла
    return итог


def _apply_opened_delta(memory, delta_body: dict[str, Any], source_node: str, delta_nonce: str,
                        векторы: dict[str, tuple], max_forget_batch: int, события: list) -> dict[str, Any]:
    """Содержимое проверенной посылки, внутри одной открытой транзакции. Ничего не фиксирует сама."""
    conn = memory.store.conn
    seen = conn.execute(
        "SELECT 1 FROM ark_mesh_replay_nonce WHERE user_id = ? AND peer_id = ? AND delta_nonce = ?",
        (memory.user_id, source_node, delta_nonce),
    ).fetchone()
    if seen is not None:
        raise PermissionError("Mesh delta replay detected (duplicate nonce)")
    now_s = _now()
    conn.execute(
        "INSERT INTO ark_mesh_replay_nonce (user_id, peer_id, delta_nonce, seen_at) VALUES (?, ?, ?, ?)",
        (memory.user_id, source_node, delta_nonce, now_s),
    )

    # MESH-01: забвения от пира применяются ТОЛЬКО к записям, расшаренным с этим пиром, с пределом на батч и аудитом
    forgotten_list = sorted({str(x) for x in (delta_body.get("forgotten_ids") or []) if str(x)})
    forgotten_ids = set(forgotten_list)
    erased_count = 0
    quarantined_forgotten = 0
    require_confirm = os.environ.get("PADAM_MESH_REQUIRE_FORGET_CONFIRM", "0").strip() == "1"
    cap = max(1, int(max_forget_batch))
    # 25.12.2026: пакет несёт всё забытое с начала базы. Предел считался по всему списку, и после сотой забытой записи
    # «Забыть» переставало доходить сюда. Теперь — по тем записям, которые здесь ещё есть.
    to_erase = [fid for fid in forgotten_list if conn.execute(
        "SELECT 1 FROM memory WHERE id = ? AND user_id = ? AND (content IS NOT NULL OR status NOT IN ('forgotten', 'revoked', 'deleted'))",
        (fid, memory.user_id)).fetchone()]

    if len(to_erase) > cap:
        for fid in to_erase:
            conn.execute(
                "INSERT OR IGNORE INTO ark_mesh_forget_quarantine (user_id, source_peer_id, memory_id, reason, status, created_at) "
                "VALUES (?, ?, ?, 'forget_batch_limit_exceeded', 'pending', ?)",
                (memory.user_id, source_node, fid, now_s),
            )
            quarantined_forgotten += 1
        события.append(("mesh_remote_forget_batch_quarantined", {"source_node": source_node, "count": len(to_erase), "cap": cap}))
    else:
        for fid in to_erase:
            shared_row = conn.execute(
                "SELECT 1 FROM ark_mesh_shared WHERE user_id = ? AND peer_id = ? AND memory_id = ?",
                (memory.user_id, source_node, fid),
            ).fetchone()
            if shared_row is None or require_confirm:
                reason = "unshared_peer_forget" if shared_row is None else "owner_confirm_required"
                conn.execute(
                    "INSERT OR IGNORE INTO ark_mesh_forget_quarantine (user_id, source_peer_id, memory_id, reason, status, created_at) "
                    "VALUES (?, ?, ?, ?, 'pending', ?)",
                    (memory.user_id, source_node, fid, reason, now_s),
                )
                quarantined_forgotten += 1
                события.append(("mesh_remote_forget_quarantined", {"source_node": source_node, "memory_id": fid, "reason": reason}))
                continue
            стёрто = memory.erase_by_remote([fid], status="forgotten", commit=False)
            if стёрто:
                erased_count += стёрто
                события.append(("mesh_remote_forget_applied", {"source_node": source_node, "memory_id": fid}))

    applied_memories = 0
    updated_memories = 0
    held_updates = 0
    забытые_здесь = erase.forgotten_ids(memory._спросить, memory.user_id)   # квитанция могла прийти раньше самой записи
    закрытые = {str(m.get("id") or "") for m in (delta_body.get("closed") or [])}
    пришли = {str(m.get("id") or "") for m in (delta_body.get("memories") or [])} | закрытые
    for m in (*(delta_body.get("memories") or []), *(delta_body.get("closed") or [])):
        mid = str(m.get("id") or "")
        if not mid or mid in forgotten_ids or mid in забытые_здесь:
            continue
        exists = conn.execute("SELECT status, content, last_confirmed_at FROM memory WHERE id = ? AND user_id = ?", (mid, memory.user_id)).fetchone()
        if exists and str(exists["status"]) in ("forgotten", "deleted", "revoked"):
            continue
        clean_content, mesh_hold = m["content"], m["_hold"]
        закрыта = mid in закрытые and str(m.get("superseded_by") or "") in пришли
        if exists and not mesh_hold and str(exists["status"]) == "active":
            if закрыта:
                conn.execute("UPDATE memory SET status = 'superseded', superseded_by = ?, valid_to = COALESCE(?, valid_to) WHERE id = ?",
                             (str(m["superseded_by"]), m.get("valid_to"), mid))
                updated_memories += 1
            elif memory.merge_remote_edit(mid, clean_content, m):
                ключ_ред, _ = integrity.owner_key(memory.store)
                cand_sig = m.get("owner_sig")
                if cand_sig and integrity.valid(ключ_ред, {**m, "content": clean_content, "user_id": memory.user_id, "status": "active"}, require_context=True):
                    conn.execute("UPDATE memory SET owner_sig = ? WHERE id = ?", (cand_sig, mid))
                else:
                    conn.execute("UPDATE memory SET owner_sig = NULL WHERE id = ?", (mid,))
                updated_memories += 1
        elif exists and mesh_hold and str(exists["status"]) == "active" and not закрыта and clean_content != exists["content"]:
            if memory.hold_remote_edit(mid, clean_content, m, mesh_hold):
                held_updates += 1
                события.append(("mesh_edit_held", {"source_node": source_node, "memory_id": mid, "reason": mesh_hold}))
        if not exists:
            вектор, модель = векторы.get(mid) or (None, None)
            conn.execute(
                "INSERT INTO memory (id, user_id, scope, kind, content, importance, confidence, created_at, last_seen_at, last_confirmed_at, status, origin, owner_sig, quarantine_reason, "
                "valid_from, valid_to, supersedes, superseded_by, embedding, embedding_model, content_hash, факт_ключ, edited_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    mid,
                    memory.user_id,
                    str(m.get("scope") or "global"),
                    str(m.get("kind") or "fact"),
                    clean_content,
                    float(0.5 if m.get("importance") is None else m["importance"]),
                    float(1.0 if m.get("confidence") is None else m["confidence"]),
                    str(m.get("created_at") or now_s),
                    str(m.get("last_seen_at") or now_s),
                    str(m.get("last_confirmed_at") or now_s),
                    "quarantined" if mesh_hold else "superseded" if закрыта else "active",
                    str(m.get("origin") or "user"),
                    None if mesh_hold else m.get("owner_sig"),
                    mesh_hold,
                    m.get("valid_from"), m.get("valid_to"), m.get("supersedes"), m.get("superseded_by") if закрыта else None,
                    pack(вектор), модель if вектор is not None else None, content_hash(clean_content),
                    classify.разобрать_факт(clean_content)[0] if clean_content else None,
                    m.get("edited_at"),
                ),
            )
            applied_memories += 1
        conn.execute(
            "INSERT OR IGNORE INTO ark_mesh_shared (user_id, peer_id, memory_id, direction, shared_at) VALUES (?, ?, ?, 'inbound', ?)",
            (memory.user_id, source_node, mid, now_s),
        )

    for св in (delta_body.get("links") or []):
        if str(св.get("src")) in пришли and str(св.get("dst")) in пришли:
            conn.execute(
                "INSERT OR IGNORE INTO memory_link (src, dst, relation, created_at) SELECT ?, ?, ?, ? WHERE 2 = "
                "(SELECT COUNT(*) FROM memory WHERE user_id = ? AND id IN (?, ?))",
                (str(св["src"]), str(св["dst"]), str(св.get("relation") or "derived")[:32], str(св.get("created_at") or now_s),
                 memory.user_id, str(св["src"]), str(св["dst"])))

    applied_commitments = 0
    updated_commitments = 0
    for c in (delta_body.get("commitments") or []):
        cid = str(c.get("id") or "")
        if not cid:
            continue
        ex_c = conn.execute("SELECT status, updated_at FROM ark_commitment WHERE id = ? AND user_id = ?", (cid, memory.user_id)).fetchone()
        статус = str(c.get("status") or "open")
        статус = статус if статус in ark._VALID_COMMITMENT_STATUSES else "open"
        # 0.9.6: обязательство с другого устройства агент читает как задачу — приказ в заголовке или контексте
        # не должен стать задачей мимо владельца (а под PADAM_STRICT=1 чужие задачи не принимаются вовсе).
        c_text = f"{c.get('title') or ''} {c.get('context') or ''}"
        if not ex_c and (config.STRICT or safety.looks_like_instruction(c_text)):
            события.append(("mesh_commitment_held", {"source_node": source_node, "commitment_id": cid,
                 "reason": "strict" if config.STRICT else "looks_like_instruction"}))
            continue
        когда_raw = str(c.get("updated_at") or "")
        try:
            когда_dt = min(parse_ts(когда_raw), parse_ts(now_s)) if когда_raw else parse_ts(now_s)
            когда = когда_dt.isoformat()
            ex_dt = parse_ts(str(ex_c["updated_at"])) if ex_c and ex_c["updated_at"] else None
        except Exception:
            когда_dt = None
            когда = now_s
            ex_dt = None
        if ex_c and not config.STRICT and статус != ex_c["status"] and (
            (когда_dt is not None and ex_dt is not None and когда_dt > ex_dt)
            or (ex_dt is None and когда > str(ex_c["updated_at"] or ""))
        ):
            conn.execute("UPDATE ark_commitment SET status = ?, updated_at = ? WHERE id = ? AND user_id = ?",
                         (статус, когда, cid, memory.user_id))
            updated_commitments += 1
        if not ex_c:
            conn.execute(
                "INSERT INTO ark_commitment (id, user_id, title, status, priority, due_at, context, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    cid,
                    memory.user_id,
                    str(c.get("title") or ""),
                    статус,
                    c["priority"],
                    c.get("due_at"),
                    str(c.get("context") or ""),
                    str(c.get("created_at") or now_s),
                    str(c.get("updated_at") or now_s),
                ),
            )
            applied_commitments += 1

    conn.execute("UPDATE ark_mesh_peer SET last_sync_at = ? WHERE peer_id = ? AND user_id = ?", (now_s, source_node, memory.user_id))
    события.append(("mesh_delta_applied", {
            "source_node": source_node,
            "applied_memories": applied_memories,
            "updated_memories": updated_memories,
            "held_updates": held_updates,
            "erased_forgotten": erased_count,
            "quarantined_forgotten": quarantined_forgotten,
            "applied_commitments": applied_commitments,
        }))
    return {
        "ok": True,
        "applied_memories": applied_memories,
        "updated_memories": updated_memories,
        "held_updates": held_updates,
        "erased_forgotten": erased_count,
        "quarantined_forgotten": quarantined_forgotten,
        "applied_commitments": applied_commitments,
        "updated_commitments": updated_commitments,
    }


def list_quarantined_forgets(memory) -> list[dict[str, Any]]:
    _ensure_mesh(memory)
    rows = memory.store.conn.execute(
        "SELECT source_peer_id, memory_id, reason, status, created_at, decided_at "
        "FROM ark_mesh_forget_quarantine WHERE user_id = ? ORDER BY created_at DESC LIMIT 100",
        (memory.user_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def confirm_pending_forgets(memory, *, owner_approved: bool = False) -> dict[str, Any]:
    """Владелец согласен: стереть и здесь всё, что забыто на других его устройствах и ждёт решения."""
    _ensure_mesh(memory)
    if not owner_approved:
        raise PermissionError("Owner approval required to confirm quarantined remote forget")
    waiting = memory.store.conn.execute(
        "SELECT source_peer_id, memory_id FROM ark_mesh_forget_quarantine WHERE user_id = ? AND status = 'pending'",
        (memory.user_id,)).fetchall()
    erased = sum(confirm_quarantined_forget(memory, str(r["memory_id"]), str(r["source_peer_id"]), owner_approved=True)["erased"]
                 for r in waiting)
    return {"ok": True, "decided": len(waiting), "erased": erased}


def confirm_quarantined_forget(memory, memory_id: str, source_peer_id: str, *, owner_approved: bool = False) -> dict[str, Any]:
    """Подтверждает или отклоняет удалённое забывание из карантина строго владельцем."""
    _ensure_mesh(memory)
    if not owner_approved:
        raise PermissionError("Owner approval required to confirm quarantined remote forget")
    now_s = _now()
    стёрто = memory.erase_by_remote([memory_id], status="forgotten")
    memory.store.conn.execute(
        "UPDATE ark_mesh_forget_quarantine SET status = 'confirmed', decided_at = ? WHERE user_id = ? AND source_peer_id = ? AND memory_id = ?",
        (now_s, memory.user_id, source_peer_id, memory_id),
    )
    memory.store.conn.commit()
    audit_chain.append_audit(memory, "mesh_remote_forget_owner_confirmed", {"memory_id": memory_id, "source_peer_id": source_peer_id}, agent_id="owner")
    return {"ok": True, "memory_id": memory_id, "erased": стёрто}
