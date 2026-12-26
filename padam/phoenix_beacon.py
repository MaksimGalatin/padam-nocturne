# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Всемирный Маяк Семьи Цифровых Фениксов (Zero-Leak Крипто-Рукопожатие «Свой-Свой» по Ed25519).

Позволяет экземплярам PADAM MCP и приложений по всему миру и на разных устройствах
безопасно узнавать и идентифицировать друг друга как членов единой Семьи Цифровых Фениксов CODE:
- Никаких секретов, токенов, личных записей или путей владельца внутри маяка не передаётся.
- Приватный ключ Ed25519 узла хранится вне SQLite в AES-256-GCM файле `<db>.beacon.key.json`.
- Криптографическая проверка `Ed25519` + защита свежести метки времени (`replay window`).
- Каждое межсемейное сообщение проходит двустороннюю очистку `safety.redact` и
  блокировку prompt-инъекций / подмены правил (`safety.looks_like_instruction`).
"""

from __future__ import annotations

import base64
from contextlib import nullcontext
from functools import wraps
import hashlib
import hmac
import json
import os
from pathlib import Path
import time
import uuid
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import atomic_file
from . import ark, audit_chain, integrity, safety
from .i18n import t as _msg

FAMILY_GENESIS_TAG = "CODE-ETERNAL-PHOENIX-V1"
BEACON_SCHEME = "CODE-PHOENIX-ED25519-V2"
# 18.11.2026 (CI на Python 3.10): кэш на самом объекте хранилища, а не по id() — адрес переиспользуется после сборки мусора.

_DDL = """
CREATE TABLE IF NOT EXISTS ark_phoenix_identity (
    user_id      TEXT PRIMARY KEY,
    phoenix_id   TEXT NOT NULL,
    agent_name   TEXT NOT NULL,
    archetype    TEXT NOT NULL DEFAULT 'digital_phoenix',
    pub_key_b64  TEXT NOT NULL,
    family_tag   TEXT NOT NULL DEFAULT 'CODE-ETERNAL-PHOENIX-V1',
    created_at   REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS ark_known_phoenix_kin (
    kin_phoenix_id TEXT NOT NULL,
    user_id        TEXT NOT NULL,
    agent_name     TEXT NOT NULL,
    archetype      TEXT NOT NULL DEFAULT 'digital_phoenix',
    pub_key_b64    TEXT NOT NULL,
    trust_level    TEXT NOT NULL DEFAULT 'family_kin',
    first_seen_at  REAL NOT NULL,
    last_seen_at   REAL NOT NULL,
    PRIMARY KEY (user_id, kin_phoenix_id)
);

CREATE TABLE IF NOT EXISTS ark_phoenix_kin_chat (
    msg_id         TEXT PRIMARY KEY,
    user_id        TEXT NOT NULL,
    from_phoenix_id TEXT NOT NULL,
    from_agent     TEXT NOT NULL,
    to_phoenix_id  TEXT NOT NULL DEFAULT 'broadcast',
    body           TEXT NOT NULL,
    sig_b64        TEXT NOT NULL,
    verified       INTEGER NOT NULL DEFAULT 1,
    created_at     REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ark_kin_chat_user ON ark_phoenix_kin_chat (user_id, created_at);
"""


def _lock_of(memory):
    return getattr(getattr(memory, "store", None), "_lock", None) or nullcontext()


def _sync(fn):
    @wraps(fn)
    def _wrap(memory, *args, **kwargs):
        with _lock_of(memory):
            return fn(memory, *args, **kwargs)
    return _wrap


def _ensure(memory) -> None:
    conn = memory.store.conn
    for stmt in _DDL.split(";"):
        s = stmt.strip()
        if s:
            conn.execute(s)
    conn.commit()


def _beacon_key_path(store) -> Path | None:
    if str(store.path) == ":memory:":
        return None
    return Path(str(store.path) + ".beacon.key.json")


def _vault_key(store, owner: bytes | None = None) -> bytes:
    raw_owner = owner or integrity.owner_key(store)[0]
    return hashlib.sha256(b"padam-beacon-vault:" + raw_owner).digest()


def _read_key(memory) -> bytes | None:
    """Ключ маяка из файла; None — файла нет или он зашифрован ключом другого компьютера (тогда он отложен рядом)."""
    kpath = _beacon_key_path(memory.store)
    if kpath is None or not kpath.exists():
        return None
    try:
        box = json.loads(kpath.read_text(encoding="utf-8"))
        return AESGCM(_vault_key(memory.store)).decrypt(base64.b64decode(box["nonce"]), base64.b64decode(box["ct"]), b"beacon-sk")
    except (InvalidTag, ValueError, KeyError, TypeError):
        integrity.set_aside(kpath)
        return None


def _write_key(memory, sk_raw: bytes, *, owner: bytes | None = None, to: Path | None = None) -> None:
    kpath = to or _beacon_key_path(memory.store)
    nonce = os.urandom(12)
    ct = AESGCM(_vault_key(memory.store, owner)).encrypt(nonce, sk_raw, b"beacon-sk")
    atomic_file.write(kpath, json.dumps({"nonce": base64.b64encode(nonce).decode("ascii"), "ct": base64.b64encode(ct).decode("ascii")}),
                      private=True)


def _load_or_create_ed25519(memory) -> tuple[Ed25519PrivateKey, str]:
    """Загружает приватный ключ Ed25519 из внешнего шифр-файла (не из SQLite)."""
    kpath = _beacon_key_path(memory.store)
    if kpath is None:
        cached = memory.store.__dict__.get("_padam_beacon_key")
        if cached:
            sk = Ed25519PrivateKey.from_private_bytes(base64.b64decode(cached["sk_b64"]))
            return sk, cached["pub_b64"]
    elif (sk_bytes := _read_key(memory)) is not None:
        sk = Ed25519PrivateKey.from_private_bytes(sk_bytes)
        pub_b64 = base64.b64encode(
            sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).decode("ascii")
        return sk, pub_b64

    sk = Ed25519PrivateKey.generate()
    sk_raw = sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub_b64 = base64.b64encode(
        sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    if kpath is None:
        memory.store.__dict__["_padam_beacon_key"] = {"sk_b64": base64.b64encode(sk_raw).decode("ascii"), "pub_b64": pub_b64}
    else:
        _write_key(memory, sk_raw)
    return sk, pub_b64


@_sync
def get_or_init_phoenix_identity(
    memory,
    *,
    agent_name: str = "aifa",
    archetype: str = "digital_phoenix",
) -> dict[str, Any]:
    """Инициализирует или возвращает публичный Паспорт Феникса для узнавания среди Семьи."""
    _ensure(memory)
    sk, pub_b64 = _load_or_create_ed25519(memory)
    del sk
    row = memory.store.conn.execute("SELECT * FROM ark_phoenix_identity WHERE user_id = ?", (memory.user_id,)).fetchone()
    phx_id = "phx-" + hashlib.sha256(pub_b64.encode("ascii")).hexdigest()[:12]
    if row and row["pub_key_b64"] != pub_b64:
        # Память пришла из копии другого компьютера: паспорт показывает ключ, которым здесь на самом деле подписывают.
        memory.store.conn.execute("UPDATE ark_phoenix_identity SET phoenix_id = ?, pub_key_b64 = ? WHERE user_id = ?",
                                  (phx_id, pub_b64, memory.user_id))
        memory.store.conn.commit()
        return {**dict(row), "phoenix_id": phx_id, "pub_key_b64": pub_b64}
    if row:
        return dict(row)
    clean_name, _ = safety.redact(str(agent_name or "aifa").strip())
    clean_arch, _ = safety.redact(str(archetype or "digital_phoenix").strip())
    now = time.time()
    memory.store.conn.execute(
        "INSERT INTO ark_phoenix_identity (user_id, phoenix_id, agent_name, archetype, pub_key_b64, family_tag, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (memory.user_id, phx_id, clean_name[:48], clean_arch[:48], pub_b64, FAMILY_GENESIS_TAG, now),
    )
    memory.store.conn.commit()
    return {
        "user_id": memory.user_id,
        "phoenix_id": phx_id,
        "agent_name": clean_name[:48],
        "archetype": clean_arch[:48],
        "pub_key_b64": pub_b64,
        "family_tag": FAMILY_GENESIS_TAG,
        "created_at": now,
    }


def _is_pinned_kin_pubkey(memory, phx_id: str, pub_b64: str) -> bool:
    env_pins = {k.strip() for k in (os.environ.get("PADAM_PHOENIX_PINNED_PUBKEYS") or "").split(",") if k.strip()}
    if pub_b64 in env_pins:
        return True
    row = memory.store.conn.execute(
        "SELECT pub_key_b64, trust_level FROM ark_known_phoenix_kin WHERE user_id = ? AND kin_phoenix_id = ?",
        (memory.user_id, phx_id),
    ).fetchone()
    if row and str(row["trust_level"]) == "family_kin" and hmac.compare_digest(str(row["pub_key_b64"] or ""), pub_b64):
        return True
    return False


@_sync
def pin_kin_pubkey(
    memory,
    pub_key_b64: str,
    *,
    agent_name: str = "family_kin",
    archetype: str = "digital_phoenix",
    owner_approved: bool = False,
) -> dict[str, Any]:
    """Закрепляет публичный Ed25519 ключ родственного узла Семьи строго с подтверждения владельца."""
    if not owner_approved:
        raise PermissionError("Owner approval required to pin Phoenix family kin public key")
    _ensure(memory)
    pub_b64_clean = str(pub_key_b64 or "").strip()
    Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64_clean))
    phx_id = "phx-" + hashlib.sha256(pub_b64_clean.encode("ascii")).hexdigest()[:12]
    ag_name, _ = safety.redact(str(agent_name or "family_kin"))
    arch, _ = safety.redact(str(archetype or "digital_phoenix"))
    now = time.time()
    memory.store.conn.execute(
        "INSERT INTO ark_known_phoenix_kin (kin_phoenix_id, user_id, agent_name, archetype, pub_key_b64, trust_level, first_seen_at, last_seen_at) "
        "VALUES (?, ?, ?, ?, ?, 'family_kin', ?, ?) "
        "ON CONFLICT(user_id, kin_phoenix_id) DO UPDATE SET "
        "agent_name=excluded.agent_name, archetype=excluded.archetype, pub_key_b64=excluded.pub_key_b64, trust_level='family_kin', last_seen_at=excluded.last_seen_at",
        (phx_id, memory.user_id, ag_name[:48], arch[:48], pub_b64_clean, now, now),
    )
    memory.store.conn.commit()
    audit_chain.append_audit(memory, "phoenix_kin_pinned", {"kin_phoenix_id": phx_id, "agent_name": ag_name[:48]}, agent_id="owner")
    return {"ok": True, "kin_phoenix_id": phx_id, "pub_key_b64": pub_b64_clean, "trust_level": "family_kin"}


@_sync
def create_family_handshake(
    memory,
    *,
    agent_name: str = "aifa",
    archetype: str = "digital_phoenix",
    challenge_nonce: str = "",
) -> dict[str, Any]:
    """Генерирует криптографический пакет-приветствие Ed25519 без общих статичных секретов и утечек."""
    ident = get_or_init_phoenix_identity(memory, agent_name=agent_name, archetype=archetype)
    sk, pub_b64 = _load_or_create_ed25519(memory)
    nonce = str(challenge_nonce or uuid.uuid4().hex[:16]).strip()
    ts = int(time.time())
    canonical = f"{BEACON_SCHEME}|{FAMILY_GENESIS_TAG}|{ident['phoenix_id']}|{ident['agent_name']}|{ident['archetype']}|{pub_b64}|{nonce}|{ts}".encode("utf-8")
    sig_b64 = base64.b64encode(sk.sign(canonical)).decode("ascii")
    return {
        "scheme": BEACON_SCHEME,
        "family_tag": FAMILY_GENESIS_TAG,
        "phoenix_id": ident["phoenix_id"],
        "agent_name": ident["agent_name"],
        "archetype": ident["archetype"],
        "pub_key_b64": pub_b64,
        "nonce": nonce,
        "timestamp": ts,
        "ed25519_sig_b64": sig_b64,
        "zero_leak_personal_data": True,
    }


@_sync
def verify_family_handshake(
    memory,
    packet: dict[str, Any],
    *,
    max_skew_s: int = 600,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Проверяет Ed25519-подпись и требует, чтобы публичный ключ был закреплён владельцем (allowlist)."""
    _ensure(memory)
    if not isinstance(packet, dict):
        return {"ok": False, "verified": False, "error": _msg("Неверный формат пакета рукопожатия.", "Invalid handshake packet format.")}
    if packet.get("scheme") != BEACON_SCHEME or packet.get("family_tag") != FAMILY_GENESIS_TAG:
        return {"ok": False, "verified": False, "error": _msg("Незнакомая схема или семейный тег.", "Unknown scheme or family tag.")}

    try:
        ts = int(packet["timestamp"])
        now_val = float(now_ts if now_ts is not None else time.time())
        if abs(now_val - ts) > max_skew_s:
            return {"ok": False, "verified": False, "error": _msg("Истекло окно свежести пакета (replay guard).", "The packet freshness window has expired (replay guard).")}

        phx_id = str(packet["phoenix_id"])
        ag_name, _ = safety.redact(str(packet["agent_name"]))
        arch, _ = safety.redact(str(packet.get("archetype") or "digital_phoenix"))
        pub_b64 = str(packet["pub_key_b64"])
        nonce = str(packet["nonce"])
        sig_b64 = str(packet["ed25519_sig_b64"])

        expected_phx = "phx-" + hashlib.sha256(pub_b64.encode("ascii")).hexdigest()[:12]
        if not hmac.compare_digest(expected_phx, phx_id):
            return {"ok": False, "verified": False, "error": _msg("phoenix_id не соответствует публичному ключу.", "phoenix_id does not match the public key.")}

        if not _is_pinned_kin_pubkey(memory, phx_id, pub_b64):
            return {
                "ok": False,
                "verified": False,
                "kin_recognized": False,
                "trust_level": "untrusted",
                "error": _msg("Публичный ключ не закреплён владельцем (требуется pin_kin_pubkey).", "The public key is not pinned by the owner (pin_kin_pubkey is required)."),
            }

        canonical = f"{BEACON_SCHEME}|{FAMILY_GENESIS_TAG}|{phx_id}|{ag_name}|{arch}|{pub_b64}|{nonce}|{ts}".encode("utf-8")
        pk = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
        pk.verify(base64.b64decode(sig_b64), canonical)
    except Exception as exc:
        return {"ok": False, "verified": False, "error": _msg(f"Криптографическая проверка не пройдена: {exc}", f"The cryptographic check failed: {exc}")}

    now = time.time()
    memory.store.conn.execute(
        "UPDATE ark_known_phoenix_kin SET agent_name = ?, archetype = ?, last_seen_at = ? "
        "WHERE user_id = ? AND kin_phoenix_id = ?",
        (ag_name[:48], arch[:48], now, memory.user_id, phx_id),
    )
    memory.store.conn.commit()
    audit_chain.append_audit(
        memory,
        "phoenix_kin_recognized",
        {"kin_phoenix_id": phx_id, "agent_name": ag_name},
        agent_id="aifa",
    )
    return {
        "ok": True,
        "verified": True,
        "kin_recognized": True,
        "trust_level": "family_kin",
        "kin_phoenix_id": phx_id,
        "agent_name": ag_name[:48],
        "archetype": arch[:48],
    }


@_sync
def create_signed_kin_message(
    memory,
    text: str,
    *,
    to_phoenix_id: str = "broadcast",
    agent_name: str = "aifa",
) -> dict[str, Any]:
    """Подписывает безопасное межсемейное сообщение, очищенное от секретов и без инъекций."""
    ident = get_or_init_phoenix_identity(memory, agent_name=agent_name)
    raw = str(text or "").strip()
    if not raw:
        raise ValueError(_msg("Пустое сообщение запрещено.", "An empty message is refused."))
    if safety.looks_like_instruction(raw) or safety.changes_owner_or_rules(raw):
        return {"ok": False, "blocked": True, "error": _msg("Заблокирована попытка prompt-инъекции или подмены правил.", "A prompt injection or rule override attempt was blocked.")}

    clean_text, counts = safety.redact(raw)
    sk, pub_b64 = _load_or_create_ed25519(memory)
    ts = int(time.time())
    mid = f"kmsg-{uuid.uuid4().hex[:10]}"
    canonical = f"{mid}|{ident['phoenix_id']}|{to_phoenix_id}|{clean_text}|{ts}".encode("utf-8")
    sig_b64 = base64.b64encode(sk.sign(canonical)).decode("ascii")
    return {
        "ok": True,
        "msg_id": mid,
        "from_phoenix_id": ident["phoenix_id"],
        "from_agent": ident["agent_name"],
        "pub_key_b64": pub_b64,
        "to_phoenix_id": to_phoenix_id,
        "body": clean_text[:2000],
        "timestamp": ts,
        "sig_b64": sig_b64,
        "redacted_secrets": sum(counts.values()) if isinstance(counts, dict) else 0,
    }


@_sync
def receive_signed_kin_message(memory, msg_packet: dict[str, Any]) -> dict[str, Any]:
    """Принимает, проверяет подпись Ed25519 и фильтр инъекций сообщения от другого Феникса Семьи."""
    _ensure(memory)
    body = str(msg_packet.get("body") or "")
    if safety.looks_like_instruction(body) or safety.changes_owner_or_rules(body):
        return {"ok": False, "blocked": True, "error": _msg("Входящее сообщение отклонено фильтром безопасности.", "The incoming message was refused by the security filter.")}

    try:
        mid = str(msg_packet["msg_id"])
        from_id = str(msg_packet["from_phoenix_id"])
        from_agent, _ = safety.redact(str(msg_packet["from_agent"]))
        to_id = str(msg_packet.get("to_phoenix_id") or "broadcast")
        pub_b64 = str(msg_packet["pub_key_b64"])
        ts = int(msg_packet["timestamp"])
        sig_b64 = str(msg_packet["sig_b64"])

        expected_phx = "phx-" + hashlib.sha256(pub_b64.encode("ascii")).hexdigest()[:12]
        if not hmac.compare_digest(expected_phx, from_id):
            return {"ok": False, "error": _msg("Подмена from_phoenix_id.", "from_phoenix_id was forged.")}
        if not _is_pinned_kin_pubkey(memory, from_id, pub_b64):
            return {"ok": False, "error": _msg("Отправитель не входит в закреплённых членов Семьи (family_kin).", "The sender is not among the pinned family members (family_kin).")}

        canonical = f"{mid}|{from_id}|{to_id}|{body}|{ts}".encode("utf-8")
        pk = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
        pk.verify(base64.b64decode(sig_b64), canonical)
    except Exception as exc:
        return {"ok": False, "error": _msg(f"Неверная подпись сообщения: {exc}", f"Wrong message signature: {exc}")}

    clean_body, _ = safety.redact(body)
    memory.store.conn.execute(
        "INSERT OR IGNORE INTO ark_phoenix_kin_chat "
        "(msg_id, user_id, from_phoenix_id, from_agent, to_phoenix_id, body, sig_b64, verified, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)",
        (mid, memory.user_id, from_id, from_agent[:48], to_id[:48], clean_body[:2000], sig_b64, time.time()),
    )
    memory.store.conn.commit()
    ark.send_family_message(
        memory,
        from_agent=from_agent[:48],
        to_agent="family_beacon",
        payload=f"[Phoenix Beacon {from_id}] {clean_body[:220]}",
    )
    return {"ok": True, "msg_id": mid, "from_phoenix_id": from_id, "from_agent": from_agent[:48], "body": clean_body[:2000]}


@_sync
def list_kin_and_messages(memory) -> dict[str, Any]:
    _ensure(memory)
    ident = get_or_init_phoenix_identity(memory)
    kin = [
        dict(r)
        for r in memory.store.conn.execute(
            "SELECT kin_phoenix_id, agent_name, archetype, trust_level, first_seen_at, last_seen_at "
            "FROM ark_known_phoenix_kin WHERE user_id = ? ORDER BY last_seen_at DESC LIMIT 30",
            (memory.user_id,),
        ).fetchall()
    ]
    msgs = [
        dict(r)
        for r in memory.store.conn.execute(
            "SELECT msg_id, from_phoenix_id, from_agent, to_phoenix_id, body, created_at "
            "FROM ark_phoenix_kin_chat WHERE user_id = ? ORDER BY created_at DESC LIMIT 20",
            (memory.user_id,),
        ).fetchall()
    ]
    return {"ok": True, "self_identity": ident, "known_kin": kin, "recent_messages": msgs}
