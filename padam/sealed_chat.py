# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.1
"""Zero-knowledge E2E зашифрованный конверт PADAM (без хранения переписки на сервере).

Схема шифрования (v0.9.3):
- Если задан psk256 (32-байтный постквантовый pre-shared seed):
  `hybrid-x25519-psk256-aes256gcm` — ECDH X25519 + 256-битный PQ-PSK + HKDF-SHA-512 + AES-256-GCM.
- Если передан только X25519 ключ:
  `x25519-hkdf512-aes256gcm` — эфемерный ECDH X25519 + HKDF-SHA-512 + AES-256-GCM.

Принцип безопасности: ни один байт открытого текста не пишется в SQLite или журнал аудита.
Сервер или прокси (при вызове API/MCP) может только собрать или вскрыть переданный конверт на лету
и тут же отдать результат, не сохраняя ни переписку, ни ключи получателя.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ENVELOPE_VERSION = "PADAM_SEAL1"


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    s = str(text or "").strip()
    if not s:
        raise ValueError("empty base64url field")
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _key_fingerprint(pub_bytes: bytes) -> str:
    return hashlib.sha256(pub_bytes).hexdigest()[:16]


def _derive_aead_key(shared_secret: bytes, *, psk_bytes: bytes, salt: bytes, aad: bytes) -> bytes:
    # Совмещаем классический ECDH (X25519) и симметричный PQ-слой (PSK-256) в IKM перед HKDF-SHA-512
    ikm = shared_secret + psk_bytes
    info = b"padam-sealed-chat-v1|" + hashlib.sha256(aad).digest()
    return HKDF(
        algorithm=hashes.SHA512(),
        length=32,
        salt=salt,
        info=info,
    ).derive(ikm)


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def generate_sealed_keypair(*, with_psk: bool = True) -> dict[str, Any]:
    """Генерирует пару X25519 (+ опциональный 256-бит PSK) для E2E-переписки."""
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    psk_b64 = _b64e(os.urandom(32)) if with_psk else ""
    schema = "hybrid-x25519-psk256-aes256gcm" if with_psk else "x25519-hkdf512-aes256gcm"
    return {
        "schema": schema,
        "fingerprint": _key_fingerprint(pub_raw),
        "public_key": _b64e(pub_raw),
        "private_key": _b64e(priv_raw),
        "psk256": psk_b64,
        "server_storage": "none",
    }


def seal_envelope(
    plaintext: str,
    recipient_public_key: str,
    *,
    psk256: str = "",
    sender: str = "anon",
    ttl_s: int = 0,
) -> dict[str, Any]:
    """Шифрует сообщение в эфемерный конверт PADAM_SEAL1 без сохранения открытого текста."""
    msg = str(plaintext or "")
    if not msg:
        raise ValueError("plaintext must not be empty")
    pub_raw = _b64d(recipient_public_key)
    if len(pub_raw) != 32:
        raise ValueError("recipient_public_key must be 32 raw X25519 bytes")
    rec_pub = x25519.X25519PublicKey.from_public_bytes(pub_raw)

    psk_raw = _b64d(psk256) if str(psk256 or "").strip() else b""
    if psk_raw and len(psk_raw) < 32:
        raise ValueError("psk256 must be at least 32 bytes")

    schema = "hybrid-x25519-psk256-aes256gcm" if psk_raw else "x25519-hkdf512-aes256gcm"
    now = _now_utc()
    created_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    ttl_val = max(0, int(ttl_s or 0))
    expires_at = (now + timedelta(seconds=ttl_val)).strftime("%Y-%m-%dT%H:%M:%SZ") if ttl_val > 0 else ""

    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub_raw = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    shared = eph_priv.exchange(rec_pub)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    sender_clean = str(sender or "anon").strip()[:64] or "anon"
    rec_fp = _key_fingerprint(pub_raw)

    aad_obj = {
        "v": ENVELOPE_VERSION,
        "schema": schema,
        "sender": sender_clean,
        "recipient_fp": rec_fp,
        "created_at": created_at,
        "expires_at": expires_at,
    }
    aad = json.dumps(aad_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    aead_key = _derive_aead_key(shared, psk_bytes=psk_raw, salt=salt, aad=aad)
    ct = AESGCM(aead_key).encrypt(nonce, msg.encode("utf-8"), aad)

    return {
        **aad_obj,
        "eph_pub": _b64e(eph_pub_raw),
        "salt": _b64e(salt),
        "nonce": _b64e(nonce),
        "ct": _b64e(ct),
        "stored": False,
    }


def unseal_envelope(
    envelope: dict[str, Any],
    recipient_private_key: str,
    *,
    psk256: str = "",
) -> dict[str, Any]:
    """Расшифровывает конверт PADAM_SEAL1 у получателя (без записи открытого текста на диск)."""
    if not isinstance(envelope, dict) or envelope.get("v") != ENVELOPE_VERSION:
        raise ValueError("unsupported sealed envelope version")
    schema = str(envelope.get("schema") or "")
    if schema not in ("hybrid-x25519-psk256-aes256gcm", "x25519-hkdf512-aes256gcm"):
        raise ValueError(f"unsupported envelope schema: {schema}")

    priv_raw = _b64d(recipient_private_key)
    if len(priv_raw) != 32:
        raise ValueError("recipient_private_key must be 32 raw X25519 bytes")
    priv = x25519.X25519PrivateKey.from_private_bytes(priv_raw)
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    rec_fp = _key_fingerprint(pub_raw)
    if rec_fp != str(envelope.get("recipient_fp") or ""):
        raise ValueError("recipient key fingerprint mismatch")

    expires_at = str(envelope.get("expires_at") or "").strip()
    if expires_at:
        exp_dt = datetime.strptime(expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if _now_utc() > exp_dt:
            raise ValueError("sealed envelope expired")

    psk_raw = _b64d(psk256) if str(psk256 or "").strip() else b""
    if schema == "hybrid-x25519-psk256-aes256gcm" and len(psk_raw) < 32:
        raise ValueError("psk256 is required for hybrid-x25519-psk256-aes256gcm envelope")

    eph_pub = x25519.X25519PublicKey.from_public_bytes(_b64d(str(envelope.get("eph_pub") or "")))
    shared = priv.exchange(eph_pub)
    salt = _b64d(str(envelope.get("salt") or ""))
    nonce = _b64d(str(envelope.get("nonce") or ""))
    ct = _b64d(str(envelope.get("ct") or ""))

    aad_obj = {
        "v": ENVELOPE_VERSION,
        "schema": schema,
        "sender": str(envelope.get("sender") or ""),
        "recipient_fp": rec_fp,
        "created_at": str(envelope.get("created_at") or ""),
        "expires_at": expires_at,
    }
    aad = json.dumps(aad_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    aead_key = _derive_aead_key(shared, psk_bytes=psk_raw, salt=salt, aad=aad)
    plaintext = AESGCM(aead_key).decrypt(nonce, ct, aad).decode("utf-8")
    return {
        "ok": True,
        "schema": schema,
        "sender": aad_obj["sender"],
        "recipient_fp": rec_fp,
        "created_at": aad_obj["created_at"],
        "plaintext": plaintext,
        "stored": False,
    }
