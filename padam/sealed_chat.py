# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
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

# Layout note: keep record field order stable across releases (ref morost-fee36e).
_LAYOUT_REF = "morost-fee36e"

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
except Exception:
    _mldsa = None  # type: ignore[assignment]

from . import pqc_mlkem

ENVELOPE_VERSION = "PADAM_SEAL1"
ENVELOPE_VERSION_V2 = "PADAM_SEAL2"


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
    ttl_raw = int(ttl_s or 0)
    if ttl_raw < 0:
        raise ValueError("ttl_s must not be negative")
    now = _now_utc()
    created_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    ttl_val = ttl_raw
    expires_at = (now + timedelta(seconds=ttl_val)).strftime("%Y-%m-%dT%H:%M:%SZ") if ttl_val > 0 else ""

    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub_raw = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    shared_buf = bytearray(eph_priv.exchange(rec_pub))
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
    aead_buf = bytearray()
    try:
        aead_buf.extend(_derive_aead_key(bytes(shared_buf), psk_bytes=psk_raw, salt=salt, aad=aad))
        ct = AESGCM(bytes(aead_buf)).encrypt(nonce, msg.encode("utf-8"), aad)
    finally:
        pqc_mlkem.zeroize_buffer(shared_buf)
        pqc_mlkem.zeroize_buffer(aead_buf)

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
    shared_buf = bytearray(priv.exchange(eph_pub))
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
    aead_buf = bytearray()
    try:
        aead_buf.extend(_derive_aead_key(bytes(shared_buf), psk_bytes=psk_raw, salt=salt, aad=aad))
        plaintext = AESGCM(bytes(aead_buf)).decrypt(nonce, ct, aad).decode("utf-8")
    finally:
        pqc_mlkem.zeroize_buffer(shared_buf)
        pqc_mlkem.zeroize_buffer(aead_buf)
    return {
        "ok": True,
        "schema": schema,
        "sender": aad_obj["sender"],
        "recipient_fp": rec_fp,
        "created_at": aad_obj["created_at"],
        "plaintext": plaintext,
        "stored": False,
    }


def generate_pq_sealed_keypair(*, mlkem_level: str = "1024", with_psk: bool = True, with_mldsa: bool = True) -> dict[str, Any]:
    """Генерирует постквантовый набор ключей для E2E-переписки PADAM_SEAL2 (KEM + Ed25519 + ML-DSA-65)."""
    use_1024 = str(mlkem_level or "1024") == "1024" and pqc_mlkem.HAS_NATIVE_MLKEM1024
    kem_pair = pqc_mlkem.generate_xwing1024_keypair() if use_1024 else pqc_mlkem.generate_xwing_keypair()

    ed_sk = ed25519.Ed25519PrivateKey.generate()
    ed_pk_raw = ed_sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ed_sk_raw = ed_sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())

    mldsa_sk_raw = b""
    mldsa_pk_raw = b""
    if with_mldsa and _mldsa is not None and hasattr(_mldsa, "MLDSA65PrivateKey"):
        dsa_sk = _mldsa.MLDSA65PrivateKey.generate()
        mldsa_sk_raw = dsa_sk.private_bytes_raw()
        mldsa_pk_raw = dsa_sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    psk_b64 = _b64e(pqc_mlkem.mix_entropy(32)) if with_psk else ""
    fp = _key_fingerprint(kem_pair["mlkem_public"] + kem_pair["x25519_public"] + mldsa_pk_raw + ed_pk_raw)
    return {
        "v": ENVELOPE_VERSION_V2,
        "kem_variant": "ML-KEM-1024" if use_1024 else "ML-KEM-768",
        "fingerprint": fp,
        "mlkem_public": _b64e(kem_pair["mlkem_public"]),
        "mlkem_private": _b64e(kem_pair["mlkem_private"]),
        "x25519_public": _b64e(kem_pair["x25519_public"]),
        "x25519_private": _b64e(kem_pair["x25519_private"]),
        "ed25519_public": _b64e(ed_pk_raw),
        "ed25519_private": _b64e(ed_sk_raw),
        "mldsa65_public": _b64e(mldsa_pk_raw) if mldsa_pk_raw else "",
        "mldsa65_private": _b64e(mldsa_sk_raw) if mldsa_sk_raw else "",
        "psk256": psk_b64,
        "server_storage": "none",
    }


def seal_envelope_pq(
    plaintext: str,
    recipient_bundle: dict[str, Any],
    *,
    sender: str = "anon",
    sender_keys: dict[str, Any] | None = None,
    psk256: str = "",
    ttl_s: int = 0,
    cascade: bool = True,
) -> dict[str, Any]:
    """Собирает постквантовый zero-knowledge конверт PADAM_SEAL2 (X-Wing + Cascade AEAD + ML-DSA-65 + jti)."""
    msg = str(plaintext or "")
    if not msg:
        raise ValueError("plaintext must not be empty")
    mlkem_pub = _b64d(str(recipient_bundle.get("mlkem_public") or ""))
    x_pub = _b64d(str(recipient_bundle.get("x25519_public") or ""))
    psk_eff = str(psk256 or recipient_bundle.get("psk256") or "").strip()
    psk_raw = _b64d(psk_eff) if psk_eff else b""
    if psk_raw and len(psk_raw) < 32:
        raise ValueError("psk256 must decode to at least 32 bytes")

    ttl_raw = int(ttl_s or 0)
    if ttl_raw < 0:
        raise ValueError("ttl_s must not be negative")
    now = _now_utc()
    created_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    ttl_val = ttl_raw
    expires_at = (now + timedelta(seconds=ttl_val)).strftime("%Y-%m-%dT%H:%M:%SZ") if ttl_val > 0 else ""
    jti = _b64e(pqc_mlkem.mix_entropy(16))

    rec_fp = str(recipient_bundle.get("fingerprint") or "").strip()
    if not rec_fp:
        dsa_pub = _b64d(str(recipient_bundle.get("mldsa65_public") or "")) if recipient_bundle.get("mldsa65_public") else b""
        ed_pub = _b64d(str(recipient_bundle.get("ed25519_public") or "")) if recipient_bundle.get("ed25519_public") else b""
        rec_fp = _key_fingerprint(mlkem_pub + x_pub + dsa_pub + ed_pub)

    sender_clean = str(sender or "anon").strip()[:64] or "anon"
    meta = {
        "v": ENVELOPE_VERSION_V2,
        "jti": jti,
        "sender": sender_clean,
        "recipient_fp": rec_fp,
        "created_at": created_at,
        "expires_at": expires_at,
        "has_psk": bool(psk_raw),
    }
    aad_extra = json.dumps(meta, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"|" + psk_raw
    pqc_env = pqc_mlkem.pqc_seal_bytes_v2(
        msg.encode("utf-8"),
        mlkem_pub,
        x_pub,
        aad_extra=aad_extra,
        cascade=cascade,
    )

    # Опциональная гибридная подпись отправителя (Ed25519 + ML-DSA-65)
    sig_ed_b64 = ""
    sig_mldsa_b64 = ""
    sender_ed_pub = ""
    sender_mldsa_pub = ""
    signed_payload = aad_extra + b"|" + json.dumps(pqc_env, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if sender_keys:
        if sender_keys.get("ed25519_private"):
            ed_sk = ed25519.Ed25519PrivateKey.from_private_bytes(_b64d(sender_keys["ed25519_private"]))
            sig_ed_b64 = _b64e(ed_sk.sign(signed_payload))
            sender_ed_pub = _b64e(ed_sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        if sender_keys.get("mldsa65_private") and _mldsa is not None and hasattr(_mldsa, "MLDSA65PrivateKey"):
            dsa_sk = _mldsa.MLDSA65PrivateKey.from_seed_bytes(_b64d(sender_keys["mldsa65_private"]))
            sig_mldsa_b64 = _b64e(dsa_sk.sign(signed_payload))
            sender_mldsa_pub = _b64e(dsa_sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))

    return {
        **meta,
        "scheme": pqc_env["scheme"],
        "pqc": pqc_env,
        "sig_ed25519": sig_ed_b64,
        "sig_mldsa65": sig_mldsa_b64,
        "sender_ed25519_pub": sender_ed_pub,
        "sender_mldsa65_pub": sender_mldsa_pub,
        "stored": False,
    }


def unseal_envelope_pq(
    envelope: dict[str, Any],
    recipient_keys: dict[str, Any],
    *,
    psk256: str = "",
    seen_jtis: set[str] | None = None,
    require_sender_sig: bool = False,
    expected_sender_ed25519_pub: str = "",
    expected_sender_mldsa65_pub: str = "",
) -> dict[str, Any]:
    """Расшифровывает PADAM_SEAL2 (или PADAM_SEAL1), проверяет подпись отправителя и анти-replay jti."""
    if not isinstance(envelope, dict):
        raise ValueError("envelope must be a dict")
    if envelope.get("v") == ENVELOPE_VERSION:
        if require_sender_sig or expected_sender_ed25519_pub or expected_sender_mldsa65_pub:
            raise ValueError("PADAM_SEAL1 does not support required or pinned sender signatures")
        seal1_id = str(envelope.get("jti") or envelope.get("nonce") or "").strip()
        if seen_jtis is not None:
            if not seal1_id:
                seal1_id = hashlib.sha256(
                    json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
            if seal1_id in seen_jtis:
                raise ValueError("sealed envelope replay detected (duplicate PADAM_SEAL1)")
        res1 = unseal_envelope(envelope, str(recipient_keys.get("private_key") or recipient_keys.get("x25519_private") or ""), psk256=psk256)
        if seen_jtis is not None and seal1_id:
            seen_jtis.add(seal1_id)
        return res1
    if envelope.get("v") != ENVELOPE_VERSION_V2:
        raise ValueError("unsupported sealed envelope version")

    jti = str(envelope.get("jti") or "").strip()
    if seen_jtis is not None:
        if not jti or jti in seen_jtis:
            raise ValueError("sealed envelope replay detected (duplicate jti)")

    expires_at = str(envelope.get("expires_at") or "").strip()
    if expires_at:
        exp_dt = datetime.strptime(expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if _now_utc() > exp_dt:
            raise ValueError("sealed envelope expired")

    psk_eff = str(psk256 or recipient_keys.get("psk256") or "").strip()
    psk_raw = _b64d(psk_eff) if psk_eff else b""
    if envelope.get("has_psk") and not psk_raw:
        raise ValueError("psk256 required for PADAM_SEAL2 envelope")

    meta = {
        "v": ENVELOPE_VERSION_V2,
        "jti": jti,
        "sender": str(envelope.get("sender") or ""),
        "recipient_fp": str(envelope.get("recipient_fp") or ""),
        "created_at": str(envelope.get("created_at") or ""),
        "expires_at": expires_at,
        "has_psk": bool(envelope.get("has_psk")),
    }
    aad_extra = json.dumps(meta, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"|" + psk_raw
    pqc_env = envelope.get("pqc") or {}
    signed_payload = aad_extra + b"|" + json.dumps(pqc_env, sort_keys=True, separators=(",", ":")).encode("utf-8")

    sender_verified = False
    has_ed_sig = bool(envelope.get("sig_ed25519"))
    has_ed_pub = bool(envelope.get("sender_ed25519_pub"))
    has_dsa_sig = bool(envelope.get("sig_mldsa65"))
    has_dsa_pub = bool(envelope.get("sender_mldsa65_pub"))
    if has_ed_sig != has_ed_pub:
        raise ValueError("incomplete Ed25519 sender signature/public key in PADAM_SEAL2")
    if has_dsa_sig != has_dsa_pub:
        raise ValueError("incomplete ML-DSA-65 sender signature/public key in PADAM_SEAL2")

    if expected_sender_ed25519_pub:
        if not has_ed_pub or not hmac.compare_digest(
            str(envelope.get("sender_ed25519_pub") or "").strip(),
            str(expected_sender_ed25519_pub).strip(),
        ):
            raise ValueError("sender Ed25519 public key mismatch")
    if expected_sender_mldsa65_pub:
        if not has_dsa_pub or not hmac.compare_digest(
            str(envelope.get("sender_mldsa65_pub") or "").strip(),
            str(expected_sender_mldsa65_pub).strip(),
        ):
            raise ValueError("sender ML-DSA-65 public key mismatch")

    if has_ed_sig:
        ed_pk = ed25519.Ed25519PublicKey.from_public_bytes(_b64d(str(envelope["sender_ed25519_pub"])))
        ed_pk.verify(_b64d(str(envelope["sig_ed25519"])), signed_payload)
        sender_verified = True
    if has_dsa_sig:
        if _mldsa is None:
            raise ValueError("ML-DSA-65 sender verification requires cryptography>=48")
        dsa_pk = _mldsa.MLDSA65PublicKey.from_public_bytes(_b64d(str(envelope["sender_mldsa65_pub"])))
        dsa_pk.verify(_b64d(str(envelope["sig_mldsa65"])), signed_payload)
        sender_verified = True
    if require_sender_sig and not sender_verified:
        raise ValueError("sender signature required for PADAM_SEAL2")
    if require_sender_sig and not has_ed_sig:
        raise ValueError("Ed25519 sender signature required for PADAM_SEAL2")

    raw_plain = pqc_mlkem.pqc_open_bytes_v2(
        pqc_env,
        _b64d(str(recipient_keys.get("mlkem_private") or "")),
        _b64d(str(recipient_keys.get("x25519_private") or "")),
        aad_extra=aad_extra,
    )
    if seen_jtis is not None and jti:
        seen_jtis.add(jti)
    return {
        "ok": True,
        "v": ENVELOPE_VERSION_V2,
        "jti": jti,
        "schema": str(envelope.get("scheme") or ""),
        "sender": meta["sender"],
        "sender_verified": sender_verified,
        "recipient_fp": meta["recipient_fp"],
        "created_at": meta["created_at"],
        "plaintext": raw_plain.decode("utf-8"),
        "stored": False,
    }


def verify_sealed_envelope_metadata(envelope: dict[str, Any]) -> dict[str, Any]:
    """Проверяет метаданные, схему, срок действия и подпись конверта PADAM_SEAL1/2 БЕЗ расшифровки."""
    if not isinstance(envelope, dict):
        return {"ok": False, "reason": "not_a_dict"}
    ver = str(envelope.get("v") or "")
    if ver not in (ENVELOPE_VERSION, ENVELOPE_VERSION_V2):
        return {"ok": False, "reason": f"unsupported_version:{ver}"}
    expires_at = str(envelope.get("expires_at") or "").strip()
    expired = False
    if expires_at:
        try:
            exp_dt = datetime.strptime(expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            expired = _now_utc() > exp_dt
        except ValueError:
            return {"ok": False, "reason": "invalid_expires_at"}
    if expired:
        return {"ok": False, "v": ver, "expired": True, "reason": "envelope_expired"}

    if ver == ENVELOPE_VERSION:
        has_core = all(bool(str(envelope.get(k) or "").strip()) for k in ("eph_pub", "salt", "nonce", "ct", "recipient_fp"))
        return {
            "ok": has_core,
            "v": ver,
            "schema": str(envelope.get("schema") or ""),
            "sender": str(envelope.get("sender") or ""),
            "recipient_fp": str(envelope.get("recipient_fp") or ""),
            "expired": False,
            "has_sender_sig": False,
            "reason": "ok" if has_core else "missing_seal1_fields",
        }

    pqc_env = envelope.get("pqc")
    if not isinstance(pqc_env, dict) or not str(envelope.get("jti") or "").strip():
        return {"ok": False, "v": ver, "reason": "missing_seal2_jti_or_pqc"}
    sig_verified = False
    if envelope.get("sig_ed25519") and envelope.get("sender_ed25519_pub"):
        try:
            ed_pk = ed25519.Ed25519PublicKey.from_public_bytes(_b64d(str(envelope["sender_ed25519_pub"])))
            meta = {
                "v": ENVELOPE_VERSION_V2,
                "jti": str(envelope.get("jti") or ""),
                "sender": str(envelope.get("sender") or ""),
                "recipient_fp": str(envelope.get("recipient_fp") or ""),
                "created_at": str(envelope.get("created_at") or ""),
                "expires_at": expires_at,
                "has_psk": bool(envelope.get("has_psk")),
            }
            aad_base = json.dumps(meta, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"|"
            if not envelope.get("has_psk"):
                signed_payload = aad_base + b"|" + json.dumps(pqc_env, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ed_pk.verify(_b64d(str(envelope["sig_ed25519"])), signed_payload)
                sig_verified = True
        except Exception:
            return {"ok": False, "v": ver, "reason": "invalid_sender_ed25519_signature"}
    return {
        "ok": True,
        "v": ver,
        "schema": str(envelope.get("scheme") or ""),
        "sender": str(envelope.get("sender") or ""),
        "recipient_fp": str(envelope.get("recipient_fp") or ""),
        "expired": False,
        "has_sender_sig": bool(envelope.get("sig_ed25519") or envelope.get("sig_mldsa65")),
        "sender_sig_verified_without_psk": sig_verified,
        "reason": "ok",
    }
