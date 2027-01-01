# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Постквантовый гибридный обмен ключами (X-Wing: ML-KEM-768 + X25519) и синхронизация дельт (В3).

Использование:
- Каждое устройство генерирует долгосрочную пару KEM (ML-KEM-768 + X25519)
  и пару подписей (ML-DSA-65 + Ed25519).
- При первом спаривании два устройства сверяют код из 24 знаков (защита от MITM).
  По умолчанию все новые/неподтверждённые устройства не доверены.
- Сеансовый ключ синхронизации выводится по комбинатору X-Wing (SHA3-256 + HKDF-SHA256)
  с последующим шифрованием дельты AES-256-GCM и двойной подписью (Ed25519 + ML-DSA-65).
- Право на забвение (forget_receipt) имеет безусловный приоритет: забытая на узле A
  запись затирается на узле B и никогда не воскрешается при обратном обмене.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem
except ImportError:
    mlkem = None  # type: ignore[assignment]

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:
    mldsa = None  # type: ignore[assignment]

from . import classify, config, embeddings, erase, integrity, keyvault, pqc_mlkem, risk_topics, safety
from .i18n import t
from .store import now_iso, pack

HAS_NATIVE_MLKEM = mlkem is not None and hasattr(mlkem, "MLKEM768PrivateKey")
HAS_MLDSA = mldsa is not None and hasattr(mldsa, "MLDSA65PrivateKey")
# X-Wing (ML-KEM-768 + X25519) работает везде: нативно при cryptography>=48 или через PureMLKEM768 (Android).
HAS_PQC = True

SCHEME = "xwing-mlkem768-x25519+mldsa65-ed25519+aes256gcm"
SCHEME_ED25519_ONLY = "xwing-mlkem768-x25519+ed25519+aes256gcm"
SCHEME_V2_RATCHET = "xwing-ratchet-v2+mldsa65-ed25519+cascade"
SUPPORTED_SCHEMES = (SCHEME, SCHEME_ED25519_ONLY, SCHEME_V2_RATCHET)
XWING_LABEL = b"\x5c\x2e\x2f\x2f\x5e\x5c"  # \.//^\ по draft-connolly-cfrg-xwing-kem
PROTOCOL_VERSION = 1
PROTOCOL_VERSION_V2 = 2
MAX_PACKET_AGE_S = 3600


def _ensure_pqc_v2_tables(memory) -> None:
    """Создаёт таблицы защиты от replay-атак и постквантового храповика PFS."""
    memory.store.conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS sync_replay_guard (
            user_id       TEXT NOT NULL,
            sender_id     TEXT NOT NULL,
            session_nonce TEXT NOT NULL,
            seen_at       TEXT NOT NULL,
            PRIMARY KEY (user_id, sender_id, session_nonce)
        );
        CREATE TABLE IF NOT EXISTS sync_ratchet_state (
            user_id       TEXT NOT NULL,
            peer_device_id TEXT NOT NULL,
            send_epoch    INTEGER NOT NULL DEFAULT 0,
            recv_epoch    INTEGER NOT NULL DEFAULT 0,
            send_chain_hex TEXT NOT NULL,
            recv_chain_hex TEXT NOT NULL,
            updated_at    TEXT NOT NULL,
            PRIMARY KEY (user_id, peer_device_id)
        );
        """
    )


def _derive_ratchet_step(prev_chain: bytes, ss_xwing: bytes, direction: str, epoch: int) -> tuple[bytes, bytes]:
    """Прокручивает одно звено постквантового храповика: (next_chain_key, message_key)."""
    salt = hashlib.sha3_256(f"padam-pq-ratchet-v2|{direction}|{epoch}".encode("ascii")).digest()
    okm = HKDF(
        algorithm=hashes.SHA3_512(),
        length=64,
        salt=salt,
        info=b"padam-pq-forward-ratchet-v2",
    ).derive(prev_chain + ss_xwing)
    return okm[:32], okm[32:64]


class PqcSyncError(Exception):
    """Базовая ошибка постквантовой синхронизации."""


class PqcUnavailableError(PqcSyncError):
    """В окружении отсутствуют ML-KEM-768 / ML-DSA-65 (нужна cryptography>=48)."""


class PeerNotTrustedError(PqcSyncError):
    """Устройство-получатель или отправитель не подтверждено через SAS-код."""


class PacketVerificationError(PqcSyncError):
    """Подпись или заголовок пакета синхронизации не прошли проверку."""


class PacketDecryptionError(PqcSyncError):
    """Не удалось расшифровать пакет синхронизации этим ключом устройства."""


def _has_mldsa() -> bool:
    return bool(HAS_MLDSA and mldsa is not None and hasattr(mldsa, "MLDSA65PrivateKey"))


def _require_pqc() -> None:
    # X-Wing (ML-KEM-768 + X25519) обеспечен через pqc_mlkem (включая Android Chaquopy).
    return None


def _generate_mlkem_priv():
    if HAS_NATIVE_MLKEM and mlkem is not None:
        return mlkem.MLKEM768PrivateKey.generate()
    return pqc_mlkem.PureMLKEM768PrivateKey.generate()


def _load_mlkem_priv(seed_bytes: bytes):
    if HAS_NATIVE_MLKEM and mlkem is not None and len(seed_bytes) == 64:
        return mlkem.MLKEM768PrivateKey.from_seed_bytes(seed_bytes)
    return pqc_mlkem.PureMLKEM768PrivateKey.from_private_bytes(seed_bytes)


def _load_mlkem_pub(pub_bytes: bytes):
    if HAS_NATIVE_MLKEM and mlkem is not None:
        return mlkem.MLKEM768PublicKey.from_public_bytes(pub_bytes)
    return pqc_mlkem.PureMLKEM768PublicKey.from_public_bytes(pub_bytes)


def _mlkem_raw_pub(pub_obj) -> bytes:
    if hasattr(pub_obj, "public_bytes_raw"):
        return pub_obj.public_bytes_raw()
    return pub_obj.public_bytes(Encoding.Raw, PublicFormat.Raw)


def _mlkem_raw_priv(priv_obj) -> bytes:
    return priv_obj.private_bytes_raw()


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _local_wrap_key(memory) -> bytes:
    raw, _ = integrity.owner_key(memory.store)
    return hashlib.sha256(b"padam-pqc-sync-v1|" + raw).digest()


def _wrap_secret(memory, label: str, secret_bytes: bytes) -> str:
    if keyvault.is_enabled(memory):
        return keyvault.wrap(memory, label, secret_bytes)
    if os.environ.get("PADAM_PQC_REQUIRE_KEYVAULT", "0").strip() == "1":
        raise PqcSyncError(
            "PQC-01: PADAM_PQC_REQUIRE_KEYVAULT=1 requires enabled keyvault (passphrase KDF) instead of plaintext owner.key wrapping"
        )
    nonce = secrets.token_bytes(12)
    ct = AESGCM(_local_wrap_key(memory)).encrypt(nonce, secret_bytes, label.encode("utf-8"))
    return "k1:" + (nonce + ct).hex()


def _wrap_ratchet_chain(memory, peer_device_id: str, direction: str, chain_bytes: bytes) -> str:
    if keyvault.is_enabled(memory):
        return keyvault.wrap(memory, f"ratchet:{peer_device_id}:{direction}", chain_bytes)
    return chain_bytes.hex()


def _unwrap_ratchet_chain(memory, peer_device_id: str, direction: str, stored: str) -> bytes:
    if stored.startswith(keyvault.PREFIX) or stored.startswith("k1:"):
        return _unwrap_secret(memory, f"ratchet:{peer_device_id}:{direction}", stored)
    return bytes.fromhex(stored)


def _unwrap_secret(memory, label: str, wrapped: str) -> bytes:
    if wrapped.startswith(keyvault.PREFIX):
        return keyvault.unwrap(memory, label, wrapped)
    if wrapped.startswith("k1:"):
        if os.environ.get("PADAM_PQC_REQUIRE_KEYVAULT", "0").strip() == "1":
            raise PqcSyncError(
                "PQC-01: plaintext owner.key wrapped secret (k1:) rejected when PADAM_PQC_REQUIRE_KEYVAULT=1"
            )
        blob = bytes.fromhex(wrapped[3:])
        try:
            return AESGCM(_local_wrap_key(memory)).decrypt(blob[:12], blob[12:], label.encode("utf-8"))
        except InvalidTag as exc:
            raise PqcSyncError("failed to unwrap device identity key") from exc
    raise PqcSyncError(f"unsupported key wrapping format for {label}")


def _bundle_fingerprint(pk_mlkem: bytes, pk_x25519: bytes, pk_mldsa: bytes, pk_ed25519: bytes) -> str:
    h = hashlib.sha3_256(
        b"padam-device-v1|" + pk_mlkem + b"|" + pk_x25519 + b"|" + pk_mldsa + b"|" + pk_ed25519
    ).hexdigest()
    return h[:32]


def compute_sas_code(bundle_a: dict[str, Any], bundle_b: dict[str, Any]) -> str:
    """Возвращает код для взаимной сверки двух устройств человеком (защита от MITM).

    24 знака, а не 16: здесь оба ключа посредника свободны, и совпадение ищется парами (корень из числа вариантов)."""
    fp_a = _bundle_fingerprint(
        _b64d(bundle_a["pk_mlkem"]),
        _b64d(bundle_a["pk_x25519"]),
        _b64d(bundle_a["pk_mldsa"]),
        _b64d(bundle_a["pk_ed25519"]),
    )
    fp_b = _bundle_fingerprint(
        _b64d(bundle_b["pk_mlkem"]),
        _b64d(bundle_b["pk_x25519"]),
        _b64d(bundle_b["pk_mldsa"]),
        _b64d(bundle_b["pk_ed25519"]),
    )
    lo, hi = sorted([fp_a, fp_b])
    digest = hashlib.sha256(f"padam-sas-v1|{lo}|{hi}".encode("ascii")).digest()
    return pqc_mlkem.human_code(digest, groups=6)


@dataclass
class DeviceIdentity:
    """Локальный гибридный набор ключей устройства (KEM: X-Wing, подпись: ML-DSA-65 + Ed25519 или Ed25519 на Android)."""

    device_id: str
    kem_mlkem: Any
    kem_x25519: x25519.X25519PrivateKey
    sig_mldsa: Any
    sig_ed25519: ed25519.Ed25519PrivateKey

    @property
    def active_scheme(self) -> str:
        return SCHEME if self.sig_mldsa is not None else SCHEME_ED25519_ONLY

    @classmethod
    def generate(cls) -> "DeviceIdentity":
        _require_pqc()
        km = _generate_mlkem_priv()
        kx = x25519.X25519PrivateKey.generate()
        dm = mldsa.MLDSA65PrivateKey.generate() if _has_mldsa() else None
        de = ed25519.Ed25519PrivateKey.generate()
        pk_mldsa = dm.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) if dm is not None else b""
        dev_id = _bundle_fingerprint(
            _mlkem_raw_pub(km.public_key()),
            kx.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            pk_mldsa,
            de.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
        )
        return cls(device_id=dev_id, kem_mlkem=km, kem_x25519=kx, sig_mldsa=dm, sig_ed25519=de)

    def public_bundle(self) -> dict[str, Any]:
        pk_mldsa = self.sig_mldsa.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) if self.sig_mldsa is not None else b""
        return {
            "version": PROTOCOL_VERSION,
            "scheme": self.active_scheme,
            "device_id": self.device_id,
            "pk_mlkem": _b64e(_mlkem_raw_pub(self.kem_mlkem.public_key())),
            "pk_x25519": _b64e(self.kem_x25519.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
            "pk_mldsa": _b64e(pk_mldsa),
            "pk_ed25519": _b64e(self.sig_ed25519.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
        }

    def export_seeds(self) -> bytes:
        payload = {
            "device_id": self.device_id,
            "scheme": self.active_scheme,
            "sk_mlkem": _b64e(_mlkem_raw_priv(self.kem_mlkem)),
            "sk_x25519": _b64e(self.kem_x25519.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())),
            "sk_mldsa": _b64e(self.sig_mldsa.private_bytes_raw()) if self.sig_mldsa is not None else "",
            "sk_ed25519": _b64e(self.sig_ed25519.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())),
        }
        return json.dumps(payload).encode("utf-8")

    @classmethod
    def from_seeds(cls, raw_bytes: bytes) -> "DeviceIdentity":
        _require_pqc()
        data = json.loads(raw_bytes.decode("utf-8"))
        km = _load_mlkem_priv(_b64d(data["sk_mlkem"]))
        kx = x25519.X25519PrivateKey.from_private_bytes(_b64d(data["sk_x25519"]))
        sk_mldsa_b64 = str(data.get("sk_mldsa") or "")
        if sk_mldsa_b64:
            if not _has_mldsa():
                raise PqcUnavailableError("ML-DSA-65 seed requires cryptography>=48")
            dm = mldsa.MLDSA65PrivateKey.from_seed_bytes(_b64d(sk_mldsa_b64))
        else:
            dm = None
        de = ed25519.Ed25519PrivateKey.from_private_bytes(_b64d(data["sk_ed25519"]))
        pk_mldsa = dm.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) if dm is not None else b""
        dev_id = _bundle_fingerprint(
            _mlkem_raw_pub(km.public_key()),
            kx.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            pk_mldsa,
            de.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
        )
        return cls(device_id=dev_id, kem_mlkem=km, kem_x25519=kx, sig_mldsa=dm, sig_ed25519=de)


def ensure_local_identity(memory) -> DeviceIdentity:
    """Возвращает существующую пару ключей этого устройства или создаёт и шифрует новую."""
    _require_pqc()
    row = memory.store.one(
        "SELECT device_id, sk_enc, pk_bundle_json FROM sync_identity WHERE user_id = ?",
        (memory.user_id,),
    )
    if row:
        seeds = _unwrap_secret(memory, f"sync_identity:{row['device_id']}", row["sk_enc"])
        return DeviceIdentity.from_seeds(seeds)

    ident = DeviceIdentity.generate()
    sk_enc = _wrap_secret(memory, f"sync_identity:{ident.device_id}", ident.export_seeds())
    ts = now_iso()
    memory.store.execute(
        """INSERT INTO sync_identity (user_id, device_id, scheme, pk_bundle_json, sk_enc, created_at)
           VALUES (?,?,?,?,?,?)""",
        (memory.user_id, ident.device_id, ident.active_scheme, json.dumps(ident.public_bundle()), sk_enc, ts),
    )
    memory._log_audit("pqc_identity_init", ident.device_id, actor="owner", outcome="ok", detail=ident.active_scheme)
    return ident


def register_peer(
    memory,
    peer_bundle: dict[str, Any],
    *,
    label: str = "",
    verified_sas: str | None = None,
) -> dict[str, Any]:
    """Регистрирует публичный бандл другого устройства; доверие даётся только после проверки SAS."""
    _require_pqc()
    pk_mlkem = _b64d(peer_bundle["pk_mlkem"])
    pk_x25519 = _b64d(peer_bundle["pk_x25519"])
    pk_mldsa_raw = str(peer_bundle.get("pk_mldsa") or "")
    pk_mldsa = _b64d(pk_mldsa_raw) if pk_mldsa_raw else b""
    pk_ed25519 = _b64d(peer_bundle["pk_ed25519"])
    # Валидация форматов ключей при регистрации
    _load_mlkem_pub(pk_mlkem)
    x25519.X25519PublicKey.from_public_bytes(pk_x25519)
    if pk_mldsa:
        if not _has_mldsa():
            raise PqcUnavailableError("peer uses ML-DSA-65 which requires cryptography>=48")
        mldsa.MLDSA65PublicKey.from_public_bytes(pk_mldsa)
    ed25519.Ed25519PublicKey.from_public_bytes(pk_ed25519)

    peer_scheme = SCHEME if pk_mldsa else SCHEME_ED25519_ONLY
    dev_id = _bundle_fingerprint(pk_mlkem, pk_x25519, pk_mldsa, pk_ed25519)
    if peer_bundle.get("device_id") and peer_bundle["device_id"] != dev_id:
        raise PacketVerificationError("peer bundle device_id mismatch")

    local_ident = ensure_local_identity(memory)
    expected_sas = compute_sas_code(local_ident.public_bundle(), peer_bundle)
    trusted = 0
    if verified_sas is not None:
        if not hmac.compare_digest(pqc_mlkem.plain_code(verified_sas), pqc_mlkem.plain_code(expected_sas)):
            raise PeerNotTrustedError(t(
                "SAS-код подтверждения не совпал — возможна подмена ключа (MITM)",
                "SAS verification code mismatch — possible MITM key substitution",
            ))
        trusted = 1

    canonical = {
        "version": PROTOCOL_VERSION,
        "scheme": peer_scheme,
        "device_id": dev_id,
        "pk_mlkem": _b64e(pk_mlkem),
        "pk_x25519": _b64e(pk_x25519),
        "pk_mldsa": _b64e(pk_mldsa),
        "pk_ed25519": _b64e(pk_ed25519),
    }
    ts = now_iso()
    memory.store.execute(
        """INSERT INTO sync_peer (user_id, peer_device_id, label, pk_bundle_json, sas_code, trusted, created_at, last_sync_at)
           VALUES (?,?,?,?,?,?,?,NULL)
           ON CONFLICT(user_id, peer_device_id) DO UPDATE SET
               label = COALESCE(NULLIF(excluded.label, ''), sync_peer.label),
               pk_bundle_json = excluded.pk_bundle_json,
               sas_code = excluded.sas_code,
               trusted = CASE WHEN excluded.trusted = 1 THEN 1 ELSE sync_peer.trusted END""",
        (memory.user_id, dev_id, label.strip(), json.dumps(canonical), expected_sas, trusted, ts),
    )
    return {"peer_device_id": dev_id, "sas_code": expected_sas, "trusted": bool(trusted)}


def trust_peer(memory, peer_device_id: str, sas_code: str) -> dict[str, Any]:
    """Подтверждает спаренное устройство после ручной сверки кода."""
    row = memory.store.one(
        "SELECT * FROM sync_peer WHERE user_id = ? AND peer_device_id = ?",
        (memory.user_id, peer_device_id),
    )
    if not row:
        raise PeerNotTrustedError(f"unknown peer device: {peer_device_id}")
    # Код считается заново: в базе прежней версии лежит короткий, из шести цифр.
    expected = compute_sas_code(ensure_local_identity(memory).public_bundle(), json.loads(row["pk_bundle_json"]))
    if not hmac.compare_digest(pqc_mlkem.plain_code(sas_code), pqc_mlkem.plain_code(expected)):
        raise PeerNotTrustedError("SAS confirmation code mismatch")
    memory.store.execute(
        "UPDATE sync_peer SET trusted = 1 WHERE user_id = ? AND peer_device_id = ?",
        (memory.user_id, peer_device_id),
    )
    memory._log_audit("pqc_peer_trust", peer_device_id, actor="owner", outcome="ok")
    return {"peer_device_id": peer_device_id, "trusted": True}


def _xwing_combine(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def _derive_session_key(ss_xwing: bytes, transcript: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=hashlib.sha256(transcript).digest(),
        info=b"padam-pqc-sync-v1|aes-256-gcm",
    ).derive(ss_xwing)


def _collect_delta_payload(memory) -> dict[str, Any]:
    """Собирает разрешённые записи (без revoked-текстов) и все квитанции забвения."""
    recs = []
    for r in memory.store.query(
        """SELECT id, user_id, kind, content, scope, origin, agent_id, status,
                  importance, confidence, created_at, last_seen_at, last_confirmed_at,
                  valid_from, valid_to, supersedes, superseded_by, visibility, workspace_id, content_hash, edited_at
           FROM memory
           WHERE user_id = ? AND status IN ('active', 'superseded', 'archived') AND content IS NOT NULL""",
        (memory.user_id,),
    ):
        d = dict(r)
        ch = d.pop("content_hash", None)
        d["content_hash_b64"] = _b64e(bytes(ch)) if isinstance(ch, (bytes, bytearray, memoryview)) else None
        recs.append(d)
    links = [
        dict(r)
        for r in memory.store.query(
            """SELECT l.src, l.dst, l.relation, l.created_at
               FROM memory_link l
               JOIN memory m1 ON m1.id = l.src AND m1.user_id = ?
               JOIN memory m2 ON m2.id = l.dst AND m2.user_id = ?""",
            (memory.user_id, memory.user_id),
        )
    ]
    receipts = [
        dict(r)
        for r in memory.store.query(
            """SELECT receipt_id, user_id, memory_id, forgotten_at, content_hash_sha256,
                      kind, scope, with_derived, wiped_count, wiped_ids_json,
                      key_destroyed, anchor_tx, leaf_forget_hex
               FROM forget_receipt
               WHERE user_id = ?""",
            (memory.user_id,),
        )
    ]
    return {
        "exported_at": now_iso(),
        "records": recs,
        "links": links,
        "forget_receipts": receipts,
    }


def _forgotten_ids(memory) -> set[str]:
    return erase.forgotten_ids(memory._спросить, memory.user_id)


def seal_sync_packet(memory, peer_device_id: str, *, use_ratchet_v2: bool = False) -> dict[str, Any]:
    """Шифрует и подписывает дельту памяти для доверенного устройства по гибриду X-Wing (+ опционально Ratchet v2)."""
    _require_pqc()
    if not str(peer_device_id or "").strip():
        raise PacketVerificationError("peer_device_id must not be empty")
    local_ident = ensure_local_identity(memory)
    peer_row = memory.store.one(
        "SELECT * FROM sync_peer WHERE user_id = ? AND peer_device_id = ?",
        (memory.user_id, peer_device_id),
    )
    if not peer_row or not peer_row["trusted"]:
        raise PeerNotTrustedError(t(
            f"устройство {peer_device_id} не подтверждено через SAS",
            f"peer device {peer_device_id} is not SAS-trusted",
        ))
    peer_bundle = json.loads(peer_row["pk_bundle_json"])
    pk_mlkem_bytes = _b64d(peer_bundle["pk_mlkem"])
    pk_x25519_bytes = _b64d(peer_bundle["pk_x25519"])

    peer_mlkem_pk = _load_mlkem_pub(pk_mlkem_bytes)
    peer_x25519_pk = x25519.X25519PublicKey.from_public_bytes(pk_x25519_bytes)

    ss_m, ct_mlkem = peer_mlkem_pk.encapsulate()
    eph_x = x25519.X25519PrivateKey.generate()
    ct_x25519 = eph_x.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ss_x = eph_x.exchange(peer_x25519_pk)
    ss_xwing = _xwing_combine(ss_m, ss_x, ct_x25519, pk_x25519_bytes)

    use_v2 = bool(use_ratchet_v2 and local_ident.sig_mldsa is not None)
    proto_ver = PROTOCOL_VERSION_V2 if use_v2 else PROTOCOL_VERSION
    use_scheme = SCHEME_V2_RATCHET if use_v2 else local_ident.active_scheme
    session_nonce = secrets.token_bytes(16)
    issued_at = now_iso()

    send_epoch = 0
    chain_seed = b"\x00" * 32
    if use_v2:
        with memory.store._lock:
            _ensure_pqc_v2_tables(memory)
            r_row = memory.store.one(
                "SELECT send_epoch, send_chain_hex FROM sync_ratchet_state WHERE user_id = ? AND peer_device_id = ?",
                (memory.user_id, peer_device_id),
            )
            if r_row:
                send_epoch = int(r_row["send_epoch"]) + 1
                chain_seed = _unwrap_ratchet_chain(memory, peer_device_id, "send", r_row["send_chain_hex"])
            else:
                chain_seed = hashlib.sha3_256(b"init-ratchet|" + local_ident.device_id.encode("ascii") + b"|" + peer_device_id.encode("ascii")).digest()
            next_chain, msg_key = _derive_ratchet_step(chain_seed, ss_xwing, "tx", send_epoch)
            init_recv = hashlib.sha3_256(b"init-ratchet|" + peer_device_id.encode("ascii") + b"|" + local_ident.device_id.encode("ascii")).digest()
            memory.store.conn.execute(
                """INSERT INTO sync_ratchet_state (user_id, peer_device_id, send_epoch, recv_epoch, send_chain_hex, recv_chain_hex, updated_at)
                   VALUES (?, ?, ?, -1, ?, ?, ?)
                   ON CONFLICT(user_id, peer_device_id) DO UPDATE SET
                       send_epoch = excluded.send_epoch,
                       send_chain_hex = excluded.send_chain_hex,
                       updated_at = excluded.updated_at""",
                (
                    memory.user_id,
                    peer_device_id,
                    send_epoch,
                    _wrap_ratchet_chain(memory, peer_device_id, "send", next_chain),
                    _wrap_ratchet_chain(memory, peer_device_id, "recv", init_recv),
                    issued_at,
                ),
            )
            memory.store.conn.commit()
    else:
        msg_key = b""

    t_obj: dict[str, Any] = {
        "v": proto_ver,
        "scheme": use_scheme,
        "sender": local_ident.device_id,
        "receiver": peer_bundle["device_id"],
        "nonce": _b64e(session_nonce),
    }
    if use_v2:
        t_obj["epoch"] = send_epoch
        t_obj["issued_at"] = issued_at
    transcript = json.dumps(t_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

    aes_key = msg_key if use_v2 else _derive_session_key(ss_xwing, transcript)
    gcm_nonce = secrets.token_bytes(12)
    plaintext = json.dumps(_collect_delta_payload(memory), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(aes_key).encrypt(gcm_nonce, plaintext, transcript)

    signed_blob = transcript + b"|" + ct_mlkem + b"|" + ct_x25519 + b"|" + gcm_nonce + b"|" + ciphertext
    sig_ed = local_ident.sig_ed25519.sign(signed_blob)
    sig_mldsa = local_ident.sig_mldsa.sign(signed_blob) if local_ident.sig_mldsa is not None else b""

    memory._log_audit("pqc_seal", peer_device_id, actor="owner", outcome="ok", detail=use_scheme)
    out = {
        "version": proto_ver,
        "scheme": use_scheme,
        "sender_id": local_ident.device_id,
        "receiver_id": peer_bundle["device_id"],
        "session_nonce": _b64e(session_nonce),
        "ct_mlkem": _b64e(ct_mlkem),
        "ct_x25519": _b64e(ct_x25519),
        "gcm_nonce": _b64e(gcm_nonce),
        "ciphertext": _b64e(ciphertext),
        "sig_ed25519": _b64e(sig_ed),
        "sig_mldsa65": _b64e(sig_mldsa),
    }
    if use_v2:
        out["epoch"] = send_epoch
        out["issued_at"] = issued_at
    return out


def open_sync_packet(memory, packet: dict[str, Any], *, max_age_s: int = MAX_PACKET_AGE_S, enforce_replay: bool | None = None) -> dict[str, Any]:
    """Проверяет обе подписи (Ed25519 + ML-DSA-65), replay-guard (строго для v2 или enforce_replay=True), TTL и расшифровывает пакет."""
    _require_pqc()
    if not isinstance(packet, dict):
        raise PacketVerificationError("packet must be a JSON object")
    if packet.get("epoch") is not None and int(packet.get("epoch") or 0) < 0:
        raise PacketVerificationError("negative ratchet epoch rejected")
    local_ident = ensure_local_identity(memory)
    pkt_ver = int(packet.get("version") or 0)
    pkt_scheme = str(packet.get("scheme") or "")
    if pkt_ver not in (PROTOCOL_VERSION, PROTOCOL_VERSION_V2) or pkt_scheme not in SUPPORTED_SCHEMES:
        raise PacketVerificationError("unsupported protocol version or PQC scheme")
    if packet.get("receiver_id") != local_ident.device_id:
        raise PacketDecryptionError("packet is addressed to a different device_id")

    sender_id = str(packet.get("sender_id") or "")
    peer_row = memory.store.one(
        "SELECT * FROM sync_peer WHERE user_id = ? AND peer_device_id = ?",
        (memory.user_id, sender_id),
    )
    if not peer_row or not peer_row["trusted"]:
        raise PeerNotTrustedError(f"sender {sender_id} is not SAS-trusted")

    peer_bundle = json.loads(peer_row["pk_bundle_json"])
    peer_has_mldsa = bool(peer_bundle.get("pk_mldsa"))
    if peer_has_mldsa and pkt_scheme not in (SCHEME, SCHEME_V2_RATCHET):
        raise PacketVerificationError("downgrade rejected: peer requires ML-DSA-65 signature")
    if (not peer_has_mldsa) and pkt_scheme != SCHEME_ED25519_ONLY:
        raise PacketVerificationError("scheme mismatch for peer without ML-DSA-65 key")

    # Проверка анти-replay (session_nonce) и TTL (для Ratchet v2 строго по умолчанию, для v1 — идемпотентность сохранена)
    sess_nonce_str = str(packet.get("session_nonce") or "").strip()
    if not sess_nonce_str:
        raise PacketVerificationError("missing session_nonce")
    strict_replay = (pkt_ver >= PROTOCOL_VERSION_V2) if enforce_replay is None else bool(enforce_replay)
    if strict_replay:
        with memory.store._lock:
            _ensure_pqc_v2_tables(memory)
            seen_r = memory.store.one(
                "SELECT 1 FROM sync_replay_guard WHERE user_id = ? AND sender_id = ? AND session_nonce = ?",
                (memory.user_id, sender_id, sess_nonce_str),
            )
            if seen_r:
                raise PacketVerificationError("replay attack rejected: session_nonce already consumed")

    if packet.get("issued_at") and max_age_s > 0:
        from datetime import datetime, timezone
        try:
            iss_dt = datetime.fromisoformat(str(packet["issued_at"]).replace("Z", "+00:00"))
            age = abs((datetime.now(timezone.utc) - iss_dt).total_seconds())
            if age > max_age_s:
                raise PacketVerificationError("packet TTL expired (issued_at skew too large)")
        except ValueError as exc:
            raise PacketVerificationError("invalid issued_at timestamp") from exc

    sender_ed_pk = ed25519.Ed25519PublicKey.from_public_bytes(_b64d(peer_bundle["pk_ed25519"]))
    sender_mldsa_pk = None
    if peer_has_mldsa:
        if not _has_mldsa():
            raise PqcUnavailableError("cannot verify ML-DSA-65 packet without cryptography>=48")
        sender_mldsa_pk = mldsa.MLDSA65PublicKey.from_public_bytes(_b64d(peer_bundle["pk_mldsa"]))

    ct_mlkem = _b64d(packet["ct_mlkem"])
    ct_x25519 = _b64d(packet["ct_x25519"])
    gcm_nonce = _b64d(packet["gcm_nonce"])
    ciphertext = _b64d(packet["ciphertext"])
    sig_ed = _b64d(packet["sig_ed25519"])
    sig_mldsa = _b64d(packet.get("sig_mldsa65") or "") if peer_has_mldsa else b""

    t_obj: dict[str, Any] = {
        "v": pkt_ver,
        "scheme": pkt_scheme,
        "sender": sender_id,
        "receiver": local_ident.device_id,
        "nonce": sess_nonce_str,
    }
    if pkt_ver == PROTOCOL_VERSION_V2:
        t_obj["epoch"] = int(packet.get("epoch") or 0)
        t_obj["issued_at"] = str(packet.get("issued_at") or "")
    transcript = json.dumps(t_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signed_blob = transcript + b"|" + ct_mlkem + b"|" + ct_x25519 + b"|" + gcm_nonce + b"|" + ciphertext

    try:
        sender_ed_pk.verify(sig_ed, signed_blob)
        if sender_mldsa_pk is not None:
            sender_mldsa_pk.verify(sig_mldsa, signed_blob)
    except InvalidSignature as exc:
        raise PacketVerificationError("hybrid packet signature verification failed") from exc

    try:
        ss_m = local_ident.kem_mlkem.decapsulate(ct_mlkem)
        eph_pk = x25519.X25519PublicKey.from_public_bytes(ct_x25519)
        ss_x = local_ident.kem_x25519.exchange(eph_pk)
        pk_x_self = local_ident.kem_x25519.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        ss_xwing = _xwing_combine(ss_m, ss_x, ct_x25519, pk_x_self)

        if pkt_ver == PROTOCOL_VERSION_V2:
            pkt_epoch = int(packet.get("epoch") or 0)
            with memory.store._lock:
                _ensure_pqc_v2_tables(memory)
                r_row = memory.store.one(
                    "SELECT recv_epoch, recv_chain_hex FROM sync_ratchet_state WHERE user_id = ? AND peer_device_id = ?",
                    (memory.user_id, sender_id),
                )
                if r_row:
                    expected_epoch = int(r_row["recv_epoch"]) + 1
                    if pkt_epoch != expected_epoch:
                        raise PacketVerificationError(
                            f"ratchet epoch out-of-order: expected {expected_epoch}, got {pkt_epoch}"
                        )
                    chain_seed = _unwrap_ratchet_chain(memory, sender_id, "recv", r_row["recv_chain_hex"])
                else:
                    if pkt_epoch != 0:
                        raise PacketVerificationError(f"ratchet initial epoch must be 0, got {pkt_epoch}")
                    chain_seed = hashlib.sha3_256(b"init-ratchet|" + sender_id.encode("ascii") + b"|" + local_ident.device_id.encode("ascii")).digest()
                next_chain, aes_key = _derive_ratchet_step(chain_seed, ss_xwing, "tx", pkt_epoch)
                plaintext = AESGCM(aes_key).decrypt(gcm_nonce, ciphertext, transcript)
                init_send = hashlib.sha3_256(b"init-ratchet|" + local_ident.device_id.encode("ascii") + b"|" + sender_id.encode("ascii")).digest()
                memory.store.conn.execute(
                    """INSERT INTO sync_ratchet_state (user_id, peer_device_id, send_epoch, recv_epoch, send_chain_hex, recv_chain_hex, updated_at)
                       VALUES (?, ?, -1, ?, ?, ?, ?)
                       ON CONFLICT(user_id, peer_device_id) DO UPDATE SET
                           recv_epoch = excluded.recv_epoch,
                           recv_chain_hex = excluded.recv_chain_hex,
                           updated_at = excluded.updated_at""",
                    (
                        memory.user_id,
                        sender_id,
                        pkt_epoch,
                        _wrap_ratchet_chain(memory, sender_id, "send", init_send),
                        _wrap_ratchet_chain(memory, sender_id, "recv", next_chain),
                        now_iso(),
                    ),
                )
                memory.store.conn.commit()
        else:
            aes_key = _derive_session_key(ss_xwing, transcript)
            plaintext = AESGCM(aes_key).decrypt(gcm_nonce, ciphertext, transcript)
    except (InvalidTag, ValueError) as exc:
        raise PacketDecryptionError("AES-256-GCM decryption failed with local X-Wing key") from exc

    with memory.store._lock:
        _ensure_pqc_v2_tables(memory)
        memory.store.conn.execute(
            "INSERT OR IGNORE INTO sync_replay_guard (user_id, sender_id, session_nonce, seen_at) VALUES (?, ?, ?, ?)",
            (memory.user_id, sender_id, sess_nonce_str, now_iso()),
        )
        memory.store.conn.commit()

    return json.loads(plaintext.decode("utf-8"))


def apply_sync_packet(memory, packet: dict[str, Any]) -> dict[str, int]:
    """Применяет расшифрованную дельту: сначала forget_receipt (запрет воскрешения), затем новые записи."""
    delta = open_sync_packet(memory, packet)
    sender_id = str(packet["sender_id"])

    # 1. Сначала применяем все квитанции забвения, чтобы забытое исчезло и не воскресилось
    wiped_from_receipts = 0
    for rc in delta.get("forget_receipts") or []:
        rid = str(rc["receipt_id"])
        wiped_list = [str(x) for x in json.loads(rc.get("wiped_ids_json") or "[]")]
        if rc.get("memory_id") and str(rc["memory_id"]) not in wiped_list:
            wiped_list.append(str(rc["memory_id"]))
        wiped_from_receipts += memory.erase_by_remote(wiped_list)
        memory.store.execute(
            """INSERT OR IGNORE INTO forget_receipt (
                   receipt_id, user_id, memory_id, forgotten_at, content_hash_sha256,
                   kind, scope, with_derived, wiped_count, wiped_ids_json,
                   key_destroyed, anchor_tx, leaf_forget_hex
               ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                rid,
                memory.user_id,
                str(rc["memory_id"]),
                str(rc["forgotten_at"]),
                erase.safe_receipt_hash(rc.get("content_hash_sha256")),
                rc.get("kind"),
                rc.get("scope"),
                int(rc.get("with_derived") or 0),
                int(rc.get("wiped_count") or len(wiped_list) or 1),
                json.dumps(wiped_list),
                int(rc.get("key_destroyed", 1)),
                rc.get("anchor_tx"),
                str(rc["leaf_forget_hex"]),
            ),
        )

    # Собираем единый реестр забвения: ни один ID из него не смеет воскреснуть
    forgotten = _forgotten_ids(memory)

    imported = 0
    closed = 0
    updated = 0
    пришли = {str(r["id"]) for r in delta.get("records") or []}
    skipped_forgotten = 0
    skipped_existing = 0

    for rec in delta.get("records") or []:
        rec_id = str(rec["id"])
        if rec_id in forgotten:
            skipped_forgotten += 1
            continue
        cur = memory.store.one("SELECT id, status FROM memory WHERE id = ? AND user_id = ?", (rec_id, memory.user_id))
        замена = str(rec.get("superseded_by") or "")
        закрыта = rec.get("status") == "superseded" and замена in пришли and замена not in forgotten
        content = safety.redact(str(rec.get("content") or ""))[0]
        kind = str(rec.get("kind") or "fact")
        # 0.9.6: импорт не должен давать чужому тексту подпись владельца и статус «активна» мимо проверки.
        sync_hold = None
        if config.STRICT:
            sync_hold = "pqc sync held for the owner (PADAM_STRICT=1)"
        elif kind == "procedure":
            sync_hold = "pqc sync: procedure requires owner approval"
        elif safety.looks_like_instruction(content):
            sync_hold = "pqc sync: looks like an instruction"
        elif rec.get("origin") not in (None, "user") and (риск := risk_topics.reason_to_hold(content)):
            sync_hold = f"pqc sync: waits for the owner: {риск}"
        if cur:
            # 25.12.2026: факт исправили на другом устройстве — здесь прежний закрывается, иначе действуют оба.
            if закрыта and cur["status"] == "active":
                memory.store.execute(
                    "UPDATE memory SET status = 'superseded', superseded_by = ?, valid_to = COALESCE(?, valid_to) WHERE id = ? AND user_id = ?",
                    (замена, rec.get("valid_to"), rec_id, memory.user_id))
                closed += 1
            elif not sync_hold and rec.get("status") == "active" and memory.merge_remote_edit(rec_id, content, rec):
                if kind in ("identity", "preference"):
                    memory._подписать(rec_id)
                updated += 1
            else:
                skipped_existing += 1
            continue
        if not content:
            continue
        created_ts = str(rec.get("created_at") or now_iso())
        scope_val = str(rec.get("scope") or "global")
        owner_sig = None
        if kind in ("identity", "preference") and not sync_hold:
            key, _ = integrity.owner_key(memory.store)
            owner_sig = integrity.sign(
                key,
                rec_id,
                kind,
                content,
                scope=scope_val,
                user_id=memory.user_id,
                created_at=created_ts,
                status="active",
            )
        chash = hashlib.sha256(content.encode("utf-8")).digest()      # свой расчёт: присланному отпечатку не верим
        вектор, модель = embeddings.embed_with_model(content)         # без вектора поиск по смыслу её не видел
        last_seen_ts = str(rec.get("last_seen_at") or created_ts)
        last_conf_ts = str(rec.get("last_confirmed_at") or created_ts)
        memory.store.execute(
            """INSERT INTO memory (
                   id, user_id, kind, content, scope, origin, agent_id, status,
                   importance, confidence, created_at, last_seen_at, last_confirmed_at,
                   valid_from, valid_to, supersedes, owner_sig, visibility, workspace_id, content_hash,
                   quarantine_reason, superseded_by, embedding, embedding_model, факт_ключ, edited_at
               ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                rec_id,
                memory.user_id,
                kind,
                content,
                str(rec.get("scope") or "global"),
                str(rec.get("origin") or "user"),
                rec.get("agent_id"),
                "quarantined" if sync_hold else str(rec.get("status") or "active"),
                float(0.5 if rec.get("importance") is None else rec["importance"]),
                float(1.0 if rec.get("confidence") is None else rec["confidence"]),
                created_ts,
                last_seen_ts,
                last_conf_ts,
                rec.get("valid_from"),
                rec.get("valid_to"),
                rec.get("supersedes"),
                owner_sig,
                str(rec.get("visibility") or "private"),
                rec.get("workspace_id"),
                chash,
                sync_hold,
                замена if закрыта else None,
                pack(вектор), модель if вектор is not None else None,
                classify.разобрать_факт(content)[0],
                rec.get("edited_at"),
            ),
        )
        imported += 1

    for lk in delta.get("links") or []:
        s_id, d_id = str(lk["src"]), str(lk["dst"])
        if s_id in forgotten or d_id in forgotten:
            continue
        memory.store.execute(
            """INSERT OR IGNORE INTO memory_link (src, dst, relation, created_at)
               VALUES (?,?,?,?)""",
            (s_id, d_id, str(lk.get("relation") or "derived"), str(lk.get("created_at") or now_iso())),
        )

    memory.store.execute(
        "UPDATE sync_peer SET last_sync_at = ? WHERE user_id = ? AND peer_device_id = ?",
        (now_iso(), memory.user_id, sender_id),
    )
    memory._log_audit(
        "pqc_sync_apply", sender_id, actor="owner", outcome="ok",
        detail=f"imported={imported} closed={closed} wiped={wiped_from_receipts} skipped_forgotten={skipped_forgotten}",
    )
    return {
        "imported": imported,
        "closed": closed,
        "wiped_from_receipts": wiped_from_receipts,
        "skipped_forgotten": skipped_forgotten,
        "skipped_existing": skipped_existing,
    }


def inspect_sync_packet_safety(packet: dict[str, Any], *, max_bytes: int = 8 * 1024 * 1024) -> dict[str, Any]:
    """Быстрая pre-flight проверка структуры, схемы и лимитов PQC-пакета БЕЗ расшифровки и записи в БД."""
    if not isinstance(packet, dict):
        return {"ok": False, "reason": "not_a_dict"}
    raw_bytes = len(json.dumps(packet, ensure_ascii=False, default=str).encode("utf-8"))
    if raw_bytes > max(1024, int(max_bytes)):
        return {"ok": False, "reason": "packet_exceeds_size_limit", "bytes": raw_bytes}
    try:
        ver = int(packet.get("version") or 0)
    except (TypeError, ValueError):
        return {"ok": False, "reason": "invalid_version"}
    scheme = str(packet.get("scheme") or "")
    has_nonce = bool(str(packet.get("session_nonce") or "").strip())
    has_sigs = bool(str(packet.get("sig_ed25519") or "").strip())
    epoch_val = packet.get("epoch")
    epoch_ok = epoch_val is None or (isinstance(epoch_val, int) and epoch_val >= 0)
    ok = (ver in (PROTOCOL_VERSION, PROTOCOL_VERSION_V2)) and (scheme in SUPPORTED_SCHEMES) and has_nonce and has_sigs and epoch_ok
    return {
        "ok": ok,
        "version": ver,
        "scheme": scheme,
        "bytes": raw_bytes,
        "has_mldsa65_signature": bool(str(packet.get("sig_mldsa65") or "").strip()),
        "ratchet_epoch": epoch_val,
    }
