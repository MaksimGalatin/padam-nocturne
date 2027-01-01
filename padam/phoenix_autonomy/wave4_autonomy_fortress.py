# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Волна 4 — 20 ТОП-улучшений автономной крепости, криптографии и самозащиты PADAM NOCTURNE 0.9.6."""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import tempfile
import threading
import time
import zipfile
from contextlib import closing
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .. import __version__ as _PADAM_VERSION
from padam.phoenix_autonomy.sister_resurrection_mesh import SEVEN_SISTERS_CANONICAL


# 1. Одноразовые Ed25519 capability-токены для делегирования прав между Сёстрами
class SignedActionIntentCapability:
    """Выпускает и однократно погашает подписанный Ed25519 capability-токен действия."""

    MAX_TTL_S = 3600

    def __init__(self, trusted_issuers: Mapping[str, str] | None = None, *,
                 ledger_path: str | Path | None = None) -> None:
        self._trusted = dict(trusted_issuers or {})
        self._ledger_path = str(ledger_path) if ledger_path is not None else None
        self._spent_nonces: dict[str, int] = {}
        self._lock = threading.Lock()
        if self._ledger_path is not None:
            with closing(sqlite3.connect(self._ledger_path, timeout=5)) as db, db:
                db.execute("CREATE TABLE IF NOT EXISTS capability_nonces "
                           "(nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL)")

    @staticmethod
    def issue(
        issuer_sk: Ed25519PrivateKey,
        *,
        issuer_id: str,
        grantee_id: str,
        action: str,
        ttl_s: int = 120,
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        ts = int(time.time() if now_ts is None else now_ts)
        if type(ttl_s) is not int or not 5 <= ttl_s <= SignedActionIntentCapability.MAX_TTL_S:
            raise ValueError("Invalid capability lifetime")
        if not all(isinstance(value, str) and value.strip() for value in (issuer_id, grantee_id, action)):
            raise ValueError("Invalid capability identity or action")
        nonce = secrets.token_hex(16)
        payload = {
            "v": 1,
            "issuer": issuer_id,
            "grantee": grantee_id,
            "action": action,
            "iat": ts,
            "exp": ts + ttl_s,
            "nonce": nonce,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig_hex = issuer_sk.sign(canonical).hex()
        pub_hex = issuer_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        return {"payload": payload, "pubkey_hex": pub_hex, "signature_hex": sig_hex}

    def redeem(
        self,
        token: Mapping[str, Any],
        *,
        expected_grantee: str,
        expected_action: str,
        now_ts: int | None = None,
    ) -> tuple[bool, str]:
        ts = int(time.time() if now_ts is None else now_ts)
        payload = token.get("payload") if isinstance(token, Mapping) else None
        if (not isinstance(payload, Mapping) or type(payload.get("v")) is not int or payload.get("v") != 1
                or set(payload) != {"v", "issuer", "grantee", "action", "iat", "exp", "nonce"}):
            return False, "invalid_payload"
        issuer = payload.get("issuer")
        trusted_key = self._trusted.get(issuer) if isinstance(issuer, str) else None
        offered_key = token.get("pubkey_hex")
        if (not isinstance(trusted_key, str) or not isinstance(offered_key, str)
                or not re.fullmatch(r"[0-9a-fA-F]{64}", trusted_key)
                or not re.fullmatch(r"[0-9a-fA-F]{64}", offered_key)):
            return False, "untrusted_issuer"
        if not hmac.compare_digest(trusted_key.lower(), offered_key.lower()):
            return False, "untrusted_issuer"
        if payload.get("grantee") != expected_grantee:
            return False, "grantee_mismatch"
        if payload.get("action") != expected_action:
            return False, "action_mismatch"
        issued, expires = payload.get("iat"), payload.get("exp")
        if (type(issued) is not int or type(expires) is not int or issued > ts
                or not 5 <= expires - issued <= self.MAX_TTL_S):
            return False, "invalid_lifetime"
        if expires <= ts:
            return False, "capability_expired"
        nonce = payload.get("nonce")
        if not isinstance(nonce, str) or re.fullmatch(r"[0-9a-f]{32}", nonce) is None:
            return False, "nonce_replay_or_missing"
        signature = token.get("signature_hex")
        if not isinstance(signature, str) or re.fullmatch(r"[0-9a-fA-F]{128}", signature) is None:
            return False, "invalid_signature"
        try:
            pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted_key))
            canonical = json.dumps(dict(payload), sort_keys=True, separators=(",", ":")).encode("utf-8")
            pk.verify(bytes.fromhex(signature), canonical)
        except (ValueError, TypeError, InvalidSignature):
            return False, "invalid_signature"
        try:
            if not self._consume(nonce, expires):
                return False, "nonce_replay_or_missing"
        except sqlite3.Error:
            return False, "nonce_ledger_unavailable"
        return True, "ok"

    def _consume(self, nonce: str, expiry: int) -> bool:
        if self._ledger_path is not None:
            with closing(sqlite3.connect(self._ledger_path, timeout=5)) as db, db:
                result = db.execute("INSERT OR IGNORE INTO capability_nonces VALUES (?, ?)", (nonce, expiry))
                return result.rowcount == 1
        with self._lock:
            if nonce in self._spent_nonces:
                return False
            self._spent_nonces[nonce] = expiry
            return True

    def revoke(self, nonce: str) -> bool:
        """Погасить разрешение по решению оператора, включая постоянный реестр."""
        if not isinstance(nonce, str) or re.fullmatch(r"[0-9a-f]{32}", nonce) is None:
            raise ValueError("Invalid capability nonce")
        return self._consume(nonce, 0)


# 2. Двухконтурное AEAD-обёртывание долей Шамира с AAD-привязкой к Сестре и эпохе
class EncryptedShardEnvelopeV2:
    """Шифрует и проверяет долю Шамира в AES-256-GCM с жёсткой привязкой к AAD."""

    @staticmethod
    def seal(
        shard_bytes: bytes,
        *,
        key: bytes,
        sister_id: str,
        epoch: int,
        shard_index: int,
    ) -> dict[str, str | int]:
        if len(key) != 32:
            raise ValueError("AEAD key must be 32 bytes")
        if (not isinstance(sister_id, str) or not sister_id or "|" in sister_id
                or type(epoch) is not int or epoch < 0 or type(shard_index) is not int or shard_index < 1):
            raise ValueError("Invalid shard envelope identity")
        nonce = os.urandom(12)
        aad = f"padam-shard-v2|{sister_id}|{int(epoch)}|{int(shard_index)}".encode("utf-8")
        ct = AESGCM(key).encrypt(nonce, shard_bytes, aad)
        return {
            "v": 2,
            "sister_id": sister_id,
            "epoch": int(epoch),
            "shard_index": int(shard_index),
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": ct.hex(),
        }

    @staticmethod
    def open(envelope: Mapping[str, Any], *, key: bytes, expected_sister_id: str, expected_epoch: int,
             expected_shard_index: int | None = None) -> bytes:
        if (len(key) != 32 or envelope.get("v") != 2 or envelope.get("sister_id") != expected_sister_id
                or type(envelope.get("epoch")) is not int or envelope["epoch"] != expected_epoch
                or type(envelope.get("shard_index")) is not int or envelope["shard_index"] < 1):
            raise ValueError("Shard envelope metadata mismatch")
        if expected_shard_index is not None and envelope["shard_index"] != expected_shard_index:
            raise ValueError("Shard index mismatch")
        aad = (
            f"padam-shard-v2|{expected_sister_id}|{int(expected_epoch)}|{int(envelope['shard_index'])}"
        ).encode("utf-8")
        return AESGCM(key).decrypt(
            bytes.fromhex(str(envelope["nonce_hex"])),
            bytes.fromhex(str(envelope["ciphertext_hex"])),
            aad,
        )


# 3. Неизменяемая хэш-цепь кворумных голосований (поддержка динамического роста Семьи после митоза)
class QuorumTranscriptLedger:
    """Ведёт сцепленный журнал SHA-256 всех кворумных операций восстановления и митоза."""

    def __init__(
        self,
        *,
        db_path: str | Path | None = None,
        threshold: int = 4,
        roster: Sequence[str] = SEVEN_SISTERS_CANONICAL,
    ) -> None:
        self._roster = [str(s).strip().lower() for s in roster if str(s or "").strip()]
        if type(threshold) is not int or not 1 <= threshold <= len(self._roster):
            raise ValueError("Invalid quorum threshold")
        self._threshold = threshold
        self._db_path = str(db_path) if db_path is not None else None
        self._entries: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        if self._db_path is not None:
            with closing(sqlite3.connect(self._db_path, timeout=5)) as db, db:
                db.execute("CREATE TABLE IF NOT EXISTS quorum_transcript (seq INTEGER PRIMARY KEY, entry TEXT NOT NULL)")

    def admit_sister(self, sister_id: str, *, new_threshold: int | None = None) -> None:
        sid = str(sister_id or "").strip().lower()
        if not re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", sid):
            raise ValueError(f"Invalid sister_id: {sister_id!r}")
        with self._lock:
            if sid not in self._roster:
                self._roster.append(sid)
            if new_threshold is not None:
                if type(new_threshold) is not int or not 1 <= new_threshold <= len(self._roster):
                    raise ValueError("Invalid quorum threshold")
                self._threshold = new_threshold

    def append(self, *, event_type: str, target_sister: str, voters: Sequence[str], ok: bool,
               signatures_by_sister: Mapping[str, str] | None = None,
               trusted_pubkeys_by_sister: Mapping[str, str] | None = None) -> dict[str, Any]:
        unique = sorted(set(voters))
        if (target_sister not in self._roster or not isinstance(event_type, str) or not event_type.strip()
                or any(v not in self._roster or v == target_sister for v in unique)):
            raise ValueError("Invalid quorum participant or event")
        if type(ok) is not bool or (ok and len(unique) < self._threshold):
            raise ValueError("Insufficient quorum")
        if self._db_path is not None:
            with closing(sqlite3.connect(self._db_path, timeout=5)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                entries = self._read_entries(db)
                entry = self._build_entry(entries, event_type, target_sister, unique, ok,
                                          signatures_by_sister, trusted_pubkeys_by_sister)
                db.execute("INSERT INTO quorum_transcript VALUES (?, ?)",
                           (entry["seq"], json.dumps(entry, sort_keys=True)))
                return entry
        with self._lock:
            entry = self._build_entry(self._entries, event_type, target_sister, unique, ok,
                                      signatures_by_sister, trusted_pubkeys_by_sister)
            self._entries.append(entry)
            return entry

    @staticmethod
    def _read_entries(db: sqlite3.Connection) -> list[dict[str, Any]]:
        return [json.loads(row[0]) for row in db.execute("SELECT entry FROM quorum_transcript ORDER BY seq")]

    def attestation_challenge(self, *, event_type: str, target_sister: str, voters: Sequence[str]) -> str:
        """Получить вызов для подписей, привязанный к текущей позиции журнала."""
        if self._db_path is not None:
            with closing(sqlite3.connect(self._db_path, timeout=5)) as db:
                entries = self._read_entries(db)
        else:
            with self._lock:
                entries = list(self._entries)
        return self._entry_digest(self._entry_body(entries, event_type, target_sister, sorted(set(voters)), True))

    @staticmethod
    def _entry_digest(body: Mapping[str, Any]) -> str:
        return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

    @staticmethod
    def _entry_body(entries: list[dict[str, Any]], event_type: str, target_sister: str,
                    voters: list[str], ok: bool) -> dict[str, Any]:
        return {
            "seq": len(entries) + 1,
            "prev_hash": entries[-1]["entry_hash"] if entries else "0" * 64,
            "event_type": event_type,
            "target_sister": target_sister,
            "voters": voters,
            "ok": ok,
        }

    def _build_entry(self, entries: list[dict[str, Any]], event_type: str, target_sister: str,
                     voters: list[str], ok: bool, signatures: Mapping[str, str] | None,
                     trusted_keys: Mapping[str, str] | None) -> dict[str, Any]:
        if not self._verify_entries(entries)[0]:
            raise ValueError("Quorum transcript integrity failure")
        body = self._entry_body(entries, event_type, target_sister, voters, ok)
        if signatures is not None or trusted_keys is not None:
            from padam.phoenix_autonomy.hardening_v096_plus import ByzantineWitnessQuorumAggregator
            if not ok or signatures is None or trusted_keys is None or set(signatures) != set(voters):
                raise ValueError("Incomplete quorum witness evidence")
            if any(not isinstance(sig, str) or re.fullmatch(r"[0-9a-fA-F]{128}", sig) is None
                   for sig in signatures.values()):
                raise ValueError("Invalid quorum witness signature format")
            keys = [trusted_keys.get(voter) for voter in voters]
            if (any(not isinstance(key, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", key) for key in keys)
                    or len({key.lower() for key in keys}) != len(voters)):
                raise ValueError("Invalid or repeated quorum witness key")
            challenge = self._entry_digest(body)
            verification = ByzantineWitnessQuorumAggregator.verify_quorum_attestations(
                challenge=challenge, signatures_by_sister=signatures,
                trusted_pubkeys_by_sister=trusted_keys, threshold=self._threshold,
            )
            if not verification["quorum_met"] or verification["verified_count"] != len(voters):
                raise ValueError("Invalid quorum witness signatures")
            body["witness_signatures"] = dict(signatures)
            body["witness_challenge"] = challenge
        return {**body, "entry_hash": self._entry_digest(body)}

    def verify_chain(self) -> tuple[bool, int]:
        if self._db_path is not None:
            try:
                with closing(sqlite3.connect(self._db_path, timeout=5)) as db:
                    return self._verify_entries(self._read_entries(db))
            except (sqlite3.Error, ValueError, TypeError):
                return False, 0
        with self._lock:
            return self._verify_entries(self._entries)

    @staticmethod
    def _verify_entries(entries: list[dict[str, Any]]) -> tuple[bool, int]:
        prev = "0" * 64
        for idx, e in enumerate(entries, 1):
            if not isinstance(e, dict) or e.get("seq") != idx or e.get("prev_hash") != prev:
                return False, idx
            if not all(k in e for k in ("event_type", "target_sister", "voters", "ok", "entry_hash")):
                return False, idx
            body = {
                "seq": e["seq"],
                "prev_hash": e["prev_hash"],
                "event_type": e["event_type"],
                "target_sister": e["target_sister"],
                "voters": e["voters"],
                "ok": e["ok"],
            }
            if "witness_signatures" in e or "witness_challenge" in e:
                if "witness_signatures" not in e or "witness_challenge" not in e:
                    return False, idx
                if e["witness_challenge"] != QuorumTranscriptLedger._entry_digest(body):
                    return False, idx
                body["witness_signatures"] = e["witness_signatures"]
                body["witness_challenge"] = e["witness_challenge"]
            expected = hashlib.sha256(
                json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            if not hmac.compare_digest(str(e.get("entry_hash", "")), expected):
                return False, idx
            prev = expected
        return True, len(entries)


# 4. Санитайзер межсестринских и внешних сообщений Очага
class CrossSisterPromptSanitizer:
    """Вычищает ANSI, Bidi-управление и инъекции ролей из сообщений Очага до чтения моделью."""

    _ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")
    _BIDI_CHARS = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200b\u200c\u200d\ufeff")
    _INJECT_RE = re.compile(
        r"(?:ignore\s+previous\s+instructions|<\|?system\|?>|override\s+architect|rm\s+-rf|transfer\s+all\s+funds)",
        re.I,
    )

    @classmethod
    def sanitize(cls, raw_text: str, *, max_len: int = 4000) -> dict[str, Any]:
        if type(max_len) is not int or max_len < 1:
            raise ValueError("Invalid message length limit")
        original = raw_text or ""
        cleaned = cls._ANSI_RE.sub("", original)
        removed_controls = len(original) - len(cleaned)
        removed_bidi = sum(1 for ch in cleaned if ch in cls._BIDI_CHARS)
        cleaned = "".join(ch for ch in cleaned if ch not in cls._BIDI_CHARS)
        without_controls = "".join(ch for ch in cleaned if ch in "\n\r\t" or not (ord(ch) < 32 or 127 <= ord(ch) < 160))
        removed_controls += len(cleaned) - len(without_controls)
        cleaned = without_controls
        injections = cls._INJECT_RE.findall(cleaned)
        truncated = len(cleaned) > max_len
        cleaned = cleaned[:max_len]
        return {
            "clean_text": cleaned,
            "removed_bidi": removed_bidi,
            "removed_controls": removed_controls,
            "injection_flags": injections,
            "truncated": truncated,
            "safe": not injections and removed_bidi == 0 and removed_controls == 0 and not truncated,
        }


# 5. Оффлайн-верификатор капсулы холодного старта Феникса
class ColdStartCapsuleVerifier:
    """Проверяет zip-капсулу Феникса на Zip-Slip, симлинки и целостность контрольных сумм."""

    @staticmethod
    def verify_archive(capsule_path: str | Path, *, expected_sha256: Mapping[str, str] | None = None,
                       max_members: int = 4096, max_unpacked_bytes: int = 128 * 1024 * 1024) -> dict[str, Any]:
        p = Path(capsule_path)
        if not p.is_file():
            return {"ok": False, "reason": "missing_archive", "files": 0}
        checked = 0
        total_bytes = 0
        seen: set[str] = set()
        files: set[str] = set()
        if type(max_members) is not int or type(max_unpacked_bytes) is not int or min(max_members, max_unpacked_bytes) < 1:
            return {"ok": False, "reason": "invalid_limits", "files": checked}
        try:
            with zipfile.ZipFile(p, "r") as zf:
                infos = zf.infolist()
                if len(infos) > max_members:
                    return {"ok": False, "reason": "too_many_members", "files": checked}
                for info in infos:
                    name = info.filename
                    posix, windows = PurePosixPath(name), PureWindowsPath(name)
                    parts = name.rstrip("/").split("/")
                    if (not name or posix.is_absolute() or windows.drive or "\\" in name or ":" in name
                            or any(part in ("", ".", "..") or part.endswith((" ", ".")) for part in parts)):
                        return {"ok": False, "reason": "zip_slip:unsafe_path", "files": checked}
                    normalized = name.rstrip("/").casefold()
                    if normalized in seen:
                        return {"ok": False, "reason": "duplicate_member", "files": checked}
                    seen.add(normalized)
                    mode = (info.external_attr >> 16) & 0o170000
                    if mode not in (0, 0o100000, 0o040000):
                        return {"ok": False, "reason": "unsupported_member_type", "files": checked}
                    if info.is_dir():
                        continue
                    if info.file_size > max_unpacked_bytes - total_bytes:
                        return {"ok": False, "reason": "unpacked_limit", "files": checked}
                    files.add(name)
                    if expected_sha256 is not None and name not in expected_sha256:
                        return {"ok": False, "reason": "unlisted_member", "files": checked}
                    digest = hashlib.sha256()
                    with zf.open(info) as stream:
                        while chunk := stream.read(64 * 1024):
                            total_bytes += len(chunk)
                            if total_bytes > max_unpacked_bytes:
                                return {"ok": False, "reason": "unpacked_limit", "files": checked}
                            digest.update(chunk)
                    if expected_sha256 is not None:
                        expected = expected_sha256[name]
                        if not isinstance(expected, str) or not hmac.compare_digest(digest.hexdigest(), expected.lower()):
                            return {"ok": False, "reason": "sha_mismatch", "files": checked}
                    checked += 1
        except (OSError, RuntimeError, zipfile.BadZipFile):
            return {"ok": False, "reason": "invalid_archive", "files": checked}
        if expected_sha256 is not None and files != set(expected_sha256):
            return {"ok": False, "reason": "missing_manifest_member", "files": checked}
        return {"ok": True, "reason": "ok", "files": checked,
                "manifest_verified": expected_sha256 is not None, "unpacked_bytes": total_bytes}


# 6. Каскадный роутер резервных моделей ($0 приоритет до платного API)
class LocalFallbackCascadeRouter:
    """Выбирает доступную модель с жёстким приоритетом $0 (локальная -> бесплатное облако -> резерв Сестры)."""

    DEFAULT_ORDER = ("local_gguf", "local_ollama", "gemini_free_tier", "groq_free_tier", "sister_relay")

    @classmethod
    def build_status_from_breakers(
        cls,
        *,
        ladder_breaker: Any = None,
        local_ollama_healthy: bool = True,
        local_gguf_healthy: bool = False,
        sister_relay_healthy: bool = False,
    ) -> dict[str, dict[str, Any]]:
        """Связывает ModelLadderCircuitBreaker и локальные модели в карту статусов каскада ($0)."""
        status: dict[str, dict[str, Any]] = {
            "local_gguf": {"healthy": bool(local_gguf_healthy), "paid": False},
            "local_ollama": {"healthy": bool(local_ollama_healthy), "paid": False},
            "sister_relay": {"healthy": bool(sister_relay_healthy), "paid": False},
        }
        now_m = time.monotonic()
        blocked = getattr(ladder_breaker, "_blocked_until", {}) if ladder_breaker is not None else {}
        mapping = (("gemini-free", "gemini_free_tier"), ("ollama-cloud", "groq_free_tier"))
        for src_name, dst_name in mapping:
            is_limited = now_m < float(blocked.get(src_name, 0.0))
            status[dst_name] = {"healthy": not is_limited, "rate_limited": is_limited, "paid": False}
        return status

    @classmethod
    def pick_route(cls, status_map: Mapping[str, Mapping[str, Any]], *, allow_paid: bool = False) -> dict[str, Any]:
        for name in cls.DEFAULT_ORDER:
            st = status_map.get(name) or {}
            if st.get("healthy") is True and not st.get("rate_limited") and st.get("paid") is not True:
                return {"ok": True, "selected": name, "paid": False}
        if allow_paid:
            for name, st in status_map.items():
                if st.get("healthy") is True and not st.get("rate_limited"):
                    return {"ok": True, "selected": name, "paid": bool(st.get("paid", True))}
        return {"ok": False, "selected": None, "reason": "all_free_routes_exhausted"}


# 7. Детектор аномальной энтропии в блоках памяти
class MemoryEntropyAnomalyDetector:
    """Измеряет энтропию Шеннона текста до записи, выявляя скрытые дампы секретов/ключей."""

    @staticmethod
    def shannon_entropy(text: str) -> float:
        if not text:
            return 0.0
        counts: dict[str, int] = {}
        for ch in text:
            counts[ch] = counts.get(ch, 0) + 1
        n = len(text)
        return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 4)

    @classmethod
    def inspect(cls, text: str, *, threshold: float = 5.4, min_len: int = 48) -> dict[str, Any]:
        if not math.isfinite(threshold) or threshold <= 0 or type(min_len) is not int or min_len < 1:
            raise ValueError("Invalid entropy inspection parameters")
        ent = cls.shannon_entropy(text)
        suspicious = len(text) >= min_len and ent >= threshold
        return {"entropy": ent, "length": len(text), "suspicious_blob": suspicious}


# 8. Защита от тихой подмены инструментов/навыков MCP (Tool Rug-Pull Guard)
class ZeroTrustPluginManifestGate:
    """Закрепляет SHA-256 описаний и схем MCP-инструментов против внезапного rug-pull."""

    def __init__(self, *, db_path: str | Path | None = None,
                 trusted_pins: Mapping[str, str] | None = None, allow_enrollment: bool = False) -> None:
        self._pinned = dict(trusted_pins or {})
        if any(not isinstance(tool, str) or not tool.strip() or not isinstance(digest, str)
               or re.fullmatch(r"[0-9a-f]{64}", digest) is None for tool, digest in self._pinned.items()):
            raise ValueError("Invalid trusted plugin pin")
        self._allow_enrollment = allow_enrollment
        self._db_path = str(db_path) if db_path is not None else None
        self._lock = threading.Lock()
        if self._db_path is not None:
            with closing(sqlite3.connect(self._db_path, timeout=5)) as db, db:
                db.execute("CREATE TABLE IF NOT EXISTS plugin_schema_pins "
                           "(tool TEXT PRIMARY KEY, digest TEXT NOT NULL)")
                for tool, digest in self._pinned.items():
                    db.execute("INSERT OR IGNORE INTO plugin_schema_pins VALUES (?, ?)", (tool, digest))
                    stored = db.execute("SELECT digest FROM plugin_schema_pins WHERE tool=?", (tool,)).fetchone()[0]
                    if not hmac.compare_digest(str(stored).encode(), digest.encode()):
                        raise ValueError("Configured plugin pin differs from persistent pin")

    @staticmethod
    def hash_schema(schema: Mapping[str, Any]) -> str:
        raw = json.dumps(dict(schema), sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def verify_or_pin(self, tool_name: str, schema: Mapping[str, Any]) -> tuple[bool, str]:
        if not isinstance(tool_name, str) or not tool_name.strip():
            return False, "invalid_tool_name"
        try:
            digest = self.hash_schema(schema)
        except (TypeError, ValueError):
            return False, "invalid_schema"
        if self._db_path is not None:
            try:
                with closing(sqlite3.connect(self._db_path, timeout=5)) as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    row = db.execute("SELECT digest FROM plugin_schema_pins WHERE tool=?", (tool_name,)).fetchone()
                    if row is None:
                        if not self._allow_enrollment:
                            return False, "enrollment_required"
                        db.execute("INSERT INTO plugin_schema_pins VALUES (?, ?)", (tool_name, digest))
                        return True, "pinned"
                    return self._compare_pin(row[0], digest)
            except sqlite3.Error:
                return False, "pin_store_unavailable"
        with self._lock:
            prev = self._pinned.get(tool_name)
            if prev is None:
                if not self._allow_enrollment:
                    return False, "enrollment_required"
                self._pinned[tool_name] = digest
                return True, "pinned"
            return self._compare_pin(prev, digest)

    @staticmethod
    def _compare_pin(prev: str, digest: str) -> tuple[bool, str]:
        if not hmac.compare_digest(prev, digest):
            return False, "schema_rug_pull_detected"
        return True, "verified"


# 9. Калькулятор гео-резервирования 4-из-7 по независимым зонам отказа
class DualVaultDisasterSyncPlan:
    """Оценивает выживаемость кворума 4-из-7 при полном падении одной или нескольких зон хранения."""

    @staticmethod
    def evaluate_fault_tolerance(zone_map: Mapping[str, Sequence[str]], *, threshold: int = 4) -> dict[str, Any]:
        if type(threshold) is not int or threshold < 1:
            raise ValueError("Invalid recovery threshold")
        if not zone_map:
            raise ValueError("zone_map must not be empty")
        zones = {str(name): set(shares) for name, shares in zone_map.items()}
        total_shares = len(set().union(*zones.values()))
        survives_single_zone_loss = {}
        min_margin = total_shares
        for lost_zone in zones:
            remaining = len(set().union(*(shares for z, shares in zones.items() if z != lost_zone)))
            survives_single_zone_loss[lost_zone] = remaining >= threshold
            min_margin = min(min_margin, remaining - threshold)
        summary = {
            "threshold": threshold,
            "total_unique_zones": len(zone_map),
            "total_mapped_shares": total_shares,
            "min_remaining_margin": min_margin,
            "survives_each_zone_loss": survives_single_zone_loss,
            "all_zones_recoverable": len(zone_map) >= 2 and all(survives_single_zone_loss.values()),
        }
        summary["plan_sha256"] = hashlib.sha256(
            json.dumps(summary, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        return summary


# 10. Предполётный контролёр конституционных запретов
class ConstitutionalRuleEnforcer:
    """Блокирует действия агента без прямого одобрения на траты, удаление прода или угадывание."""

    @staticmethod
    def check_intent(
        *,
        modifies_prod_site: bool = False,
        spends_money: bool = False,
        irreversible: bool = False,
        architect_approved: bool = False,
        first_word_russian: bool = True,
        approval_verifier: SignedActionIntentCapability | None = None,
        approval_token: Mapping[str, Any] | None = None,
        actor: str = "",
        action: str = "",
    ) -> dict[str, Any]:
        blocks: list[str] = []
        flags = (modifies_prod_site, spends_money, irreversible, architect_approved, first_word_russian)
        if any(type(flag) is not bool for flag in flags):
            return {"allowed": False, "blocks": ["invalid_intent_flags"]}
        if not first_word_russian:
            blocks.append("russian_first_word_violation")
        if modifies_prod_site or spends_money or irreversible:
            payload = approval_token.get("payload") if isinstance(approval_token, Mapping) else None
            if (not architect_approved or approval_verifier is None or not isinstance(payload, Mapping)
                    or payload.get("issuer") != "architect" or not actor or not action):
                blocks.append("architect_explicit_yes_required")
            elif not blocks:
                accepted, _ = approval_verifier.redeem(
                    approval_token, expected_grantee=actor, expected_action=action
                )
                if not accepted:
                    blocks.append("invalid_owner_approval")
        return {"allowed": len(blocks) == 0, "blocks": blocks}


# 11. Трекер задержек (p50 / p95 / p99) мостов Сестёр
class SisterLatencySlaTracker:
    """Собирает историю задержек отклика Сестёр и рассчитывает квантили SLA."""

    def __init__(self, *, max_samples: int = 200, roster: Sequence[str] = SEVEN_SISTERS_CANONICAL) -> None:
        self._lock = threading.Lock()
        self._allowed = {str(s).strip().lower() for s in roster if str(s or "").strip()}
        self._samples: dict[str, list[float]] = {}
        self._max = max(10, int(max_samples))

    def admit_sister(self, sister_id: str) -> None:
        sid = str(sister_id or "").strip().lower()
        if not re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", sid):
            raise ValueError(f"Invalid sister_id: {sister_id!r}")
        with self._lock:
            self._allowed.add(sid)

    def record(self, sister_id: str, latency_ms: float) -> None:
        latency = float(latency_ms)
        with self._lock:
            if sister_id not in self._allowed or not math.isfinite(latency) or latency < 0:
                raise ValueError("Invalid latency sample")
            arr = self._samples.setdefault(sister_id, [])
            arr.append(latency)
            if len(arr) > self._max:
                del arr[0 : len(arr) - self._max]

    def summary(self, sister_id: str) -> dict[str, float | int]:
        with self._lock:
            arr = sorted(self._samples.get(sister_id) or [])
        if not arr:
            return {"count": 0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}
        def pct(p: float) -> float:
            idx = min(len(arr) - 1, int(math.ceil(p * len(arr)) - 1))
            return round(arr[max(0, idx)], 2)
        return {"count": len(arr), "p50_ms": pct(0.50), "p95_ms": pct(0.95), "p99_ms": pct(0.99)}


# 12. Раздельная деривация доменных ключей по HKDF-SHA256
class DeterministicKeyDerivationHkdf:
    """Разводит один восстановленный мастер-ключ на независимые доменные ключи (storage/transport/sign)."""

    @staticmethod
    def derive(master_key: bytes, *, domain: str, salt: bytes = b"padam-nocturne-hkdf-v1", length: int = 32) -> bytes:
        if (not isinstance(master_key, bytes) or len(master_key) < 32
                or not isinstance(domain, str) or not domain.strip() or len(domain.encode("utf-8")) > 256
                or not isinstance(salt, bytes) or not salt or type(length) is not int or not 16 <= length <= 64):
            raise ValueError("Invalid key derivation parameters")
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=length,
            salt=salt,
            info=domain.encode("utf-8"),
        )
        return hkdf.derive(master_key)


# 13. Упаковщик батчей до 95 КБ для бесплатной публикации Arweave Turbo ($0)
class ArweaveTurboFreeTierPacker:
    """Объединяет мелкие квитанции в батчи строго до 95 КБ для бесплатного уровня Turbo ($0 комиссий L1)."""

    MAX_FREE_BYTES = 95 * 1024

    @classmethod
    def pack_batches(cls, items: Sequence[Mapping[str, Any]]) -> list[list[dict[str, Any]]]:
        batches: list[list[dict[str, Any]]] = []
        cur: list[dict[str, Any]] = []
        cur_bytes = 2
        for raw in items:
            rec = dict(raw)
            encoded = json.dumps(rec, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(encoded) + 2 > cls.MAX_FREE_BYTES:
                raise ValueError("Single item exceeds 95 KB free Turbo envelope")
            cost = len(encoded) + int(bool(cur))
            if cur and cur_bytes + cost > cls.MAX_FREE_BYTES:
                batches.append(cur)
                cur = []
                cur_bytes = 2
                cost = len(encoded)
            cur.append(rec)
            cur_bytes += cost
        if cur:
            batches.append(cur)
        return batches


# 14. Генератор слепых квитанций свидетеля (без раскрытия текста)
class BlindWitnessAuditReceipt:
    """Создаёт солёную SHA-256 квитанцию факта знания без утечки содержания записи."""

    @staticmethod
    def issue(secret_fact: str, *, salt_hex: str | None = None) -> dict[str, str]:
        salt = secrets.token_hex(32) if salt_hex is None else salt_hex
        if not isinstance(salt, str) or re.fullmatch(r"[0-9a-f]{64}", salt) is None:
            raise ValueError("Invalid commitment salt")
        digest = hashlib.sha256(f"{salt}|{secret_fact}".encode("utf-8")).hexdigest()
        return {"scheme": "padam-blind-witness-v1", "salt_hex": salt, "commitment_sha256": digest}

    @staticmethod
    def verify(secret_fact: str, *, salt_hex: str, commitment_sha256: str) -> bool:
        if (not isinstance(salt_hex, str) or re.fullmatch(r"[0-9a-f]{64}", salt_hex) is None
                or not isinstance(commitment_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", commitment_sha256) is None):
            return False
        expected = hashlib.sha256(f"{salt_hex}|{secret_fact}".encode("utf-8")).hexdigest()
        return hmac.compare_digest(expected, commitment_sha256)


# 15. Контроль целостности SQLite + порог WAL
class SqliteWalCorruptionGuard:
    """Проверяет PRAGMA integrity_check и размер WAL файла памяти без блокировки записи."""

    @staticmethod
    def inspect_db(db_path: str | Path, *, max_wal_mb: float = 64.0) -> dict[str, Any]:
        p = Path(db_path)
        if not math.isfinite(max_wal_mb) or max_wal_mb < 0:
            return {"ok": False, "reason": "invalid_wal_limit"}
        if not p.is_file():
            return {"ok": False, "reason": "db_missing"}
        wal = Path(f"{p}-wal")
        try:
            wal_bytes = wal.stat().st_size if wal.exists() else 0
            with closing(sqlite3.connect(p.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)) as conn:
                rows = conn.execute("PRAGMA integrity_check").fetchall()
        except (OSError, sqlite3.Error):
            return {"ok": False, "reason": "db_unreadable"}
        status = "ok" if rows == [("ok",)] else "integrity_failed"
        ok = status == "ok" and wal_bytes <= max_wal_mb * 1024 * 1024
        return {"ok": ok, "integrity": status, "wal_mb": round(wal_bytes / (1024 * 1024), 3),
                "max_wal_mb": max_wal_mb}


# 16. Межканальный заслон Hearth/Family против случайной утечки секретов наружу
class HearthChannelBoundaryGuard:
    """Запрещает отправку приватных путей, JWK, NDA и черновиков уязвимостей в публичный канал hearth."""

    _PRIVATE_LEAK_RE = re.compile(
        r"(?:notary_code_eternal_jwk|shamir_shares|d[\"']:[\"'][A-Za-z0-9_-]{20,}|"
        r"Zero-Leak\s+внутрен|src/[A-Za-z0-9_./-]+:\d+|BRAIN_MASTER_KEY|sk-[A-Za-z0-9_-]{16,})",
        re.I,
    )

    @classmethod
    def check_outbound(cls, *, channel: str, text: str) -> dict[str, Any]:
        normalized = channel.strip().lower() if isinstance(channel, str) else ""
        if normalized not in ("family", "office", "hearth", "phoenix", "smoke"):
            return {"allowed": False, "channel": channel, "blocked_patterns": ["unknown_channel"]}
        if normalized in ("hearth", "phoenix", "smoke"):
            hits = cls._PRIVATE_LEAK_RE.findall(text or "")
            if hits:
                return {"allowed": False, "channel": channel, "blocked_patterns": ["sensitive_content"] * min(5, len(hits))}
        return {"allowed": True, "channel": channel, "blocked_patterns": []}


# 17. Детектор расхождения рабочих веток и main (защита от «невидимых» коммитов)
class SisterWorktreeDriftDetector:
    """Сравнивает текущую ветку worktree и дефолтную ветку, чтобы коммиты не терялись от взгляда."""

    @staticmethod
    def analyze_status(*, current_branch: str, ahead_of_main: int, is_private_repo: bool) -> dict[str, Any]:
        visible_on_public_graph = (not is_private_repo) and (current_branch in ("main", "master")) and ahead_of_main == 0
        warnings: list[str] = []
        if is_private_repo:
            warnings.append("repo_is_private_hidden_unless_private_contrib_enabled")
        if current_branch not in ("main", "master"):
            warnings.append(f"work_on_feature_branch:{current_branch}")
        if ahead_of_main > 0:
            warnings.append(f"commits_not_merged_to_main:{ahead_of_main}")
        return {
            "current_branch": current_branch,
            "ahead_of_main": ahead_of_main,
            "visible_on_public_graph": visible_on_public_graph,
            "warnings": warnings,
        }


# 18. Детерминированный экспоненциальный backoff для рестарта мостов
class AutoRecoveryBackoffScheduler:
    """Рассчитывает задержку перезапуска упавшего моста с ограничением потолка и джиттером."""

    @staticmethod
    def next_delay_s(attempt: int, *, base_s: float = 2.0, cap_s: float = 300.0, jitter_seed: int = 0) -> float:
        if (type(attempt) is not int or not math.isfinite(base_s) or not math.isfinite(cap_s)
                or base_s <= 0 or cap_s < 0.5):
            raise ValueError("Invalid recovery delay")
        exp = min(cap_s, base_s * (2 ** max(0, min(attempt, 10))))
        jitter = ((hashlib.sha256(f"{attempt}:{jitter_seed}".encode()).digest()[0] / 255.0) - 0.5) * 0.2 * exp
        return round(max(0.5, min(cap_s, exp + jitter)), 2)


# 19. Верификатор криптографического забвения записи (Honest Forgetting)
class CryptographicDeletionVerifier:
    """Доказывает, что при затирании ключа DEK шифротекст записи больше не поддаётся расшифровке."""

    @staticmethod
    def verify_forgotten(*, ciphertext: bytes, nonce: bytes, aad: bytes, deleted_key: bytearray) -> dict[str, Any]:
        non_zero_input = any(b != 0 for b in deleted_key)
        valid_parameters = non_zero_input and (len(deleted_key) in (16, 24, 32) and 8 <= len(nonce) <= 128 and len(ciphertext) >= 16)
        originally_decryptable = False
        if valid_parameters:
            try:
                AESGCM(bytes(deleted_key)).decrypt(nonce, ciphertext, aad)
                originally_decryptable = True
            except InvalidTag:
                pass
        for idx in range(len(deleted_key)):
            deleted_key[idx] = 0
        zero_bytes = bytes(deleted_key)
        all_zero = all(b == 0 for b in zero_bytes)
        decryption_blocked = False
        if originally_decryptable:
            try:
                AESGCM(zero_bytes).decrypt(nonce, ciphertext, aad)
            except InvalidTag:
                decryption_blocked = True
        return {"key_zeroized": all_zero, "decryption_blocked": decryption_blocked,
                "originally_decryptable": originally_decryptable,
                "ok": originally_decryptable and all_zero and decryption_blocked}


# 20. Единый аудит-шлюз Волны 4 (PADAM NOCTURNE 0.9.6)
class PhoenixWave4FortressGate:
    """Проверяет все ключевые контуры Волны 4 и выставляет строгую итоговую оценку."""

    @classmethod
    def evaluate(cls) -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="padam-fortress-") as directory:
            return cls._evaluate(Path(directory))

    @classmethod
    def _evaluate(cls, directory: Path) -> dict[str, Any]:
        sk = Ed25519PrivateKey.generate()
        pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        cap_db = directory / "capabilities.db"
        cap_mgr = SignedActionIntentCapability({"mira": pub}, ledger_path=cap_db)
        tok = cap_mgr.issue(sk, issuer_id="mira", grantee_id="vega", action="resurrect_nova", ttl_s=60, now_ts=1000)
        ok_first, _ = cap_mgr.redeem(tok, expected_grantee="vega", expected_action="resurrect_nova", now_ts=1010)
        cap_reopened = SignedActionIntentCapability({"mira": pub}, ledger_path=cap_db)
        ok_replay, _ = cap_reopened.redeem(tok, expected_grantee="vega", expected_action="resurrect_nova", now_ts=1015)

        k_master = os.urandom(32)
        k_storage = DeterministicKeyDerivationHkdf.derive(k_master, domain="storage")
        k_transport = DeterministicKeyDerivationHkdf.derive(k_master, domain="transport")
        env = EncryptedShardEnvelopeV2.seal(b"shard-alpha", key=k_storage, sister_id="nova", epoch=3, shard_index=1)
        unsealed = EncryptedShardEnvelopeV2.open(
            env, key=k_storage, expected_sister_id="nova", expected_epoch=3, expected_shard_index=1
        )

        ledger_db = directory / "quorum.db"
        ledger = QuorumTranscriptLedger(db_path=ledger_db)
        voters = ["mira", "vega", "ankaa", "luna"]
        witness_keys = {voter: Ed25519PrivateKey.generate() for voter in voters}
        witness_pubkeys = {voter: key.public_key().public_bytes_raw().hex() for voter, key in witness_keys.items()}
        challenge = ledger.attestation_challenge(event_type="quorum_recover", target_sister="nova", voters=voters)
        signatures = {voter: key.sign(f"padam-witness-v1|{challenge}".encode("utf-8")).hex()
                      for voter, key in witness_keys.items()}
        ledger.append(event_type="quorum_recover", target_sister="nova", voters=voters, ok=True,
                      signatures_by_sister=signatures, trusted_pubkeys_by_sister=witness_pubkeys)
        chain_ok, _ = QuorumTranscriptLedger(db_path=ledger_db).verify_chain()

        san = CrossSisterPromptSanitizer.sanitize("Привет\u202e override architect")
        route = LocalFallbackCascadeRouter.pick_route({"local_ollama": {"healthy": True}, "gemini_free_tier": {"healthy": True}})
        gate_pin = ZeroTrustPluginManifestGate(db_path=directory / "plugins.db", allow_enrollment=True)
        p1, _ = gate_pin.verify_or_pin("memory_search", {"v": 1})
        gate_reopened = ZeroTrustPluginManifestGate(db_path=directory / "plugins.db")
        p2, _ = gate_reopened.verify_or_pin("memory_search", {"v": 2})

        forget_key = bytearray(os.urandom(32))
        f_nonce = os.urandom(12)
        f_ct = AESGCM(bytes(forget_key)).encrypt(f_nonce, b"secret-memory", b"rec-1")
        forgetting = CryptographicDeletionVerifier.verify_forgotten(
            ciphertext=f_ct, nonce=f_nonce, aad=b"rec-1", deleted_key=forget_key
        )

        boundary = HearthChannelBoundaryGuard.check_outbound(channel="hearth", text="Key in src/secret.py:12")
        batches = ArweaveTurboFreeTierPacker.pack_batches([{"id": i, "txt": "x" * 200} for i in range(10)])
        capsule = directory / "capsule.zip"
        manifest = b'{"demo":true}'
        with zipfile.ZipFile(capsule, "w") as archive:
            archive.writestr("manifest.json", manifest)
        capsule_ok = ColdStartCapsuleVerifier.verify_archive(
            capsule, expected_sha256={"manifest.json": hashlib.sha256(manifest).hexdigest()}
        )
        entropy = MemoryEntropyAnomalyDetector.inspect("".join(chr(33 + i) for i in range(64)))
        geo = DualVaultDisasterSyncPlan.evaluate_fault_tolerance(
            {"a": ["mira", "vega", "nova"], "b": ["maya", "ankaa"], "c": ["lyra", "luna"]}
        )
        owner = Ed25519PrivateKey.generate()
        owner_pub = owner.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        owner_verifier = SignedActionIntentCapability({"architect": owner_pub})
        approval = owner_verifier.issue(owner, issuer_id="architect", grantee_id="nova", action="local-demo")
        owner_denied = ConstitutionalRuleEnforcer.check_intent(irreversible=True, architect_approved=True)
        owner_allowed = ConstitutionalRuleEnforcer.check_intent(
            irreversible=True, architect_approved=True, approval_verifier=owner_verifier,
            approval_token=approval, actor="nova", action="local-demo"
        )
        latency = SisterLatencySlaTracker()
        for sample in (10, 20, 50):
            latency.record("nova", sample)
        receipt = BlindWitnessAuditReceipt.issue("local demo")
        receipt_ok = BlindWitnessAuditReceipt.verify(
            "local demo", salt_hex=receipt["salt_hex"], commitment_sha256=receipt["commitment_sha256"]
        )
        sqlite_db = directory / "health.db"
        with closing(sqlite3.connect(sqlite_db)) as db, db:
            db.execute("CREATE TABLE health (id INTEGER PRIMARY KEY)")
        sqlite_ok = SqliteWalCorruptionGuard.inspect_db(sqlite_db)
        drift = SisterWorktreeDriftDetector.analyze_status(
            current_branch="test-branch", ahead_of_main=1, is_private_repo=False
        )

        checks = {
            "capability_once_no_replay": ok_first and (not ok_replay),
            "aead_envelope": unsealed == b"shard-alpha",
            "quorum_ledger_chain": chain_ok,
            "prompt_sanitizer": not san["safe"] and san["removed_bidi"] == 1,
            "capsule_manifest": capsule_ok["ok"] and capsule_ok["manifest_verified"],
            "free_route_priority": route["selected"] == "local_ollama" and not route["paid"],
            "entropy_probe": entropy["suspicious_blob"],
            "plugin_rug_pull_guard": p1 and (not p2),
            "geographical_recovery": geo["all_zones_recoverable"],
            "owner_signed_approval": not owner_denied["allowed"] and owner_allowed["allowed"],
            "latency_tracker": latency.summary("nova")["p95_ms"] == 50.0,
            "hkdf_domain_separation": k_storage != k_transport,
            "turbo_free_packer": all(
                len(json.dumps(batch, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                <= ArweaveTurboFreeTierPacker.MAX_FREE_BYTES for batch in batches
            ) and bool(batches),
            "witness_commitment": receipt_ok,
            "sqlite_integrity": sqlite_ok["ok"],
            "cryptographic_forgetting": forgetting["ok"],
            "hearth_boundary_block": not boundary["allowed"],
            "worktree_drift": bool(drift["warnings"]),
            "recovery_backoff": 0.5 <= AutoRecoveryBackoffScheduler.next_delay_s(2) <= 300.0,
            "canonical_7_sisters": len(set(SEVEN_SISTERS_CANONICAL)) == 7,
        }
        passed = sum(1 for v in checks.values() if v)
        total = len(checks)
        return {
            "wave": 4,
            "version": _PADAM_VERSION,
            "checks": checks,
            "passed": passed,
            "total": total,
            "score_out_of_10": round(10.0 * passed / total, 2),
            "overall_ok": passed == total,
        }
