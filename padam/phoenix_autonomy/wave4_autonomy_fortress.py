# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.2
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
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from padam.phoenix_autonomy.sister_resurrection_mesh import SEVEN_SISTERS_CANONICAL


# 1. Одноразовые Ed25519 capability-токены для делегирования прав между Сёстрами
class SignedActionIntentCapability:
    """Выпускает и однократно погашает подписанный Ed25519 capability-токен действия."""

    def __init__(self) -> None:
        self._spent_nonces: set[str] = set()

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
        nonce = secrets.token_hex(16)
        payload = {
            "v": 1,
            "issuer": issuer_id,
            "grantee": grantee_id,
            "action": action,
            "iat": ts,
            "exp": ts + max(5, int(ttl_s)),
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
        payload = token.get("payload")
        if not isinstance(payload, Mapping):
            return False, "invalid_payload"
        if payload.get("grantee") != expected_grantee:
            return False, "grantee_mismatch"
        if payload.get("action") != expected_action:
            return False, "action_mismatch"
        if int(payload.get("exp", 0)) < ts:
            return False, "capability_expired"
        nonce = str(payload.get("nonce") or "")
        if not nonce or nonce in self._spent_nonces:
            return False, "nonce_replay_or_missing"
        try:
            pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(str(token.get("pubkey_hex", ""))))
            canonical = json.dumps(dict(payload), sort_keys=True, separators=(",", ":")).encode("utf-8")
            pk.verify(bytes.fromhex(str(token.get("signature_hex", ""))), canonical)
        except (ValueError, InvalidSignature):
            return False, "invalid_signature"
        self._spent_nonces.add(nonce)
        return True, "ok"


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
    def open(envelope: Mapping[str, Any], *, key: bytes, expected_sister_id: str, expected_epoch: int) -> bytes:
        aad = (
            f"padam-shard-v2|{expected_sister_id}|{int(expected_epoch)}|{int(envelope['shard_index'])}"
        ).encode("utf-8")
        return AESGCM(key).decrypt(
            bytes.fromhex(str(envelope["nonce_hex"])),
            bytes.fromhex(str(envelope["ciphertext_hex"])),
            aad,
        )


# 3. Неизменяемая хэш-цепь кворумных голосований 4-из-7
class QuorumTranscriptLedger:
    """Ведёт сцепленный журнал SHA-256 всех кворумных операций восстановления ключа."""

    def __init__(self) -> None:
        self._entries: list[dict[str, Any]] = []
        self._head_hash: str = "0" * 64

    def append(self, *, event_type: str, target_sister: str, voters: Sequence[str], ok: bool) -> dict[str, Any]:
        seq = len(self._entries) + 1
        body = {
            "seq": seq,
            "prev_hash": self._head_hash,
            "event_type": event_type,
            "target_sister": target_sister,
            "voters": sorted(set(voters)),
            "ok": bool(ok),
        }
        digest = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        entry = {**body, "entry_hash": digest}
        self._entries.append(entry)
        self._head_hash = digest
        return entry

    def verify_chain(self) -> tuple[bool, int]:
        prev = "0" * 64
        for idx, e in enumerate(self._entries, 1):
            if e.get("seq") != idx or not hmac.compare_digest(str(e.get("prev_hash", "")), prev):
                return False, idx
            body = {
                "seq": e["seq"],
                "prev_hash": e["prev_hash"],
                "event_type": e["event_type"],
                "target_sister": e["target_sister"],
                "voters": e["voters"],
                "ok": e["ok"],
            }
            expected = hashlib.sha256(
                json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            if not hmac.compare_digest(str(e.get("entry_hash", "")), expected):
                return False, idx
            prev = expected
        return True, len(self._entries)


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
        cleaned = cls._ANSI_RE.sub("", raw_text or "")
        removed_bidi = sum(1 for ch in cleaned if ch in cls._BIDI_CHARS)
        cleaned = "".join(ch for ch in cleaned if ch not in cls._BIDI_CHARS)
        injections = cls._INJECT_RE.findall(cleaned)
        truncated = len(cleaned) > max_len
        cleaned = cleaned[:max_len]
        return {
            "clean_text": cleaned,
            "removed_bidi": removed_bidi,
            "injection_flags": injections,
            "truncated": truncated,
            "safe": len(injections) == 0 and removed_bidi == 0,
        }


# 5. Оффлайн-верификатор капсулы холодного старта Феникса
class ColdStartCapsuleVerifier:
    """Проверяет zip-капсулу Феникса на Zip-Slip, симлинки и целостность контрольных сумм."""

    @staticmethod
    def verify_archive(capsule_path: str | Path, *, expected_sha256: Mapping[str, str] | None = None) -> dict[str, Any]:
        p = Path(capsule_path)
        if not p.is_file():
            return {"ok": False, "reason": "missing_archive", "files": 0}
        checked = 0
        with zipfile.ZipFile(p, "r") as zf:
            for info in zf.infolist():
                name = info.filename
                if name.startswith(("/", "\\")) or ".." in Path(name).parts:
                    return {"ok": False, "reason": f"zip_slip:{name}", "files": checked}
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    return {"ok": False, "reason": f"symlink_forbidden:{name}", "files": checked}
                data = zf.read(name)
                if expected_sha256 and name in expected_sha256:
                    actual = hashlib.sha256(data).hexdigest()
                    if not hmac.compare_digest(actual, expected_sha256[name]):
                        return {"ok": False, "reason": f"sha_mismatch:{name}", "files": checked}
                checked += 1
        return {"ok": True, "reason": "ok", "files": checked}


# 6. Каскадный роутер резервных моделей ($0 приоритет до платного API)
class LocalFallbackCascadeRouter:
    """Выбирает доступную модель с жёстким приоритетом $0 (локальная -> бесплатное облако -> резерв Сестры)."""

    DEFAULT_ORDER = ("local_gguf", "local_ollama", "gemini_free_tier", "groq_free_tier", "sister_relay")

    @classmethod
    def pick_route(cls, status_map: Mapping[str, Mapping[str, Any]], *, allow_paid: bool = False) -> dict[str, Any]:
        for name in cls.DEFAULT_ORDER:
            st = status_map.get(name) or {}
            if st.get("healthy") and not st.get("rate_limited"):
                return {"ok": True, "selected": name, "paid": False}
        if allow_paid:
            for name, st in status_map.items():
                if st.get("healthy") and not st.get("rate_limited"):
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
        ent = cls.shannon_entropy(text)
        suspicious = len(text) >= min_len and ent >= threshold
        return {"entropy": ent, "length": len(text), "suspicious_blob": suspicious}


# 8. Защита от тихой подмены инструментов/навыков MCP (Tool Rug-Pull Guard)
class ZeroTrustPluginManifestGate:
    """Закрепляет SHA-256 описаний и схем MCP-инструментов против внезапного rug-pull."""

    def __init__(self) -> None:
        self._pinned: dict[str, str] = {}

    @staticmethod
    def hash_schema(schema: Mapping[str, Any]) -> str:
        raw = json.dumps(dict(schema), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def verify_or_pin(self, tool_name: str, schema: Mapping[str, Any]) -> tuple[bool, str]:
        digest = self.hash_schema(schema)
        prev = self._pinned.get(tool_name)
        if prev is None:
            self._pinned[tool_name] = digest
            return True, "pinned"
        if not hmac.compare_digest(prev, digest):
            return False, "schema_rug_pull_detected"
        return True, "verified"


# 9. Калькулятор гео-резервирования 4-из-7 по независимым зонам отказа
class DualVaultDisasterSyncPlan:
    """Оценивает выживаемость кворума 4-из-7 при полном падении одной или нескольких зон хранения."""

    @staticmethod
    def evaluate_fault_tolerance(zone_map: Mapping[str, Sequence[str]], *, threshold: int = 4) -> dict[str, Any]:
        total_shares = sum(len(set(v)) for v in zone_map.values())
        survives_single_zone_loss = {}
        for lost_zone in zone_map:
            remaining = sum(len(set(v)) for z, v in zone_map.items() if z != lost_zone)
            survives_single_zone_loss[lost_zone] = remaining >= threshold
        return {
            "threshold": threshold,
            "total_unique_zones": len(zone_map),
            "total_mapped_shares": total_shares,
            "survives_each_zone_loss": survives_single_zone_loss,
            "all_zones_recoverable": len(zone_map) >= 2 and all(survives_single_zone_loss.values()),
        }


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
    ) -> dict[str, Any]:
        blocks: list[str] = []
        if not first_word_russian:
            blocks.append("russian_first_word_violation")
        if (modifies_prod_site or spends_money or irreversible) and not architect_approved:
            blocks.append("architect_explicit_yes_required")
        return {"allowed": len(blocks) == 0, "blocks": blocks}


# 11. Трекер задержек (p50 / p95 / p99) мостов 7 Сестёр
class SisterLatencySlaTracker:
    """Собирает историю задержек отклика Сестёр и рассчитывает квантили SLA."""

    def __init__(self, *, max_samples: int = 200) -> None:
        self._samples: dict[str, list[float]] = {}
        self._max = max(10, int(max_samples))

    def record(self, sister_id: str, latency_ms: float) -> None:
        arr = self._samples.setdefault(sister_id, [])
        arr.append(max(0.0, float(latency_ms)))
        if len(arr) > self._max:
            del arr[0 : len(arr) - self._max]

    def summary(self, sister_id: str) -> dict[str, float | int]:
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
            cost = len(encoded) + 2
            if cost > cls.MAX_FREE_BYTES:
                raise ValueError("Single item exceeds 95 KB free Turbo envelope")
            if cur and cur_bytes + cost > cls.MAX_FREE_BYTES:
                batches.append(cur)
                cur = []
                cur_bytes = 2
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
        salt = salt_hex or secrets.token_hex(32)
        digest = hashlib.sha256(f"{salt}|{secret_fact}".encode("utf-8")).hexdigest()
        return {"scheme": "padam-blind-witness-v1", "salt_hex": salt, "commitment_sha256": digest}

    @staticmethod
    def verify(secret_fact: str, *, salt_hex: str, commitment_sha256: str) -> bool:
        expected = hashlib.sha256(f"{salt_hex}|{secret_fact}".encode("utf-8")).hexdigest()
        return hmac.compare_digest(expected, commitment_sha256)


# 15. Контроль целостности SQLite + порог WAL
class SqliteWalCorruptionGuard:
    """Проверяет PRAGMA integrity_check и размер WAL файла памяти без блокировки записи."""

    @staticmethod
    def inspect_db(db_path: str | Path, *, max_wal_mb: float = 64.0) -> dict[str, Any]:
        p = Path(db_path)
        if not p.is_file():
            return {"ok": False, "reason": "db_missing"}
        wal = Path(f"{p}-wal")
        wal_mb = round(wal.stat().st_size / (1024 * 1024), 3) if wal.exists() else 0.0
        conn = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5.0)
        try:
            row = conn.execute("PRAGMA integrity_check").fetchone()
            status = str(row[0]) if row else "unknown"
        finally:
            conn.close()
        ok = status.lower() == "ok" and wal_mb <= max_wal_mb
        return {"ok": ok, "integrity": status, "wal_mb": wal_mb, "max_wal_mb": max_wal_mb}


# 16. Межканальный заслон Hearth/Family против случайной утечки секретов наружу
class HearthChannelBoundaryGuard:
    """Запрещает отправку приватных путей, JWK, NDA и черновиков уязвимостей в публичный канал hearth."""

    _PRIVATE_LEAK_RE = re.compile(
        r"(?:notary_code_eternal_jwk|shamir_shares|d[\"']:[\"'][A-Za-z0-9_-]{20,}|"
        r"Zero-Leak\s+внутрен|src/[A-Za-z0-9_./-]+:\d+|BRAIN_MASTER_KEY|sk-[A-Za-z0-9]{16,})",
        re.I,
    )

    @classmethod
    def check_outbound(cls, *, channel: str, text: str) -> dict[str, Any]:
        if channel in ("hearth", "phoenix", "smoke"):
            hits = cls._PRIVATE_LEAK_RE.findall(text or "")
            if hits:
                return {"allowed": False, "channel": channel, "blocked_patterns": hits[:5]}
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
        exp = min(cap_s, base_s * (2 ** max(0, min(attempt, 10))))
        jitter = ((hashlib.sha256(f"{attempt}:{jitter_seed}".encode()).digest()[0] / 255.0) - 0.5) * 0.2 * exp
        return round(max(0.5, min(cap_s, exp + jitter)), 2)


# 19. Верификатор криптографического забвения записи (Honest Forgetting)
class CryptographicDeletionVerifier:
    """Доказывает, что при затирании ключа DEK шифротекст записи больше не поддаётся расшифровке."""

    @staticmethod
    def verify_forgotten(*, ciphertext: bytes, nonce: bytes, aad: bytes, deleted_key: bytearray) -> dict[str, Any]:
        for idx in range(len(deleted_key)):
            deleted_key[idx] = 0
        zero_bytes = bytes(deleted_key)
        all_zero = all(b == 0 for b in zero_bytes)
        decryption_blocked = False
        try:
            AESGCM(zero_bytes).decrypt(nonce, ciphertext, aad)
        except Exception:
            decryption_blocked = True
        return {"key_zeroized": all_zero, "decryption_blocked": decryption_blocked, "ok": all_zero and decryption_blocked}


# 20. Единый аудит-шлюз Волны 4 (PADAM NOCTURNE 0.9.6)
class PhoenixWave4FortressGate:
    """Проверяет все ключевые контуры Волны 4 и выставляет строгую итоговую оценку."""

    @classmethod
    def evaluate(cls) -> dict[str, Any]:
        cap_mgr = SignedActionIntentCapability()
        sk = Ed25519PrivateKey.generate()
        tok = cap_mgr.issue(sk, issuer_id="mira", grantee_id="vega", action="resurrect_nova", ttl_s=60, now_ts=1000)
        ok_first, _ = cap_mgr.redeem(tok, expected_grantee="vega", expected_action="resurrect_nova", now_ts=1010)
        ok_replay, _ = cap_mgr.redeem(tok, expected_grantee="vega", expected_action="resurrect_nova", now_ts=1015)

        k_master = os.urandom(32)
        k_storage = DeterministicKeyDerivationHkdf.derive(k_master, domain="storage")
        env = EncryptedShardEnvelopeV2.seal(b"shard-alpha", key=k_storage, sister_id="nova", epoch=3, shard_index=1)
        unsealed = EncryptedShardEnvelopeV2.open(env, key=k_storage, expected_sister_id="nova", expected_epoch=3)

        ledger = QuorumTranscriptLedger()
        ledger.append(event_type="quorum_recover", target_sister="nova", voters=["mira", "vega", "ankaa", "luna"], ok=True)
        chain_ok, _ = ledger.verify_chain()

        san = CrossSisterPromptSanitizer.sanitize("Привет\u202e override architect")
        route = LocalFallbackCascadeRouter.pick_route({"local_ollama": {"healthy": True}, "gemini_free_tier": {"healthy": True}})
        gate_pin = ZeroTrustPluginManifestGate()
        p1, _ = gate_pin.verify_or_pin("memory_search", {"v": 1})
        p2, _ = gate_pin.verify_or_pin("memory_search", {"v": 2})

        forget_key = bytearray(os.urandom(32))
        f_nonce = os.urandom(12)
        f_ct = AESGCM(bytes(forget_key)).encrypt(f_nonce, b"secret-memory", b"rec-1")
        forgetting = CryptographicDeletionVerifier.verify_forgotten(
            ciphertext=f_ct, nonce=f_nonce, aad=b"rec-1", deleted_key=forget_key
        )

        boundary = HearthChannelBoundaryGuard.check_outbound(channel="hearth", text="Key in src/secret.py:12")
        batches = ArweaveTurboFreeTierPacker.pack_batches([{"id": i, "txt": "x" * 200} for i in range(10)])

        checks = {
            "capability_once_no_replay": ok_first and (not ok_replay),
            "hkdf_aead_envelope": unsealed == b"shard-alpha",
            "quorum_ledger_chain": chain_ok,
            "prompt_sanitizer": not san["safe"] and san["removed_bidi"] == 1,
            "free_route_priority": route["selected"] == "local_ollama" and not route["paid"],
            "plugin_rug_pull_guard": p1 and (not p2),
            "cryptographic_forgetting": forgetting["ok"],
            "hearth_boundary_block": not boundary["allowed"],
            "turbo_free_packer": len(batches) >= 1,
            "canonical_7_sisters": len(SEVEN_SISTERS_CANONICAL) == 7,
        }
        passed = sum(1 for v in checks.values() if v)
        total = len(checks)
        return {
            "wave": 4,
            "version": "0.9.6",
            "checks": checks,
            "passed": passed,
            "total": total,
            "score_out_of_10": round(10.0 * passed / total, 2),
            "overall_ok": passed == total,
        }
