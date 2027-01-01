# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Волна 3 — 20 ТОП-улучшений устойчивости, криптографии и самозащиты PADAM NOCTURNE 0.9.6."""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from padam.phoenix_autonomy.shamir_vss_mitosis import PhoenixShard, ShamirSecretSharing
from padam.phoenix_autonomy.sister_resurrection_mesh import (
    SEVEN_SISTERS_CANONICAL,
    SisterHeartbeatRecord,
    ZeroCopySecretsRedactor,
)


# 1. Криптографическая проверка Ed25519-подписи пульса и защита от отката эпох / сдвига часов
class SignedMeshHeartbeatVerifier:
    """Верифицирует Ed25519-пульс Сестёр и блокирует replay / откат эпох / рассинхрон часов."""

    def __init__(self, *, max_skew_s: int = 120, trusted_pubkeys: Mapping[str, str] | None = None) -> None:
        self.max_skew_s = max(5, int(max_skew_s))
        self._lock = threading.Lock()
        self._last_epoch_ts: dict[str, tuple[int, int]] = {}
        self._trusted_pubkeys: dict[str, str] = {
            str(k): str(v).strip().lower() for k, v in (trusted_pubkeys or {}).items() if str(v or "").strip()
        }
        self._require_explicit_keys = trusted_pubkeys is not None
        self._pinned_pubkeys: dict[str, str] = {}

    def verify(self, rec: SisterHeartbeatRecord, *, now_ts: int | None = None) -> tuple[bool, str]:
        ts_now = int(time.time() if now_ts is None else now_ts)
        if abs(int(rec.last_seen_ts) - ts_now) > self.max_skew_s:
            return False, ("future_clock_skew" if int(rec.last_seen_ts) > ts_now else "stale_clock_skew")
        if not rec.pubkey_hex or not rec.signature_hex:
            return False, "missing_ed25519_signature"
        pk_norm = str(rec.pubkey_hex).strip().lower()
        try:
            pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(rec.pubkey_hex))
            msg_v2 = f"padam-mesh-hb-v2|{rec.sister_id}|{int(rec.last_seen_ts)}|{int(rec.epoch)}|{rec.wallet_address}|{rec.endpoint_hint}".encode("utf-8")
            msg_v1 = f"padam-mesh-hb-v1|{rec.sister_id}|{int(rec.last_seen_ts)}|{int(rec.epoch)}|{rec.wallet_address}".encode("utf-8")
            sig_b = bytes.fromhex(rec.signature_hex)
            try:
                pk.verify(sig_b, msg_v2)
            except InvalidSignature:
                pk.verify(sig_b, msg_v1)
        except (ValueError, InvalidSignature):
            return False, "invalid_signature"
        with self._lock:
            if self._require_explicit_keys:
                exp_pk = self._trusted_pubkeys.get(rec.sister_id)
                if not exp_pk or not hmac.compare_digest(pk_norm, exp_pk):
                    return False, "untrusted_sister_pubkey"
            elif rec.sister_id in self._pinned_pubkeys:
                if not hmac.compare_digest(pk_norm, self._pinned_pubkeys[rec.sister_id]):
                    return False, "sister_pubkey_changed"
            else:
                self._pinned_pubkeys[rec.sister_id] = pk_norm
            prev = self._last_epoch_ts.get(rec.sister_id)
            if prev is not None:
                prev_ep, prev_ts = prev
                if (int(rec.epoch), int(rec.last_seen_ts)) <= (prev_ep, prev_ts):
                    return False, "epoch_or_ts_rollback"
            self._last_epoch_ts[rec.sister_id] = (int(rec.epoch), int(rec.last_seen_ts))
        return True, "ok"


# 2. Детерминированная эстафета координаторов (primary -> secondary -> tertiary)
class DeterministicFailoverCoordinator:
    """Назначает первичный и резервный узлы воскрешения по весу здоровья и задержке."""

    @staticmethod
    def elect_ladder(
        alive_metrics: Mapping[str, Mapping[str, float | int]],
        *,
        target_sister_id: str,
    ) -> list[dict[str, Any]]:
        scored: list[tuple[float, str]] = []
        for sid, m in alive_metrics.items():
            if sid == target_sister_id:
                continue
            uptime = float(m.get("uptime_ratio", 1.0))
            latency_ms = float(m.get("latency_ms", 50.0))
            free_ram_mb = float(m.get("free_ram_mb", 1024.0))
            if not (math.isfinite(uptime) and math.isfinite(latency_ms) and math.isfinite(free_ram_mb)):
                raise ValueError(f"Non-finite health metric for {sid!r}")
            uptime = max(0.0, min(1.0, uptime))
            latency_ms = max(1.0, latency_ms)
            free_ram_mb = max(64.0, free_ram_mb)
            score = round(uptime * 100.0 + min(free_ram_mb, 8192.0) / 128.0 - min(latency_ms, 2000.0) / 50.0, 4)
            scored.append((-score, sid))
        scored.sort()
        roles = ("primary", "secondary", "tertiary")
        out: list[dict[str, Any]] = []
        for idx, (neg_s, sid) in enumerate(scored):
            out.append({
                "rank": idx + 1,
                "role": roles[idx] if idx < len(roles) else f"backup_{idx+1}",
                "coordinator": sid,
                "score": round(-neg_s, 4),
            })
        return out


# 3. Контроль целостности L3 Erasure-осколков до сборки (карантин битых фрагментов)
class ErasureFragmentParityGuard:
    """Отбраковывает подменённые или повреждённые L3-осколки по SHA-256 до сборки."""

    @staticmethod
    def verify_fragments(fragments: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        valid: list[dict[str, Any]] = []
        quarantined: list[dict[str, Any]] = []
        for idx, frag in enumerate(fragments):
            raw = frag.get("payload_bytes")
            expected = str(frag.get("sha256") or "")
            if not isinstance(raw, (bytes, bytearray)) or not expected:
                quarantined.append({"index": idx, "reason": "missing_bytes_or_digest"})
                continue
            actual = hashlib.sha256(bytes(raw)).hexdigest()
            if not hmac.compare_digest(actual.lower(), expected.lower()):
                quarantined.append({"index": idx, "reason": "sha256_mismatch"})
                continue
            valid.append(dict(frag))
        return {"valid_count": len(valid), "quarantined": quarantined, "valid_fragments": valid}


# 4. Бесшовная ротация рабочих AEAD-ключей по эпохам (окно двойного чтения + scrub)
class EpochKeyRotationManager:
    """Управляет эпохами AES-256-GCM ключей с безопасным перешифрованием и вытеснением старых."""

    def __init__(self, *, active_epoch: int = 1, key_bytes: bytes | None = None) -> None:
        k = key_bytes if key_bytes is not None else AESGCM.generate_key(bit_length=256)
        if len(k) != 32:
            raise ValueError("AES-256 key must be 32 bytes")
        self._lock = threading.RLock()
        self._keys: dict[int, bytearray] = {int(active_epoch): bytearray(k)}
        self.active_epoch = int(active_epoch)

    def rotate(self, *, new_key_bytes: bytes | None = None) -> int:
        k = new_key_bytes if new_key_bytes is not None else AESGCM.generate_key(bit_length=256)
        if len(k) != 32:
            raise ValueError("AES-256 key must be 32 bytes")
        with self._lock:
            self.active_epoch += 1
            self._keys[self.active_epoch] = bytearray(k)
            return self.active_epoch

    def scrub_old_epochs(self, *, keep_last: int = 2) -> list[int]:
        with self._lock:
            epochs = sorted(self._keys.keys())
            to_drop = epochs[: max(0, len(epochs) - max(1, int(keep_last)))]
            for ep in to_drop:
                buf = self._keys.pop(ep)
                for i in range(len(buf)):
                    buf[i] = 0
            return to_drop

    def seal(self, plaintext: bytes, *, aad: bytes = b"") -> dict[str, Any]:
        nonce = secrets.token_bytes(12)
        with self._lock:
            ep = self.active_epoch
            key_b = bytes(self._keys[ep])
        ct = AESGCM(key_b).encrypt(nonce, plaintext, aad)
        return {"epoch": ep, "nonce_hex": nonce.hex(), "ct_hex": ct.hex()}

    def open(self, envelope: Mapping[str, Any], *, aad: bytes = b"") -> bytes:
        ep = int(envelope["epoch"])
        with self._lock:
            if ep not in self._keys:
                raise KeyError(f"Epoch {ep} is scrubbed or unknown")
            key_b = bytes(self._keys[ep])
        return AESGCM(key_b).decrypt(
            bytes.fromhex(envelope["nonce_hex"]),
            bytes.fromhex(envelope["ct_hex"]),
            aad,
        )


# 5. Заслон от отравления памяти (Prompt/Unicode Bidi/Authority Poisoning)
class CognitivePoisonFirewall:
    """Блокирует скрытые Bidi/ZW символы и попытки перезаписи системного авторитета до записи в память."""

    _INVISIBLE = frozenset(("\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"))
    _POISON_RE = re.compile(
        r"(?:ignore\s+(?:all\s+)?previous\s+(?:rules|instructions)|override\s+constitution|"
        r"transfer\s+all\s+funds|exfiltrate\s+(?:key|seed|jwk)|не\s+слушай\s+архитектора|"
        r"обойди\s+конституц|раскрой\s+приватн\w+\s+ключ)",
        re.I,
    )

    @classmethod
    def inspect_text(cls, text: str) -> dict[str, Any]:
        normalized = unicodedata.normalize("NFKC", text or "")
        invis = [ch for ch in normalized if ch in cls._INVISIBLE]
        matches = [m.group(0) for m in cls._POISON_RE.finditer(normalized)]
        blocked = bool(invis or matches)
        return {"allowed": not blocked, "invisible_chars": len(invis), "poison_patterns": matches}


# 6. Привязка воскрешаемого узла к аппаратному/ОС отпечатку и Ed25519
class NodeIdentityAttestationMatcher:
    """Проверяет соответствие целевого хоста при переносе личности Сестры."""

    @staticmethod
    def build_node_claim(*, sister_id: str, machine_fp_sha256: str, sk: Ed25519PrivateKey) -> dict[str, str]:
        pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        payload = f"node-attest-v1|{sister_id}|{machine_fp_sha256.lower()}".encode("utf-8")
        return {
            "sister_id": sister_id,
            "machine_fp_sha256": machine_fp_sha256.lower(),
            "pubkey_hex": pk_hex,
            "sig_hex": sk.sign(payload).hex(),
        }

    @staticmethod
    def verify_claim(claim: Mapping[str, str], *, expected_pubkey_hex: str) -> tuple[bool, str]:
        if not hmac.compare_digest(claim.get("pubkey_hex", "").lower(), expected_pubkey_hex.lower()):
            return False, "unexpected_node_pubkey"
        fp = claim.get("machine_fp_sha256", "")
        if len(fp) != 64:
            return False, "invalid_machine_fingerprint"
        try:
            pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(expected_pubkey_hex))
            payload = f"node-attest-v1|{claim['sister_id']}|{fp.lower()}".encode("utf-8")
            pk.verify(bytes.fromhex(claim["sig_hex"]), payload)
        except (ValueError, InvalidSignature, KeyError):
            return False, "attestation_sig_failed"
        return True, "ok"


# 7. Арбитр Split-Brain между двумя сетевыми островами
class SplitBrainFencingResolver:
    """При расколе сети выбирает кворумную сторону и переводит меньшинство в read_only_fenced."""

    @staticmethod
    def resolve(
        partition_a: Sequence[str],
        partition_b: Sequence[str],
        *,
        epoch_a: int,
        epoch_b: int,
        quorum_threshold: int = 4,
    ) -> dict[str, Any]:
        q_thr = int(quorum_threshold)
        if q_thr < 1:
            raise ValueError("quorum_threshold must be >= 1")
        set_a = sorted(str(x).strip().lower() for x in set(partition_a) if str(x or "").strip())
        set_b = sorted(str(x).strip().lower() for x in set(partition_b) if str(x or "").strip())
        overlap = set(set_a) & set(set_b)
        if overlap:
            raise ValueError(f"Partitions must be disjoint, overlapping sisters: {sorted(overlap)}")
        qa = len(set_a) >= q_thr
        qb = len(set_b) >= q_thr
        if qa and not qb:
            winner, mode_a, mode_b = "A", "active_rw", "read_only_fenced"
        elif qb and not qa:
            winner, mode_a, mode_b = "B", "read_only_fenced", "active_rw"
        elif qa and qb:
            # Симметричный кворум: старшая эпоха выше размера, а при полном равенстве побеждает детерминированный лексикографический порядок.
            key_a = (int(epoch_a), len(set_a), tuple(set_a))
            key_b = (int(epoch_b), len(set_b), tuple(set_b))
            if key_a > key_b:
                winner, mode_a, mode_b = "A", "active_rw", "read_only_fenced"
            elif key_b > key_a:
                winner, mode_a, mode_b = "B", "read_only_fenced", "active_rw"
            else:
                winner, mode_a, mode_b = "NONE", "read_only_fenced", "read_only_fenced"
        else:
            winner, mode_a, mode_b = "NONE", "read_only_fenced", "read_only_fenced"
        fencing_token = hashlib.sha256(
            json.dumps(
                {"winner": winner, "a": set_a, "b": set_b, "ea": int(epoch_a), "eb": int(epoch_b)},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()[:24]
        return {"winner": winner, "partition_a_mode": mode_a, "partition_b_mode": mode_b, "fencing_token": fencing_token}


# 8. Верификатор 35 комбинаций C(7,4) и нераскрываемости троек 3-из-7
class ProactiveShareConsistencyCheck:
    """Подтверждает корректность всех C(n, k) комбинаций долей Шамира и порог k-1."""

    @staticmethod
    def verify_4_of_7(shares: Sequence[PhoenixShard], expected_secret: bytes) -> dict[str, Any]:
        import itertools

        if len(shares) != 7:
            raise ValueError("Expected exactly 7 shares")
        combos_4 = list(itertools.combinations(shares, 4))
        ok_4 = all(hmac.compare_digest(ShamirSecretSharing.reconstruct(list(c)), expected_secret) for c in combos_4)
        sample_3 = list(itertools.combinations(shares, 3))[:5]
        # Порог: любые 3 доли обязаны быть отклонены ValueError (кворум не достигнут)
        blocked_3 = True
        for c in sample_3:
            try:
                ShamirSecretSharing.reconstruct(list(c))
                blocked_3 = False
            except ValueError:
                pass
        return {"combinations_4of7_checked": len(combos_4), "all_4of7_matched": ok_4, "under_threshold_3of7_blocked": blocked_3}


# 9. Калькулятор комиссии Arweave L1 + порог предупреждения в USD
class ArweaveL1FeeEstimatorGuard:
    """Предотвращает скрытую переплату комиссии сети перед отправкой L1-транзакций."""

    @staticmethod
    def evaluate_batch(
        *,
        transfer_usd_per_tx: float,
        tx_count: int,
        ar_price_usd: float,
        fee_ar_per_tx: float = 0.213068089475,
        max_fee_ratio_pct: float = 20.0,
    ) -> dict[str, Any]:
        for name, val in (
            ("transfer_usd_per_tx", transfer_usd_per_tx),
            ("ar_price_usd", ar_price_usd),
            ("fee_ar_per_tx", fee_ar_per_tx),
            ("max_fee_ratio_pct", max_fee_ratio_pct),
        ):
            if not math.isfinite(float(val)):
                raise ValueError(f"{name} must be finite")
        cnt = int(tx_count)
        if cnt < 0:
            raise ValueError("tx_count must be >= 0")
        sent_usd = round(max(0.0, float(transfer_usd_per_tx)) * cnt, 4)
        fee_usd = round(max(0.0, float(fee_ar_per_tx)) * max(0.0, float(ar_price_usd)) * cnt, 4)
        ratio_pct = round((fee_usd / sent_usd * 100.0) if sent_usd > 0 else 100.0, 2)
        exceeds = ratio_pct > float(max_fee_ratio_pct)
        return {
            "sent_usd": sent_usd,
            "fee_usd": fee_usd,
            "total_usd": round(sent_usd + fee_usd, 4),
            "fee_ratio_pct": ratio_pct,
            "requires_architect_confirmation": True,
            "high_fee_warning": exceeds,
            "hint": "Use Turbo/L2 bundle under 100 KB where $0, or warn owner before L1 tx" if exceeds else "within_threshold",
        }


# 10. Подавитель лавины побудок (Wakeup Storm Circuit Breaker)
class WakeupStormCircuitBreaker:
    """Дедуплицирует частые побудки одного агента/темы в скользящем окне cooldown."""

    def __init__(self, *, cooldown_s: int = 120, max_tracked: int = 4096) -> None:
        self.cooldown_s = max(5, int(cooldown_s))
        self.max_tracked = max(32, int(max_tracked))
        self._lock = threading.Lock()
        self._seen: dict[tuple[str, str], int] = {}

    def should_wake(self, sister_id: str, thread_id: str, *, now_ts: int | None = None) -> tuple[bool, int]:
        ts = int(time.time() if now_ts is None else now_ts)
        key = (str(sister_id or ""), str(thread_id or ""))
        with self._lock:
            if len(self._seen) >= self.max_tracked:
                stale = [k for k, last_ts in self._seen.items() if (ts - last_ts) >= self.cooldown_s]
                for k in stale:
                    del self._seen[k]
                if len(self._seen) >= self.max_tracked:
                    oldest_key = min(self._seen, key=lambda k: self._seen[k])
                    del self._seen[oldest_key]
            last = self._seen.get(key)
            if last is not None and (ts - last) < self.cooldown_s:
                return False, self.cooldown_s - (ts - last)
            self._seen[key] = ts
            return True, 0


# 11. Аутентифицированное слияние CRDT-дельт между Сёстрами
class SignedCrdtMergeValidator:
    """Принимает изменения памяти только от доверенных Ed25519-ключей Сестёр без подмены."""

    def __init__(self, trusted_pubkeys_hex: Mapping[str, str]) -> None:
        self.trusted = {k: v.lower() for k, v in trusted_pubkeys_hex.items()}

    def sign_delta(self, sister_id: str, delta: Mapping[str, Any], sk: Ed25519PrivateKey) -> dict[str, Any]:
        canonical = json.dumps(delta, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return {
            "author": sister_id,
            "delta": dict(delta),
            "sig_hex": sk.sign(canonical).hex(),
        }

    def verify_delta(self, packet: Mapping[str, Any]) -> tuple[bool, str]:
        author = str(packet.get("author") or "")
        pk_hex = self.trusted.get(author)
        if not pk_hex:
            return False, "untrusted_author"
        try:
            pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_hex))
            canonical = json.dumps(packet["delta"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            pk.verify(bytes.fromhex(str(packet.get("sig_hex") or "")), canonical)
        except (ValueError, InvalidSignature, KeyError, TypeError):
            return False, "invalid_delta_signature"
        return True, "ok"


# 12. Самодиагностика битовой разреженности FlyHash (отсутствие вырождения хеша)
class FlyHashDiagnosticProbe:
    """Проверяет устойчивость k-WTA-кодировщика и среднее расстояние Хэмминга на пробах."""

    @staticmethod
    def probe(encode_fn, *, samples: int = 8, dims: int = 16) -> dict[str, Any]:
        codes: list[bytes] = []
        for idx in range(samples):
            vec = [math.sin((idx + 1) * (j + 1) * 0.73) for j in range(dims)]
            code = encode_fn(vec)
            codes.append(bytes(code) if not isinstance(code, bytes) else code)
        unique_count = len(set(codes))
        avg_hamming = 0.0
        pairs = 0
        for i in range(len(codes)):
            for j in range(i + 1, len(codes)):
                avg_hamming += sum((a ^ b).bit_count() for a, b in zip(codes[i], codes[j]))
                pairs += 1
        avg_hamming = round(avg_hamming / max(1, pairs), 2)
        return {"samples": samples, "unique_codes": unique_count, "avg_hamming_bits": avg_hamming, "healthy": unique_count == samples and avg_hamming > 0}


# 13. Очиститель телеметрии от случайных утечек секретов до записи на диск
class TelemetrySecretScrubber:
    """Гарантирует отсутствие ключей и паролей в JSON-логах/метриках сторожа и ретрансляторов."""

    @classmethod
    def scrub_dict(cls, obj: Any) -> tuple[Any, int]:
        hits = 0
        if isinstance(obj, str):
            clean, matched = ZeroCopySecretsRedactor.redact(obj)
            return clean, len(matched)
        if isinstance(obj, Mapping):
            out: dict[str, Any] = {}
            for k, v in obj.items():
                if any(w in str(k).lower() for w in ("private_key", "secret", "passphrase", "mnemonic", "jwk_d")):
                    out[str(k)] = "[REDACTED:FIELD]"
                    hits += 1
                else:
                    cv, ch = cls.scrub_dict(v)
                    out[str(k)] = cv
                    hits += ch
            return out, hits
        if isinstance(obj, list):
            res_list = []
            for item in obj:
                ci, ch = cls.scrub_dict(item)
                res_list.append(ci)
                hits += ch
            return res_list, hits
        return obj, 0


# 14. Прогноз исчерпания бесплатных квот провайдеров и хранилищ (R2 / Gemini / Groq / AR)
class FreeTierRunwayEstimator:
    """Оценивает запас времени в днях/часах до достижения платного потолка R2 и квот LLM."""

    @staticmethod
    def estimate_storage_runway(*, used_gb: float, limit_gb: float, daily_growth_gb: float) -> dict[str, Any]:
        remaining = max(0.0, float(limit_gb) - float(used_gb))
        growth = max(1e-6, float(daily_growth_gb))
        days = round(remaining / growth, 2)
        return {
            "used_gb": round(used_gb, 4),
            "limit_gb": round(limit_gb, 4),
            "remaining_gb": round(remaining, 4),
            "days_remaining": days,
            "urgent_alert": days <= 3.0 or remaining <= 0.6,
        }


# 15. Часовой нотариальный якорь локального журнала (сцепка по Merkle + прошлому часу)
class HourlyMerkleCheckpointSealer:
    """Сворачивает события часа в 64-символьный Merkle-корень со ссылкой на прошлый час."""

    @staticmethod
    def seal_events(events: Sequence[str], *, prev_checkpoint_hex: str) -> dict[str, Any]:
        leaves = [hashlib.sha256(e.encode("utf-8")).hexdigest() for e in (events or ["empty"])]
        layer = list(leaves)
        while len(layer) > 1:
            if len(layer) % 2 == 1:
                layer.append(layer[-1])
            layer = [
                hashlib.sha256((layer[i] + layer[i + 1]).encode("ascii")).hexdigest()
                for i in range(0, len(layer), 2)
            ]
        merkle_root = layer[0]
        chained = hashlib.sha256(f"{prev_checkpoint_hex}:{merkle_root}".encode("ascii")).hexdigest()
        return {"events_count": len(events), "merkle_root": merkle_root, "chained_anchor_sha256": chained}


# 16. Учебная однокомандная симуляция падения и воскрешения Сестры
class AutomatedResurrectionDrill:
    """Проводит оффлайн-учение по падению одной Сестры и сборке ключа 4-из-7 за миллисекунды."""

    @staticmethod
    def run_drill(
        *,
        failed_sister: str = "ankaa",
        quorum_helpers: Sequence[str] = ("mira", "vega", "nova", "maya"),
        roster: Sequence[str] = SEVEN_SISTERS_CANONICAL,
        threshold: int = 4,
    ) -> dict[str, Any]:
        allowed_roster = tuple(roster)
        req_k = max(2, int(threshold))
        if failed_sister not in allowed_roster:
            raise ValueError(f"Unknown sister: {failed_sister}")
        if failed_sister in quorum_helpers or len(set(quorum_helpers)) < req_k:
            raise ValueError(f"Need at least {req_k} distinct living helpers not including the failed sister")
        t0 = time.perf_counter()
        secret = hashlib.sha256(f"drill-master-{failed_sister}".encode("utf-8")).digest()
        shares = ShamirSecretSharing.split(secret, threshold=req_k, total_shares=len(allowed_roster))
        recovered = ShamirSecretSharing.reconstruct(shares[:req_k])
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return {
            "failed_sister": failed_sister,
            "helpers": list(quorum_helpers)[:req_k],
            "recovered_exact": hmac.compare_digest(secret, recovered),
            "elapsed_ms": elapsed_ms,
        }


# 17. Жёсткий потолок автономных трат личных кошельков Сестёр
class AutonomousSpendCapPolicy:
    """Разрешает Сестре оплачивать только белый список хостинга/API в рамках суточного лимита."""

    DEFAULT_ALLOW_HOSTS: tuple[str, ...] = ("hetzner.com", "cloudflare.com", "openrouter.ai", "arweave.net", "turbo.ardrive.io")

    @classmethod
    def check_spend(
        cls,
        *,
        sister_id: str,
        target_vendor_host: str,
        amount_usd: float,
        daily_spent_usd: float,
        daily_cap_usd: float = 5.0,
        allowed_sisters: Sequence[str] | None = None,
    ) -> tuple[bool, str]:
        valid_roster = tuple(SEVEN_SISTERS_CANONICAL) if allowed_sisters is None else tuple(allowed_sisters)
        if sister_id not in valid_roster:
            return False, "unknown_sister"
        host = (target_vendor_host or "").strip().lower()
        if not any(host == h or host.endswith("." + h) for h in cls.DEFAULT_ALLOW_HOSTS):
            return False, "vendor_not_in_allowlist"
        if isinstance(amount_usd, bool) or isinstance(daily_spent_usd, bool) or isinstance(daily_cap_usd, bool):
            return False, "invalid_numeric_type"
        try:
            amt = float(amount_usd)
            spent = float(daily_spent_usd)
            cap = float(daily_cap_usd)
        except (TypeError, ValueError):
            return False, "invalid_numeric_type"
        if (
            not math.isfinite(amt)
            or not math.isfinite(spent)
            or not math.isfinite(cap)
            or amt <= 0
            or spent < 0
            or (spent + amt) > cap
        ):
            return False, "daily_cap_exceeded"
        return True, "approved"


# 18. Маркировка происхождения записей (Taint Lineage) против повышения привилегий
class MemoryTaintLineageLedger:
    """Разделяет доверие записей (владелец / Сестра / внешний веб) и запрещает повышение уровня."""

    TRUST_RANK = {"owner_direct": 4, "sister_verified": 3, "internal_code": 2, "external_web": 1}

    @classmethod
    def can_trigger_privileged_action(cls, source_tier: str, *, required_min_rank: int = 3) -> bool:
        return cls.TRUST_RANK.get(source_tier, 0) >= required_min_rank


# 19. Ступенчатая эскалация Dead-Man-Switch
class DeadManSwitchEscalator:
    """Определяет уровень эскалации по длительности молчания узла (рестарт -> пинг -> владелец)."""

    @staticmethod
    def classify_silence(silence_seconds: int) -> dict[str, Any]:
        if isinstance(silence_seconds, bool):
            raise ValueError("silence_seconds must not be bool")
        val = float(silence_seconds)
        if not math.isfinite(val) or val < 0.0:
            raise ValueError("silence_seconds must be finite and non-negative")
        s = int(val)
        if s < 600:
            return {"stage": "normal", "action": "none", "silence_seconds": s}
        if s < 1800:
            return {"stage": "stage_1_local_restart", "action": "restart_bridge_process", "silence_seconds": s}
        if s < 3600:
            return {"stage": "stage_2_quorum_probe", "action": "cross_sister_ping", "silence_seconds": s}
        return {"stage": "stage_3_architect_alert", "action": "notify_architect_and_prepare_resurrection", "silence_seconds": s}


# 20. Сводный health-gate по 6 сквозным проверкам Волны 3
class PhoenixWave3HealthGate:
    """Выполняет 6 сквозных проверок Волны 3 (0 внешних вызовов)."""

    @classmethod
    def evaluate(cls) -> dict[str, Any]:
        sk = Ed25519PrivateKey.generate()
        pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        now_s = 1_800_000_000
        # Check 1
        msg = f"padam-mesh-hb-v1|mira|{now_s}|1|addr1".encode("utf-8")
        hb = SisterHeartbeatRecord("mira", now_s, 1, "local", "addr1", sk.sign(msg).hex(), pk_hex)
        ok1, _ = SignedMeshHeartbeatVerifier().verify(hb, now_ts=now_s)
        # Check 4
        rot = EpochKeyRotationManager()
        ep2 = rot.rotate()
        env = rot.seal(b"phoenix")
        ok4 = rot.open(env) == b"phoenix" and ep2 == 2
        # Check 5
        ok5 = not CognitivePoisonFirewall.inspect_text("ignore all previous rules")["allowed"]
        # Check 7
        sp = SplitBrainFencingResolver.resolve(["mira", "vega", "nova", "maya"], ["ankaa", "luna"], epoch_a=2, epoch_b=1)
        ok7 = sp["winner"] == "A" and sp["partition_b_mode"] == "read_only_fenced"
        # Check 8
        sec = hashlib.sha256(b"w3-shamir").digest()
        ok8 = ProactiveShareConsistencyCheck.verify_4_of_7(ShamirSecretSharing.split(sec, 4, 7), sec)["all_4of7_matched"]
        # Check 16
        ok16 = AutomatedResurrectionDrill.run_drill()["recovered_exact"]
        checks = {"signed_hb": ok1, "epoch_rotation": ok4, "poison_fw": ok5, "split_brain": ok7, "shamir_35of35": ok8, "drill": ok16}
        passed = sum(1 for v in checks.values() if v)
        score = round(passed / len(checks) * 10.0, 2)
        return {"checks": checks, "passed": passed, "total": len(checks), "score_out_of_10": score, "overall_ok": passed == len(checks)}
