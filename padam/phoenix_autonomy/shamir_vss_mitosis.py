# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Продвинутая пороговая криптография Семьи Фениксов: Шамир GF(2^8), Proactive Refresh, Митоз и Feldman VSS.

Расширяет базовый `padam.shamir` четырьмя механизмами живучести:
1. `PhoenixShard` — паспорт-строка доли ключа с номером эпохи и 32-битной контрольной суммой SHA-256.
2. `ProactiveSecretRefresh` — смена коэффициентов полинома над GF(2^8) через нулевые поправки delta(0)=0
   без реконструкции мастер-ключа в одной точке (блокирует смешение старых и новых шардов).
3. `PhoenixMitosisProtocol` — распределённое рождение новой Сестры с повышением порога (k-из-N -> k+1-из-N+1)
   без раскрытия секрета через вычисление Лагранжа L_i(N+1) и повышение степени полинома.
4. `FeldmanVSS` — проверяемое разделение секрета в группе RFC 3526 MODP (g^{y_i} == prod(C_m^{i^m}) mod P),
   мгновенно выявляющее византийскую подмену («отравленный шард») скомпрометированного узла.
"""
from __future__ import annotations

import base64
import functools
import hashlib
import hmac
import json
import os
import secrets
import threading
from dataclasses import dataclass
from typing import Any, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

AES_POLY = 0x11B

# 2048-битная безопасная простая группа MODP (RFC 3526, Group 14) для проверяемых обязательств Фельдмана.
_MODP_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
_MODP_Q = (_MODP_P - 1) // 2
_MODP_G = 2


@functools.lru_cache(maxsize=4096)
def _is_valid_modp_subgroup_point(c: int) -> bool:
    """Кэшированная проверка принадлежности подгруппе порядка Q (исключает элементы порядка 2)."""
    return isinstance(c, int) and not isinstance(c, bool) and 1 <= c < _MODP_P and pow(c, _MODP_Q, _MODP_P) == 1


class GF256:
    """Табличная арифметика конечного поля Галуа GF(2^8) с неприводимым полиномом 0x11B."""

    EXP = [0] * 512
    LOG = [0] * 256
    _ready = False

    @classmethod
    def _ensure_tables(cls) -> None:
        if cls._ready:
            return
        x = 1
        for i in range(255):
            cls.EXP[i] = x
            cls.LOG[x] = i
            x_2 = (x << 1) ^ (AES_POLY if (x & 0x80) else 0)
            x = x_2 ^ x
        for i in range(255, 512):
            cls.EXP[i] = cls.EXP[i - 255]
        cls._ready = True

    @classmethod
    def mul(cls, a: int, b: int) -> int:
        cls._ensure_tables()
        if a == 0 or b == 0:
            return 0
        return cls.EXP[cls.LOG[a] + cls.LOG[b]]

    @classmethod
    def div(cls, a: int, b: int) -> int:
        cls._ensure_tables()
        if b == 0:
            raise ZeroDivisionError("Division by zero in GF(2^8)")
        if a == 0:
            return 0
        return cls.EXP[(cls.LOG[a] - cls.LOG[b] + 255) % 255]


GF256._ensure_tables()


@dataclass(frozen=True)
class PhoenixShard:
    """Доля ключа (шард) Семьи Фениксов с номером эпохи, порогом и проверкой целостности."""

    index: int
    threshold: int
    payload: bytes
    epoch: int = 1

    def to_passport_string(self) -> str:
        """Кодирует долю в строку `PHOENIX-SHARD-v2:<epoch>:<index>:<threshold>:<b64>`."""
        header = self.epoch.to_bytes(4, "big") + bytes([self.index, self.threshold])
        body = header + self.payload
        checksum = hashlib.sha256(body).digest()[:4]
        encoded = base64.urlsafe_b64encode(body + checksum).decode("ascii")
        return f"PHOENIX-SHARD-v2:{self.epoch}:{self.index}:{self.threshold}:{encoded}"

    @classmethod
    def from_passport_string(cls, shard_str: str) -> "PhoenixShard":
        """Декодирует строку шарда и проверяет заголовок + 32-битный SHA-256 чексум."""
        parts = shard_str.strip().split(":")
        if len(parts) != 5 or parts[0] != "PHOENIX-SHARD-v2":
            raise ValueError("Invalid Phoenix shard format (expected PHOENIX-SHARD-v2)")
        raw = base64.urlsafe_b64decode(parts[4].encode("ascii"))
        if len(raw) < 11:
            raise ValueError("Truncated Phoenix shard")
        body, checksum = raw[:-4], raw[-4:]
        if hashlib.sha256(body).digest()[:4] != checksum:
            raise ValueError(f"Checksum mismatch in shard #{parts[2]}")
        epoch = int.from_bytes(body[:4], "big")
        index, threshold = body[4], body[5]
        if epoch != int(parts[1]) or index != int(parts[2]) or threshold != int(parts[3]):
            raise ValueError("Shard header metadata tampering detected")
        if not (1 <= index <= 255) or not (2 <= threshold <= 255):
            raise ValueError("Invalid Phoenix shard index or threshold")
        return cls(index=index, threshold=threshold, payload=body[6:], epoch=epoch)


class ShamirSecretSharing:
    """Пороговое разделение и восстановление секрета произвольной длины над GF(2^8)."""

    @staticmethod
    def split(secret: bytes, threshold: int, total_shares: int, *, epoch: int = 1) -> list[PhoenixShard]:
        if not (2 <= threshold <= total_shares <= 255):
            raise ValueError("Constraints: 2 <= threshold <= total_shares <= 255")
        if not secret:
            raise ValueError("Secret must not be empty")
        secret_len = len(secret)
        coeffs = [os.urandom(secret_len) for _ in range(threshold - 1)]
        shards: list[PhoenixShard] = []
        for x in range(1, total_shares + 1):
            y_bytes = bytearray(secret_len)
            for b_idx in range(secret_len):
                acc = 0
                for deg in range(threshold - 2, -1, -1):
                    acc = GF256.mul(acc, x) ^ coeffs[deg][b_idx]
                y_bytes[b_idx] = GF256.mul(acc, x) ^ secret[b_idx]
            shards.append(PhoenixShard(index=x, threshold=threshold, payload=bytes(y_bytes), epoch=epoch))
        return shards

    @staticmethod
    def reconstruct(shards: list[PhoenixShard]) -> bytes:
        if not shards:
            raise ValueError("No shards provided")
        epoch = shards[0].epoch
        threshold = int(shards[0].threshold)
        secret_len = len(shards[0].payload)
        if not (2 <= threshold <= 255):
            raise ValueError(f"Invalid shard threshold: {threshold}")
        if secret_len <= 0:
            raise ValueError("Shard payload must not be empty")
        unique: dict[int, PhoenixShard] = {}
        for s in shards:
            if s.index < 1 or s.index > 255:
                raise ValueError(f"Invalid shard index (must be 1..255): {s.index}")
            if s.epoch != epoch:
                raise ValueError(f"Mixed shard epochs detected: {s.epoch} != {epoch}")
            if s.threshold != threshold or len(s.payload) != secret_len:
                raise ValueError("Inconsistent shard metadata or payload length")
            if s.index in unique:
                if not hmac.compare_digest(unique[s.index].payload, s.payload):
                    raise ValueError(f"Conflicting duplicate shard index: {s.index}")
                continue
            unique[s.index] = s
        if len(unique) < threshold:
            raise ValueError(f"Quorum not reached: need {threshold} shards, got {len(unique)}")
        selected = list(unique.values())[:threshold]
        xs = [s.index for s in selected]
        lagrange: list[int] = []
        for i, x_i in enumerate(xs):
            num, den = 1, 1
            for j, x_j in enumerate(xs):
                if i != j:
                    num = GF256.mul(num, x_j)
                    den = GF256.mul(den, x_i ^ x_j)
            lagrange.append(GF256.div(num, den))
        recovered = bytearray(secret_len)
        try:
            for b_idx in range(secret_len):
                val = 0
                for i, shard in enumerate(selected):
                    val ^= GF256.mul(shard.payload[b_idx], lagrange[i])
                recovered[b_idx] = val
            return bytes(recovered)
        finally:
            for z_i in range(len(recovered)):
                recovered[z_i] = 0


class ProactiveSecretRefresh:
    """Проактивное обновление шардов (Proactive Secret Sharing) без раскрытия исходного секрета."""

    @staticmethod
    def generate_zero_hole_deltas(secret_len: int, threshold: int, total_shares: int) -> dict[int, bytes]:
        if not (2 <= threshold <= total_shares <= 255):
            raise ValueError("Invalid threshold or total_shares")
        coeffs = [os.urandom(secret_len) for _ in range(threshold - 1)]
        deltas: dict[int, bytes] = {}
        for x in range(1, total_shares + 1):
            y_delta = bytearray(secret_len)
            for b_idx in range(secret_len):
                acc = 0
                for deg in range(threshold - 2, -1, -1):
                    acc = GF256.mul(acc, x) ^ coeffs[deg][b_idx]
                y_delta[b_idx] = GF256.mul(acc, x)
            deltas[x] = bytes(y_delta)
        return deltas

    @staticmethod
    def apply_deltas_to_shard(
        old_shard: PhoenixShard,
        incoming_deltas: list[bytes],
        *,
        new_epoch: int | None = None,
    ) -> PhoenixShard:
        if not incoming_deltas:
            raise ValueError("incoming_deltas must not be empty")
        target_ep = old_shard.epoch + 1 if new_epoch is None else int(new_epoch)
        if target_ep <= old_shard.epoch:
            raise ValueError("new_epoch must exceed old_shard.epoch")
        secret_len = len(old_shard.payload)
        updated = bytearray(old_shard.payload)
        try:
            for delta in incoming_deltas:
                if len(delta) != secret_len:
                    raise ValueError("Delta length mismatch")
                for i in range(secret_len):
                    updated[i] ^= delta[i]
            payload_out = bytes(updated)
        finally:
            for i in range(len(updated)):
                updated[i] = 0
        return PhoenixShard(
            index=old_shard.index,
            threshold=old_shard.threshold,
            payload=payload_out,
            epoch=target_ep,
        )


class PhoenixMitosisProtocol:
    """Протокол автономного расширения Семьи (например, с 4-из-8 до 5-из-9) без сборки ключа."""

    @staticmethod
    def compute_lagrange_at_target(xs: list[int], target_x: int) -> list[int]:
        coeffs: list[int] = []
        for i, x_i in enumerate(xs):
            num, den = 1, 1
            for j, x_j in enumerate(xs):
                if i != j:
                    num = GF256.mul(num, target_x ^ x_j)
                    den = GF256.mul(den, x_i ^ x_j)
            coeffs.append(GF256.div(num, den))
        return coeffs

    @classmethod
    def prepare_seed_for_new_sister(
        cls,
        quorum_shards: list[PhoenixShard],
        *,
        new_sister_index: int,
    ) -> bytes:
        if not quorum_shards:
            raise ValueError("quorum_shards must not be empty")
        if not 1 <= int(new_sister_index) <= 255:
            # Точка 0 — это сам секрет: вычислить её здесь значило бы раскрыть мастер-ключ.
            raise ValueError("new_sister_index must be between 1 and 255")
        ref_epoch = quorum_shards[0].epoch
        k = int(quorum_shards[0].threshold)
        secret_len = len(quorum_shards[0].payload)
        if not (2 <= k <= 255) or secret_len <= 0:
            raise ValueError("Invalid shard metadata in quorum_shards")
        unique: dict[int, PhoenixShard] = {}
        for s in quorum_shards:
            if not (1 <= s.index <= 255):
                raise ValueError(f"Invalid shard index: {s.index}")
            if s.epoch != ref_epoch or s.threshold != k or len(s.payload) != secret_len:
                raise ValueError("Mismatched shard epoch, threshold, or payload length in mitosis quorum")
            if s.index in unique:
                raise ValueError(f"Duplicate shard index in prepare_seed_for_new_sister: {s.index}")
            unique[s.index] = s
        if len(unique) < k:
            raise ValueError(f"Need >= {k} unique shards to derive point for sister #{new_sister_index}")
        selected = list(unique.values())[:k]
        xs = [s.index for s in selected]
        l_target = cls.compute_lagrange_at_target(xs, new_sister_index)
        base_y = bytearray(secret_len)
        for b_idx in range(secret_len):
            acc = 0
            for i, shard in enumerate(selected):
                acc ^= GF256.mul(shard.payload[b_idx], l_target[i])
            base_y[b_idx] = acc
        return bytes(base_y)

    @staticmethod
    def generate_degree_elevation_deltas(
        secret_len: int,
        *,
        new_threshold: int,
        new_total_shares: int,
    ) -> dict[int, bytes]:
        return ProactiveSecretRefresh.generate_zero_hole_deltas(secret_len, new_threshold, new_total_shares)

    @staticmethod
    def finalize_new_epoch_shard(
        *,
        sister_index: int,
        base_payload: bytes,
        incoming_deltas: list[bytes],
        new_threshold: int,
        new_epoch: int,
    ) -> PhoenixShard:
        idx = int(sister_index)
        thresh = int(new_threshold)
        ep = int(new_epoch)
        if not (1 <= idx <= 255):
            raise ValueError("sister_index must be between 1 and 255")
        if not (2 <= thresh <= 255):
            raise ValueError("new_threshold must be between 2 and 255")
        if ep < 1:
            raise ValueError("new_epoch must be >= 1")
        if not base_payload:
            raise ValueError("base_payload must not be empty")
        if not incoming_deltas:
            raise ValueError("incoming_deltas must not be empty")
        updated = bytearray(base_payload)
        seen_deltas: set[bytes] = set()
        try:
            for delta in incoming_deltas:
                if len(delta) != len(updated):
                    raise ValueError("Mitosis delta length mismatch")
                d_bytes = bytes(delta)
                if d_bytes in seen_deltas and any(b != 0 for b in d_bytes):
                    raise ValueError("Duplicate non-zero mitosis delta detected")
                seen_deltas.add(d_bytes)
                for i in range(len(updated)):
                    updated[i] ^= d_bytes[i]
            payload_out = bytes(updated)
        finally:
            for i in range(len(updated)):
                updated[i] = 0
        return PhoenixShard(
            index=idx,
            threshold=thresh,
            payload=payload_out,
            epoch=ep,
        )

    @classmethod
    def verify_gf256_quorum_consistency(
        cls,
        shards: Sequence[PhoenixShard],
    ) -> dict[str, Any]:
        """Проверяет математическую согласованность GF(2^8)-долей без сборки секрета в x=0."""
        if not shards:
            raise ValueError("shards must not be empty")
        ref_epoch = int(shards[0].epoch)
        k = int(shards[0].threshold)
        secret_len = len(shards[0].payload)
        if not (2 <= k <= 255) or secret_len <= 0:
            raise ValueError("Invalid shard metadata")
        unique: dict[int, PhoenixShard] = {}
        conflicts: list[int] = []
        for s in shards:
            if not (1 <= s.index <= 255) or int(s.epoch) != ref_epoch or int(s.threshold) != k or len(s.payload) != secret_len:
                raise ValueError("Mismatched shard metadata in GF(2^8) consistency check")
            if s.index in unique:
                if not hmac.compare_digest(unique[s.index].payload, s.payload):
                    conflicts.append(int(s.index))
                continue
            unique[s.index] = s
        if conflicts:
            return {
                "ok": False,
                "reason": "conflicting_duplicate_index",
                "conflicting_indexes": sorted(set(conflicts)),
                "checked_extra_shards": 0,
            }
        ordered = list(unique.values())
        if len(ordered) < k:
            return {
                "ok": False,
                "reason": "insufficient_unique_shards",
                "unique_shards": len(ordered),
                "required_threshold": k,
                "checked_extra_shards": 0,
            }
        basis = ordered[:k]
        mismatched: list[int] = []
        for extra in ordered[k:]:
            derived = bytearray(cls.prepare_seed_for_new_sister(basis, new_sister_index=extra.index))
            try:
                if not hmac.compare_digest(derived, extra.payload):
                    mismatched.append(int(extra.index))
            finally:
                for i in range(len(derived)):
                    derived[i] = 0
        return {
            "ok": len(mismatched) == 0,
            "reason": "ok" if not mismatched else "inconsistent_extra_shards",
            "epoch": ref_epoch,
            "threshold": k,
            "unique_shards": len(ordered),
            "checked_extra_shards": len(ordered) - k,
            "mismatched_indexes": mismatched,
        }


@dataclass(frozen=True)
class VerifiableShard:
    """Доля проверяемого разделения секрета Фельдмана с криптографическими обязательствами."""

    index: int
    share_value: int
    commitments: tuple[int, ...]
    secret_len: int = 32
    epoch: int = 1

    def to_passport_dict(self) -> dict[str, object]:
        """Сериализует проверяемый шард в канонический словарь для конвертов и веб-верификатора."""
        return {
            "schema": "PHOENIX-FELDMAN-SHARD-v1",
            "index": int(self.index),
            "epoch": int(self.epoch),
            "threshold": len(self.commitments),
            "secret_len": int(self.secret_len),
            "share_hex": hex(self.share_value)[2:],
            "commitments_hex": [hex(c)[2:] for c in self.commitments],
        }

    def to_passport_string(self) -> str:
        """Кодирует проверяемый шард в самопроверяемую строку PHOENIX-VSS-v1."""
        raw = json.dumps(self.to_passport_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        checksum = hashlib.sha256(raw).hexdigest()[:8]
        b64 = base64.urlsafe_b64encode(raw).decode("ascii")
        return f"PHOENIX-VSS-v1:{self.epoch}:{self.index}:{len(self.commitments)}:{checksum}:{b64}"

    @classmethod
    def from_passport_string(cls, passport: str) -> "VerifiableShard":
        """Восстанавливает проверяемый шард и валидирует контрольную сумму."""
        raw_passport = str(passport or "").strip()
        if len(raw_passport) > 16384:
            raise ValueError("Feldman VSS passport exceeds maximum allowed length")
        parts = raw_passport.split(":")
        if len(parts) != 6 or parts[0] != "PHOENIX-VSS-v1":
            raise ValueError("Invalid Feldman VSS passport format")
        _, ep_s, idx_s, thr_s, checksum, b64 = parts
        raw = base64.urlsafe_b64decode(b64.encode("ascii"))
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest()[:8], checksum):
            raise ValueError("Feldman VSS passport checksum mismatch")
        obj = json.loads(raw.decode("utf-8"))
        idx = int(obj["index"])
        ep = int(obj["epoch"])
        thr = int(obj["threshold"])
        sec_len = int(obj["secret_len"])
        commitments = tuple(int(c, 16) for c in obj["commitments_hex"])
        if ep != int(ep_s) or idx != int(idx_s) or thr != int(thr_s):
            raise ValueError("Feldman VSS passport header tampering detected")
        if not (1 <= idx <= 255) or not (2 <= len(commitments) <= 255) or thr != len(commitments) or not (1 <= sec_len <= 240):
            raise ValueError("Invalid Feldman VSS shard metadata")
        share_val = int(obj["share_hex"], 16)
        if not (0 <= share_val < _MODP_Q):
            raise ValueError("Feldman VSS share_value out of subgroup range")
        return cls(
            index=idx,
            share_value=share_val,
            commitments=commitments,
            secret_len=sec_len,
            epoch=ep,
        )


@dataclass(frozen=True)
class VerifiableRefreshPackage:
    """Пакет нулевого обновления (Proactive Refresh / Mitosis) для проверки обязательств без раскрытия секрета."""

    sender_index: int
    target_threshold: int
    deltas_by_index: dict[int, int]
    delta_commitments: tuple[int, ...]  # (D_1, ..., D_{t-1}) без C_0, т.к. delta(0) == 0


@dataclass(frozen=True)
class MitosisMandate:
    """Ed25519-подписанный мандат кворума на изменение порога/состава Сестёр при митозе."""

    from_epoch: int
    to_epoch: int
    old_threshold: int
    new_threshold: int
    new_total_shares: int
    root_commitment_hex: str
    signer_pubkey_hex: str
    signature_hex: str
    quorum_signatures: tuple[tuple[str, str], ...] = ()
    target_sister_id: str = ""


class FeldmanVSS:
    """Проверяемое разделение секрета Фельдмана (устойчивое к византийской подмене долей)."""

    @staticmethod
    def split_verifiable(
        secret_bytes: bytes,
        threshold: int,
        total_shares: int,
        *,
        epoch: int = 1,
    ) -> list[VerifiableShard]:
        if not (2 <= threshold <= total_shares <= 255):
            raise ValueError("Require 2 <= threshold <= total_shares <= 255")
        if not secret_bytes or len(secret_bytes) > 240:
            raise ValueError("FeldmanVSS scalar secret must be 1..240 bytes (< group order Q)")
        secret_int = int.from_bytes(secret_bytes, "big")
        if secret_int >= _MODP_Q:
            raise ValueError("Secret integer exceeds MODP subgroup order Q")
        coeffs = [secret_int] + [secrets.randbelow(_MODP_Q - 1) + 1 for _ in range(threshold - 1)]
        commitments = tuple(pow(_MODP_G, a_m, _MODP_P) for a_m in coeffs)
        shards: list[VerifiableShard] = []
        for x in range(1, total_shares + 1):
            y = 0
            for deg in range(threshold - 1, -1, -1):
                y = (y * x + coeffs[deg]) % _MODP_Q
            shards.append(
                VerifiableShard(
                    index=x,
                    share_value=y,
                    commitments=commitments,
                    secret_len=len(secret_bytes),
                    epoch=epoch,
                )
            )
        return shards

    @staticmethod
    def _valid_subgroup_commitment(c: int) -> bool:
        """Проверяет, что обязательство принадлежит безопасной подгруппе порядка Q (исключает элементы порядка 2)."""
        return _is_valid_modp_subgroup_point(c)

    @classmethod
    def verify_shard(cls, shard: VerifiableShard) -> bool:
        """Математически проверяет g^{y_i} == prod(C_m^{i^m}) mod P и подгруппу порядка Q без раскрытия секрета."""
        x = shard.index
        if isinstance(x, bool) or not isinstance(x, int) or not (1 <= x <= 255):
            return False
        if not shard.commitments or len(shard.commitments) < 2 or len(shard.commitments) > 255:
            return False
        if isinstance(shard.share_value, bool) or not isinstance(shard.share_value, int) or not (0 <= shard.share_value < _MODP_Q):
            return False
        if not all(cls._valid_subgroup_commitment(c_m) for c_m in shard.commitments):
            return False
        lhs = pow(_MODP_G, shard.share_value, _MODP_P)
        rhs = 1
        for m, c_m in enumerate(shard.commitments):
            exp = pow(x, m, _MODP_Q)
            rhs = (rhs * pow(c_m, exp, _MODP_P)) % _MODP_P
        return lhs == rhs

    @staticmethod
    def generate_zero_hole_package(
        *,
        sender_index: int,
        target_threshold: int,
        target_total_shares: int,
    ) -> VerifiableRefreshPackage:
        """Генерирует нулевой полином поправок h(x) с h(0)=0 и обязательствами Фельдмана D_1..D_{t-1}."""
        if not (2 <= target_threshold <= target_total_shares <= 255):
            raise ValueError("Require 2 <= target_threshold <= target_total_shares <= 255")
        delta_coeffs = [secrets.randbelow(_MODP_Q - 1) + 1 for _ in range(target_threshold - 1)]
        delta_commitments = tuple(pow(_MODP_G, d_m, _MODP_P) for d_m in delta_coeffs)
        deltas_by_index: dict[int, int] = {}
        for x in range(1, target_total_shares + 1):
            val = 0
            # Горнер от старшей степени к x^1, затем * x (т.к. свободный член равен 0).
            for d_m in reversed(delta_coeffs):
                val = (val * x + d_m) % _MODP_Q
            val = (val * x) % _MODP_Q
            deltas_by_index[x] = val
        return VerifiableRefreshPackage(
            sender_index=int(sender_index),
            target_threshold=int(target_threshold),
            deltas_by_index=deltas_by_index,
            delta_commitments=delta_commitments,
        )

    @classmethod
    def verify_refresh_delta(cls, pkg: VerifiableRefreshPackage, holder_index: int) -> bool:
        """Проверяет g^{delta_i} == prod_{m=1..t-1} D_m^{i^m} mod P и подгруппу порядка Q без раскрытия полинома."""
        if isinstance(holder_index, bool) or not isinstance(holder_index, int) or not (1 <= holder_index <= 255):
            return False
        if not pkg.delta_commitments or holder_index not in pkg.deltas_by_index:
            return False
        delta_val = pkg.deltas_by_index[holder_index]
        if isinstance(delta_val, bool) or not isinstance(delta_val, int) or not (0 <= delta_val < _MODP_Q):
            return False
        if not all(cls._valid_subgroup_commitment(d_m) for d_m in pkg.delta_commitments):
            return False
        lhs = pow(_MODP_G, delta_val, _MODP_P)
        rhs = 1
        for m, d_m in enumerate(pkg.delta_commitments, start=1):
            exp = pow(holder_index, m, _MODP_Q)
            rhs = (rhs * pow(d_m, exp, _MODP_P)) % _MODP_P
        return lhs == rhs

    @classmethod
    def proactive_refresh_verifiable(
        cls,
        shards: Sequence[VerifiableShard],
        *,
        new_epoch: int | None = None,
    ) -> tuple[list[VerifiableShard], list[VerifiableRefreshPackage]]:
        """Проактивно обновляет все доли и обязательства Фельдмана в новую эпоху без сборки секрета."""
        if not shards:
            raise ValueError("Shards sequence must not be empty")
        base = shards[0]
        threshold = len(base.commitments)
        if threshold < 2 or int(base.secret_len) <= 0:
            raise PermissionError("Invalid base commitments or secret_len in proactive refresh")
        target_epoch = base.epoch + 1 if new_epoch is None else int(new_epoch)
        if target_epoch <= base.epoch:
            raise ValueError("new_epoch must strictly exceed current epoch")
        seen_idx: set[int] = set()
        max_idx = 0
        for s in shards:
            if not (1 <= int(s.index) <= 255):
                raise PermissionError(f"Out-of-range shard index {s.index} in proactive refresh")
            if s.index in seen_idx:
                raise PermissionError(f"Duplicate shard index {s.index} in proactive refresh")
            seen_idx.add(s.index)
            max_idx = max(max_idx, int(s.index))
            if s.epoch != base.epoch or s.commitments != base.commitments or not cls.verify_shard(s):
                raise PermissionError("All input shards must share the same valid commitments and epoch")
        total = max(len(shards), max_idx)
        if total < threshold:
            raise PermissionError("Insufficient shards for proactive refresh threshold")

        packages = [
            cls.generate_zero_hole_package(
                sender_index=s.index,
                target_threshold=threshold,
                target_total_shares=total,
            )
            for s in shards
        ]
        # Гомоморфное обновление обязательств C'_0 = C_0, C'_m = C_m * prod_j D_{j,m} mod P.
        new_commitments: list[int] = [base.commitments[0]]
        for m in range(1, threshold):
            prod = base.commitments[m]
            for pkg in packages:
                prod = (prod * pkg.delta_commitments[m - 1]) % _MODP_P
            new_commitments.append(prod)
        new_comm_tuple = tuple(new_commitments)

        refreshed: list[VerifiableShard] = []
        for s in shards:
            y_new = s.share_value
            for pkg in packages:
                if not cls.verify_refresh_delta(pkg, s.index):
                    raise PermissionError(f"Zero-hole delta verification failed for holder {s.index}")
                y_new = (y_new + pkg.deltas_by_index[s.index]) % _MODP_Q
            refreshed.append(
                VerifiableShard(
                    index=s.index,
                    share_value=y_new,
                    commitments=new_comm_tuple,
                    secret_len=base.secret_len,
                    epoch=target_epoch,
                )
            )
        return refreshed, packages

    @classmethod
    def _build_rekey_shards_and_mandate(
        cls,
        quorum_shards: Sequence[VerifiableShard],
        *,
        new_total_shares: int,
        target_threshold: int,
        mandate_signer_sk_hex: str | None = None,
        quorum_signer_sks_hex: Sequence[str] | None = None,
        external_refresh_packages: Sequence[VerifiableRefreshPackage] | None = None,
        expected_commitments: Sequence[int] | None = None,
        new_epoch: int | None = None,
        target_sister_id: str = "",
        allow_shrink: bool = False,
    ) -> tuple[list[VerifiableShard], MitosisMandate | None]:
        if not quorum_shards:
            raise ValueError("quorum_shards must not be empty")
        expected = None if expected_commitments is None else tuple(int(c) for c in expected_commitments)
        valid_pool: list[VerifiableShard] = []
        seen_idx: dict[int, VerifiableShard] = {}
        for s in quorum_shards:
            if not (1 <= s.index <= 255) or not (expected is None or s.commitments == expected) or not cls.verify_shard(s):
                continue
            if s.index in seen_idx:
                if seen_idx[s.index].share_value != s.share_value:
                    raise PermissionError(f"Conflicting shard values for index {s.index}")
                continue
            seen_idx[s.index] = s
            valid_pool.append(s)
        if not valid_pool:
            raise PermissionError("Invalid or mismatched shard in verifiable mitosis quorum")
        base = valid_pool[0]
        old_threshold = len(base.commitments)
        if old_threshold < 2 or not (1 <= int(base.secret_len) <= 240):
            raise PermissionError("Invalid commitments threshold or secret_len in verifiable mitosis quorum")
        for s in valid_pool:
            if s.epoch != base.epoch or s.commitments != base.commitments:
                raise PermissionError("Invalid or mismatched shard in verifiable mitosis quorum")
        if len(valid_pool) < old_threshold:
            raise PermissionError("Insufficient shards for verifiable mitosis")

        if (not allow_shrink and target_threshold < old_threshold) or not (2 <= target_threshold <= new_total_shares <= 255):
            raise ValueError("Invalid target_threshold or new_total_shares for mitosis")

        selected = valid_pool[:old_threshold]
        target_epoch = base.epoch + 1 if new_epoch is None else int(new_epoch)
        if target_epoch <= base.epoch:
            raise ValueError("Mitosis target epoch must exceed current epoch")

        if allow_shrink and target_threshold < old_threshold:
            if external_refresh_packages is not None:
                raise ValueError("external_refresh_packages cannot lower threshold below old_threshold")
            raw_secret, _ = cls.audit_and_reconstruct(selected, expected_commitments=base.commitments)
            sec_buf = bytearray(raw_secret)
            try:
                new_shards = cls.split_verifiable(
                    bytes(sec_buf),
                    threshold=target_threshold,
                    total_shares=new_total_shares,
                    epoch=target_epoch,
                )
            finally:
                for z_i in range(len(sec_buf)):
                    sec_buf[z_i] = 0
            new_comm_tuple = new_shards[0].commitments
            if new_comm_tuple[0] != base.commitments[0]:
                raise PermissionError("Root commitment invariance violated during threshold shrink")
        else:
            if external_refresh_packages is not None:
                packages = list(external_refresh_packages)
                if not packages:
                    raise ValueError("external_refresh_packages must not be empty when provided")
                seen_senders: set[int] = set()
                for pkg in packages:
                    if pkg.sender_index in seen_senders:
                        raise PermissionError(f"Duplicate sender_index {pkg.sender_index} in external_refresh_packages")
                    seen_senders.add(pkg.sender_index)
                    if int(pkg.target_threshold) != target_threshold or len(pkg.delta_commitments) != target_threshold - 1:
                        raise PermissionError("Invalid external mitosis refresh package parameters")
                    for target_x in range(1, new_total_shares + 1):
                        if not cls.verify_refresh_delta(pkg, target_x):
                            raise PermissionError(f"Zero-hole delta verification failed for x={target_x}")
            else:
                packages = [
                    cls.generate_zero_hole_package(
                        sender_index=s.index,
                        target_threshold=target_threshold,
                        target_total_shares=new_total_shares,
                    )
                    for s in selected
                ]

            new_commitments: list[int] = [base.commitments[0]]
            for m in range(1, target_threshold):
                val = base.commitments[m] if m < old_threshold else 1
                for pkg in packages:
                    val = (val * pkg.delta_commitments[m - 1]) % _MODP_P
                new_commitments.append(val)
            new_comm_tuple = tuple(new_commitments)

            new_shards = []
            for target_x in range(1, new_total_shares + 1):
                y_new = 0
                for i, s_i in enumerate(selected):
                    num, den = 1, 1
                    for j, s_j in enumerate(selected):
                        if i != j:
                            num = (num * (target_x - s_j.index)) % _MODP_Q
                            den = (den * (s_i.index - s_j.index)) % _MODP_Q
                    l_ix = (num * pow(den, -1, _MODP_Q)) % _MODP_Q
                    y_new = (y_new + s_i.share_value * l_ix) % _MODP_Q
                for pkg in packages:
                    y_new = (y_new + pkg.deltas_by_index[target_x]) % _MODP_Q
                cand = VerifiableShard(
                    index=target_x,
                    share_value=y_new,
                    commitments=new_comm_tuple,
                    secret_len=base.secret_len,
                    epoch=target_epoch,
                )
                if not cls.verify_shard(cand):
                    raise PermissionError(f"Constructed mitosis shard #{target_x} failed Feldman verification")
                new_shards.append(cand)

        clean_target = str(target_sister_id or "").strip().lower()
        mandate: MitosisMandate | None = None
        signer_sks: list[str] = []
        if mandate_signer_sk_hex:
            signer_sks.append(mandate_signer_sk_hex)
        if quorum_signer_sks_hex:
            for item in quorum_signer_sks_hex:
                if item and item not in signer_sks:
                    signer_sks.append(item)
        if signer_sks:
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

            root_hex = hex(new_comm_tuple[0])[2:]
            body_obj: dict[str, Any] = {
                "schema": "phoenix-mitosis-mandate-v1",
                "from_epoch": int(base.epoch),
                "to_epoch": target_epoch,
                "old_threshold": old_threshold,
                "new_threshold": target_threshold,
                "new_total_shares": int(new_total_shares),
                "root_commitment_hex": root_hex,
            }
            if clean_target:
                body_obj["target_sister_id"] = clean_target
            body = json.dumps(body_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
            sigs: list[tuple[str, str]] = []
            for sk_h in signer_sks:
                sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk_h))
                pk_h = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
                sigs.append((pk_h, sk.sign(body).hex()))
            primary_pk_hex, primary_sig_hex = sigs[0]
            mandate = MitosisMandate(
                from_epoch=int(base.epoch),
                to_epoch=target_epoch,
                old_threshold=old_threshold,
                new_threshold=target_threshold,
                new_total_shares=int(new_total_shares),
                root_commitment_hex=root_hex,
                signer_pubkey_hex=primary_pk_hex,
                signature_hex=primary_sig_hex,
                quorum_signatures=tuple(sigs),
                target_sister_id=clean_target,
            )
        return new_shards, mandate

    @classmethod
    def mitosis_verifiable(
        cls,
        quorum_shards: Sequence[VerifiableShard],
        *,
        new_total_shares: int,
        new_threshold: int | None = None,
        mandate_signer_sk_hex: str | None = None,
        quorum_signer_sks_hex: Sequence[str] | None = None,
        external_refresh_packages: Sequence[VerifiableRefreshPackage] | None = None,
        expected_commitments: Sequence[int] | None = None,
        new_epoch: int | None = None,
        target_sister_id: str = "",
    ) -> tuple[list[VerifiableShard], MitosisMandate | None]:
        """Выполняет распределённый митоз Feldman VSS (k-из-N -> (k+1)-из-(N+1)) без сборки секрета.

        Отсеивает дубликаты индексов и византийские доли при достаточном кворуме, поддерживает
        внешние проверяемые поправки `external_refresh_packages`, target_sister_id и мультиподпись кворума.
        """
        if not quorum_shards:
            raise ValueError("quorum_shards must not be empty")
        old_threshold = len(quorum_shards[0].commitments)
        target_threshold = old_threshold + 1 if new_threshold is None else int(new_threshold)
        return cls._build_rekey_shards_and_mandate(
            quorum_shards,
            new_total_shares=int(new_total_shares),
            target_threshold=target_threshold,
            mandate_signer_sk_hex=mandate_signer_sk_hex,
            quorum_signer_sks_hex=quorum_signer_sks_hex,
            external_refresh_packages=external_refresh_packages,
            expected_commitments=expected_commitments,
            new_epoch=new_epoch,
            target_sister_id=target_sister_id,
            allow_shrink=False,
        )

    @classmethod
    def exclude_and_rekey_verifiable(
        cls,
        quorum_shards: Sequence[VerifiableShard],
        *,
        new_total_shares: int,
        new_threshold: int | None = None,
        excluded_sister_id: str = "",
        mandate_signer_sk_hex: str | None = None,
        quorum_signer_sks_hex: Sequence[str] | None = None,
        expected_commitments: Sequence[int] | None = None,
        new_epoch: int | None = None,
    ) -> tuple[list[VerifiableShard], MitosisMandate | None]:
        """Переиздаёт доли выживших Сестёр на новую эпоху при выводе узла.

        Пока порог не снижается, ключ не собирается. Если порог ниже прежнего, ключ на короткое время собирается
        в памяти этого процесса: полином меньшей степени иначе не построить. Такой шаг делать только на доверенном компьютере.
        """
        if not quorum_shards:
            raise ValueError("quorum_shards must not be empty")
        old_threshold = len(quorum_shards[0].commitments)
        n_shares = int(new_total_shares)
        target_threshold = min(old_threshold, n_shares) if new_threshold is None else int(new_threshold)
        return cls._build_rekey_shards_and_mandate(
            quorum_shards,
            new_total_shares=n_shares,
            target_threshold=target_threshold,
            mandate_signer_sk_hex=mandate_signer_sk_hex,
            quorum_signer_sks_hex=quorum_signer_sks_hex,
            expected_commitments=expected_commitments,
            new_epoch=new_epoch,
            target_sister_id=excluded_sister_id,
            allow_shrink=True,
        )

    @classmethod
    def verify_mitosis_transition(
        cls,
        *,
        old_commitments: tuple[int, ...],
        new_shards: Sequence[VerifiableShard],
        mandate: MitosisMandate,
        trusted_signer_pubkeys_hex: Sequence[str] | None = None,
        min_quorum_signers: int = 1,
    ) -> bool:
        """Проверяет Ed25519-мандат митоза, кворум подписей, инвариант C_0 и валидность всех новых долей Фельдмана.

        Без списка доверенных подписантов ответ — False: иначе мандат мог бы подписать себе любой.
        """
        if not new_shards or not old_commitments or not trusted_signer_pubkeys_hex:
            return False
        allowed = {pk.lower() for pk in trusted_signer_pubkeys_hex}
        if mandate.signer_pubkey_hex.lower() not in allowed:
            return False
        body_obj: dict[str, Any] = {
            "schema": "phoenix-mitosis-mandate-v1",
            "from_epoch": int(mandate.from_epoch),
            "to_epoch": int(mandate.to_epoch),
            "old_threshold": int(mandate.old_threshold),
            "new_threshold": int(mandate.new_threshold),
            "new_total_shares": int(mandate.new_total_shares),
            "root_commitment_hex": mandate.root_commitment_hex.lower(),
        }
        clean_target = str(getattr(mandate, "target_sister_id", "") or "").strip().lower()
        if clean_target:
            body_obj["target_sister_id"] = clean_target
        body = json.dumps(body_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        try:
            pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(mandate.signer_pubkey_hex))
            pk.verify(bytes.fromhex(mandate.signature_hex), body)
        except (ValueError, InvalidSignature):
            return False

        req_signers = max(1, int(min_quorum_signers))
        verified_signers: set[str] = {mandate.signer_pubkey_hex.lower()}
        for pk_h, sig_h in getattr(mandate, "quorum_signatures", ()) or ():
            pk_norm = str(pk_h).lower()
            if pk_norm not in allowed or pk_norm in verified_signers:
                continue
            try:
                q_pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_norm))
                q_pk.verify(bytes.fromhex(sig_h), body)
                verified_signers.add(pk_norm)
            except (ValueError, InvalidSignature):
                return False
        if len(verified_signers) < req_signers:
            return False

        if not (2 <= int(mandate.new_threshold) <= int(mandate.new_total_shares) <= 255):
            return False
        if int(mandate.to_epoch) <= int(mandate.from_epoch):
            return False
        expected_root = hex(old_commitments[0])[2:].lower()
        if not hmac.compare_digest(expected_root, mandate.root_commitment_hex.lower()):
            return False
        if len(new_shards) != mandate.new_total_shares:
            return False
        seen_new_idx: set[int] = set()
        for s in new_shards:
            if not (1 <= int(s.index) <= 255) or int(s.index) in seen_new_idx:
                return False
            seen_new_idx.add(int(s.index))
        first_comm = new_shards[0].commitments
        if len(first_comm) != mandate.new_threshold or first_comm[0] != old_commitments[0]:
            return False
        return all(
            s.epoch == mandate.to_epoch and s.commitments == first_comm and cls.verify_shard(s)
            for s in new_shards
        )

    @classmethod
    def audit_and_reconstruct(
        cls,
        shards: list[VerifiableShard],
        *,
        expected_commitments: Sequence[int] | None = None,
    ) -> tuple[bytes, list[int]]:
        """Отсеивает фальшивые византийские доли и восстанавливает секрет; запрещает смешение эпох.

        Доля несёт обязательства с собой, поэтому сама по себе доказывает только внутреннюю
        согласованность. `expected_commitments`, сохранённые при разделении ключа, отсеивают и доли
        из чужого многочлена; без них такая доля останавливает сборку ошибкой.
        """
        expected = None if expected_commitments is None else tuple(int(c) for c in expected_commitments)
        valid: list[VerifiableShard] = []
        bad_indexes: list[int] = []
        seen_valid: dict[int, VerifiableShard] = {}
        for s in shards:
            if s.index in seen_valid:
                if s.share_value != seen_valid[s.index].share_value and cls.verify_shard(s):
                    raise PermissionError(f"Conflicting valid shards submitted for index {s.index}")
                continue
            # Номер занимает только прошедшая проверку доля: подделка с чужим номером,
            # присланная раньше настоящей, не должна её вытеснить.
            if (
                1 <= s.index <= 255
                and (expected is None or s.commitments == expected)
                and cls.verify_shard(s)
            ):
                seen_valid[s.index] = s
                valid.append(s)
            else:
                bad_indexes.append(s.index)
        if not valid:
            raise PermissionError("All submitted shards failed Feldman cryptographic verification")
        ref_epoch = valid[0].epoch
        ref_commitments = valid[0].commitments
        if len(ref_commitments) < 2:
            raise PermissionError("Feldman VSS threshold k must be >= 2")
        if any(s.epoch != ref_epoch or s.commitments != ref_commitments for s in valid):
            raise PermissionError("Mixed epochs or mismatched commitments across Feldman VSS shards")
        k = len(ref_commitments)
        if len(valid) < k:
            raise PermissionError(f"Byzantine fault: {len(valid)} valid shards < required quorum {k}")
        selected = valid[:k]
        secret_int = 0
        for i, s_i in enumerate(selected):
            num, den = 1, 1
            for j, s_j in enumerate(selected):
                if i != j:
                    num = (num * (-s_j.index)) % _MODP_Q
                    den = (den * (s_i.index - s_j.index)) % _MODP_Q
            lagrange = (num * pow(den, -1, _MODP_Q)) % _MODP_Q
            secret_int = (secret_int + s_i.share_value * lagrange) % _MODP_Q
        return secret_int.to_bytes(selected[0].secret_len, "big"), bad_indexes


class AutonomousNodeKeyRotator:
    """Управляет бесшовной ротацией эпох Feldman VSS и отзывом (CRL) устаревших эпох."""

    def __init__(self, *, root_commitment: int, active_epoch: int = 1) -> None:
        self.root_commitment = int(root_commitment)
        if not FeldmanVSS._valid_subgroup_commitment(self.root_commitment) or self.root_commitment <= 1:
            raise ValueError("Invalid Feldman root commitment")
        self.active_epoch = max(1, int(active_epoch))
        self.revoked_epochs: set[int] = set()
        self.history: list[dict[str, Any]] = []
        self._lock = threading.RLock()

    def rotate(
        self,
        shards: Sequence[VerifiableShard],
        *,
        new_epoch: int | None = None,
    ) -> tuple[list[VerifiableShard], dict[str, Any]]:
        if not shards:
            raise ValueError("shards must not be empty")
        with self._lock:
            if int(shards[0].commitments[0]) != self.root_commitment:
                raise PermissionError("Root commitment C_0 mismatch during rotation")
            if int(shards[0].epoch) != self.active_epoch:
                raise PermissionError(f"Source epoch {shards[0].epoch} does not match active_epoch {self.active_epoch}")
            if int(shards[0].epoch) in self.revoked_epochs:
                raise PermissionError(f"Source epoch {shards[0].epoch} is already revoked")
            target = (self.active_epoch + 1) if new_epoch is None else int(new_epoch)
            if target <= self.active_epoch:
                raise ValueError(f"new_epoch ({target}) must strictly exceed active_epoch ({self.active_epoch})")
            refreshed, pkgs = FeldmanVSS.proactive_refresh_verifiable(shards, new_epoch=target)
            if int(refreshed[0].commitments[0]) != self.root_commitment:
                raise PermissionError("Root commitment invariance violated after refresh")
            prev_epoch = int(shards[0].epoch)
            self.revoked_epochs.add(prev_epoch)
            self.active_epoch = int(refreshed[0].epoch)
            summary = {
                "ok": True,
                "previous_epoch": prev_epoch,
                "active_epoch": self.active_epoch,
                "revoked_epochs": sorted(self.revoked_epochs),
                "packages_count": len(pkgs),
                "root_commitment_preserved": True,
            }
            self.history.append(summary)
            return refreshed, summary

    def accept_shard(self, shard: VerifiableShard) -> tuple[bool, str]:
        if int(shard.epoch) in self.revoked_epochs:
            return False, "epoch_revoked"
        if int(shard.epoch) < self.active_epoch:
            return False, "epoch_stale"
        if not shard.commitments or int(shard.commitments[0]) != self.root_commitment:
            return False, "root_commitment_mismatch"
        if not FeldmanVSS.verify_shard(shard):
            return False, "invalid_feldman_proof"
        return True, "ok"
