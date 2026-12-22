# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.2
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
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from typing import Sequence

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
        threshold = shards[0].threshold
        secret_len = len(shards[0].payload)
        unique: dict[int, PhoenixShard] = {}
        for s in shards:
            if s.epoch != epoch:
                raise ValueError(f"Mixed shard epochs detected: {s.epoch} != {epoch}")
            if s.threshold != threshold or len(s.payload) != secret_len:
                raise ValueError("Inconsistent shard metadata or payload length")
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
        for b_idx in range(secret_len):
            val = 0
            for i, shard in enumerate(selected):
                val ^= GF256.mul(shard.payload[b_idx], lagrange[i])
            recovered[b_idx] = val
        return bytes(recovered)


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
        secret_len = len(old_shard.payload)
        updated = bytearray(old_shard.payload)
        for delta in incoming_deltas:
            if len(delta) != secret_len:
                raise ValueError("Delta length mismatch")
            for i in range(secret_len):
                updated[i] ^= delta[i]
        return PhoenixShard(
            index=old_shard.index,
            threshold=old_shard.threshold,
            payload=bytes(updated),
            epoch=old_shard.epoch + 1 if new_epoch is None else int(new_epoch),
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
        k = quorum_shards[0].threshold
        if not 1 <= int(new_sister_index) <= 255:
            # Точка 0 — это сам секрет: вычислить её здесь значило бы раскрыть мастер-ключ.
            raise ValueError("new_sister_index must be between 1 and 255")
        if len(quorum_shards) < k:
            raise ValueError(f"Need >= {k} shards to derive point for sister #{new_sister_index}")
        selected = quorum_shards[:k]
        xs = [s.index for s in selected]
        secret_len = len(selected[0].payload)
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
        updated = bytearray(base_payload)
        for delta in incoming_deltas:
            if len(delta) != len(updated):
                raise ValueError("Mitosis delta length mismatch")
            for i in range(len(updated)):
                updated[i] ^= delta[i]
        return PhoenixShard(
            index=sister_index,
            threshold=new_threshold,
            payload=bytes(updated),
            epoch=new_epoch,
        )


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
        parts = passport.strip().split(":")
        if len(parts) != 6 or parts[0] != "PHOENIX-VSS-v1":
            raise ValueError("Invalid Feldman VSS passport format")
        _, _ep, _idx, _thr, checksum, b64 = parts
        raw = base64.urlsafe_b64decode(b64.encode("ascii"))
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest()[:8], checksum):
            raise ValueError("Feldman VSS passport checksum mismatch")
        obj = json.loads(raw.decode("utf-8"))
        return cls(
            index=int(obj["index"]),
            share_value=int(obj["share_hex"], 16),
            commitments=tuple(int(c, 16) for c in obj["commitments_hex"]),
            secret_len=int(obj["secret_len"]),
            epoch=int(obj["epoch"]),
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
    def verify_shard(shard: VerifiableShard) -> bool:
        """Математически проверяет g^{y_i} == prod(C_m^{i^m}) mod P без раскрытия секрета."""
        lhs = pow(_MODP_G, shard.share_value, _MODP_P)
        rhs = 1
        x = shard.index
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

    @staticmethod
    def verify_refresh_delta(pkg: VerifiableRefreshPackage, holder_index: int) -> bool:
        """Проверяет g^{delta_i} == prod_{m=1..t-1} D_m^{i^m} mod P без раскрытия полинома."""
        if holder_index not in pkg.deltas_by_index:
            return False
        lhs = pow(_MODP_G, pkg.deltas_by_index[holder_index], _MODP_P)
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
        total = len(shards)
        target_epoch = base.epoch + 1 if new_epoch is None else int(new_epoch)
        if target_epoch <= base.epoch:
            raise ValueError("new_epoch must strictly exceed current epoch")
        for s in shards:
            if s.epoch != base.epoch or s.commitments != base.commitments or not cls.verify_shard(s):
                raise PermissionError("All input shards must share the same valid commitments and epoch")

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
    def mitosis_verifiable(
        cls,
        quorum_shards: Sequence[VerifiableShard],
        *,
        new_total_shares: int,
        new_threshold: int | None = None,
        mandate_signer_sk_hex: str | None = None,
        new_epoch: int | None = None,
    ) -> tuple[list[VerifiableShard], MitosisMandate | None]:
        """Выполняет распределённый митоз Feldman VSS (k-из-N -> (k+1)-из-(N+1)) без сборки секрета."""
        if not quorum_shards:
            raise ValueError("quorum_shards must not be empty")
        base = quorum_shards[0]
        old_threshold = len(base.commitments)
        if len(quorum_shards) < old_threshold:
            raise PermissionError("Insufficient shards for verifiable mitosis")
        for s in quorum_shards[:old_threshold]:
            if s.epoch != base.epoch or s.commitments != base.commitments or not cls.verify_shard(s):
                raise PermissionError("Invalid or mismatched shard in verifiable mitosis quorum")

        target_threshold = old_threshold + 1 if new_threshold is None else int(new_threshold)
        if target_threshold < old_threshold or not (2 <= target_threshold <= new_total_shares <= 255):
            raise ValueError("Invalid target_threshold or new_total_shares for mitosis")

        selected = list(quorum_shards[:old_threshold])
        target_epoch = base.epoch + 1 if new_epoch is None else int(new_epoch)
        if target_epoch <= base.epoch:
            raise ValueError("Mitosis target epoch must exceed current epoch")

        # Детерминированные/случайные нулевые поправки степени target_threshold-1 повышают степень полинома без раскрытия S.
        packages = [
            cls.generate_zero_hole_package(
                sender_index=s.index,
                target_threshold=target_threshold,
                target_total_shares=new_total_shares,
            )
            for s in selected
        ]

        # Обязательства C'_0 = C_0, для 1..target_threshold-1 добавляем D_{j,m} (расширяя длину с old_threshold до target_threshold).
        new_commitments: list[int] = [base.commitments[0]]
        for m in range(1, target_threshold):
            val = base.commitments[m] if m < old_threshold else 1
            for pkg in packages:
                val = (val * pkg.delta_commitments[m - 1]) % _MODP_P
            new_commitments.append(val)
        new_comm_tuple = tuple(new_commitments)

        # Каждая новая доля x in 1..new_total_shares вычисляется из поддолей y_i * L_i(x) mod Q + поправки h_j(x).
        new_shards: list[VerifiableShard] = []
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

        mandate: MitosisMandate | None = None
        if mandate_signer_sk_hex:
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

            sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(mandate_signer_sk_hex))
            pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
            root_hex = hex(new_comm_tuple[0])[2:]
            body = json.dumps(
                {
                    "schema": "phoenix-mitosis-mandate-v1",
                    "from_epoch": int(base.epoch),
                    "to_epoch": target_epoch,
                    "old_threshold": old_threshold,
                    "new_threshold": target_threshold,
                    "new_total_shares": int(new_total_shares),
                    "root_commitment_hex": root_hex,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            mandate = MitosisMandate(
                from_epoch=int(base.epoch),
                to_epoch=target_epoch,
                old_threshold=old_threshold,
                new_threshold=target_threshold,
                new_total_shares=int(new_total_shares),
                root_commitment_hex=root_hex,
                signer_pubkey_hex=pk_hex,
                signature_hex=sk.sign(body).hex(),
            )
        return new_shards, mandate

    @classmethod
    def verify_mitosis_transition(
        cls,
        *,
        old_commitments: tuple[int, ...],
        new_shards: Sequence[VerifiableShard],
        mandate: MitosisMandate,
        trusted_signer_pubkeys_hex: Sequence[str] | None = None,
    ) -> bool:
        """Проверяет Ed25519-мандат митоза, инвариант C_0 и валидность всех новых долей Фельдмана.

        Без списка доверенных подписантов ответ — False: иначе мандат мог бы подписать себе любой.
        """
        if not new_shards or not old_commitments or not trusted_signer_pubkeys_hex:
            return False
        allowed = {pk.lower() for pk in trusted_signer_pubkeys_hex}
        if mandate.signer_pubkey_hex.lower() not in allowed:
            return False
        body = json.dumps(
            {
                "schema": "phoenix-mitosis-mandate-v1",
                "from_epoch": int(mandate.from_epoch),
                "to_epoch": int(mandate.to_epoch),
                "old_threshold": int(mandate.old_threshold),
                "new_threshold": int(mandate.new_threshold),
                "new_total_shares": int(mandate.new_total_shares),
                "root_commitment_hex": mandate.root_commitment_hex.lower(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        try:
            pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(mandate.signer_pubkey_hex))
            pk.verify(bytes.fromhex(mandate.signature_hex), body)
        except (ValueError, InvalidSignature):
            return False

        expected_root = hex(old_commitments[0])[2:].lower()
        if not hmac.compare_digest(expected_root, mandate.root_commitment_hex.lower()):
            return False
        if len(new_shards) != mandate.new_total_shares:
            return False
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
        seen_idx: set[int] = set()
        for s in shards:
            if s.index in seen_idx:
                continue
            # Номер занимает только прошедшая проверку доля: подделка с чужим номером,
            # присланная раньше настоящей, не должна её вытеснить.
            if (
                1 <= s.index <= 255
                and (expected is None or s.commitments == expected)
                and cls.verify_shard(s)
            ):
                seen_idx.add(s.index)
                valid.append(s)
            else:
                bad_indexes.append(s.index)
        if not valid:
            raise PermissionError("All submitted shards failed Feldman cryptographic verification")
        ref_epoch = valid[0].epoch
        ref_commitments = valid[0].commitments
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
