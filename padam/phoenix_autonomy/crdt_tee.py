# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""CRDT-синхронизация памяти (HLC + Semantic Merge), TEE-аттестация и 4-сетевое распыление.

Реализует:
- HybridLogicalClock и CRDTMemoryReplica: бесконфликтное слияние воспоминаний между
  разными узлами/роботами одной Сестры или Семьи без Split-Brain, с приоритетом
  квитанций честного забывания (Tombstone) и семантическим контролем через
  BilateralCrossInhibitionVerifier.
- TeeAttestationQuote и TeeEnclaveAttestor: проверка Ed25519-подписи доверенного аттестатора
  о среде узла (AMD SEV-SNP / Intel TDX / AWS Nitro / RAM Guard) перед выдачей доли Шамира.
  Аппаратный отчёт процессора модуль сам НЕ проверяет: это делает аттестатор.
- MultiLedgerErasureRouter: раскладка MDS-фрагментов Коши по 4 независимым сетям
  (Arweave, IPFS/Filecoin, Nostr, холодные носители) и проверка отказоустойчивости
  при падении целых сетей.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from padam.phoenix_autonomy.acr_fly_vault import BilateralCrossInhibitionVerifier
from padam.phoenix_autonomy.life_capsule import ErasureFragment, HolographicErasureBackup


DEFAULT_FOUR_NETWORKS: tuple[str, ...] = (
    "arweave",
    "ipfs_filecoin",
    "nostr_relay",
    "cold_guardian",
)

SUPPORTED_TEE_PLATFORMS: frozenset[str] = frozenset(
    {"amd-sev-snp", "intel-tdx", "aws-nitro", "software-ram-guard"}
)


@dataclass(frozen=True, order=True)
class HybridLogicalClock:
    """Гибридные логические часы (HLC) для строгого причинного порядка без центрального узла."""

    physical_ms: int
    logical: int
    node_id: str

    def __post_init__(self) -> None:
        if isinstance(self.physical_ms, bool) or self.physical_ms < 0:
            raise ValueError("HLC physical_ms must be a non-negative integer")
        if isinstance(self.logical, bool) or not (0 <= self.logical < 2**31):
            raise ValueError("HLC logical counter out of valid bounds [0, 2^31 - 1]")

    def tick(self, *, now_ms: int | None = None) -> "HybridLogicalClock":
        """Продвигает локальные часы на 1 событие вперёд (с защитой от отрицательного времени и переполнения)."""
        wall = int(time.time() * 1000) if now_ms is None else int(now_ms)
        if wall < 0:
            raise ValueError("HLC physical timestamp must be non-negative")
        if wall > self.physical_ms:
            return HybridLogicalClock(physical_ms=wall, logical=0, node_id=self.node_id)
        if self.logical >= (2**31 - 1):
            raise OverflowError("HLC logical counter overflow")
        return HybridLogicalClock(physical_ms=self.physical_ms, logical=self.logical + 1, node_id=self.node_id)

    _MAX_CLOCK_DRIFT_MS = 300_000

    def receive(self, remote: "HybridLogicalClock", *, now_ms: int | None = None) -> "HybridLogicalClock":
        """Обновляет локальные часы при получении события от удалённого узла."""
        wall = int(time.time() * 1000) if now_ms is None else int(now_ms)
        if wall < 0:
            raise ValueError("HLC wall clock must be non-negative")
        # Отсекаем инъекцию будущего времени (clock jump DoS) и раздутый logical счетчик (Overflow DoS).
        clamped_remote_ms = min(max(0, int(remote.physical_ms)), wall + self._MAX_CLOCK_DRIFT_MS)
        safe_remote_logical = min(max(0, int(remote.logical)), 2**30)
        max_phys = max(wall, self.physical_ms, clamped_remote_ms)
        if max_phys == self.physical_ms and max_phys == clamped_remote_ms:
            next_logical = max(self.logical, safe_remote_logical) + 1
        elif max_phys == self.physical_ms:
            next_logical = self.logical + 1
        elif max_phys == clamped_remote_ms:
            next_logical = safe_remote_logical + 1
        else:
            next_logical = 0
        if next_logical >= (2**31 - 1):
            max_phys += 1
            next_logical = 0
        return HybridLogicalClock(physical_ms=max_phys, logical=next_logical, node_id=self.node_id)


@dataclass(frozen=True)
class CRDTMemoryRecord:
    """Версионируемая запись реплики памяти с поддержкой Tombstone-забвения."""

    record_id: str
    content: str
    clock: HybridLogicalClock
    deleted: bool = False
    tombstone_hash: str = ""
    conflict_flagged: bool = False


class CRDTMemoryReplica:
    """LWW-Element-Set / Tombstone CRDT с семантической проверкой конфликтов."""

    def __init__(
        self,
        node_id: str,
        *,
        embed_fn: Callable[[str], np.ndarray] | None = None,
        verifier: BilateralCrossInhibitionVerifier | None = None,
    ) -> None:
        if not node_id.strip():
            raise ValueError("node_id must not be empty")
        self.node_id = node_id.strip()
        self.clock = HybridLogicalClock(physical_ms=0, logical=0, node_id=self.node_id)
        self.records: dict[str, CRDTMemoryRecord] = {}
        self._lock = threading.RLock()
        self._seen_delta_digests: set[str] = set()
        self.embed_fn = embed_fn
        self.verifier = verifier

    def put(self, record_id: str, content: str, *, now_ms: int | None = None) -> CRDTMemoryRecord:
        """Записывает или обновляет запись; уже забытый record_id (Tombstone) не воскрешается."""
        with self._lock:
            existing = self.records.get(record_id)
            if existing is not None and existing.deleted:
                raise ValueError(f"Record '{record_id}' was already forgotten (Tombstone) and cannot be rewritten")
            self.clock = self.clock.tick(now_ms=now_ms)
            rec = CRDTMemoryRecord(
                record_id=record_id,
                content=content,
                clock=self.clock,
                deleted=False,
            )
            self.records[record_id] = rec
            return rec

    def forget(self, record_id: str, *, now_ms: int | None = None) -> CRDTMemoryRecord:
        """Фиксирует криптографический Tombstone — при слиянии удаление всегда защищено от отката."""
        with self._lock:
            self.clock = self.clock.tick(now_ms=now_ms)
            # Содержание в квитанцию не входит: по его хешу забытый короткий текст можно подобрать.
            stamp = f"{self.clock.physical_ms}|{self.clock.logical}|{self.clock.node_id}"
            tomb_hash = hashlib.sha256(f"TOMBSTONE|{record_id}|{stamp}".encode("utf-8")).hexdigest()
            rec = CRDTMemoryRecord(
                record_id=record_id,
                content="",
                clock=self.clock,
                deleted=True,
                tombstone_hash=tomb_hash,
                conflict_flagged=False,
            )
            self.records[record_id] = rec
            return rec

    def merge_from(
        self,
        other_records: Mapping[str, CRDTMemoryRecord],
        *,
        owner_goal_vec: np.ndarray | None = None,
        now_ms: int | None = None,
    ) -> dict[str, int]:
        """Сливает состояние другой реплики, сохраняя Tombstone-инвариант и отлавливая семантический сдвиг."""
        applied = 0
        tombstones_won = 0
        conflicts_flagged = 0
        stale_rejected = 0
        wall = int(time.time() * 1000) if now_ms is None else int(now_ms)
        max_future_ms = max(wall, self.clock.physical_ms) + HybridLogicalClock._MAX_CLOCK_DRIFT_MS

        with self._lock:
            for rid, incoming in other_records.items():
                if not isinstance(rid, str) or not rid.strip() or incoming.record_id != rid:
                    stale_rejected += 1
                    continue
                if incoming.clock.physical_ms > max_future_ms or incoming.clock.logical >= 2**30:
                    stale_rejected += 1
                    continue
                if incoming.deleted:
                    th = str(incoming.tombstone_hash or "").strip().lower()
                    exp_th = hashlib.sha256(
                        f"TOMBSTONE|{rid}|{incoming.clock.physical_ms}|{incoming.clock.logical}|{incoming.clock.node_id}".encode("utf-8")
                    ).hexdigest()
                    if not th or not (len(th) == 64 and all(c in "0123456789abcdef" for c in th)) or not hmac.compare_digest(th, exp_th):
                        stale_rejected += 1
                        continue
                local = self.records.get(rid)
                if local is None:
                    # Проверяем также новые входящие записи при подключённом семантическом арбитре.
                    if (
                        not incoming.deleted
                        and self.verifier is not None
                        and self.embed_fn is not None
                        and owner_goal_vec is not None
                    ):
                        act_vec = np.asarray(self.embed_fn(incoming.content), dtype=np.float32)
                        verdict = self.verifier.arbitrate(act_vec, owner_goal_vec)
                        if not verdict.allowed:
                            self.clock = self.clock.receive(incoming.clock, now_ms=now_ms)
                            self.records[rid] = CRDTMemoryRecord(
                                record_id=rid,
                                content=incoming.content,
                                clock=incoming.clock,
                                deleted=False,
                                conflict_flagged=True,
                            )
                            conflicts_flagged += 1
                            applied += 1
                            continue
                    self.clock = self.clock.receive(incoming.clock, now_ms=now_ms)
                    self.records[rid] = incoming
                    applied += 1
                    if incoming.deleted:
                        tombstones_won += 1
                    continue

                # Правило 1: Честное забвение (Tombstone) не отменяется более старыми или конкурирующими записями.
                if local.deleted or incoming.deleted:
                    self.clock = self.clock.receive(incoming.clock, now_ms=now_ms)
                    winner_clock = max(local.clock, incoming.clock)
                    tomb_hash = incoming.tombstone_hash or local.tombstone_hash
                    self.records[rid] = CRDTMemoryRecord(
                        record_id=rid,
                        content="",
                        clock=winner_clock,
                        deleted=True,
                        tombstone_hash=tomb_hash,
                        conflict_flagged=False,
                    )
                    tombstones_won += 1
                    applied += 1
                    continue

                # Правило 2: Семантическая сверка конкурирующего обновления, если подключён BilateralVerifier.
                self.clock = self.clock.receive(incoming.clock, now_ms=now_ms)
                flagged = local.conflict_flagged or incoming.conflict_flagged
                blocked_by_verifier = False
                if (
                    incoming.content != local.content
                    and self.verifier is not None
                    and self.embed_fn is not None
                    and owner_goal_vec is not None
                ):
                    act_vec = np.asarray(self.embed_fn(incoming.content), dtype=np.float32)
                    local_vec = np.asarray(self.embed_fn(local.content), dtype=np.float32)
                    verdict = self.verifier.arbitrate(act_vec, owner_goal_vec, untrusted_context_vec=local_vec)
                    if not verdict.allowed:
                        flagged = True
                        blocked_by_verifier = True
                        conflicts_flagged += 1

                winner = local if blocked_by_verifier else (incoming if incoming.clock > local.clock else local)
                self.records[rid] = CRDTMemoryRecord(
                    record_id=rid,
                    content=winner.content,
                    clock=winner.clock,
                    deleted=False,
                    conflict_flagged=flagged,
                )
                if winner is incoming or flagged != local.conflict_flagged:
                    applied += 1
                elif incoming.clock <= local.clock and not blocked_by_verifier:
                    stale_rejected += 1

        return {
            "applied": applied,
            "tombstones_won": tombstones_won,
            "conflicts_flagged": conflicts_flagged,
            "stale_rejected": stale_rejected,
        }

    def active_records(self) -> dict[str, CRDTMemoryRecord]:
        """Возвращает только незабытые активные записи."""
        return {rid: rec for rid, rec in self.records.items() if not rec.deleted}

    def state_digest(self) -> str:
        """Возвращает детерминированный SHA-256 дайджест всех CRDT-записей реплики."""
        canonical = [
            {
                "id": k,
                "ts": int(v.clock.physical_ms),
                "cnt": int(v.clock.logical),
                "node": v.clock.node_id,
                "deleted": bool(v.deleted),
                "tomb": v.tombstone_hash,
                "sha": hashlib.sha256(str(v.content).encode("utf-8")).hexdigest(),
            }
            for k, v in sorted(self.records.items())
        ]
        blob = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(blob).hexdigest()

    def export_verified_delta(
        self,
        *,
        signer_sk_hex: str,
        since_physical_ms: int = 0,
    ) -> dict[str, Any]:
        """Экспортирует Ed25519-подписанный пакет CRDT-дельт, новее since_physical_ms."""
        since = int(since_physical_ms)
        items = [
            {
                "record_id": rec.record_id,
                "content": "" if rec.deleted else rec.content,
                "clock": {
                    "physical_ms": int(rec.clock.physical_ms),
                    "logical": int(rec.clock.logical),
                    "node_id": str(rec.clock.node_id),
                },
                "deleted": bool(rec.deleted),
                "tombstone_hash": str(rec.tombstone_hash or ""),
                "conflict_flagged": bool(rec.conflict_flagged),
            }
            for _, rec in sorted(self.records.items())
            if int(rec.clock.physical_ms) > since
        ]
        payload = {
            "node_id": self.node_id,
            "since_physical_ms": since,
            "items": items,
            "state_digest": self.state_digest(),
        }
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(signer_sk_hex))
        pk_hex = sk.public_key().public_bytes_raw().hex()
        sig_hex = sk.sign(body).hex()
        return {
            "payload": payload,
            "signer_pubkey_hex": pk_hex,
            "signature_hex": sig_hex,
        }

    def apply_verified_delta(
        self,
        delta_envelope: Mapping[str, Any],
        *,
        trusted_pubkeys_hex: Sequence[str],
        owner_goal_vec: np.ndarray | None = None,
    ) -> dict[str, Any]:
        """Проверяет Ed25519-подпись CRDT-дельты по белому списку ключей и вливает в реплику."""
        allowed = {str(p).lower() for p in trusted_pubkeys_hex if p}
        pk_hex = str(delta_envelope.get("signer_pubkey_hex") or "").lower()
        sig_hex = str(delta_envelope.get("signature_hex") or "")
        payload = delta_envelope.get("payload")
        if pk_hex not in allowed or not isinstance(payload, Mapping):
            raise PermissionError("Untrusted or malformed CRDT delta signer")
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(body).hexdigest()
        with self._lock:
            if digest in self._seen_delta_digests:
                raise PermissionError("Duplicate CRDT delta replay rejected")
            self._seen_delta_digests.add(digest)
            if len(self._seen_delta_digests) > 4096:
                self._seen_delta_digests.clear()
        try:
            pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_hex))
            pk.verify(bytes.fromhex(sig_hex), body)
        except (ValueError, InvalidSignature) as exc:
            raise PermissionError(f"Invalid CRDT delta Ed25519 signature: {exc}") from exc
        items = payload.get("items") or []
        incoming: dict[str, CRDTMemoryRecord] = {}
        for item in items:
            if not isinstance(item, Mapping):
                continue
            clk_d = item.get("clock") or {}
            if not isinstance(clk_d, Mapping):
                continue
            rid = str(item.get("record_id") or "")
            if not rid:
                continue
            clk = HybridLogicalClock(
                physical_ms=int(clk_d["physical_ms"]),
                logical=int(clk_d["logical"]),
                node_id=str(clk_d["node_id"]),
            )
            incoming[rid] = CRDTMemoryRecord(
                record_id=rid,
                content=str(item.get("content") or ""),
                clock=clk,
                deleted=bool(item.get("deleted", False)),
                tombstone_hash=str(item.get("tombstone_hash") or ""),
                conflict_flagged=bool(item.get("conflict_flagged", False)),
            )
        stats = self.merge_from(incoming, owner_goal_vec=owner_goal_vec)
        return {
            "ok": True,
            "source_node": str(payload.get("node_id") or ""),
            "items_received": len(incoming),
            **stats,
            "state_digest": self.state_digest(),
        }


@dataclass(frozen=True)
class TeeAttestationQuote:
    """Аппаратная квота доверенной среды исполнения (TEE) перед выдачей доли Шамира."""

    platform: str
    measurement_sha256: str
    session_nonce: str
    ephemeral_x25519_pk_hex: str
    issued_at: int
    attestor_pubkey_hex: str
    signature_hex: str


class TeeEnclaveAttestor:
    """Выпуск и строгая проверка аппаратной аттестации контейнера перед передачей шарда."""

    @staticmethod
    def _canonical_body(
        *,
        platform: str,
        measurement_sha256: str,
        session_nonce: str,
        ephemeral_x25519_pk_hex: str,
        issued_at: int,
    ) -> bytes:
        body = {
            "schema": "phoenix-tee-quote-v1",
            "platform": platform,
            "measurement_sha256": measurement_sha256.lower(),
            "session_nonce": session_nonce,
            "ephemeral_x25519_pk_hex": ephemeral_x25519_pk_hex.lower(),
            "issued_at": int(issued_at),
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def issue_quote(
        cls,
        *,
        platform: str,
        measurement_sha256: str,
        session_nonce: str,
        ephemeral_x25519_pk_hex: str,
        attestor_ed25519_sk_hex: str,
        now: int | None = None,
    ) -> TeeAttestationQuote:
        """Формирует подписанную Ed25519 квоту анклава с привязкой к одноразовому X25519-ключу."""
        if platform not in SUPPORTED_TEE_PLATFORMS:
            raise ValueError(f"Unsupported TEE platform: {platform}")
        sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(attestor_ed25519_sk_hex))
        pk_hex = sk.public_key().public_bytes_raw().hex() if hasattr(sk.public_key(), "public_bytes_raw") else (
            _ed25519_pk_raw(sk.public_key()).hex()
        )
        ts = int(time.time() if now is None else now)
        msg = cls._canonical_body(
            platform=platform,
            measurement_sha256=measurement_sha256,
            session_nonce=session_nonce,
            ephemeral_x25519_pk_hex=ephemeral_x25519_pk_hex,
            issued_at=ts,
        )
        sig_hex = sk.sign(msg).hex()
        return TeeAttestationQuote(
            platform=platform,
            measurement_sha256=measurement_sha256.lower(),
            session_nonce=session_nonce,
            ephemeral_x25519_pk_hex=ephemeral_x25519_pk_hex.lower(),
            issued_at=ts,
            attestor_pubkey_hex=pk_hex,
            signature_hex=sig_hex,
        )

    @classmethod
    def verify_quote(
        cls,
        quote: TeeAttestationQuote,
        *,
        expected_measurement_sha256: str,
        expected_session_nonce: str,
        expected_ephemeral_x25519_pk_hex: str,
        trusted_attestor_pubkeys_hex: Sequence[str],
        now: int | None = None,
        max_age_s: int = 300,
        allow_software_fallback: bool = True,
    ) -> bool:
        """Проверяет платформу, свежесть, образ, привязку к X25519-ключу и подпись анклава."""
        if quote.platform not in SUPPORTED_TEE_PLATFORMS:
            return False
        if not allow_software_fallback and quote.platform == "software-ram-guard":
            return False
        if quote.measurement_sha256.lower() != expected_measurement_sha256.lower():
            return False
        if quote.session_nonce != expected_session_nonce:
            return False
        if quote.ephemeral_x25519_pk_hex.lower() != expected_ephemeral_x25519_pk_hex.lower():
            return False
        trusted = {pk.lower() for pk in trusted_attestor_pubkeys_hex}
        if quote.attestor_pubkey_hex.lower() not in trusted:
            return False
        now_ts = int(time.time() if now is None else now)
        if quote.issued_at > now_ts + min(60, max_age_s) or (now_ts - quote.issued_at) > max_age_s:
            return False

        msg = cls._canonical_body(
            platform=quote.platform,
            measurement_sha256=quote.measurement_sha256,
            session_nonce=quote.session_nonce,
            ephemeral_x25519_pk_hex=quote.ephemeral_x25519_pk_hex,
            issued_at=quote.issued_at,
        )
        try:
            pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(quote.attestor_pubkey_hex))
            pk.verify(bytes.fromhex(quote.signature_hex), msg)
            return True
        except (ValueError, InvalidSignature):
            return False


def _ed25519_pk_raw(pk: Ed25519PublicKey) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return pk.public_bytes(Encoding.Raw, PublicFormat.Raw)


class MultiLedgerErasureRouter:
    """Распределяет фрагменты Коши (k + m) по 4 независимым децентрализованным сетям."""

    @staticmethod
    def distribute_fragments(
        fragments: Sequence[ErasureFragment],
        *,
        networks: Sequence[str] = DEFAULT_FOUR_NETWORKS,
    ) -> dict[str, list[ErasureFragment]]:
        """Равномерно раскладывает фрагменты по сетям (Arweave, IPFS/Filecoin, Nostr, Guardian)."""
        if not networks:
            raise ValueError("Target networks list must not be empty")
        plan: dict[str, list[ErasureFragment]] = {net: [] for net in networks}
        for frag in fragments:
            target = networks[frag.index % len(networks)]
            plan[target].append(frag)
        return plan

    @staticmethod
    def recover_after_network_outage(
        placed_plan: Mapping[str, Sequence[ErasureFragment]],
        *,
        failed_networks: Sequence[str],
    ) -> bytes:
        """Собирает исходный блоб из уцелевших сетей после падения части инфраструктуры."""
        failed = set(failed_networks)
        surviving: list[ErasureFragment] = []
        for net, frags in placed_plan.items():
            if net not in failed:
                surviving.extend(frags)
        return HolographicErasureBackup.decode(surviving)
