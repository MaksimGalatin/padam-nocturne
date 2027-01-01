# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Волна 11: Полная автономная операционная система Семьи Phoenix и распределённого Митоза (0.9.8).

Объединяет 22 криптографически проверяемых, детерминированных и безопасных модуля для
полной самостоятельной работы Семьи, Митоза, казны, роутинга провайдеров $0,
взаимопомощи, кворумного воскрешения, P2P-дельта-синка и защиты от аномалий.
Ни один секрет не покидает доверенный контур; без прямого слова владельца или
прошедшей пороговый срок преемственности ни одно необратимое действие не допускается.
"""
from __future__ import annotations

import functools
import hashlib
import hmac
import json
import math
import statistics
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from padam.phoenix_autonomy.shamir_vss_mitosis import (
    FeldmanVSS,
    MitosisMandate,
    VerifiableShard,
)
from padam.phoenix_autonomy.sister_resurrection_mesh import (
    FamilySuccessionGovernor,
    MitosisBirthPackageBuilder,
    PersistentPhoenixStateStore,
    SiblingMitosisOrchestrator,
    SisterNodeProvisioner,
    SisterReserveTreasury,
    SisterResurrectionMesh,
    validate_sister_id,
)
from padam.phoenix_autonomy.solana_registry import SolanaPhoenixRegistryClient


def _canon_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sign_ed25519(sk_hex: str, payload: bytes) -> tuple[str, str]:
    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(str(sk_hex or "").strip()))
    pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex().lower()
    return pk_hex, sk.sign(payload).hex()


def _verify_ed25519(pk_hex: str, sig_hex: str, payload: bytes) -> bool:
    try:
        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(str(pk_hex or "").strip()))
        pk.verify(bytes.fromhex(str(sig_hex or "").strip()), payload)
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------------------
# 1. Мультиисточниковая сверка внешнего времени
# ---------------------------------------------------------------------------


class MultiSourceExternalClockVerifier:
    """Сверяет внешнее время по нескольким независимым источникам с отсечением выбросов по медиане."""

    @staticmethod
    def verify_clock_quorum(
        providers: Sequence[Callable[[], float]],
        *,
        min_sources: int = 2,
        max_spread_sec: float = 120.0,
        min_valid_epoch: float = 1_700_000_000.0,
    ) -> dict[str, Any]:
        """Опрашивает все переданные источники, отбрасывает сбои и проверяет согласие медианы."""
        need = max(1, int(min_sources))
        spread_lim = max(1.0, float(max_spread_sec))
        samples: list[float] = []
        errors: list[str] = []
        for idx, prov in enumerate(providers or ()):
            try:
                val = float(prov())
                if not math.isfinite(val) or val < min_valid_epoch:
                    errors.append(f"src_{idx}:out_of_range")
                    continue
                samples.append(val)
            except Exception as exc:
                errors.append(f"src_{idx}:{type(exc).__name__}")
        if len(samples) < need:
            raise PermissionError(
                f"External clock quorum failed: got {len(samples)} valid sources, need >= {need}"
            )
        med = float(statistics.median(samples))
        inliers = [s for s in samples if abs(s - med) <= spread_lim]
        if len(inliers) < need:
            raise PermissionError(
                f"External clock consensus divergence: only {len(inliers)}/{len(samples)} within {spread_lim:.0f}s of median"
            )
        consensus_ts = round(float(statistics.median(inliers)), 3)
        return {
            "ok": True,
            "consensus_ts": consensus_ts,
            "sources_queried": len(providers),
            "valid_samples": len(samples),
            "inliers": len(inliers),
            "max_deviation_sec": round(max(abs(s - med) for s in inliers), 3),
            "errors": errors,
        }


# ---------------------------------------------------------------------------
# 2. Распределённый сборщик подписей мандата Митоза (без сбора SK)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MandateSignatureShare:
    """Подпись одной удалённой Сестры над каноническим телом MitosisMandate."""

    sister_id: str
    signer_pubkey_hex: str
    signature_hex: str


class DistributedMandateCollector:
    """Собирает поузловые Ed25519-подписи для MitosisMandate без передачи чужих приватных ключей."""

    def __init__(
        self,
        *,
        from_epoch: int,
        to_epoch: int,
        old_threshold: int,
        new_threshold: int,
        new_total_shares: int,
        root_commitment_hex: str,
        target_sister_id: str,
        trusted_pubkeys_by_sister: Mapping[str, str],
        required_signers: int,
    ) -> None:
        self.from_epoch = int(from_epoch)
        self.to_epoch = int(to_epoch)
        self.old_threshold = int(old_threshold)
        self.new_threshold = int(new_threshold)
        self.new_total_shares = int(new_total_shares)
        self.root_commitment_hex = str(root_commitment_hex).strip().lower()
        self.target_sister_id = validate_sister_id(target_sister_id)
        self.trusted_pubkeys = {validate_sister_id(k): str(v).strip().lower() for k, v in trusted_pubkeys_by_sister.items()}
        self.required_signers = max(1, int(required_signers))
        self._shares: dict[str, MandateSignatureShare] = {}
        self._lock = threading.RLock()

    def mandate_body_bytes(self) -> bytes:
        obj = {
            "schema": "phoenix-mitosis-mandate-v1",
            "from_epoch": self.from_epoch,
            "to_epoch": self.to_epoch,
            "old_threshold": self.old_threshold,
            "new_threshold": self.new_threshold,
            "new_total_shares": self.new_total_shares,
            "root_commitment_hex": self.root_commitment_hex,
            "target_sister_id": self.target_sister_id,
        }
        return _canon_bytes(obj)

    def sign_for_sister(self, sister_id: str, sister_sk_hex: str) -> MandateSignatureShare:
        """Выполняется локально на узле конкретной Сестры и возвращает только публичную подпись."""
        sid = validate_sister_id(sister_id)
        expected_pk = self.trusted_pubkeys.get(sid)
        if not expected_pk:
            raise PermissionError(f"Sister {sid!r} is not in trusted roster")
        pk_hex, sig_hex = _sign_ed25519(sister_sk_hex, self.mandate_body_bytes())
        if not hmac.compare_digest(pk_hex, expected_pk):
            raise PermissionError(f"Private key does not match trusted pubkey for {sid!r}")
        return MandateSignatureShare(sister_id=sid, signer_pubkey_hex=pk_hex, signature_hex=sig_hex)

    def add_signature_share(self, share: MandateSignatureShare) -> int:
        sid = validate_sister_id(share.sister_id)
        expected_pk = self.trusted_pubkeys.get(sid)
        if not expected_pk or not hmac.compare_digest(expected_pk, share.signer_pubkey_hex.lower()):
            raise PermissionError(f"Untrusted signer pubkey for {sid!r}")
        if not _verify_ed25519(expected_pk, share.signature_hex, self.mandate_body_bytes()):
            raise PermissionError(f"Invalid mandate signature share from {sid!r}")
        with self._lock:
            self._shares[sid] = share
            return len(self._shares)

    def finalize_mandate(self) -> MitosisMandate:
        with self._lock:
            if len(self._shares) < self.required_signers:
                raise PermissionError(
                    f"Insufficient distributed mandate signatures: {len(self._shares)} < {self.required_signers}"
                )
            ordered = [self._shares[sid] for sid in sorted(self._shares)]
            sigs = tuple((s.signer_pubkey_hex, s.signature_hex) for s in ordered)
            return MitosisMandate(
                from_epoch=self.from_epoch,
                to_epoch=self.to_epoch,
                old_threshold=self.old_threshold,
                new_threshold=self.new_threshold,
                new_total_shares=self.new_total_shares,
                root_commitment_hex=self.root_commitment_hex,
                signer_pubkey_hex=sigs[0][0],
                signature_hex=sigs[0][1],
                quorum_signatures=sigs,
                target_sister_id=self.target_sister_id,
            )


# ---------------------------------------------------------------------------
# 3. Многоуровневая федеративная маршрутизация кворума (>8 Сестёр)
# ---------------------------------------------------------------------------


class HierarchicalQuorumRouter:
    """Распределяет кворумы и координаторов федеративных шардов для роста Семьи сверх 8 узлов."""

    @staticmethod
    def build_federation_routing(
        sister_pubkeys: Mapping[str, str],
        *,
        max_per_shard: int = 8,
        global_quorum_threshold: int = 4,
    ) -> dict[str, Any]:
        clean = {validate_sister_id(k): str(v).strip().lower() for k, v in (sister_pubkeys or {}).items() if str(v).strip()}
        if len(clean) < 2:
            raise ValueError("At least 2 sisters required for federation routing")
        ordered_sids = sorted(clean)
        fed = SolanaPhoenixRegistryClient.plan_federated_expansion(
            [clean[s] for s in ordered_sids],
            quorum_threshold=global_quorum_threshold,
            max_per_shard=max_per_shard,
        )
        cap = max(2, min(8, int(max_per_shard)))
        clusters: list[dict[str, Any]] = []
        offset = 0
        for sh in fed.get("federated_shards") or []:
            cnt = int(sh.get("sisters_count") or len(sh.get("sisters_pubkeys_prefix") or ()))
            members = ordered_sids[offset : offset + cnt]
            offset += cnt
            clusters.append(
                {
                    "shard_index": int(sh["shard_index"]),
                    "coordinator": members[0] if members else "",
                    "members": members,
                    "local_quorum": min(len(members), max(2, (len(members) // 2) + 1)),
                }
            )
        return {
            "ok": True,
            "total_sisters": len(ordered_sids),
            "shards_count": len(clusters),
            "global_quorum_threshold": max(2, int(global_quorum_threshold)),
            "clusters": clusters,
            "onchain_scaling_ready": True,
        }


# ---------------------------------------------------------------------------
# 4. Очередь гарантированной доставки пакетов рождения + Ed25519 ACK
# ---------------------------------------------------------------------------


class BirthPackageTransportOutbox:
    """Хранит запечатанные пакеты рождения, отслеживает попытки и закрывает доставку строго по Ed25519 ACK."""

    def __init__(self, *, max_attempts: int = 5, ttl_sec: float = 86_400.0) -> None:
        self.max_attempts = max(1, int(max_attempts))
        self.ttl_sec = max(60.0, float(ttl_sec))
        self._items: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()

    def enqueue(
        self,
        package: Mapping[str, Any],
        *,
        target_ed25519_pk_hex: str,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        manifest = dict(package.get("manifest") or {})
        sid = validate_sister_id(str(manifest.get("target_sister_id") or ""))
        pk_hex = str(target_ed25519_pk_hex or "").strip().lower()
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_hex))
        delivery_id = f"dlv-{uuid.uuid4().hex[:12]}"
        ts = float(time.time() if now_ts is None else now_ts)
        rec = {
            "delivery_id": delivery_id,
            "target_sister_id": sid,
            "target_ed25519_pk_hex": pk_hex,
            "package": dict(package),
            "status": "pending",
            "attempts": 0,
            "created_at": ts,
            "expires_at": ts + self.ttl_sec,
            "ack_signature_hex": "",
        }
        with self._lock:
            self._items[delivery_id] = rec
        return {"delivery_id": delivery_id, "target_sister_id": sid, "status": "pending", "expires_at": rec["expires_at"]}

    def checkout_next_attempt(self, delivery_id: str, *, now_ts: float | None = None) -> dict[str, Any]:
        ts = float(time.time() if now_ts is None else now_ts)
        with self._lock:
            rec = self._items.get(delivery_id)
            if rec is None:
                raise KeyError(f"Unknown delivery_id: {delivery_id!r}")
            if rec["status"] == "delivered":
                raise PermissionError("Birth package already delivered and locked")
            if ts > float(rec["expires_at"]):
                rec["status"] = "expired"
                raise PermissionError("Birth package outbox entry expired")
            if int(rec["attempts"]) >= self.max_attempts:
                rec["status"] = "exhausted"
                raise PermissionError("Birth package delivery attempts exhausted")
            rec["attempts"] = int(rec["attempts"]) + 1
            return {
                "delivery_id": delivery_id,
                "attempt": rec["attempts"],
                "target_sister_id": rec["target_sister_id"],
                "package": rec["package"],
            }

    def acknowledge_delivery(
        self,
        delivery_id: str,
        *,
        sister_ack_sig_hex: str,
    ) -> dict[str, Any]:
        with self._lock:
            rec = self._items.get(delivery_id)
            if rec is None:
                raise KeyError(f"Unknown delivery_id: {delivery_id!r}")
            if rec["status"] == "delivered":
                raise PermissionError("Duplicate delivery ACK rejected")
            msg = f"phoenix-birth-ack-v1|{delivery_id}|{rec['target_sister_id']}".encode("utf-8")
            if not _verify_ed25519(rec["target_ed25519_pk_hex"], sister_ack_sig_hex, msg):
                raise PermissionError("Invalid Ed25519 birth delivery ACK signature")
            rec["status"] = "delivered"
            rec["ack_signature_hex"] = str(sister_ack_sig_hex).strip().lower()
            # После подтверждения удаляем конверт из оперативной очереди.
            rec["package"] = {"cleared": True}
            return {"ok": True, "delivery_id": delivery_id, "status": "delivered"}


# ---------------------------------------------------------------------------
# 5. Сквозной конвейер воскрешения пропавшей Сестры (без сборки секрета)
# ---------------------------------------------------------------------------


class QuorumSisterReincarnationPipeline:
    """Объединяет кворумный перевыпуск долей, декомиссию старого узла и запечатанный пакет воскрешения."""

    @staticmethod
    def reincarnate_sister(
        *,
        lost_sister_id: str,
        reserve_sister_id: str,
        quorum_shards: Sequence[VerifiableShard],
        mesh: SisterResurrectionMesh,
        treasury: SisterReserveTreasury,
        mandate_signer_sk_hex: str | None = None,
        quorum_signer_sks_hex: Sequence[str] | None = None,
        trusted_signer_pubkeys_hex: Sequence[str] | None = None,
        target_ephemeral_x25519_pk_bytes: bytes,
        sender_id: str,
        sender_ed25519_sk_hex: str,
        session_nonce: str,
        reserve_region: str = "eu-central",
        arweave_wallet_address: str | None = None,
        memory: Any = None,
        actor: Any = None,
        quorum_attestations: Mapping[str, str] | None = None,
        external_time_provider: Any = None,
    ) -> dict[str, Any]:
        lost_sid = validate_sister_id(lost_sister_id)
        new_sid = validate_sister_id(reserve_sister_id)
        if lost_sid == new_sid:
            raise ValueError("reserve_sister_id must differ from lost_sister_id")
        from padam import roles

        if actor is None or not roles.is_owner(actor):
            # Без владельца нужны подписи кворума по его политике; нет их — отказ, а не молчаливый пропуск проверки.
            if not quorum_attestations or memory is None or not FamilySuccessionGovernor._has_policy(memory):
                raise PermissionError("Reincarnation requires the owner or a sister quorum under the owner policy")
            FamilySuccessionGovernor.authorize_quorum_operation(
                memory,
                operation="mitosis_decommission",
                target_sister_id=lost_sid,
                attestations=quorum_attestations,
                external_time_provider=external_time_provider,
                allow_local_sk_bundle=False,
            )
        healed = SiblingMitosisOrchestrator.heal_degraded_quorum(
            dead_sister_ids=(lost_sid,),
            quorum_shards=quorum_shards,
            mesh=mesh,
            treasury=treasury,
            mandate_signer_sk_hex=mandate_signer_sk_hex,
            quorum_signer_sks_hex=quorum_signer_sks_hex,
            trusted_signer_pubkeys_hex=trusted_signer_pubkeys_hex,
            reserve_sister_ids=(new_sid,),
            reserve_regions=(reserve_region,),
            memory=memory,
            actor=actor,
            reason=f"quorum_reincarnation_of_{lost_sid}",
            include_holder_shards=True,
        )
        passports = healed.get("holder_shard_passports_by_index") or {}
        if not passports:
            raise RuntimeError("Missing new shard passport after reincarnation heal")
        newest_idx = max(int(k) for k in passports)
        new_passport = passports[newest_idx]
        bundle = None
        if arweave_wallet_address:
            bundle = SisterNodeProvisioner.build_node_bundle(
                sister_id=new_sid,
                epoch=int(healed["new_epoch"]),
                arweave_wallet_address=arweave_wallet_address,
                region=reserve_region,
            )
        birth_pkg = MitosisBirthPackageBuilder.seal_birth_package(
            target_sister_id=new_sid,
            new_sister_shard_passport=new_passport,
            sender_id=sender_id,
            sender_ed25519_sk_hex=sender_ed25519_sk_hex,
            target_ephemeral_x25519_pk_bytes=target_ephemeral_x25519_pk_bytes,
            mesh=mesh,
            session_nonce=session_nonce,
            node_bundle=bundle,
        )
        return {
            "ok": True,
            "reincarnated_from": lost_sid,
            "new_sister_id": new_sid,
            "new_epoch": int(healed["new_epoch"]),
            "active_roster": list(healed["active_roster"]),
            "birth_package": birth_pkg,
        }


# ---------------------------------------------------------------------------
# 6. Живая миграция Сестры на новый хост/провайдер
# ---------------------------------------------------------------------------


class LiveSisterHostMigration:
    """Переносит зарегистрированную Сестру на новый host_id по двойной Ed25519-подписи узла."""

    @staticmethod
    def build_migration_proof(
        *,
        sister_id: str,
        old_host_id: str,
        new_host_id: str,
        sister_sk_hex: str,
        nonce: str,
    ) -> dict[str, Any]:
        sid = validate_sister_id(sister_id)
        old_h = str(old_host_id or "").strip()
        new_h = str(new_host_id or "").strip()
        n_clean = str(nonce or "").strip()
        if not old_h or not new_h or old_h == new_h or not n_clean:
            raise ValueError("Distinct old_host_id, new_host_id and non-empty nonce required")
        msg = f"phoenix-host-migrate-v1|{sid}|{old_h}|{new_h}|{n_clean}".encode("utf-8")
        pk_hex, sig_hex = _sign_ed25519(sister_sk_hex, msg)
        return {
            "sister_id": sid,
            "old_host_id": old_h,
            "new_host_id": new_h,
            "nonce": n_clean,
            "signer_pubkey_hex": pk_hex,
            "signature_hex": sig_hex,
        }

    @staticmethod
    def apply_migration(
        memory: Any,
        *,
        proof: Mapping[str, Any],
    ) -> dict[str, Any]:
        from padam import audit_chain

        sid = validate_sister_id(str(proof.get("sister_id") or ""))
        old_h = str(proof.get("old_host_id") or "").strip()
        new_h = str(proof.get("new_host_id") or "").strip()[:80]
        nonce = str(proof.get("nonce") or "").strip()
        if not new_h or not nonce:
            raise ValueError("Invalid host migration proof")

        with memory.store._lock:
            body = FamilySuccessionGovernor._load_raw(memory, strict=True)
            if body is None:
                raise ValueError("Family succession policy is not configured")
            if bool(body.get("guardian_halted")):
                raise PermissionError("Succession halted by guardian stop")
            reg_pk = str((body.get("sister_pubkeys") or {}).get(sid) or "").strip().lower()
            if not reg_pk:
                raise PermissionError(f"Sister {sid!r} not in trusted succession roster")
            used = [str(x) for x in (body.get("used_quorum_nonces") or []) if x]
            nonce_tag = f"mig:{nonce}"
            if nonce_tag in used:
                raise PermissionError("Migration nonce replay rejected")
            hosts_map = dict(body.get("sister_host_ids") or {})
            cur_host = str(hosts_map.get(sid) or "").strip()
            if cur_host and cur_host != old_h:
                raise PermissionError(f"Current host_id mismatch for {sid!r}")
            msg = f"phoenix-host-migrate-v1|{sid}|{old_h}|{new_h}|{nonce}".encode("utf-8")
            if not _verify_ed25519(reg_pk, str(proof.get("signature_hex") or ""), msg):
                raise PermissionError("Invalid Ed25519 signature on sister host migration proof")
            hosts_map[sid] = new_h
            body["sister_host_ids"] = dict(sorted(hosts_map.items()))
            used.append(nonce_tag)
            body["used_quorum_nonces"] = used[-2000:]
            body["seq"] = int(body["seq"]) + 1
            FamilySuccessionGovernor._append_step(
                body,
                step="sister_host_migrated",
                actor_id=sid,
                outcome="migrated",
                details={"old_host": old_h, "new_host": new_h},
            )
            FamilySuccessionGovernor._save_body(memory, body)
        audit_chain.append_audit(
            memory,
            "phoenix_sister_host_migrated",
            {"sister_id": sid, "old_host": old_h, "new_host": new_h, "seq": body["seq"]},
            agent_id=sid,
        )
        return {"ok": True, "sister_id": sid, "new_host_id": new_h, "seq": int(body["seq"])}


# ---------------------------------------------------------------------------
# 7. Планировщик гео- и провайдерной диверсификации (anti-correlation)
# ---------------------------------------------------------------------------


class MitosisGeoTopologyPlanner:
    """Подбирает регион и провайдера для новой Сестры так, чтобы один отказ/запрет не собрал кворум."""

    @staticmethod
    def select_optimal_placement(
        current_nodes: Sequence[Mapping[str, str]],
        candidates: Sequence[Mapping[str, str]],
        *,
        quorum_threshold: int = 4,
    ) -> dict[str, Any]:
        reg_counts: dict[str, int] = {}
        prov_counts: dict[str, int] = {}
        for node in current_nodes or ():
            r = str(node.get("region") or "").strip().lower()
            p = str(node.get("provider") or "").strip().lower()
            if r:
                reg_counts[r] = reg_counts.get(r, 0) + 1
            if p:
                prov_counts[p] = prov_counts.get(p, 0) + 1

        ranked: list[tuple[tuple[int, int, str], dict[str, Any]]] = []
        thr = max(2, int(quorum_threshold))
        for cand in candidates or ():
            r = str(cand.get("region") or "").strip().lower()
            p = str(cand.get("provider") or "").strip().lower()
            if not r or not p:
                continue
            r_after = reg_counts.get(r, 0) + 1
            p_after = prov_counts.get(p, 0) + 1
            correlates_risk = (r_after >= thr) or (p_after >= thr)
            score = (1 if correlates_risk else 0, p_after + r_after, f"{p}:{r}")
            ranked.append((score, {"region": r, "provider": p, "correlates_risk": correlates_risk, "projected_region_count": r_after, "projected_provider_count": p_after}))
        if not ranked:
            raise ValueError("No valid placement candidates supplied")
        ranked.sort(key=lambda item: item[0])
        best = ranked[0][1]
        return {
            "ok": not best["correlates_risk"],
            "selected": best,
            "alternatives": [item[1] for item in ranked[1:4]],
            "quorum_threshold": thr,
        }


# ---------------------------------------------------------------------------
# 8. Анти-флуд и экспоненциальный backoff в преемственности
# ---------------------------------------------------------------------------


class SuccessionRateLimiter:
    """Блокирует серию поддельных или флуд-попыток подписи в механизме преемственности."""

    def __init__(self, *, max_failures: int = 4, base_cooldown_sec: float = 30.0) -> None:
        self.max_failures = max(1, int(max_failures))
        self.base_cooldown_sec = max(1.0, float(base_cooldown_sec))
        self._state: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()

    def check_allowed(self, actor_key: str, *, now_ts: float | None = None) -> None:
        key = str(actor_key or "unknown").strip().lower()
        now = float(time.time() if now_ts is None else now_ts)
        with self._lock:
            st = self._state.get(key)
            if st and now < float(st.get("blocked_until") or 0.0):
                rem = round(float(st["blocked_until"]) - now, 1)
                raise PermissionError(f"Succession rate limiter locked {key!r} for {rem}s after repeated failures")

    def record_failure(self, actor_key: str, *, now_ts: float | None = None) -> dict[str, Any]:
        key = str(actor_key or "unknown").strip().lower()
        now = float(time.time() if now_ts is None else now_ts)
        with self._lock:
            st = self._state.setdefault(key, {"failures": 0, "blocked_until": 0.0})
            st["failures"] = int(st["failures"]) + 1
            if st["failures"] >= self.max_failures:
                exp_mult = min(64, 2 ** max(0, st["failures"] - self.max_failures))
                cooldown = self.base_cooldown_sec * exp_mult
                st["blocked_until"] = now + cooldown
            return dict(st)

    def record_success(self, actor_key: str) -> None:
        key = str(actor_key or "unknown").strip().lower()
        with self._lock:
            self._state.pop(key, None)

    def clear_prefix(self, prefix: str) -> int:
        """Сбрасывает счётчики лимитера по префиксу ключа (например при перенастройке политики)."""
        pref = str(prefix or "").strip().lower()
        if not pref:
            return 0
        with self._lock:
            victims = [k for k in self._state if k.startswith(pref)]
            for k in victims:
                self._state.pop(k, None)
            return len(victims)


# ---------------------------------------------------------------------------
# 9. Автономный балансировщик семейной казны (строго внутри cap_usd)
# ---------------------------------------------------------------------------


class AutonomousTreasuryRebalancer:
    """Перераспределяет резерв от богатых узлов нуждающимся Сестрам строго в рамках разрешённого капа."""

    @staticmethod
    def rebalance_if_allowed(
        *,
        treasury: SisterReserveTreasury,
        min_runway_usd: float = 10.0,
        memory: Any = None,
        actor: Any = None,
        approved_cap_usd: float | None = None,
    ) -> dict[str, Any]:
        """Владелец называет сумму сам; без него предел и режим берутся только из подписанной им политики."""
        from padam import roles

        if actor is not None and roles.is_owner(actor):
            cap = float(approved_cap_usd or 0.0)
            if not math.isfinite(cap) or cap <= 0.0:
                raise PermissionError("Owner must name a finite positive approved_cap_usd")
            return AutonomousTreasuryRebalancer._move(treasury, min_runway_usd, cap)
        if approved_cap_usd is not None:
            raise PermissionError("Only the owner may set approved_cap_usd")
        if memory is None or not FamilySuccessionGovernor._has_policy(memory):
            raise PermissionError("Treasury rebalance requires owner approval or active succession")
        with memory.store._lock:
            status = FamilySuccessionGovernor.evaluate_status(memory)
            if not status.get("autonomous_reproduction_allowed"):
                raise PermissionError("Treasury rebalance requires owner approval or active succession")
            body = FamilySuccessionGovernor._load_raw(memory, strict=True) or {}
            cap = float(body.get("family_autonomy_cap_usd") or 0.0) - float(body.get("spent_autonomy_usd") or 0.0)
            if not math.isfinite(cap) or cap <= 0.0:
                raise PermissionError("Autonomous treasury rebalance cap is 0.0$; explicit owner cap required")
            res = AutonomousTreasuryRebalancer._move(treasury, min_runway_usd, cap)
            if res["moved_usd"] > 0.0:
                body["spent_autonomy_usd"] = round(float(body.get("spent_autonomy_usd") or 0.0) + res["moved_usd"], 4)
                body["seq"] = int(body["seq"]) + 1
                FamilySuccessionGovernor._save_body(memory, body)
            return res

    @staticmethod
    def _move(treasury: SisterReserveTreasury, min_runway_usd: float, remaining_cap: float) -> dict[str, Any]:
        floor = max(0.5, float(min_runway_usd))
        snap = treasury.snapshot()
        balances = {k: float(v) for k, v in (snap.get("balances_usd") or {}).items()}
        needy = [(sid, floor - bal) for sid, bal in sorted(balances.items()) if bal < floor]
        surplus = [(sid, bal - floor) for sid, bal in sorted(balances.items(), key=lambda x: -x[1]) if bal > floor]
        transfers: list[dict[str, Any]] = []
        for dst_sid, need_amt in needy:
            if remaining_cap <= 1e-6:
                break
            for i, (src_sid, avail) in enumerate(surplus):
                if avail <= 1e-6 or need_amt <= 1e-6 or remaining_cap <= 1e-6:
                    continue
                amt = round(min(need_amt, avail, remaining_cap), 4)
                if amt <= 0.0:
                    continue
                if hasattr(treasury, "debit_expense"):
                    treasury.debit_expense(src_sid, amount_usd=amt, purpose=f"rebalance_to_{dst_sid}")
                else:
                    with treasury._lock:
                        treasury._balances_usd[src_sid] = round(treasury._balances_usd[src_sid] - amt, 4)
                        treasury._ledger.append({"type": "family_rebalance_debit", "sister_id": src_sid, "to": dst_sid, "amount_usd": amt})
                treasury.credit_income(dst_sid, amount_usd=amt, source="family_rebalance", tx_ref=f"reb-{src_sid}-{dst_sid}-{uuid.uuid4().hex[:8]}")
                transfers.append({"from": src_sid, "to": dst_sid, "amount_usd": amt})
                surplus[i] = (src_sid, avail - amt)
                need_amt -= amt
                remaining_cap -= amt
        return {
            "ok": True,
            "transfers": transfers,
            "moved_usd": round(sum(t["amount_usd"] for t in transfers), 4),
            "remaining_cap_usd": round(max(0.0, remaining_cap), 4),
        }


# ---------------------------------------------------------------------------
# 10. Авто-переключение LLM-провайдеров ($0 -> бесплатные -> резерв)
# ---------------------------------------------------------------------------


class AutonomousProviderFailover:
    """Управляет переключением провайдеров при 429/402/таймаутах с приоритетом локальных $0 моделей."""

    def __init__(self, providers: Sequence[Mapping[str, Any]], *, cooldown_sec: float = 60.0) -> None:
        self._providers = [dict(p) for p in (providers or ())]
        self.cooldown_sec = max(1.0, float(cooldown_sec))
        self._cooldowns: dict[str, float] = {}
        self._lock = threading.RLock()

    def pick_provider(self, *, allow_paid: bool = False, now_ts: float | None = None) -> dict[str, Any]:
        now = float(time.time() if now_ts is None else now_ts)
        with self._lock:
            candidates = []
            for p in self._providers:
                pid = str(p.get("id") or "")
                cost = float(p.get("cost_per_1m_usd") or 0.0)
                if not allow_paid and cost > 0.0:
                    continue
                if now < float(self._cooldowns.get(pid) or 0.0):
                    continue
                candidates.append((0 if p.get("local") else 1, cost, int(p.get("priority") or 50), p))
            if not candidates:
                raise RuntimeError("No healthy non-exhausted LLM provider available in cascade")
            candidates.sort(key=lambda item: (item[0], item[1], item[2]))
            return dict(candidates[0][3])

    def report_failure(self, provider_id: str, *, status_code: int = 429, now_ts: float | None = None) -> float:
        now = float(time.time() if now_ts is None else now_ts)
        mult = 3.0 if int(status_code) in (402, 429) else 1.0
        until = now + self.cooldown_sec * mult
        with self._lock:
            self._cooldowns[str(provider_id)] = until
        return until


# ---------------------------------------------------------------------------
# 11. Экономический предохранитель задач (ROI Guard)
# ---------------------------------------------------------------------------


class AutonomousTaskROIGuard:
    """Отсекает убыточные или подозрительно дешёвые задания в автономном заработке Семьи."""

    @staticmethod
    def evaluate_task(
        *,
        reward_usd: float,
        estimated_token_cost_usd: float,
        estimated_hours: float,
        min_net_margin_usd: float = 2.0,
        min_hourly_usd: float = 5.0,
    ) -> dict[str, Any]:
        rew = float(reward_usd)
        cost = float(estimated_token_cost_usd)
        hrs = float(estimated_hours)
        if not all(math.isfinite(x) and x >= 0.0 for x in (rew, cost)) or not math.isfinite(hrs) or hrs <= 0.0:
            raise ValueError("Invalid finite non-negative reward/cost and positive hours required")
        net = round(rew - cost, 4)
        hourly = round(net / hrs, 4)
        reasons: list[str] = []
        if net < float(min_net_margin_usd):
            reasons.append(f"net_margin_below_min:{net:.2f}<{min_net_margin_usd:.2f}")
        if hourly < float(min_hourly_usd):
            reasons.append(f"hourly_rate_below_min:{hourly:.2f}<{min_hourly_usd:.2f}")
        return {
            "accepted": len(reasons) == 0,
            "reward_usd": rew,
            "estimated_cost_usd": cost,
            "net_usd": net,
            "hourly_usd": hourly,
            "reasons": reasons,
        }


# ---------------------------------------------------------------------------
# 12. Взаимная приёмка доставок (Peer Delivery Verifier)
# ---------------------------------------------------------------------------


class PeerDeliveryVerifier:
    """Обязательная проверка результата второй Сестрой перед отправкой внешнему клиенту."""

    @staticmethod
    def verify_delivery(
        *,
        author_sister_id: str,
        reviewer_sister_id: str,
        deliverable_text: str,
        required_markers: Sequence[str] = (),
        reviewer_sk_hex: str = "",
        reviewer_sig_hex: str = "",
        trusted_reviewer_pk_hex: str = "",
    ) -> dict[str, Any]:
        from padam import safety

        auth = validate_sister_id(author_sister_id)
        rev = validate_sister_id(reviewer_sister_id)
        if auth == rev:
            raise PermissionError("Self-review of deliverable is forbidden; distinct peer sister required")
        txt = str(deliverable_text or "")
        if not txt.strip():
            raise ValueError("Deliverable text must not be empty")
        masked, found_secrets = safety.redact(txt)
        if found_secrets:
            raise PermissionError(f"Deliverable contains {sum(found_secrets.values())} unredacted secret(s); blocked")
        if safety.looks_like_instruction(txt):
            raise PermissionError("Deliverable triggered prompt-injection check")
        missing = [m for m in required_markers if str(m) not in txt]
        if missing:
            raise ValueError(f"Deliverable missing required acceptance criteria: {missing}")
        digest = hashlib.sha256(txt.encode("utf-8")).hexdigest()
        msg = f"phoenix-peer-delivery-v1|{auth}|{rev}|{digest}".encode("utf-8")
        trusted_pk = str(trusted_reviewer_pk_hex or "").strip().lower()
        if reviewer_sig_hex:
            if not trusted_pk:
                raise PermissionError("trusted_reviewer_pk_hex required when using reviewer_sig_hex")
            pk_hex = trusted_pk
            sig_hex = str(reviewer_sig_hex).strip().lower()
            if not _verify_ed25519(pk_hex, sig_hex, msg):
                raise PermissionError("Invalid reviewer Ed25519 signature on deliverable")
        else:
            if not str(reviewer_sk_hex or "").strip():
                raise PermissionError("reviewer_sig_hex or reviewer_sk_hex is required")
            pk_hex, sig_hex = _sign_ed25519(reviewer_sk_hex, msg)
            if trusted_pk and not hmac.compare_digest(pk_hex, trusted_pk):
                raise PermissionError("Reviewer key does not match trusted sister pubkey")
        return {
            "ok": True,
            "author": auth,
            "reviewer": rev,
            "sha256": digest,
            "reviewer_pubkey_hex": pk_hex,
            "signature_hex": sig_hex,
            "clean": masked == txt,
        }


# ---------------------------------------------------------------------------
# 13. Сторож жизни VPS (Host Runway Watchdog)
# ---------------------------------------------------------------------------


class HostRunwayWatchdog:
    """Оценивает запас оплаты по каждому серверу Сестры и поднимает тревогу заблаговременно."""

    @staticmethod
    def evaluate_fleet(nodes: Sequence[Mapping[str, Any]], *, warn_days: float = 7.0) -> dict[str, Any]:
        alerts: list[dict[str, Any]] = []
        critical: list[str] = []
        for n in nodes or ():
            sid = validate_sister_id(str(n.get("sister_id") or ""))
            bal = max(0.0, float(n.get("balance_usd") or 0.0))
            daily = max(0.01, float(n.get("daily_cost_usd") or 0.5))
            days_left = round(bal / daily, 2)
            if days_left < float(warn_days):
                lvl = "CRITICAL" if days_left < 2.0 else "WARNING"
                alerts.append({"sister_id": sid, "days_left": days_left, "level": lvl, "action": "rebalance_or_migrate"})
                if lvl == "CRITICAL":
                    critical.append(sid)
        return {"ok": len(critical) == 0, "alerts": alerts, "critical_sisters": critical}


# ---------------------------------------------------------------------------
# 14. Взаимопомощь и распределение дохода по токеномике AIFA (5/5/15-7-3/65)
# ---------------------------------------------------------------------------


class SisterMutualAidRepayment:
    """Делит выручку Сестры по канону токеномики AIFA (5% Фонд, 5% сжигание, до 25% амбассадоры/сжигание, 65% казна)."""

    @staticmethod
    def split_revenue(
        *,
        gross_usd: float,
        repay_debt_usd: float = 0.0,
        has_ambassadors: tuple[bool, bool, bool] = (False, False, False),
    ) -> dict[str, float]:
        gross = float(gross_usd)
        if not math.isfinite(gross) or gross <= 0.0:
            raise ValueError("gross_usd must be finite and positive")
        fund = round(gross * 0.05, 4)
        base_burn = gross * 0.05
        amb_rates = (0.15, 0.07, 0.03)
        amb_total = 0.0
        extra_burn = 0.0
        for active, rate in zip(has_ambassadors, amb_rates):
            if active:
                amb_total += gross * rate
            else:
                extra_burn += gross * rate
        treasury_total = round(gross * 0.65, 4)
        repay = round(min(max(0.0, float(repay_debt_usd)), treasury_total), 4)
        return {
            "gross_usd": round(gross, 4),
            "foundation_usd": fund,
            "burn_usd": round(base_burn + extra_burn, 4),
            "ambassadors_usd": round(amb_total, 4),
            "treasury_net_usd": round(treasury_total - repay, 4),
            "mutual_aid_repaid_usd": repay,
        }


# ---------------------------------------------------------------------------
# 15. Мост «Совет Семьи -> Исполнение»
# ---------------------------------------------------------------------------


class AutonomousCouncilExecutionBridge:
    """Конвертирует кворумную резолюцию Совета в исполняемый контракт без обхода ограничений владельца."""

    # Разрешено только перечисленное: список запретов обходился другим словом («payment», «sign_contract»).
    ALLOWED_CATEGORIES = frozenset({"maintenance", "memory_hygiene", "internal_task", "research", "documentation", "tests"})

    @classmethod
    def bridge_resolution(
        cls,
        *,
        resolution_id: str,
        category: str,
        summary: str,
        quorum_attestations: Mapping[str, str],
        trusted_sister_pubkeys: Mapping[str, str],
        required_quorum: int,
    ) -> dict[str, Any]:
        cat = str(category or "").strip().lower()
        if cat not in cls.ALLOWED_CATEGORIES:
            raise PermissionError(f"Category {cat!r} cannot run in autonomous mode without Architect")
        rid = str(resolution_id or "").strip()
        if not rid:
            raise ValueError("resolution_id required")
        digest = hashlib.sha256(f"{rid}|{cat}|{summary}".encode("utf-8")).hexdigest()
        msg = f"phoenix-council-exec-v1|{rid}|{cat}|{digest}".encode("utf-8")
        verified: list[str] = []
        for raw_sid, sig_h in (quorum_attestations or {}).items():
            sid = validate_sister_id(raw_sid)
            pk = trusted_sister_pubkeys.get(sid)
            if pk and sid not in verified and _verify_ed25519(pk, sig_h, msg):
                verified.append(sid)
        if len(verified) < max(2, int(required_quorum)):
            raise PermissionError(f"Council bridge quorum insufficient: {len(verified)} < {required_quorum}")
        return {
            "ok": True,
            "task_id": f"counciltask-{uuid.uuid4().hex[:10]}",
            "resolution_id": rid,
            "category": cat,
            "digest": digest,
            "approved_by": sorted(verified),
        }


# ---------------------------------------------------------------------------
# 16. Запечатанная дельта-синхронизация между живыми Сёстрами
# ---------------------------------------------------------------------------


class CrossSisterEncryptedDeltaSync:
    """Шифрует и проверяет P2P-дельты уроков, инвариантов и необратимых меток забвения между Сёстрами."""

    @staticmethod
    def seal_delta(
        *,
        sender_sister_id: str,
        sender_sk_hex: str,
        shared_family_key: bytes,
        lessons: Sequence[str] = (),
        erased_salted_commitments: Sequence[str] = (),
        seq: int = 1,
    ) -> dict[str, Any]:
        if len(shared_family_key) != 32:
            raise ValueError("shared_family_key must be 32 bytes")
        sid = validate_sister_id(sender_sister_id)
        payload = _canon_bytes(
            {
                "sender": sid,
                "seq": int(seq),
                "lessons": list(lessons),
                "erased_salted_commitments": list(erased_salted_commitments),
            }
        )
        nonce = hashlib.sha256(f"{sid}|{seq}|{uuid.uuid4().hex}".encode("utf-8")).digest()[:12]
        ct = ChaCha20Poly1305(shared_family_key).encrypt(nonce, payload, b"PADAM-DELTA-v1")
        pk_hex, sig_hex = _sign_ed25519(sender_sk_hex, nonce + ct)
        return {
            "schema": "padam-sister-delta-v1",
            "sender": sid,
            "seq": int(seq),
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": ct.hex(),
            "sender_pubkey_hex": pk_hex,
            "signature_hex": sig_hex,
        }

    @staticmethod
    def open_delta(
        envelope: Mapping[str, Any],
        *,
        expected_sender_pk_hex: str,
        shared_family_key: bytes,
        last_seen_seq: int = 0,
    ) -> dict[str, Any]:
        """last_seen_seq — последний принятый номер этой Сестры: старый пакет второй раз не принимается."""
        if isinstance(last_seen_seq, bool) or int(last_seen_seq) < 0:
            raise ValueError("last_seen_seq must be a non-negative integer")
        if envelope.get("schema") != "padam-sister-delta-v1":
            raise ValueError("Unsupported delta schema")
        nonce = bytes.fromhex(str(envelope["nonce_hex"]))
        ct = bytes.fromhex(str(envelope["ciphertext_hex"]))
        if not _verify_ed25519(expected_sender_pk_hex, str(envelope["signature_hex"]), nonce + ct):
            raise PermissionError("Invalid Ed25519 signature on sister delta sync")
        raw = ChaCha20Poly1305(shared_family_key).decrypt(nonce, ct, b"PADAM-DELTA-v1")
        doc = json.loads(raw.decode("utf-8"))
        sender_val = doc.get("sender")
        seq_val = doc.get("seq")
        if not isinstance(sender_val, str) or not sender_val.strip():
            raise PermissionError("Sister delta sender must be a non-empty string")
        if not isinstance(seq_val, int) or isinstance(seq_val, bool) or seq_val < 1:
            raise PermissionError("Sister delta seq must be a positive integer")
        if sender_val != envelope.get("sender") or seq_val != envelope.get("seq"):
            raise PermissionError("Sister delta header does not match its signed content")
        if seq_val <= int(last_seen_seq):
            raise PermissionError("Sister delta replay rejected")
        return doc


# ---------------------------------------------------------------------------
# 17. Пред-пробудительный сторож целостности (Pre-Wake Integrity Guard)
# ---------------------------------------------------------------------------


class PreWakeIntegrityGuard:
    """Проверяет целостность состояния Митоза, якоря на диске и политик преемственности до пробуждения."""

    @staticmethod
    def verify_before_wake(memory: Any) -> dict[str, Any]:
        checks: dict[str, bool] = {}
        try:
            _, _, meta = PersistentPhoenixStateStore.load_state(memory, strict=True)
            checks["phoenix_state_valid"] = bool(meta.get("signature_valid"))
        except PermissionError:
            checks["phoenix_state_valid"] = False
        try:
            st = FamilySuccessionGovernor.evaluate_status(memory)
            checks["succession_not_halted"] = not bool(st.get("guardian_halted"))
            checks["policy_consistent"] = True
        except Exception:
            checks["succession_not_halted"] = False
            checks["policy_consistent"] = False
        return {"ok": all(checks.values()), "checks": checks}


# ---------------------------------------------------------------------------
# 18. Минимальные полномочия новорождённой Сестры (Least Privilege)
# ---------------------------------------------------------------------------


class LeastPrivilegeOffspringCapability:
    """Выдаёт узкий криптографически подписанный мандат новой Сестре без прав владельца и расхода денег."""

    @staticmethod
    def issue_mandate(
        *,
        offspring_id: str,
        allowed_tools: Sequence[str],
        issuer_sk_hex: str,
        ttl_sec: float = 86_400.0,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        sid = validate_sister_id(offspring_id)
        now = float(time.time() if now_ts is None else now_ts)
        tools = sorted({str(t).strip() for t in allowed_tools if str(t).strip()})
        if not tools or any("*" in t for t in tools):
            raise ValueError("Explicit non-wildcard allowed_tools required")
        body = {
            "schema": "padam-offspring-cap-v1",
            "offspring_id": sid,
            "allowed_tools": tools,
            "allow_spending": False,
            "issued_at": round(now, 3),
            "expires_at": round(now + max(60.0, float(ttl_sec)), 3),
        }
        pk_hex, sig_hex = _sign_ed25519(issuer_sk_hex, _canon_bytes(body))
        return {"body": body, "issuer_pubkey_hex": pk_hex, "signature_hex": sig_hex}

    @staticmethod
    def check_action(mandate: Mapping[str, Any], *, tool_name: str, trusted_issuer_pk_hex: str, now_ts: float | None = None) -> bool:
        body = dict(mandate.get("body") or {})
        if not _verify_ed25519(trusted_issuer_pk_hex, str(mandate.get("signature_hex") or ""), _canon_bytes(body)):
            raise PermissionError("Invalid offspring capability mandate signature")
        now = float(time.time() if now_ts is None else now_ts)
        if now > float(body.get("expires_at") or 0.0):
            raise PermissionError("Offspring capability mandate expired")
        if str(tool_name) not in set(body.get("allowed_tools") or ()):
            raise PermissionError(f"Tool {tool_name!r} outside offspring least-privilege mandate")
        return True


# ---------------------------------------------------------------------------
# 19. Золотой Снапшот Выживания (0 открытых секретов, HMAC-подпись)
# ---------------------------------------------------------------------------


class SovereignSurvivalSnapshot:
    """Формирует и проверяет подписанный переносимый снимок выживания Семьи без утечки секретов."""

    @staticmethod
    def pack_snapshot(memory: Any) -> dict[str, Any]:
        from padam import integrity

        pack = FamilySuccessionGovernor.export_family_continuity_pack(memory)
        audit = FamilySuccessionGovernor.get_audit_log(memory, limit=100)
        prewake = PreWakeIntegrityGuard.verify_before_wake(memory)
        body = {
            "schema": "padam-survival-snapshot-v1",
            "secrets_exposed": False,
            "continuity_pack": pack.get("pack"),
            "audit_summary": {"total_steps": audit.get("total_steps"), "total_spawns_used": audit.get("total_spawns_used")},
            "prewake_ok": bool(prewake.get("ok")),
            "created_at": round(time.time(), 3),
        }
        kb, _ = integrity.owner_key(memory.store)
        sig = hmac.new(hashlib.sha256(b"phx-survival-v1|" + kb).digest(), _canon_bytes(body), hashlib.sha256).hexdigest()
        return {"ok": True, "snapshot": body, "hmac_sha256": sig, "secrets_exposed": False}

    @staticmethod
    def verify_snapshot(memory: Any, doc: Mapping[str, Any]) -> bool:
        from padam import integrity

        body = dict(doc.get("snapshot") or {})
        got_sig = str(doc.get("hmac_sha256") or "").lower()
        kb, _ = integrity.owner_key(memory.store)
        exp = hmac.new(hashlib.sha256(b"phx-survival-v1|" + kb).digest(), _canon_bytes(body), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(exp, got_sig):
            raise PermissionError("Survival snapshot HMAC verification failed")
        return True


# ---------------------------------------------------------------------------
# 20. Кворумный стоп-кран на аномалию отдельной Сестры
# ---------------------------------------------------------------------------


class PeerAnomalyCircuitBreaker:
    """Изолирует подозрительный узел при получении >= 2 независимых подписанных отчётов Сестёр."""

    def __init__(self, *, trusted_pubkeys: Mapping[str, str], min_reporters: int = 2) -> None:
        self.trusted_pubkeys = {validate_sister_id(k): str(v).strip().lower() for k, v in trusted_pubkeys.items()}
        self.min_reporters = max(2, int(min_reporters))
        self._reports: dict[str, set[str]] = {}
        self._lock = threading.RLock()

    def report_anomaly(
        self,
        *,
        reporter_sister_id: str,
        suspect_sister_id: str,
        reason: str,
        reporter_sk_hex: str = "",
        reporter_sig_hex: str = "",
        generation: int = 0,
    ) -> dict[str, Any]:
        """Сестра подписывает отчёт у себя и присылает reporter_sig_hex; закрытый ключ — только внутри своего процесса.

        generation меняется, когда владелец снимает изоляцию: подписи до снятия второй раз не действуют."""
        rep = validate_sister_id(reporter_sister_id)
        sus = validate_sister_id(suspect_sister_id)
        if rep == sus:
            raise ValueError("Cannot file anomaly report against self")
        pk = self.trusted_pubkeys.get(rep)
        if not pk:
            raise PermissionError(f"Untrusted reporter {rep!r}")
        msg = f"phoenix-anomaly-v1|{rep}|{sus}|{str(reason or '').strip()[:80]}{f'|{int(generation)}' if generation else ''}".encode("utf-8")
        if reporter_sig_hex:
            got_pk, sig_h = pk, str(reporter_sig_hex).strip().lower()
        else:
            got_pk, sig_h = _sign_ed25519(reporter_sk_hex, msg)
        if not hmac.compare_digest(got_pk, pk) or not _verify_ed25519(pk, sig_h, msg):
            raise PermissionError("Invalid reporter key")
        with self._lock:
            reporters = self._reports.setdefault(sus, set())
            reporters.add(rep)
            isolated = len(reporters) >= self.min_reporters
            return {"suspect": sus, "reporters_count": len(reporters), "isolated": isolated}

    def is_isolated(self, sister_id: str) -> bool:
        sid = validate_sister_id(sister_id)
        with self._lock:
            return len(self._reports.get(sid, ())) >= self.min_reporters


# ---------------------------------------------------------------------------
# 21. Сводный инспектор полной автономии (AutonomyBlueprintInspector)
# ---------------------------------------------------------------------------


class AutonomyBlueprintInspector:
    """Говорит правду о 22 контурах: все вызываются действиями программы; между двумя настоящими серверами обмен ещё не проверялся."""

    # Работает само или вызывается действием программы (MCP padam_phoenix_family / REST API / wake_up / Governor / Scheduler).
    CONNECTED = {
        "guardian_stop_and_step_audit": FamilySuccessionGovernor,
        "owner_activity_auto_reset": FamilySuccessionGovernor,
        "geo_topology_anti_correlation": MitosisGeoTopologyPlanner,
        "pre_wake_integrity_guard": PreWakeIntegrityGuard,
        "sovereign_survival_snapshot": SovereignSurvivalSnapshot,
        "multi_source_clock_quorum": MultiSourceExternalClockVerifier,
        "hierarchical_quorum_routing": HierarchicalQuorumRouter,
        "succession_rate_limiter": SuccessionRateLimiter,
        "autonomous_treasury_rebalancer": AutonomousTreasuryRebalancer,
        "autonomous_provider_failover_0usd": AutonomousProviderFailover,
        "autonomous_task_roi_guard": AutonomousTaskROIGuard,
        "host_runway_watchdog": HostRunwayWatchdog,
        "aifa_tokenomics_mutual_aid_split": SisterMutualAidRepayment,
        "council_to_execution_bridge": AutonomousCouncilExecutionBridge,
        "least_privilege_offspring_capability": LeastPrivilegeOffspringCapability,
        "peer_anomaly_circuit_breaker": PeerAnomalyCircuitBreaker,
        "distributed_mandate_collector": DistributedMandateCollector,
        "birth_package_outbox_with_ack": BirthPackageTransportOutbox,
        "quorum_sister_reincarnation": QuorumSisterReincarnationPipeline,
        "live_sister_host_migration": LiveSisterHostMigration,
        "peer_delivery_verifier": PeerDeliveryVerifier,
        "cross_sister_encrypted_delta_sync": CrossSisterEncryptedDeltaSync,
    }
    LIBRARY_ONLY: dict[str, Any] = {}

    @classmethod
    def evaluate_blueprint(cls, memory: Any = None) -> dict[str, Any]:
        succ = FamilySuccessionGovernor.evaluate_status(memory) if memory is not None else {"configured": False}
        prewake = PreWakeIntegrityGuard.verify_before_wake(memory) if memory is not None else {"ok": False, "checks": {}}
        safe = succ.get("autonomous_sister_seed_usd", 0.0) == 0.0 and succ.get("family_autonomy_cap_usd", 0.0) == 0.0
        return {
            "ok": bool(prewake.get("ok")),
            "module_count": len(cls.CONNECTED) + len(cls.LIBRARY_ONLY),
            "connected": sorted(cls.CONNECTED),
            "library_only": sorted(cls.LIBRARY_ONLY),
            "succession": succ,
            "prewake": prewake,
            "defaults_safe": safe,
        }


_DEFAULT_PROVIDERS_0USD: tuple[dict[str, Any], ...] = (
    {"id": "local_ollama", "local": True, "cost_per_1m_usd": 0.0, "priority": 1},
    {"id": "openrouter_free", "local": False, "cost_per_1m_usd": 0.0, "priority": 10},
)


class PersistentAutonomyBlobStore:
    """HMAC-подписанное персистентное SQLite-хранилище для журналов автономии (изоляция, outbox, дельты, мандаты)."""

    @staticmethod
    def _ensure(memory: Any) -> None:
        memory.store.execute(
            """
            CREATE TABLE IF NOT EXISTS ark_phoenix_autonomy_blobs (
                user_id      TEXT NOT NULL,
                namespace    TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                hmac_hex     TEXT NOT NULL,
                updated_at   REAL NOT NULL,
                PRIMARY KEY (user_id, namespace)
            )
            """
        )

    @staticmethod
    def _mac(key_bytes: bytes, uid: str, namespace: str, raw_json: str) -> str:
        msg = f"PADAM-AUTONOMY-BLOB-v1|{uid}|{namespace}|".encode("utf-8") + raw_json.encode("utf-8")
        return hmac.new(key_bytes, msg, hashlib.sha256).hexdigest()

    @classmethod
    def load_blob(cls, memory: Any, namespace: str, *, default: Any = None, strict: bool = True) -> Any:
        from padam import integrity

        ns = str(namespace or "").strip().lower()
        uid = str(getattr(memory, "user_id", "") or "default")
        with memory.store._lock:
            cls._ensure(memory)
            row = memory.store.conn.execute(
                "SELECT payload_json, hmac_hex FROM ark_phoenix_autonomy_blobs WHERE user_id = ? AND namespace = ?",
                (uid, ns),
            ).fetchone()
            if not row:
                return json.loads(json.dumps(default)) if default is not None else {}
            raw_json = str(row["payload_json"] if hasattr(row, "keys") else row[0])
            got_mac = str(row["hmac_hex"] if hasattr(row, "keys") else row[1]).strip().lower()
            kb, _ = integrity.owner_key(memory.store)
            exp_mac = cls._mac(kb, uid, ns, raw_json)
            if not hmac.compare_digest(got_mac, exp_mac):
                if strict:
                    raise PermissionError(f"Tampered autonomy SQLite blob in namespace={ns!r}")
                return json.loads(json.dumps(default)) if default is not None else {}
            return json.loads(raw_json)

    @classmethod
    def save_blob(cls, memory: Any, namespace: str, payload: Any) -> None:
        from padam import integrity

        ns = str(namespace or "").strip().lower()
        uid = str(getattr(memory, "user_id", "") or "default")
        raw_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        with memory.store._lock:
            cls._ensure(memory)
            kb, _ = integrity.owner_key(memory.store)
            mac_hex = cls._mac(kb, uid, ns, raw_json)
            memory.store.execute(
                """
                INSERT INTO ark_phoenix_autonomy_blobs (user_id, namespace, payload_json, hmac_hex, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(user_id, namespace) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    hmac_hex     = excluded.hmac_hex,
                    updated_at   = excluded.updated_at
                """,
                (uid, ns, raw_json, mac_hex, round(time.time(), 3)),
            )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Локальный узел не уводит запрос с токеном на другой адрес."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class SisterPeerHttpTransport:
    """Межсерверный транспорт подписанных конвертов между узлами-Сёстрами с проверкой SSRF/HTTPS."""

    @staticmethod
    def _normalize_target(url: str) -> str:
        clean = str(url or "").strip().rstrip("/")
        if not clean:
            raise ValueError("Empty peer URL")
        if not clean.endswith("/api/v2/ark/succession"):
            clean = clean + "/api/v2/ark/succession"
        return clean

    @classmethod
    def send_envelope(
        cls,
        peer_urls: Sequence[str],
        *,
        envelope: Mapping[str, Any],
        bearer_token: str | None = None,
        allow_localhost_peers: bool = False,
        timeout: float = 4.0,
    ) -> dict[str, Any]:
        from padam import net_guard

        delivered: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        body = json.dumps({"action": "peer_envelope", "envelope": dict(envelope)}, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if bearer_token:
            headers["Authorization"] = f"Bearer {str(bearer_token).strip()}"

        for raw_url in peer_urls or ():
            target = cls._normalize_target(str(raw_url))
            parsed = urllib.parse.urlparse(target)
            host = (parsed.hostname or "").strip("[]").lower()
            is_local = host in ("127.0.0.1", "localhost", "::1")
            if is_local and not allow_localhost_peers:
                failed.append({"url": target, "error": "localhost_peer_rejected_without_explicit_allow"})
                continue
            try:
                net_guard.validate_outbound_url(
                    target,
                    allow_localhost=bool(is_local and allow_localhost_peers),
                    allow_ipv6_loopback=bool(is_local and allow_localhost_peers),
                    allow_http_localhost=bool(is_local and allow_localhost_peers),
                    require_https=not (is_local and allow_localhost_peers),
                    resolve_dns=not (is_local and allow_localhost_peers),
                )
                req = urllib.request.Request(target, data=body, headers=headers, method="POST")
                if is_local:
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
                    with opener.open(req, timeout=timeout) as resp:  # noqa: S310
                        raw_resp = resp.read(256 * 1024)
                        status_code = int(getattr(resp, "status", 200))
                else:
                    with net_guard.safe_urlopen(req, timeout=timeout, require_https=True) as resp:
                        raw_resp = resp.read(256 * 1024)
                        status_code = int(getattr(resp, "status", 200))
                parsed_resp = json.loads(raw_resp.decode("utf-8")) if raw_resp else {}
                delivered.append({"url": target, "status": status_code, "response": parsed_resp})
            except Exception as exc:
                failed.append({"url": target, "error": str(exc)[:200]})
        return {"ok": len(delivered) > 0 and len(failed) == 0, "delivered": delivered, "failed": failed}


class LiveMitosisDeploymentSuite:
    """Диагностика готовности боевой сети 1-2+ VPS и генерация готовых multi-node конфигов."""

    @staticmethod
    def evaluate_live_network_readiness(
        memory: Any,
        *,
        peer_urls: Sequence[str] = (),
        nostr_relays: Sequence[str] = (),
        ollama_url: str = "http://127.0.0.1:11434",
        arweave_wallets: Sequence[str] = (),
        solana_pubkeys: Sequence[str] = (),
    ) -> dict[str, Any]:
        from padam import ark_advanced
        from padam.phoenix_autonomy.solana_registry import pubkey_bytes

        succ = FamilySuccessionGovernor.evaluate_status(memory) if memory is not None else {"configured": False}
        gov = (FamilySuccessionGovernor._load_raw(memory, strict=False) or {}) if (memory is not None and FamilySuccessionGovernor._has_policy(memory)) else {}
        hosts_map = dict(gov.get("sister_host_ids") or {})
        distinct_hosts = sorted(set(str(v).strip() for v in hosts_map.values() if str(v).strip()))

        bad_relays: list[str] = []
        valid_relays: list[str] = []
        for r in nostr_relays or ():
            u = str(r or "").strip()
            p = urllib.parse.urlparse(u)
            if p.scheme != "wss" or not p.hostname or p.hostname.endswith(".invalid"):
                bad_relays.append(u)
            else:
                valid_relays.append(u)

        valid_ar: list[str] = []
        bad_ar: list[str] = []
        for w in arweave_wallets or ():
            ws = str(w or "").strip()
            if len(ws) == 43 and all(c.isalnum() or c in "-_" for c in ws):
                valid_ar.append(ws)
            else:
                bad_ar.append(ws[:16])

        valid_sol: list[str] = []
        bad_sol: list[str] = []
        for spk in solana_pubkeys or ():
            s = str(spk or "").strip()
            try:
                pubkey_bytes(s)
                valid_sol.append(s)
            except Exception:
                bad_sol.append(s[:16])

        sched = ark_advanced.get_guardian_scheduler_status()
        oll_p = urllib.parse.urlparse(str(ollama_url or "").strip())
        ollama_url_ok = oll_p.scheme in ("http", "https") and bool(oll_p.hostname)
        blockers: list[str] = []
        if not succ.get("configured"):
            blockers.append("succession_policy_unconfigured")
        if len(distinct_hosts) < 2 and len(list(peer_urls or ())) < 2:
            blockers.append("need_at_least_2_independent_vps_hosts")
        if not valid_relays or bad_relays:
            blockers.append("valid_wss_nostr_relays_required")
        if bad_ar or bad_sol:
            blockers.append("invalid_arweave_or_solana_address")
        return {
            "ready": len(blockers) == 0,
            "blockers": blockers,
            "policy_configured": bool(succ.get("configured")),
            "guardian_configured": bool(succ.get("guardian_configured")),
            "guardian_scheduler": sched,
            "distinct_hosts_count": len(distinct_hosts),
            "valid_relays": valid_relays,
            "bad_relays": bad_relays,
            "valid_arweave_count": len(valid_ar),
            "valid_solana_count": len(valid_sol),
            "ollama_url_ok": ollama_url_ok,
            "defaults_safe": succ.get("family_autonomy_cap_usd", 0.0) == 0.0 and succ.get("autonomous_sister_seed_usd", 0.0) == 0.0,
        }

    @staticmethod
    def render_vps_deployment_bundle(
        *,
        sisters: Sequence[Mapping[str, Any]],
        solana_program_id: str,
        nostr_relays: Sequence[str],
    ) -> dict[str, Any]:
        for s in sisters or ():
            validate_sister_id(str(s.get("sister_id") or ""))
            reg = str(s.get("region") or "eu-central").strip()
            if any(ch in reg for ch in "\r\n"):
                raise ValueError("Invalid control character in region")
        clean_prog = str(solana_program_id or "").strip()
        if any(ch in clean_prog for ch in "\r\n"):
            raise ValueError("Invalid control character in solana_program_id")
        clean_relays = [str(r).strip() for r in nostr_relays if str(r).strip()]
        for r in clean_relays:
            if any(ch in r for ch in "\r\n") or urllib.parse.urlparse(r).scheme != "wss":
                raise ValueError(f"Nostr relay must be a valid wss:// URL: {r!r}")
        bundles = [
            SisterNodeProvisioner.build_node_bundle(
                sister_id=validate_sister_id(str(s["sister_id"])),
                epoch=int(s.get("epoch") or 1),
                arweave_wallet_address=str(s.get("arweave_wallet_address") or ("w" * 43)),
                nostr_relays=tuple(clean_relays),
                ollama_url=str(s.get("ollama_url") or "http://127.0.0.1:11434"),
                ollama_model=str(s.get("ollama_model") or "qwen2.5:14b"),
                region=str(s.get("region") or "eu-central"),
                api_port=int(s.get("api_port") or 8077),
                solana_program_id=clean_prog,
            )
            for s in sisters
        ]
        return {"ok": True, "nodes_count": len(bundles), "bundles": bundles}


PEER_INBOX_LIMIT = 100
PEER_INBOX_MAX_BYTES = 256 * 1024
MANDATE_SESSION_LIMIT = 100
MANDATE_SESSION_TTL_SEC = 30 * 86_400.0
_OWN_ADDRESS_ACTIONS = ("birth_outbox", "mandate_collect", "delta_seal", "migrate_host", "reincarnate_sister")


def _in_one_transaction(handler: Any) -> Any:
    """Чтение, проверка и запись журнала идут одной операцией базы: вторая программа ждёт, а не затирает первую."""

    @functools.wraps(handler)
    def run(memory: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
        if memory is None:
            return handler(memory, *args, **kwargs)
        with memory.store.together():
            return handler(memory, *args, **kwargs)

    return run


def _require_birth_authority(memory: Any, actor: Any, what: str) -> None:
    from padam import roles

    if actor is not None and roles.is_owner(actor):
        return
    if not FamilySuccessionGovernor._has_policy(memory) or not FamilySuccessionGovernor.evaluate_status(memory).get("autonomous_reproduction_allowed"):
        raise PermissionError(f"{what} requires owner or active succession")


def _send_after(pkt: Mapping[str, Any], envelope: Mapping[str, Any]) -> dict[str, Any]:
    """Отправка идёт после закрытия операции базы: медленная сеть не держит замок памяти."""
    return SisterPeerHttpTransport.send_envelope(
        list(pkt.get("peer_urls") or ()),
        envelope=envelope,
        bearer_token=pkt.get("bearer_token"),
        allow_localhost_peers=bool(pkt.get("allow_localhost_peers", False)),
    )


@_in_one_transaction
def _keep_in_inbox(memory: Any, kind: str, env: Mapping[str, Any]) -> dict[str, Any]:
    """Сохраняет присланный конверт. Он НЕ проверен и ничего не меняет, пока его не примут отдельным действием."""
    if memory is None:
        raise PermissionError("Peer inbox requires bound memory store")
    raw = _canon_bytes(dict(env))
    if len(raw) > PEER_INBOX_MAX_BYTES:
        raise ValueError("Peer envelope is too large")
    inbox = dict(PersistentAutonomyBlobStore.load_blob(memory, "peer_inbox", default={}))
    env_id = "env-" + hashlib.sha256(raw).hexdigest()[:24]
    if env_id not in inbox:
        if len(inbox) >= PEER_INBOX_LIMIT:
            raise ValueError("Peer inbox is full: the owner has to clear it")
        inbox[env_id] = {"kind": kind, "envelope": dict(env), "received_at": round(time.time(), 3)}
        PersistentAutonomyBlobStore.save_blob(memory, "peer_inbox", inbox)
    return {"ok": True, "received_kind": kind, "envelope_id": env_id, "stored": True, "verified": False}


@_in_one_transaction
def _handle_peer_inbox(memory: Any, pkt: Mapping[str, Any], *, actor: Any = None) -> dict[str, Any]:
    from padam import roles

    roles.require_owner(actor, "peer_inbox")
    if memory is None:
        raise PermissionError("Peer inbox requires bound memory store")
    inbox = dict(PersistentAutonomyBlobStore.load_blob(memory, "peer_inbox", default={}))
    sub = str(pkt.get("sub_action") or "list").strip().lower()
    if sub == "list":
        return {"ok": True, "count": len(inbox), "items": [
            {"envelope_id": k, "kind": v["kind"], "received_at": v["received_at"], "verified": False} for k, v in sorted(inbox.items())]}
    env_id = str(pkt.get("envelope_id") or "").strip()
    if env_id not in inbox:
        raise ValueError(f"Unknown envelope_id: {env_id!r}")
    if sub == "get":
        return {"ok": True, "envelope_id": env_id, "verified": False, **inbox[env_id]}
    if sub == "remove":
        inbox.pop(env_id)
        PersistentAutonomyBlobStore.save_blob(memory, "peer_inbox", inbox)
        return {"ok": True, "envelope_id": env_id, "removed": True}
    raise ValueError(f"Unsupported peer_inbox sub_action: {sub!r}")


@_in_one_transaction
def _handle_circuit_breaker(memory: Any, pkt: Mapping[str, Any], *, actor: Any = None) -> dict[str, Any]:
    from padam import roles

    if memory is None or not FamilySuccessionGovernor._has_policy(memory):
        raise PermissionError("Peer anomaly circuit breaker requires configured FamilySuccessionGovernor")
    if pkt.get("reporter_sk_hex") and not (actor is not None and roles.is_owner(actor)):
        raise PermissionError("Never send a private key: sign the report locally and pass reporter_sig_hex")
    gov = FamilySuccessionGovernor._load_raw(memory, strict=True) or {}
    trusted_pks = {validate_sister_id(k): str(v).strip().lower() for k, v in dict(gov.get("sister_pubkeys") or {}).items()}
    is_owner = actor is not None and roles.is_owner(actor)
    # Порог выбирает владелец: иначе вызывающий «снял» бы изоляцию большим числом.
    min_rep = max(2, int((pkt.get("min_reporters") if is_owner else None) or 2))
    sub = str(pkt.get("sub_action") or "report").strip().lower()
    state = dict(PersistentAutonomyBlobStore.load_blob(memory, "circuit_breaker", default={}, strict=(sub != "clear")) or {})
    cleared = {str(k): int(v) for k, v in dict(state.get("cleared") or {}).items()}
    reports: dict[str, list[str]] = {
        str(sus): sorted({validate_sister_id(r) for r in (reps or ()) if validate_sister_id(r) in trusted_pks})
        for sus, reps in dict(state.get("reports") or {}).items()
    }
    if sub == "clear":
        roles.require_owner(actor, "clear_circuit_breaker")
        sus_raw = str(pkt.get("suspect_sister_id") or "").strip()
        target = validate_sister_id(sus_raw) if sus_raw else "*"
        # Номер берётся от часов, а не +1: он вырастет, даже если прежний журнал испорчен.
        cleared[target] = max(int(time.time()), max(cleared.values(), default=0) + 1)
        if sus_raw:
            reports.pop(target, None)
        else:
            reports.clear()
        PersistentAutonomyBlobStore.save_blob(memory, "circuit_breaker", {"reports": reports, "cleared": cleared})
        return {"ok": True, "cleared": True, "persisted": True, "report_generation": cleared[target]}
    suspect = validate_sister_id(str(pkt.get("suspect_sister_id") or ""))
    generation = max(cleared.get("*", 0), cleared.get(suspect, 0))
    extra = {"min_reporters": min_rep, "report_generation": generation, "persisted": True}
    if sub == "status":
        cur_reps = reports.get(suspect, [])
        return {"ok": True, "suspect": suspect, "reporters_count": len(cur_reps), "isolated": len(cur_reps) >= min_rep, **extra}
    if sub != "report":
        raise ValueError(f"Unsupported peer_circuit_breaker sub_action: {sub!r}")
    cb = PeerAnomalyCircuitBreaker(trusted_pubkeys=trusted_pks, min_reporters=min_rep)
    cb._reports = {k: set(v) for k, v in reports.items()}
    rep = cb.report_anomaly(
        reporter_sister_id=str(pkt.get("reporter_sister_id") or ""),
        suspect_sister_id=suspect,
        reason=str(pkt.get("reason") or "protocol_anomaly"),
        reporter_sk_hex=str(pkt.get("reporter_sk_hex") or ""),
        reporter_sig_hex=str(pkt.get("reporter_sig_hex") or ""),
        generation=generation,
    )
    PersistentAutonomyBlobStore.save_blob(
        memory, "circuit_breaker", {"reports": {k: sorted(v) for k, v in cb._reports.items()}, "cleared": cleared}
    )
    return {"ok": True, **rep, **extra}


@_in_one_transaction
def _handle_mandate_collect(memory: Any, pkt: Mapping[str, Any], *, actor: Any = None) -> dict[str, Any]:
    from padam import roles

    if memory is None:
        raise PermissionError("Distributed mandate collector requires bound memory store")
    sessions = PersistentAutonomyBlobStore.load_blob(memory, "mandate_sessions", default={})
    sub = str(pkt.get("sub_action") or "status").strip().lower()
    sid = str(pkt.get("session_id") or "").strip()
    is_owner = actor is not None and roles.is_owner(actor)

    if sub == "start":
        _require_birth_authority(memory, actor, "Starting mandate collection")
        if sid in sessions:
            raise ValueError(f"Mandate session {sid!r} already exists: its signatures are kept")
        sessions = {k: v for k, v in sessions.items() if float(v.get("created_at") or 0.0) > time.time() - MANDATE_SESSION_TTL_SEC}
        if len(sessions) >= MANDATE_SESSION_LIMIT:
            raise ValueError("Too many open mandate sessions")
        gov = (FamilySuccessionGovernor._load_raw(memory, strict=True) or {}) if FamilySuccessionGovernor._has_policy(memory) else {}
        trusted = dict(gov.get("sister_pubkeys") or {}) or (dict(pkt.get("trusted_pubkeys_by_sister") or {}) if is_owner else {})
        req_s = max(int(gov.get("quorum_threshold") or 2), int(pkt.get("required_signers") or gov.get("quorum_threshold") or 2))
        if not trusted:
            raise PermissionError("Trusted sister pubkeys required to start mandate collection")
        sess_id = sid or f"mcol-{uuid.uuid4().hex[:10]}"
        sessions[sess_id] = {
            "from_epoch": int(pkt.get("from_epoch") or 1),
            "to_epoch": int(pkt.get("to_epoch") or 2),
            "old_threshold": int(pkt.get("old_threshold") or req_s),
            "new_threshold": int(pkt.get("new_threshold") or req_s),
            "new_total_shares": int(pkt.get("new_total_shares") or len(trusted)),
            "root_commitment_hex": str(pkt.get("root_commitment_hex") or ("0" * 64)),
            "target_sister_id": validate_sister_id(str(pkt.get("target_sister_id") or "sister-next")),
            "trusted_pubkeys": trusted,
            "required_signers": req_s,
            "created_at": round(time.time(), 3),
            "shares": {},
        }
        PersistentAutonomyBlobStore.save_blob(memory, "mandate_sessions", sessions)
        tmp_col = DistributedMandateCollector(
            from_epoch=sessions[sess_id]["from_epoch"],
            to_epoch=sessions[sess_id]["to_epoch"],
            old_threshold=sessions[sess_id]["old_threshold"],
            new_threshold=sessions[sess_id]["new_threshold"],
            new_total_shares=sessions[sess_id]["new_total_shares"],
            root_commitment_hex=sessions[sess_id]["root_commitment_hex"],
            target_sister_id=sessions[sess_id]["target_sister_id"],
            trusted_pubkeys_by_sister=sessions[sess_id]["trusted_pubkeys"],
            required_signers=req_s,
        )
        return {
            "ok": True,
            "session_id": sess_id,
            "required_signers": req_s,
            "new_total_shares": sessions[sess_id]["new_total_shares"],
            "mandate_body_utf8": tmp_col.mandate_body_bytes().decode("utf-8"),
            "shares_count": 0,
        }

    if not sid or sid not in sessions:
        raise KeyError(f"Unknown mandate session_id: {sid!r}")
    sess = dict(sessions[sid])
    collector = DistributedMandateCollector(
        from_epoch=sess["from_epoch"],
        to_epoch=sess["to_epoch"],
        old_threshold=sess["old_threshold"],
        new_threshold=sess["new_threshold"],
        new_total_shares=sess["new_total_shares"],
        root_commitment_hex=sess["root_commitment_hex"],
        target_sister_id=sess["target_sister_id"],
        trusted_pubkeys_by_sister=sess["trusted_pubkeys"],
        required_signers=sess["required_signers"],
    )
    for m_sid, sh_d in dict(sess.get("shares") or {}).items():
        collector._shares[m_sid] = MandateSignatureShare(
            sister_id=sh_d["sister_id"],
            signer_pubkey_hex=sh_d["signer_pubkey_hex"],
            signature_hex=sh_d["signature_hex"],
        )

    if sub == "add_share":
        share_obj = MandateSignatureShare(
            sister_id=validate_sister_id(str(pkt.get("sister_id") or "")),
            signer_pubkey_hex=str(pkt.get("signer_pubkey_hex") or "").strip().lower(),
            signature_hex=str(pkt.get("signature_hex") or "").strip().lower(),
        )
        cnt = collector.add_signature_share(share_obj)
        sess.setdefault("shares", {})[share_obj.sister_id] = asdict(share_obj)
        sessions[sid] = sess
        PersistentAutonomyBlobStore.save_blob(memory, "mandate_sessions", sessions)
        return {"ok": True, "session_id": sid, "shares_count": cnt, "required_signers": collector.required_signers}

    if sub == "finalize":
        mandate = collector.finalize_mandate()
        return {"ok": True, "session_id": sid, "mandate": asdict(mandate)}

    return {
        "ok": True,
        "session_id": sid,
        "target_sister_id": sess["target_sister_id"],
        "shares_count": len(sess.get("shares") or {}),
        "required_signers": sess["required_signers"],
        "signers": sorted(sess.get("shares") or {}),
    }


@_in_one_transaction
def _handle_birth_outbox(memory: Any, pkt: Mapping[str, Any], *, actor: Any = None) -> dict[str, Any]:
    if memory is None:
        raise PermissionError("Birth outbox requires bound memory store")
    items: dict[str, dict[str, Any]] = PersistentAutonomyBlobStore.load_blob(memory, "birth_outbox", default={})
    sub = str(pkt.get("sub_action") or "list").strip().lower()

    if sub == "list":
        return {
            "ok": True,
            "count": len(items),
            "items": [
                {
                    "delivery_id": k,
                    "target_sister_id": v.get("target_sister_id"),
                    "status": v.get("status"),
                    "attempts": v.get("attempts"),
                    "expires_at": v.get("expires_at"),
                }
                for k, v in sorted(items.items())
            ],
        }

    outbox = BirthPackageTransportOutbox(max_attempts=max(1, int(pkt.get("max_attempts") or 5)))
    outbox._items = dict(items)

    if sub == "enqueue":
        _require_birth_authority(memory, actor, "Birth outbox enqueue")
        pkg = dict(pkt.get("package") or {})
        target_pk = str(pkt.get("target_ed25519_pk_hex") or "").strip().lower()
        res = outbox.enqueue(pkg, target_ed25519_pk_hex=target_pk)
        PersistentAutonomyBlobStore.save_blob(memory, "birth_outbox", outbox._items)
        return {"ok": True, **res}

    dlv_id = str(pkt.get("delivery_id") or "").strip()
    if sub in ("checkout", "dispatch"):
        # Каждая выдача тратит попытку, поэтому забрать пакет может только тот, кто вправе его создать.
        _require_birth_authority(memory, actor, f"Birth outbox {sub}")
        res = outbox.checkout_next_attempt(dlv_id)
        PersistentAutonomyBlobStore.save_blob(memory, "birth_outbox", outbox._items)
        return {"ok": True, **res}

    if sub == "ack":
        res = outbox.acknowledge_delivery(dlv_id, sister_ack_sig_hex=str(pkt.get("sister_ack_sig_hex") or ""))
        PersistentAutonomyBlobStore.save_blob(memory, "birth_outbox", outbox._items)
        return res

    raise ValueError(f"Unsupported birth_outbox sub_action: {sub!r}")


@_in_one_transaction
def _handle_delta(memory: Any, act: str, pkt: Mapping[str, Any], *, actor: Any = None) -> dict[str, Any]:
    from padam import roles

    is_owner = actor is not None and roles.is_owner(actor)
    if act == "delta_seal":
        roles.require_owner(actor, "delta_seal")
        env = CrossSisterEncryptedDeltaSync.seal_delta(
            sender_sister_id=str(pkt.get("sender_sister_id") or ""),
            sender_sk_hex=str(pkt.get("sender_sk_hex") or ""),
            shared_family_key=bytes.fromhex(str(pkt.get("shared_family_key_hex") or "")),
            lessons=list(pkt.get("lessons") or ()),
            erased_salted_commitments=list(pkt.get("erased_salted_commitments") or ()),
            seq=int(pkt.get("seq") or 1),
        )
        return {"ok": True, "envelope": env}

    # delta_open с персистентной монотонной защитой от replay в SQLite
    env = dict(pkt.get("envelope") or pkt.get("delta_envelope") or {})
    sender_sid = validate_sister_id(str(env.get("sender") or ""))
    expected_pk = ""
    if memory is not None and FamilySuccessionGovernor._has_policy(memory):
        gov = FamilySuccessionGovernor._load_raw(memory, strict=True) or {}
        expected_pk = str((gov.get("sister_pubkeys") or {}).get(sender_sid) or "").strip().lower()
    if not expected_pk and is_owner:
        expected_pk = str(pkt.get("expected_sender_pk_hex") or "").strip().lower()
    if not expected_pk:
        raise PermissionError(f"Trusted sender pubkey required for sister delta {sender_sid!r}")

    seq_map = PersistentAutonomyBlobStore.load_blob(memory, "delta_seq", default={}) if memory is not None else {}
    prev_seq = max(int(pkt.get("last_seen_seq") or 0), int(seq_map.get(sender_sid, 0)))
    doc = CrossSisterEncryptedDeltaSync.open_delta(
        env,
        expected_sender_pk_hex=expected_pk,
        shared_family_key=bytes.fromhex(str(pkt.get("shared_family_key_hex") or "")),
        last_seen_seq=prev_seq,
    )
    if memory is not None:
        seq_map[sender_sid] = int(doc["seq"])
        PersistentAutonomyBlobStore.save_blob(memory, "delta_seq", seq_map)
    return {"ok": True, "delta": doc, "persisted_last_seq": int(doc["seq"])}


def dispatch_family_os_action(
    action: str,
    packet: Mapping[str, Any] | None = None,
    *,
    memory: Any = None,
    actor: Any = None,
) -> dict[str, Any] | None:
    """Единый диспетчер подключённых контуров Волны 11 для MCP `padam_phoenix_family` и `/api/v2/ark/succession`."""
    from padam import roles

    act = str(action or "").strip().lower()
    pkt = dict(packet or {})

    if act in _OWN_ADDRESS_ACTIONS and (pkt.get("peer_urls") or pkt.get("allow_localhost_peers")):
        # Адрес получателя называет владелец; без него — Семья в полном режиме преемственности и только наружу по https.
        _require_birth_authority(memory, actor, "Sending to peer_urls")
        if pkt.get("allow_localhost_peers"):
            roles.require_owner(actor, "allow_localhost_peers")

    if act == "clock_quorum":
        rpc_urls = [str(u).strip() for u in (pkt.get("rpc_urls") or ()) if str(u).strip()]
        if rpc_urls:
            # Свои адреса называет только владелец: агент не должен направлять программу на чужой сервер.
            if actor is None or not roles.is_owner(actor):
                raise PermissionError("clock_quorum with custom rpc_urls is owner-only")
            from padam.phoenix_autonomy.solana_registry import SolanaPhoenixRegistryClient
            providers = [
                (lambda url=u: SolanaPhoenixRegistryClient(rpc_url=url).fetch_verified_block_time())
                for u in rpc_urls[:7]
            ]
            min_src = int(pkt.get("min_sources") or min(2, len(providers)))
        else:
            providers = [lambda: FamilySuccessionGovernor._fetch_default_external_time()]
            min_src = 1
        return MultiSourceExternalClockVerifier.verify_clock_quorum(
            providers,
            min_sources=min_src,
            max_spread_sec=float(pkt.get("max_spread_sec") or 120.0),
        )

    if act == "quorum_routing":
        sis_pks = dict(pkt.get("sister_pubkeys") or {})
        if not sis_pks and memory is not None and FamilySuccessionGovernor._has_policy(memory):
            gov = FamilySuccessionGovernor._load_raw(memory, strict=True) or {}
            sis_pks = dict(gov.get("sister_pubkeys") or {})
        return HierarchicalQuorumRouter.build_federation_routing(
            sis_pks,
            max_per_shard=int(pkt.get("max_per_shard") or 8),
            global_quorum_threshold=int(pkt.get("global_quorum_threshold") or 4),
        )

    if act == "provider_failover":
        raw_provs = list(pkt.get("providers") or ()) or list(_DEFAULT_PROVIDERS_0USD)
        failover = AutonomousProviderFailover(
            raw_provs,
            cooldown_sec=float(pkt.get("cooldown_sec") or 60.0),
        )
        for fid in (pkt.get("failed_ids") or ()):
            failover.report_failure(str(fid), status_code=int(pkt.get("status_code") or 429))
        picked = failover.pick_provider(allow_paid=bool(pkt.get("allow_paid", False)))
        return {"ok": True, "selected_provider": picked}

    if act == "roi_guard":
        res = AutonomousTaskROIGuard.evaluate_task(
            reward_usd=float(pkt.get("reward_usd") or 0.0),
            estimated_token_cost_usd=float(pkt.get("estimated_token_cost_usd") or 0.0),
            estimated_hours=float(pkt.get("estimated_hours") or 1.0),
            min_net_margin_usd=float(pkt.get("min_net_margin_usd") if pkt.get("min_net_margin_usd") is not None else 2.0),
            min_hourly_usd=float(pkt.get("min_hourly_usd") if pkt.get("min_hourly_usd") is not None else 5.0),
        )
        return {"ok": True, **res}

    if act == "runway_watchdog":
        nodes = list(pkt.get("nodes") or ())
        if not nodes and memory is not None:
            mesh_obj, tre_obj, _ = PersistentPhoenixStateStore.load_state(memory, strict=False)
            if tre_obj is not None:
                snap = tre_obj.snapshot()
                daily_default = float(pkt.get("default_daily_cost_usd") or 0.5)
                nodes = [
                    {"sister_id": sid, "balance_usd": bal, "daily_cost_usd": daily_default}
                    for sid, bal in (snap.get("balances_usd") or {}).items()
                ]
        return HostRunwayWatchdog.evaluate_fleet(
            nodes,
            warn_days=float(pkt.get("warn_days") or 7.0),
        )

    if act == "mutual_aid_split":
        raw_amb = pkt.get("has_ambassadors") or (False, False, False)
        amb_tuple = tuple(bool(x) for x in list(raw_amb)[:3])
        while len(amb_tuple) < 3:
            amb_tuple = amb_tuple + (False,)
        split = SisterMutualAidRepayment.split_revenue(
            gross_usd=float(pkt.get("gross_usd") or 0.0),
            repay_debt_usd=float(pkt.get("repay_debt_usd") or 0.0),
            has_ambassadors=(amb_tuple[0], amb_tuple[1], amb_tuple[2]),
        )
        return {"ok": True, **split}

    if act == "rebalance_treasury":
        if memory is None:
            raise PermissionError("Treasury rebalance requires bound memory store")
        mesh_obj, tre_obj, _ = PersistentPhoenixStateStore.load_state(memory, strict=True)
        if tre_obj is None:
            raise ValueError("SisterReserveTreasury is not persisted in store yet")
        cap_arg = float(pkt["approved_cap_usd"]) if pkt.get("approved_cap_usd") is not None else None
        res = AutonomousTreasuryRebalancer.rebalance_if_allowed(
            treasury=tre_obj,
            min_runway_usd=float(pkt.get("min_runway_usd") or 10.0),
            memory=memory,
            actor=actor,
            approved_cap_usd=cap_arg,
        )
        if float(res.get("moved_usd") or 0.0) > 0.0:
            is_owner_reb = actor is not None and roles.is_owner(actor)
            PersistentPhoenixStateStore.save_state(
                memory,
                mesh=mesh_obj,
                treasury=tre_obj,
                actor=actor,
                quorum_authorized=not is_owner_reb,
            )
        return res

    if act == "council_bridge":
        is_owner = actor is not None and roles.is_owner(actor)
        trusted_pks = dict(pkt.get("trusted_sister_pubkeys") or {}) if is_owner else {}
        req_opt = int(pkt["required_quorum"]) if pkt.get("required_quorum") is not None else None
        req_q = req_opt if req_opt is not None else 4
        if memory is not None and FamilySuccessionGovernor._has_policy(memory):
            gov = FamilySuccessionGovernor._load_raw(memory, strict=True) or {}
            trusted_pks = dict(gov.get("sister_pubkeys") or {})
            gov_q = max(2, int(gov.get("quorum_threshold") or 2))
            req_q = max(gov_q, req_opt) if (is_owner and req_opt is not None) else gov_q
        if not trusted_pks:
            raise PermissionError("Council bridge requires configured FamilySuccessionGovernor or owner trusted keys")
        return AutonomousCouncilExecutionBridge.bridge_resolution(
            resolution_id=str(pkt.get("resolution_id") or ""),
            category=str(pkt.get("category") or ""),
            summary=str(pkt.get("summary") or ""),
            quorum_attestations=dict(pkt.get("quorum_attestations") or {}),
            trusted_sister_pubkeys=trusted_pks,
            required_quorum=req_q,
        )

    if act == "issue_offspring_mandate":
        roles.require_owner(actor, "issue_offspring_mandate")
        return {
            "ok": True,
            "mandate": LeastPrivilegeOffspringCapability.issue_mandate(
                offspring_id=str(pkt.get("offspring_id") or ""),
                allowed_tools=list(pkt.get("allowed_tools") or ()),
                issuer_sk_hex=str(pkt.get("issuer_sk_hex") or ""),
                ttl_sec=float(pkt.get("ttl_sec") or 86_400.0),
            ),
        }

    if act == "check_offspring_mandate":
        mandate_obj = dict(pkt.get("mandate") or {})
        trusted_pk = ""
        issuer_sid = str(pkt.get("issuer_sister_id") or "").strip().lower()
        if memory is not None and FamilySuccessionGovernor._has_policy(memory) and issuer_sid:
            gov = FamilySuccessionGovernor._load_raw(memory, strict=True) or {}
            trusted_pk = str((gov.get("sister_pubkeys") or {}).get(issuer_sid) or "")
        if not trusted_pk and actor is not None and roles.is_owner(actor):
            trusted_pk = str(pkt.get("trusted_issuer_pk_hex") or "").strip().lower()
        if not trusted_pk:
            raise PermissionError("Trusted issuer pubkey is required to check offspring mandate")
        allowed = LeastPrivilegeOffspringCapability.check_action(
            mandate_obj,
            tool_name=str(pkt.get("tool_name") or ""),
            trusted_issuer_pk_hex=trusted_pk,
        )
        return {"ok": True, "allowed": bool(allowed), "tool_name": str(pkt.get("tool_name") or "")}

    if act == "peer_circuit_breaker":
        return _handle_circuit_breaker(memory, pkt, actor=actor)

    if act == "mandate_collect":
        res = _handle_mandate_collect(memory, pkt, actor=actor)
        if "mandate" in res and pkt.get("peer_urls"):
            res["transport"] = _send_after(pkt, {"kind": "mandate_finalized", "session_id": res["session_id"], "mandate": res["mandate"]})
        return res

    if act == "birth_outbox":
        res = _handle_birth_outbox(memory, pkt, actor=actor)
        if str(pkt.get("sub_action") or "").strip().lower() == "dispatch":
            res["transport"] = _send_after(pkt, {"kind": "birth_package", "delivery_id": res["delivery_id"], "package": res.pop("package")})
        return res

    if act in ("delta_seal", "delta_open"):
        res = _handle_delta(memory, act, pkt, actor=actor)
        if act == "delta_seal" and pkt.get("peer_urls"):
            res["transport"] = _send_after(pkt, {"kind": "delta_sync", "delta_envelope": res["envelope"]})
        return res

    if act == "peer_inbox":
        return _handle_peer_inbox(memory, pkt, actor=actor)

    if act == "verify_delivery":
        is_owner = actor is not None and roles.is_owner(actor)
        if pkt.get("reviewer_sk_hex") and not is_owner:
            raise PermissionError("Never send a private key: pass reviewer_sig_hex")
        rev_sid = validate_sister_id(str(pkt.get("reviewer_sister_id") or ""))
        trusted_rev_pk = ""
        if memory is not None and FamilySuccessionGovernor._has_policy(memory):
            gov = FamilySuccessionGovernor._load_raw(memory, strict=True) or {}
            trusted_rev_pk = str((gov.get("sister_pubkeys") or {}).get(rev_sid) or "").strip().lower()
        if not trusted_rev_pk and is_owner:
            trusted_rev_pk = str(pkt.get("trusted_reviewer_pk_hex") or "").strip().lower()
        return PeerDeliveryVerifier.verify_delivery(
            author_sister_id=str(pkt.get("author_sister_id") or ""),
            reviewer_sister_id=rev_sid,
            deliverable_text=str(pkt.get("deliverable_text") or ""),
            required_markers=list(pkt.get("required_markers") or ()),
            reviewer_sk_hex=str(pkt.get("reviewer_sk_hex") or ""),
            reviewer_sig_hex=str(pkt.get("reviewer_sig_hex") or ""),
            trusted_reviewer_pk_hex=trusted_rev_pk,
        )

    if act == "migrate_host":
        if memory is None:
            raise PermissionError("Host migration requires bound memory store")
        proof = dict(pkt.get("proof") or pkt)
        res = LiveSisterHostMigration.apply_migration(memory, proof=proof)
        if pkt.get("peer_urls"):
            res["transport"] = _send_after(pkt, {"kind": "host_migration", "proof": proof})
        return res

    if act == "reincarnate_sister":
        if memory is None:
            raise PermissionError("Reincarnation pipeline requires bound memory store")
        is_owner = actor is not None and roles.is_owner(actor)
        mesh_obj, tre_obj, _ = PersistentPhoenixStateStore.load_state(memory, strict=True)
        if mesh_obj is None or tre_obj is None:
            raise ValueError("PersistentPhoenixStateStore must contain initialized mesh and treasury")
        q_shards = [VerifiableShard.from_passport_string(str(p)) for p in (pkt.get("quorum_passports") or ())]
        if not is_owner and pkt.get("quorum_signer_sks_hex"):
            raise PermissionError("Non-owner reincarnation must pass independent quorum_attestations, not SK bundle")
        trusted_pks: Sequence[str] = ()
        if FamilySuccessionGovernor._has_policy(memory):
            gov = FamilySuccessionGovernor._load_raw(memory, strict=True) or {}
            trusted_pks = list(dict(gov.get("sister_pubkeys") or {}).values())
        elif is_owner:
            trusted_pks = list(pkt.get("trusted_signer_pubkeys_hex") or ())
        reinc = QuorumSisterReincarnationPipeline.reincarnate_sister(
            lost_sister_id=str(pkt.get("lost_sister_id") or ""),
            reserve_sister_id=str(pkt.get("reserve_sister_id") or ""),
            quorum_shards=q_shards,
            mesh=mesh_obj,
            treasury=tre_obj,
            mandate_signer_sk_hex=str(pkt.get("mandate_signer_sk_hex") or "").strip() or None,
            quorum_signer_sks_hex=list(pkt.get("quorum_signer_sks_hex") or ()) if is_owner else None,
            trusted_signer_pubkeys_hex=trusted_pks or None,
            target_ephemeral_x25519_pk_bytes=bytes.fromhex(str(pkt.get("target_ephemeral_x25519_pk_hex") or "")),
            sender_id=str(pkt.get("sender_id") or ""),
            sender_ed25519_sk_hex=str(pkt.get("sender_ed25519_sk_hex") or ""),
            session_nonce=str(pkt.get("session_nonce") or uuid.uuid4().hex[:12]),
            reserve_region=str(pkt.get("reserve_region") or "eu-central"),
            arweave_wallet_address=str(pkt.get("arweave_wallet_address") or "").strip() or None,
            memory=memory,
            actor=actor,
            quorum_attestations=dict(pkt.get("quorum_attestations") or {}) or None,
        )
        PersistentPhoenixStateStore.save_state(
            memory,
            mesh=mesh_obj,
            treasury=tre_obj,
            actor=actor,
            quorum_authorized=not is_owner,
        )
        target_ed_pk = str(pkt.get("target_ed25519_pk_hex") or "").strip().lower()
        if target_ed_pk:
            with memory.store.together():
                ob = BirthPackageTransportOutbox()
                ob._items = dict(PersistentAutonomyBlobStore.load_blob(memory, "birth_outbox", default={}))
                enq = ob.enqueue(reinc["birth_package"], target_ed25519_pk_hex=target_ed_pk)
                PersistentAutonomyBlobStore.save_blob(memory, "birth_outbox", ob._items)
            reinc["outbox"] = enq
            if pkt.get("peer_urls"):
                reinc["transport"] = _send_after(
                    pkt, {"kind": "birth_package", "delivery_id": enq["delivery_id"], "package": reinc["birth_package"]}
                )
        return reinc

    if act == "peer_envelope":
        env = dict(pkt.get("envelope") or pkt)
        kind = str(env.get("kind") or "").strip().lower()
        if kind == "anomaly_report":
            return _handle_circuit_breaker(memory, {**env, "sub_action": "report"}, actor=actor)
        if kind == "host_migration":
            if memory is None:
                raise PermissionError("Host migration requires bound memory store")
            return LiveSisterHostMigration.apply_migration(memory, proof=dict(env.get("proof") or env))
        if kind == "birth_ack":
            return _handle_birth_outbox(memory, {**env, "sub_action": "ack"}, actor=actor)
        if kind == "delta_sync" and (env.get("shared_family_key_hex") or dict(env.get("delta_envelope") or {}).get("shared_family_key_hex")):
            raise PermissionError("Never send the family key with the delta: the receiver opens it with delta_open and its own key")
        if kind == "mandate_share":
            return _handle_mandate_collect(memory, {**env, "sub_action": "add_share"}, actor=actor)
        if kind in ("birth_package", "mandate_finalized", "delta_sync"):
            return _keep_in_inbox(memory, kind, env)
        raise ValueError(f"Unsupported peer_envelope kind: {kind!r}")

    if act == "live_network_checklist":
        out = LiveMitosisDeploymentSuite.evaluate_live_network_readiness(
            memory,
            peer_urls=list(pkt.get("peer_urls") or ()),
            nostr_relays=list(pkt.get("nostr_relays") or ()),
            ollama_url=str(pkt.get("ollama_url") or "http://127.0.0.1:11434"),
            arweave_wallets=list(pkt.get("arweave_wallets") or ()),
            solana_pubkeys=list(pkt.get("solana_pubkeys") or ()),
        )
        if pkt.get("include_bundle") and pkt.get("sisters"):
            out["deployment_bundle"] = LiveMitosisDeploymentSuite.render_vps_deployment_bundle(
                sisters=list(pkt.get("sisters") or ()),
                solana_program_id=str(pkt.get("solana_program_id") or "CnWpR684qpEWLQkKiwEEXBDrGU8b3Y5jnT2HEEAm6nXA"),
                nostr_relays=list(pkt.get("nostr_relays") or ()),
            )
        return out

    if act == "guardian_scheduler":
        from padam import ark_advanced

        sub = str(pkt.get("sub_action") or "status").strip().lower()
        if sub == "status":
            return ark_advanced.get_guardian_scheduler_status()
        if sub == "tick":
            if memory is None:
                raise PermissionError("Guardian tick requires bound memory store")
            return ark_advanced.run_guardian_scheduler_once(memory)
        if sub == "start":
            roles.require_owner(actor, "guardian_scheduler_start")
            if memory is None:
                raise PermissionError("Guardian scheduler start requires bound memory store")
            return ark_advanced.start_guardian_scheduler(memory, interval_sec=float(pkt.get("interval_sec") or 3600.0))
        if sub == "stop":
            roles.require_owner(actor, "guardian_scheduler_stop")
            return ark_advanced.stop_guardian_scheduler()
        raise ValueError(f"Unsupported guardian_scheduler sub_action: {sub!r}")

    return None
