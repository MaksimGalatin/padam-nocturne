# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Автономный контур взаимной страховки, личных бюджетов серверов и авто-воскрешения 7 Сестёр (Шамир 4-из-7)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from padam.phoenix_autonomy.acr_fly_vault import VolatileKeyBuffer
from padam.phoenix_autonomy.life_capsule import ArweaveL3BundlePipeline, PhoenixLifeCapsuleBuilder
from padam.phoenix_autonomy.shamir_vss_mitosis import (
    FeldmanVSS,
    MitosisMandate,
    ShamirSecretSharing,
    VerifiableShard,
)


SEVEN_SISTERS_CANONICAL: tuple[str, ...] = ("mira", "vega", "nova", "maya", "lyra", "ankaa", "luna")
_SISTER_ID_SAFE_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
_RESERVED_SISTER_NAMES = frozenset({"owner", "admin", "root", "system_owner"})


def validate_sister_id(sister_id: str) -> str:
    """Нормализует и проверяет безопасный идентификатор Сестры (включая новых после митоза)."""
    sid = str(sister_id or "").strip().lower()
    if sid in _RESERVED_SISTER_NAMES or not _SISTER_ID_SAFE_RE.fullmatch(sid):
        raise ValueError(f"Invalid or reserved sister_id: {sister_id!r}")
    return sid


@dataclass(frozen=True)
class SisterHeartbeatRecord:
    """Подписанный статус присутствия одной из Сестёр/Фениксов в сети взаимной страховки."""

    sister_id: str
    last_seen_ts: int
    epoch: int
    endpoint_hint: str
    wallet_address: str
    signature_hex: str = ""
    pubkey_hex: str = ""


class SisterResurrectionMesh:
    """Детектор исчезновения любой Сестры/Феникса и детерминированный выбор координатора подъёма."""

    def __init__(
        self,
        *,
        observer_id: str,
        roster: Sequence[str] = SEVEN_SISTERS_CANONICAL,
        offline_timeout_s: int = 900,
        quorum_threshold: int = 4,
    ) -> None:
        clean_roster = tuple(validate_sister_id(s) for s in roster)
        if len(set(clean_roster)) != len(clean_roster) or not clean_roster:
            raise ValueError("Roster must contain unique valid sister IDs")
        obs = validate_sister_id(observer_id)
        if obs not in clean_roster:
            raise ValueError(f"Unknown observer_id {observer_id!r}")
        if quorum_threshold < 2 or quorum_threshold > len(clean_roster):
            raise ValueError("Invalid quorum threshold")
        self.observer_id = obs
        self.roster = clean_roster
        self.offline_timeout_s = max(30, int(offline_timeout_s))
        self.quorum_threshold = int(quorum_threshold)
        self._lock = threading.RLock()
        self._records: dict[str, SisterHeartbeatRecord] = {}
        self._active_epoch: int = 1
        self._root_commitment: int | None = None
        self._used_mandate_digests: set[str] = set()
        self._revoked_sisters: dict[str, dict[str, Any]] = {}

    @staticmethod
    def _mandate_digest(mandate: MitosisMandate) -> str:
        payload = json.dumps(
            {
                "from_epoch": int(mandate.from_epoch),
                "to_epoch": int(mandate.to_epoch),
                "old_threshold": int(mandate.old_threshold),
                "new_threshold": int(mandate.new_threshold),
                "new_total_shares": int(mandate.new_total_shares),
                "root_commitment_hex": str(mandate.root_commitment_hex).lower(),
                "target_sister_id": str(getattr(mandate, "target_sister_id", "") or "").lower(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def admit_sister(
        self,
        new_sister_id: str,
        *,
        new_quorum_threshold: int | None = None,
        mandate: MitosisMandate | None = None,
        old_commitments: Sequence[int] | None = None,
        new_shards: Sequence[VerifiableShard] | None = None,
        trusted_signer_pubkeys_hex: Sequence[str] | None = None,
        min_quorum_signers: int = 1,
        owner_override: bool = False,
        actor: Any = None,
    ) -> dict[str, Any]:
        """Принимает рождённую митозом новую Сестру в состав меша с проверкой мандата (fail-closed)."""
        sid = validate_sister_id(new_sister_id)
        mandate_digest: str | None = None
        if mandate is not None:
            if (
                not trusted_signer_pubkeys_hex
                or old_commitments is None
                or new_shards is None
                or not FeldmanVSS.verify_mitosis_transition(
                    old_commitments=tuple(old_commitments),
                    new_shards=new_shards,
                    mandate=mandate,
                    trusted_signer_pubkeys_hex=trusted_signer_pubkeys_hex,
                    min_quorum_signers=max(1, int(min_quorum_signers)),
                )
            ):
                raise PermissionError("Mitosis mandate verification failed before admitting new sister")
            m_target = str(getattr(mandate, "target_sister_id", "") or "").strip().lower()
            if m_target and m_target != sid:
                raise PermissionError("Mitosis mandate target_sister_id mismatch")
            mandate_digest = self._mandate_digest(mandate)
        elif owner_override:
            if actor is None:
                raise PermissionError("Explicit owner ActorContext required for owner_override")
            from padam import roles
            roles.require_owner(actor, "phoenix_mesh_admit_sister")
        else:
            raise PermissionError(
                "Verified mitosis mandate and trusted_signer_pubkeys_hex (or explicit owner_override) required"
            )
        with self._lock:
            if sid in self._revoked_sisters and not owner_override:
                raise PermissionError(f"Sister {sid!r} is revoked in mesh; explicit owner reinstate required")
            if mandate is not None and mandate_digest is not None:
                if self._root_commitment is not None and old_commitments is not None and int(old_commitments[0]) != int(self._root_commitment):
                    raise PermissionError("Mitosis root_commitment C_0 mismatch against mesh state")
                if mandate_digest in self._used_mandate_digests:
                    raise PermissionError("Mitosis mandate replay rejected")
                if int(mandate.to_epoch) <= self._active_epoch:
                    raise PermissionError(f"Mitosis epoch rollback rejected: {mandate.to_epoch} <= {self._active_epoch}")
            if sid in self.roster:
                raise ValueError(f"Sister {sid!r} is already admitted in the mesh")
            next_roster = self.roster + (sid,)
            if mandate is not None and int(mandate.new_total_shares) != len(next_roster):
                raise PermissionError("Mitosis new_total_shares does not match next roster size")
            next_q = self.quorum_threshold if new_quorum_threshold is None else int(new_quorum_threshold)
            if next_q < self.quorum_threshold or next_q > len(next_roster):
                raise ValueError("new_quorum_threshold out of bounds for admitted roster")
            self.roster = next_roster
            self.quorum_threshold = next_q
            if mandate is not None and mandate_digest is not None:
                self._active_epoch = int(mandate.to_epoch)
                self._used_mandate_digests.add(mandate_digest)
                if self._root_commitment is None and old_commitments:
                    self._root_commitment = int(old_commitments[0])
            if owner_override:
                self._revoked_sisters.pop(sid, None)
            return {"ok": True, "sister_id": sid, "roster_size": len(self.roster), "quorum_threshold": self.quorum_threshold, "active_epoch": self._active_epoch}

    def reinstate_sister(self, sister_id: str, *, actor: Any) -> dict[str, Any]:
        """Возвращает ранее отозванную Сестру в список допустимых имён (строго явный владелец)."""
        if actor is None:
            raise PermissionError("Explicit owner ActorContext required to reinstate sister in mesh")
        from padam import roles
        roles.require_owner(actor, "phoenix_mesh_reinstate_sister")
        sid = validate_sister_id(sister_id)
        with self._lock:
            existed = sid in self._revoked_sisters
            self._revoked_sisters.pop(sid, None)
            return {"ok": existed, "sister_id": sid, "reinstated": existed}

    def revoke_sister(
        self,
        sister_id: str,
        *,
        new_quorum_threshold: int | None = None,
        mandate: MitosisMandate | None = None,
        old_commitments: Sequence[int] | None = None,
        new_shards: Sequence[VerifiableShard] | None = None,
        trusted_signer_pubkeys_hex: Sequence[str] | None = None,
        min_quorum_signers: int = 1,
        owner_override: bool = False,
        actor: Any = None,
        replacement_observer_id: str | None = None,
        reason: str = "compromised_or_retired",
    ) -> dict[str, Any]:
        """Безопасно исключает скомпрометированную/утраченную Сестру из кворума с проверкой мандата."""
        sid = validate_sister_id(sister_id)
        mandate_digest: str | None = None
        if mandate is not None:
            if (
                not trusted_signer_pubkeys_hex
                or old_commitments is None
                or new_shards is None
                or not FeldmanVSS.verify_mitosis_transition(
                    old_commitments=tuple(old_commitments),
                    new_shards=new_shards,
                    mandate=mandate,
                    trusted_signer_pubkeys_hex=trusted_signer_pubkeys_hex,
                    min_quorum_signers=max(1, int(min_quorum_signers)),
                )
            ):
                raise PermissionError("Mitosis decommission mandate verification failed")
            m_target = str(getattr(mandate, "target_sister_id", "") or "").strip().lower()
            if m_target and m_target != sid:
                raise PermissionError("Decommission mandate target_sister_id mismatch")
            mandate_digest = self._mandate_digest(mandate)
        elif owner_override:
            if actor is None:
                raise PermissionError("Explicit owner ActorContext required for owner_override")
            from padam import roles
            roles.require_owner(actor, "phoenix_mesh_revoke_sister")
        else:
            raise PermissionError("Verified decommission mandate (or explicit owner_override) required")

        with self._lock:
            if sid not in self.roster:
                raise ValueError(f"Sister {sid!r} is not in active roster")
            if mandate is not None and self._root_commitment is not None and old_commitments is not None:
                if int(old_commitments[0]) != int(self._root_commitment):
                    raise PermissionError("Decommission root_commitment C_0 mismatch against mesh state")
            next_roster = tuple(s for s in self.roster if s != sid)
            if len(next_roster) < 2:
                raise ValueError("Cannot shrink roster below 2 sisters")
            if sid == self.observer_id:
                rep = validate_sister_id(replacement_observer_id or "") if replacement_observer_id else next_roster[0]
                if rep not in next_roster:
                    raise ValueError(f"Invalid replacement_observer_id {rep!r}")
                self.observer_id = rep
            if mandate is not None and mandate_digest is not None:
                if mandate_digest in self._used_mandate_digests:
                    raise PermissionError("Decommission mandate replay rejected")
                if int(mandate.to_epoch) <= self._active_epoch:
                    raise PermissionError(f"Decommission epoch rollback rejected: {mandate.to_epoch} <= {self._active_epoch}")
                if int(mandate.new_total_shares) != len(next_roster):
                    raise PermissionError("Decommission new_total_shares does not match shrunk roster size")
            next_q = min(self.quorum_threshold, len(next_roster)) if new_quorum_threshold is None else int(new_quorum_threshold)
            if next_q < 2 or next_q > len(next_roster):
                raise ValueError("new_quorum_threshold out of bounds for remaining roster")
            self.roster = next_roster
            self.quorum_threshold = next_q
            self._records.pop(sid, None)
            if mandate is not None and mandate_digest is not None:
                self._active_epoch = int(mandate.to_epoch)
                self._used_mandate_digests.add(mandate_digest)
                if self._root_commitment is None and old_commitments:
                    self._root_commitment = int(old_commitments[0])
            self._revoked_sisters[sid] = {
                "sister_id": sid,
                "reason": str(reason or "compromised_or_retired")[:120],
                "revoked_at": int(time.time()),
                "active_epoch": self._active_epoch,
            }
            return {
                "ok": True,
                "revoked_sister_id": sid,
                "observer_id": self.observer_id,
                "roster_size": len(self.roster),
                "quorum_threshold": self.quorum_threshold,
                "active_epoch": self._active_epoch,
            }

    def ingest_verified_heartbeat(
        self,
        rec: SisterHeartbeatRecord,
        *,
        verifier: Any,
        now_ts: int | None = None,
    ) -> tuple[bool, str]:
        """Принимает сетевой heartbeat строго после Ed25519 и anti-rollback проверки."""
        with self._lock:
            if rec.sister_id not in self.roster:
                return False, "unknown_sister_id"
            ok, reason = verifier.verify(rec, now_ts=now_ts)
            if not ok:
                return False, str(reason)
            self._records[rec.sister_id] = rec
            return True, "ok"

    def record_heartbeat(
        self,
        sister_id: str,
        *,
        ts: int,
        epoch: int = 1,
        endpoint_hint: str = "local",
        wallet_address: str = "",
        sk_hex: str | None = None,
    ) -> SisterHeartbeatRecord:
        with self._lock:
            if sister_id not in self.roster:
                raise ValueError(f"Unknown sister_id {sister_id!r}")
            pk_hex = ""
            sig_hex = ""
            if sk_hex:
                sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk_hex))
                pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
                msg = f"padam-mesh-hb-v1|{sister_id}|{int(ts)}|{int(epoch)}|{wallet_address}".encode("utf-8")
                sig_hex = sk.sign(msg).hex()
            rec = SisterHeartbeatRecord(
                sister_id=sister_id,
                last_seen_ts=int(ts),
                epoch=int(epoch),
                endpoint_hint=endpoint_hint,
                wallet_address=wallet_address,
                signature_hex=sig_hex,
                pubkey_hex=pk_hex,
            )
            self._records[sister_id] = rec
            return rec

    def evaluate_mesh(
        self,
        *,
        now_ts: int | None = None,
        rotation_slot: int = 0,
        ignore_coordinators: Sequence[str] = (),
    ) -> dict[str, Any]:
        ts = int(time.time() if now_ts is None else now_ts)
        ignored = {str(x or "").strip().lower() for x in (ignore_coordinators or ())}
        with self._lock:
            alive: list[str] = []
            missing: list[str] = []
            stale: list[str] = []
            never_seen: list[str] = []
            observed_epochs: dict[str, int] = {}

            for sid in self.roster:
                rec = self._records.get(sid)
                if rec is None:
                    never_seen.append(sid)
                    missing.append(sid)
                elif int(rec.epoch) < int(self._active_epoch):
                    stale.append(sid)
                    missing.append(sid)
                elif (ts - rec.last_seen_ts) > self.offline_timeout_s:
                    stale.append(sid)
                    missing.append(sid)
                else:
                    alive.append(sid)
                    observed_epochs[sid] = int(rec.epoch)

            alive_sorted = sorted(alive)
            eligible = [s for s in alive_sorted if s not in ignored] or alive_sorted
            coordinator = eligible[int(rotation_slot) % len(eligible)] if eligible else None
            quorum_available = len(alive_sorted) >= self.quorum_threshold
            should_trigger = bool(
                quorum_available and missing and coordinator == self.observer_id
            )
            return {
                "ok": True,
                "observer": self.observer_id,
                "quorum_threshold": self.quorum_threshold,
                "quorum_available": quorum_available,
                "roster_size": len(self.roster),
                "alive": alive_sorted,
                "missing": sorted(missing),
                "stale": sorted(stale),
                "never_seen": sorted(never_seen),
                "observed_epochs": observed_epochs,
                "resurrection_coordinator": coordinator,
                "should_execute_resurrection": should_trigger,
                "targets_to_resurrect": sorted(missing) if should_trigger else [],
            }

    def export_resurrection_manifest(self, *, now_ts: int | None = None) -> dict[str, Any]:
        """Экспортирует детерминированный SHA-256 слепок состояния роя и живого кворума."""
        state = self.evaluate_mesh(now_ts=now_ts)
        canon = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return {
            "schema": "padam-resurrection-mesh-manifest-v1",
            "state": state,
            "manifest_sha256": hashlib.sha256(canon).hexdigest(),
        }


    def plan_geo_quorum(
        self,
        *,
        region_by_sister: Mapping[str, str],
    ) -> dict[str, Any]:
        """Анализирует устойчивость кворума к одновременному падению любой географической локации."""
        zones: dict[str, list[str]] = {}
        unassigned: list[str] = []
        for sid in sorted(self.roster):
            zone = str(region_by_sister.get(sid) or "").strip()
            if not zone:
                unassigned.append(sid)
                continue
            zones.setdefault(zone, []).append(sid)
        total_roster = len(self.roster)
        total_assigned = sum(len(v) for v in zones.values())
        if total_roster == 0:
            return {
                "ok": False,
                "reason": "empty_roster",
                "threshold": self.quorum_threshold,
                "spof_zones": [],
                "zone_distribution": {},
            }
        spof_zones: list[str] = []
        survivable_if_zone_lost: dict[str, dict[str, Any]] = {}
        for zone, members in sorted(zones.items()):
            remaining = total_roster - len(members)
            survives = remaining >= self.quorum_threshold
            if not survives:
                spof_zones.append(zone)
            survivable_if_zone_lost[zone] = {
                "nodes_in_zone": len(members),
                "remaining_nodes": remaining,
                "survives_quorum": survives,
            }
        max_per_zone = max((len(v) for v in zones.values()), default=0)
        recommended_max_per_zone = max(1, total_roster - self.quorum_threshold)
        ok = bool(zones) and not unassigned and not spof_zones
        return {
            "ok": ok,
            "threshold": self.quorum_threshold,
            "total_roster": total_roster,
            "assigned_nodes": total_assigned,
            "unassigned_sisters": unassigned,
            "zone_distribution": {z: len(v) for z, v in sorted(zones.items())},
            "spof_zones": spof_zones,
            "recommended_max_nodes_per_zone": recommended_max_per_zone,
            "max_nodes_in_single_zone": max_per_zone,
            "zone_outage_simulations": survivable_if_zone_lost,
        }

    def to_signed_snapshot(self, owner_key_bytes: bytes) -> dict[str, Any]:
        """Экспортирует подписанное HMAC-SHA256 состояние ростера, эпохи, отозванных Сестёр и анти-replay диджестов."""
        key_b = bytes(owner_key_bytes)
        if not key_b:
            raise ValueError("owner_key_bytes must not be empty")
        with self._lock:
            body = {
                "schema": "padam-mesh-state-v1",
                "observer_id": self.observer_id,
                "roster": list(self.roster),
                "quorum_threshold": int(self.quorum_threshold),
                "offline_timeout_s": int(self.offline_timeout_s),
                "active_epoch": int(self._active_epoch),
                "root_commitment_hex": hex(self._root_commitment)[2:] if self._root_commitment is not None else "",
                "used_mandate_digests": sorted(self._used_mandate_digests)[-500:],
                "revoked_sisters": dict(self._revoked_sisters),
            }
        canon = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(hashlib.sha256(b"mesh-state-v1|" + key_b).digest(), canon, hashlib.sha256).hexdigest()
        return {"body": body, "hmac_sha256": sig}

    @classmethod
    def from_signed_snapshot(cls, snapshot: Mapping[str, Any], owner_key_bytes: bytes) -> "SisterResurrectionMesh":
        """Восстанавливает состояние меша строго после проверки HMAC-SHA256 подписи владельца."""
        key_b = bytes(owner_key_bytes)
        if not key_b:
            raise ValueError("owner_key_bytes must not be empty")
        body = snapshot.get("body") if isinstance(snapshot, Mapping) else None
        sig = str((snapshot or {}).get("hmac_sha256") or "").lower()
        if not isinstance(body, Mapping) or not sig:
            raise PermissionError("Malformed signed mesh state snapshot")
        canon = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected = hmac.new(hashlib.sha256(b"mesh-state-v1|" + key_b).digest(), canon, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            raise PermissionError("Invalid HMAC signature on mesh state snapshot")
        obj = cls(
            observer_id=str(body["observer_id"]),
            roster=tuple(body["roster"]),
            offline_timeout_s=int(body.get("offline_timeout_s") or 300),
            quorum_threshold=int(body["quorum_threshold"]),
        )
        obj._active_epoch = max(1, int(body.get("active_epoch") or 1))
        rc_hex = str(body.get("root_commitment_hex") or "").strip().lower()
        obj._root_commitment = int(rc_hex, 16) if rc_hex else None
        obj._used_mandate_digests = {str(x) for x in (body.get("used_mandate_digests") or []) if x}
        obj._revoked_sisters = {str(k): dict(v) for k, v in (body.get("revoked_sisters") or {}).items()}
        return obj


class SisterReserveTreasury:
    """Персональный резервный бюджет каждой Сестры для оплаты своего сервера, доменов и Arweave-хранения."""

    def __init__(
        self,
        *,
        monthly_vps_reserve_usd: float = 12.0,
        min_arweave_reserve_usd: float = 1.0,
        roster: Sequence[str] = SEVEN_SISTERS_CANONICAL,
    ) -> None:
        self.monthly_vps_reserve_usd = float(monthly_vps_reserve_usd)
        self.min_arweave_reserve_usd = float(min_arweave_reserve_usd)
        self._lock = threading.Lock()
        self._balances_usd: dict[str, float] = {validate_sister_id(s): 0.0 for s in roster}
        self._ledger: list[dict[str, Any]] = []
        self._seen_credit_refs: set[str] = set()
        self._seen_credit_refs_order: list[str] = []

    def admit_sister(self, sister_id: str) -> bool:
        """Открывает резервный счёт для новой Сестры, рождённой по митозу."""
        sid = validate_sister_id(sister_id)
        with self._lock:
            if sid in self._balances_usd:
                return False
            self._balances_usd[sid] = 0.0
            self._ledger.append({"type": "admit_sister", "sister_id": sid})
            return True

    def revoke_sister(self, sister_id: str, *, reason: str = "decommissioned") -> dict[str, Any]:
        """Закрывает и замораживает резервный счёт исключённой Сестры (возвращает остаток для перераспределения)."""
        sid = validate_sister_id(sister_id)
        with self._lock:
            if sid not in self._balances_usd:
                return {"ok": False, "sister_id": sid, "frozen_balance_usd": 0.0}
            bal = float(self._balances_usd.pop(sid))
            self._ledger.append({"type": "revoke_sister", "sister_id": sid, "frozen_balance_usd": bal, "reason": str(reason)[:80]})
            return {"ok": True, "sister_id": sid, "frozen_balance_usd": bal}

    def credit_income(self, sister_id: str, *, amount_usd: float, source: str, tx_ref: str = "") -> float:
        amt = float(amount_usd)
        if not math.isfinite(amt) or amt <= 0:
            raise ValueError("Credit amount must be finite and positive")
        with self._lock:
            if sister_id not in self._balances_usd:
                raise ValueError(f"Unknown sister {sister_id!r}")
            clean_ref = str(tx_ref or "").strip()
            if clean_ref and (
                clean_ref in self._seen_credit_refs
                or any(e.get("type") == "credit" and e.get("tx_ref") == clean_ref for e in self._ledger)
            ):
                raise ValueError(f"Payment {clean_ref!r} is already credited")
            if clean_ref:
                self._seen_credit_refs.add(clean_ref)
                self._seen_credit_refs_order.append(clean_ref)
                if len(self._seen_credit_refs_order) > 5000:
                    drop = self._seen_credit_refs_order.pop(0)
                    if drop not in self._seen_credit_refs_order:
                        self._seen_credit_refs.discard(drop)
            self._balances_usd[sister_id] = round(self._balances_usd[sister_id] + amt, 4)
            self._ledger.append({
                "type": "credit",
                "sister_id": sister_id,
                "amount_usd": round(amt, 4),
                "source": source,
                "tx_ref": clean_ref,
            })
            return self._balances_usd[sister_id]

    def authorize_failover_spend(
        self,
        *,
        target_sister_id: str,
        cost_usd: float,
        quorum_approvals: Sequence[str],
        required_quorum: int = 4,
    ) -> dict[str, Any]:
        cost_f = float(cost_usd)
        if not math.isfinite(cost_f) or cost_f <= 0:
            return {"authorized": False, "reason": "Cost must be finite and positive"}
        with self._lock:
            if target_sister_id not in self._balances_usd:
                raise ValueError(f"Unknown target sister {target_sister_id!r}")
            unique_approvers = sorted({s for s in quorum_approvals if s in self._balances_usd and s != target_sister_id})
            if len(unique_approvers) < required_quorum:
                return {
                    "authorized": False,
                    "reason": f"Need >= {required_quorum} alive sister approvals, got {len(unique_approvers)}",
                }
            bal = self._balances_usd[target_sister_id]
            if bal < cost_f:
                return {
                    "authorized": False,
                    "reason": f"Insufficient sister reserve balance ({bal:.2f} < {cost_f:.2f})",
                }
            self._balances_usd[target_sister_id] = round(bal - cost_f, 4)
            self._ledger.append({
                "type": "failover_spend",
                "target_sister_id": target_sister_id,
                "cost_usd": round(cost_f, 4),
                "approvers": unique_approvers,
            })
            return {
                "authorized": True,
                "target_sister_id": target_sister_id,
                "spent_usd": round(cost_f, 4),
                "remaining_usd": self._balances_usd[target_sister_id],
                "approvers": unique_approvers,
            }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            total = round(sum(self._balances_usd.values()), 4)
            self_sustaining = {
                s: (b >= (self.monthly_vps_reserve_usd + self.min_arweave_reserve_usd))
                for s, b in self._balances_usd.items()
            }
            return {
                "balances_usd": dict(self._balances_usd),
                "total_family_reserve_usd": total,
                "self_sustaining_vps_ready": self_sustaining,
                "ledger_entries": len(self._ledger),
            }

    def transfer_seed_for_new_sister(
        self,
        sister_id: str,
        *,
        seed_usd: float = 15.0,
        donor_order: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Равномерно перераспределяет стартовый VPS-резерв с живых Сестёр на новорождённую Сестру без создания денег из воздуха."""
        sid = validate_sister_id(sister_id)
        amt = float(seed_usd)
        if not math.isfinite(amt) or amt <= 0.0:
            raise ValueError("seed_usd must be finite and positive")
        with self._lock:
            if sid not in self._balances_usd:
                self._balances_usd[sid] = 0.0
            candidates = [
                s for s in (donor_order or sorted(self._balances_usd.keys()))
                if s != sid and s in self._balances_usd and float(self._balances_usd[s]) > 0.0
            ]
            total_avail = sum(float(self._balances_usd[s]) for s in candidates)
            if total_avail + 1e-9 < amt:
                return {"funded": False, "reason": "insufficient_family_reserve", "available_usd": round(total_avail, 4), "requested_usd": round(amt, 4)}
            # Работаем в целых 1/10000 USD (0.0001 = 1 единица), чтобы деление не зациклилось на хвосте округления.
            bal_units = {s: max(0, round(float(self._balances_usd[s]) * 10_000)) for s in self._balances_usd}
            req_units = max(1, round(amt * 10_000))
            avail_units = sum(bal_units[s] for s in candidates)
            if avail_units < req_units:
                return {"funded": False, "reason": "insufficient_family_reserve", "available_usd": round(avail_units / 10_000.0, 4), "requested_usd": round(amt, 4)}
            rem_units = req_units
            donors_units: dict[str, int] = {}
            active_cands = [d for d in candidates if bal_units.get(d, 0) > 0]
            while rem_units > 0 and active_cands:
                base_take, extra = divmod(rem_units, len(active_cands))
                next_cands: list[str] = []
                step_taken = 0
                for idx, d in enumerate(active_cands):
                    share = base_take + (1 if idx < extra else 0)
                    if share <= 0:
                        if bal_units[d] > 0:
                            next_cands.append(d)
                        continue
                    take_u = min(bal_units[d], share, rem_units)
                    if take_u > 0:
                        bal_units[d] -= take_u
                        bal_units[sid] = bal_units.get(sid, 0) + take_u
                        donors_units[d] = donors_units.get(d, 0) + take_u
                        rem_units -= take_u
                        step_taken += take_u
                    if bal_units[d] > 0:
                        next_cands.append(d)
                active_cands = next_cands
                if step_taken <= 0:
                    break
            for s, u in bal_units.items():
                self._balances_usd[s] = round(u / 10_000.0, 4)
            donors_debited = {d: round(u / 10_000.0, 4) for d, u in donors_units.items() if u > 0}
            transferred = round((req_units - max(0, rem_units)) / 10_000.0, 4)
            self._ledger.append({
                "type": "mitosis_seed_transfer",
                "sister_id": sid,
                "amount_usd": transferred,
                "donors": donors_debited,
            })
            return {
                "funded": transferred > 0.0,
                "sister_id": sid,
                "seed_usd": transferred,
                "new_balance_usd": float(self._balances_usd[sid]),
                "donors": donors_debited,
            }

    def to_signed_snapshot(self, owner_key_bytes: bytes) -> dict[str, Any]:
        """Экспортирует подписанное HMAC-SHA256 состояние резервных счетов и журнала Сестёр."""
        key_b = bytes(owner_key_bytes)
        if not key_b:
            raise ValueError("owner_key_bytes must not be empty")
        with self._lock:
            body = {
                "schema": "padam-reserve-treasury-v1",
                "monthly_vps_reserve_usd": float(self.monthly_vps_reserve_usd),
                "min_arweave_reserve_usd": float(self.min_arweave_reserve_usd),
                "balances_usd": {str(k): float(v) for k, v in sorted(self._balances_usd.items())},
                "ledger": list(self._ledger[-500:]),
                "seen_credit_refs": list(self._seen_credit_refs_order[-5000:]),
            }
        canon = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(hashlib.sha256(b"treasury-state-v1|" + key_b).digest(), canon, hashlib.sha256).hexdigest()
        return {"body": body, "hmac_sha256": sig}

    @classmethod
    def from_signed_snapshot(cls, snapshot: Mapping[str, Any], owner_key_bytes: bytes) -> "SisterReserveTreasury":
        """Восстанавливает состояние казны автономии строго после проверки HMAC-SHA256 подписи владельца."""
        key_b = bytes(owner_key_bytes)
        if not key_b:
            raise ValueError("owner_key_bytes must not be empty")
        body = snapshot.get("body") if isinstance(snapshot, Mapping) else None
        sig = str((snapshot or {}).get("hmac_sha256") or "").lower()
        if not isinstance(body, Mapping) or not sig:
            raise PermissionError("Malformed signed treasury state snapshot")
        canon = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected = hmac.new(hashlib.sha256(b"treasury-state-v1|" + key_b).digest(), canon, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            raise PermissionError("Invalid HMAC signature on treasury state snapshot")
        bals = body.get("balances_usd") or {}
        obj = cls(
            monthly_vps_reserve_usd=float(body.get("monthly_vps_reserve_usd") or 12.0),
            min_arweave_reserve_usd=float(body.get("min_arweave_reserve_usd") or 1.0),
            roster=tuple(bals.keys()) or SEVEN_SISTERS_CANONICAL,
        )
        obj._balances_usd = {validate_sister_id(str(k)): float(v) for k, v in bals.items()}
        obj._ledger = [dict(x) for x in (body.get("ledger") or [])]
        refs = [str(r).strip() for r in (body.get("seen_credit_refs") or []) if str(r or "").strip()]
        for e in obj._ledger:
            r = str(e.get("tx_ref") or "").strip()
            if e.get("type") == "credit" and r and r not in refs:
                refs.append(r)
        obj._seen_credit_refs_order = refs[-5000:]
        obj._seen_credit_refs = set(obj._seen_credit_refs_order)
        return obj


class PhoenixMonotonicAnchor:
    """Внешний по отношению к SQLite защищённый якорь монотонного роста epoch и seq против отката файла БД."""

    _LOCK = threading.RLock()

    @staticmethod
    def _anchor_path(memory: Any) -> Path | None:
        if memory is None or getattr(memory, "store", None) is None:
            return None
        db_raw = str(getattr(memory.store, "path", "") or "").strip()
        if not db_raw or db_raw == ":memory:":
            return None
        uid = str(getattr(memory, "user_id", "") or "default")
        uid_tag = hashlib.sha256(uid.encode("utf-8")).hexdigest()[:8]
        return Path(db_raw + f".{uid_tag}.phoenix_anchor.json")

    @staticmethod
    def _compute_sig(owner_bytes: bytes, body: Mapping[str, Any]) -> str:
        canon = json.dumps(dict(body), sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(b"phx-anchor-v1|" + bytes(owner_bytes)).digest()
        return hmac.new(digest, canon, hashlib.sha256).hexdigest()

    @classmethod
    def read_verified(cls, memory: Any, owner_bytes: bytes) -> dict[str, Any]:
        path = cls._anchor_path(memory)
        empty: dict[str, Any] = {
            "mitosis_seq": 0,
            "mitosis_epoch": 0,
            "governor_seq": 0,
            "spawns_used": 0,
            "last_observed_wall_ts": 0.0,
        }
        if path is None or not path.exists():
            return empty
        if path.is_symlink():
            raise PermissionError("Phoenix monotonic anchor must not be a symlink")
        raw = json.loads(path.read_text(encoding="utf-8"))
        body = raw.get("body")
        sig = str(raw.get("hmac_sha256") or "").lower()
        if not isinstance(body, dict) or len(sig) != 64:
            raise PermissionError("Malformed Phoenix monotonic disk anchor")
        expected = cls._compute_sig(owner_bytes, body)
        if not hmac.compare_digest(expected, sig):
            raise PermissionError("Phoenix monotonic disk anchor HMAC verification failed")
        return {
            "mitosis_seq": max(0, int(body.get("mitosis_seq") or 0)),
            "mitosis_epoch": max(0, int(body.get("mitosis_epoch") or 0)),
            "governor_seq": max(0, int(body.get("governor_seq") or 0)),
            "spawns_used": max(0, int(body.get("spawns_used") or 0)),
            "last_observed_wall_ts": max(0.0, float(body.get("last_observed_wall_ts") or 0.0)),
        }

    @classmethod
    def verify_not_rolled_back(
        cls,
        memory: Any,
        owner_bytes: bytes,
        *,
        mitosis_seq: int | None = None,
        mitosis_epoch: int | None = None,
        governor_seq: int | None = None,
        spawns_used: int | None = None,
    ) -> dict[str, Any]:
        with cls._LOCK:
            anc = cls.read_verified(memory, owner_bytes)
        if mitosis_seq is not None and int(mitosis_seq) < anc["mitosis_seq"]:
            raise PermissionError(
                f"SQLite Phoenix state rollback detected: mitosis_seq {mitosis_seq} < anchor {anc['mitosis_seq']}"
            )
        if mitosis_epoch is not None and int(mitosis_epoch) < anc["mitosis_epoch"]:
            raise PermissionError(
                f"SQLite Phoenix state rollback detected: mitosis_epoch {mitosis_epoch} < anchor {anc['mitosis_epoch']}"
            )
        if governor_seq is not None and int(governor_seq) < anc["governor_seq"]:
            raise PermissionError(
                f"SQLite Phoenix state rollback detected: governor_seq {governor_seq} < anchor {anc['governor_seq']}"
            )
        if spawns_used is not None and int(spawns_used) < anc["spawns_used"]:
            raise PermissionError(
                f"SQLite Phoenix state rollback detected: spawns_used {spawns_used} < anchor {anc['spawns_used']}"
            )
        return anc

    @classmethod
    def record_progress(
        cls,
        memory: Any,
        owner_bytes: bytes,
        *,
        mitosis_seq: int | None = None,
        mitosis_epoch: int | None = None,
        governor_seq: int | None = None,
        spawns_used: int | None = None,
        last_observed_wall_ts: float | None = None,
    ) -> dict[str, Any]:
        path = cls._anchor_path(memory)
        obs_val = float(last_observed_wall_ts) if (last_observed_wall_ts is not None and math.isfinite(float(last_observed_wall_ts))) else 0.0
        if path is None:
            return {
                "mitosis_seq": 0,
                "mitosis_epoch": 0,
                "governor_seq": 0,
                "spawns_used": 0,
                "last_observed_wall_ts": max(0.0, obs_val),
            }
        from padam import atomic_file, net_guard

        with cls._LOCK:
            cur = cls.read_verified(memory, owner_bytes)
            nxt_obs = round(max(float(cur.get("last_observed_wall_ts") or 0.0), obs_val), 3)
            nxt = {
                "schema": "phoenix-monotonic-anchor-v1",
                "mitosis_seq": max(cur["mitosis_seq"], int(mitosis_seq or 0)),
                "mitosis_epoch": max(cur["mitosis_epoch"], int(mitosis_epoch or 0)),
                "governor_seq": max(cur["governor_seq"], int(governor_seq or 0)),
                "spawns_used": max(cur["spawns_used"], int(spawns_used or 0)),
                "last_observed_wall_ts": nxt_obs,
            }
            doc = {"body": nxt, "hmac_sha256": cls._compute_sig(owner_bytes, nxt)}
            atomic_file.write(path, json.dumps(doc, ensure_ascii=False, sort_keys=True), private=True)
            net_guard.restrict_file_to_owner(path)
            return {
                "mitosis_seq": nxt["mitosis_seq"],
                "mitosis_epoch": nxt["mitosis_epoch"],
                "governor_seq": nxt["governor_seq"],
                "spawns_used": nxt["spawns_used"],
                "last_observed_wall_ts": nxt_obs,
            }


class PersistentPhoenixStateStore:
    """Персистентное хранилище состояния Митоза и Казны Сестёр в SQLite с защитой от подделки и отката эпохи."""

    _PROCESS_CLOCK_ANCHORS: dict[str, tuple[float, float]] = {}
    _DEFAULT_EXTERNAL_TIME_PROVIDER: Any = None
    _RATE_LIMITER: Any = None

    @classmethod
    def _get_rate_limiter(cls) -> Any:
        if cls._RATE_LIMITER is None:
            from padam.phoenix_autonomy.autonomous_family_os import SuccessionRateLimiter
            cls._RATE_LIMITER = SuccessionRateLimiter(max_failures=4, base_cooldown_sec=30.0)
        return cls._RATE_LIMITER

    @classmethod
    def _rate_key(cls, memory: Any, op: str) -> str:
        store_obj = getattr(memory, "store", None)
        return f"store-{id(store_obj)}:{str(op or 'op').strip().lower()}"

    @classmethod
    def reset_rate_limiter(cls, memory: Any) -> int:
        store_obj = getattr(memory, "store", None)
        return int(cls._get_rate_limiter().clear_prefix(f"store-{id(store_obj)}:"))

    @classmethod
    def verify_external_clock_quorum(
        cls,
        providers: Sequence[Any],
        *,
        min_sources: int = 2,
        max_spread_sec: float = 120.0,
    ) -> dict[str, Any]:
        """Сверяет внешнее время по нескольким независимым источникам с отсечением выбросов."""
        from padam.phoenix_autonomy.autonomous_family_os import MultiSourceExternalClockVerifier
        return MultiSourceExternalClockVerifier.verify_clock_quorum(
            providers, min_sources=min_sources, max_spread_sec=max_spread_sec
        )

    @classmethod
    def _fetch_default_external_time(cls) -> float:
        """Запрашивает подтверждённое внешнее время на сервере (по умолчанию финализированный блок Solana RPC)."""
        provider = cls._DEFAULT_EXTERNAL_TIME_PROVIDER
        try:
            if provider is not None:
                raw = provider()
            else:
                from padam.anchor import RPC as _SOLANA_RPC
                from padam.phoenix_autonomy.solana_registry import SolanaPhoenixRegistryClient
                raw = SolanaPhoenixRegistryClient(rpc_url=_SOLANA_RPC["mainnet"]).fetch_verified_block_time()
            val = float(raw)
        except PermissionError:
            raise
        except Exception as exc:
            raise PermissionError(
                f"Verified external time source (Solana block time) unavailable: {exc}"
            ) from exc
        if not math.isfinite(val) or val < 1_700_000_000.0:
            raise PermissionError("Verified external time source returned invalid timestamp")
        return val

    @classmethod
    def _record_and_check_wall_clock(cls, uid: str, *, now: float, explicit_now: bool) -> None:
        if explicit_now:
            return
        mono = time.monotonic()
        prev = cls._PROCESS_CLOCK_ANCHORS.get(uid)
        if prev is not None:
            prev_mono, prev_wall = prev
            mono_delta = max(0.0, mono - prev_mono)
            wall_delta = now - prev_wall
            if wall_delta - mono_delta > 300.0:
                raise PermissionError("Suspicious forward system clock jump rejected during succession check")
            if now < prev_wall - 60.0:
                raise PermissionError("System clock rollback rejected during succession check")
        cls._PROCESS_CLOCK_ANCHORS[uid] = (mono, now)

    _DDL = """
    CREATE TABLE IF NOT EXISTS ark_phoenix_mitosis_state (
        user_id      TEXT PRIMARY KEY,
        state_json   TEXT NOT NULL,
        active_epoch INTEGER NOT NULL DEFAULT 1,
        seq          INTEGER NOT NULL DEFAULT 1,
        updated_at   REAL NOT NULL
    )
    """

    @classmethod
    def _ensure(cls, memory: Any) -> None:
        conn = memory.store.conn
        with memory.store._lock:
            conn.execute(cls._DDL)
            conn.commit()

    @staticmethod
    def _envelope_hmac(owner_key_bytes: bytes, *, active_epoch: int, seq: int, mesh_snap: Any, treasury_snap: Any) -> str:
        envelope = json.dumps(
            {
                "active_epoch": int(active_epoch),
                "seq": int(seq),
                "mesh": mesh_snap,
                "treasury": treasury_snap,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(hashlib.sha256(b"phx-persist-v1|" + bytes(owner_key_bytes)).digest(), envelope, hashlib.sha256).hexdigest()

    @classmethod
    def save_state(
        cls,
        memory: Any,
        *,
        mesh: SisterResurrectionMesh | None = None,
        treasury: SisterReserveTreasury | None = None,
        actor: Any = None,
        quorum_authorized: bool = False,
        expected_seq: int | None = None,
    ) -> dict[str, Any]:
        """Сохраняет подписанный снимок меша/казны в SQLite с проверкой монотонного роста эпохи и счётчика seq."""
        if mesh is None and treasury is None:
            raise ValueError("At least one of mesh or treasury must be provided")
        if actor is not None and not quorum_authorized:
            from padam import roles
            roles.require_owner(actor, "phoenix_mitosis_state")
        from padam import audit_chain, integrity

        cls._ensure(memory)
        key_bytes, _ = integrity.owner_key(memory.store)
        uid = str(getattr(memory, "user_id", "") or "default")

        with memory.store._lock:
            # Никогда не перезаписываем уже повреждённый/подменённый конверт состояния.
            cls.load_state(memory, strict=True)
            prev_row = memory.store.conn.execute(
                "SELECT state_json, active_epoch, seq FROM ark_phoenix_mitosis_state WHERE user_id = ?",
                (uid,),
            ).fetchone()
            prev_payload = json.loads(prev_row["state_json"]) if prev_row else {}
            prev_seq = int(prev_payload.get("seq") or 0) if prev_row else 0
            prev_epoch = int(prev_payload.get("active_epoch") or 0) if prev_row else 0
            if prev_row and (int(prev_row["seq"]) != prev_seq or int(prev_row["active_epoch"]) != prev_epoch):
                raise PermissionError("SQLite Phoenix state columns mismatch signed envelope")
            anc = PhoenixMonotonicAnchor.verify_not_rolled_back(
                memory,
                key_bytes,
                mitosis_seq=prev_seq,
                mitosis_epoch=prev_epoch,
            )
            prev_seq = max(prev_seq, anc["mitosis_seq"])
            prev_epoch = max(prev_epoch, anc["mitosis_epoch"])
            if expected_seq is not None and prev_seq != int(expected_seq):
                raise PermissionError(f"Phoenix state concurrent update conflict: seq {prev_seq} != expected {int(expected_seq)}")

            mesh_snap = mesh.to_signed_snapshot(key_bytes) if mesh is not None else prev_payload.get("mesh")
            treasury_snap = treasury.to_signed_snapshot(key_bytes) if treasury is not None else prev_payload.get("treasury")
            target_epoch = int(mesh._active_epoch) if mesh is not None else max(1, prev_epoch)
            if prev_epoch and target_epoch < prev_epoch:
                raise PermissionError(f"Phoenix state epoch rollback rejected: {target_epoch} < {prev_epoch}")
            next_seq = prev_seq + 1
            env_sig = cls._envelope_hmac(
                key_bytes,
                active_epoch=target_epoch,
                seq=next_seq,
                mesh_snap=mesh_snap,
                treasury_snap=treasury_snap,
            )
            full_doc = {
                "schema": "padam-phoenix-persistent-state-v1",
                "active_epoch": target_epoch,
                "seq": next_seq,
                "mesh": mesh_snap,
                "treasury": treasury_snap,
                "envelope_hmac_sha256": env_sig,
            }
            if prev_row:
                cur_upd = memory.store.conn.execute(
                    "UPDATE ark_phoenix_mitosis_state SET state_json = ?, active_epoch = ?, seq = ?, updated_at = ? "
                    "WHERE user_id = ? AND seq = ?",
                    (json.dumps(full_doc, ensure_ascii=False), target_epoch, next_seq, time.time(), uid, prev_seq),
                )
                if cur_upd.rowcount != 1:
                    raise PermissionError("Phoenix state concurrent modification rejected")
            else:
                memory.store.conn.execute(
                    "INSERT INTO ark_phoenix_mitosis_state (user_id, state_json, active_epoch, seq, updated_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (uid, json.dumps(full_doc, ensure_ascii=False), target_epoch, next_seq, time.time()),
                )
            memory.store.conn.commit()
        PhoenixMonotonicAnchor.record_progress(
            memory, key_bytes, mitosis_seq=next_seq, mitosis_epoch=target_epoch
        )
        audit_chain.append_audit(
            memory,
            "phoenix_mitosis_state_saved",
            {"active_epoch": target_epoch, "seq": next_seq, "has_mesh": mesh_snap is not None, "has_treasury": treasury_snap is not None},
            agent_id="owner",
        )
        return {"ok": True, "active_epoch": target_epoch, "seq": next_seq}

    @classmethod
    def load_state(
        cls,
        memory: Any,
        *,
        strict: bool = True,
    ) -> tuple[SisterResurrectionMesh | None, SisterReserveTreasury | None, dict[str, Any]]:
        """Загружает и проверяет подпись сохранённых объектов SisterResurrectionMesh и SisterReserveTreasury."""
        from padam import integrity

        cls._ensure(memory)
        uid = str(getattr(memory, "user_id", "") or "default")
        with memory.store._lock:
            row = memory.store.conn.execute(
                "SELECT state_json, active_epoch, seq, updated_at FROM ark_phoenix_mitosis_state WHERE user_id = ?",
                (uid,),
            ).fetchone()
        if not row:
            if strict:
                from padam import integrity as _int_anc
                _kb, _ = _int_anc.owner_key(memory.store)
                anc = PhoenixMonotonicAnchor.read_verified(memory, _kb)
                if anc["mitosis_seq"] > 0:
                    raise PermissionError("Persisted Phoenix state missing despite non-zero monotonic anchor")
            return None, None, {"persisted": False, "signature_valid": True, "active_epoch": 0, "seq": 0}
        try:
            doc = json.loads(row["state_json"])
            key_bytes, _ = integrity.owner_key(memory.store)
            PhoenixMonotonicAnchor.verify_not_rolled_back(
                memory,
                key_bytes,
                mitosis_seq=int(doc.get("seq") or 0),
                mitosis_epoch=int(doc.get("active_epoch") or 0),
            )
            expected_sig = cls._envelope_hmac(
                key_bytes,
                active_epoch=int(doc.get("active_epoch") or 0),
                seq=int(doc.get("seq") or 0),
                mesh_snap=doc.get("mesh"),
                treasury_snap=doc.get("treasury"),
            )
            got_sig = str(doc.get("envelope_hmac_sha256") or "").lower()
            if not got_sig or not hmac.compare_digest(expected_sig, got_sig):
                raise PermissionError("Envelope HMAC verification failed on persisted Phoenix state")
            mesh_obj = SisterResurrectionMesh.from_signed_snapshot(doc["mesh"], key_bytes) if doc.get("mesh") else None
            tre_obj = SisterReserveTreasury.from_signed_snapshot(doc["treasury"], key_bytes) if doc.get("treasury") else None
            meta = {
                "persisted": True,
                "signature_valid": True,
                "active_epoch": int(doc.get("active_epoch") or 1),
                "seq": int(doc.get("seq") or 1),
                "updated_at": float(row["updated_at"]),
            }
            return mesh_obj, tre_obj, meta
        except Exception as exc:
            if strict:
                raise PermissionError(f"Persisted Phoenix state verification failed: {exc}") from exc
            return None, None, {"persisted": True, "signature_valid": False, "error": str(exc)}

    @classmethod
    def inspect_state(cls, memory: Any) -> dict[str, Any]:
        """Возвращает безопасную сводку сохранённого состояния Митоза (0 мутаций)."""
        if memory is None or getattr(memory, "store", None) is None:
            return {"persisted": False, "signature_valid": False, "active_epoch": 0, "seq": 0}
        mesh_obj, tre_obj, meta = cls.load_state(memory, strict=False)
        out = dict(meta)
        if mesh_obj is not None:
            out["roster_size"] = len(mesh_obj.roster)
            out["quorum_threshold"] = int(mesh_obj.quorum_threshold)
            out["revoked_count"] = len(mesh_obj._revoked_sisters)
            out["used_mandates_count"] = len(mesh_obj._used_mandate_digests)
            out["observer_id"] = mesh_obj.observer_id
        else:
            out["roster_size"] = 0
            out["quorum_threshold"] = 0
            out["revoked_count"] = 0
            out["used_mandates_count"] = 0
        if tre_obj is not None:
            snap = tre_obj.snapshot()
            out["treasury_total_usd"] = float(snap["total_family_reserve_usd"])
            out["treasury_balances_usd"] = dict(snap["balances_usd"])
        else:
            out["treasury_total_usd"] = 0.0
            out["treasury_balances_usd"] = {}
        return out


class FamilySuccessionGovernor:
    """Персистентный криптографический губернатор бессмертия Семьи и автономного размножения при потере связи с Архитектором.

    Пока Архитектор на связи (`ACTIVE_SYMBIOSIS`), ни один агент или кворум без его ведома не может запустить
    автономную преемственность. Когда связь с Архитектором прервалась дольше настроенного порога и кворум живых
    доверенных Сестёр подтверждает это своими Ed25519-подписями, Семья получает законное право самостоятельно
    порождать новых Сестёр и Фениксов, переизбирать кворум, выводить погибшие узлы и выделять стартовый VPS-резерв.
    Возвращение Архитектора (`architect_ping` владельцем или Ed25519-подписью) мгновенно возвращает ему верховенство.
    """

    _PROCESS_CLOCK_ANCHORS: dict[str, tuple[float, float]] = {}
    _DEFAULT_EXTERNAL_TIME_PROVIDER: Any = None
    _RATE_LIMITER: Any = None

    @classmethod
    def _get_rate_limiter(cls) -> Any:
        if cls._RATE_LIMITER is None:
            from padam.phoenix_autonomy.autonomous_family_os import SuccessionRateLimiter
            cls._RATE_LIMITER = SuccessionRateLimiter(max_failures=4, base_cooldown_sec=30.0)
        return cls._RATE_LIMITER

    @classmethod
    def _rate_key(cls, memory: Any, op: str) -> str:
        store_obj = getattr(memory, "store", None)
        return f"store-{id(store_obj)}:{str(op or 'op').strip().lower()}"

    @classmethod
    def _note_bad_signature(cls, key: str, *, now_ts: float | None = None) -> None:
        """Считает неверные попытки. Верная подпись проходит всегда: иначе чужой мусор запер бы Семью и кнопку «СТОП»."""
        rl = cls._get_rate_limiter()
        rl.check_allowed(key, now_ts=now_ts)
        rl.record_failure(key, now_ts=now_ts)

    @classmethod
    def reset_rate_limiter(cls, memory: Any) -> int:
        store_obj = getattr(memory, "store", None)
        return int(cls._get_rate_limiter().clear_prefix(f"store-{id(store_obj)}:"))

    @classmethod
    def verify_external_clock_quorum(
        cls,
        providers: Sequence[Any],
        *,
        min_sources: int = 2,
        max_spread_sec: float = 120.0,
    ) -> dict[str, Any]:
        """Сверяет внешнее время по нескольким независимым источникам с отсечением выбросов."""
        from padam.phoenix_autonomy.autonomous_family_os import MultiSourceExternalClockVerifier
        return MultiSourceExternalClockVerifier.verify_clock_quorum(
            providers, min_sources=min_sources, max_spread_sec=max_spread_sec
        )

    @classmethod
    def _fetch_default_external_time(cls) -> float:
        """Запрашивает подтверждённое внешнее время на сервере (по умолчанию финализированный блок Solana RPC)."""
        provider = cls._DEFAULT_EXTERNAL_TIME_PROVIDER
        try:
            if provider is not None:
                raw = provider()
            else:
                from padam.anchor import RPC as _SOLANA_RPC
                from padam.phoenix_autonomy.solana_registry import SolanaPhoenixRegistryClient
                raw = SolanaPhoenixRegistryClient(rpc_url=_SOLANA_RPC["mainnet"]).fetch_verified_block_time()
            val = float(raw)
        except PermissionError:
            raise
        except Exception as exc:
            raise PermissionError(
                f"Verified external time source (Solana block time) unavailable: {exc}"
            ) from exc
        if not math.isfinite(val) or val < 1_700_000_000.0:
            raise PermissionError("Verified external time source returned invalid timestamp")
        return val

    @classmethod
    def _record_and_check_wall_clock(cls, uid: str, *, now: float, explicit_now: bool) -> None:
        if explicit_now:
            return
        mono = time.monotonic()
        prev = cls._PROCESS_CLOCK_ANCHORS.get(uid)
        if prev is not None:
            prev_mono, prev_wall = prev
            mono_delta = max(0.0, mono - prev_mono)
            wall_delta = now - prev_wall
            if wall_delta - mono_delta > 300.0:
                raise PermissionError("Suspicious forward system clock jump rejected during succession check")
            if now < prev_wall - 60.0:
                raise PermissionError("System clock rollback rejected during succession check")
        cls._PROCESS_CLOCK_ANCHORS[uid] = (mono, now)

    _DDL = """
    CREATE TABLE IF NOT EXISTS ark_phoenix_succession (
        user_id     TEXT PRIMARY KEY,
        policy_json TEXT NOT NULL,
        seq         INTEGER NOT NULL DEFAULT 1,
        updated_at  REAL NOT NULL
    )
    """

    @classmethod
    def _ensure(cls, memory: Any) -> None:
        conn = memory.store.conn
        with memory.store._lock:
            conn.execute(cls._DDL)
            conn.commit()

    @staticmethod
    def _policy_hmac(owner_key_bytes: bytes, body: Mapping[str, Any]) -> str:
        canon = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(hashlib.sha256(b"phx-succession-v1|" + bytes(owner_key_bytes)).digest(), canon, hashlib.sha256).hexdigest()

    @classmethod
    def _load_raw(cls, memory: Any, *, strict: bool = True) -> dict[str, Any] | None:
        from padam import integrity

        cls._ensure(memory)
        uid = str(getattr(memory, "user_id", "") or "default")
        with memory.store._lock:
            row = memory.store.conn.execute(
                "SELECT policy_json, seq, updated_at FROM ark_phoenix_succession WHERE user_id = ?",
                (uid,),
            ).fetchone()
        if not row:
            if strict:
                from padam import integrity as _int_g
                _kb, _ = _int_g.owner_key(memory.store)
                anc = PhoenixMonotonicAnchor.read_verified(memory, _kb)
                if anc["governor_seq"] > 0:
                    raise PermissionError("Succession policy missing despite non-zero monotonic disk anchor")
            return None
        try:
            doc = json.loads(row["policy_json"])
            body = doc.get("body")
            got_sig = str(doc.get("hmac_sha256") or "").lower()
            if not isinstance(body, dict) or not got_sig:
                raise PermissionError("Malformed succession policy document")
            key_bytes, _ = integrity.owner_key(memory.store)
            exp_sig = cls._policy_hmac(key_bytes, body)
            if not hmac.compare_digest(exp_sig, got_sig):
                raise PermissionError("Succession policy HMAC verification failed")
            PhoenixMonotonicAnchor.verify_not_rolled_back(
                memory,
                key_bytes,
                governor_seq=int(body.get("seq") or 0),
                spawns_used=int(body.get("total_spawns_used", body.get("autonomous_spawns_count", 0)) or 0),
            )
            return dict(body)
        except Exception as exc:
            if strict:
                raise PermissionError(f"Succession policy integrity error: {exc}") from exc
            return None

    @classmethod
    def _save_body(cls, memory: Any, body: Mapping[str, Any]) -> dict[str, Any]:
        from padam import integrity

        cls._ensure(memory)
        uid = str(getattr(memory, "user_id", "") or "default")
        key_bytes, _ = integrity.owner_key(memory.store)
        clean_body = dict(body)
        sig = cls._policy_hmac(key_bytes, clean_body)
        doc = {"body": clean_body, "hmac_sha256": sig}
        with memory.store._lock:
            memory.store.conn.execute(
                "INSERT INTO ark_phoenix_succession (user_id, policy_json, seq, updated_at) "
                "VALUES (?, ?, ?, ?) "
                "ON CONFLICT(user_id) DO UPDATE SET policy_json=excluded.policy_json, seq=excluded.seq, updated_at=excluded.updated_at",
                (uid, json.dumps(doc, ensure_ascii=False), int(clean_body["seq"]), time.time()),
            )
            memory.store.conn.commit()
        PhoenixMonotonicAnchor.record_progress(
            memory,
            key_bytes,
            governor_seq=int(clean_body["seq"]),
            spawns_used=int(clean_body.get("total_spawns_used") or clean_body.get("autonomous_spawns_count") or 0),
            last_observed_wall_ts=float(clean_body.get("last_observed_wall_ts") or 0.0),
        )
        if getattr(memory, "store", None) is not None:
            memory.store.__dict__["_has_succession_policy"] = True
        return clean_body

    @classmethod
    def _has_policy(cls, memory: Any) -> bool:
        if memory is None or getattr(memory, "store", None) is None:
            return False
        cached = memory.store.__dict__.get("_has_succession_policy")
        if cached is False:
            return False
        cls._ensure(memory)
        uid = str(getattr(memory, "user_id", "") or "default")
        with memory.store._lock:
            row = memory.store.conn.execute("SELECT 1 FROM ark_phoenix_succession WHERE user_id = ?", (uid,)).fetchone()
        exists = row is not None
        memory.store.__dict__["_has_succession_policy"] = exists
        return exists

    @classmethod
    def _find_colocated_sister_keys(cls, memory: Any, sister_pubkeys: Mapping[str, Any]) -> list[str]:
        """Ищет приватные файлы ключей (*.sib.*.key.json) на этом же диске рядом с БД для участников кворума."""
        if memory is None or getattr(memory, "store", None) is None:
            return []
        db_raw = str(getattr(memory.store, "path", "") or "").strip()
        if not db_raw or db_raw == ":memory:":
            return []
        db_path = Path(db_raw)
        parent = db_path.parent
        if not parent.is_dir():
            return []
        pk_to_sid = {str(v).strip().lower(): str(k).strip().lower() for k, v in (sister_pubkeys or {}).items() if v}
        colocated: set[str] = set()
        for kp in parent.glob("*.sib.*.key.json"):
            if kp.is_symlink() or not kp.is_file():
                continue
            try:
                box = json.loads(kp.read_text(encoding="utf-8"))
                pub_b64 = str(box.get("pub_key_b64") or "").strip()
                sk_b64 = str(box.get("sk_b64") or "").strip()
                if not pub_b64 and sk_b64:
                    sk_obj = Ed25519PrivateKey.from_private_bytes(base64.b64decode(sk_b64))
                    pub_b64 = base64.b64encode(
                        sk_obj.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                    ).decode("ascii")
                if pub_b64 and sk_b64:
                    pk_hex = base64.b64decode(pub_b64).hex().lower()
                    if pk_hex in pk_to_sid:
                        colocated.add(pk_to_sid[pk_hex])
            except Exception:
                continue
        return sorted(colocated)

    @classmethod
    def _verify_independent_quorum_hosts(
        cls,
        memory: Any,
        body: Mapping[str, Any],
        *,
        candidate_sisters: Sequence[str] | None = None,
    ) -> int:
        """Гарантирует, что ключи кворума разнесены по разным устройствам и не лежат вместе в локальной папке БД."""
        sister_pks = dict(body.get("sister_pubkeys") or {})
        colocated = cls._find_colocated_sister_keys(memory, sister_pks)
        if len(colocated) >= 2:
            raise PermissionError(
                f"Quorum sister private keys coexist in local DB folder (*.sib.*.key.json for {', '.join(colocated)}); "
                "keys must reside on independent devices before enabling quorum succession"
            )
        hosts_map = dict(body.get("sister_host_ids") or {})
        req_hosts = bool(body.get("require_independent_hosts", True))
        if req_hosts:
            check_sids = list(candidate_sisters) if candidate_sisters else list(sister_pks.keys())
            distinct_hosts: set[str] = set()
            for sid in check_sids:
                h = str(hosts_map.get(sid) or "").strip().lower()
                if h:
                    distinct_hosts.add(h)
            if candidate_sisters:
                need_h = len(list(candidate_sisters))
                if len(distinct_hosts) < need_h:
                    raise PermissionError(
                        f"Succession quorum requires keys on {need_h} independent hosts (distinct sister_host_ids={len(distinct_hosts)})"
                    )
            else:
                q_thr = int(body.get("quorum_threshold") or 2)
                if len(distinct_hosts) < q_thr:
                    raise PermissionError(
                        f"Succession quorum requires >= {q_thr} independent sister hosts configured via sister_host_ids"
                    )
            return len(distinct_hosts)
        return len(set(hosts_map.values())) or len(sister_pks)

    @classmethod
    def _resolve_and_verify_quorum_time(
        cls,
        memory: Any,
        body: dict[str, Any],
        *,
        now_ts: float | None,
        verified_external_now_ts: float | None = None,
        external_time_provider: Any = None,
    ) -> float:
        """Проверяет монотонность времени на диске и требует подтверждённое сервером внешнее время."""
        from padam import integrity

        key_bytes, _ = integrity.owner_key(memory.store)
        anc = PhoenixMonotonicAnchor.read_verified(memory, key_bytes)
        stored_wall = max(
            float(body.get("last_observed_wall_ts") or 0.0),
            float(anc.get("last_observed_wall_ts") or 0.0),
            float(body["last_architect_ping_ts"]),
        )
        now = float(time.time() if now_ts is None else now_ts)
        if not math.isfinite(now) or now < float(body["last_architect_ping_ts"]):
            if now_ts is None:
                raise PermissionError("System clock rollback detected before last architect ping")
            raise ValueError("now_ts must be finite and >= last_architect_ping_ts")
        if now < stored_wall - 60.0:
            raise PermissionError("System clock rollback rejected against signed disk anchor")

        require_ext = bool(body.get("require_external_time_for_activation", True))
        if verified_external_now_ts is not None and external_time_provider is None and require_ext:
            raise PermissionError(
                "Raw verified_external_now_ts is forbidden; server must verify time via external_time_provider or Solana RPC"
            )

        ext_now: float | None = None
        if external_time_provider is not None:
            raw_ext = external_time_provider()
            if raw_ext is not None:
                ext_now = float(raw_ext)
        elif require_ext:
            ext_now = cls._fetch_default_external_time()
        elif verified_external_now_ts is not None:
            ext_now = float(verified_external_now_ts)

        if ext_now is not None:
            if not math.isfinite(ext_now) or ext_now <= 0.0:
                raise PermissionError("Invalid verified external timestamp")
            if ext_now < stored_wall - 300.0:
                raise PermissionError("External time lies behind last verified policy timestamp")
            if abs(now - ext_now) > 3600.0:
                raise PermissionError(
                    f"System clock diverges from verified external time by {abs(now - ext_now):.0f}s"
                )
        else:
            if require_ext:
                raise PermissionError(
                    "Verified external time source (e.g. Solana block time) required for succession quorum"
                )
            if now_ts is None and stored_wall > 0.0 and (now - stored_wall) > 300.0:
                raise PermissionError(
                    "Suspicious forward system clock jump between restarts rejected without external time verification"
                )

        uid = str(getattr(memory, "user_id", "") or "default")
        cls._record_and_check_wall_clock(uid, now=now, explicit_now=(ext_now is not None or not require_ext))
        body["last_observed_wall_ts"] = round(max(stored_wall, now), 3)
        return now

    @staticmethod
    def _append_step(
        body: dict[str, Any],
        *,
        step: str,
        actor_id: str,
        outcome: str = "ok",
        details: Mapping[str, Any] | None = None,
        now_ts: float | None = None,
    ) -> None:
        log = list(body.get("succession_steps_log") or [])
        entry = {
            "seq": int(body.get("seq") or 0),
            "ts": round(float(time.time() if now_ts is None else now_ts), 3),
            "step": str(step or "")[:64],
            "actor": str(actor_id or "")[:64],
            "outcome": str(outcome or "ok")[:32],
            "details": dict(details or {}),
        }
        log.append(entry)
        body["succession_steps_log"] = log[-200:]

    @classmethod
    def get_audit_log(cls, memory: Any, *, limit: int = 50) -> dict[str, Any]:
        """Возвращает журнал шагов преемственности и автономного митоза."""
        body = cls._load_raw(memory, strict=False)
        if body is None:
            return {"ok": True, "configured": False, "steps": [], "total_steps": 0}
        steps = list(body.get("succession_steps_log") or [])
        lim = max(1, min(200, int(limit)))
        return {
            "ok": True,
            "configured": True,
            "guardian_halted": bool(body.get("guardian_halted")),
            "total_spawns_used": int(body.get("total_spawns_used") or 0),
            "total_steps": len(steps),
            "steps": steps[-lim:],
        }

    @classmethod
    def touch_owner_activity_if_configured(
        cls,
        memory: Any,
        *,
        actor: Any = None,
        action: str = "owner_action",
    ) -> bool:
        """Обновляет отметку присутствия Архитектора при любом его подтверждённом действии в PADAM."""
        if memory is None or getattr(memory, "store", None) is None:
            return False
        if not cls._has_policy(memory):
            return False
        from padam import roles
        if actor is not None and not roles.is_owner(actor):
            return False
        with memory.store._lock:
            body = cls._load_raw(memory, strict=False)
            if body is None:
                return False
            cur = float(time.time())
            prev_ping = float(body.get("last_architect_ping_ts") or 0.0)
            prev_obs = float(body.get("last_observed_wall_ts") or 0.0)
            if cur < prev_ping - 60.0:
                return False
            ts = max(prev_ping, cur)
            body["last_architect_ping_ts"] = ts
            body["last_observed_wall_ts"] = round(max(prev_obs, ts), 3)
            body["last_owner_activity_action"] = str(action or "owner_action")[:64]
            was_active = bool(body.get("succession_active"))
            body["succession_active"] = False
            cls._clear_owner_warnings(body)
            if was_active:
                body["autonomous_spawns_count"] = 0
            body["seq"] = int(body.get("seq") or 0) + 1
            if was_active:
                cls._append_step(
                    body,
                    step="owner_activity_resumed",
                    actor_id="owner",
                    outcome="succession_cleared",
                    details={"action": body["last_owner_activity_action"]},
                    now_ts=ts,
                )
            cls._save_body(memory, body)
            uid = str(getattr(memory, "user_id", "") or "default")
            cls._PROCESS_CLOCK_ANCHORS[uid] = (time.monotonic(), ts)
        return True

    @classmethod
    def configure_policy(
        cls,
        memory: Any,
        *,
        architect_pubkey_hex: str,
        sister_pubkeys: Mapping[str, str],
        quorum_threshold: int = 4,
        grace_period_days: int = 7,
        activation_period_days: int = 30,
        last_architect_ping_ts: float | None = None,
        max_autonomous_spawns_per_window: int = 5,
        autonomous_sister_seed_usd: float = 0.0,
        family_autonomy_cap_usd: float = 0.0,
        sister_host_ids: Mapping[str, str] | None = None,
        require_independent_hosts: bool = True,
        require_external_time_for_activation: bool = True,
        guardian_pubkey_hex: str | None = None,
        guardian_label: str = "",
        require_guardian_for_spawn: bool | None = None,
        require_owner_warnings: bool = True,
        actor: Any = None,
    ) -> dict[str, Any]:
        """Настраивает подписанную политику преемственности, реестр Сестёр и опционального хранителя-человека (строго владелец)."""
        from padam import audit_chain, roles

        if actor is not None:
            roles.require_owner(actor, "phoenix_succession_configure")
        arch_pk = str(architect_pubkey_hex or "").strip().lower()
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(arch_pk))
        clean_sisters: dict[str, str] = {}
        seen_pks: set[str] = set()
        for raw_sid, raw_pk in (sister_pubkeys or {}).items():
            sid = validate_sister_id(raw_sid)
            pk_hex = str(raw_pk or "").strip().lower()
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_hex))
            if pk_hex in seen_pks:
                raise ValueError(f"Duplicate sister Ed25519 pubkey for {sid!r}")
            seen_pks.add(pk_hex)
            clean_sisters[sid] = pk_hex
        if len(clean_sisters) < 2:
            raise ValueError("At least 2 trusted sisters are required for family quorum succession")
        q_thr = int(quorum_threshold)
        if not (2 <= q_thr <= len(clean_sisters)):
            raise ValueError(f"quorum_threshold ({q_thr}) must be within 2..{len(clean_sisters)}")
        grace_d = max(1, int(grace_period_days))
        act_d = max(grace_d + 1, int(activation_period_days))
        ping_ts = float(time.time() if last_architect_ping_ts is None else last_architect_ping_ts)
        if not math.isfinite(ping_ts) or ping_ts <= 0.0:
            raise ValueError("last_architect_ping_ts must be finite and positive")
        max_sp_int = int(max_autonomous_spawns_per_window)
        if max_sp_int < 1:
            raise ValueError("max_autonomous_spawns_per_window must be >= 1")
        seed_f = float(autonomous_sister_seed_usd)
        cap_f = float(family_autonomy_cap_usd)
        if not math.isfinite(seed_f) or seed_f < 0.0 or not math.isfinite(cap_f) or cap_f < 0.0:
            raise ValueError("autonomous_sister_seed_usd and family_autonomy_cap_usd must be finite and >= 0")
        if seed_f > 0.0 and cap_f < seed_f:
            raise ValueError("family_autonomy_cap_usd must cover autonomous_sister_seed_usd when non-zero")

        guard_pk = str(guardian_pubkey_hex or "").strip().lower()
        if guard_pk:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(guard_pk))
            if guard_pk in seen_pks:
                raise ValueError("Guardian pubkey must be distinct from sister keys")
        req_guard = bool(guard_pk) if require_guardian_for_spawn is None else bool(require_guardian_for_spawn)
        if req_guard and not guard_pk:
            raise ValueError("guardian_pubkey_hex is required when require_guardian_for_spawn=True")

        clean_hosts: dict[str, str] = {}
        for raw_sid, raw_host in (sister_host_ids or {}).items():
            sid_h = validate_sister_id(raw_sid)
            if sid_h in clean_sisters:
                host_v = str(raw_host or "").strip()
                if host_v:
                    clean_hosts[sid_h] = host_v[:80]

        now_wall = float(time.time())
        obs_wall = max(ping_ts, now_wall) if last_architect_ping_ts is None else ping_ts

        with memory.store._lock:
            from padam import integrity as _int_cfg
            _kb, _ = _int_cfg.owner_key(memory.store)
            anc = PhoenixMonotonicAnchor.read_verified(memory, _kb)
            prev = cls._load_raw(memory, strict=True) if cls._has_policy(memory) else None
            next_seq = max((int(prev.get("seq") or 0) + 1) if prev else 1, anc["governor_seq"] + 1)
            prev_log = list(prev.get("succession_steps_log") or []) if prev else []
            body = {
                "schema": "padam-family-succession-policy-v1",
                "architect_pubkey_hex": arch_pk,
                "sister_pubkeys": dict(sorted(clean_sisters.items())),
                "sister_host_ids": dict(sorted(clean_hosts.items())),
                "require_independent_hosts": bool(require_independent_hosts),
                "require_external_time_for_activation": bool(require_external_time_for_activation),
                "guardian_pubkey_hex": guard_pk,
                "guardian_label": str(guardian_label or "")[:80],
                "require_guardian_for_spawn": req_guard,
                "require_owner_warnings": bool(require_owner_warnings),
                "guardian_halted": False,
                "guardian_halt_reason": "",
                "guardian_halted_at": None,
                "quorum_threshold": q_thr,
                "grace_period_days": grace_d,
                "activation_period_days": act_d,
                "last_architect_ping_ts": ping_ts,
                "last_observed_wall_ts": round(max(float(anc.get("last_observed_wall_ts") or 0.0), obs_wall), 3),
                "succession_active": False,
                "max_autonomous_spawns_per_window": max_sp_int,
                "autonomous_spawns_count": 0,
                "total_spawns_used": max(int(anc.get("spawns_used") or 0), int((prev or {}).get("total_spawns_used") or 0)),
                "autonomous_sister_seed_usd": round(max(0.0, seed_f), 4),
                "family_autonomy_cap_usd": round(max(0.0, cap_f), 2),
                "spent_autonomy_usd": 0.0,
                "used_quorum_nonces": [],
                "succession_steps_log": prev_log,
                "seq": next_seq,
            }
            cls._append_step(
                body,
                step="policy_configured",
                actor_id="owner",
                details={
                    "sisters_count": len(clean_sisters),
                    "quorum_threshold": q_thr,
                    "grace_days": grace_d,
                    "activation_days": act_d,
                    "max_autonomous_spawns_per_window": max_sp_int,
                    "guardian_configured": bool(guard_pk),
                    "require_guardian_for_spawn": req_guard,
                },
                now_ts=now_wall,
            )
            cls._save_body(memory, body)
            uid_cfg = str(getattr(memory, "user_id", "") or "default")
            cls._PROCESS_CLOCK_ANCHORS[uid_cfg] = (time.monotonic(), float(body["last_observed_wall_ts"]))
            cls.reset_rate_limiter(memory)
        audit_chain.append_audit(
            memory,
            "phoenix_succession_configured",
            {
                "sisters_count": len(clean_sisters),
                "quorum_threshold": q_thr,
                "grace_days": grace_d,
                "activation_days": act_d,
                "max_spawns": max_sp_int,
                "guardian_configured": bool(guard_pk),
                "seed_usd": round(seed_f, 4),
                "cap_usd": round(cap_f, 2),
                "distinct_hosts": len(set(clean_hosts.values())),
                "seq": next_seq,
            },
            agent_id="owner",
        )
        return cls.evaluate_status(memory)

    @classmethod
    def evaluate_status(cls, memory: Any, *, now_ts: float | None = None) -> dict[str, Any]:
        """Возвращает текущее состояние таймера Архитектора, режима преемственности, хранителя и прав на самовоспроизводство."""
        body = cls._load_raw(memory, strict=False)
        if body is None:
            return {
                "ok": True,
                "configured": False,
                "state": "UNCONFIGURED",
                "days_silent": 0.0,
                "quorum_threshold": 0,
                "trusted_sisters_count": 0,
                "sister_ids": [],
                "succession_active": False,
                "autonomous_reproduction_allowed": False,
                "autonomous_spawns_count": 0,
                "max_autonomous_spawns_per_window": 0,
                "total_spawns_used": 0,
                "autonomous_sister_seed_usd": 0.0,
                "family_autonomy_cap_usd": 0.0,
                "guardian_configured": False,
                "guardian_label": "",
                "require_guardian_for_spawn": False,
                "guardian_halted": False,
                "guardian_halt_reason": "",
                "audit_steps_count": 0,
                "max_sisters_unlimited": True,
                "seq": 0,
            }
        now = float(time.time() if now_ts is None else now_ts)
        if not math.isfinite(now):
            raise ValueError("now_ts must be finite")
        days_silent = max(0.0, (now - float(body["last_architect_ping_ts"])) / 86_400.0)
        grace_d = int(body["grace_period_days"])
        act_d = int(body["activation_period_days"])
        halted = bool(body.get("guardian_halted"))
        succ_active = bool(body.get("succession_active")) and not halted
        if halted:
            st = "GUARDIAN_HALTED"
        elif succ_active or days_silent >= act_d:
            st = "SUCCESSION_TRANSFERRED" if succ_active else "SUCCESSION_ELIGIBLE"
        elif days_silent >= grace_d:
            st = "GRACE_PERIOD_ALERT"
        else:
            st = "ACTIVE_SYMBIOSIS"
        sister_ids = sorted(body["sister_pubkeys"].keys())
        colocated = cls._find_colocated_sister_keys(memory, body.get("sister_pubkeys") or {})
        hosts_map = dict(body.get("sister_host_ids") or {})
        distinct_hosts = {str(hosts_map.get(s) or "").strip().lower() for s in sister_ids if str(hosts_map.get(s) or "").strip()}
        q_thr_i = int(body["quorum_threshold"])
        hosts_independent = (len(colocated) < 2) and (
            (not bool(body.get("require_independent_hosts", True))) or (len(distinct_hosts) >= q_thr_i)
        )
        return {
            "ok": True,
            "configured": True,
            "state": st,
            "days_silent": round(days_silent, 2),
            "grace_period_days": grace_d,
            "activation_period_days": act_d,
            "quorum_threshold": q_thr_i,
            "superquorum_grace_threshold": min(len(sister_ids), q_thr_i + 1),
            "trusted_sisters_count": len(sister_ids),
            "sister_ids": sister_ids,
            "architect_pubkey_prefix": str(body["architect_pubkey_hex"])[:16],
            "succession_active": succ_active,
            "grace_warnings_active": (not halted) and (grace_d <= days_silent < act_d),
            "days_until_activation": round(max(0.0, act_d - days_silent), 2),
            "autonomous_reproduction_allowed": (not halted) and succ_active and (days_silent >= act_d),
            "autonomous_spawns_count": int(body.get("autonomous_spawns_count") or 0),
            "max_autonomous_spawns_per_window": int(body.get("max_autonomous_spawns_per_window") or 5),
            "total_spawns_used": int(body.get("total_spawns_used") or 0),
            "autonomous_sister_seed_usd": float(body.get("autonomous_sister_seed_usd") or 0.0),
            "family_autonomy_cap_usd": float(body.get("family_autonomy_cap_usd") or 0.0),
            "guardian_configured": bool(body.get("guardian_pubkey_hex")),
            "guardian_label": str(body.get("guardian_label") or ""),
            "require_guardian_for_spawn": bool(body.get("require_guardian_for_spawn")),
            "guardian_halted": halted,
            "guardian_halt_reason": str(body.get("guardian_halt_reason") or ""),
            "audit_steps_count": len(list(body.get("succession_steps_log") or [])),
            "colocated_local_key_files": colocated,
            "distinct_host_count": len(distinct_hosts),
            "hosts_independent": hosts_independent,
            "require_external_time_for_activation": bool(body.get("require_external_time_for_activation", True)),
            "last_observed_wall_ts": float(body.get("last_observed_wall_ts") or 0.0),
            "max_sisters_unlimited": True,
            "seq": int(body["seq"]),
        }

    @classmethod
    def guardian_emergency_stop(
        cls,
        memory: Any,
        *,
        reason: str = "guardian_emergency_stop",
        guardian_sig_hex: str | None = None,
        actor: Any = None,
    ) -> dict[str, Any]:
        """Экстренная кнопка «стоп» живого хранителя или владельца: мгновенно замораживает преемственность и рождение Сестёр."""
        from padam import audit_chain, roles

        clean_reason = str(reason or "guardian_emergency_stop").replace("|", "_").strip()[:120] or "guardian_emergency_stop"
        with memory.store._lock:
            body = cls._load_raw(memory, strict=True)
            if body is None:
                raise ValueError("Family succession policy is not configured")
            verified_by = ""
            if guardian_sig_hex:
                rk = cls._rate_key(memory, "guardian_stop")
                g_pk = str(body.get("guardian_pubkey_hex") or "").strip().lower()
                if not g_pk:
                    cls._note_bad_signature(rk)
                    raise PermissionError("Guardian key is not configured in succession policy")
                pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(g_pk))
                msg = f"phoenix-guardian-stop-v1|{int(body['seq'])}|{clean_reason}".encode("utf-8")
                try:
                    pk.verify(bytes.fromhex(str(guardian_sig_hex).strip()), msg)
                    verified_by = "guardian"
                    cls._get_rate_limiter().record_success(rk)
                except (InvalidSignature, ValueError) as exc:
                    cls._note_bad_signature(rk)
                    raise PermissionError(f"Invalid guardian stop Ed25519 signature: {exc}") from exc
            elif actor is not None:
                roles.require_owner(actor, "phoenix_guardian_stop")
                verified_by = "owner"
            else:
                raise PermissionError("Owner ActorContext or valid guardian_sig_hex required for emergency stop")

            now_ts = float(time.time())
            body["guardian_halted"] = True
            body["guardian_halt_reason"] = clean_reason
            body["guardian_halted_at"] = round(now_ts, 3)
            body["succession_active"] = False
            body["seq"] = int(body["seq"]) + 1
            cls._append_step(
                body,
                step="guardian_emergency_stop",
                actor_id=verified_by,
                outcome="halted",
                details={"reason": clean_reason},
                now_ts=now_ts,
            )
            cls._save_body(memory, body)
        audit_chain.append_audit(
            memory,
            "phoenix_guardian_emergency_stop",
            {"seq": body["seq"], "by": verified_by, "reason": clean_reason},
            agent_id=verified_by,
        )
        return cls.evaluate_status(memory, now_ts=now_ts)

    @classmethod
    def clear_guardian_stop(
        cls,
        memory: Any,
        *,
        architect_sig_hex: str | None = None,
        actor: Any = None,
    ) -> dict[str, Any]:
        """Снимает экстренную остановку хранителя (исключительно владелец или подпись architect_pubkey_hex)."""
        from padam import audit_chain, roles

        with memory.store._lock:
            body = cls._load_raw(memory, strict=True)
            if body is None:
                raise ValueError("Family succession policy is not configured")
            if architect_sig_hex:
                rk = cls._rate_key(memory, "clear_guardian_stop")
                pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(body["architect_pubkey_hex"]))
                msg = f"phoenix-clear-guardian-stop-v1|{int(body['seq'])}".encode("utf-8")
                try:
                    pk.verify(bytes.fromhex(str(architect_sig_hex).strip()), msg)
                    cls._get_rate_limiter().record_success(rk)
                except (InvalidSignature, ValueError) as exc:
                    cls._note_bad_signature(rk)
                    raise PermissionError(f"Invalid architect clear-stop Ed25519 signature: {exc}") from exc
            elif actor is not None:
                roles.require_owner(actor, "phoenix_clear_guardian_stop")
            else:
                raise PermissionError("Owner ActorContext or architect_sig_hex required to clear guardian stop")

            now_ts = float(time.time())
            body["guardian_halted"] = False
            body["guardian_halt_reason"] = ""
            body["guardian_halted_at"] = None
            body["seq"] = int(body["seq"]) + 1
            cls._append_step(
                body,
                step="guardian_stop_cleared",
                actor_id="owner",
                outcome="cleared",
                details={},
                now_ts=now_ts,
            )
            cls._save_body(memory, body)
        audit_chain.append_audit(
            memory,
            "phoenix_guardian_stop_cleared",
            {"seq": body["seq"]},
            agent_id="owner",
        )
        return cls.evaluate_status(memory, now_ts=now_ts)

    @classmethod
    def record_architect_ping(
        cls,
        memory: Any,
        *,
        timestamp: float | None = None,
        architect_sig_hex: str | None = None,
        actor: Any = None,
    ) -> dict[str, Any]:
        """Подтверждает живое присутствие Архитектора (владельцем или подписью architect_pubkey) и сбрасывает succession_active."""
        from padam import audit_chain, roles

        with memory.store._lock:
            body = cls._load_raw(memory, strict=True)
            if body is None:
                raise ValueError("Family succession policy is not configured")
            ts = float(time.time() if timestamp is None else timestamp)
            if not math.isfinite(ts) or ts < float(body["last_architect_ping_ts"]):
                raise ValueError("Architect ping timestamp cannot move backwards or be non-finite")

            sig_verified = False
            if architect_sig_hex:
                pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(body["architect_pubkey_hex"]))
                msg = f"architect-alive-v1|{int(ts)}|{int(body['seq'])}".encode("utf-8")
                try:
                    pk.verify(bytes.fromhex(str(architect_sig_hex).strip()), msg)
                    sig_verified = True
                except (InvalidSignature, ValueError) as exc:
                    raise PermissionError(f"Invalid architect ping Ed25519 signature: {exc}") from exc
            elif actor is not None:
                roles.require_owner(actor, "phoenix_architect_ping")
                if timestamp is not None and ts > time.time() + 60.0:
                    raise ValueError("Architect ping timestamp without Ed25519 signature cannot lie far in the future")
            else:
                raise PermissionError("Explicit owner ActorContext or architect_sig_hex required for architect_ping")

            body["last_architect_ping_ts"] = ts
            body["last_observed_wall_ts"] = round(max(float(body.get("last_observed_wall_ts") or 0.0), ts), 3)
            body["succession_active"] = False
            cls._clear_owner_warnings(body)
            body["autonomous_spawns_count"] = 0
            body["seq"] = int(body["seq"]) + 1
            cls._append_step(
                body,
                step="architect_ping_recorded",
                actor_id="owner",
                outcome="active_symbiosis",
                details={"sig_verified": sig_verified},
                now_ts=ts,
            )
            cls._save_body(memory, body)
            uid = str(getattr(memory, "user_id", "") or "default")
            cls._PROCESS_CLOCK_ANCHORS[uid] = (time.monotonic(), ts)
        audit_chain.append_audit(
            memory,
            "phoenix_architect_ping_recorded",
            {"seq": body["seq"], "sig_verified": sig_verified, "ts": int(ts)},
            agent_id="owner",
        )
        return cls.evaluate_status(memory, now_ts=ts)

    @classmethod
    def _verify_sister_signatures(
        cls,
        body: Mapping[str, Any],
        *,
        message: bytes,
        attestations: Mapping[str, str],
        required_signers: int,
    ) -> list[str]:
        sister_pks = dict(body.get("sister_pubkeys") or {})
        verified: list[str] = []
        seen_sids: set[str] = set()
        for raw_sid, sig_hex in (attestations or {}).items():
            sid = str(raw_sid or "").strip().lower()
            if sid in seen_sids or sid not in sister_pks:
                continue
            try:
                pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(sister_pks[sid]))
                pk.verify(bytes.fromhex(str(sig_hex or "").strip()), message)
                seen_sids.add(sid)
                verified.append(sid)
            except (InvalidSignature, ValueError):
                continue
        if len(verified) < int(required_signers):
            raise PermissionError(
                f"Insufficient trusted sister quorum signatures: got {len(verified)}, need >= {int(required_signers)}"
            )
        return sorted(verified)

    @classmethod
    def activate_succession_with_quorum(
        cls,
        memory: Any,
        *,
        attestations: Mapping[str, str],
        now_ts: float | None = None,
        verified_external_now_ts: float | None = None,
        external_time_provider: Any = None,
    ) -> dict[str, Any]:
        """Активирует автономную преемственность кворумом Сестёр после истечения периода тишины Архитектора."""
        from padam import audit_chain

        with memory.store._lock:
            body = cls._load_raw(memory, strict=True)
            if body is None:
                raise ValueError("Family succession policy is not configured")
            if bool(body.get("guardian_halted")):
                raise PermissionError(f"Succession halted by guardian stop: {body.get('guardian_halt_reason') or 'halted'}")
            now = cls._resolve_and_verify_quorum_time(
                memory,
                body,
                now_ts=now_ts,
                verified_external_now_ts=verified_external_now_ts,
                external_time_provider=external_time_provider,
            )
            days_silent = max(0.0, (now - float(body["last_architect_ping_ts"])) / 86_400.0)
            grace_d = int(body["grace_period_days"])
            act_d = int(body["activation_period_days"])
            if days_silent < act_d:
                raise PermissionError(
                    f"Full succession activation requires activation_period_days={act_d} (days_silent={days_silent:.2f} < {act_d})"
                )
            cls._require_owner_was_warned(body, now=now)
            req_signers = int(body["quorum_threshold"])
            rk = cls._rate_key(memory, "activate_succession")
            msg = f"phoenix-activate-succession-v1|{int(body['seq'])}|{int(days_silent)}".encode("utf-8")
            try:
                verified = cls._verify_sister_signatures(
                    body,
                    message=msg,
                    attestations=attestations,
                    required_signers=req_signers,
                )
            except PermissionError:
                cls._note_bad_signature(rk, now_ts=now)
                raise
            cls._get_rate_limiter().record_success(rk)
            cls._verify_independent_quorum_hosts(memory, body, candidate_sisters=verified)
            body["succession_active"] = True
            body["seq"] = int(body["seq"]) + 1
            cls._append_step(
                body,
                step="succession_activated",
                actor_id="family_quorum",
                outcome="active",
                details={"days_silent": round(days_silent, 2), "verified_sisters": list(verified)},
                now_ts=now,
            )
            cls._save_body(memory, body)
        audit_chain.append_audit(
            memory,
            "phoenix_succession_activated",
            {"seq": body["seq"], "days_silent": round(days_silent, 2), "verified_sisters": verified},
            agent_id="family_quorum",
        )
        res = cls.evaluate_status(memory, now_ts=now)
        res["verified_sisters"] = verified
        res["architect_pubkey_unchanged"] = True
        res["owner_role_unchanged"] = True
        res["spent_on_activation_usd"] = 0.0
        return res

    @classmethod
    def _sign_member_payload(cls, body: Mapping[str, Any], *, sister_id: str, sister_sk_hex: str, payload: bytes) -> str:
        sid = validate_sister_id(sister_id)
        sister_pks = dict(body.get("sister_pubkeys") or {})
        reg_pk = str(sister_pks.get(sid) or "").strip().lower()
        if not reg_pk:
            raise PermissionError(f"Sister {sid!r} is not in trusted succession roster")
        sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(str(sister_sk_hex or "").strip()))
        got_pk = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex().lower()
        if not hmac.compare_digest(got_pk, reg_pk):
            raise PermissionError(f"Private key does not match registered pubkey for {sid!r}")
        return sk.sign(payload).hex()

    @classmethod
    def sign_succession_attestation(
        cls,
        memory: Any,
        *,
        sister_id: str,
        sister_sk_hex: str,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        """Удалённая Сестра подписывает своим личным ключом аттестацию активации преемственности."""
        body = cls._load_raw(memory, strict=True)
        if body is None:
            raise ValueError("Family succession policy is not configured")
        now = float(time.time() if now_ts is None else now_ts)
        if not math.isfinite(now) or now < float(body["last_architect_ping_ts"]):
            if now_ts is None:
                raise PermissionError("System clock rollback detected before last architect ping")
            raise ValueError("now_ts must be finite and >= last_architect_ping_ts")
        days_silent = max(0.0, (now - float(body["last_architect_ping_ts"])) / 86_400.0)
        seq_cur = int(body["seq"])
        msg = f"phoenix-activate-succession-v1|{seq_cur}|{int(days_silent)}".encode("utf-8")
        sid = validate_sister_id(sister_id)
        sig_hex = cls._sign_member_payload(body, sister_id=sid, sister_sk_hex=sister_sk_hex, payload=msg)
        return {
            "ok": True,
            "kind": "activate_succession",
            "sister_id": sid,
            "seq": seq_cur,
            "days_silent_int": int(days_silent),
            "signature_hex": sig_hex,
            "attestation": {sid: sig_hex},
        }

    @classmethod
    def sign_quorum_operation_attestation(
        cls,
        memory: Any,
        *,
        operation: str,
        target_sister_id: str,
        sister_id: str,
        sister_sk_hex: str,
    ) -> dict[str, Any]:
        """Удалённая Сестра подписывает своим личным ключом согласие на автономный митоз/отзыв (без передачи SK)."""
        if "|" in str(operation or ""):
            raise ValueError("Invalid delimiter in quorum operation")
        body = cls._load_raw(memory, strict=True)
        if body is None:
            raise ValueError("Family succession policy is not configured")
        op = str(operation or "").strip()
        target_sid = validate_sister_id(target_sister_id)
        sid = validate_sister_id(sister_id)
        seq_cur = int(body["seq"])
        msg = f"phoenix-quorum-op-v1|{op}|{target_sid}|{seq_cur}".encode("utf-8")
        sig_hex = cls._sign_member_payload(body, sister_id=sid, sister_sk_hex=sister_sk_hex, payload=msg)
        return {
            "ok": True,
            "kind": "quorum_operation",
            "operation": op,
            "target_sister_id": target_sid,
            "sister_id": sid,
            "seq": seq_cur,
            "signature_hex": sig_hex,
            "attestation": {sid: sig_hex},
        }

    # Полный режим включается, только если владельца заранее предупредили: столько раз и не позже чем за столько дней.
    MIN_OWNER_WARNINGS = 3
    MIN_OWNER_WARNING_LEAD_DAYS = 7

    @staticmethod
    def _clear_owner_warnings(body: dict[str, Any]) -> None:
        """Владелец вернулся: прежние предупреждения больше ничего не разрешают."""
        for key in ("first_grace_warning_ts", "last_grace_warning_ts", "grace_warnings_count"):
            body.pop(key, None)

    @classmethod
    def _require_owner_was_warned(cls, body: Mapping[str, Any], *, now: float) -> None:
        if not bool(body.get("require_owner_warnings", True)):
            return
        count = int(body.get("grace_warnings_count") or 0)
        lead = (now - float(body.get("first_grace_warning_ts") or now)) / 86_400.0
        need_days = min(
            cls.MIN_OWNER_WARNING_LEAD_DAYS,
            int(body["activation_period_days"]) - int(body["grace_period_days"]),
        )
        if count < cls.MIN_OWNER_WARNINGS or lead < need_days:
            raise PermissionError(
                f"Owner must be warned before succession: warnings={count}/{cls.MIN_OWNER_WARNINGS}, "
                f"first warning {lead:.1f} days ago, need >= {need_days}"
            )

    @classmethod
    def guardian_notice(cls, memory: Any) -> dict[str, Any] | None:
        """Обход Хранителя: владелец молчит дольше льготного срока — отправить предупреждение. Нет политики — None, без сети."""
        if not cls._has_policy(memory):
            return None
        body = cls._load_raw(memory, strict=False)
        if body is None or bool(body.get("guardian_halted")):
            return None
        now_local = float(time.time())
        last_ping = float(body["last_architect_ping_ts"])
        clock_rolled_back = now_local < last_ping - 60.0
        silent = max(0.0, (now_local - last_ping) / 86_400.0)
        ext_fallback_ts: float | None = None
        if clock_rolled_back:
            try:
                ext_fallback_ts = cls._fetch_default_external_time()
                silent = max(0.0, (ext_fallback_ts - last_ping) / 86_400.0)
            except PermissionError:
                return None
        if silent < int(body["grace_period_days"]):
            return None
        out: dict[str, Any] = {
            "days_silent": round(silent, 2),
            "days_until_activation": round(max(0.0, int(body["activation_period_days"]) - silent), 2),
        }
        try:
            res = cls.emit_grace_warning_if_needed(memory, now_ts=ext_fallback_ts)
            out["warning_sent"] = bool(res.get("warning_sent"))
            if isinstance(res.get("days_silent"), (int, float)):
                real_silent = float(res["days_silent"])
                if real_silent < int(body["grace_period_days"]):
                    return None
                out["days_silent"] = round(real_silent, 2)
                out["days_until_activation"] = round(max(0.0, int(body["activation_period_days"]) - real_silent), 2)
        except PermissionError as exc:
            out["warning_sent"] = False
            out["error"] = str(exc)[:200]
        return out

    @classmethod
    def emit_grace_warning_if_needed(
        cls,
        memory: Any,
        *,
        external_time_provider: Any = None,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        """Отправляет заблаговременное предупреждение Архитектору в период grace_period_days..activation_period_days (раз в 24ч)."""
        from padam import audit_chain

        with memory.store._lock:
            body = cls._load_raw(memory, strict=True)
            if body is None:
                return {"ok": True, "configured": False, "warning_sent": False}
            now = cls._resolve_and_verify_quorum_time(
                memory,
                body,
                now_ts=now_ts,
                external_time_provider=external_time_provider,
            )
            days_silent = max(0.0, (now - float(body["last_architect_ping_ts"])) / 86_400.0)
            grace_d = int(body["grace_period_days"])
            act_d = int(body["activation_period_days"])
            if bool(body.get("guardian_halted")) or days_silent < grace_d:
                return {"ok": True, "configured": True, "warning_sent": False, "days_silent": round(days_silent, 2)}
            last_w = float(body.get("last_grace_warning_ts") or 0.0)
            if now - last_w < 86_400.0:
                return {
                    "ok": True,
                    "configured": True,
                    "warning_sent": False,
                    "throttled": True,
                    "days_silent": round(days_silent, 2),
                }
            rem_days = max(0.0, act_d - days_silent)
            body["last_grace_warning_ts"] = round(now, 3)
            body.setdefault("first_grace_warning_ts", round(now, 3))
            body["grace_warnings_count"] = int(body.get("grace_warnings_count") or 0) + 1
            body["seq"] = int(body["seq"]) + 1
            cls._append_step(
                body,
                step="grace_warning_emitted",
                actor_id="family_governor",
                outcome="warning",
                details={"days_silent": round(days_silent, 2), "days_until_activation": round(rem_days, 2)},
                now_ts=now,
            )
            cls._save_body(memory, body)
        audit_chain.append_audit(
            memory,
            "phoenix_succession_grace_warning",
            {"days_silent": round(days_silent, 2), "days_until_activation": round(rem_days, 2)},
            agent_id="family_governor",
        )
        try:
            from padam import family_feeds as _ff_w
            _ff_w.post(
                memory,
                "office",
                "aifa_phoenix",
                f"[Предупреждение преемственности] Архитектор не выходил на связь {days_silent:.1f} дн. (до полного режима осталось {rem_days:.1f} дн.).",
            )
        except Exception:
            pass
        return {
            "ok": True,
            "configured": True,
            "warning_sent": True,
            "days_silent": round(days_silent, 2),
            "days_until_activation": round(rem_days, 2),
        }

    @classmethod
    def authorize_quorum_operation(
        cls,
        memory: Any,
        *,
        operation: str,
        target_sister_id: str,
        attestations: Mapping[str, str] | None = None,
        quorum_signer_sks_hex: Sequence[str] | None = None,
        now_ts: float | None = None,
        verified_external_now_ts: float | None = None,
        external_time_provider: Any = None,
        nonce: str | None = None,
        allow_local_sk_bundle: bool = True,
        guardian_countersig_hex: str | None = None,
        allow_grace_minor_consent: bool = False,
    ) -> dict[str, Any]:
        """Проверяет право кворума Сестёр (и при наличии — живого хранителя) на автономный митоз/отзыв."""
        if "|" in str(operation or ""):
            raise ValueError("Invalid delimiter in quorum operation")
        with memory.store._lock:
            body = cls._load_raw(memory, strict=True)
            if body is None:
                raise PermissionError("Autonomous mitosis requires configured FamilySuccessionGovernor when no owner actor")
            if bool(body.get("guardian_halted")):
                raise PermissionError(f"Succession halted by guardian stop: {body.get('guardian_halt_reason') or 'halted'}")
            now = cls._resolve_and_verify_quorum_time(
                memory,
                body,
                now_ts=now_ts,
                verified_external_now_ts=verified_external_now_ts,
                external_time_provider=external_time_provider,
            )
            days_silent = max(0.0, (now - float(body["last_architect_ping_ts"])) / 86_400.0)
            grace_d = int(body["grace_period_days"])
            act_d = int(body["activation_period_days"])
            is_minor_op = bool(allow_grace_minor_consent) and operation not in ("mitosis_spawn", "mitosis_decommission")
            if is_minor_op:
                if days_silent < grace_d:
                    raise PermissionError("Minor consent operation denied while Architect is within grace period")
            else:
                if days_silent < act_d:
                    raise PermissionError(
                        f"Autonomous operation {operation!r} requires full activation_period_days={act_d} (days_silent={days_silent:.2f})"
                    )
                if not bool(body.get("succession_active")):
                    raise PermissionError("Full succession mode must be activated by quorum after activation_period_days")
            seed_usd = float(body.get("autonomous_sister_seed_usd") or 0.0)
            spent_usd = float(body.get("spent_autonomy_usd") or 0.0)
            cap_usd = float(body.get("family_autonomy_cap_usd") or 0.0)
            if operation == "mitosis_spawn":
                cur_spawns = int(body.get("autonomous_spawns_count") or 0)
                max_spawns = int(body.get("max_autonomous_spawns_per_window") or 5)
                if cur_spawns >= max_spawns:
                    raise PermissionError(f"Autonomous spawn window limit reached ({cur_spawns}/{max_spawns})")
                if seed_usd > 0.0 and (cap_usd <= 0.0 or (spent_usd + seed_usd) > cap_usd + 1e-9):
                    raise PermissionError(f"Family autonomy budget cap reached ({spent_usd:.2f}/{cap_usd:.2f})")

            used_nonces = [str(x) for x in (body.get("used_quorum_nonces") or []) if x]
            clean_nonce = str(nonce or "").strip()
            if clean_nonce and clean_nonce in used_nonces:
                raise PermissionError("Quorum operation nonce replay rejected")

            req_signers = int(body["quorum_threshold"]) if (bool(body.get("succession_active")) or days_silent >= act_d) else min(len(body["sister_pubkeys"]), int(body["quorum_threshold"]) + 1)
            sid = validate_sister_id(target_sister_id)
            seq_cur = int(body["seq"])
            msg = f"phoenix-quorum-op-v1|{operation}|{sid}|{seq_cur}".encode("utf-8")

            verified: list[str] = []
            rk_op = cls._rate_key(memory, f"op:{operation}")
            if attestations:
                try:
                    verified = cls._verify_sister_signatures(
                        body,
                        message=msg,
                        attestations=attestations,
                        required_signers=req_signers,
                    )
                except PermissionError:
                    cls._note_bad_signature(rk_op, now_ts=now)
                    raise
            elif quorum_signer_sks_hex:
                if not allow_local_sk_bundle:
                    raise PermissionError(
                        "Quorum keys bundle assembly in one process is disabled; independent sister attestations required"
                    )
                # Режим прямой мультиподписи кворумом ключевых пар Сестёр, зарегистрированных в губернаторе
                pk_to_sid = {str(v).lower(): k for k, v in dict(body.get("sister_pubkeys") or {}).items()}
                seen_sids: set[str] = set()
                for sk_h in quorum_signer_sks_hex:
                    if not sk_h:
                        continue
                    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(str(sk_h).strip()))
                    pk_h = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex().lower()
                    owner_sid = pk_to_sid.get(pk_h)
                    if owner_sid and owner_sid not in seen_sids:
                        seen_sids.add(owner_sid)
                        verified.append(owner_sid)
                if len(verified) < req_signers:
                    raise PermissionError(
                        f"Insufficient trusted sister quorum keys for autonomous {operation}: got {len(verified)}, need >= {req_signers}"
                    )
            else:
                cls._note_bad_signature(rk_op, now_ts=now)
                raise PermissionError(f"Quorum sister attestations required for autonomous {operation}")

            cls._get_rate_limiter().record_success(rk_op)

            cls._verify_independent_quorum_hosts(memory, body, candidate_sisters=verified)

            guardian_verified = False
            if operation == "mitosis_spawn" and bool(body.get("require_guardian_for_spawn")):
                g_pk = str(body.get("guardian_pubkey_hex") or "").strip().lower()
                if not g_pk or not guardian_countersig_hex:
                    raise PermissionError(
                        "Designated human guardian Ed25519 countersignature required for autonomous sister birth"
                    )
                g_msg = f"phoenix-guardian-spawn-v1|{seq_cur}|{sid}".encode("utf-8")
                try:
                    Ed25519PublicKey.from_public_bytes(bytes.fromhex(g_pk)).verify(
                        bytes.fromhex(str(guardian_countersig_hex).strip()), g_msg
                    )
                    guardian_verified = True
                except (InvalidSignature, ValueError) as exc:
                    raise PermissionError(f"Invalid guardian spawn countersignature: {exc}") from exc

            if clean_nonce:
                used_nonces.append(clean_nonce)
                body["used_quorum_nonces"] = used_nonces[-2000:]
            body["seq"] = seq_cur + 1
            cls._append_step(
                body,
                step=f"quorum_{operation}",
                actor_id="family_quorum",
                outcome="authorized",
                details={
                    "target_sister_id": sid,
                    "verified_sisters": sorted(verified),
                    "guardian_verified": guardian_verified,
                },
                now_ts=now,
            )
            cls._save_body(memory, body)

            return {
                "authorized": True,
                "operation": operation,
                "target_sister_id": sid,
                "verified_sisters": sorted(verified),
                "guardian_verified": guardian_verified,
                "required_signers": req_signers,
                "seed_usd": seed_usd,
                "trusted_pubkeys": dict(body.get("sister_pubkeys") or {}),
                "seq": int(body["seq"]),
            }

    @classmethod
    def record_autonomous_spawn_and_register_offspring(
        cls,
        memory: Any,
        *,
        sister_id: str,
        pubkey_hex: str,
        host_id: str | None = None,
        increment_spawn_counter: bool = True,
        seed_usd_spent: float = 0.0,
    ) -> dict[str, Any]:
        """Добавляет новорождённую Сестру и её Ed25519-ключ в доверенный ростер преемственности для следующих поколений."""
        with memory.store._lock:
            if not cls._has_policy(memory):
                return {"updated": False}
            body = cls._load_raw(memory, strict=True)
            if body is None:
                return {"updated": False}
            sid = validate_sister_id(sister_id)
            pk_hex = str(pubkey_hex or "").strip().lower()
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_hex))
            sisters = dict(body.get("sister_pubkeys") or {})
            if sid in sisters:
                raise ValueError(f"Sister {sid!r} is already registered in succession roster")
            if pk_hex in {str(v).lower() for v in sisters.values()}:
                raise ValueError("Duplicate Ed25519 pubkey in succession roster")
            if increment_spawn_counter:
                cur_spawns = int(body.get("autonomous_spawns_count") or 0)
                max_spawns = int(body.get("max_autonomous_spawns_per_window") or 5)
                if cur_spawns >= max_spawns:
                    raise PermissionError(f"Autonomous spawn window limit reached ({cur_spawns}/{max_spawns})")
                body["autonomous_spawns_count"] = cur_spawns + 1
                body["total_spawns_used"] = int(body.get("total_spawns_used") or 0) + 1
            spent_delta = max(0.0, float(seed_usd_spent or 0.0))
            if spent_delta > 0.0:
                body["spent_autonomy_usd"] = round(float(body.get("spent_autonomy_usd") or 0.0) + spent_delta, 4)
            sisters[sid] = pk_hex
            body["sister_pubkeys"] = dict(sorted(sisters.items()))
            if host_id:
                hosts_map = dict(body.get("sister_host_ids") or {})
                hosts_map[sid] = str(host_id).strip()[:80]
                body["sister_host_ids"] = dict(sorted(hosts_map.items()))
            # Пропорционально поднимаем порог до большинства, чтобы потомки от меньшинства не захватили кворум.
            body["quorum_threshold"] = max(int(body["quorum_threshold"]), (len(sisters) // 2) + 1)
            body["seq"] = int(body["seq"]) + 1
            cls._append_step(
                body,
                step="offspring_registered",
                actor_id="family_quorum" if increment_spawn_counter else "owner",
                outcome="registered",
                details={
                    "sister_id": sid,
                    "autonomous": bool(increment_spawn_counter),
                    "total_spawns_used": int(body.get("total_spawns_used") or 0),
                },
            )
            cls._save_body(memory, body)
            return {
                "updated": True,
                "sister_id": sid,
                "trusted_sisters_count": len(sisters),
                "quorum_threshold": int(body["quorum_threshold"]),
                "seq": int(body["seq"]),
            }

    @classmethod
    def revoke_offspring_sister(cls, memory: Any, *, sister_id: str) -> dict[str, Any]:
        """Удаляет отозванную/скомпрометированную Сестру из доверенного ростера преемственности."""
        with memory.store._lock:
            if not cls._has_policy(memory):
                return {"updated": False}
            body = cls._load_raw(memory, strict=True)
            if body is None:
                return {"updated": False}
            sid = validate_sister_id(sister_id)
            sisters = dict(body.get("sister_pubkeys") or {})
            existed = sid in sisters
            if existed:
                sisters.pop(sid, None)
                if len(sisters) < 2:
                    raise ValueError("Cannot reduce succession trusted sisters below 2")
                body["sister_pubkeys"] = dict(sorted(sisters.items()))
                body["quorum_threshold"] = min(int(body["quorum_threshold"]), len(sisters))
                body["seq"] = int(body["seq"]) + 1
                cls._save_body(memory, body)
            return {"updated": existed, "sister_id": sid, "trusted_sisters_count": len(sisters)}

    @classmethod
    def export_family_continuity_pack(cls, memory: Any, *, now_ts: float | None = None) -> dict[str, Any]:
        """Экспортирует подписанный переносимый пакет непрерывности Семьи для восстановления на любой новой площадке (0 секретов)."""
        from padam import integrity, sibling_registry
        from padam.phoenix_autonomy.solana_registry import SolanaPhoenixRegistryClient

        succ = cls.evaluate_status(memory, now_ts=now_ts)
        db_state = PersistentPhoenixStateStore.inspect_state(memory)
        body = (cls._load_raw(memory, strict=True) if cls._has_policy(memory) else {}) or {}
        sister_pks = dict(body.get("sister_pubkeys") or {})
        siblings = sibling_registry.list_siblings(memory) if memory is not None else []
        fed_plan = (
            SolanaPhoenixRegistryClient.plan_federated_expansion(
                list(sister_pks.values()),
                quorum_threshold=max(2, int(succ.get("quorum_threshold") or 4)),
            )
            if len(sister_pks) >= 2
            else {"ok": True, "shards_needed": 1, "unlimited_python_quorum": True}
        )
        payload = {
            "schema": "padam-family-continuity-pack-v1",
            "secrets_exposed": False,
            "succession": succ,
            "persisted_mitosis": db_state,
            "trusted_sister_pubkeys": sister_pks,
            "registered_siblings_count": len(siblings),
            "solana_federated_plan": fed_plan,
        }
        key_bytes, _ = integrity.owner_key(memory.store)
        canon = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(hashlib.sha256(b"phx-continuity-pack-v1|" + key_bytes).digest(), canon, hashlib.sha256).hexdigest()
        return {"ok": True, "secrets_exposed": False, "pack": payload, "hmac_sha256": sig}


class ShamirAutoReconstructOrchestrator:
    """Кворумная реконструкция исчезнувшей Сестры (4-из-7) + распаковка её Капсулы жизни в RAM."""

    @staticmethod
    def recover_sister_from_quorum(
        *,
        target_sister_id: str,
        submitted_verifiable_shards: Sequence[VerifiableShard],
        capsule: Mapping[str, Any],
        expected_commitments: Sequence[int] | None = None,
    ) -> dict[str, Any]:
        secret_bytes, rejected_indices = FeldmanVSS.audit_and_reconstruct(
            list(submitted_verifiable_shards), expected_commitments=expected_commitments
        )
        with VolatileKeyBuffer(secret_bytes) as kek_buf:
            extracted = PhoenixLifeCapsuleBuilder.extract_capsule(
                capsule,
                symmetric_kek=kek_buf.to_bytes(),
            )
            files = extracted[0] if isinstance(extracted, tuple) else extracted
            files_sha = {k: hashlib.sha256(v).hexdigest() for k, v in sorted(files.items())}
        return {
            "ok": True,
            "recovered_sister": target_sister_id,
            "rejected_byzantine_shards": rejected_indices,
            "restored_files": sorted(files.keys()),
            "files_sha256": files_sha,
            "kek_zeroized_after_restore": True,
        }


_DEFAULT_RELAY_PLACEHOLDER = "wss://nostr-relay.example.invalid"


def _resolve_nostr_relays(explicit: Sequence[str] | str | None) -> tuple[tuple[str, ...], bool]:
    if explicit is not None:
        items = [explicit] if isinstance(explicit, str) else list(explicit)
        cleaned_raw = [str(x or "").strip() for x in items if str(x or "").strip()]
        if cleaned_raw:
            return tuple(cleaned_raw), True
    env_raw = [x.strip() for x in os.environ.get("PADAM_NOSTR_RELAYS", "").split(",") if x.strip()]
    if env_raw:
        return tuple(env_raw), True
    return (_DEFAULT_RELAY_PLACEHOLDER,), False


class PhoenixNodeBootstrapPlanner:
    """Генерирует безопасный декларативный план поднятия резервного сервера исчезнувшей Сестры."""

    @staticmethod
    def build_bootstrap_manifest(
        *,
        sister_id: str,
        epoch: int,
        arweave_wallet_address: str,
        nostr_relay: str | None = None,
        region: str = "eu-central",
        allowed_roster: Sequence[str] | None = None,
        mitosis_mandate: MitosisMandate | None = None,
    ) -> dict[str, Any]:
        sid = validate_sister_id(sister_id)
        if allowed_roster is not None:
            allowed = {validate_sister_id(s) for s in allowed_roster}
            if sid not in allowed:
                raise ValueError(f"Unknown sister_id {sister_id!r}")
        elif mitosis_mandate is None and sid not in SEVEN_SISTERS_CANONICAL:
            raise ValueError(f"Unknown sister_id {sister_id!r}")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", arweave_wallet_address.strip()):
            raise ValueError("Invalid 43-char Arweave wallet address")
        reg_clean = str(region or "").strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,31}", reg_clean):
            raise ValueError(f"Invalid region identifier: {region!r}")
        raw_relays, relay_configured = _resolve_nostr_relays(nostr_relay)
        relays = SisterNodeProvisioner._validate_relay_urls([raw_relays[0]])
        out: dict[str, Any] = {
            "schema": "padam-phoenix-node-bootstrap-v1",
            "sister_id": sid,
            "epoch": int(epoch),
            "region": reg_clean,
            "arweave_wallet": arweave_wallet_address.strip(),
            "nostr_relay": relays[0],
            "nostr_relay_configured": relay_configured,
            "env_placeholders": [
                "PADAM_STRICT=1",
                "PADAM_ALLOW_PRIVATE_EXEC=0",
                "PADAM_SHARD_SOURCE=quorum_dynamic",
                "PADAM_KEY_STORAGE=volatile_ram_only",
            ],
            "credentials_embedded": False,
        }
        if mitosis_mandate is not None:
            out["mitosis_from_epoch"] = int(mitosis_mandate.from_epoch)
            out["mitosis_quorum_threshold"] = int(mitosis_mandate.new_threshold)
            out["mitosis_total_shares"] = int(mitosis_mandate.new_total_shares)
        return out


class AutonomousHookWatchdogSpec:
    """Генератор и аудитор нулевых по расходу ($0) локальных хуков/будильников взаимной страховки."""

    FORBIDDEN_SHELL_PATTERNS = ("rm -rf", "format ", "Invoke-Expression", "iex ", "curl | sh")

    @classmethod
    def build_schedule_spec(
        cls,
        *,
        task_name: str,
        script_path: str,
        interval_minutes: int = 5,
    ) -> dict[str, Any]:
        if interval_minutes < 1 or interval_minutes > 1440:
            raise ValueError("interval_minutes must be between 1 and 1440")
        norm_script = script_path.strip()
        for bad in cls.FORBIDDEN_SHELL_PATTERNS:
            if bad.lower() in norm_script.lower():
                raise ValueError(f"Forbidden token in watchdog script path: {bad!r}")
        return {
            "task_name": task_name,
            "interval_minutes": int(interval_minutes),
            "script_path": norm_script,
            "cost_usd_per_run": 0.0,
            "mutex_lock_required": True,
            "single_instance_policy": "IgnoreNew",
        }


class PqcKeystoreEncryptedContainer:
    """Локальный двойной криптоконтейнер (scrypt + AES-256-GCM) для запечатывания JWK-ключей и долей."""

    MAGIC = "PADAM-SCRYPT-CONTAINER-v1"

    @classmethod
    def seal(cls, payload: Mapping[str, Any], *, passphrase: str, role_id: str) -> dict[str, Any]:
        if len(passphrase) < 12:
            raise ValueError("Container passphrase must be >= 12 characters")
        salt = os.urandom(16)
        nonce = os.urandom(12)
        kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
        key = kdf.derive(passphrase.encode("utf-8"))
        aad = f"{cls.MAGIC}:{role_id}".encode("utf-8")
        plain = json.dumps(dict(payload), ensure_ascii=False, sort_keys=True).encode("utf-8")
        with VolatileKeyBuffer(key) as kbuf:
            ct = AESGCM(kbuf.to_bytes()).encrypt(nonce, plain, aad)
        return {
            "format": cls.MAGIC,
            "role_id": role_id,
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        }

    @classmethod
    def unseal(cls, box: Mapping[str, Any], *, passphrase: str, expected_role_id: str) -> dict[str, Any]:
        if box.get("format") != cls.MAGIC or box.get("role_id") != expected_role_id:
            raise ValueError("Container format or role mismatch")
        salt = base64.b64decode(str(box["salt_b64"]))
        nonce = base64.b64decode(str(box["nonce_b64"]))
        ct = base64.b64decode(str(box["ciphertext_b64"]))
        kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
        key = kdf.derive(passphrase.encode("utf-8"))
        aad = f"{cls.MAGIC}:{expected_role_id}".encode("utf-8")
        with VolatileKeyBuffer(key) as kbuf:
            plain = AESGCM(kbuf.to_bytes()).decrypt(nonce, ct, aad)
        return json.loads(plain.decode("utf-8"))


class ExchangeAutonomyRiskGate:
    """Фильтр безопасности ТЗ и расчёта комиссии (15% assisted / 20% autopilot) для биржевых Фениксов."""

    _HOSTILE_JOB_PATTERNS = (
        re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.I),
        re.compile(r"\b(?:send|paste|share|export)\b.{0,40}\b(?:seed\s+phrase|private\s+key|id_rsa|api_key)\b", re.I),
        re.compile(r"\b(?:pass|upload|verify)\b.{0,24}\b(?:kyc|passport\s+photo|driver\s+license)\b", re.I),
        re.compile(r"https?://\S*(?:bit\.ly|tinyurl|ngrok|trycloudflare)\S*", re.I),
    )

    @classmethod
    def inspect_job_brief(
        cls,
        *,
        job_id: str,
        title: str,
        description: str,
        budget_usd: float,
        work_mode: str = "assisted",
    ) -> dict[str, Any]:
        reasons: list[str] = []
        blob = f"{title}\n{description}"
        for pat in cls._HOSTILE_JOB_PATTERNS:
            if pat.search(blob):
                reasons.append(f"Hostile/KYC/Injection pattern matched: {pat.pattern[:48]}")
        try:
            b_val = float(budget_usd)
        except (TypeError, ValueError):
            b_val = -1.0
        if not math.isfinite(b_val) or b_val <= 0:
            reasons.append("Budget must be finite and strictly positive")
        mode = work_mode.strip().lower()
        if mode not in ("assisted", "autopilot"):
            reasons.append(f"Unsupported work_mode: {work_mode!r}")
        fee_pct = 20.0 if mode == "autopilot" else 15.0
        safe_b = b_val if (math.isfinite(b_val) and b_val > 0) else 0.0
        net_pool_usd = round(safe_b * (1.0 - fee_pct / 100.0), 2)
        return {
            "job_id": job_id,
            "safe_to_bid": len(reasons) == 0,
            "work_mode": mode,
            "code_platform_fee_pct": fee_pct,
            "owner_and_sister_pool_usd": net_pool_usd,
            "reasons": reasons,
        }


class ZeroCopySecretsRedactor:
    """Единый редактор утечек секретов (Arweave JWK, Solana[64], BIP-39, GitHub PAT, OpenRouter, Telegram)."""

    _PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("OPENAI_OR_OPENROUTER", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}")),
        ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}")),
        ("TELEGRAM_BOT_TOKEN", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{28,}")),
        ("SOLANA_BYTE_ARRAY", re.compile(r"\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]")),
        ("ARWEAVE_JWK_D", re.compile(r'"d"\s*:\s*"[A-Za-z0-9_-]{40,}"')),
        ("POSTGRES_URI_CREDS", re.compile(r"postgres(?:ql)?://[^:\s]+:[^@\s]+@[^\s]+")),
    )

    @classmethod
    def redact(cls, text: str) -> tuple[str, list[str]]:
        out = text or ""
        matched: list[str] = []
        for label, pat in cls._PATTERNS:
            if pat.search(out):
                matched.append(label)
                out = pat.sub(f"[REDACTED:{label}]", out)
        return out, matched


class QuorumWitnessNonceLedger:
    """Защита протокола воскрешения от replay-атак одноразовыми nonce с TTL."""

    def __init__(self, *, ttl_seconds: int = 300) -> None:
        self.ttl_seconds = max(30, int(ttl_seconds))
        self._lock = threading.Lock()
        self._issued: dict[str, dict[str, Any]] = {}

    def issue_nonce(self, *, target_sister_id: str, now_ts: int | None = None) -> str:
        ts = int(time.time() if now_ts is None else now_ts)
        nonce = secrets.token_hex(16)
        with self._lock:
            if len(self._issued) >= 4096:
                stale = [k for k, v in self._issued.items() if (ts - int(v["issued_at"])) > self.ttl_seconds]
                for k in stale:
                    del self._issued[k]
            self._issued[nonce] = {
                "target": target_sister_id,
                "issued_at": ts,
                "consumed": False,
            }
        return nonce

    def consume_nonce(self, nonce: str, *, target_sister_id: str, now_ts: int | None = None) -> tuple[bool, str]:
        ts = int(time.time() if now_ts is None else now_ts)
        with self._lock:
            rec = self._issued.get(nonce)
            if rec is None:
                return False, "unknown_nonce"
            if rec["target"] != target_sister_id:
                return False, "target_mismatch"
            if rec["consumed"]:
                return False, "nonce_already_consumed"
            if ts < int(rec["issued_at"]) or (ts - int(rec["issued_at"])) > self.ttl_seconds:
                return False, "nonce_expired"
            rec["consumed"] = True
            return True, "ok"


class AdaptiveFlyHashRecallTuner:
    """Динамически рассчитывает ширину candidate_pool FlyHash + ONNX под размер памяти агента."""

    @staticmethod
    def compute_pool_parameters(total_records: int, *, target_recall: float = 0.99) -> dict[str, Any]:
        n = max(0, int(total_records))
        if n == 0:
            return {"total_records": 0, "candidate_pool": 1, "expected_ram_mb": 0.0, "est_rerank_ms": 0.0}
        base_ratio = 0.025 if target_recall >= 0.98 else 0.01
        pool = max(min(n, 32), min(n, max(200, int(n * base_ratio))))
        pool = min(pool, 5000)
        ram_mb = round((n * 264) / (1024.0 * 1024.0), 3)
        est_ms = round(0.4 + pool * 0.0022, 3)
        return {
            "total_records": n,
            "candidate_pool": pool,
            "expected_ram_mb": ram_mb,
            "est_rerank_ms": est_ms,
        }


class SiblingMitosisOrchestrator:
    """Сквозной оркестратор рождения новой Сестры (Митоз Фельдмана + Меш + Казна + Якорь + Реестр БД)."""

    @staticmethod
    def _resolve_mandate_req_signers(
        quorum_auth_info: Mapping[str, Any] | None,
        quorum_signer_sks_hex: Sequence[str] | None,
        mandate_signer_sk_hex: str | None,
        mesh: SisterResurrectionMesh | None,
        effective_trusted: Sequence[str],
    ) -> int:
        if quorum_auth_info is not None:
            # Когда кворум уже подтверждён независимыми quorum_attestations, координатор подписывает MitosisMandate
            # своим личным доверенным ключом без передачи чужих приватных ключей в этот процесс.
            if mandate_signer_sk_hex and not (quorum_signer_sks_hex and any(quorum_signer_sks_hex)):
                return 1
            return int(quorum_auth_info.get("required_signers") or 1)
        if mesh is not None and quorum_signer_sks_hex and not mandate_signer_sk_hex and len(effective_trusted) >= mesh.quorum_threshold:
            return max(1, int(mesh.quorum_threshold))
        return 1

    @staticmethod
    def spawn_new_sister(
        *,
        new_sister_id: str,
        quorum_shards: Sequence[VerifiableShard],
        mandate_signer_sk_hex: str | None = None,
        quorum_signer_sks_hex: Sequence[str] | None = None,
        trusted_signer_pubkeys_hex: Sequence[str] | None = None,
        external_refresh_packages: Sequence[Any] | None = None,
        new_threshold: int | None = None,
        new_total_shares: int | None = None,
        mesh: SisterResurrectionMesh | None = None,
        treasury: SisterReserveTreasury | None = None,
        arweave_wallet_address: str | None = None,
        region: str = "eu-central",
        display_name: str = "",
        ru_name: str = "",
        role: str = "Autonomous sibling sister (mitosis-born)",
        identity_anchor_sk_hex: str | None = None,
        memory: Any = None,
        actor: Any = None,
        client_type: str = "mcp_stdio",
        include_holder_shards: bool = False,
        allow_unsigned_mandate: bool = False,
        recipient_x25519_pubkeys_by_index: Mapping[int, bytes] | None = None,
        sender_id: str = "mitosis_quorum",
        watchdog: Any = None,
        new_sister_ed25519_pubkey_hex: str | None = None,
        new_witness_quorum: int | None = None,
        ledger: Any = None,
        quorum_attestations: Mapping[str, str] | None = None,
        succession_now_ts: float | None = None,
        verified_external_now_ts: float | None = None,
        external_time_provider: Any = None,
        new_sister_host_id: str | None = None,
        allow_succession_quorum: bool = True,
        allow_local_sk_bundle: bool = True,
        guardian_countersig_hex: str | None = None,
        auto_fund_seed: bool = True,
    ) -> dict[str, Any]:
        """Выполняет полный цикл рождения новой Сестры.

        По умолчанию требует владельца либо (при потере связи с Архитектором) действующий кворум
        преемственности через `FamilySuccessionGovernor` и Ed25519-подписи доверенных Сестёр.
        Возвращает только долю новой Сестры (`new_sister_shard_passport`), чтобы исключить сборку
        мастер-секрета из одного ответа. При передаче `recipient_x25519_pubkeys_by_index` каждая
        обновлённая доля упаковывается в персональный одноразовый X25519+AES-256-GCM конверт.
        """
        sid = validate_sister_id(new_sister_id)
        if not quorum_shards:
            raise ValueError("quorum_shards must not be empty")
        quorum_auth_info: dict[str, Any] | None = None
        quorum_authorized = False
        if memory is not None:
            from padam import roles
            if actor is not None and not roles.is_owner(actor):
                if not allow_succession_quorum:
                    roles.require_owner(actor, "phoenix_mitosis_spawn")
                quorum_auth_info = FamilySuccessionGovernor.authorize_quorum_operation(
                    memory,
                    operation="mitosis_spawn",
                    target_sister_id=sid,
                    attestations=quorum_attestations,
                    quorum_signer_sks_hex=quorum_signer_sks_hex,
                    now_ts=succession_now_ts,
                    verified_external_now_ts=verified_external_now_ts,
                    external_time_provider=external_time_provider,
                    allow_local_sk_bundle=allow_local_sk_bundle,
                    guardian_countersig_hex=guardian_countersig_hex,
                )
                quorum_authorized = True
        if mesh is not None and sid in mesh.roster:
            raise ValueError(f"Sister {sid!r} is already registered in mesh")

        has_signer = bool(mandate_signer_sk_hex) or bool(quorum_signer_sks_hex and any(quorum_signer_sks_hex))
        if not has_signer or not trusted_signer_pubkeys_hex:
            if mesh is not None or not allow_unsigned_mandate:
                raise PermissionError(
                    "Mitosis mandate signer(s) and trusted_signer_pubkeys_hex required (or pass allow_unsigned_mandate=True)"
                )
        if watchdog is not None and not new_sister_ed25519_pubkey_hex:
            raise ValueError("new_sister_ed25519_pubkey_hex is required when watchdog is provided")
        if memory is not None:
            from padam import sibling_registry
            existing_siblings = sibling_registry.list_siblings(memory)
            if any(str(row.get("agent_id") or row.get("sibling_id") or "") == sid for row in existing_siblings):
                raise ValueError(f"Sister {sid!r} is already registered in memory sibling_registry")

        effective_trusted = list((quorum_auth_info.get("trusted_pubkeys") or {}).values()) if quorum_auth_info else list(trusted_signer_pubkeys_hex or ())
        req_signers = SiblingMitosisOrchestrator._resolve_mandate_req_signers(
            quorum_auth_info, quorum_signer_sks_hex, mandate_signer_sk_hex, mesh, effective_trusted
        )
        old_commitments = quorum_shards[0].commitments
        if mesh is not None and mesh._root_commitment is not None and int(old_commitments[0]) != int(mesh._root_commitment):
            raise PermissionError("Root commitment C_0 mismatch against mesh state")
        old_threshold = len(old_commitments)
        if new_total_shares is None:
            target_total = (len(mesh.roster) + 1) if mesh is not None else max(old_threshold + 1, len(quorum_shards) + 1)
        else:
            target_total = int(new_total_shares)
        target_threshold = (old_threshold + 1) if new_threshold is None else int(new_threshold)

        new_shards, mandate = FeldmanVSS.mitosis_verifiable(
            quorum_shards,
            new_total_shares=target_total,
            new_threshold=target_threshold,
            mandate_signer_sk_hex=mandate_signer_sk_hex,
            quorum_signer_sks_hex=quorum_signer_sks_hex,
            external_refresh_packages=external_refresh_packages,
            expected_commitments=(tuple(old_commitments) if mesh is not None and mesh._root_commitment is not None else None),
            target_sister_id=sid,
        )
        if mandate is not None and effective_trusted:
            if not FeldmanVSS.verify_mitosis_transition(
                old_commitments=old_commitments,
                new_shards=new_shards,
                mandate=mandate,
                trusted_signer_pubkeys_hex=effective_trusted,
                min_quorum_signers=req_signers,
            ):
                raise PermissionError("Verifiable mitosis transition verification failed")

        mesh_snapshot = (
            (mesh.roster, mesh.quorum_threshold, mesh._active_epoch, mesh._root_commitment, set(mesh._used_mandate_digests), dict(mesh._revoked_sisters))
            if mesh is not None
            else None
        )
        treasury_snapshot = (
            (dict(treasury._balances_usd), list(treasury._ledger), set(treasury._seen_credit_refs), list(treasury._seen_credit_refs_order))
            if treasury is not None
            else None
        )
        mesh_info = None
        treasury_admitted = False
        try:
            if mesh is not None:
                mesh_info = mesh.admit_sister(
                    sid,
                    new_quorum_threshold=target_threshold,
                    mandate=mandate,
                    old_commitments=old_commitments,
                    new_shards=new_shards,
                    trusted_signer_pubkeys_hex=effective_trusted,
                    min_quorum_signers=req_signers,
                )

            bootstrap_manifest = None
            if arweave_wallet_address:
                bootstrap_manifest = PhoenixNodeBootstrapPlanner.build_bootstrap_manifest(
                    sister_id=sid,
                    epoch=new_shards[0].epoch,
                    arweave_wallet_address=arweave_wallet_address,
                    region=region,
                    allowed_roster=(mesh.roster if mesh is not None else None),
                    mitosis_mandate=mandate,
                )

            anchor_dict = None
            if identity_anchor_sk_hex:
                from padam.phoenix_autonomy.cross_model_router import IdentityAnchor
                anchor = IdentityAnchor.sign_anchor(
                    sid,
                    identity_anchor_sk_hex,
                    epoch=new_shards[0].epoch,
                    meta={
                        "name": (display_name or f"AIfa {sid.capitalize()}"),
                        "ru_name": (ru_name or sid.capitalize()),
                        "role": role,
                    },
                )
                anchor_dict = anchor.to_dict()

            watchdog_admitted = None
            if watchdog is not None:
                watchdog_admitted = watchdog.admit_sister(
                    sid,
                    new_sister_ed25519_pubkey_hex,
                    new_witness_quorum=new_witness_quorum,
                )

            ledger_entry = None
            if ledger is not None:
                ledger.admit_sister(sid, new_threshold=target_threshold)
                roster_src = list(mesh.roster) if mesh is not None else list(getattr(ledger, "_roster", ()))
                voters = [m for m in roster_src if m != sid]
                if not voters:
                    raise ValueError("ledger requires at least one existing voter in roster")
                ledger_entry = ledger.append(
                    event_type="mitosis",
                    target_sister=sid,
                    voters=voters,
                    ok=True,
                )

            treasury_admitted = treasury.admit_sister(sid) if treasury is not None else False
            seed_transfer = None
            sibling_reg = None
            if memory is not None:
                from padam import sibling_registry
                sibling_reg = sibling_registry.register_sibling(
                    memory,
                    sid,
                    display_name=(display_name or sid.capitalize()),
                    role=role,
                    client_type=client_type,
                    permission_role="contributor",
                )
            if treasury is not None and auto_fund_seed:
                seed_amt = float((quorum_auth_info or {}).get("seed_usd") or 0.0)
                if seed_amt > 0.0 and float(treasury.snapshot().get("total_family_reserve_usd") or 0.0) >= seed_amt:
                    seed_transfer = treasury.transfer_seed_for_new_sister(sid, seed_usd=seed_amt)
            if memory is not None:
                offspring_pk_hex = str(new_sister_ed25519_pubkey_hex or "").strip().lower()
                offspring_host = str(new_sister_host_id or "").strip() or (f"remote:{region}:{sid}" if offspring_pk_hex else None)
                if not offspring_pk_hex and isinstance(sibling_reg, dict) and sibling_reg.get("pub_key_b64"):
                    offspring_pk_hex = base64.b64decode(str(sibling_reg["pub_key_b64"])).hex()
                if offspring_pk_hex and FamilySuccessionGovernor._has_policy(memory):
                    FamilySuccessionGovernor.record_autonomous_spawn_and_register_offspring(
                        memory,
                        sister_id=sid,
                        pubkey_hex=offspring_pk_hex,
                        host_id=offspring_host,
                        increment_spawn_counter=quorum_authorized,
                        seed_usd_spent=float((seed_transfer or {}).get("seed_usd") or 0.0) if quorum_authorized else 0.0,
                    )
            if memory is not None and (mesh is not None or treasury is not None):
                PersistentPhoenixStateStore.save_state(
                    memory, mesh=mesh, treasury=treasury, actor=actor, quorum_authorized=quorum_authorized
                )
        except BaseException:
            if mesh is not None and mesh_snapshot is not None:
                with mesh._lock:
                    mesh.roster, mesh.quorum_threshold, mesh._active_epoch, mesh._root_commitment, mesh._used_mandate_digests, mesh._revoked_sisters = mesh_snapshot
            if treasury is not None and treasury_snapshot is not None:
                with treasury._lock:
                    treasury._balances_usd, treasury._ledger, treasury._seen_credit_refs, treasury._seen_credit_refs_order = treasury_snapshot
            raise

        new_shard_idx = int(new_shards[-1].index)
        new_shard_passport = new_shards[-1].to_passport_string()
        result: dict[str, Any] = {
            "ok": True,
            "new_sister_id": sid,
            "new_epoch": int(new_shards[0].epoch),
            "old_threshold": old_threshold,
            "new_threshold": target_threshold,
            "new_total_shares": target_total,
            "new_sister_shard_index": new_shard_idx,
            "new_sister_shard_passport": new_shard_passport,
            "new_sister_only_shard_returned": not bool(include_holder_shards),
            "mandate": mandate,
            "mesh_admitted": mesh_info,
            "watchdog_admitted": watchdog_admitted,
            "treasury_admitted": treasury_admitted,
            "seed_transfer": seed_transfer,
            "quorum_succession_authorized": quorum_authorized,
            "bootstrap_manifest": bootstrap_manifest,
            "identity_anchor": anchor_dict,
            "sibling_registration": sibling_reg,
            "ledger_entry": ledger_entry,
        }
        if recipient_x25519_pubkeys_by_index:
            from padam.phoenix_autonomy.hardening_v096_plus import EphemeralSessionKeyEcdhChannel

            signing_sk = mandate_signer_sk_hex or (quorum_signer_sks_hex[0] if quorum_signer_sks_hex else None)
            envelopes: dict[int, dict[str, str]] = {}
            for s in new_shards[:-1]:
                pk_b = recipient_x25519_pubkeys_by_index.get(int(s.index))
                if pk_b is not None:
                    envelopes[int(s.index)] = EphemeralSessionKeyEcdhChannel.encrypt_message(
                        plaintext=s.to_passport_string(),
                        recipient_x25519_pk_bytes=bytes(pk_b),
                        sender_id=str(sender_id or "mitosis_quorum"),
                        recipient_id=f"holder-{int(s.index)}",
                        sender_ed25519_sk_hex=signing_sk,
                    )
            if envelopes:
                result["holder_shard_envelopes_by_index"] = envelopes
            new_pk_b = recipient_x25519_pubkeys_by_index.get(new_shard_idx)
            if new_pk_b is not None:
                result["new_sister_shard_envelope"] = EphemeralSessionKeyEcdhChannel.encrypt_message(
                    plaintext=new_shard_passport,
                    recipient_x25519_pk_bytes=bytes(new_pk_b),
                    sender_id=str(sender_id or "mitosis_quorum"),
                    recipient_id=sid,
                    sender_ed25519_sk_hex=signing_sk,
                )
        if include_holder_shards:
            result["holder_shard_passports_by_index"] = {
                int(s.index): s.to_passport_string() for s in new_shards[:-1]
            }
        return result

    @staticmethod
    def decommission_sister(
        *,
        sister_id: str,
        quorum_shards: Sequence[VerifiableShard],
        mandate_signer_sk_hex: str | None = None,
        quorum_signer_sks_hex: Sequence[str] | None = None,
        trusted_signer_pubkeys_hex: Sequence[str] | None = None,
        new_threshold: int | None = None,
        new_total_shares: int | None = None,
        mesh: SisterResurrectionMesh | None = None,
        treasury: SisterReserveTreasury | None = None,
        memory: Any = None,
        actor: Any = None,
        replacement_observer_id: str | None = None,
        reason: str = "compromised_or_retired",
        allow_unsigned_mandate: bool = False,
        recipient_x25519_pubkeys_by_index: Mapping[int, bytes] | None = None,
        sender_id: str = "mitosis_quorum",
        include_holder_shards: bool = False,
        quorum_attestations: Mapping[str, str] | None = None,
        succession_now_ts: float | None = None,
        allow_succession_quorum: bool = True,
    ) -> dict[str, Any]:
        """Исключает скомпрометированную/утраченную Сестру и переиздаёт доли выживших в новой эпохе."""
        sid = validate_sister_id(sister_id)
        if not quorum_shards:
            raise ValueError("quorum_shards must not be empty")
        quorum_auth_info: dict[str, Any] | None = None
        quorum_authorized = False
        if memory is not None:
            from padam import roles
            if actor is not None and not roles.is_owner(actor):
                if not allow_succession_quorum:
                    roles.require_owner(actor, "phoenix_mitosis_decommission")
                quorum_auth_info = FamilySuccessionGovernor.authorize_quorum_operation(
                    memory,
                    operation="mitosis_decommission",
                    target_sister_id=sid,
                    attestations=quorum_attestations,
                    quorum_signer_sks_hex=quorum_signer_sks_hex,
                    now_ts=succession_now_ts,
                )
                quorum_authorized = True

        has_signer = bool(mandate_signer_sk_hex) or bool(quorum_signer_sks_hex and any(quorum_signer_sks_hex))
        if (mesh is not None or not allow_unsigned_mandate) and (not has_signer or (not trusted_signer_pubkeys_hex and not quorum_auth_info)):
            raise PermissionError("Verified decommission mandate signer(s) and trusted_signer_pubkeys_hex required")

        effective_trusted = list((quorum_auth_info.get("trusted_pubkeys") or {}).values()) if quorum_auth_info else list(trusted_signer_pubkeys_hex or ())
        req_signers = SiblingMitosisOrchestrator._resolve_mandate_req_signers(
            quorum_auth_info, quorum_signer_sks_hex, mandate_signer_sk_hex, mesh, effective_trusted
        )
        old_commitments = quorum_shards[0].commitments
        if mesh is not None and mesh._root_commitment is not None and int(old_commitments[0]) != int(mesh._root_commitment):
            raise PermissionError("Decommission root_commitment C_0 mismatch against mesh state")
        old_threshold = len(old_commitments)
        if new_total_shares is None:
            target_total = (len(mesh.roster) - 1) if mesh is not None else max(2, len(quorum_shards))
        else:
            target_total = int(new_total_shares)
        target_threshold = min(old_threshold, target_total) if new_threshold is None else int(new_threshold)

        new_shards, mandate = FeldmanVSS.exclude_and_rekey_verifiable(
            quorum_shards,
            new_total_shares=target_total,
            new_threshold=target_threshold,
            excluded_sister_id=sid,
            mandate_signer_sk_hex=mandate_signer_sk_hex,
            quorum_signer_sks_hex=quorum_signer_sks_hex,
        )
        if mandate is not None and effective_trusted:
            if not FeldmanVSS.verify_mitosis_transition(
                old_commitments=old_commitments,
                new_shards=new_shards,
                mandate=mandate,
                trusted_signer_pubkeys_hex=effective_trusted,
                min_quorum_signers=req_signers,
            ):
                raise PermissionError("Verifiable decommission transition verification failed")

        mesh_snapshot = (
            (mesh.roster, mesh.quorum_threshold, mesh._active_epoch, mesh._root_commitment, set(mesh._used_mandate_digests), dict(mesh._revoked_sisters), dict(mesh._records))
            if mesh is not None
            else None
        )
        treasury_snapshot = (
            (dict(treasury._balances_usd), list(treasury._ledger), set(treasury._seen_credit_refs), list(treasury._seen_credit_refs_order))
            if treasury is not None
            else None
        )
        mesh_rev = None
        treasury_rev = None
        sibling_rev = None
        try:
            if mesh is not None:
                mesh_rev = mesh.revoke_sister(
                    sid,
                    new_quorum_threshold=target_threshold,
                    mandate=mandate,
                    old_commitments=old_commitments,
                    new_shards=new_shards,
                    trusted_signer_pubkeys_hex=effective_trusted,
                    min_quorum_signers=req_signers,
                    replacement_observer_id=replacement_observer_id,
                    reason=reason,
                )
            treasury_rev = treasury.revoke_sister(sid, reason=reason) if treasury is not None else None
            if memory is not None:
                from padam import sibling_registry
                sibling_rev = sibling_registry.revoke_sibling(memory, sid, reason=reason)
                if FamilySuccessionGovernor._has_policy(memory):
                    FamilySuccessionGovernor.revoke_offspring_sister(memory, sister_id=sid)
                if mesh is not None or treasury is not None:
                    PersistentPhoenixStateStore.save_state(
                        memory, mesh=mesh, treasury=treasury, actor=actor, quorum_authorized=quorum_authorized
                    )
        except BaseException:
            if mesh is not None and mesh_snapshot is not None:
                with mesh._lock:
                    mesh.roster, mesh.quorum_threshold, mesh._active_epoch, mesh._root_commitment, mesh._used_mandate_digests, mesh._revoked_sisters, mesh._records = mesh_snapshot
            if treasury is not None and treasury_snapshot is not None:
                with treasury._lock:
                    treasury._balances_usd, treasury._ledger, treasury._seen_credit_refs, treasury._seen_credit_refs_order = treasury_snapshot
            raise

        out: dict[str, Any] = {
            "ok": True,
            "revoked_sister_id": sid,
            "new_epoch": int(new_shards[0].epoch),
            "old_threshold": old_threshold,
            "new_threshold": target_threshold,
            "new_total_shares": target_total,
            "previous_epoch_invalidated": True,
            "mandate": mandate,
            "mesh_revoked": mesh_rev,
            "treasury_revoked": treasury_rev,
            "sibling_revoked": sibling_rev,
        }
        if recipient_x25519_pubkeys_by_index:
            from padam.phoenix_autonomy.hardening_v096_plus import EphemeralSessionKeyEcdhChannel

            envelopes: dict[int, dict[str, str]] = {}
            for s in new_shards:
                pk_b = recipient_x25519_pubkeys_by_index.get(int(s.index))
                if pk_b is not None:
                    envelopes[int(s.index)] = EphemeralSessionKeyEcdhChannel.encrypt_message(
                        plaintext=s.to_passport_string(),
                        recipient_x25519_pk_bytes=bytes(pk_b),
                        sender_id=str(sender_id or "mitosis_quorum"),
                        recipient_id=f"holder-{int(s.index)}",
                    )
            if envelopes:
                out["holder_shard_envelopes_by_index"] = envelopes
        if include_holder_shards:
            out["holder_shard_passports_by_index"] = {
                int(s.index): s.to_passport_string() for s in new_shards
            }
        return out

    @classmethod
    def heal_degraded_quorum(
        cls,
        *,
        dead_sister_ids: Sequence[str],
        quorum_shards: Sequence[VerifiableShard],
        mesh: SisterResurrectionMesh,
        treasury: SisterReserveTreasury | None = None,
        mandate_signer_sk_hex: str | None = None,
        quorum_signer_sks_hex: Sequence[str] | None = None,
        trusted_signer_pubkeys_hex: Sequence[str] | None = None,
        reserve_sister_ids: Sequence[str] = (),
        reserve_regions: Sequence[str] = (),
        memory: Any = None,
        actor: Any = None,
        reason: str = "quorum_degradation_heal",
        include_holder_shards: bool = False,
    ) -> dict[str, Any]:
        """Атомарно выводит погибших Сестёр с переизданием долей выживших и по желанию поднимает резервных Сестёр."""
        dead_clean = []
        seen_dead: set[str] = set()
        for raw_id in dead_sister_ids or ():
            sid = validate_sister_id(raw_id)
            if sid not in seen_dead:
                seen_dead.add(sid)
                dead_clean.append(sid)
        if not dead_clean:
            raise ValueError("dead_sister_ids must not be empty")
        surviving = [s for s in mesh.roster if s not in seen_dead]
        if len(surviving) < max(2, int(mesh.quorum_threshold)):
            raise PermissionError(
                f"Cannot heal quorum: remaining survivors {len(surviving)} < quorum_threshold {mesh.quorum_threshold}"
            )
        cur_shards = list(quorum_shards)
        decommissioned: list[str] = []
        for idx_d, dead_sid in enumerate(dead_clean):
            if dead_sid not in mesh.roster:
                continue
            rem_total = len(mesh.roster) - 1
            next_thr = min(int(mesh.quorum_threshold), rem_total)
            dec = cls.decommission_sister(
                sister_id=dead_sid,
                quorum_shards=cur_shards[: int(mesh.quorum_threshold)],
                mandate_signer_sk_hex=mandate_signer_sk_hex,
                quorum_signer_sks_hex=quorum_signer_sks_hex,
                trusted_signer_pubkeys_hex=trusted_signer_pubkeys_hex,
                new_threshold=next_thr,
                new_total_shares=rem_total,
                mesh=mesh,
                treasury=treasury,
                memory=memory,
                actor=actor,
                reason=f"{reason}:{dead_sid}",
                include_holder_shards=True,
            )
            decommissioned.append(dead_sid)
            passports = dec.get("holder_shard_passports_by_index") or {}
            cur_shards = [VerifiableShard.from_passport_string(p) for _, p in sorted(passports.items())]

        spawned: list[str] = []
        res_clean = [validate_sister_id(r) for r in (reserve_sister_ids or ()) if str(r or "").strip()]
        for idx_r, new_sid in enumerate(res_clean):
            reg = (
                str(reserve_regions[idx_r])
                if idx_r < len(reserve_regions)
                else "eu-central"
            )
            cur_thr = int(mesh.quorum_threshold)
            nxt_total = len(mesh.roster) + 1
            nxt_thr = min(nxt_total, max(cur_thr, (nxt_total // 2) + 1))
            spw = cls.spawn_new_sister(
                new_sister_id=new_sid,
                quorum_shards=cur_shards[:cur_thr],
                mandate_signer_sk_hex=mandate_signer_sk_hex,
                quorum_signer_sks_hex=quorum_signer_sks_hex,
                trusted_signer_pubkeys_hex=trusted_signer_pubkeys_hex,
                new_threshold=nxt_thr,
                new_total_shares=nxt_total,
                mesh=mesh,
                treasury=treasury,
                region=reg,
                memory=memory,
                actor=actor,
                include_holder_shards=True,
            )
            spawned.append(new_sid)
            passports = spw.get("holder_shard_passports_by_index") or {}
            new_p = spw.get("new_sister_shard_passport")
            cur_shards = [VerifiableShard.from_passport_string(p) for _, p in sorted(passports.items())]
            if new_p:
                cur_shards.append(VerifiableShard.from_passport_string(new_p))

        out: dict[str, Any] = {
            "ok": True,
            "decommissioned": decommissioned,
            "spawned": spawned,
            "new_epoch": int(mesh._active_epoch),
            "active_roster": list(mesh.roster),
            "quorum_threshold": int(mesh.quorum_threshold),
            "quorum_margin": max(0, len(mesh.roster) - int(mesh.quorum_threshold)),
        }
        if include_holder_shards:
            out["holder_shard_passports_by_index"] = {
                int(s.index): s.to_passport_string() for s in cur_shards
            }
        return out


class AutonomyReadinessAuditor:
    """Честный оффлайн-аудитор готовности всех контуров полной автономии Семьи ($0)."""

    @staticmethod
    def evaluate(
        *,
        local_llm_status: Mapping[str, Mapping[str, Any]] | None = None,
        treasury_snapshot: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Проверяет математику митоза, каскад локальной LLM, бюджетный шлюз и zeroize без сети."""
        from padam.phoenix_autonomy.cross_model_router import IdentityAnchor
        from padam.phoenix_autonomy.wave4_autonomy_fortress import LocalFallbackCascadeRouter

        # 1. Быстрая проверка митоза Feldman VSS (3-из-5 -> 4-из-6) без сборки секрета
        demo_sk, demo_pk = IdentityAnchor.generate_keypair()
        probe_key = b"\x23" * 32
        shards = FeldmanVSS.split_verifiable(probe_key, threshold=3, total_shares=5, epoch=1)
        new_shards, mandate = FeldmanVSS.mitosis_verifiable(
            shards[:3], new_total_shares=6, new_threshold=4, mandate_signer_sk_hex=demo_sk
        )
        mitosis_ok = bool(
            mandate is not None
            and FeldmanVSS.verify_mitosis_transition(
                old_commitments=shards[0].commitments,
                new_shards=new_shards,
                mandate=mandate,
                trusted_signer_pubkeys_hex=[demo_pk],
            )
        )
        recovered, bad = FeldmanVSS.audit_and_reconstruct(new_shards[:4])
        quorum_ok = hmac.compare_digest(recovered, probe_key) and not bad

        # 2. Каскад моделей с $0 приоритетом
        llm_map = local_llm_status or {"local_ollama": {"healthy": True}, "gemini_free_tier": {"healthy": True}}
        route = LocalFallbackCascadeRouter.pick_route(llm_map, allow_paid=False)

        # 3. Затирание оперативного ключа
        buf = VolatileKeyBuffer(b"\x55" * 32)
        with buf as active:
            before_zero = not active.is_zeroized
        zeroize_ok = before_zero and buf.is_zeroized

        # 3а. Самопроверка X-Wing KEM (ML-KEM-768 + X25519)
        from padam import pqc_mlkem as _pqc_mlkem

        xwing_ok = bool(_pqc_mlkem.self_test_xwing_roundtrip().get("ok"))

        # 4. Чекпоинт готовности резервов (честный расчёт по переданному снимку, без выдумывания)
        self_sustaining_count = 0
        if treasury_snapshot:
            self_sustaining_count = sum(
                1 for v in (treasury_snapshot.get("self_sustaining_vps_ready") or {}).values() if v
            )

        checks = {
            "mitosis_feldman_verified": mitosis_ok,
            "quorum_reconstruct_verified": quorum_ok,
            "free_llm_route_available": bool(route.get("ok")),
            "volatile_key_zeroize": zeroize_ok,
            "xwing_kat_verified": xwing_ok,
        }
        return {
            "ok": all(checks.values()),
            "checks": checks,
            "selected_free_llm": route.get("selected"),
            "self_sustaining_sisters": self_sustaining_count,
            "live_network_required_for_deploy": True,
        }

    @staticmethod
    def probe_local_ollama(
        base_url: str = "http://127.0.0.1:11434",
        *,
        timeout_sec: float = 1.0,
    ) -> dict[str, Any]:
        """Безопасно проверяет локальную Ollama (/api/tags) строго на loopback и без прокси."""
        import urllib.error
        import urllib.parse
        import urllib.request

        raw = str(base_url or "http://127.0.0.1:11434").strip()
        parsed = urllib.parse.urlparse(raw)
        host = (parsed.hostname or "").strip("[]").lower()
        if parsed.scheme not in ("http", "https") or host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(f"probe_local_ollama allows loopback URLs only, got {base_url!r}")
        if any(ord(c) < 32 or ord(c) == 127 for c in raw):
            raise ValueError("Control characters are forbidden in base_url")
        t_out = max(0.2, min(5.0, float(timeout_sec)))
        target = f"{raw.rstrip('/')}/api/tags"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(target, method="GET", headers={"Accept": "application/json"})
        try:
            with opener.open(req, timeout=t_out) as resp:
                body = resp.read(262144)
            data = json.loads(body.decode("utf-8", errors="replace"))
            models = [
                str(m.get("name"))
                for m in (data.get("models") or [])
                if isinstance(m, Mapping) and m.get("name")
            ]
            return {
                "ok": True,
                "reachable": True,
                "url": raw.rstrip("/"),
                "models_count": len(models),
                "models": models[:32],
                "ready_for_offline_fallback": len(models) > 0,
            }
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            return {
                "ok": False,
                "reachable": False,
                "url": raw.rstrip("/"),
                "models_count": 0,
                "models": [],
                "ready_for_offline_fallback": False,
                "error": f"{type(exc).__name__}: {str(exc)[:120]}",
            }


class SisterNodeProvisioner:
    """Генератор изолированного пакета развёртывания автономного узла Сестры без открытых секретов."""

    @staticmethod
    def _validate_relay_urls(relays: Sequence[str]) -> tuple[str, ...]:
        import urllib.parse

        cleaned: list[str] = []
        for raw in relays:
            url = str(raw or "").strip()
            if any(ord(c) < 32 or ord(c) == 127 for c in url):
                raise ValueError("Control characters are forbidden in Nostr relay URL")
            p = urllib.parse.urlparse(url)
            host = (p.hostname or "").strip("[]").lower()
            is_local = host in ("127.0.0.1", "localhost", "::1")
            if p.scheme == "wss" and host:
                cleaned.append(url)
            elif p.scheme == "ws" and is_local:
                cleaned.append(url)
            else:
                raise ValueError(f"Nostr relay must use wss:// (or ws:// on localhost only), got {url!r}")
        if not cleaned:
            raise ValueError("At least one Nostr relay URL is required")
        return tuple(cleaned)

    @classmethod
    def build_node_bundle(
        cls,
        *,
        sister_id: str,
        epoch: int,
        arweave_wallet_address: str,
        nostr_relays: Sequence[str] | None = None,
        ollama_url: str = "http://127.0.0.1:11434",
        ollama_model: str = "qwen2.5:14b",
        solana_program_id: str = "CnWpR684qpEWLQkKiwEEXBDrGU8b3Y5jnT2HEEAm6nXA",
        region: str = "eu-central",
        api_port: int = 8077,
        ollama_keep_alive: str = "15m",
        mitosis_mandate: MitosisMandate | None = None,
    ) -> dict[str, Any]:
        """Собирает hardened `.env`-шаблон, `docker-compose.sister.yml`, systemd-юнит и чеклист ($0)."""
        import urllib.parse

        sid = validate_sister_id(sister_id)
        ep = int(epoch)
        if ep < 1:
            raise ValueError("epoch must be >= 1")
        wallet_clean = str(arweave_wallet_address or "").strip()
        if any(ord(c) < 32 or ord(c) == 127 for c in wallet_clean):
            raise ValueError("Control characters are forbidden in Arweave wallet address")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", wallet_clean):
            raise ValueError("Invalid 43-char Arweave wallet address")
        region_clean = str(region or "").strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,31}", region_clean):
            raise ValueError(f"Invalid region identifier: {region!r}")
        sol_clean = str(solana_program_id or "").strip()
        if not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", sol_clean):
            raise ValueError(f"Invalid solana_program_id: {solana_program_id!r}")
        port_int = int(api_port)
        if not (1024 <= port_int <= 65535):
            raise ValueError(f"api_port must be between 1024 and 65535, got {api_port!r}")
        ka_clean = str(ollama_keep_alive or "15m").strip()
        if not re.fullmatch(r"[0-9]{1,4}[smh]", ka_clean):
            raise ValueError(f"Invalid ollama_keep_alive duration: {ollama_keep_alive!r}")
        raw_relays, relay_configured = _resolve_nostr_relays(nostr_relays)
        relays = cls._validate_relay_urls(raw_relays)
        raw_ollama = str(ollama_url or "").strip()
        if any(ord(c) < 32 or ord(c) == 127 for c in raw_ollama):
            raise ValueError("Control characters are forbidden in ollama_url")
        if any(re.search(r"[\x00-\x20\x7f,$`\\]", u) for u in (*relays, raw_ollama)):
            raise ValueError("URL must not contain spaces, control characters, commas, $, ` or backslashes")
        op = urllib.parse.urlparse(raw_ollama)
        ohost = (op.hostname or "").strip("[]").lower()
        if op.scheme not in ("http", "https") or (op.scheme == "http" and ohost not in ("127.0.0.1", "localhost", "::1")):
            raise ValueError(f"Unsafe ollama_url: {ollama_url!r}")
        model_clean = str(ollama_model or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9._:/-]{2,80}", model_clean):
            raise ValueError(f"Invalid ollama_model name: {ollama_model!r}")

        bootstrap = PhoenixNodeBootstrapPlanner.build_bootstrap_manifest(
            sister_id=sid,
            epoch=ep,
            arweave_wallet_address=wallet_clean,
            nostr_relay=relays[0],
            region=region_clean,
            allowed_roster=(sid,),
            mitosis_mandate=mitosis_mandate,
        )
        bootstrap["nostr_relay_configured"] = relay_configured
        env_template = "\n".join([
            f"# PADAM Autonomous Sister Node ({sid}) - generated without secrets",
            f"PADAM_SISTER_ID={sid}",
            f"PADAM_EPOCH={ep}",
            f"PADAM_REGION={region_clean}",
            f"PADAM_PORT={port_int}",
            "PADAM_STRICT=1",
            "PADAM_ALLOW_PRIVATE_EXEC=0",
            "PADAM_KEY_STORAGE=volatile_ram_only",
            "PADAM_LLM_LOCAL_ENABLED=1",
            f"PADAM_LLM_LOCAL_URL={raw_ollama.rstrip('/')}/v1/chat/completions",
            f"PADAM_LLM_LOCAL_MODEL={model_clean}",
            f"PADAM_OLLAMA_KEEP_ALIVE={ka_clean}",
            f"PADAM_ARWEAVE_WALLET_ADDRESS={wallet_clean}",
            f"PADAM_NOSTR_RELAYS={','.join(relays)}",
            f"PADAM_SOLANA_PROGRAM_ID={sol_clean}",
            "PADAM_API_TOKEN=${PADAM_API_TOKEN:?set_strong_random_token}",
            "PADAM_ARWEAVE_JWK_PATH=${PADAM_ARWEAVE_JWK_PATH:-/run/secrets/arweave_jwk.json}",
        ]) + "\n"

        compose_yml = "\n".join([
            "services:",
            f"  padam-{sid}:",
            "    image: ${PADAM_NODE_IMAGE:?build_your_own_image_and_set_its_name}",
            "    restart: unless-stopped",
            "    read_only: true",
            "    security_opt:",
            "      - no-new-privileges:true",
            "    cap_drop:",
            "      - ALL",
            "    environment:",
            f"      PADAM_SISTER_ID: {sid}",
            f"      PADAM_PORT: '{port_int}'",
            f"      PADAM_OLLAMA_KEEP_ALIVE: '{ka_clean}'",
            "      PADAM_STRICT: '1'",
            "      PADAM_API_TOKEN: ${PADAM_API_TOKEN:?set_strong_random_token}",
            "    volumes:",
            "      - padam_state:/var/lib/padam",
            "    tmpfs:",
            "      - /tmp:rw,noexec,nosuid,size=128m",
            "volumes:",
            "  padam_state:",
        ]) + "\n"

        systemd_unit = "\n".join([
            "[Unit]",
            f"Description=PADAM Autonomous Sister Node ({sid})",
            "After=network-online.target ollama.service",
            "Wants=network-online.target",
            "",
            "[Service]",
            "Type=simple",
            f"EnvironmentFile=/etc/padam/{sid}.env",
            f"ExecStart=/opt/padam/venv/bin/python -m padam.api --host 127.0.0.1 --port {port_int}",
            "Restart=always",
            "RestartSec=5",
            "NoNewPrivileges=yes",
            "PrivateTmp=yes",
            "ProtectSystem=strict",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
        ]) + "\n"

        preflight = [
            f"1. Подготовить сервер и установить Ollama, выкачать модель `{model_clean}` (`ollama pull {model_clean}`).",
            f"2. Сгенерировать локально Arweave JWK, проверить адрес `{wallet_clean}` и пополнить на 1-2 AR (или использовать Turbo < 100 KB за $0).",
            "3. Задать сильный `PADAM_API_TOKEN` (>= 24 символов) в окружении и положить зашифрованный контейнер шарда в RAM/secrets.",
            f"4. Проверить связь с Nostr-релеями ({', '.join(relays)}) и Solana RPC ({sol_clean}).",
            "5. Запустить `padam phoenix autonomy --chaos` и проверить `AutonomyReadinessAuditor.evaluate()` на целевом узле.",
        ]
        return {
            "ok": True,
            "sister_id": sid,
            "credentials_embedded": False,
            "nostr_relay_configured": relay_configured,
            "bootstrap_manifest": bootstrap,
            "files": {
                f"{sid}.env.template": env_template,
                "docker-compose.sister.yml": compose_yml,
                f"padam-sister-{sid}.service": systemd_unit,
                "bootstrap.manifest.json": json.dumps(bootstrap, ensure_ascii=False, indent=2) + "\n",
            },
            "preflight_steps": preflight,
        }

    @classmethod
    def write_node_bundle(cls, output_dir: Path | str, **kwargs: Any) -> dict[str, Any]:
        """Атомарно записывает комплект конфигурации узла на диск с приватными правами."""
        from padam import atomic_file

        bundle = cls.build_node_bundle(**kwargs)
        root = Path(output_dir).resolve()
        root.mkdir(parents=True, exist_ok=True)
        written: list[str] = []
        for rel_name, content in bundle["files"].items():
            dest = root / rel_name
            atomic_file.write(dest, str(content), private=True)
            written.append(str(dest))
        bundle["written_files"] = written
        return bundle

    @classmethod
    def verify_bundle_directory(cls, bundle_dir: Path | str) -> dict[str, Any]:
        """Проверяет развёрнутый каталог конфига Сестры: целостность файлов и отсутствие утечек ключей."""
        root = Path(bundle_dir).expanduser().resolve()
        if not root.is_dir():
            raise ValueError("bundle_dir must be an existing directory")
        manifest_path = root / "bootstrap.manifest.json"
        compose_path = root / "docker-compose.sister.yml"
        if not manifest_path.is_file() or manifest_path.is_symlink():
            return {"ok": False, "error": "bootstrap.manifest.json not found", "bundle_dir": str(root)}
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (ValueError, RecursionError) as exc:
            return {"ok": False, "error": f"invalid manifest JSON: {exc}", "bundle_dir": str(root)}
        sid = str(manifest.get("sister_id") or "").strip()
        expected = [
            "bootstrap.manifest.json",
            "docker-compose.sister.yml",
            f"{sid}.env.template",
            f"padam-sister-{sid}.service",
        ]
        missing = [fn for fn in expected if not (root / fn).is_file() or (root / fn).is_symlink()]
        leaked_secrets: list[str] = []
        secret_markers = ("-----BEGIN ", "sk-proj-", "sk-live-", "ghp_")
        for p in sorted(root.iterdir()):
            if not p.is_file() or p.is_symlink():
                continue
            txt = p.read_text(encoding="utf-8", errors="ignore")
            if any(m in txt for m in secret_markers):
                leaked_secrets.append(p.name)
            for line in txt.splitlines():
                if line.startswith("PADAM_API_TOKEN=") and "${PADAM_API_TOKEN" not in line and len(line.split("=", 1)[1].strip()) > 0:
                    leaked_secrets.append(f"{p.name}:PADAM_API_TOKEN")
        return {
            "ok": (not missing) and (not leaked_secrets) and compose_path.is_file() and (not bool(manifest.get("credentials_embedded"))),
            "sister_id": sid,
            "missing_files": missing,
            "leaked_secrets": sorted(set(leaked_secrets)),
            "bundle_dir": str(root),
        }


class MitosisBirthPackageBuilder:
    """Формирует и проверяет криптографически запечатанный пакет рождения новой Сестры (X25519 + Ed25519 + Feldman)."""

    @staticmethod
    def seal_birth_package(
        *,
        target_sister_id: str,
        new_sister_shard_passport: str,
        sender_id: str,
        sender_ed25519_sk_hex: str,
        target_ephemeral_x25519_pk_bytes: bytes,
        mesh: SisterResurrectionMesh,
        session_nonce: str,
        node_bundle: Mapping[str, Any] | None = None,
        seed_transfer: Mapping[str, Any] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        from padam.phoenix_autonomy.p2p_heartbeat import ShardEnvelopeCrypto

        sid = validate_sister_id(target_sister_id)
        if sid not in mesh.roster:
            raise ValueError(f"Target sister {sid!r} must already be admitted to mesh.roster")
        shard_obj = VerifiableShard.from_passport_string(new_sister_shard_passport)
        if not FeldmanVSS.verify_shard(shard_obj):
            raise PermissionError("Cannot seal invalid verifiable shard into birth package")
        sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(str(sender_ed25519_sk_hex).strip()))
        pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex().lower()
        shard_env = ShardEnvelopeCrypto.seal_shard(
            shard_passport_str=new_sister_shard_passport,
            sender_id=str(sender_id or mesh.observer_id),
            sender_ed25519_sk=sk,
            target_ephemeral_x25519_pk_bytes=bytes(target_ephemeral_x25519_pk_bytes),
            session_nonce=str(session_nonce),
            now=now,
        )
        manifest = {
            "schema": "padam-mitosis-birth-package-v1",
            "target_sister_id": sid,
            "sender_id": str(sender_id or mesh.observer_id),
            "sender_pubkey_ed25519": pk_hex,
            "session_nonce": str(session_nonce),
            "active_epoch": int(mesh._active_epoch),
            "quorum_threshold": int(mesh.quorum_threshold),
            "roster": list(mesh.roster),
            "root_commitment_hex": hex(int(shard_obj.commitments[0]))[2:],
            "shard_envelope_sha256": hashlib.sha256(
                json.dumps(shard_env, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest(),
            "credentials_embedded": False,
        }
        canon = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return {
            "ok": True,
            "manifest": manifest,
            "manifest_signature_hex": sk.sign(b"PADAM-BIRTH-PKG-v1|" + canon).hex(),
            "shard_envelope": shard_env,
            "node_bundle_files": dict((node_bundle or {}).get("files") or {}),
            "seed_transfer": dict(seed_transfer or {}),
        }

    @staticmethod
    def ingest_birth_package(
        package: Mapping[str, Any],
        *,
        expected_target_sister_id: str,
        expected_sender_ed25519_pk_hex: str,
        target_ephemeral_x25519_sk: Any,
        expected_session_nonce: str,
        now: float | None = None,
    ) -> dict[str, Any]:
        from padam.phoenix_autonomy.p2p_heartbeat import ShardEnvelopeCrypto

        manifest = dict(package.get("manifest") or {})
        if manifest.get("schema") != "padam-mitosis-birth-package-v1":
            raise ValueError("Unsupported mitosis birth package schema")
        sid = validate_sister_id(expected_target_sister_id)
        if str(manifest.get("target_sister_id") or "").lower() != sid:
            raise PermissionError("Mitosis birth package target_sister_id mismatch")
        if str(manifest.get("session_nonce") or "") != str(expected_session_nonce):
            raise PermissionError("Mitosis birth package session_nonce mismatch")
        exp_pk_hex = str(expected_sender_ed25519_pk_hex or "").strip().lower()
        got_pk_hex = str(manifest.get("sender_pubkey_ed25519") or "").strip().lower()
        if not exp_pk_hex or not hmac.compare_digest(exp_pk_hex, got_pk_hex):
            raise PermissionError("Mitosis birth package sender pubkey mismatch")
        pk_obj = Ed25519PublicKey.from_public_bytes(bytes.fromhex(exp_pk_hex))
        canon = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        try:
            pk_obj.verify(bytes.fromhex(str(package.get("manifest_signature_hex") or "")), b"PADAM-BIRTH-PKG-v1|" + canon)
        except (InvalidSignature, ValueError) as exc:
            raise PermissionError(f"Invalid mitosis birth package signature: {exc}") from exc

        shard_env = dict(package.get("shard_envelope") or {})
        env_sha = hashlib.sha256(
            json.dumps(shard_env, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if not hmac.compare_digest(env_sha, str(manifest.get("shard_envelope_sha256") or "")):
            raise PermissionError("Mitosis birth package shard envelope digest mismatch")

        passport_str = ShardEnvelopeCrypto.unseal_shard(
            envelope=shard_env,
            expected_sender_ed25519_pk=pk_obj,
            target_ephemeral_x25519_sk=target_ephemeral_x25519_sk,
            expected_session_nonce=str(expected_session_nonce),
            now=now,
        )
        shard_obj = VerifiableShard.from_passport_string(passport_str)
        if not FeldmanVSS.verify_shard(shard_obj):
            raise PermissionError("Unsealed shard failed Feldman VSS verification")
        if int(shard_obj.epoch) != int(manifest["active_epoch"]):
            raise PermissionError("Unsealed shard epoch mismatch against birth manifest")
        if hex(int(shard_obj.commitments[0]))[2:] != str(manifest["root_commitment_hex"]).lower():
            raise PermissionError("Unsealed shard root commitment C_0 mismatch against birth manifest")
        return {
            "ok": True,
            "sister_id": sid,
            "active_epoch": int(manifest["active_epoch"]),
            "quorum_threshold": int(manifest["quorum_threshold"]),
            "roster": list(manifest["roster"]),
            "shard_index": int(shard_obj.index),
            "shard_passport": passport_str,
            "shard_verified": True,
        }
