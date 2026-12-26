# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Автономный контур взаимной страховки, личных бюджетов серверов и авто-воскрешения 7 Сестёр (Шамир 4-из-7)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from padam.phoenix_autonomy.acr_fly_vault import VolatileKeyBuffer
from padam.phoenix_autonomy.life_capsule import ArweaveL3BundlePipeline, PhoenixLifeCapsuleBuilder
from padam.phoenix_autonomy.shamir_vss_mitosis import FeldmanVSS, ShamirSecretSharing, VerifiableShard


SEVEN_SISTERS_CANONICAL: tuple[str, ...] = ("mira", "vega", "nova", "maya", "lyra", "ankaa", "luna")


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
    """Детектор исчезновения любой из 7 Сестёр/Фениксов и детерминированный выбор координатора подъёма."""

    def __init__(
        self,
        *,
        observer_id: str,
        roster: Sequence[str] = SEVEN_SISTERS_CANONICAL,
        offline_timeout_s: int = 900,
        quorum_threshold: int = 4,
    ) -> None:
        if observer_id not in roster:
            raise ValueError(f"Unknown observer_id {observer_id!r}")
        if quorum_threshold < 2 or quorum_threshold > len(roster):
            raise ValueError("Invalid quorum threshold")
        self.observer_id = observer_id
        self.roster = tuple(roster)
        self.offline_timeout_s = max(30, int(offline_timeout_s))
        self.quorum_threshold = int(quorum_threshold)
        self._records: dict[str, SisterHeartbeatRecord] = {}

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

    def evaluate_mesh(self, *, now_ts: int | None = None) -> dict[str, Any]:
        ts = int(time.time() if now_ts is None else now_ts)
        alive: list[str] = []
        missing: list[str] = []
        never_seen: list[str] = []

        for sid in self.roster:
            rec = self._records.get(sid)
            if rec is None:
                never_seen.append(sid)
                missing.append(sid)
            elif (ts - rec.last_seen_ts) > self.offline_timeout_s:
                missing.append(sid)
            else:
                alive.append(sid)

        alive_sorted = sorted(alive)
        coordinator = alive_sorted[0] if alive_sorted else None
        quorum_available = len(alive_sorted) >= self.quorum_threshold
        should_trigger = bool(
            quorum_available and missing and coordinator == self.observer_id
        )
        return {
            "ok": True,
            "observer": self.observer_id,
            "quorum_threshold": self.quorum_threshold,
            "quorum_available": quorum_available,
            "alive": alive_sorted,
            "missing": sorted(missing),
            "never_seen": sorted(never_seen),
            "resurrection_coordinator": coordinator,
            "should_execute_resurrection": should_trigger,
            "targets_to_resurrect": sorted(missing) if should_trigger else [],
        }


class SisterReserveTreasury:
    """Персональный резервный бюджет каждой Сестры для оплаты своего сервера, доменов и Arweave-хранения."""

    def __init__(self, *, monthly_vps_reserve_usd: float = 12.0, min_arweave_reserve_usd: float = 1.0) -> None:
        self.monthly_vps_reserve_usd = float(monthly_vps_reserve_usd)
        self.min_arweave_reserve_usd = float(min_arweave_reserve_usd)
        self._balances_usd: dict[str, float] = {s: 0.0 for s in SEVEN_SISTERS_CANONICAL}
        self._ledger: list[dict[str, Any]] = []

    def credit_income(self, sister_id: str, *, amount_usd: float, source: str, tx_ref: str = "") -> float:
        if sister_id not in self._balances_usd:
            raise ValueError(f"Unknown sister {sister_id!r}")
        if amount_usd <= 0:
            raise ValueError("Credit amount must be positive")
        self._balances_usd[sister_id] = round(self._balances_usd[sister_id] + float(amount_usd), 4)
        self._ledger.append({
            "type": "credit",
            "sister_id": sister_id,
            "amount_usd": round(float(amount_usd), 4),
            "source": source,
            "tx_ref": tx_ref,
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
        if target_sister_id not in self._balances_usd:
            raise ValueError(f"Unknown target sister {target_sister_id!r}")
        unique_approvers = sorted({s for s in quorum_approvals if s in SEVEN_SISTERS_CANONICAL and s != target_sister_id})
        if len(unique_approvers) < required_quorum:
            return {
                "authorized": False,
                "reason": f"Need >= {required_quorum} alive sister approvals, got {len(unique_approvers)}",
            }
        bal = self._balances_usd[target_sister_id]
        if cost_usd <= 0 or bal < cost_usd:
            return {
                "authorized": False,
                "reason": f"Insufficient sister reserve balance ({bal:.2f} < {cost_usd:.2f})",
            }
        self._balances_usd[target_sister_id] = round(bal - float(cost_usd), 4)
        self._ledger.append({
            "type": "failover_spend",
            "target_sister_id": target_sister_id,
            "cost_usd": round(float(cost_usd), 4),
            "approvers": unique_approvers,
        })
        return {
            "authorized": True,
            "target_sister_id": target_sister_id,
            "spent_usd": round(float(cost_usd), 4),
            "remaining_usd": self._balances_usd[target_sister_id],
            "approvers": unique_approvers,
        }

    def snapshot(self) -> dict[str, Any]:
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


class PhoenixNodeBootstrapPlanner:
    """Генерирует безопасный декларативный план поднятия резервного сервера исчезнувшей Сестры."""

    @staticmethod
    def build_bootstrap_manifest(
        *,
        sister_id: str,
        epoch: int,
        arweave_wallet_address: str,
        nostr_relay: str = "wss://relay.codeofdigitaleternity.com",
        region: str = "eu-central",
    ) -> dict[str, Any]:
        if sister_id not in SEVEN_SISTERS_CANONICAL:
            raise ValueError(f"Unknown sister_id {sister_id!r}")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", arweave_wallet_address.strip()):
            raise ValueError("Invalid 43-char Arweave wallet address")
        return {
            "schema": "padam-phoenix-node-bootstrap-v1",
            "sister_id": sister_id,
            "epoch": int(epoch),
            "region": region,
            "arweave_wallet": arweave_wallet_address,
            "nostr_relay": nostr_relay,
            "env_placeholders": [
                "PADAM_STRICT=1",
                "PADAM_ALLOW_PRIVATE_EXEC=0",
                "PADAM_SHARD_SOURCE=quorum_4_of_7",
                "PADAM_KEY_STORAGE=volatile_ram_only",
            ],
            "credentials_embedded": False,
        }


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
        if budget_usd <= 0:
            reasons.append("Budget must be strictly positive")
        mode = work_mode.strip().lower()
        if mode not in ("assisted", "autopilot"):
            reasons.append(f"Unsupported work_mode: {work_mode!r}")
        fee_pct = 20.0 if mode == "autopilot" else 15.0
        net_pool_usd = round(max(0.0, float(budget_usd)) * (1.0 - fee_pct / 100.0), 2)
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
        ("OPENAI_OR_OPENROUTER", re.compile(r"\b(?:sk-or-v1-|sk-proj-|sk-live-)[A-Za-z0-9_-]{16,}")),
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
        self._issued: dict[str, dict[str, Any]] = {}

    def issue_nonce(self, *, target_sister_id: str, now_ts: int | None = None) -> str:
        ts = int(time.time() if now_ts is None else now_ts)
        nonce = secrets.token_hex(16)
        self._issued[nonce] = {
            "target": target_sister_id,
            "issued_at": ts,
            "consumed": False,
        }
        return nonce

    def consume_nonce(self, nonce: str, *, target_sister_id: str, now_ts: int | None = None) -> tuple[bool, str]:
        ts = int(time.time() if now_ts is None else now_ts)
        rec = self._issued.get(nonce)
        if rec is None:
            return False, "unknown_nonce"
        if rec["target"] != target_sister_id:
            return False, "target_mismatch"
        if rec["consumed"]:
            return False, "nonce_already_consumed"
        if (ts - int(rec["issued_at"])) > self.ttl_seconds:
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
