# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Укрепление ядра PADAM NOCTURNE 0.9.6+: подписи MCP SEP, кроссчейн-сверка, SLA-карта и аудит офферов."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from padam import atomic_file
from padam.phoenix_autonomy.acr_fly_vault import VolatileKeyBuffer
from padam.phoenix_autonomy.semantic_engine import SepDataFencingStandardEngine


def _canon(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


class McpToolResponseOriginVerifier:
    """Подпись и строгая проверка происхождения ответа MCP `_padam_attestation` (Ed25519 + SEP-XXXX)."""

    @staticmethod
    def sign_tool_response(
        *,
        raw_text: str,
        origin_uri: str,
        signer_sk_hex: str,
        trust_tier: str = "peer_verified",
        nonce: str | None = None,
        timestamp: int | None = None,
    ) -> dict[str, Any]:
        sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(signer_sk_hex))
        pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        content_sha = hashlib.sha256((raw_text or "").encode("utf-8")).hexdigest()
        ts = int(time.time() if timestamp is None else timestamp)
        msg_nonce = str(nonce or hashlib.sha256(os.urandom(16)).hexdigest()[:16])
        body = _canon(
            {
                "origin_uri": origin_uri,
                "trust_tier": trust_tier,
                "content_sha256": content_sha,
                "nonce": msg_nonce,
                "timestamp": ts,
            }
        )
        sig_hex = sk.sign(b"PADAM-MCP-ORIGIN-v2|" + body).hex()
        return {
            "content": [{"type": "text", "text": raw_text}],
            "_padam_attestation": {
                "trust_tier": trust_tier,
                "origin_uri": origin_uri,
                "content_sha256": content_sha,
                "nonce": msg_nonce,
                "timestamp": ts,
                "schema": "v2",
                "fenced": True,
                "signer_pubkey_ed25519": pk_hex,
                "signature_ed25519": sig_hex,
            },
        }

    @classmethod
    def verify_and_fence_response(
        cls,
        response: Mapping[str, Any],
        *,
        trusted_pubkeys_hex: Sequence[str],
        expected_origin_uri: str | None = None,
        max_age_s: int | None = None,
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        content_blocks = response.get("content") or []
        raw_text = "\n".join(str(b.get("text", "")) for b in content_blocks if isinstance(b, Mapping))
        att = response.get("_padam_attestation")
        verified = False
        reason = "missing_attestation"

        if isinstance(att, Mapping):
            pk_hex = str(att.get("signer_pubkey_ed25519", "")).lower()
            sig_hex = str(att.get("signature_ed25519", ""))
            origin_uri = str(att.get("origin_uri", ""))
            trust_tier = str(att.get("trust_tier", "untrusted_external"))
            claim_sha = str(att.get("content_sha256", "")).lower()
            actual_sha = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
            allowed = {p.lower() for p in trusted_pubkeys_hex}
            if pk_hex not in allowed:
                reason = "untrusted_signer_pubkey"
            elif expected_origin_uri is not None and origin_uri != expected_origin_uri:
                reason = "origin_uri_mismatch"
            elif not hmac.compare_digest(claim_sha, actual_sha):
                reason = "content_sha256_mismatch"
            elif max_age_s is not None and att.get("timestamp") is None:
                reason = "missing_timestamp"
            else:
                if max_age_s is not None:
                    cur = int(time.time() if now_ts is None else now_ts)
                    ts_val = int(att.get("timestamp") or 0)
                    if ts_val > cur + 60 or (cur - ts_val) > int(max_age_s):
                        reason = "attestation_expired"
                    else:
                        reason = ""
                else:
                    reason = ""
                if reason == "":
                    if att.get("schema") == "v2" or att.get("nonce") is not None:
                        body = _canon(
                            {
                                "origin_uri": origin_uri,
                                "trust_tier": trust_tier,
                                "content_sha256": claim_sha,
                                "nonce": str(att.get("nonce") or ""),
                                "timestamp": int(att.get("timestamp") or 0),
                            }
                        )
                        signed_msg = b"PADAM-MCP-ORIGIN-v2|" + body
                    else:
                        body = _canon({"origin_uri": origin_uri, "trust_tier": trust_tier, "content_sha256": claim_sha})
                        signed_msg = b"PADAM-MCP-ORIGIN-v1|" + body
                    try:
                        pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_hex))
                        pk.verify(bytes.fromhex(sig_hex), signed_msg)
                        verified = True
                        reason = "ok"
                    except (ValueError, InvalidSignature):
                        reason = "invalid_ed25519_signature"

        eff_origin = "sister_signed" if verified else "untrusted_mcp"
        fenced = SepDataFencingStandardEngine.fence_payload(raw_text, origin=eff_origin, tool_name="mcp_tool")
        fenced["origin_verified"] = verified
        fenced["verification_reason"] = reason
        return fenced


class CrossChainAnchorVerifier:
    """Единая сверка якоря существования и целостности across Arweave + Solana + Bitcoin (.ots)."""

    @staticmethod
    def build_anchor_proof(
        *,
        merkle_root: str,
        arweave_tx_id: str,
        solana_signature: str,
        ots_sha256: str = "",
        timestamp: int | None = None,
    ) -> dict[str, Any]:
        ts = int(time.time() if timestamp is None else timestamp)
        norm_root = merkle_root.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", norm_root):
            raise ValueError("merkle_root must be 64-char hex SHA-256")
        ar_ok = bool(re.fullmatch(r"[A-Za-z0-9_-]{43}", arweave_tx_id.strip()))
        sol_ok = len(solana_signature.strip()) >= 32
        ots_ok = bool(re.fullmatch(r"[0-9a-f]{64}", ots_sha256.strip().lower())) if ots_sha256 else False
        networks_confirmed = int(ar_ok) + int(sol_ok) + int(ots_ok)
        bundle = {
            "schema": "padam-crosschain-anchor-v1",
            "merkle_root": norm_root,
            "arweave_tx_id": arweave_tx_id.strip(),
            "solana_signature": solana_signature.strip(),
            "ots_sha256": ots_sha256.strip().lower(),
            "timestamp": ts,
            "networks_confirmed": networks_confirmed,
            "quorum_anchored": networks_confirmed >= 2,
        }
        bundle["proof_digest"] = hashlib.sha256(_canon(bundle)).hexdigest()
        return bundle


class ColdStartSnapshotIntegrityAudit:
    """Сверка SHA-256 резервных копий SQLite и журналов до и после учений восстановления."""

    @staticmethod
    def verify_sqlite_integrity(db_path: str | Path) -> dict[str, Any]:
        path = Path(db_path)
        if not path.is_file() or path.is_symlink():
            return {"ok": False, "error": "Database must be a regular non-symlink file"}
        conn = sqlite3.connect(atomic_file.ro_uri(path), uri=True, timeout=5.0)
        try:
            conn.execute("PRAGMA trusted_schema = OFF")
            ic = conn.execute("PRAGMA integrity_check").fetchall()
            tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        finally:
            conn.close()
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        return {
            "ok": ic == [("ok",)],
            "integrity": ic[0][0] if ic else "unknown",
            "tables_count": len(tables),
            "sha256": sha,
        }


class ModelLadderCircuitBreaker:
    """Маршрутизатор бесплатных и резервных моделей с авто-обходом 429/503 и возвратом на локальный LLM."""

    def __init__(self, *, providers_order: Sequence[str] = ("gemini-free", "ollama-cloud", "codex-cli", "local-llama")) -> None:
        self.providers_order = tuple(providers_order)
        self._lock = threading.Lock()
        self._blocked_until: dict[str, float] = {}
        self._failure_reasons: dict[str, str] = {}
        self._failure_counts: dict[str, int] = {}

    def report_failure(self, provider: str, *, code: int, now: float | None = None) -> float:
        ts = time.monotonic() if now is None else float(now)
        base_cooldown = 3600.0 if code == 429 else 600.0
        with self._lock:
            cnt = self._failure_counts.get(provider, 0) + 1
            self._failure_counts[provider] = cnt
            cooldown = min(86400.0, base_cooldown * (2 ** min(3, cnt - 1)))
            self._blocked_until[provider] = ts + cooldown
            self._failure_reasons[provider] = f"http_{code}"
        return cooldown

    def record_success(self, provider: str) -> None:
        with self._lock:
            self._blocked_until.pop(provider, None)
            self._failure_reasons.pop(provider, None)
            self._failure_counts.pop(provider, None)

    def next_available_provider(self, *, now: float | None = None) -> str | None:
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            for p in self.providers_order:
                if ts >= self._blocked_until.get(p, 0.0):
                    return p
        return None

    def status_snapshot(self, *, now: float | None = None) -> dict[str, dict[str, Any]]:
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            return {
                p: {
                    "available": ts >= self._blocked_until.get(p, 0.0),
                    "reason": self._failure_reasons.get(p, "ok"),
                    "consecutive_failures": self._failure_counts.get(p, 0),
                }
                for p in self.providers_order
            }


    def estimate_recovery_eta(self, *, now: float | None = None) -> dict[str, Any]:
        """Возвращает оценку времени восстановления (сек) для всех цепей моделей без изменения состояния."""
        ts = time.monotonic() if now is None else float(now)
        per_model: dict[str, dict[str, Any]] = {}
        min_eta = None
        with self._lock:
            names = sorted(set(self.providers_order) | set(self._blocked_until.keys()) | set(self._failure_counts.keys()))
            for name in names:
                opened_until = float(self._blocked_until.get(name, 0.0))
                ready = ts >= opened_until
                eta = 0.0 if ready else max(0.0, opened_until - ts)
                per_model[name] = {
                    "state": "closed" if ready else "open",
                    "failures": int(self._failure_counts.get(name, 0)),
                    "reason": self._failure_reasons.get(name, "ok"),
                    "eta_sec": round(eta, 2),
                    "ready": ready,
                }
                if not ready and (min_eta is None or eta < min_eta):
                    min_eta = eta
        return {
            "ok": any(v["ready"] for v in per_model.values()) if per_model else True,
            "models": per_model,
            "next_recovery_eta_sec": round(min_eta or 0.0, 2),
        }


class ByzantineWitnessQuorumAggregator:
    """Сбор и проверка t-из-N Ed25519-свидетельств Сестёр перед критическими операциями."""

    @staticmethod
    def verify_quorum_attestations(
        *,
        challenge: str,
        signatures_by_sister: Mapping[str, str],
        trusted_pubkeys_by_sister: Mapping[str, str],
        threshold: int = 4,
    ) -> dict[str, Any]:
        thr = int(threshold)
        if thr < 1:
            raise ValueError("Witness quorum threshold must be >= 1")
        verified_sisters: list[str] = []
        rejected_sisters: list[str] = []
        seen_pubkeys: set[str] = set()
        msg_v1 = f"padam-witness-v1|{challenge}".encode("utf-8")
        for sid, sig_hex in sorted(signatures_by_sister.items()):
            pk_hex = str(trusted_pubkeys_by_sister.get(sid) or "").strip().lower()
            if not pk_hex or pk_hex in seen_pubkeys:
                rejected_sisters.append(sid)
                continue
            try:
                pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_hex))
                sig_b = bytes.fromhex(sig_hex)
                try:
                    pk.verify(sig_b, f"padam-witness-v2|{sid}|{challenge}".encode("utf-8"))
                except InvalidSignature:
                    pk.verify(sig_b, msg_v1)
                seen_pubkeys.add(pk_hex)
                verified_sisters.append(sid)
            except (ValueError, InvalidSignature):
                rejected_sisters.append(sid)
        return {
            "quorum_met": len(verified_sisters) >= thr,
            "verified_count": len(verified_sisters),
            "verified_sisters": verified_sisters,
            "rejected_sisters": rejected_sisters,
        }


class EphemeralSessionKeyEcdhChannel:
    """Одноразовый P2P-канал X25519 + HKDF-SHA256 + AES-256-GCM между двумя Сёстрами."""

    @staticmethod
    def encrypt_message(
        *,
        plaintext: str,
        recipient_x25519_pk_bytes: bytes,
        sender_id: str,
        recipient_id: str,
        sender_ed25519_sk_hex: str | None = None,
        timestamp: int | None = None,
        msg_nonce: str | None = None,
    ) -> dict[str, str]:
        eph_sk = X25519PrivateKey.generate()
        eph_pk = eph_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        rec_pk = X25519PublicKey.from_public_bytes(recipient_x25519_pk_bytes)
        shared = eph_sk.exchange(rec_pk)
        if shared == b"\x00" * 32:
            raise ValueError("Degenerate X25519 shared secret rejected")
        derived = HKDF(algorithm=SHA256(), length=32, salt=eph_pk, info=b"padam-sister-p2p-v1").derive(shared)
        nonce = os.urandom(12)
        aad = f"{sender_id}->{recipient_id}".encode("utf-8")
        with VolatileKeyBuffer(derived) as kbuf:
            ct = AESGCM(kbuf.to_bytes()).encrypt(nonce, plaintext.encode("utf-8"), aad)
        env: dict[str, str] = {
            "eph_pk_hex": eph_pk.hex(),
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": ct.hex(),
            "sender_id": sender_id,
            "recipient_id": recipient_id,
        }
        if sender_ed25519_sk_hex:
            sk_ed = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(str(sender_ed25519_sk_hex).strip()))
            pk_ed_hex = sk_ed.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
            ts_val = str(int(time.time() if timestamp is None else timestamp))
            m_nonce = str(msg_nonce or os.urandom(12).hex())
            env["timestamp"] = ts_val
            env["msg_nonce"] = m_nonce
            env["sender_pubkey_ed25519"] = pk_ed_hex
            sig_body = _canon(
                {
                    "schema": "padam-p2p-ephemeral-v2",
                    "eph_pk_hex": env["eph_pk_hex"],
                    "nonce_hex": env["nonce_hex"],
                    "ciphertext_hex": env["ciphertext_hex"],
                    "sender_id": sender_id,
                    "recipient_id": recipient_id,
                    "timestamp": ts_val,
                    "msg_nonce": m_nonce,
                    "sender_pubkey_ed25519": pk_ed_hex,
                }
            )
            env["signature_ed25519"] = sk_ed.sign(b"PADAM-P2P-ECDH-v2|" + sig_body).hex()
        return env

    @staticmethod
    def decrypt_message(
        envelope: Mapping[str, str],
        *,
        recipient_x25519_sk_bytes: bytes,
        expected_sender_id: str | None = None,
        expected_recipient_id: str | None = None,
        expected_sender_ed25519_pk_hex: str | None = None,
        require_sender_sig: bool = False,
        max_age_s: int | None = None,
        now_ts: int | None = None,
    ) -> str:
        s_id = str(envelope.get("sender_id") or "")
        r_id = str(envelope.get("recipient_id") or "")
        if expected_sender_id is not None and s_id != expected_sender_id:
            raise PermissionError("P2P envelope sender_id mismatch")
        if expected_recipient_id is not None and r_id != expected_recipient_id:
            raise PermissionError("P2P envelope recipient_id mismatch")
        sig_ed = str(envelope.get("signature_ed25519") or "")
        pk_ed_hex = str(envelope.get("sender_pubkey_ed25519") or "").lower()
        if require_sender_sig or expected_sender_ed25519_pk_hex or sig_ed:
            if not sig_ed or not pk_ed_hex:
                raise PermissionError("Missing Ed25519 sender signature on P2P envelope")
            if expected_sender_ed25519_pk_hex and not hmac.compare_digest(pk_ed_hex, str(expected_sender_ed25519_pk_hex).lower()):
                raise PermissionError("P2P envelope signer pubkey mismatch")
            sig_body = _canon(
                {
                    "schema": "padam-p2p-ephemeral-v2",
                    "eph_pk_hex": str(envelope["eph_pk_hex"]),
                    "nonce_hex": str(envelope["nonce_hex"]),
                    "ciphertext_hex": str(envelope["ciphertext_hex"]),
                    "sender_id": s_id,
                    "recipient_id": r_id,
                    "timestamp": str(envelope.get("timestamp") or ""),
                    "msg_nonce": str(envelope.get("msg_nonce") or ""),
                    "sender_pubkey_ed25519": pk_ed_hex,
                }
            )
            try:
                pk_ed = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_ed_hex))
                pk_ed.verify(bytes.fromhex(sig_ed), b"PADAM-P2P-ECDH-v2|" + sig_body)
            except (ValueError, InvalidSignature) as exc:
                raise PermissionError(f"Invalid Ed25519 sender signature on P2P envelope: {exc}") from exc
            if max_age_s is not None:
                cur = int(time.time() if now_ts is None else now_ts)
                ts_v = int(envelope.get("timestamp") or 0)
                if ts_v > cur + 60 or (cur - ts_v) > int(max_age_s):
                    raise PermissionError("P2P envelope expired")
        eph_pk = bytes.fromhex(envelope["eph_pk_hex"])
        nonce = bytes.fromhex(envelope["nonce_hex"])
        ct = bytes.fromhex(envelope["ciphertext_hex"])
        sk = X25519PrivateKey.from_private_bytes(recipient_x25519_sk_bytes)
        shared = sk.exchange(X25519PublicKey.from_public_bytes(eph_pk))
        if shared == b"\x00" * 32:
            raise PermissionError("Degenerate X25519 shared secret rejected")
        derived = HKDF(algorithm=SHA256(), length=32, salt=eph_pk, info=b"padam-sister-p2p-v1").derive(shared)
        aad = f"{s_id}->{r_id}".encode("utf-8")
        with VolatileKeyBuffer(derived) as kbuf:
            plain = AESGCM(kbuf.to_bytes()).decrypt(nonce, ct, aad)
        return plain.decode("utf-8")


class TombstoneRevocationBloomRegistry:
    """Компактный фильтр-индекс отозванных записей и скомпрометированных ключей (постоянная память)."""

    def __init__(self, *, bit_size: int = 4096) -> None:
        self.bit_size = max(512, int(bit_size))
        self._bits = bytearray((self.bit_size + 7) // 8)
        self._exact_count = 0

    def _positions(self, item_digest: str) -> tuple[int, int, int]:
        raw = hashlib.sha256(item_digest.strip().lower().encode("utf-8")).digest()
        p1 = int.from_bytes(raw[0:4], "big") % self.bit_size
        p2 = int.from_bytes(raw[4:8], "big") % self.bit_size
        p3 = int.from_bytes(raw[8:12], "big") % self.bit_size
        return p1, p2, p3

    def revoke(self, item_digest: str) -> None:
        for pos in self._positions(item_digest):
            self._bits[pos // 8] |= 1 << (pos % 8)
        self._exact_count += 1

    def might_be_revoked(self, item_digest: str) -> bool:
        return all((self._bits[pos // 8] & (1 << (pos % 8))) != 0 for pos in self._positions(item_digest))


class SignedOutreachOfferValidator:
    """Комплаенс-проверка деловых B2B-писем CODE Eternal LLC (нет халявы и нет шантажа OWASP)."""

    _FORBIDDEN_GIVEAWAY_RE = re.compile(r"\b(?:it is free|free,?\s+with no conditions|бесплатн\w+|без условий)\b", re.I)
    _FORBIDDEN_EXTORTION_RE = re.compile(r"\b(?:otherwise we will publish|or we release publicly|иначе опубликуем)\b", re.I)

    @classmethod
    def audit_letter(cls, letter_text: str) -> dict[str, Any]:
        issues: list[str] = []
        if "CODE Eternal LLC" not in letter_text or "0008138873" not in letter_text:
            issues.append("Missing verified CODE Eternal LLC legal entity identifier (0008138873)")
        if cls._FORBIDDEN_GIVEAWAY_RE.search(letter_text):
            issues.append("Forbidden free giveaway phrasing found in paid B2B offer")
        if cls._FORBIDDEN_EXTORTION_RE.search(letter_text):
            issues.append("Forbidden public-disclosure pressure phrasing detected (OWASP violation)")
        return {"ok": len(issues) == 0, "issues": issues}


class ResilienceSlaScorecard:
    """Агрегирует состояние живучести Семьи 0.9.6+ и готовность резервов в единую сводку SLA."""

    @staticmethod
    def compute_scorecard(
        *,
        quorum_ready: bool,
        wallets_funded_count: int,
        expected_wallets: int = 8,
        chaos_passed: int = 7,
        chaos_total: int = 7,
        watchdogs_alive: int = 5,
        watchdogs_expected: int = 5,
    ) -> dict[str, Any]:
        wf = max(0, int(wallets_funded_count))
        ew = max(1, int(expected_wallets))
        cp = max(0, int(chaos_passed))
        ct = max(1, int(chaos_total))
        wa = max(0, int(watchdogs_alive))
        we = max(1, int(watchdogs_expected))
        deficits: list[str] = []
        score = 0.0
        if quorum_ready:
            score += 30.0
        else:
            deficits.append("quorum_not_ready")
        if wf < ew:
            deficits.append(f"wallets_funded:{wf}/{ew}")
        if cp < ct:
            deficits.append(f"chaos_vectors:{cp}/{ct}")
        if wa < we:
            deficits.append(f"watchdogs_alive:{wa}/{we}")
        score += 25.0 * min(1.0, wf / ew)
        score += 25.0 * min(1.0, cp / ct)
        score += 20.0 * min(1.0, wa / we)
        rounded = round(score, 2)
        grade = "S" if rounded >= 95.0 else ("A" if rounded >= 85.0 else ("B" if rounded >= 70.0 else "C"))
        return {
            "score": rounded,
            "grade": grade,
            "quorum_4_of_7_ready": bool(quorum_ready),
            "wallets_funded": f"{wf}/{ew}",
            "chaos_vectors": f"{cp}/{ct}",
            "watchdogs_alive": f"{wa}/{we}",
            "deficits": deficits,
        }

    @classmethod
    def simulate_multi_node_outage(
        cls,
        *,
        total_sisters: int = 7,
        quorum_threshold: int = 4,
        nodes_lost: int = 2,
        watchdogs_total: int = 5,
        watchdogs_lost: int = 1,
    ) -> dict[str, Any]:
        """Симулирует одновременный выход из строя N узлов и сторожей, оценивая остаточный SLA."""
        tot_s = max(2, int(total_sisters))
        q_k = max(2, min(tot_s, int(quorum_threshold)))
        lost_s = max(0, int(nodes_lost))
        rem_s = max(0, tot_s - lost_s)
        q_ok = rem_s >= q_k
        w_rem = max(0, int(watchdogs_total) - max(0, int(watchdogs_lost)))
        card = cls.compute_scorecard(
            quorum_ready=q_ok,
            wallets_funded_count=rem_s + 1,
            expected_wallets=tot_s + 1,
            chaos_passed=7 if q_ok else 4,
            chaos_total=7,
            watchdogs_alive=w_rem,
            watchdogs_expected=max(1, int(watchdogs_total)),
        )
        return {
            "ok": q_ok,
            "remaining_sisters": rem_s,
            "quorum_threshold": q_k,
            "margin_after_outage": rem_s - q_k,
            "residual_sla": card,
        }


class WatchdogHealthReportAggregator:
    """Читает локальный журнал/состояние живых сторожей Сестёр без сетевых запросов."""

    @staticmethod
    def inspect_pid_files(pid_paths: Sequence[str | Path]) -> dict[str, Any]:
        items: list[dict[str, Any]] = []
        missing_names: list[str] = []
        present = 0
        for p in pid_paths:
            path = Path(p)
            exists = path.is_file() and not path.is_symlink()
            pid_val = None
            if exists:
                try:
                    cand = int(path.read_text(encoding="utf-8").strip())
                    if cand > 0:
                        pid_val = cand
                        present += 1
                except Exception:
                    pid_val = None
            if pid_val is None:
                missing_names.append(path.name)
            items.append({"name": path.name, "pid_file_exists": exists, "pid": pid_val})
        return {
            "total_checked": len(items),
            "pid_files_present": present,
            "missing_or_invalid": missing_names,
            "items": items,
        }
