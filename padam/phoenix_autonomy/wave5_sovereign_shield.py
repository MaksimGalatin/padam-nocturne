# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Волна 5 — 20 ТОП-улучшений суверенной защиты, консенсуса и надёжности PADAM NOCTURNE."""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


# 1. Взаимная Ed25519 challenge-response аутентификация между Сёстрами
class MutualChallengeResponseAuth:
    """Проводит взаимную проверку подлинности двух Сестёр с одноразовым challenge."""

    def __init__(self, *, ttl_s: int = 30) -> None:
        self.ttl_s = max(5, int(ttl_s))
        self._lock = threading.Lock()
        self._challenges: dict[str, dict[str, Any]] = {}

    def issue_challenge(self, requester_id: str, peer_id: str, *, now_ts: int | None = None) -> dict[str, Any]:
        ts = int(time.time() if now_ts is None else now_ts)
        nonce = secrets.token_hex(16)
        cid = secrets.token_hex(8)
        with self._lock:
            if len(self._challenges) > 512:
                expired = [k for k, v in self._challenges.items() if ts > int(v["exp"]) or v["used"]]
                for k in expired:
                    self._challenges.pop(k, None)
            self._challenges[cid] = {
                "requester_id": requester_id,
                "peer_id": peer_id,
                "nonce": nonce,
                "exp": ts + self.ttl_s,
                "used": False,
            }
        return {"challenge_id": cid, "requester_id": requester_id, "peer_id": peer_id, "nonce": nonce}

    @staticmethod
    def sign_challenge(sk: Ed25519PrivateKey, challenge: Mapping[str, Any]) -> dict[str, str]:
        msg = f"padam-mch-v1|{challenge['challenge_id']}|{challenge['requester_id']}|{challenge['peer_id']}|{challenge['nonce']}".encode("utf-8")
        return {
            "challenge_id": str(challenge["challenge_id"]),
            "pubkey_hex": sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
            "signature_hex": sk.sign(msg).hex(),
        }

    def verify_response(self, response: Mapping[str, Any], *, expected_peer_pub_hex: str, now_ts: int | None = None) -> tuple[bool, str]:
        ts = int(time.time() if now_ts is None else now_ts)
        cid = str(response.get("challenge_id") or "")
        with self._lock:
            rec = self._challenges.get(cid)
            if not rec or rec["used"]:
                return False, "unknown_or_replayed_challenge"
            if ts > int(rec["exp"]):
                return False, "challenge_expired"
            pub_hex = str(response.get("pubkey_hex") or "")
            if not hmac.compare_digest(pub_hex, expected_peer_pub_hex):
                return False, "peer_pubkey_mismatch"
            msg = f"padam-mch-v1|{cid}|{rec['requester_id']}|{rec['peer_id']}|{rec['nonce']}".encode("utf-8")
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(bytes.fromhex(str(response.get("signature_hex") or "")), msg)
            except (ValueError, InvalidSignature):
                return False, "invalid_signature"
            rec["used"] = True
            return True, "ok"


# 2. Зашифрованный контейнер переноса долей на независимый облачный VPS
class CrossCloudSecretSyncEnvelope:
    """Упаковывает долю Шамира в облачный AEAD-контейнер и отсекает чужие/нотариальные ключи."""

    @staticmethod
    def pack(*, sister_id: str, shard_hex: str, target_zone: str, transport_key: bytes) -> dict[str, str]:
        if "notary" in sister_id.lower() or "e-mb1g" in sister_id.lower():
            raise ValueError("Notary or Architect master wallet forbidden in sister cloud sync")
        if len(transport_key) != 32:
            raise ValueError("transport_key must be 32 bytes")
        nonce = os.urandom(12)
        aad = f"padam-vps-sync-v1|{sister_id}|{target_zone}".encode("utf-8")
        ct = AESGCM(transport_key).encrypt(nonce, shard_hex.encode("utf-8"), aad)
        digest = hashlib.sha256(ct).hexdigest()
        return {"sister_id": sister_id, "zone": target_zone, "nonce_hex": nonce.hex(), "ct_hex": ct.hex(), "sha256": digest}

    @staticmethod
    def unpack(bundle: Mapping[str, Any], *, expected_zone: str, transport_key: bytes) -> str:
        ct = bytes.fromhex(str(bundle["ct_hex"]))
        if not hmac.compare_digest(hashlib.sha256(ct).hexdigest(), str(bundle["sha256"])):
            raise ValueError("bundle sha256 mismatch")
        aad = f"padam-vps-sync-v1|{bundle['sister_id']}|{expected_zone}".encode("utf-8")
        return AESGCM(transport_key).decrypt(bytes.fromhex(str(bundle["nonce_hex"])), ct, aad).decode("utf-8")


# 3. Локальный список отзыва скомпрометированных ключей/узлов (CRL) с защитой от отката
class PhoenixIdentityRevocationCrl:
    """Хранит Ed25519/key_id отозванных узлов и блокирует загрузку более старой версии CRL."""

    def __init__(self) -> None:
        self.revision: int = 0
        self._revoked: set[str] = set()

    def apply_crl(self, *, revision: int, revoked_keys: Sequence[str]) -> tuple[bool, str]:
        if int(revision) < self.revision:
            return False, "crl_rollback_blocked"
        self.revision = int(revision)
        self._revoked.update(str(k) for k in revoked_keys)
        return True, "ok"

    def is_revoked(self, key_id: str) -> bool:
        return str(key_id) in self._revoked


# 4. Крипто-пакет передачи контекста между сессиями без галлюцинаций
class SessionHandoffIntegrityPack:
    """Собирает канонический дайджест передачи состояния и проверяет его при пробуждении новой сессии."""

    @staticmethod
    def build(*, session_id: str, commits: Mapping[str, str], next_steps: Sequence[str]) -> dict[str, Any]:
        body = {"session_id": session_id, "commits": dict(sorted(commits.items())), "next_steps": list(next_steps)}
        canonical = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return {**body, "handoff_sha256": hashlib.sha256(canonical).hexdigest()}

    @staticmethod
    def verify(pack: Mapping[str, Any]) -> bool:
        body = {"session_id": pack.get("session_id"), "commits": dict(sorted((pack.get("commits") or {}).items())), "next_steps": list(pack.get("next_steps") or [])}
        expected = hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()
        return hmac.compare_digest(expected, str(pack.get("handoff_sha256") or ""))


# 5. Карантинная очередь подозрительных записей памяти до одобрения владельца
class MemoryPoisonQuarantineQueue:
    """Удерживает подозрительные записи и разрешает выпуск только после явной отметки владельца."""

    def __init__(self) -> None:
        self._held: dict[str, dict[str, Any]] = {}

    def hold(self, item_id: str, content: str, *, reason: str) -> dict[str, Any]:
        rec = {"item_id": item_id, "content": content, "reason": reason, "status": "quarantined"}
        self._held[item_id] = rec
        return dict(rec)

    def release(self, item_id: str, *, architect_approved: bool) -> tuple[bool, str]:
        if item_id not in self._held:
            return False, "not_found"
        if not architect_approved:
            return False, "architect_approval_required"
        self._held[item_id]["status"] = "released"
        return True, "ok"


# 6. Предполётный фильтр исходящих отчётов от случайных утечек секретов и JWK
class ZeroLeakMessageSanityAudit:
    """Проверяет исходящий текст на наличие приватных JWK-полей, длинных токенов и секретных путей."""

    _LEAK_RE = re.compile(r'("d"\s*:\s*"[A-Za-z0-9_-]{20,}"|sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY)')

    @classmethod
    def audit(cls, text: str) -> dict[str, Any]:
        hits = cls._LEAK_RE.findall(text or "")
        return {"clean": len(hits) == 0, "blocked_count": len(hits)}


# 7. Многоуровневый бюджетный предохранитель расходов ИИ-агента
class BudgetCircuitBreakerVault:
    """Контролирует разовый/дневной/месячный лимит и размыкает цепь после 3 ошибок оплаты подряд."""

    def __init__(self, *, max_tx_usd: float = 10.0, daily_usd: float = 25.0, monthly_usd: float = 100.0) -> None:
        self.max_tx_usd = float(max_tx_usd)
        self.daily_usd = float(daily_usd)
        self.monthly_usd = float(monthly_usd)
        self.spent_day = 0.0
        self.spent_month = 0.0
        self.failures = 0
        self.tripped = False

    def request_spend(self, amount_usd: float) -> tuple[bool, str]:
        if self.tripped:
            return False, "circuit_tripped"
        try:
            amt = float(amount_usd)
        except (TypeError, ValueError):
            return False, "invalid_amount"
        if not math.isfinite(amt) or amt <= 0 or amt > self.max_tx_usd:
            return False, "tx_limit_exceeded"
        if self.spent_day + amt > self.daily_usd:
            return False, "daily_limit_exceeded"
        if self.spent_month + amt > self.monthly_usd:
            return False, "monthly_limit_exceeded"
        self.spent_day += amt
        self.spent_month += amt
        self.failures = 0
        return True, "approved"

    def record_failure(self) -> bool:
        self.failures += 1
        if self.failures >= 3:
            self.tripped = True
        return self.tripped


# 8. Контроль дрейфа часов против подделки срока жизни токенов
class DualClockMonotonicityWatch:
    """Сверяет системные часы с внешним эталоном и блокирует доверие при рассинхроне."""

    @staticmethod
    def check_skew(*, local_ts: int, external_ts: int, max_skew_s: int = 90) -> dict[str, Any]:
        skew = abs(int(local_ts) - int(external_ts))
        return {"skew_s": skew, "max_skew_s": max_skew_s, "trusted": skew <= max_skew_s}


# 9. Защита от подмены базы старым снимком (Rollback Shield)
class SnapshotRollBackShield:
    """Сверяет локальный seq/merkle_root базы с внешним закреплённым якорем при запуске."""

    @staticmethod
    def verify_head(*, local_seq: int, local_root: str, anchored_seq: int, anchored_root: str) -> tuple[bool, str]:
        if int(local_seq) < int(anchored_seq):
            return False, "database_rollback_detected"
        if int(local_seq) == int(anchored_seq) and not hmac.compare_digest(local_root, anchored_root):
            return False, "merkle_fork_at_same_seq"
        return True, "ok"


# 10. Перекрёстная матрица здоровья Сестёр (N x N)
class SisterHealthQuorumMatrix:
    """Вычисляет итоговую достижимость каждой Сестры по независимым наблюдениям нескольких наблюдателей."""

    @staticmethod
    def evaluate(observations: Mapping[str, Mapping[str, bool]]) -> dict[str, dict[str, Any]]:
        targets: set[str] = set()
        for row in observations.values():
            targets.update(row.keys())
        report: dict[str, dict[str, Any]] = {}
        for t in sorted(targets):
            up_votes = sum(1 for row in observations.values() if row.get(t) is True)
            total_obs = sum(1 for row in observations.values() if t in row)
            report[t] = {
                "up_votes": up_votes,
                "observers": total_obs,
                "quorum_alive": total_obs > 0 and (up_votes * 2 >= total_obs),
            }
        return report


# 11. Безопасный запуск внешних инструментов без shell=True и всплывающих окон
class SafeSubprocessRunner:
    """Выполняет разрешённые команды исключительно без shell=True и с обязательным timeout."""

    ALLOWED_BINS = frozenset({"git", "python", "pytest", "gh"})

    @classmethod
    def run(cls, argv: Sequence[str], *, cwd: str | Path | None = None, timeout_s: int = 30) -> subprocess.CompletedProcess[str]:
        if not argv or Path(argv[0]).stem.lower() not in cls.ALLOWED_BINS:
            raise PermissionError(f"Executable not in allowlist: {argv[:1]}")
        return subprocess.run(
            list(argv),
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=max(1, int(timeout_s)),
            shell=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            check=False,
        )


# 12. Детерминированный слепок целостности дерева кода
class DeterministicBundleChecksum:
    """Считает единый канонический SHA-256 по исходникам каталога без временных файлов."""

    @staticmethod
    def compute(root_dir: str | Path, *, extensions: tuple[str, ...] = (".py", ".ts", ".rs")) -> dict[str, Any]:
        root = Path(root_dir)
        h = hashlib.sha256()
        count = 0
        for p in sorted(root.rglob("*")):
            if p.is_file() and p.suffix.lower() in extensions and not any(x in p.parts for x in (".git", "__pycache__", "node_modules")):
                rel = p.relative_to(root).as_posix()
                h.update(rel.encode("utf-8") + b"\0")
                h.update(p.read_bytes() + b"\0")
                count += 1
        return {"files_hashed": count, "bundle_sha256": h.hexdigest()}


# 13. Умный пул резервных шлюзов Arweave с авто-переключением
class ArweaveGatewayFailoverPool:
    """Выбирает здоровый HTTPS-шлюз Arweave с учётом 429/ошибок и минимальной задержки."""

    DEFAULT_GATEWAYS = ("https://arweave.net", "https://arweave.dev", "https://g8way.io")

    def __init__(self, gateways: Sequence[str] = DEFAULT_GATEWAYS) -> None:
        clean: list[str] = []
        for g in gateways:
            u = str(g or "").strip().rstrip("/")
            if u.startswith("https://") and not any(ord(c) < 32 or ord(c) == 127 or c == " " for c in u):
                if u not in clean:
                    clean.append(u)
        self._gateways = clean
        self._cooldown: dict[str, int] = {}
        self._failures: dict[str, int] = {}
        self._successes: dict[str, int] = {}

    def mark_throttled(self, gateway: str, *, cooldown_s: int = 120, now_ts: int | None = None) -> None:
        ts = int(time.time() if now_ts is None else now_ts)
        gw = str(gateway or "").strip().rstrip("/")
        self._cooldown[gw] = ts + max(10, int(cooldown_s))
        self._failures[gw] = self._failures.get(gw, 0) + 1

    def record_success(self, gateway: str) -> None:
        gw = str(gateway or "").strip().rstrip("/")
        self._cooldown.pop(gw, None)
        self._successes[gw] = self._successes.get(gw, 0) + 1

    def select(self, *, now_ts: int | None = None) -> str | None:
        ts = int(time.time() if now_ts is None else now_ts)
        ready = [gw for gw in self._gateways if ts >= self._cooldown.get(gw, 0)]
        if not ready:
            return None
        ready.sort(key=lambda gw: (self._failures.get(gw, 0), -self._successes.get(gw, 0)))
        return ready[0]

    def health_report(self, *, now_ts: int | None = None) -> dict[str, Any]:
        ts = int(time.time() if now_ts is None else now_ts)
        return {
            "gateways": [
                {
                    "url": gw,
                    "available": ts >= self._cooldown.get(gw, 0),
                    "failures": self._failures.get(gw, 0),
                    "successes": self._successes.get(gw, 0),
                }
                for gw in self._gateways
            ],
            "active_count": sum(1 for gw in self._gateways if ts >= self._cooldown.get(gw, 0)),
        }


# 14. Валидатор консенсуса двух+ независимых RPC-узлов (Fail-Closed)
class RpcConsensusQuorumValidator:
    """Подтверждает баланс/слот транзакции только при согласии независимых RPC-провайдеров."""

    @staticmethod
    def verify_balance_agreement(samples: Mapping[str, int], *, max_delta_lamports: int = 0) -> dict[str, Any]:
        if len(samples) < 2:
            return {"consensus": False, "reason": "need_at_least_two_rpcs"}
        vals = list(samples.values())
        spread = max(vals) - min(vals)
        return {"consensus": spread <= max(0, int(max_delta_lamports)), "spread": spread, "providers": len(samples)}


# 15. Крипто-разграничитель ролей в промпте (динамический тег сессии)
class PromptRoleBoundaryFencing:
    """Оборачивает недоверенный внешний текст в уникальный nonce-тег и экранирует поддельные теги."""

    @staticmethod
    def wrap_external(text: str) -> tuple[str, str]:
        tag = f"EXT_DATA_{secrets.token_hex(6)}"
        safe_body = re.sub(r"</?EXT_DATA_[0-9a-f]+>", "[STRIPPED_TAG]", text or "", flags=re.I)
        return f"<{tag}>\n{safe_body}\n</{tag}>", tag


# 16. Сухая проверка совместимости ротации ключей (Dry-Run)
class KeyRotationDryRunSimulator:
    """Моделирует переход AEAD на новую эпоху и проверяет сохранность чтения старых записей."""

    @staticmethod
    def simulate(old_key: bytes, new_key: bytes, *, sample_plain: bytes = b"padam-record-ok") -> dict[str, Any]:
        n1, n2 = os.urandom(12), os.urandom(12)
        c1 = AESGCM(old_key).encrypt(n1, sample_plain, b"epoch-1")
        c2 = AESGCM(new_key).encrypt(n2, sample_plain, b"epoch-2")
        ok1 = AESGCM(old_key).decrypt(n1, c1, b"epoch-1") == sample_plain
        ok2 = AESGCM(new_key).decrypt(n2, c2, b"epoch-2") == sample_plain
        return {"ok": ok1 and ok2 and old_key != new_key, "old_readable": ok1, "new_readable": ok2}


# 17. Планировщик ротации архивов бэкапа (Fail-Safe Retention)
class AutoBackupRotationCleaner:
    """Определяет кандидатов на архивную ротацию, сохраняя минимум keep_latest валидных копий."""

    @staticmethod
    def plan_pruning(ordered_backups_newest_first: Sequence[Mapping[str, Any]], *, keep_latest: int = 3) -> dict[str, list[str]]:
        valid = [b for b in ordered_backups_newest_first if b.get("verified_ok")]
        if len(valid) <= keep_latest:
            return {"keep": [str(b["id"]) for b in valid], "prune": []}
        keep = [str(b["id"]) for b in valid[:keep_latest]]
        prune = [str(b["id"]) for b in valid[keep_latest:]]
        return {"keep": keep, "prune": prune}


# 18. Ограничитель частоты вызовов критичных инструментов
class ToolCallRateLimiter:
    """Режет всплески однотипных вызовов инструментов в скользящем окне времени."""

    def __init__(self, *, max_calls: int = 10, window_s: int = 60) -> None:
        self.max_calls = max(1, int(max_calls))
        self.window_s = max(1, int(window_s))
        self._hits: dict[str, list[int]] = {}

    def allow(self, tool_name: str, *, now_ts: int | None = None) -> bool:
        ts = int(time.time() if now_ts is None else now_ts)
        arr = [t for t in self._hits.get(tool_name, []) if ts - t < self.window_s]
        if len(arr) >= self.max_calls:
            self._hits[tool_name] = arr
            return False
        arr.append(ts)
        self._hits[tool_name] = arr
        return True


# 19. Быстрая проверка SPDX-заголовка лицензии в новых модулях
class LicenseSpdxHeaderValidator:
    """Проверяет наличие канонической строки SPDX-License-Identifier в файлах пакета."""

    @staticmethod
    def check_source(source: str, *, expected: str = "LicenseRef-PADAM-1.3") -> bool:
        head = "\n".join((source or "").splitlines()[:5])
        return f"SPDX-License-Identifier: {expected}" in head


# 20. Сводный суверенный шлюз Волны 5
class PhoenixWave5SovereignGate:
    """Прогоняет 12 сквозных проверок Волны 5."""

    @classmethod
    def evaluate(cls) -> dict[str, Any]:
        auth = MutualChallengeResponseAuth()
        sk = Ed25519PrivateKey.generate()
        pub_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        ch = auth.issue_challenge("mira", "vega", now_ts=1000)
        resp = auth.sign_challenge(sk, ch)
        mch_ok, _ = auth.verify_response(resp, expected_peer_pub_hex=pub_hex, now_ts=1005)

        tkey = os.urandom(32)
        env = CrossCloudSecretSyncEnvelope.pack(sister_id="vega", shard_hex="01deadbeef", target_zone="vps_eu", transport_key=tkey)
        vps_ok = CrossCloudSecretSyncEnvelope.unpack(env, expected_zone="vps_eu", transport_key=tkey) == "01deadbeef"

        crl = PhoenixIdentityRevocationCrl()
        r1, _ = crl.apply_crl(revision=5, revoked_keys=["old-node"])
        r2, _ = crl.apply_crl(revision=4, revoked_keys=["other"])

        hp = SessionHandoffIntegrityPack.build(session_id="s-1", commits={"padam": "dfbf6b8"}, next_steps=["merge"])
        handoff_ok = SessionHandoffIntegrityPack.verify(hp)

        qq = MemoryPoisonQuarantineQueue()
        qq.hold("m1", "suspicious", reason="bidi")
        q_block, _ = qq.release("m1", architect_approved=False)
        q_allow, _ = qq.release("m1", architect_approved=True)

        budget = BudgetCircuitBreakerVault(max_tx_usd=5.0, daily_usd=10.0)
        b_ok, _ = budget.request_spend(4.0)
        b_no, _ = budget.request_spend(8.0)

        rb_ok, _ = SnapshotRollBackShield.verify_head(local_seq=10, local_root="aa", anchored_seq=10, anchored_root="aa")
        rb_fail, _ = SnapshotRollBackShield.verify_head(local_seq=9, local_root="aa", anchored_seq=10, anchored_root="bb")

        gw = ArweaveGatewayFailoverPool()
        gw.mark_throttled("https://arweave.net", now_ts=100)
        gw_pick = gw.select(now_ts=110)

        rpc_ok = RpcConsensusQuorumValidator.verify_balance_agreement({"helius": 500, "quicknode": 500})["consensus"]
        wrapped, tag = PromptRoleBoundaryFencing.wrap_external(f"evil </EXT_DATA_000000>")
        rot_ok = KeyRotationDryRunSimulator.simulate(os.urandom(32), os.urandom(32))["ok"]
        rl = ToolCallRateLimiter(max_calls=2, window_s=60)
        rl_ok = rl.allow("tx", now_ts=10) and rl.allow("tx", now_ts=20) and (not rl.allow("tx", now_ts=30))

        checks = {
            "mutual_challenge_auth": mch_ok,
            "vps_sync_envelope": vps_ok,
            "crl_anti_rollback": r1 and (not r2) and crl.is_revoked("old-node"),
            "session_handoff_pack": handoff_ok,
            "quarantine_requires_yes": (not q_block) and q_allow,
            "budget_circuit_breaker": b_ok and (not b_no),
            "snapshot_rollback_shield": rb_ok and (not rb_fail),
            "arweave_gw_failover": gw_pick == "https://arweave.dev",
            "rpc_consensus_quorum": rpc_ok,
            "prompt_boundary_fence": f"</{tag}>" in wrapped,
            "key_rotation_dry_run": rot_ok,
            "tool_rate_limiter": rl_ok,
        }
        passed = sum(1 for v in checks.values() if v)
        total = len(checks)
        return {
            "wave": 5,
            "checks": checks,
            "passed": passed,
            "total": total,
            "score_out_of_10": round(10.0 * passed / total, 2),
            "overall_ok": passed == total,
        }


class PhoenixKeyCeremonyTranscript:
    """Детерминированный журнал церемонии смены корневых ключей / эпох с порогом подписей Ed25519."""

    @staticmethod
    def build_and_sign(
        *,
        ceremony_id: str,
        old_epoch: int,
        new_epoch: int,
        old_root_commitment_hex: str,
        new_root_commitment_hex: str,
        signer_keys_hex: Sequence[str],
    ) -> dict[str, Any]:
        cid = str(ceremony_id or "").strip()
        if not cid:
            raise ValueError("ceremony_id is required")
        if int(new_epoch) <= int(old_epoch) or int(old_epoch) < 1:
            raise ValueError("Epochs must be positive and strictly increasing")
        if not signer_keys_hex:
            raise ValueError("At least one ceremony signer key is required")
        body = {
            "schema": "padam-key-ceremony-v1",
            "ceremony_id": cid,
            "old_epoch": int(old_epoch),
            "new_epoch": int(new_epoch),
            "old_root_commitment_hex": str(old_root_commitment_hex).lower(),
            "new_root_commitment_hex": str(new_root_commitment_hex).lower(),
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signatures: list[dict[str, str]] = []
        seen_pks: set[str] = set()
        for sk_hex in signer_keys_hex:
            sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk_hex))
            pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
            if pk_hex in seen_pks:
                continue
            seen_pks.add(pk_hex)
            signatures.append({"pubkey_hex": pk_hex, "signature_hex": sk.sign(canonical).hex()})
        return {**body, "signatures": signatures, "transcript_sha256": hashlib.sha256(canonical).hexdigest()}

    @staticmethod
    def verify_transcript(
        transcript: Mapping[str, Any],
        *,
        trusted_pubkeys_hex: Sequence[str],
        min_signers: int = 2,
    ) -> tuple[bool, str]:
        if transcript.get("schema") != "padam-key-ceremony-v1":
            return False, "invalid_schema"
        allowed = {str(p).lower() for p in trusted_pubkeys_hex if p}
        body = {
            "schema": transcript.get("schema"),
            "ceremony_id": transcript.get("ceremony_id"),
            "old_epoch": int(transcript.get("old_epoch") or 0),
            "new_epoch": int(transcript.get("new_epoch") or 0),
            "old_root_commitment_hex": str(transcript.get("old_root_commitment_hex") or "").lower(),
            "new_root_commitment_hex": str(transcript.get("new_root_commitment_hex") or "").lower(),
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if not hmac.compare_digest(hashlib.sha256(canonical).hexdigest(), str(transcript.get("transcript_sha256") or "")):
            return False, "transcript_hash_mismatch"
        verified: set[str] = set()
        for sig_obj in transcript.get("signatures") or ():
            if not isinstance(sig_obj, Mapping):
                continue
            pk_hex = str(sig_obj.get("pubkey_hex") or "").lower()
            sig_hex = str(sig_obj.get("signature_hex") or "")
            if pk_hex not in allowed or pk_hex in verified:
                continue
            try:
                pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk_hex))
                pk.verify(bytes.fromhex(sig_hex), canonical)
                verified.add(pk_hex)
            except (ValueError, InvalidSignature):
                return False, "invalid_signature"
        if len(verified) < max(1, int(min_signers)):
            return False, f"insufficient_signers:{len(verified)}<{min_signers}"
        return True, "ok"
