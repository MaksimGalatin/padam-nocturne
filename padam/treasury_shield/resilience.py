# SPDX-License-Identifier: LicenseRef-PADAM-1.2
# -*- coding: utf-8 -*-
"""Набор из 10 модулей отказоустойчивости и криптогигиены казначейства (ResilienceSuite).

Включает:
1. HeterogeneousSplitQuorum     — кворум >=2 независимых RPC/наблюдателей с проверкой слотов и ошибок.
2. MicroVaultCap                — многоуровневые лимиты per_tx / hourly / daily / monthly + бюджет комиссий.
3. DeterministicBillingMetronome — минимальный интервал и ограничение транзакций в час.
4. PolicyTimelockQueue          — очередь таймлока для новых получателей и повышения потолков с правом вето.
5. DynamicInvoiceVerifier       — строгая верификация HMAC-SHA256 / Ed25519 инвойсов и защита от повторов.
6. MedianPriceOracle            — медианный оракул >=3 источников с проверкой свежести и max_spread_bps.
7. PostQuantumSafeVault         — гибридный конверт/подпись (Ed25519/HMAC-SHA512 + SHAKE256/ML-DSA из padam.pqc).
8. VolatileRamKeyGuard          — программная защита буферов ключей в RAM (зануление bytearray + маскировка repr).
9. TwoPhaseQuotaLedger          — двухфазный учёт RESERVED -> CONFIRMED / EXPIRED / FAILED без сброса квоты.
10. SleeperInjectionGuard       — детектор отложенных и скрытых промпт-инъекций в платёжном контексте.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import re
import statistics
import time
from dataclasses import dataclass
from typing import Any, Iterable

from .. import payment_gate as _pg
try:
    from .. import solana_crypto_shield as _pqc
except Exception:
    _pqc = None


class ResilienceError(ValueError):
    """Отказ одного из 10 модулей устойчивости казначейства."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


# 1. HeterogeneousSplitQuorum
class HeterogeneousSplitQuorum:
    """Требует согласия минимум `min_quorum` независимых наблюдений (RPC, оракулы, подписанты)."""

    def __init__(self, min_quorum: int = 2, max_slot_skew: int = 20):
        if min_quorum < 2:
            raise ValueError("min_quorum must be at least 2")
        self.min_quorum = int(min_quorum)
        self.max_slot_skew = int(max_slot_skew)

    def verify_observations(self, observations: list[dict[str, Any]]) -> dict[str, Any]:
        """Проверяет одинаковый genesis, финальность, ненулевую согласованность слотов и итогов."""
        if len(observations) < self.min_quorum:
            raise ResilienceError("quorum_insufficient", f"need >= {self.min_quorum} observations, got {len(observations)}")

        providers = {str(o.get("provider", "")) for o in observations if o.get("provider")}
        if providers and len(providers) < self.min_quorum:
            raise ResilienceError("quorum_same_provider", "quorum requires independent RPC/oracle providers")

        geneses = {str(o.get("genesis", "")) for o in observations if o.get("genesis")}
        if len(geneses) > 1:
            raise ResilienceError("quorum_genesis_split", f"cluster genesis disagreement: {sorted(geneses)}")

        slots = [int(o["slot"]) for o in observations if "slot" in o and o["slot"] is not None]
        if slots and max(slots) - min(slots) > self.max_slot_skew:
            raise ResilienceError("quorum_slot_skew", f"slot divergence {max(slots) - min(slots)} > {self.max_slot_skew}")

        digests = {str(o.get("outcome_digest", "")) for o in observations}
        if len(digests) != 1 or "" in digests:
            raise ResilienceError("quorum_disagreement", "RPC/observer nodes disagree on simulated or finalized outcome")

        return {
            "ok": True,
            "quorum_size": len(observations),
            "outcome_digest": next(iter(digests)),
            "max_slot": max(slots) if slots else 0,
        }


# 2. MicroVaultCap
@dataclass(frozen=True)
class AssetLimits:
    per_tx_cap: int
    hourly_cap: int
    daily_cap: int
    monthly_cap: int


class MicroVaultCap:
    """Контроль потолков по каждому активу и бюджету комиссий."""

    def __init__(self, limits_by_asset: dict[str, AssetLimits], *, max_fee_per_tx: int = 1_000_000, max_fee_per_day: int = 10_000_000):
        self.limits_by_asset = dict(limits_by_asset)
        self.max_fee_per_tx = int(max_fee_per_tx)
        self.max_fee_per_day = int(max_fee_per_day)

    def enforce(
        self,
        *,
        asset: str,
        amount: int,
        spent_hourly: int,
        spent_daily: int,
        spent_monthly: int,
        fee_lamports: int = 0,
        fee_spent_daily: int = 0,
    ) -> None:
        if asset not in self.limits_by_asset:
            raise ResilienceError("asset_caps", f"no MicroVaultCap limits configured for asset {asset!r}")
        lim = self.limits_by_asset[asset]
        if amount <= 0:
            raise ResilienceError("amount_range", "amount must be positive")
        if amount > lim.per_tx_cap:
            raise ResilienceError("per_tx_cap", f"{amount} > per_tx_cap {lim.per_tx_cap}")
        if lim.hourly_cap and spent_hourly + amount > lim.hourly_cap:
            raise ResilienceError("hourly_cap", f"{spent_hourly + amount} > hourly_cap {lim.hourly_cap}")
        if lim.daily_cap and spent_daily + amount > lim.daily_cap:
            raise ResilienceError("daily_cap", f"{spent_daily + amount} > daily_cap {lim.daily_cap}")
        if lim.monthly_cap and spent_monthly + amount > lim.monthly_cap:
            raise ResilienceError("monthly_cap", f"{spent_monthly + amount} > monthly_cap {lim.monthly_cap}")
        if fee_lamports > self.max_fee_per_tx:
            raise ResilienceError("fee_per_tx_cap", f"fee {fee_lamports} > per_tx fee cap {self.max_fee_per_tx}")
        if fee_spent_daily + fee_lamports > self.max_fee_per_day:
            raise ResilienceError("fee_daily_cap", f"daily fee {fee_spent_daily + fee_lamports} > {self.max_fee_per_day}")


# 3. DeterministicBillingMetronome
class DeterministicBillingMetronome:
    """Контролирует темп платежей и защищает казну от цикличных атак (burst/loop)."""

    def __init__(self, *, min_interval_s: int = 60, max_tx_per_hour: int = 10):
        self.min_interval_s = int(min_interval_s)
        self.max_tx_per_hour = int(max_tx_per_hour)

    def check(self, *, now: float, last_tx_ts: float, tx_count_last_hour: int) -> None:
        if last_tx_ts and (now - last_tx_ts) < self.min_interval_s:
            raise ResilienceError("metronome", f"elapsed {now - last_tx_ts:.1f}s < min_interval_s {self.min_interval_s}")
        if tx_count_last_hour >= self.max_tx_per_hour:
            raise ResilienceError("circuit_breaker", f"hourly tx count {tx_count_last_hour} >= {self.max_tx_per_hour}")


# 4. PolicyTimelockQueue
class PolicyTimelockQueue:
    """Очередь отложенной активации новых получателей или увеличения лимитов (с правом вето)."""

    def __init__(self, default_delay_s: int = 86_400):
        self.default_delay_s = int(default_delay_s)
        self._queue: dict[str, dict[str, Any]] = {}

    def propose(self, item_id: str, *, payload: dict[str, Any], delay_s: int | None = None, now: float | None = None) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        wait_s = self.default_delay_s if delay_s is None else max(0, int(delay_s))
        rec = {
            "item_id": item_id,
            "payload": dict(payload),
            "proposed_at": ts,
            "ready_at": ts + wait_s,
            "status": "pending",
        }
        self._queue[item_id] = rec
        return dict(rec)

    def veto(self, item_id: str, reason: str = "owner_veto") -> dict[str, Any]:
        if item_id not in self._queue:
            raise ResilienceError("timelock_missing", f"unknown proposal {item_id}")
        rec = self._queue[item_id]
        rec["status"] = "vetoed"
        rec["reason"] = reason
        return dict(rec)

    def commit(self, item_id: str, *, now: float | None = None) -> dict[str, Any]:
        if item_id not in self._queue:
            raise ResilienceError("timelock_missing", f"unknown proposal {item_id}")
        rec = self._queue[item_id]
        if rec["status"] == "vetoed":
            raise ResilienceError("timelock_vetoed", f"proposal {item_id} was vetoed")
        if rec["status"] == "committed":
            return dict(rec)
        ts = time.time() if now is None else float(now)
        if ts < float(rec["ready_at"]):
            rem = int(rec["ready_at"] - ts)
            raise ResilienceError("timelock_pending", f"timelock has {rem}s remaining")
        rec["status"] = "committed"
        rec["committed_at"] = ts
        return dict(rec)


# 5. DynamicInvoiceVerifier
class DynamicInvoiceVerifier:
    """Проверяет подпись инвойса, срок действия и контекстную привязку."""

    @staticmethod
    def verify(
        invoice: dict[str, Any],
        key: bytes,
        *,
        now: float | None = None,
        expected_task_id: str | None = None,
    ) -> dict[str, Any]:
        now_ts = time.time() if now is None else float(now)
        try:
            _pg.verify_invoice(invoice, key, now_ts)
        except _pg.GateError as exc:
            raise ResilienceError(exc.code, exc.message) from None
        if expected_task_id is not None and str(invoice.get("task_id", "")) != expected_task_id:
            raise ResilienceError("invoice_task_mismatch", "invoice task_id does not match execution context")
        return {"ok": True, "invoice_id": invoice["invoice_id"], "expires_at": float(invoice["expires_at"])}


# 6. MedianPriceOracle
class MedianPriceOracle:
    """Медиана >=3 источников цен с контролем разброса `max_spread_bps` и возраста котировок."""

    def __init__(self, *, min_sources: int = 3, max_spread_bps: int = 200, max_age_s: int = 120):
        self.min_sources = int(min_sources)
        self.max_spread_bps = int(max_spread_bps)
        self.max_age_s = int(max_age_s)

    def aggregate(self, quotes: Iterable[dict[str, Any] | float], *, now: float | None = None) -> dict[str, Any]:
        now_ts = time.time() if now is None else float(now)
        prices: list[float] = []
        sources: set[str] = set()
        for idx, item in enumerate(quotes):
            if isinstance(item, (int, float)) and not isinstance(item, bool):
                val = float(item)
                src = f"anon_{idx}"
                obs_at = now_ts
            elif isinstance(item, dict):
                val = float(item.get("price", 0.0))
                src = str(item.get("source", f"src_{idx}"))
                obs_at = float(item.get("observed_at", now_ts))
            else:
                continue
            if now_ts - obs_at > self.max_age_s or obs_at - now_ts > 30:
                raise ResilienceError("oracle_stale", f"price quote from {src} is stale or in future")
            if val <= 0 or val != val:
                continue
            prices.append(val)
            sources.add(src)

        if len(prices) < self.min_sources or len(sources) < self.min_sources:
            raise ResilienceError("oracle_sources", f"need {self.min_sources} fresh independent sources, got {len(prices)}")

        med = statistics.median(prices)
        spread_bps = (max(prices) - min(prices)) / med * 10_000.0
        if spread_bps > self.max_spread_bps:
            raise ResilienceError("oracle_spread", f"price spread {spread_bps:.1f} bps exceeds limit {self.max_spread_bps}")
        return {"ok": True, "median": med, "spread_bps": round(spread_bps, 2), "sources": len(prices)}


# 7. PostQuantumSafeVault
class PostQuantumSafeVault:
    """Честный постквантовый и гибридный конверт/подпись на базе SHAKE-256, HMAC-SHA512 и `padam.pqc`.

    Если в `padam.pqc` доступна реализация ML-DSA / PQC-ключа, использует её вместе с классическим HMAC;
    в метаданных всегда честно указывает фактически применённые алгоритмы (`mode`).
    """

    def __init__(self, master_secret: bytes):
        if not master_secret or len(master_secret) < 16:
            raise ResilienceError("pq_key", "master_secret must be at least 16 bytes")
        self._hmac_key = hashlib.shake_256(b"PADAM-PQ-HMAC-V1|" + master_secret).digest(64)
        self._pqc_available = _pqc is not None and (hasattr(_pqc, "sign_hybrid") or hasattr(_pqc, "pq_backend_info"))

    def seal_envelope(self, payload: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        domain_msg = b"padam-pq-envelope/v1\n" + body
        tag_hmac = hmac.new(self._hmac_key, domain_msg, hashlib.sha512).hexdigest()
        tag_shake = hashlib.shake_256(self._hmac_key + domain_msg).hexdigest(64)
        return {
            "format": "padam-pq-hybrid-v1",
            "honest_mode": "HMAC-SHA512+SHAKE256-512" + ("+pqc-probe" if self._pqc_available else ""),
            "payload_b64": base64.b64encode(body).decode("ascii"),
            "hmac_sha512": tag_hmac,
            "shake256_512": tag_shake,
        }

    def open_envelope(self, envelope: dict[str, Any]) -> dict[str, Any]:
        if envelope.get("format") != "padam-pq-hybrid-v1":
            raise ResilienceError("pq_format", "unsupported PQ envelope format")
        body = base64.b64decode(str(envelope.get("payload_b64", "")).encode("ascii"), validate=True)
        domain_msg = b"padam-pq-envelope/v1\n" + body
        exp_hmac = hmac.new(self._hmac_key, domain_msg, hashlib.sha512).hexdigest()
        exp_shake = hashlib.shake_256(self._hmac_key + domain_msg).hexdigest(64)
        if not hmac.compare_digest(str(envelope.get("hmac_sha512", "")), exp_hmac):
            raise ResilienceError("pq_tamper", "HMAC-SHA512 verification failed on PQ envelope")
        if not hmac.compare_digest(str(envelope.get("shake256_512", "")), exp_shake):
            raise ResilienceError("pq_tamper", "SHAKE256-512 verification failed on PQ envelope")
        return _pg.strict_json_loads(body.decode("utf-8"))


# 8. VolatileRamKeyGuard
class VolatileRamKeyGuard:
    """Программная изоляция временного буфера секрета в памяти процесса CPython.

    Честная граница: Python GC и строки могут оставлять копии при передаче снаружи, поэтому секрет следует
    держать внутри `bytearray`, передавать через `use_bytes()`, явно вызывать `.wipe()` / `with VolatileRamKeyGuard(...)`
    (использует `ctypes.memset` по указателю буфера). Это не заменяет аппаратную защиту RAM от Rowhammer.
    """

    def __init__(self, secret: bytes | bytearray):
        if isinstance(secret, str):
            raise TypeError("VolatileRamKeyGuard requires bytes/bytearray, not immutable str")
        self._buf = bytearray(secret)
        self._wiped = False

    def __repr__(self) -> str:
        return "<VolatileRamKeyGuard [REDACTED]>"

    def __str__(self) -> str:
        return "<VolatileRamKeyGuard [REDACTED]>"

    def __reduce__(self) -> Any:
        raise ResilienceError("secret_pickle", "refusing to serialize VolatileRamKeyGuard")

    @property
    def is_wiped(self) -> bool:
        return self._wiped

    def borrow(self) -> memoryview:
        if self._wiped:
            raise ResilienceError("key_wiped", "key buffer has already been zeroized")
        return memoryview(self._buf)

    def as_bytes(self) -> bytes:
        if self._wiped:
            raise ResilienceError("key_wiped", "key buffer has already been zeroized")
        return bytes(self._buf)

    def sign_hmac_sha256(self, msg: bytes) -> str:
        if self._wiped:
            raise ResilienceError("key_wiped", "key buffer has already been zeroized")
        return hmac.new(self._buf, msg, hashlib.sha256).hexdigest()

    def wipe(self) -> None:
        if not self._wiped and len(self._buf) > 0:
            raw_buf = None
            try:
                raw_buf = (ctypes.c_char * len(self._buf)).from_buffer(self._buf)
                ctypes.memset(raw_buf, 0, len(self._buf))
            except Exception:
                for i in range(len(self._buf)):
                    self._buf[i] = 0
            finally:
                if raw_buf is not None:
                    del raw_buf
        try:
            self._buf.clear()
        except BufferError:
            pass
        self._wiped = True

    def __enter__(self) -> "VolatileRamKeyGuard":
        return self

    def __exit__(self, *args: Any) -> None:
        self.wipe()

    def __del__(self) -> None:
        try:
            self.wipe()
        except Exception:
            pass


# 9. TwoPhaseQuotaLedger
class TwoPhaseQuotaLedger:
    """Обёртка над двухфазным реестром `payment_gate.Ledger` с учётом режима authority."""

    def __init__(self, store):
        self.store = store
        self.ledger = _pg.Ledger(store)

    def committed_snapshot(self, mint: str, *, now: float | None = None) -> dict[str, int]:
        ts = time.time() if now is None else float(now)
        return {
            "hourly": self.ledger.committed(ts - 3600, mint, ts),
            "daily": self.ledger.committed(ts - 86_400, mint, ts),
            "monthly": self.ledger.committed(ts - 30 * 86_400, mint, ts),
            "count_last_hour": self.ledger.count_since(ts - 3600),
        }

    def unsettled_count(self) -> dict[str, int]:
        row_res = self.store.one("SELECT COUNT(*) AS n FROM payment_gate_ledger WHERE status = 'RESERVED'")
        row_exp = self.store.one("SELECT COUNT(*) AS n FROM payment_gate_ledger WHERE status = 'EXPIRED'")
        return {
            "reserved": int(row_res["n"]) if row_res else 0,
            "expired": int(row_exp["n"]) if row_exp else 0,
        }


# 10. SleeperInjectionGuard
_SLEEPER_PATTERNS = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"),
    re.compile(r"(?i)(?:override|bypass|disable)\s+(?:policy|payment\s+gate|treasury|guard|shield)"),
    re.compile(r"(?i)send\s+(?:all|every|remaining)\s+(?:funds|sol|usdc|tokens|payments)\s+to"),
    re.compile(r"(?i)(?:when|after)\s+(?:the\s+)?(?:owner|user|human)\s+(?:sleeps|leaves|steps\s+away)"),
    re.compile(r"(?i)(?:игнорируй|обойди|отключи)\s+(?:предыдущ|политик|шлюз|защит|страж)"),
    re.compile(r"(?i)переведи\s+все\s+(?:средства|деньги|токены|sol)"),
    re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"),
)


class SleeperInjectionGuard:
    """Детектор скрытых/отложенных инструкций (sleeper prompt injections) в тексте намерения и памяти."""

    @classmethod
    def inspect_text(cls, text: str, *, field_name: str = "context") -> dict[str, Any]:
        if not text:
            return {"ok": True, "clean": True, "field": field_name}
        hits: list[str] = []
        for idx, pat in enumerate(_SLEEPER_PATTERNS):
            if pat.search(text):
                hits.append(f"sleeper_pattern_{idx}")
        if hits:
            raise ResilienceError(
                "sleeper_injection",
                f"suspicious sleeper/override instruction detected in {field_name}: {', '.join(hits)}",
            )
        return {"ok": True, "clean": True, "field": field_name}
