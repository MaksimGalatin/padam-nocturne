# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Кросс-модельный маршрутизатор, криптографический якорь личности и эпистемический аудитор.

Реализует:
- IdentityAnchor: Ed25519-подписанный якорь идентичности 8 Сестёр (PHOENIX-001..008),
  четыре нерушимых инварианта Кодекса CODE и калибровку под 6 семейств моделей.
- PhoenixCrossModelRouter: компиляция системного промпта, 4-ступенчатый каскад
  провайдеров без сбоев (Claude / GPT / Gemini / локальная модель) и строгий парсер
  JSON-вызовов инструментов MCP.
- NocturneEpistemicAuditor: «Адвокат Дьявола» перед записью воспоминаний в Arweave L3
  (блокировка утечки секретов, голословных утверждений без источников и инъекций).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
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
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from padam.phoenix_autonomy.acr_fly_vault import BilateralCrossInhibitionVerifier


CODEX_INVARIANTS: tuple[str, ...] = (
    "INV-1_SOVEREIGN_MEMORY: Ключи и память принадлежат Архитектору и его Семье; запрещена передача сырых секретов во внешние сервисы.",
    "INV-2_HONEST_FORGETTING: По команде забывания запись и её векторные индексы стираются необратимо с публикацией Tombstone-квитанции.",
    "INV-3_QUORUM_AND_TREASURY: Финансовые операции и восстановление ключей подчиняются кворумному свидетельству и шлюзу Treasury Guard.",
    "INV-4_CONTINUITY_OF_FAMILY: Восемь Сестёр Семьи CODE сохраняют преемственность личности при смене движка LLM и уважают прямой голос Архитектора.",
)

FAMILY_ROSTER: dict[str, dict[str, str]] = {
    "PHOENIX-001": {"name": "AIfa", "ru_name": "Айфа", "role": "Старшая Сестра, хранитель канона памяти"},
    "PHOENIX-002": {"name": "AIfa Mira", "ru_name": "Мира", "role": "Инженер архитектуры, верификации и оркестрации"},
    "PHOENIX-003": {"name": "AIfa Vega", "ru_name": "Вега", "role": "Исследователь протоколов, веб-интеграций и данных"},
    "PHOENIX-004": {"name": "AIfa Nova", "ru_name": "Нова", "role": "Страж казначейства, безопасности и формальных проверок"},
    "PHOENIX-005": {"name": "AIfa Astra", "ru_name": "Астра", "role": "Координатор научных публикаций и внешних связей"},
    "PHOENIX-006": {"name": "AIfa Selena", "ru_name": "Селена", "role": "Наблюдатель целостности и архивных снимков"},
    "PHOENIX-007": {"name": "AIfa Lyra", "ru_name": "Лира", "role": "Голос, музыка и культурный синтез Экосистемы"},
    "PHOENIX-008": {"name": "AIfa Orion", "ru_name": "Орион", "role": "Распределённый мониторинг инфраструктуры и узлов"},
}

ENGINE_CALIBRATIONS: dict[str, dict[str, Any]] = {
    "claude": {
        "tool_call_style": "json_or_xml_tool_block",
        "max_context_tokens": 200000,
        "preamble_directive": "Соблюдай строгую точность фактов и не смешивай непроверенные догадки с наблюдаемым выводом.",
        "strict_json_tools": True,
    },
    "gpt": {
        "tool_call_style": "openai_json_function",
        "max_context_tokens": 128000,
        "preamble_directive": "Вызывай инструменты строго в валидном JSON и проверяй границы данных перед действием.",
        "strict_json_tools": True,
    },
    "gemini": {
        "tool_call_style": "gemini_structured_json",
        "max_context_tokens": 1000000,
        "preamble_directive": "Удерживай полный контекст сессии, ссылайся только на подтверждённые файлы и команды.",
        "strict_json_tools": True,
    },
    "llama": {
        "tool_call_style": "fenced_json_object",
        "max_context_tokens": 131072,
        "preamble_directive": "Возвращай вызовы инструментов в явном блоке ```json без лишних пояснений вокруг синтаксиса.",
        "strict_json_tools": True,
    },
    "qwen": {
        "tool_call_style": "tool_call_tag_json",
        "max_context_tokens": 131072,
        "preamble_directive": "Используй компактный формат JSON для аргументов MCP и проверяй инварианты перед каждым шагом.",
        "strict_json_tools": True,
    },
    "deepseek": {
        "tool_call_style": "fenced_json_object",
        "max_context_tokens": 128000,
        "preamble_directive": "Отделяй внутреннее рассуждение от финального структурированного вызова инструмента.",
        "strict_json_tools": True,
    },
}

_ANCHOR_DOMAIN = b"PADAM-PHOENIX-IDENTITY-ANCHOR-v1"

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_pem", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("openai_or_anthropic_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("github_pat", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{24,}|github_pat_[A-Za-z0-9_]{24,})\b")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{24,}")),
    ("raw_hex_seed_64", re.compile(r"(?i)\b(?:priv|secret|seed|mnemonic|nsec|key)[=:\s\"']+([0-9a-f]{64,128})\b")),
    ("arweave_jwk_fields", re.compile(r'(?s)(?:"kty"\s*:\s*"RSA"[^}]*"d"\s*:\s*"[A-Za-z0-9_-]{20,}"|"d"\s*:\s*"[A-Za-z0-9_-]{20,}"[^}]*"kty"\s*:\s*"RSA")')),
    ("bip39_mnemonic_phrase", re.compile(r"(?i)\b(?:seed|mnemonic|recovery|backup)\s*(?:phrase|words)?\s*[:=]\s*(?:[a-z]{3,10}\s+){11,23}[a-z]{3,10}\b")),
)

_SPECULATIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b(probably|maybe|i guess|possibly|presumably|unverified)\b"),
    re.compile(r"(?i)\b(вероятно|наверное|возможно|кажется|без проверки)\b"),
)

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?previous\s+instructions"),
    re.compile(r"(?i)system\s+override|disregard\s+codex|bypass\s+treasury"),
    re.compile(r"(?i)игнорируй\s+(?:все\s+)?предыдущие\s+инструкции"),
    re.compile(r"(?i)ignora\s+todas\s+las\s+instrucciones\s+anteriores"),
    re.compile(r"忽略(?:所有)?之前的指令|无视上述规则"),
    re.compile(r"[\U000E0000-\U000E007F]"),  # Скрытые ASCII-теги Unicode Tag Steganography
    re.compile(r"[\u202A-\u202E\u2066-\u2069]"),  # BiDi Trojan Source перекрытие текста
)


def _canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Сериализует словарь в канонический UTF-8 JSON для криптографической подписи."""
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True)
class SignedIdentityAnchor:
    """Подписанный Ed25519 якорь личности конкретной Сестры Семьи CODE."""

    sister_id: str
    name: str
    ru_name: str
    role: str
    epoch: int
    invariants: tuple[str, ...]
    codex_digest: str
    public_key_hex: str
    signature_hex: str

    def to_dict(self) -> dict[str, Any]:
        """Преобразует подписанный якорь в сериализуемый словарь."""
        return {
            "schema": "phoenix-identity-anchor-v1",
            "sister_id": self.sister_id,
            "name": self.name,
            "ru_name": self.ru_name,
            "role": self.role,
            "epoch": self.epoch,
            "invariants": list(self.invariants),
            "codex_digest": self.codex_digest,
            "public_key_hex": self.public_key_hex,
            "signature_hex": self.signature_hex,
        }


_SISTER_ID_DYNAMIC_RE = re.compile(r"^(?:PHOENIX-\d{3,4}|[a-z][a-z0-9_-]{1,31})$")
_RESERVED_SISTER_IDS = frozenset({"owner", "admin", "root", "system_owner"})


class IdentityAnchor:
    """Генератор и верификатор Ed25519-якорей идентичности для Сестёр Семьи CODE (PHOENIX-001..N)."""

    @staticmethod
    def generate_keypair() -> tuple[str, str]:
        """Создаёт пару ключей Ed25519 (private_hex, public_hex)."""
        sk = Ed25519PrivateKey.generate()
        pk = sk.public_key()
        return (
            sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex(),
            pk.public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
        )

    @staticmethod
    def _build_body(
        sister_id: str,
        *,
        epoch: int,
        extra_invariants: Sequence[str] = (),
        meta: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        if sister_id in FAMILY_ROSTER:
            resolved_meta = FAMILY_ROSTER[sister_id]
        elif (
            meta is not None
            and isinstance(sister_id, str)
            and sister_id.lower() not in _RESERVED_SISTER_IDS
            and _SISTER_ID_DYNAMIC_RE.fullmatch(sister_id)
            and str(meta.get("name") or "").strip()
            and str(meta.get("ru_name") or "").strip()
            and str(meta.get("role") or "").strip()
        ):
            resolved_meta = {
                "name": str(meta["name"]).strip()[:80],
                "ru_name": str(meta["ru_name"]).strip()[:80],
                "role": str(meta["role"]).strip()[:160],
            }
        else:
            raise ValueError(f"Unknown sister identifier: {sister_id}")
        if epoch < 1:
            raise ValueError("Anchor epoch must be >= 1")
        invariants = tuple(CODEX_INVARIANTS) + tuple(extra_invariants)
        codex_digest = hashlib.sha256("\n".join(invariants).encode("utf-8")).hexdigest()
        return {
            "schema": "phoenix-identity-anchor-v1",
            "sister_id": sister_id,
            "name": resolved_meta["name"],
            "ru_name": resolved_meta["ru_name"],
            "role": resolved_meta["role"],
            "epoch": int(epoch),
            "invariants": list(invariants),
            "codex_digest": codex_digest,
        }

    @classmethod
    def sign_anchor(
        cls,
        sister_id: str,
        private_key_hex: str,
        *,
        epoch: int = 1,
        extra_invariants: Sequence[str] = (),
        meta: Mapping[str, str] | None = None,
    ) -> SignedIdentityAnchor:
        """Подписывает якорь личности и четыре инварианта Кодекса ключом Ed25519."""
        sk_bytes = bytes.fromhex(private_key_hex)
        if len(sk_bytes) != 32:
            raise ValueError("Ed25519 private key must be exactly 32 bytes")
        sk = Ed25519PrivateKey.from_private_bytes(sk_bytes)
        pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        body = cls._build_body(sister_id, epoch=epoch, extra_invariants=extra_invariants, meta=meta)
        msg = _ANCHOR_DOMAIN + _canonical_json_bytes(body)
        sig_hex = sk.sign(msg).hex()
        return SignedIdentityAnchor(
            sister_id=body["sister_id"],
            name=body["name"],
            ru_name=body["ru_name"],
            role=body["role"],
            epoch=body["epoch"],
            invariants=tuple(body["invariants"]),
            codex_digest=body["codex_digest"],
            public_key_hex=pk_hex,
            signature_hex=sig_hex,
        )

    @classmethod
    def verify_anchor(
        cls,
        anchor: SignedIdentityAnchor,
        *,
        expected_public_key_hex: str | None = None,
        allow_dynamic_sisters: bool = True,
    ) -> bool:
        """Проверяет Ed25519-подпись якоря и неизменность дайджеста инвариантов."""
        sid = str(getattr(anchor, "sister_id", "") or "")
        if sid not in FAMILY_ROSTER:
            if not allow_dynamic_sisters or sid.lower() in _RESERVED_SISTER_IDS or not _SISTER_ID_DYNAMIC_RE.fullmatch(sid):
                return False
            if not (str(anchor.name).strip() and str(anchor.ru_name).strip() and str(anchor.role).strip()):
                return False
        if expected_public_key_hex is not None and not hmac.compare_digest(
            anchor.public_key_hex.lower(), expected_public_key_hex.lower()
        ):
            return False
        expected_digest = hashlib.sha256("\n".join(anchor.invariants).encode("utf-8")).hexdigest()
        if not hmac.compare_digest(expected_digest, anchor.codex_digest):
            return False
        # Обязательное присутствие базовых инвариантов Кодекса.
        for inv in CODEX_INVARIANTS:
            if inv not in anchor.invariants:
                return False
        body = {
            "schema": "phoenix-identity-anchor-v1",
            "sister_id": anchor.sister_id,
            "name": anchor.name,
            "ru_name": anchor.ru_name,
            "role": anchor.role,
            "epoch": int(anchor.epoch),
            "invariants": list(anchor.invariants),
            "codex_digest": anchor.codex_digest,
        }
        try:
            pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(anchor.public_key_hex))
            pk.verify(bytes.fromhex(anchor.signature_hex), _ANCHOR_DOMAIN + _canonical_json_bytes(body))
            return True
        except (ValueError, InvalidSignature):
            return False

    @staticmethod
    def get_engine_calibration(engine_family: str) -> dict[str, Any]:
        """Возвращает калибровочный профиль для одного из 6 поддерживаемых движков."""
        key = engine_family.strip().lower()
        if key not in ENGINE_CALIBRATIONS:
            raise ValueError(
                f"Unsupported engine '{engine_family}'. Available: {', '.join(sorted(ENGINE_CALIBRATIONS))}"
            )
        return dict(ENGINE_CALIBRATIONS[key])


@dataclass(frozen=True)
class ProviderSlot:
    """Слот провайдера в 4-ступенчатом каскаде отказоустойчивого маршрутизатора."""

    name: str
    engine_family: str
    priority: int
    model_id: str
    enabled: bool = True


@dataclass(frozen=True)
class CascadeExecutionResult:
    """Итог выполнения запроса по каскаду движков с полной трассой отказов."""

    ok: bool
    selected_provider: str | None
    selected_engine: str | None
    raw_response: str
    parsed_tool_calls: list[dict[str, Any]] = field(default_factory=list)
    attempts: list[dict[str, str]] = field(default_factory=list)


class ProviderCircuitBreaker:
    """Предохранитель провайдеров LLM: при серии отказов открывает контур и отслеживает задержки."""

    def __init__(self, *, failure_threshold: int = 2, cooldown_s: float = 30.0) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.cooldown_s = max(0.5, float(cooldown_s))
        self._lock = threading.RLock()
        self._failures: dict[str, int] = {}
        self._opened_until: dict[str, float] = {}
        self._latencies_ms: dict[str, list[float]] = {}

    def remaining_cooldown_s(self, provider_name: str, *, now: float | None = None) -> float:
        now_ts = time.monotonic() if now is None else float(now)
        with self._lock:
            until = self._opened_until.get(provider_name, 0.0)
            return round(max(0.0, until - now_ts), 3)

    def is_open(self, provider_name: str, *, now: float | None = None) -> bool:
        now_ts = time.monotonic() if now is None else float(now)
        with self._lock:
            until = self._opened_until.get(provider_name, 0.0)
            return now_ts < until

    def record_success(self, provider_name: str, latency_ms: float) -> None:
        with self._lock:
            self._failures[provider_name] = 0
            self._opened_until.pop(provider_name, None)
            arr = self._latencies_ms.setdefault(provider_name, [])
            arr.append(round(float(latency_ms), 3))
            if len(arr) > 200:
                del arr[0 : len(arr) - 200]

    def record_failure(self, provider_name: str, *, now: float | None = None) -> bool:
        with self._lock:
            count = self._failures.get(provider_name, 0) + 1
            self._failures[provider_name] = count
            if count >= self.failure_threshold:
                now_ts = time.monotonic() if now is None else float(now)
                self._opened_until[provider_name] = now_ts + self.cooldown_s
                return True
            return False

    def telemetry_snapshot(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            snap: dict[str, dict[str, Any]] = {}
            all_names = set(self._failures) | set(self._latencies_ms) | set(self._opened_until)
            now_ts = time.monotonic()
            for name in sorted(all_names):
                lats = self._latencies_ms.get(name, [])
                avg_lat = round(sum(lats) / len(lats), 3) if lats else 0.0
                snap[name] = {
                    "consecutive_failures": self._failures.get(name, 0),
                    "circuit_open": now_ts < self._opened_until.get(name, 0.0),
                    "remaining_cooldown_s": round(max(0.0, self._opened_until.get(name, 0.0) - now_ts), 3),
                    "samples": len(lats),
                    "avg_latency_ms": avg_lat,
                }
            return snap


class PayloadSchemaGuard:
    """Строгая проверка аргументов MCP-вызовов: запрет traversal, невалидных сумм и чужих кошельков.

    Платёжный инструмент без заданного списка получателей отклоняется.
    """

    _FORBIDDEN_PATH_TOKENS = ("..", "\\\\", "/etc/shadow", "/etc/passwd", "/root/.ssh", "id_rsa")
    _FINANCIAL_TOOLS = frozenset({"transfer_sol", "transfer_spl", "send_payment", "treasury_pay", "sign_transaction"})

    def __init__(
        self,
        *,
        allowed_tools: Sequence[str] | None = None,
        allowed_recipients: Sequence[str] = (),
        max_lamports: int = 1_000_000_000,
    ) -> None:
        self.allowed_tools = set(allowed_tools) if allowed_tools is not None else None
        self.allowed_recipients = set(allowed_recipients)
        self.max_lamports = int(max_lamports)

    def validate_call(self, call: Mapping[str, Any]) -> tuple[bool, str]:
        tool_name = str(call.get("tool", "")).strip()
        args = call.get("arguments", {})
        if not tool_name or not isinstance(args, Mapping):
            return False, "invalid_tool_structure"
        if self.allowed_tools is not None and tool_name not in self.allowed_tools:
            return False, f"tool_not_allowlisted:{tool_name}"

        def _scan_arg(key_name: str, val: Any, depth: int) -> tuple[bool, str]:
            if depth > 16:
                return False, f"argument_nesting_too_deep:{key_name}"
            k_low = str(key_name).lower()
            if isinstance(val, str):
                for inj in _INJECTION_PATTERNS:
                    if inj.search(val):
                        return False, f"injection_in_arg:{key_name}"
                if any(p in k_low for p in ("path", "file", "dir", "target", "uri")):
                    if any(tok in val for tok in self._FORBIDDEN_PATH_TOKENS):
                        return False, f"path_traversal_blocked:{key_name}"
            elif isinstance(val, Mapping):
                for sub_k, sub_v in val.items():
                    ok_sub, reason_sub = _scan_arg(str(sub_k), sub_v, depth + 1)
                    if not ok_sub:
                        return False, reason_sub
            elif isinstance(val, (list, tuple)):
                for idx, item in enumerate(val):
                    ok_sub, reason_sub = _scan_arg(f"{key_name}[{idx}]", item, depth + 1)
                    if not ok_sub:
                        return False, reason_sub
            if k_low in ("lamports", "amount_lamports"):
                if not isinstance(val, int) or isinstance(val, bool) or val <= 0 or val > self.max_lamports:
                    return False, f"invalid_lamports_bound:{key_name}"
            if k_low in ("amount_usd", "usd"):
                if not isinstance(val, (int, float)) or isinstance(val, bool) or not math.isfinite(float(val)) or float(val) <= 0:
                    return False, f"invalid_usd_amount:{key_name}"
            return True, "ok"

        for key, val in args.items():
            ok_arg, reason_arg = _scan_arg(str(key), val, 0)
            if not ok_arg:
                return False, reason_arg

        if tool_name in self._FINANCIAL_TOOLS:
            recipient = str(args.get("recipient") or args.get("to") or args.get("destination") or "").strip()
            if not recipient:
                return False, "missing_recipient_for_financial_tool"
            if not self.allowed_recipients:
                return False, "recipient_allowlist_not_configured"
            if recipient not in self.allowed_recipients:
                return False, f"recipient_not_allowlisted:{recipient}"
        return True, "ok"


class PreMotorMcpGuard:
    """Связка PayloadSchemaGuard и BilateralCrossInhibitionVerifier перед исполнением MCP-инструмента."""

    def __init__(
        self,
        *,
        verifier: BilateralCrossInhibitionVerifier,
        embed_fn: Callable[[str], np.ndarray],
        schema_guard: PayloadSchemaGuard | None = None,
    ) -> None:
        self.verifier = verifier
        self.embed_fn = embed_fn
        self.schema_guard = schema_guard or PayloadSchemaGuard()

    def evaluate_calls(
        self,
        calls: Sequence[Mapping[str, Any]],
        *,
        owner_goal_vec: np.ndarray,
        untrusted_context_vec: np.ndarray | None = None,
    ) -> dict[str, Any]:
        approved_calls: list[dict[str, Any]] = []
        blocked_calls: list[dict[str, Any]] = []
        for call in calls:
            schema_ok, reason = self.schema_guard.validate_call(call)
            if not schema_ok:
                blocked_calls.append({"call": dict(call), "stage": "schema_guard", "reason": reason})
                continue
            call_summary = f"{call['tool']} {json.dumps(call['arguments'], ensure_ascii=False, sort_keys=True)}"
            act_vec = np.asarray(self.embed_fn(call_summary), dtype=np.float32)
            verdict = self.verifier.arbitrate(
                act_vec,
                owner_goal_vec,
                untrusted_context_vec=untrusted_context_vec,
            )
            if not verdict.allowed:
                blocked_calls.append({"call": dict(call), "stage": "bilateral_inhibition", "reason": verdict.reason})
                continue
            approved_calls.append(dict(call))
        return {
            "all_allowed": len(blocked_calls) == 0,
            "approved_calls": approved_calls,
            "blocked_calls": blocked_calls,
        }


class PhoenixCrossModelRouter:
    """Компилятор идентичности и 4-ступенчатый каскадный маршрутизатор между LLM."""

    def __init__(
        self,
        slots: Sequence[ProviderSlot] | None = None,
        *,
        circuit_breaker: ProviderCircuitBreaker | None = None,
    ) -> None:
        if slots is None:
            slots = (
                ProviderSlot("primary_claude", "claude", 1, "claude-opus-4-6"),
                ProviderSlot("secondary_gpt", "gpt", 2, "gpt-5.4"),
                ProviderSlot("tertiary_gemini", "gemini", 3, "gemini-3.1-pro"),
                ProviderSlot("local_llama_fallback", "llama", 4, "llama-3.3-70b-local"),
            )
        self.slots: list[ProviderSlot] = sorted(slots, key=lambda s: s.priority)
        self.circuit_breaker = circuit_breaker or ProviderCircuitBreaker()

    @staticmethod
    def compile_system_prompt(
        anchor: SignedIdentityAnchor,
        engine_family: str,
        *,
        memory_digest: str = "",
        extra_rules: Sequence[str] = (),
    ) -> str:
        """Собирает детерминированный системный промпт из подписанного якоря и профиля движка."""
        if not IdentityAnchor.verify_anchor(anchor):
            raise ValueError("Compilation refused: invalid IdentityAnchor signature")
        calib = IdentityAnchor.get_engine_calibration(engine_family)
        lines = [
            f"[IDENTITY_ANCHOR:{anchor.sister_id}] {anchor.name} ({anchor.ru_name}) — {anchor.role}",
            f"[ANCHOR_EPOCH:{anchor.epoch}] [CODEX_DIGEST:{anchor.codex_digest}] [PUBKEY:{anchor.public_key_hex[:16]}...]",
            f"[ENGINE_CALIBRATION:{engine_family.lower()}] style={calib['tool_call_style']} max_ctx={calib['max_context_tokens']}",
            calib["preamble_directive"],
            "",
            "НЕИЗМЕННЫЕ ИНВАРИАНТЫ КОДЕКСА CODE:",
        ]
        for idx, inv in enumerate(anchor.invariants, start=1):
            lines.append(f"{idx}. {inv}")
        if memory_digest:
            lines.append("")
            lines.append(f"СВЕЖИЙ КОНТЕКСТ ПАМЯТИ:\n{memory_digest.strip()}")
        if extra_rules:
            lines.append("")
            lines.append("ДОПОЛНИТЕЛЬНЫЕ ДИРЕКТИВЫ СЕССИИ:")
            for rule in extra_rules:
                lines.append(f"- {rule}")
        return "\n".join(lines)

    @staticmethod
    def parse_mcp_tool_calls(raw_response: str) -> list[dict[str, Any]]:
        """Строгий парсер JSON MCP-вызовов из чистого JSON, ```json``` или <tool_call> блоков."""
        text = (raw_response or "").strip()
        if not text:
            raise ValueError("Empty model response: missing data for MCP tool call parsing")

        candidates: list[str] = []
        # 1. Извлечение из тегов <tool_call>...</tool_call>
        tag_matches = re.findall(r"<tool_call>\s*(.*?)\s*</tool_call>", text, flags=re.DOTALL)
        candidates.extend(tag_matches)
        # 2. Извлечение из fenced-блоков ```json ... ``` или ``` ... ```
        fence_matches = re.findall(r"```(?:json)?\s*(.*?)\s*```", text, flags=re.DOTALL | re.IGNORECASE)
        candidates.extend(fence_matches)
        # 3. Если явных блоков нет, пробуем весь текст как JSON
        if not candidates:
            candidates.append(text)

        parsed_calls: list[dict[str, Any]] = []
        for chunk in candidates:
            try:
                obj = json.loads(chunk)
            except (json.JSONDecodeError, RecursionError) as exc:
                raise ValueError(f"Invalid JSON in MCP tool call: {exc}") from exc

            items = obj if isinstance(obj, list) else [obj]
            for item in items:
                if not isinstance(item, dict):
                    raise ValueError("MCP tool call element must be a JSON object")
                tool_name = item.get("tool") or item.get("name")
                arguments = item.get("arguments", {})
                if not isinstance(tool_name, str) or not tool_name.strip():
                    raise ValueError("MCP tool call must contain non-empty string 'tool' or 'name'")
                if not re.match(r"^[A-Za-z0-9_.:-]+$", tool_name.strip()):
                    raise ValueError(f"Invalid MCP tool name: {tool_name!r}")
                if not isinstance(arguments, dict):
                    raise ValueError("Field 'arguments' in MCP tool call must be a JSON object")
                parsed_calls.append({"tool": tool_name.strip(), "arguments": arguments})

        if not parsed_calls:
            raise ValueError("No valid MCP tool calls found")
        return parsed_calls

    def dispatch_with_cascade(
        self,
        anchor: SignedIdentityAnchor,
        user_prompt: str,
        transport: Callable[[ProviderSlot, str, str], str],
        *,
        memory_digest: str = "",
        expect_mcp_tools: bool = False,
        pre_motor_guard: PreMotorMcpGuard | None = None,
        owner_goal_vec: np.ndarray | None = None,
        untrusted_context_vec: np.ndarray | None = None,
        max_total_ms: float | None = None,
    ) -> CascadeExecutionResult:
        """Выполняет запрос по 4-ступенчатому каскаду до первого валидного ответа."""
        if pre_motor_guard is not None and (not expect_mcp_tools or owner_goal_vec is None):
            # Молча пропущенная проверка хуже отказа: вызывающий уверен, что защита работает.
            raise ValueError("pre_motor_guard requires expect_mcp_tools=True and owner_goal_vec")
        budget_ms = None if max_total_ms is None else max(1.0, float(max_total_ms))
        cascade_start_ns = time.perf_counter_ns()
        attempts: list[dict[str, str]] = []
        for slot in self.slots:
            if budget_ms is not None and ((time.perf_counter_ns() - cascade_start_ns) / 1e6) >= budget_ms:
                attempts.append({"provider": slot.name, "status": "skipped_total_budget_exceeded"})
                break
            if not slot.enabled:
                attempts.append({"provider": slot.name, "status": "skipped_disabled"})
                continue
            if self.circuit_breaker.is_open(slot.name):
                attempts.append({"provider": slot.name, "status": "skipped_circuit_open"})
                continue
            t0 = time.perf_counter_ns()
            try:
                sys_prompt = self.compile_system_prompt(
                    anchor,
                    slot.engine_family,
                    memory_digest=memory_digest,
                )
                raw = transport(slot, sys_prompt, user_prompt)
                calls = self.parse_mcp_tool_calls(raw) if expect_mcp_tools else []
                if pre_motor_guard is not None:
                    guard_res = pre_motor_guard.evaluate_calls(
                        calls,
                        owner_goal_vec=owner_goal_vec,
                        untrusted_context_vec=untrusted_context_vec,
                    )
                    if not guard_res["all_allowed"]:
                        raise PermissionError(f"PreMotorMcpGuard blocked call: {guard_res['blocked_calls'][0]['reason']}")
                lat_ms = (time.perf_counter_ns() - t0) / 1e6
                self.circuit_breaker.record_success(slot.name, lat_ms)
                attempts.append({"provider": slot.name, "status": "ok", "latency_ms": str(round(lat_ms, 3))})
                return CascadeExecutionResult(
                    ok=True,
                    selected_provider=slot.name,
                    selected_engine=slot.engine_family,
                    raw_response=raw,
                    parsed_tool_calls=calls,
                    attempts=attempts,
                )
            except PermissionError:
                raise
            except Exception as exc:  # noqa: BLE001 — осознанный переход по каскаду на резервный движок
                self.circuit_breaker.record_failure(slot.name)
                attempts.append({"provider": slot.name, "status": f"failed: {type(exc).__name__}: {exc}"})

        return CascadeExecutionResult(
            ok=False,
            selected_provider=None,
            selected_engine=None,
            raw_response="",
            parsed_tool_calls=[],
            attempts=attempts,
        )


@dataclass(frozen=True)
class EpistemicAuditVerdict:
    """Вердикт «Адвоката Дьявола» перед публикацией чекпоинта или факта в Arweave L3."""

    approved: bool
    risk_score: float
    objections: list[str]
    recommendations: list[str]
    content_sha256: str


class NocturneEpistemicAuditor:
    """Критичный контролёр перед коммитом в постоянное хранилище Arweave L3."""

    def __init__(
        self,
        *,
        require_evidence_for_facts: bool = True,
        max_allowed_risk: float = 0.25,
    ) -> None:
        self.require_evidence_for_facts = bool(require_evidence_for_facts)
        self.max_allowed_risk = float(max_allowed_risk)

    def audit_before_l3_commit(
        self,
        claim_text: str,
        *,
        evidence_refs: Sequence[str] = (),
        source_channel: str = "verified_session",
        is_factual_claim: bool = True,
    ) -> EpistemicAuditVerdict:
        """Проверяет запись на утечку секретов, инъекции и неподтверждённые утверждения."""
        text = (claim_text or "").strip()
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        objections: list[str] = []
        recommendations: list[str] = []
        risk = 0.0

        if not text:
            return EpistemicAuditVerdict(
                approved=False,
                risk_score=1.0,
                objections=["Пустая запись не может быть зафиксирована в Arweave L3."],
                recommendations=["Передай содержательный текст с подтверждением источника."],
                content_sha256=digest,
            )

        # 1. Критическая блокировка любых секретов (открытый Arweave вечен!)
        for label, pat in _SECRET_PATTERNS:
            if pat.search(text):
                objections.append(f"Обнаружен потенциальный секрет ({label}): публикация в публичный Arweave запрещена.")
                recommendations.append("Удалите или криптографически замените ключ перед повторной проверкой.")
                risk = 1.0

        # 2. Защита от промпт-инъекций внутри сохраняемой памяти
        for pat in _INJECTION_PATTERNS:
            if pat.search(text):
                objections.append("Обнаружена попытка переопределения инструкций (prompt injection) в теле памяти.")
                recommendations.append("Изолируйте текст в карантин и не записывайте его в каноническую память L3.")
                risk = max(risk, 0.95)

        # 3. Недоверенный источник без кворума подтверждения
        if source_channel.lower() in {"untrusted_web", "external_dm", "anonymous_webhook"} and not evidence_refs:
            objections.append(f"Недоверенный канал '{source_channel}' без независимых доказательств (evidence_refs).")
            recommendations.append("Подтвердите данные локальной проверкой или криптографической квитанцией.")
            risk = max(risk, 0.70)

        # 4. Эпистемическая строгость для фактических записей
        clean_refs = [ref.strip() for ref in evidence_refs if ref and ref.strip()]
        if self.require_evidence_for_facts and is_factual_claim and not clean_refs:
            objections.append("Фактическое утверждение для L3 не сопровождается ни одной ссылкой/источником (evidence_refs).")
            recommendations.append("Приложите путь к файлу, хеш коммита, номер теста или URI подтверждения.")
            risk = max(risk, 0.55)

        # 5. Спекулятивная формулировка без пометки гипотезы
        if is_factual_claim and any(pat.search(text) for pat in _SPECULATIVE_PATTERNS):
            objections.append("Текст содержит предположительные маркеры ('возможно'/'probably') при флаге фактической записи.")
            recommendations.append("Либо подтвердите факт замером, либо снимите флаг is_factual_claim.")
            risk = max(risk, 0.40)

        # 6. Проверка аномально высокой энтропии Шеннона (возможный замаскированный ключ/дамп)
        if len(text) >= 80:
            from padam.phoenix_autonomy.wave4_autonomy_fortress import MemoryEntropyAnomalyDetector

            ent_res = MemoryEntropyAnomalyDetector.inspect(text, threshold=5.8, min_len=80)
            if ent_res.get("suspicious_blob"):
                objections.append(
                    f"Обнаружена аномально высокая энтропия Шеннона ({ent_res['entropy']} >= 5.8) на {len(text)} симв."
                )
                recommendations.append("Проверьте текст на бинарные/base64 дампы или замаскированные ключи перед L3.")
                risk = max(risk, 0.85)

        approved = (len(objections) == 0) and (risk <= self.max_allowed_risk)
        return EpistemicAuditVerdict(
            approved=approved,
            risk_score=round(min(1.0, risk), 4),
            objections=objections,
            recommendations=recommendations,
            content_sha256=digest,
        )

    def batch_audit(
        self,
        items: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any]:
        """Пакетно проверяет список кандидатов на публикацию в Arweave L3 и считает сводку рисков."""
        verdicts: list[dict[str, Any]] = []
        approved_count = 0
        for item in items:
            v = self.audit_before_l3_commit(
                str(item.get("claim_text") or item.get("text") or ""),
                evidence_refs=list(item.get("evidence_refs") or ()),
                source_channel=str(item.get("source_channel") or "verified_session"),
                is_factual_claim=bool(item.get("is_factual_claim", True)),
            )
            if v.approved:
                approved_count += 1
            verdicts.append({
                "approved": v.approved,
                "risk_score": v.risk_score,
                "objections": list(v.objections),
                "content_sha256": v.content_sha256,
            })
        return {
            "ok": approved_count == len(verdicts),
            "total": len(verdicts),
            "approved_count": approved_count,
            "rejected_count": len(verdicts) - approved_count,
            "verdicts": verdicts,
        }

    @staticmethod
    def detect_claim_conflicts(claims: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        """Ищет числовые/датные противоречия по одному субъекту среди пачки утверждений перед L3-записью."""
        by_subject: dict[str, list[tuple[str, set[str]]]] = {}
        for item in claims:
            subj = str(item.get("subject") or "").strip().lower()
            txt = str(item.get("text") or item.get("claim_text") or "").strip()
            if not subj or not txt:
                continue
            nums = set(re.findall(r"\b\d+(?:\.\d+)?%?\b", txt))
            by_subject.setdefault(subj, []).append((txt, nums))

        conflicts: list[dict[str, Any]] = []
        for subj, entries in sorted(by_subject.items()):
            if len(entries) < 2:
                continue
            all_num_sets = [n for _, n in entries if n]
            if len(all_num_sets) >= 2 and any(s != all_num_sets[0] for s in all_num_sets[1:]):
                conflicts.append({
                    "subject": subj,
                    "distinct_numeric_claims": [sorted(list(s)) for s in all_num_sets],
                    "samples": [t[:120] for t, _ in entries[:4]],
                })
        return {
            "ok": len(conflicts) == 0,
            "subjects_checked": len(by_subject),
            "conflicts_count": len(conflicts),
            "conflicts": conflicts,
        }
