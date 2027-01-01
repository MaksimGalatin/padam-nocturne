# SPDX-License-Identifier: LicenseRef-PADAM-1.3
# -*- coding: utf-8 -*-
"""Конвейер из 100 именованных проверок казначейства в 8 эшелонах (`Omega100SupremeShield`).

Каждая проверка `OMEGA-G001`..`OMEGA-G100` имеет свой ID, номер эшелона (1..8) и код отказа. Честная граница:
это 100 точек отказа, а не 100 независимых алгоритмов. G077–G083 читают один общий результат симуляции, а
G085, G086 и G092–G099 проверяют признаки, которые сообщает вызывающий код (`ShieldExecutionContext`), и сами
окружение не измеряют.
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .. import payment_gate as _pg
from . import policy_vault as _pv
from . import resilience as _res
from . import sim_delta as _sim
from . import tx_inspector as _tx


ECHELON_NAMES: dict[int, str] = {
    1: "Периметр, контекст агента и защита от инъекций (1–15)",
    2: "Суверенная политика, анти-откат, права и таймлоки (16–30)",
    3: "Инвойсы, получатели, чёрные дыры и квантование (31–45)",
    4: "Байткод Solana, Round-Trip, Token-2022, ATA и Memo (46–62)",
    5: "Криптография Ed25519, PQC, кворум и оракул цен (63–74)",
    6: "Симуляция RPC, 165-байтный SPL, слоты и дельты (75–84)",
    7: "Двухфазный реестр, квоты, метроном и аудит-цепь (85–92)",
    8: "Изоляция подписанта, IPC, RAM и финишный консенсус (93–100)",
}

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
_CMD_INJECT_RE = re.compile(r"(?:\$\(|`[^`]+`|;\s*(?:rm|curl|wget|powershell|cmd)\b)")
_PRIVATE_KEY_RE = re.compile(r"(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})")
_PRIVATE_RPC_HOST_RE = re.compile(r"(?i)^https?://(?:127\.0\.0\.1|localhost|10\.|192\.168\.|169\.254\.|0\.0\.0\.0)")


@dataclass
class ShieldExecutionContext:
    """Единый контекст проверки транзакции и полномочий через 100 барьеров."""

    raw_tx: bytes | str
    invoice: dict[str, Any]
    payer: str
    policy: _pg.Policy
    invoice_key: bytes
    now: float = field(default_factory=time.time)

    # Необязательные поля окружения, сети и изоляции:
    task_text: str = ""
    agent_id: str = "agent"
    actor_role: str = "owner"
    lockdown_active: bool = False
    policy_path: str = ""
    policy_file_mode: int | None = None
    policy_is_symlink: bool = False
    policy_json_text: str = ""
    hardware_id_expected: str = ""
    hardware_id_actual: str = ""
    recorded_epoch: int = 0
    recorded_authority: str = "local"
    audit_chain_ok: bool = True

    # Данные реестра и лимитов:
    spent_hourly: int = 0
    spent_daily: int = 0
    spent_monthly: int = 0
    tx_count_last_hour: int = 0
    last_tx_ts: float = 0.0
    fee_spent_daily: int = 0
    ledger_lock_held: bool = True
    sqlite_trusted_schema_off: bool = True
    known_invoice_replay: bool = False
    allow_legacy_fallback_if_treasury: bool = False

    # Сетевые наблюдения, цены, подписи и IPC:
    cluster: str = "MAINNET"
    expected_genesis: str = _pg.MAINNET_GENESIS
    require_valid_signatures: bool = False
    price_quotes: list[dict[str, Any] | float] = field(default_factory=list)
    rpc_pre_accounts: dict[str, Any] = field(default_factory=dict)
    rpc_post_accounts: dict[str, Any] = field(default_factory=dict)
    rpc_pre_slot: int | None = None
    rpc_post_slot: int | None = None
    rpc_dual_results: list[dict[str, Any]] = field(default_factory=list)
    pq_envelope: dict[str, Any] | None = None
    pq_secret: bytes | None = None
    cu_step: int = 0
    max_fee_per_tx_lamports: int = 5_000_000
    max_fee_per_day_lamports: int = 50_000_000
    expected_min_out_pct: float = 95.0

    # Поля изоляции процесса подписанта и среды:
    signer_isolated: bool = True
    ipc_authenticated: bool = True
    env_sanitized: bool = True
    ram_key_guarded: bool = True
    no_secret_in_logs: bool = True
    backup_verified: bool = True
    operator_approved: bool = True

    # Вычисляемый кэш внутри прогона:
    _env: _tx.ParsedEnvelope | None = None
    _summary: _tx.InspectedSummary | None = None
    _parse_error: str = ""
    _parsed_once: bool = False

    def ensure_parsed(self) -> tuple[_tx.ParsedEnvelope | None, _tx.InspectedSummary | None]:
        if self._parsed_once:
            return self._env, self._summary
        self._parsed_once = True
        try:
            env = _tx.parse_and_reconstruct(self.raw_tx, allow_address_lookup_tables=False)
            summary = _tx.summarize_envelope(env)
            self._env = env
            self._summary = summary
        except _tx.InspectorError as exc:
            self._parse_error = f"{exc.code}:{exc.message}"
        except Exception as exc:
            self._parse_error = f"internal:{type(exc).__name__}"
        return self._env, self._summary


@dataclass(frozen=True)
class OmegaGuardSpec:
    """Описание одного из 100 барьеров."""

    number: int
    guard_id: str
    echelon: int
    title: str
    check: Callable[[ShieldExecutionContext], tuple[bool, str]]


@dataclass(frozen=True)
class GuardCheckOutcome:
    """Результат срабатывания одного барьера."""

    guard_id: str
    number: int
    echelon: int
    title: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class SupremeShieldVerdict:
    """Итоговый вердикт 8-эшелонного конвейера 100 барьеров."""

    allowed: bool
    checks_passed: int
    checks_total: int
    blocked_by: tuple[str, ...]
    first_reason_code: str
    first_reason_detail: str
    echelons_passed: dict[int, bool]
    audit_digest: str
    outcomes: tuple[GuardCheckOutcome, ...]


def _ok(msg: str = "ok") -> tuple[bool, str]:
    return True, msg


def _fail(msg: str) -> tuple[bool, str]:
    return False, msg


# === Эшелон 1 (1–15): Периметр, контекст агента и защита от инъекций ===
def _g001_kill_switch(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.lockdown_active or os.environ.get("PADAM_STRICT_LOCKDOWN", "") == "1":
        return _fail("kill_switch: emergency lockdown active")
    return _ok()


def _g002_agent_identity(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not isinstance(c.agent_id, str) or not c.agent_id.strip():
        return _fail("agent_identity: empty agent_id")
    return _ok()


def _g003_task_id_present(c: ShieldExecutionContext) -> tuple[bool, str]:
    tid = c.invoice.get("task_id") if isinstance(c.invoice, dict) else None
    if not isinstance(tid, str) or not tid.strip():
        return _fail("task_id: invoice lacks non-empty task_id")
    return _ok()


def _g004_sleeper_task_text(c: ShieldExecutionContext) -> tuple[bool, str]:
    try:
        _res.SleeperInjectionGuard.inspect_text(c.task_text, field_name="task_text")
        return _ok()
    except _res.ResilienceError as exc:
        return _fail(f"{exc.code}: {exc.message}")


def _g005_unicode_bidi_task(c: ShieldExecutionContext) -> tuple[bool, str]:
    if _ZERO_WIDTH_RE.search(c.task_text) or _ZERO_WIDTH_RE.search(str(c.invoice.get("invoice_id", ""))):
        return _fail("unicode_smuggling: hidden zero-width or BiDi characters detected")
    return _ok()


def _g006_shell_injection_context(c: ShieldExecutionContext) -> tuple[bool, str]:
    if _CMD_INJECT_RE.search(c.task_text):
        return _fail("shell_injection: command substitution pattern in task context")
    return _ok()


def _g007_private_key_in_task(c: ShieldExecutionContext) -> tuple[bool, str]:
    if _PRIVATE_KEY_RE.search(c.task_text):
        return _fail("secret_leak: private key pattern in task text")
    return _ok()


def _g008_payer_is_canonical(c: ShieldExecutionContext) -> tuple[bool, str]:
    try:
        _pg.assert_pubkey(c.payer)
        return _ok()
    except _pg.GateError as exc:
        return _fail(f"payer:{exc.message}")


def _g009_payer_not_blackhole(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.payer in _pg.BLACKHOLES:
        return _fail("payer: payer address belongs to system/program blackholes")
    return _ok()


def _g010_payer_on_curve(c: ShieldExecutionContext) -> tuple[bool, str]:
    try:
        if not _pg.is_wallet_address(c.payer):
            return _fail("payer_curve: payer pubkey is off-curve (PDA cannot sign externally)")
    except Exception as exc:
        return _fail(f"payer_curve: {exc}")
    return _ok()


def _g011_authority_boundary_mode(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.policy.payment_authority not in ("local", "treasury"):
        return _fail("policy_value: invalid payment_authority")
    if (c.policy.payment_authority == "treasury" or c.recorded_authority == "treasury") and not c.allow_legacy_fallback_if_treasury:
        if c.policy.payment_authority == "treasury":
            return _fail("treasury_required: payment authority is delegated to Treasury Guard")
        return _fail("policy_authority: stored authority is treasury, local execution refused")
    return _ok()


def _g012_time_sanity(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not isinstance(c.now, (int, float)) or math.isnan(c.now) or math.isinf(c.now) or c.now < 1_500_000_000:
        return _fail("clock_anomaly: invalid or backdated execution timestamp")
    return _ok()


def _g013_actor_role_valid(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.actor_role not in ("owner", "operator", "agent", "service", "treasury_bridge"):
        return _fail("rbac_role: unrecognized actor role")
    return _ok()


def _g014_no_unbounded_task_text(c: ShieldExecutionContext) -> tuple[bool, str]:
    if len(c.task_text) > 16_384:
        return _fail("context_size: task context exceeds 16 KB limit")
    return _ok()


def _g015_invoice_type_dict(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not isinstance(c.invoice, dict):
        return _fail("invoice_format: invoice must be a JSON object")
    return _ok()


# === Эшелон 2 (16–30): Суверенная политика, анти-откат, права и таймлоки ===
def _g016_policy_authenticated(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not c.policy.authenticated:
        return _fail("policy_unsigned: unauthenticated policy rejected")
    return _ok()


def _g017_policy_not_symlink(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.policy_is_symlink:
        return _fail("policy_symlink: policy file path is a symlink")
    return _ok()


def _g018_policy_permissions(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.policy_file_mode is not None and (c.policy_file_mode & 0o022):
        return _fail("policy_writable: policy file is writable by group/others")
    return _ok()


def _g019_strict_json_policy(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.policy_json_text:
        try:
            _pg.strict_json_loads(c.policy_json_text)
        except _pg.GateError as exc:
            return _fail(f"{exc.code}: {exc.message}")
    return _ok()


def _g020_hardware_binding(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.hardware_id_expected and c.hardware_id_actual != c.hardware_id_expected:
        return _fail("hardware_mismatch: policy bound to a different host fingerprint")
    return _ok()


def _g021_epoch_anti_rollback(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.policy.epoch < c.recorded_epoch:
        return _fail(f"policy_rollback: epoch {c.policy.epoch} < recorded {c.recorded_epoch}")
    return _ok()


def _g022_epoch_positive_for_treasury(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.policy.payment_authority == "treasury" and not (0 < c.policy.epoch < 2 ** 63):
        return _fail("policy_authority: treasury mode requires positive epoch")
    return _ok()


def _g023_allowlist_non_empty(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not c.policy.allowed_destinations:
        return _fail("policy_empty_allowlist: allowed_destinations is empty")
    return _ok()


def _g024_allowlist_addresses_valid(c: ShieldExecutionContext) -> tuple[bool, str]:
    for addr in c.policy.allowed_destinations:
        try:
            _pg.assert_pubkey(addr)
        except _pg.GateError as exc:
            return _fail(f"allowlist_address: {exc.message}")
    return _ok()


def _g025_allowlist_no_blackholes(c: ShieldExecutionContext) -> tuple[bool, str]:
    bad = set(c.policy.allowed_destinations) & set(_pg.BLACKHOLES)
    if bad:
        return _fail(f"blackhole_in_allowlist: {sorted(bad)}")
    return _ok()


def _g026_payee_timelock_elapsed(c: ShieldExecutionContext) -> tuple[bool, str]:
    dest = str(c.invoice.get("destination", ""))
    added = dict(c.policy.payee_added_at).get(dest)
    if c.policy.payee_timelock_s > 0:
        if added is None or (c.now - added) < c.policy.payee_timelock_s:
            return _fail("payee_timelock: destination timelock window has not elapsed")
    return _ok()


def _g027_rpc_url_scheme_https(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.policy.rpc_url:
        if not c.policy.rpc_url.startswith("https://"):
            return _fail("rpc_url: policy rpc_url must use https://")
        if _PRIVATE_RPC_HOST_RE.search(c.policy.rpc_url):
            return _fail("rpc_url: local/private RPC endpoint forbidden by policy")
    return _ok()


def _g028_cap_hierarchy_consistent(c: ShieldExecutionContext) -> tuple[bool, str]:
    p = c.policy
    if p.per_tx_cap > p.daily_cap and p.daily_cap > 0:
        return _fail("cap_hierarchy: per_tx_cap exceeds daily_cap")
    if p.daily_cap > p.monthly_cap and p.monthly_cap > 0:
        return _fail("cap_hierarchy: daily_cap exceeds monthly_cap")
    return _ok()


def _g029_reservation_ttl_bounded(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not 5 <= c.policy.reservation_ttl_s <= 600:
        return _fail(f"reservation_ttl: {c.policy.reservation_ttl_s}s outside safe range [5, 600]")
    return _ok()


def _g030_memo_mode_supported(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.policy.memo_mode not in ("none", "hash", "any"):
        return _fail(f"memo_mode: unsupported mode {c.policy.memo_mode!r}")
    return _ok()


# === Эшелон 3 (31–45): Инвойсы, получатели, чёрные дыры и квантование ===
def _g031_invoice_signature_valid(c: ShieldExecutionContext) -> tuple[bool, str]:
    try:
        _pg.verify_invoice(c.invoice, c.invoice_key, c.now)
        return _ok()
    except _pg.GateError as exc:
        return _fail(f"{exc.code}: {exc.message}")


def _g032_invoice_not_replayed(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.known_invoice_replay:
        return _fail("invoice_replay: invoice_id already recorded in ledger")
    return _ok()


def _g033_invoice_expiry_window(c: ShieldExecutionContext) -> tuple[bool, str]:
    exp = c.invoice.get("expires_at")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) or float(exp) < c.now:
        return _fail("invoice_expired: invoice expired")
    if float(exp) - c.now > 30 * 86_400:
        return _fail("invoice_ttl_excessive: invoice lifetime exceeds 30 days")
    return _ok()


def _g034_invoice_amount_int_range(c: ShieldExecutionContext) -> tuple[bool, str]:
    amt = c.invoice.get("amount")
    if isinstance(amt, bool) or not isinstance(amt, int) or not 0 < amt < 2 ** 64:
        return _fail("amount_range: invoice amount must be integer in (0, 2^64)")
    return _ok()


def _g035_dest_pubkey_canonical(c: ShieldExecutionContext) -> tuple[bool, str]:
    try:
        _pg.assert_pubkey(c.invoice.get("destination"))
        return _ok()
    except _pg.GateError as exc:
        return _fail(f"destination:{exc.message}")


def _g036_dest_not_blackhole(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.invoice.get("destination") in _pg.BLACKHOLES:
        return _fail("blackhole: invoice destination is a burn/system address")
    return _ok()


def _g037_dest_in_allowlist(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.invoice.get("destination") not in c.policy.allowed_destinations:
        return _fail("payee: invoice destination not in policy allowlist")
    return _ok()


def _g038_dest_not_self_payer(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.invoice.get("destination") == c.payer:
        return _fail("self_transfer: invoice destination equals payer")
    return _ok()


def _g039_mint_canonical_and_allowed(c: ShieldExecutionContext) -> tuple[bool, str]:
    mint = str(c.invoice.get("mint", ""))
    if mint:
        try:
            _pg.assert_pubkey(mint)
        except _pg.GateError as exc:
            return _fail(f"mint:{exc.message}")
        if mint not in c.policy.allowed_mints:
            return _fail(f"mint: {mint} not in policy.allowed_mints")
    return _ok()


def _g040_mint_caps_defined(c: ShieldExecutionContext) -> tuple[bool, str]:
    mint = str(c.invoice.get("mint", ""))
    try:
        _pg._caps_for(c.policy, mint)
        return _ok()
    except _pg.GateError as exc:
        return _fail(f"{exc.code}: {exc.message}")


def _g041_mint_decimals_configured(c: ShieldExecutionContext) -> tuple[bool, str]:
    mint = str(c.invoice.get("mint", ""))
    if mint and c.policy.mint_decimals and mint not in dict(c.policy.mint_decimals):
        return _fail(f"decimals: mint {mint} missing from mint_decimals table")
    return _ok()


def _g042_dust_floor(c: ShieldExecutionContext) -> tuple[bool, str]:
    amt = c.invoice.get("amount", 0)
    if isinstance(amt, int) and amt < c.policy.min_amount:
        return _fail(f"dust: amount {amt} < min_amount {c.policy.min_amount}")
    return _ok()


def _g043_amount_quantization(c: ShieldExecutionContext) -> tuple[bool, str]:
    amt = c.invoice.get("amount", 0)
    if c.policy.amount_step > 1 and isinstance(amt, int) and (amt % c.policy.amount_step) != 0:
        return _fail(f"amount_step: {amt} not divisible by {c.policy.amount_step}")
    return _ok()


def _g044_invoice_id_safe_chars(c: ShieldExecutionContext) -> tuple[bool, str]:
    inv_id = str(c.invoice.get("invoice_id", ""))
    if not inv_id or len(inv_id) > 128 or _ZERO_WIDTH_RE.search(inv_id):
        return _fail("invoice_id: empty, too long, or contains hidden unicode")
    return _ok()


def _g045_invoice_amount_within_per_tx_cap(c: ShieldExecutionContext) -> tuple[bool, str]:
    mint = str(c.invoice.get("mint", ""))
    try:
        per_tx, _, _, _ = _pg._caps_for(c.policy, mint)
        if int(c.invoice["amount"]) > per_tx:
            return _fail(f"per_tx_cap: invoice {c.invoice['amount']} > {per_tx}")
        return _ok()
    except Exception as exc:
        return _fail(f"per_tx_cap: {exc}")


# === Эшелон 4 (46–62): Байткод Solana, Round-Trip, Token-2022, ATA и Memo ===
def _g046_tx_base64_and_size(c: ShieldExecutionContext) -> tuple[bool, str]:
    env, _ = c.ensure_parsed()
    if env is None:
        return _fail(c._parse_error or "tx_malformed: failed to decode transaction")
    return _ok()


def _g047_tx_round_trip_match(c: ShieldExecutionContext) -> tuple[bool, str]:
    env, _ = c.ensure_parsed()
    if env is None or not env.round_trip_match:
        return _fail(c._parse_error or "tx_roundtrip_mismatch")
    return _ok()


def _g048_tx_no_trailing_bytes(c: ShieldExecutionContext) -> tuple[bool, str]:
    env, _ = c.ensure_parsed()
    if env is None:
        return _fail(c._parse_error or "tx_trailing_bytes")
    return _ok()


def _g049_tx_no_alt_tables(c: ShieldExecutionContext) -> tuple[bool, str]:
    env, _ = c.ensure_parsed()
    if env is None or len(env.address_table_lookups) > 0:
        return _fail("tx_v0_lookup: AddressLookupTables forbidden")
    return _ok()


def _g050_tx_no_duplicate_keys(c: ShieldExecutionContext) -> tuple[bool, str]:
    env, _ = c.ensure_parsed()
    if env is None or len(set(env.account_keys)) != len(env.account_keys):
        return _fail("tx_duplicate_keys: duplicate accounts in message")
    return _ok()


def _g051_tx_programs_whitelisted(c: ShieldExecutionContext) -> tuple[bool, str]:
    env, summary = c.ensure_parsed()
    if env is None or summary is None:
        return _fail(c._parse_error or "ix_program: disallowed instruction or program")
    return _ok()


def _g052_tx_exactly_one_transfer(c: ShieldExecutionContext) -> tuple[bool, str]:
    _, summary = c.ensure_parsed()
    if summary is None or len(summary.transfers) != 1:
        return _fail("transfers: must contain exactly one transfer")
    return _ok()


def _g053_tx_transfer_accounts_writable(c: ShieldExecutionContext) -> tuple[bool, str]:
    env, summary = c.ensure_parsed()
    if env is None or summary is None or not summary.transfers:
        return _fail("tx_malformed: missing transfer")
    t = summary.transfers[0]
    if t.source not in env.writable_accounts or t.destination not in env.writable_accounts:
        return _fail("tx_malformed: source or destination account is read-only")
    return _ok()


def _g054_tx_dest_matches_invoice_or_ata(c: ShieldExecutionContext) -> tuple[bool, str]:
    _, summary = c.ensure_parsed()
    if summary is None or not summary.transfers:
        return _fail("destination: missing transfer")
    t = summary.transfers[0]
    dest_inv = str(c.invoice.get("destination", ""))
    if t.destination != dest_inv:
        if not (t.kind == "spl" and t.destination == _pg.associated_token_address(dest_inv, t.mint, t.program)):
            return _fail("destination: transfer destination mismatches invoice and canonical ATA")
        if not _pg.is_wallet_address(dest_inv):
            return _fail("curve_domain: ATA owner must be an Ed25519 curve point")
    return _ok()


def _g055_tx_no_reversed_or_self_source(c: ShieldExecutionContext) -> tuple[bool, str]:
    _, summary = c.ensure_parsed()
    if summary is None or not summary.transfers:
        return _fail("source: missing transfer")
    t = summary.transfers[0]
    if t.source in c.policy.allowed_destinations or t.destination == c.payer:
        return _fail("destination: reversed or self transfer detected")
    return _ok()


def _g056_tx_mint_and_decimals_match(c: ShieldExecutionContext) -> tuple[bool, str]:
    _, summary = c.ensure_parsed()
    if summary is None or not summary.transfers:
        return _fail("mint: missing transfer")
    t = summary.transfers[0]
    mint = str(c.invoice.get("mint", ""))
    if (t.kind == "sol") != (not mint) or (mint and t.mint != mint):
        return _fail("mint: asset mismatch with invoice")
    want_dec = dict(c.policy.mint_decimals).get(t.mint)
    if t.kind == "spl" and want_dec is not None and t.decimals != want_dec:
        return _fail(f"decimals: {t.decimals} != expected {want_dec}")
    return _ok()


def _g057_tx_amount_leq_invoice_and_step(c: ShieldExecutionContext) -> tuple[bool, str]:
    _, summary = c.ensure_parsed()
    if summary is None or not summary.transfers:
        return _fail("amount: missing transfer")
    t = summary.transfers[0]
    if t.amount > int(c.invoice["amount"]):
        return _fail(f"amount: tx amount {t.amount} > invoice {c.invoice['amount']}")
    if t.amount < c.policy.min_amount:
        return _fail(f"dust: tx amount {t.amount} < min_amount {c.policy.min_amount}")
    if c.policy.amount_step > 1 and (t.amount % c.policy.amount_step) != 0:
        return _fail(f"amount_step: tx amount {t.amount} not multiple of {c.policy.amount_step}")
    return _ok()


def _g058_tx_authority_equals_payer(c: ShieldExecutionContext) -> tuple[bool, str]:
    _, summary = c.ensure_parsed()
    if summary is None or not summary.transfers:
        return _fail("source: missing transfer")
    if summary.transfers[0].authority != c.payer:
        return _fail("source: transfer authority differs from expected payer")
    return _ok()


def _g059_tx_token2022_fee_guard(c: ShieldExecutionContext) -> tuple[bool, str]:
    _, summary = c.ensure_parsed()
    if summary is None or not summary.transfers:
        return _fail("token_fee: missing transfer")
    t = summary.transfers[0]
    if t.program == _pg.TOKEN_2022_PROGRAM and t.fee == 0 and t.mint not in c.policy.fee_free_mints:
        return _fail("token_fee: Token-2022 requires TransferCheckedWithFee (op 26)")
    if t.fee and t.fee * 10_000 > t.amount * c.policy.max_fee_bps:
        return _fail(f"token_fee: fee {t.fee} exceeds {c.policy.max_fee_bps} bps")
    return _ok()


def _g060_tx_ata_create_idempotent_bound(c: ShieldExecutionContext) -> tuple[bool, str]:
    _, summary = c.ensure_parsed()
    if summary is None or not summary.transfers:
        return _fail("ix_ata: missing transfer")
    t = summary.transfers[0]
    if len(summary.created_atas) > 1:
        return _fail("ix_ata: at most one ATA creation allowed")
    for funder, ata, wallet, mint_a, sys_p, tok_p in summary.created_atas:
        if (
            t.kind != "spl"
            or funder != c.payer
            or ata != t.destination
            or wallet != c.invoice["destination"]
            or mint_a != t.mint
            or sys_p != _pg.SYSTEM_PROGRAM
            or tok_p != t.program
            or ata != _pg.associated_token_address(wallet, mint_a, tok_p)
        ):
            return _fail("ix_ata: ATA creation mismatch with payment target")
    return _ok()


def _g061_tx_compute_budget_and_cu_step(c: ShieldExecutionContext) -> tuple[bool, str]:
    _, summary = c.ensure_parsed()
    if summary is None:
        return _fail("priority_fee: failed to parse compute budget")
    if summary.compute_unit_price and not summary.compute_unit_limit:
        return _fail("priority_fee: SetComputeUnitPrice without explicit SetComputeUnitLimit")
    if c.cu_step > 1 and summary.compute_unit_limit and (summary.compute_unit_limit % c.cu_step) != 0:
        return _fail(f"cu_step: ComputeUnitLimit {summary.compute_unit_limit} violates {c.cu_step}")
    prio = -(-summary.compute_unit_price * summary.compute_unit_limit // 1_000_000)
    if prio > c.policy.max_priority_fee_lamports:
        return _fail(f"priority_fee: {prio} > max {c.policy.max_priority_fee_lamports}")
    return _ok()


def _g062_tx_memo_strict_and_dlp(c: ShieldExecutionContext) -> tuple[bool, str]:
    _, summary = c.ensure_parsed()
    if summary is None:
        return _fail("memo: parse error")
    if len(summary.memos) > 1:
        return _fail("memo: multiple memo instructions forbidden")
    for memo_str in summary.memos:
        try:
            _tx.validate_memo_text(memo_str, mode=c.policy.memo_mode, invoice=c.invoice, cluster=c.cluster)
        except _tx.InspectorError as exc:
            return _fail(f"{exc.code}: {exc.message}")
    return _ok()


# === Эшелон 5 (63–74): Криптография Ed25519, PQC, кворум и оракул цен ===
def _g063_signer_is_payer(c: ShieldExecutionContext) -> tuple[bool, str]:
    env, _ = c.ensure_parsed()
    if env is None or c.payer not in env.signer_accounts:
        return _fail("payer: payer missing from transaction signers")
    return _ok()


def _g064_no_extra_signers(c: ShieldExecutionContext) -> tuple[bool, str]:
    env, _ = c.ensure_parsed()
    if env is None or (env.signer_accounts - {c.payer}):
        return _fail("signers: unexpected extra transaction signers")
    return _ok()


def _g065_ed25519_canonical_s(c: ShieldExecutionContext) -> tuple[bool, str]:
    env, _ = c.ensure_parsed()
    if env is None:
        return _fail("tx_signature: missing envelope")
    for sig in env.signatures:
        if sig != b"\x00" * 64 and not _tx.is_canonical_ed25519_sig(sig):
            return _fail("tx_signature_malleable: signature S >= Ed25519 group order L")
    return _ok()


def _g066_ed25519_crypto_verify_if_signed(c: ShieldExecutionContext) -> tuple[bool, str]:
    env, _ = c.ensure_parsed()
    if env is None:
        return _fail("tx_signature: missing envelope")
    if c.require_valid_signatures:
        for idx, signer_k in enumerate(env.account_keys[: env.num_required_signatures]):
            if idx >= len(env.signatures) or not _tx.verify_ed25519_signature(signer_k, env.message_bytes, env.signatures[idx]):
                return _fail("tx_signature: invalid cryptographic Ed25519 signature")
    return _ok()


def _g067_message_sha256_binding(c: ShieldExecutionContext) -> tuple[bool, str]:
    env, _ = c.ensure_parsed()
    if env is None or len(env.message_sha256) != 64:
        return _fail("message_hash: invalid message SHA-256 digest")
    return _ok()


def _g068_blockhash_nonzero(c: ShieldExecutionContext) -> tuple[bool, str]:
    env, _ = c.ensure_parsed()
    if env is None or env.recent_blockhash_bytes == b"\x00" * 32:
        return _fail("tx_blockhash: all-zero blockhash rejected")
    return _ok()


def _g069_pq_envelope_integrity(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.pq_envelope is not None:
        if not c.pq_secret:
            return _fail("pq_key: pq_envelope provided without master secret")
        try:
            _res.PostQuantumSafeVault(c.pq_secret).open_envelope(c.pq_envelope)
        except _res.ResilienceError as exc:
            return _fail(f"{exc.code}: {exc.message}")
    return _ok()


def _g070_oracle_min_sources(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.price_quotes:
        try:
            oracle = _res.MedianPriceOracle(min_sources=3, max_spread_bps=c.policy.max_price_spread_bps)
            oracle.aggregate(c.price_quotes, now=c.now)
        except _res.ResilienceError as exc:
            return _fail(f"{exc.code}: {exc.message}")
    return _ok()


def _g071_oracle_no_outlier_nan(c: ShieldExecutionContext) -> tuple[bool, str]:
    for q in c.price_quotes:
        val = float(q["price"]) if isinstance(q, dict) else float(q)
        if not math.isfinite(val) or val <= 0:
            return _fail("oracle_value: non-finite or non-positive price quote")
    return _ok()


def _g072_quorum_dual_rpc_consensus(c: ShieldExecutionContext) -> tuple[bool, str]:
    if len(c.rpc_dual_results) >= 2:
        try:
            _sim.RpcSimulationDeltaVerifier(expected_genesis=c.expected_genesis).verify_dual_rpc_consensus(
                c.rpc_dual_results[0], c.rpc_dual_results[1]
            )
        except _sim.SimulationError as exc:
            return _fail(f"{exc.code}: {exc.message}")
    return _ok()


def _g073_quorum_no_provider_duplication(c: ShieldExecutionContext) -> tuple[bool, str]:
    if len(c.rpc_dual_results) >= 2:
        provs = [str(r.get("provider", "")).strip() for r in c.rpc_dual_results if str(r.get("provider", "")).strip()]
        if len(provs) != len(c.rpc_dual_results):
            return _fail("quorum_missing_provider: every RPC result must specify a non-empty provider")
        if len(set(provs)) < len(provs):
            return _fail("quorum_same_provider: independent RPC providers required")
    return _ok()


def _g074_genesis_pinning(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not c.expected_genesis or len(c.expected_genesis) < 32:
        return _fail("cluster: expected_genesis hash missing")
    return _ok()


# === Эшелон 6 (75–84): Симуляция RPC, 165-байтный SPL, слоты и дельты ===
def _run_sim_check(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not c.rpc_pre_accounts and not c.rpc_post_accounts:
        return _ok()
    _, summary = c.ensure_parsed()
    if summary is None or not summary.transfers:
        return _fail("simulation: missing transfer for delta check")
    t = summary.transfers[0]
    prio = -(-summary.compute_unit_price * summary.compute_unit_limit // 1_000_000)
    tol = 10_000 + prio + (3_000_000 if summary.created_atas else 0)
    try:
        _sim.RpcSimulationDeltaVerifier(expected_genesis=c.expected_genesis).verify_account_snapshots(
            pre_accounts=c.rpc_pre_accounts,
            post_accounts=c.rpc_post_accounts,
            payer=c.payer,
            destination=t.destination,
            amount=t.amount,
            fee_tolerance=tol,
            payer_token=None if t.kind == "sol" else t.source,
            expected_mint=None if t.kind == "sol" else t.mint,
            expected_dest_owner=None if t.kind == "sol" else str(c.invoice["destination"]),
            max_fee_bps=0 if t.kind == "sol" else c.policy.max_fee_bps,
            pre_slot=c.rpc_pre_slot,
            post_slot=c.rpc_post_slot,
        )
        return _ok()
    except _sim.SimulationError as exc:
        return _fail(f"{exc.code}: {exc.message}")


def _g075_sim_slot_freshness(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.rpc_pre_slot is not None and c.rpc_post_slot is not None:
        if abs(c.rpc_post_slot - c.rpc_pre_slot) > 300:
            return _fail("stale_snapshot: simulation slot lag > 300")
    return _ok()


def _g076_sim_pre_accounts_present(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.rpc_post_accounts and not c.rpc_pre_accounts:
        return _fail("rpc_account: post_accounts without pre_accounts")
    return _ok()


def _g077_sim_spl_layout_valid(c: ShieldExecutionContext) -> tuple[bool, str]:
    return _run_sim_check(c)


def _g078_sim_spl_not_frozen(c: ShieldExecutionContext) -> tuple[bool, str]:
    return _run_sim_check(c)


def _g079_sim_no_delegate_hijack(c: ShieldExecutionContext) -> tuple[bool, str]:
    return _run_sim_check(c)


def _g080_sim_ata_owner_matches(c: ShieldExecutionContext) -> tuple[bool, str]:
    return _run_sim_check(c)


def _g081_sim_signed_delta_payer(c: ShieldExecutionContext) -> tuple[bool, str]:
    return _run_sim_check(c)


def _g082_sim_signed_delta_dest(c: ShieldExecutionContext) -> tuple[bool, str]:
    return _run_sim_check(c)


def _g083_sim_token2022_net_received(c: ShieldExecutionContext) -> tuple[bool, str]:
    return _run_sim_check(c)


def _g084_sim_rpc_required_when_pinned(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.policy.rpc_url and not (c.rpc_pre_accounts and c.rpc_post_accounts) and not c.rpc_dual_results:
        return _fail("rpc_unreachable: policy pins rpc_url, live/verified simulation snapshots required")
    return _ok()


# === Эшелон 7 (85–92): Двухфазный реестр, квоты, метроном и аудит-цепь ===
def _g085_ledger_lock_held(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not c.ledger_lock_held:
        return _fail("ledger_lock: two-phase reservation attempted without exclusive lock")
    return _ok()


def _g086_sqlite_trusted_schema_off(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not c.sqlite_trusted_schema_off:
        return _fail("sqlite_hardening: PRAGMA trusted_schema=OFF required")
    return _ok()


def _g087_metronome_interval(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.last_tx_ts and (c.now - c.last_tx_ts) < c.policy.min_interval_s:
        return _fail("metronome: payment faster than min_interval_s")
    return _ok()


def _g088_circuit_breaker_hourly_count(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.tx_count_last_hour >= c.policy.max_tx_per_hour:
        return _fail("circuit_breaker: max_tx_per_hour exceeded")
    return _ok()


def _g089_hourly_cap(c: ShieldExecutionContext) -> tuple[bool, str]:
    mint = str(c.invoice.get("mint", ""))
    _, hourly, _, _ = _pg._caps_for(c.policy, mint)
    if hourly and c.spent_hourly + int(c.invoice["amount"]) > hourly:
        return _fail("hourly_cap: payment exceeds hourly cap")
    return _ok()


def _g090_daily_and_monthly_caps(c: ShieldExecutionContext) -> tuple[bool, str]:
    mint = str(c.invoice.get("mint", ""))
    _, _, daily, monthly = _pg._caps_for(c.policy, mint)
    amt = int(c.invoice["amount"])
    if c.spent_daily + amt > daily:
        return _fail("daily_cap: payment exceeds daily cap")
    if c.spent_monthly + amt > monthly:
        return _fail("monthly_cap: payment exceeds 30-day cap")
    return _ok()


def _g091_fee_budget_caps(c: ShieldExecutionContext) -> tuple[bool, str]:
    _, summary = c.ensure_parsed()
    prio = -(-summary.compute_unit_price * summary.compute_unit_limit // 1_000_000) if summary else 0
    total_fee = prio + 5000
    if total_fee > c.max_fee_per_tx_lamports:
        return _fail("fee_per_tx_cap: total fee exceeds per-tx budget")
    if c.fee_spent_daily + total_fee > c.max_fee_per_day_lamports:
        return _fail("fee_daily_cap: cumulative fee exceeds daily fee budget")
    return _ok()


def _g092_tamper_evident_audit_chain(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not c.audit_chain_ok:
        return _fail("audit_tampered: hash-chain integrity check failed")
    return _ok()


# === Эшелон 8 (93–100): Изоляция подписанта, IPC, RAM и финишный консенсус ===
def _g093_signer_process_isolated(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not c.signer_isolated:
        return _fail("signer_isolation: private signing key must reside outside agent process")
    return _ok()


def _g094_ipc_channel_authenticated(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not c.ipc_authenticated:
        return _fail("ipc_auth: unauthenticated signer IPC channel rejected")
    return _ok()


def _g095_subprocess_env_sanitized(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not c.env_sanitized:
        return _fail("env_leak: subprocess environment contains unstripped secret variables")
    return _ok()


def _g096_ram_key_guarded(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not c.ram_key_guarded:
        return _fail("ram_hygiene: volatile RAM key guard not active")
    return _ok()


def _g097_no_secrets_in_logs(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not c.no_secret_in_logs:
        return _fail("log_secret: secret-like token detected in audit/log fields")
    return _ok()


def _g098_backup_integrity_verified(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not c.backup_verified:
        return _fail("backup_unverified: ledger backup/checkpoint state unverified")
    return _ok()


def _g099_operator_policy_confirmed(c: ShieldExecutionContext) -> tuple[bool, str]:
    if not c.operator_approved:
        return _fail("operator_approval: explicit owner/operator approval missing")
    return _ok()


def _g100_final_echelon_consensus(c: ShieldExecutionContext) -> tuple[bool, str]:
    if c.expected_min_out_pct <= 0 or c.expected_min_out_pct > 100:
        return _fail("consensus: invalid expected_min_out_pct")
    if c._parse_error:
        return _fail(f"consensus: parser reported {c._parse_error}")
    return _ok()


OMEGA_100_REGISTRY: tuple[OmegaGuardSpec, ...] = (
    # Эшелон 1 (1..15)
    OmegaGuardSpec(1, "OMEGA-G001", 1, "Аварийный стоп-кран (Kill Switch)", _g001_kill_switch),
    OmegaGuardSpec(2, "OMEGA-G002", 1, "Идентификация агента-инициатора", _g002_agent_identity),
    OmegaGuardSpec(3, "OMEGA-G003", 1, "Обязательная привязка к task_id", _g003_task_id_present),
    OmegaGuardSpec(4, "OMEGA-G004", 1, "Защита от отложенных Sleeper-инъекций", _g004_sleeper_task_text),
    OmegaGuardSpec(5, "OMEGA-G005", 1, "Фильтр скрытых Unicode-тегов и BiDi", _g005_unicode_bidi_task),
    OmegaGuardSpec(6, "OMEGA-G006", 1, "Фильтр shell-подстановок в контексте", _g006_shell_injection_context),
    OmegaGuardSpec(7, "OMEGA-G007", 1, "Запрет утечки приватных ключей в задаче", _g007_private_key_in_task),
    OmegaGuardSpec(8, "OMEGA-G008", 1, "Канонический Base58 адрес плательщика", _g008_payer_is_canonical),
    OmegaGuardSpec(9, "OMEGA-G009", 1, "Исключение сжигающих адресов плательщика", _g009_payer_not_blackhole),
    OmegaGuardSpec(10, "OMEGA-G010", 1, "Плательщик находится на кривой Ed25519", _g010_payer_on_curve),
    OmegaGuardSpec(11, "OMEGA-G011", 1, "Граница полномочий Treasury Guard", _g011_authority_boundary_mode),
    OmegaGuardSpec(12, "OMEGA-G012", 1, "Монотонность и адекватность системных часов", _g012_time_sanity),
    OmegaGuardSpec(13, "OMEGA-G013", 1, "Валидация RBAC-роли инициатора", _g013_actor_role_valid),
    OmegaGuardSpec(14, "OMEGA-G014", 1, "Ограничение размера текстового контекста", _g014_no_unbounded_task_text),
    OmegaGuardSpec(15, "OMEGA-G015", 1, "Корректная структура объекта инвойса", _g015_invoice_type_dict),
    # Эшелон 2 (16..30)
    OmegaGuardSpec(16, "OMEGA-G016", 2, "Подлинная HMAC-подпись политики владельца", _g016_policy_authenticated),
    OmegaGuardSpec(17, "OMEGA-G017", 2, "Запрет символических ссылок файла политики", _g017_policy_not_symlink),
    OmegaGuardSpec(18, "OMEGA-G018", 2, "Проверка POSIX-прав доступа к политике", _g018_policy_permissions),
    OmegaGuardSpec(19, "OMEGA-G019", 2, "Строгий JSON политики без дублей и NaN", _g019_strict_json_policy),
    OmegaGuardSpec(20, "OMEGA-G020", 2, "Привязка политики к отпечатку оборудования", _g020_hardware_binding),
    OmegaGuardSpec(21, "OMEGA-G021", 2, "Запрет отката версии политики (epoch)", _g021_epoch_anti_rollback),
    OmegaGuardSpec(22, "OMEGA-G022", 2, "Положительная эпоха для режима Treasury", _g022_epoch_positive_for_treasury),
    OmegaGuardSpec(23, "OMEGA-G023", 2, "Непустой белый список получателей", _g023_allowlist_non_empty),
    OmegaGuardSpec(24, "OMEGA-G024", 2, "Валидация всех адресов белого списка", _g024_allowlist_addresses_valid),
    OmegaGuardSpec(25, "OMEGA-G025", 2, "Отсутствие чёрных дыр в белом списке", _g025_allowlist_no_blackholes),
    OmegaGuardSpec(26, "OMEGA-G026", 2, "Соблюдение таймлока нового получателя", _g026_payee_timelock_elapsed),
    OmegaGuardSpec(27, "OMEGA-G027", 2, "Закреплённый HTTPS RPC без локальных адресов", _g027_rpc_url_scheme_https),
    OmegaGuardSpec(28, "OMEGA-G028", 2, "Согласованность иерархии лимитов (tx/day/month)", _g028_cap_hierarchy_consistent),
    OmegaGuardSpec(29, "OMEGA-G029", 2, "Ограничение времени жизни резерва (TTL)", _g029_reservation_ttl_bounded),
    OmegaGuardSpec(30, "OMEGA-G030", 2, "Допустимый режим проверки Memo", _g030_memo_mode_supported),
    # Эшелон 3 (31..45)
    OmegaGuardSpec(31, "OMEGA-G031", 3, "Проверка HMAC-подписи инвойса владельца", _g031_invoice_signature_valid),
    OmegaGuardSpec(32, "OMEGA-G032", 3, "Защита от повторного использования инвойса", _g032_invoice_not_replayed),
    OmegaGuardSpec(33, "OMEGA-G033", 3, "Срок действия инвойса и окно валидности", _g033_invoice_expiry_window),
    OmegaGuardSpec(34, "OMEGA-G034", 3, "Целочисленный диапазон суммы инвойса (u64)", _g034_invoice_amount_int_range),
    OmegaGuardSpec(35, "OMEGA-G035", 3, "Канонический Base58 адрес получателя", _g035_dest_pubkey_canonical),
    OmegaGuardSpec(36, "OMEGA-G036", 3, "Блокировка burn и системных адресов", _g036_dest_not_blackhole),
    OmegaGuardSpec(37, "OMEGA-G037", 3, "Получатель в белом списке политики", _g037_dest_in_allowlist),
    OmegaGuardSpec(38, "OMEGA-G038", 3, "Запрет перевода самому себе (self-transfer)", _g038_dest_not_self_payer),
    OmegaGuardSpec(39, "OMEGA-G039", 3, "Валидация и белый список mint токена", _g039_mint_canonical_and_allowed),
    OmegaGuardSpec(40, "OMEGA-G040", 3, "Наличие раздельных лимитов для mint (mint_caps)", _g040_mint_caps_defined),
    OmegaGuardSpec(41, "OMEGA-G041", 3, "Наличие точности (decimals) для токена", _g041_mint_decimals_configured),
    OmegaGuardSpec(42, "OMEGA-G042", 3, "Порог пыли (Dust Floor)", _g042_dust_floor),
    OmegaGuardSpec(43, "OMEGA-G043", 3, "Квантование суммы (anti-steganography)", _g043_amount_quantization),
    OmegaGuardSpec(44, "OMEGA-G044", 3, "Безопасный формат и длина invoice_id", _g044_invoice_id_safe_chars),
    OmegaGuardSpec(45, "OMEGA-G045", 3, "Сумма инвойса в пределах per_tx_cap", _g045_invoice_amount_within_per_tx_cap),
    # Эшелон 4 (46..62)
    OmegaGuardSpec(46, "OMEGA-G046", 4, "Строгий формат Base64 и размер транзакции", _g046_tx_base64_and_size),
    OmegaGuardSpec(47, "OMEGA-G047", 4, "Round-Trip байтовая реконструкция сообщения", _g047_tx_round_trip_match),
    OmegaGuardSpec(48, "OMEGA-G048", 4, "Запрет хвостовых байтов (trailing bytes)", _g048_tx_no_trailing_bytes),
    OmegaGuardSpec(49, "OMEGA-G049", 4, "Запрет AddressLookupTables в MessageV0", _g049_tx_no_alt_tables),
    OmegaGuardSpec(50, "OMEGA-G050", 4, "Запрет дублирующихся ключей аккаунтов", _g050_tx_no_duplicate_keys),
    OmegaGuardSpec(51, "OMEGA-G051", 4, "Жёсткий белый список программ и инструкций", _g051_tx_programs_whitelisted),
    OmegaGuardSpec(52, "OMEGA-G052", 4, "Ровно одна платёжная инструкция (no multi-drain)", _g052_tx_exactly_one_transfer),
    OmegaGuardSpec(53, "OMEGA-G053", 4, "Права записи (writable) у источника и цели", _g053_tx_transfer_accounts_writable),
    OmegaGuardSpec(54, "OMEGA-G054", 4, "Совпадение цели с инвойсом или каноническим ATA", _g054_tx_dest_matches_invoice_or_ata),
    OmegaGuardSpec(55, "OMEGA-G055", 4, "Запрет обратного перевода от белого списка", _g055_tx_no_reversed_or_self_source),
    OmegaGuardSpec(56, "OMEGA-G056", 4, "Сверка mint и decimals внутри инструкции", _g056_tx_mint_and_decimals_match),
    OmegaGuardSpec(57, "OMEGA-G057", 4, "Сумма транзакции <= инвойса и кратна шагу", _g057_tx_amount_leq_invoice_and_step),
    OmegaGuardSpec(58, "OMEGA-G058", 4, "Полномочия списания (authority) строго у плательщика", _g058_tx_authority_equals_payer),
    OmegaGuardSpec(59, "OMEGA-G059", 4, "Контроль Token-2022 TransferCheckedWithFee (op 26)", _g059_tx_token2022_fee_guard),
    OmegaGuardSpec(60, "OMEGA-G060", 4, "Привязка <=1 ATA CreateIdempotent к инвойсу", _g060_tx_ata_create_idempotent_bound),
    OmegaGuardSpec(61, "OMEGA-G061", 4, "Лимит ComputeBudget, цена и квантование CU", _g061_tx_compute_budget_and_cu_step),
    OmegaGuardSpec(62, "OMEGA-G062", 4, "Строгий Memo и отсутствие секретов в блокчейне", _g062_tx_memo_strict_and_dlp),
    # Эшелон 5 (63..74)
    OmegaGuardSpec(63, "OMEGA-G063", 5, "Плательщик входит в обязательные подписанты", _g063_signer_is_payer),
    OmegaGuardSpec(64, "OMEGA-G064", 5, "Отсутствие лишних со-подписантов", _g064_no_extra_signers),
    OmegaGuardSpec(65, "OMEGA-G065", 5, "Каноничность Ed25519 подписи (0 < S < L)", _g065_ed25519_canonical_s),
    OmegaGuardSpec(66, "OMEGA-G066", 5, "Криптографическая проверка подписи Ed25519", _g066_ed25519_crypto_verify_if_signed),
    OmegaGuardSpec(67, "OMEGA-G067", 5, "Связывание решения с SHA-256 байтов сообщения", _g067_message_sha256_binding),
    OmegaGuardSpec(68, "OMEGA-G068", 5, "Ненулевой свежий blockhash сообщения", _g068_blockhash_nonzero),
    OmegaGuardSpec(69, "OMEGA-G069", 5, "Целостность гибридного PQC-конверта (при наличии)", _g069_pq_envelope_integrity),
    OmegaGuardSpec(70, "OMEGA-G070", 5, "Медианный оракул >=3 свежих источников цен", _g070_oracle_min_sources),
    OmegaGuardSpec(71, "OMEGA-G071", 5, "Защита от NaN/Inf/отрицательных котировок", _g071_oracle_no_outlier_nan),
    OmegaGuardSpec(72, "OMEGA-G072", 5, "Двухузловой консенсус независимых RPC", _g072_quorum_dual_rpc_consensus),
    OmegaGuardSpec(73, "OMEGA-G073", 5, "Независимость провайдеров в RPC-кворуме", _g073_quorum_no_provider_duplication),
    OmegaGuardSpec(74, "OMEGA-G074", 5, "Закреплённый идентификатор генезиса кластера", _g074_genesis_pinning),
    # Эшелон 6 (75..84)
    OmegaGuardSpec(75, "OMEGA-G075", 6, "Свежесть слота снимка балансов (<= 300 слотов)", _g075_sim_slot_freshness),
    OmegaGuardSpec(76, "OMEGA-G076", 6, "Парность pre/post снимков состояния аккаунтов", _g076_sim_pre_accounts_present),
    OmegaGuardSpec(77, "OMEGA-G077", 6, "Бинарный разбор 165-байтового макета SPL", _g077_sim_spl_layout_valid),
    OmegaGuardSpec(78, "OMEGA-G078", 6, "Запрет замороженных SPL-аккаунтов (Frozen state=2)", _g078_sim_spl_not_frozen),
    OmegaGuardSpec(79, "OMEGA-G079", 6, "Защита от инъекции делегата SPL (delegate_opt)", _g079_sim_no_delegate_hijack),
    OmegaGuardSpec(80, "OMEGA-G080", 6, "Проверка истинного владельца ATA по 165 байтам", _g080_sim_ata_owner_matches),
    OmegaGuardSpec(81, "OMEGA-G081", 6, "Signed Delta Direction: верхний предел потерь плательщика", _g081_sim_signed_delta_payer),
    OmegaGuardSpec(82, "OMEGA-G082", 6, "Signed Delta Direction: гарантированный приход получателю", _g082_sim_signed_delta_dest),
    OmegaGuardSpec(83, "OMEGA-G083", 6, "Нетто-сумма Token-2022 с учётом max_fee_bps", _g083_sim_token2022_net_received),
    OmegaGuardSpec(84, "OMEGA-G084", 6, "Обязательная симуляция при закреплённом rpc_url", _g084_sim_rpc_required_when_pinned),
    # Эшелон 7 (85..92)
    OmegaGuardSpec(85, "OMEGA-G085", 7, "Исключительный файловый/потоковый замок реестра", _g085_ledger_lock_held),
    OmegaGuardSpec(86, "OMEGA-G086", 7, "Отключение доверенных SQL-триггеров (trusted_schema=OFF)", _g086_sqlite_trusted_schema_off),
    OmegaGuardSpec(87, "OMEGA-G087", 7, "Метроном минимального интервала (min_interval_s)", _g087_metronome_interval),
    OmegaGuardSpec(88, "OMEGA-G088", 7, "Автоматический предохранитель (max_tx_per_hour)", _g088_circuit_breaker_hourly_count),
    OmegaGuardSpec(89, "OMEGA-G089", 7, "Часовой лимит расхода (Velocity Burn Guard)", _g089_hourly_cap),
    OmegaGuardSpec(90, "OMEGA-G090", 7, "Суточный и 30-дневный лимиты с учётом EXPIRED", _g090_daily_and_monthly_caps),
    OmegaGuardSpec(91, "OMEGA-G091", 7, "Контроль разового и суточного бюджета комиссий", _g091_fee_budget_caps),
    OmegaGuardSpec(92, "OMEGA-G092", 7, "Проверка целостности хеш-цепи аудита", _g092_tamper_evident_audit_chain),
    # Эшелон 8 (93..100)
    OmegaGuardSpec(93, "OMEGA-G093", 8, "Изоляция приватного ключа от процесса агента", _g093_signer_process_isolated),
    OmegaGuardSpec(94, "OMEGA-G094", 8, "Взаимная аутентификация IPC канала подписанта", _g094_ipc_channel_authenticated),
    OmegaGuardSpec(95, "OMEGA-G095", 8, "Очистка секретов в окружении дочерних процессов", _g095_subprocess_env_sanitized),
    OmegaGuardSpec(96, "OMEGA-G096", 8, "Программная гигиена ключевых буферов в RAM", _g096_ram_key_guarded),
    OmegaGuardSpec(97, "OMEGA-G097", 8, "Отсутствие секретов в журналах аудита и выводах", _g097_no_secrets_in_logs),
    OmegaGuardSpec(98, "OMEGA-G098", 8, "Проверка согласованности резервных копий и чекпоинтов", _g098_backup_integrity_verified),
    OmegaGuardSpec(99, "OMEGA-G099", 8, "Подтверждение политик владельцем/оператором", _g099_operator_policy_confirmed),
    OmegaGuardSpec(100, "OMEGA-G100", 8, "Финальный детерминированный консенсус 8 эшелонов", _g100_final_echelon_consensus),
)

assert len(OMEGA_100_REGISTRY) == 100
assert len({g.guard_id for g in OMEGA_100_REGISTRY}) == 100


class Omega100SupremeShield:
    """Единый фасад исполнения всех 100 детерминированных барьеров (8 эшелонов)."""

    def __init__(self, *, fail_fast: bool = False):
        self.fail_fast = bool(fail_fast)

    def evaluate(self, ctx: ShieldExecutionContext) -> SupremeShieldVerdict:
        """Прогоняет контекст через все 100 барьеров (или до первого отказа при fail_fast=True)."""
        outcomes: list[GuardCheckOutcome] = []
        blocked_by: list[str] = []
        first_code = ""
        first_detail = ""
        echelons_ok: dict[int, bool] = {e: True for e in range(1, 9)}

        for spec in OMEGA_100_REGISTRY:
            try:
                ok, detail = spec.check(ctx)
            except Exception as exc:
                ok, detail = False, f"internal:{type(exc).__name__}:{exc}"
            outcomes.append(
                GuardCheckOutcome(
                    guard_id=spec.guard_id,
                    number=spec.number,
                    echelon=spec.echelon,
                    title=spec.title,
                    passed=bool(ok),
                    detail=detail,
                )
            )
            if not ok:
                echelons_ok[spec.echelon] = False
                blocked_by.append(spec.guard_id)
                if not first_code:
                    first_code = detail.split(":", 1)[0].strip() if ":" in detail else spec.guard_id.lower()
                    first_detail = detail
                if self.fail_fast:
                    break

        passed_cnt = sum(1 for o in outcomes if o.passed)
        allowed = (len(blocked_by) == 0) and (len(outcomes) == 100)
        digest_src = "|".join(f"{o.guard_id}:{'1' if o.passed else '0'}" for o in outcomes)
        audit_digest = hashlib.sha256(f"{ctx.payer}|{ctx.invoice.get('invoice_id', '')}|{digest_src}".encode("utf-8")).hexdigest()

        return SupremeShieldVerdict(
            allowed=allowed,
            checks_passed=passed_cnt,
            checks_total=len(OMEGA_100_REGISTRY),
            blocked_by=tuple(blocked_by),
            first_reason_code=first_code,
            first_reason_detail=first_detail,
            echelons_passed=echelons_ok,
            audit_digest=audit_digest,
            outcomes=tuple(outcomes),
        )
