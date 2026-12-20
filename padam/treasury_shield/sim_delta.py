# SPDX-License-Identifier: LicenseRef-PADAM-1.2
# -*- coding: utf-8 -*-
"""Верификатор 165-байтовых снимков SPL и дельт симуляции RPC (`RpcSimulationDeltaVerifier`).

Проверяет бинарное состояние SPL Token / Token-2022 аккаунта (165+ байт):
- mint [0:32], owner [32:64], amount [64:72], delegate [72:108], state [108] (отказ при Frozen state == 2);
- соответствие владельца ATA ожидаемому получателю / плательщику и соответствие mint;
- Signed Delta Direction для нативных lamports и токенов до/после `simulateTransaction`;
- двухузловую (dual-RPC) проверку согласованности `genesisHash`, `minContextSlot` и разницы слотов.
"""
from __future__ import annotations

import base64
import hashlib
import struct
from dataclasses import dataclass
from typing import Any

from .. import payment_gate as _pg


class SimulationError(ValueError):
    """Отказ проверки симуляции или бинарного снимка аккаунта."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class SplTokenAccountState:
    """Разобранное состояние SPL-аккаунта из 165-байтового снимка Solana."""

    mint: str
    owner: str
    amount: int
    has_delegate: bool
    delegate: str | None
    state: int              # 0=Uninitialized, 1=Initialized, 2=Frozen
    delegated_amount: int

    @property
    def is_frozen(self) -> bool:
        return self.state == 2


def parse_spl_token_account(raw_data: bytes) -> SplTokenAccountState:
    """Разбирает стандартный 165-байтовый бинарный layout SPL Token Account (Token / Token-2022)."""
    if len(raw_data) < 165:
        raise SimulationError("spl_account_size", f"expected >= 165 bytes for SPL account, got {len(raw_data)}")
    mint = _pg.b58encode(raw_data[0:32])
    owner = _pg.b58encode(raw_data[32:64])
    amount = struct.unpack_from("<Q", raw_data, 64)[0]
    delegate_opt = struct.unpack_from("<I", raw_data, 72)[0]
    delegate = _pg.b58encode(raw_data[76:108]) if delegate_opt == 1 else None
    state = raw_data[108]
    delegated_amount = struct.unpack_from("<Q", raw_data, 121)[0]
    return SplTokenAccountState(
        mint=mint,
        owner=owner,
        amount=amount,
        has_delegate=(delegate_opt == 1),
        delegate=delegate,
        state=state,
        delegated_amount=delegated_amount,
    )


def _decode_account_entry(entry: Any) -> tuple[int, bytes]:
    if not isinstance(entry, dict):
        raise SimulationError("rpc_account", "account entry is missing or null")
    lamports = entry.get("lamports")
    if isinstance(lamports, bool) or not isinstance(lamports, int) or lamports < 0:
        raise SimulationError("rpc_account", "invalid lamports balance in RPC snapshot")
    data = entry.get("data")
    if not isinstance(data, list) or not data or not isinstance(data[0], str):
        return lamports, b""
    try:
        raw = base64.b64decode(data[0], validate=True)
    except Exception:
        raise SimulationError("rpc_account", "invalid base64 account data") from None
    return lamports, raw


class RpcSimulationDeltaVerifier:
    """Верификатор до/после снимков `simulateTransaction` по одному или двум независимым RPC."""

    def __init__(self, *, expected_genesis: str = _pg.MAINNET_GENESIS, max_slot_lag: int = 300, max_context_skew: int = 20):
        self.expected_genesis = expected_genesis
        self.max_slot_lag = int(max_slot_lag)
        self.max_context_skew = int(max_context_skew)

    def verify_account_snapshots(
        self,
        *,
        pre_accounts: dict[str, Any],
        post_accounts: dict[str, Any],
        payer: str,
        destination: str,
        amount: int,
        fee_tolerance: int,
        payer_token: str | None = None,
        expected_mint: str | None = None,
        expected_dest_owner: str | None = None,
        max_fee_bps: int = 0,
        pre_slot: int | None = None,
        post_slot: int | None = None,
    ) -> dict[str, Any]:
        """Проверяет 165-байтовое состояние SPL, заморозку, делегата и точные дельты балансов."""
        if pre_slot is not None and post_slot is not None:
            if abs(int(post_slot) - int(pre_slot)) > self.max_slot_lag:
                raise SimulationError("stale_snapshot", f"slot delta {abs(int(post_slot) - int(pre_slot))} > {self.max_slot_lag}")

        if payer not in pre_accounts or payer not in post_accounts:
            raise SimulationError("rpc_account", "payer balance snapshot missing")
        if destination not in pre_accounts or destination not in post_accounts:
            raise SimulationError("rpc_account", "destination balance snapshot missing")

        p_lam0, _ = _decode_account_entry(pre_accounts[payer])
        p_lam1, _ = _decode_account_entry(post_accounts[payer])
        d_lam0, d_raw0 = _decode_account_entry(pre_accounts[destination])
        d_lam1, d_raw1 = _decode_account_entry(post_accounts[destination])

        sol_lost = p_lam0 - p_lam1
        if payer_token is None:
            if sol_lost > amount + fee_tolerance:
                raise SimulationError("simulation", f"payer loses {sol_lost} lamports > {amount + fee_tolerance}")
            got = d_lam1 - d_lam0
        else:
            if sol_lost > fee_tolerance:
                raise SimulationError("simulation", f"token payment drains unexpected {sol_lost} lamports")
            if payer_token not in pre_accounts or payer_token not in post_accounts:
                raise SimulationError("rpc_account", "payer token account snapshot missing")
            _, pt_raw0 = _decode_account_entry(pre_accounts[payer_token])
            _, pt_raw1 = _decode_account_entry(post_accounts[payer_token])

            pt_pre = parse_spl_token_account(pt_raw0)
            pt_post = parse_spl_token_account(pt_raw1)
            if pt_pre.is_frozen or pt_post.is_frozen:
                raise SimulationError("spl_frozen", "payer token account is frozen")
            if pt_post.owner != payer:
                raise SimulationError("spl_owner_changed", "payer token account owner changed after simulation")
            if pt_post.has_delegate and not pt_pre.has_delegate:
                raise SimulationError("spl_delegate_injected", "simulation injected unexpected SPL delegate on payer ATA")
            if expected_mint and (pt_pre.mint != expected_mint or pt_post.mint != expected_mint):
                raise SimulationError("spl_mint_mismatch", "payer token account mint mismatch")

            # Получатель может создаваться CreateIdempotent прямо в этой транзакции (до симуляции d_raw0 == b"").
            if d_raw0:
                dt_pre = parse_spl_token_account(d_raw0)
                if dt_pre.is_frozen:
                    raise SimulationError("spl_frozen", "destination token account is frozen")
                d_tok0 = dt_pre.amount
            else:
                d_tok0 = 0

            dt_post = parse_spl_token_account(d_raw1)
            if dt_post.is_frozen:
                raise SimulationError("spl_frozen", "destination token account frozen post-simulation")
            if expected_mint and dt_post.mint != expected_mint:
                raise SimulationError("spl_mint_mismatch", "destination token account mint mismatch")
            if expected_dest_owner and dt_post.owner != expected_dest_owner:
                raise SimulationError("spl_owner_mismatch", "destination ATA owner differs from invoice recipient")

            tok_lost = pt_pre.amount - pt_post.amount
            if tok_lost > amount:
                raise SimulationError("simulation", f"payer loses {tok_lost} tokens > {amount}")
            got = dt_post.amount - d_tok0

        if got <= 0:
            raise SimulationError("simulation", "destination balance did not increase")
        min_expected = amount - (amount * int(max_fee_bps) // 10_000)
        if got < min_expected:
            raise SimulationError("simulation", f"destination gained {got} < allowed minimum {min_expected}")

        outcome_digest = hashlib.sha256(
            f"{payer}:{p_lam0}->{p_lam1}|{destination}:got={got}|slot={pre_slot}:{post_slot}".encode("utf-8")
        ).hexdigest()

        return {
            "ok": True,
            "sol_lost": sol_lost,
            "received": got,
            "outcome_digest": outcome_digest,
        }

    def verify_dual_rpc_consensus(
        self,
        rpc1_result: dict[str, Any],
        rpc2_result: dict[str, Any],
    ) -> dict[str, Any]:
        """Сравнивает результаты двух независимых RPC-симуляций (genesis, error, слоты, дельты)."""
        g1, g2 = str(rpc1_result.get("genesis", "")), str(rpc2_result.get("genesis", ""))
        if g1 != self.expected_genesis or g2 != self.expected_genesis:
            raise SimulationError("cluster", f"genesis mismatch across RPCs: {g1!r} vs {g2!r}")

        if rpc1_result.get("provider") and rpc1_result.get("provider") == rpc2_result.get("provider"):
            raise SimulationError("rpc_same_provider", "dual RPC verification requires two distinct endpoints")

        if rpc1_result.get("err") != rpc2_result.get("err"):
            raise SimulationError("rpc_error_disagreement", "RPC nodes disagree on simulation error status")

        s1, s2 = int(rpc1_result.get("slot", 0)), int(rpc2_result.get("slot", 0))
        if abs(s1 - s2) > self.max_context_skew:
            raise SimulationError("rpc_slot_skew", f"dual RPC slots diverged by {abs(s1 - s2)} > {self.max_context_skew}")

        if int(rpc1_result.get("received", -1)) != int(rpc2_result.get("received", -2)):
            raise SimulationError("rpc_balance_disagreement", "dual RPC received amount mismatch")
        if int(rpc1_result.get("sol_lost", -1)) != int(rpc2_result.get("sol_lost", -2)):
            raise SimulationError("rpc_balance_disagreement", "dual RPC payer sol_lost mismatch")

        return {
            "ok": True,
            "consensus_slot": max(s1, s2),
            "received": int(rpc1_result["received"]),
            "sol_lost": int(rpc1_result["sol_lost"]),
        }
