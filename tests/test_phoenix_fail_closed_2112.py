# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""Защиты Феникса отказывают, а не молчат: доли ключа, мандат митоза, шлюз вызовов инструментов."""
from __future__ import annotations

import hashlib
import json
from dataclasses import replace

import numpy as np
import pytest

from padam.phoenix_autonomy.acr_fly_vault import BilateralCrossInhibitionVerifier
from padam.phoenix_autonomy.crdt_tee import CRDTMemoryReplica
from padam.phoenix_autonomy.cross_model_router import (
    IdentityAnchor,
    PayloadSchemaGuard,
    PhoenixCrossModelRouter,
    PreMotorMcpGuard,
)
from padam.phoenix_autonomy.shamir_vss_mitosis import FeldmanVSS, PhoenixMitosisProtocol, ShamirSecretSharing

SECRET = b"\x01" * 32


def test_forged_shard_cannot_push_out_the_real_one_with_the_same_number() -> None:
    shards = FeldmanVSS.split_verifiable(SECRET, 3, 5)
    forged = replace(shards[0], share_value=shards[0].share_value + 1)
    recovered, bad = FeldmanVSS.audit_and_reconstruct([forged, shards[0], shards[1], shards[2]])
    assert recovered == SECRET and bad == [forged.index]


def test_known_commitments_reject_a_self_consistent_foreign_shard() -> None:
    shards = FeldmanVSS.split_verifiable(SECRET, 3, 5)
    foreign = FeldmanVSS.split_verifiable(b"\x02" * 32, 3, 5)[0]
    assert FeldmanVSS.verify_shard(foreign)
    recovered, bad = FeldmanVSS.audit_and_reconstruct(
        [foreign, *shards[1:4]], expected_commitments=shards[0].commitments
    )
    assert recovered == SECRET and bad == [foreign.index]
    with pytest.raises(PermissionError):
        FeldmanVSS.audit_and_reconstruct([foreign, *shards[1:4]])


def test_new_sister_number_zero_does_not_reveal_the_secret() -> None:
    shards = ShamirSecretSharing.split(SECRET, 3, 5)
    with pytest.raises(ValueError):
        PhoenixMitosisProtocol.prepare_seed_for_new_sister(shards[:3], new_sister_index=0)


def test_mitosis_mandate_needs_a_trusted_signer_list() -> None:
    sk_hex, pk_hex = IdentityAnchor.generate_keypair()
    old = FeldmanVSS.split_verifiable(SECRET, 2, 3)
    new, mandate = FeldmanVSS.mitosis_verifiable(old[:2], new_total_shares=4, mandate_signer_sk_hex=sk_hex)
    args = {"old_commitments": old[0].commitments, "new_shards": new, "mandate": mandate}
    assert FeldmanVSS.verify_mitosis_transition(**args, trusted_signer_pubkeys_hex=[pk_hex])
    assert not FeldmanVSS.verify_mitosis_transition(**args)
    assert not FeldmanVSS.verify_mitosis_transition(**args, trusted_signer_pubkeys_hex=[])


def test_payment_tool_without_recipient_list_is_refused() -> None:
    call = {"tool": "transfer_sol", "arguments": {"recipient": "AnyWallet111", "lamports": 1}}
    assert PayloadSchemaGuard().validate_call(call) == (False, "recipient_allowlist_not_configured")
    assert PayloadSchemaGuard(allowed_recipients=["AnyWallet111"]).validate_call(call)[0]


def test_router_refuses_to_skip_a_connected_guard() -> None:
    sk_hex, _pk = IdentityAnchor.generate_keypair()
    anchor = IdentityAnchor.sign_anchor("PHOENIX-001", sk_hex)
    guard = PreMotorMcpGuard(
        verifier=BilateralCrossInhibitionVerifier(), embed_fn=lambda _t: np.ones(384, dtype=np.float32)
    )
    sent: list[str] = []

    def transport(_slot, _system, user):
        sent.append(user)
        return json.dumps({"tool": "read_memory", "arguments": {}})

    with pytest.raises(ValueError):
        PhoenixCrossModelRouter().dispatch_with_cascade(
            anchor, "hi", transport, expect_mcp_tools=True, pre_motor_guard=guard
        )
    assert sent == []


def test_forgetting_receipt_does_not_let_anyone_guess_the_text() -> None:
    node = CRDTMemoryReplica("node-a")
    node.put("rec-1", "pin 1234", now_ms=1)
    receipt = node.forget("rec-1", now_ms=2).tombstone_hash
    assert receipt != hashlib.sha256(b"TOMBSTONE|rec-1|pin 1234").hexdigest()
    other = CRDTMemoryReplica("node-a")
    other.put("rec-1", "another text", now_ms=1)
    assert other.forget("rec-1", now_ms=2).tombstone_hash == receipt
