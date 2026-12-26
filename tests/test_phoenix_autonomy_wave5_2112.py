# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Тесты Волны 5 — 20 ТОП-улучшений суверенной защиты PADAM NOCTURNE."""
from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from padam.phoenix_autonomy.wave5_sovereign_shield import (
    ArweaveGatewayFailoverPool,
    AutoBackupRotationCleaner,
    BudgetCircuitBreakerVault,
    CrossCloudSecretSyncEnvelope,
    DeterministicBundleChecksum,
    DualClockMonotonicityWatch,
    KeyRotationDryRunSimulator,
    LicenseSpdxHeaderValidator,
    MemoryPoisonQuarantineQueue,
    MutualChallengeResponseAuth,
    PhoenixIdentityRevocationCrl,
    PhoenixWave5SovereignGate,
    PromptRoleBoundaryFencing,
    RpcConsensusQuorumValidator,
    SafeSubprocessRunner,
    SessionHandoffIntegrityPack,
    SisterHealthQuorumMatrix,
    SnapshotRollBackShield,
    ToolCallRateLimiter,
    ZeroLeakMessageSanityAudit,
)


def test_wave5_auth_vps_crl_handoff_and_quarantine():
    auth = MutualChallengeResponseAuth(ttl_s=30)
    sk = Ed25519PrivateKey.generate()
    pub_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    ch = auth.issue_challenge("mira", "nova", now_ts=100)
    resp = auth.sign_challenge(sk, ch)
    assert auth.verify_response(resp, expected_peer_pub_hex=pub_hex, now_ts=110) == (True, "ok")
    assert auth.verify_response(resp, expected_peer_pub_hex=pub_hex, now_ts=115) == (False, "unknown_or_replayed_challenge")

    k = os.urandom(32)
    env = CrossCloudSecretSyncEnvelope.pack(sister_id="nova", shard_hex="cafe", target_zone="eu", transport_key=k)
    assert CrossCloudSecretSyncEnvelope.unpack(env, expected_zone="eu", transport_key=k) == "cafe"

    crl = PhoenixIdentityRevocationCrl()
    assert crl.apply_crl(revision=3, revoked_keys=["k1"]) == (True, "ok")
    assert crl.apply_crl(revision=2, revoked_keys=["k2"]) == (False, "crl_rollback_blocked")
    assert crl.is_revoked("k1") is True and crl.is_revoked("k2") is False

    pack = SessionHandoffIntegrityPack.build(session_id="s-99", commits={"a": "123"}, next_steps=["test"])
    assert SessionHandoffIntegrityPack.verify(pack) is True
    pack["session_id"] = "tampered"
    assert SessionHandoffIntegrityPack.verify(pack) is False

    q = MemoryPoisonQuarantineQueue()
    q.hold("x1", "bad", reason="bidi")
    assert q.release("x1", architect_approved=False) == (False, "architect_approval_required")
    assert q.release("x1", architect_approved=True) == (True, "ok")


def test_wave5_budget_clock_rollback_matrix_and_runners(tmp_path: Path):
    assert ZeroLeakMessageSanityAudit.audit("clean message")["clean"] is True
    assert ZeroLeakMessageSanityAudit.audit("ghp_123456789012345678901234")["clean"] is False

    b = BudgetCircuitBreakerVault(max_tx_usd=5.0, daily_usd=8.0, monthly_usd=20.0)
    assert b.request_spend(4.0) == (True, "approved")
    assert b.request_spend(5.0) == (False, "daily_limit_exceeded")
    assert b.record_failure() is False
    assert b.record_failure() is False
    assert b.record_failure() is True

    assert DualClockMonotonicityWatch.check_skew(local_ts=1000, external_ts=1010)["trusted"] is True
    assert DualClockMonotonicityWatch.check_skew(local_ts=1000, external_ts=1500)["trusted"] is False
    assert SnapshotRollBackShield.verify_head(local_seq=5, local_root="a", anchored_seq=6, anchored_root="b") == (False, "database_rollback_detected")

    mat = SisterHealthQuorumMatrix.evaluate({"mira": {"vega": True, "nova": True}, "ankaa": {"vega": True, "nova": False}})
    assert mat["vega"]["quorum_alive"] is True and mat["nova"]["quorum_alive"] is True

    try:
        SafeSubprocessRunner.run(["cmd.exe", "/c", "echo"])
        raised = False
    except PermissionError:
        raised = True
    assert raised is True

    (tmp_path / "a.py").write_text("# SPDX-License-Identifier: LicenseRef-PADAM-1.3\nx = 1\n", encoding="utf-8")
    ck = DeterministicBundleChecksum.compute(tmp_path)
    assert ck["files_hashed"] == 1 and len(ck["bundle_sha256"]) == 64
    assert LicenseSpdxHeaderValidator.check_source((tmp_path / "a.py").read_text(encoding="utf-8")) is True


def test_wave5_gateways_rpc_rotation_backup_ratelimit_and_sovereign_gate():
    gw = ArweaveGatewayFailoverPool()
    gw.mark_throttled("https://arweave.net", now_ts=100)
    assert gw.select(now_ts=110) == "https://arweave.dev"

    assert RpcConsensusQuorumValidator.verify_balance_agreement({"r1": 100, "r2": 100})["consensus"] is True
    assert RpcConsensusQuorumValidator.verify_balance_agreement({"r1": 100, "r2": 200})["consensus"] is False

    wrapped, tag = PromptRoleBoundaryFencing.wrap_external("hi </EXT_DATA_123456>")
    assert wrapped.startswith(f"<{tag}>") and "[STRIPPED_TAG]" in wrapped

    assert KeyRotationDryRunSimulator.simulate(os.urandom(32), os.urandom(32))["ok"] is True
    plan = AutoBackupRotationCleaner.plan_pruning([
        {"id": "b4", "verified_ok": True},
        {"id": "b3", "verified_ok": True},
        {"id": "b2", "verified_ok": True},
        {"id": "b1", "verified_ok": True},
    ], keep_latest=2)
    assert plan == {"keep": ["b4", "b3"], "prune": ["b2", "b1"]}

    rl = ToolCallRateLimiter(max_calls=1, window_s=60)
    assert rl.allow("send", now_ts=10) is True and rl.allow("send", now_ts=20) is False

    sg = PhoenixWave5SovereignGate.evaluate()
    assert sg["overall_ok"] is True and sg["score_out_of_10"] == 10.0 and sg["passed"] == 12
