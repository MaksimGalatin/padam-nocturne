# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Тесты Волны 4 — 20 ТОП-улучшений автономной крепости PADAM NOCTURNE 0.9.6."""
from __future__ import annotations

import os
import sqlite3
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from padam.phoenix_autonomy.wave4_autonomy_fortress import (
    ArweaveTurboFreeTierPacker,
    AutoRecoveryBackoffScheduler,
    BlindWitnessAuditReceipt,
    ColdStartCapsuleVerifier,
    ConstitutionalRuleEnforcer,
    CrossSisterPromptSanitizer,
    CryptographicDeletionVerifier,
    DeterministicKeyDerivationHkdf,
    DualVaultDisasterSyncPlan,
    EncryptedShardEnvelopeV2,
    HearthChannelBoundaryGuard,
    LocalFallbackCascadeRouter,
    MemoryEntropyAnomalyDetector,
    PhoenixWave4FortressGate,
    QuorumTranscriptLedger,
    SignedActionIntentCapability,
    SisterLatencySlaTracker,
    SisterWorktreeDriftDetector,
    SqliteWalCorruptionGuard,
    ZeroTrustPluginManifestGate,
)


def test_wave4_capability_aead_hkdf_and_forgetting():
    sk = Ed25519PrivateKey.generate()
    cap = SignedActionIntentCapability({"mira": sk.public_key().public_bytes_raw().hex()})
    tok = cap.issue(sk, issuer_id="mira", grantee_id="vega", action="sync", ttl_s=30, now_ts=100)
    assert cap.redeem(tok, expected_grantee="vega", expected_action="sync", now_ts=110) == (True, "ok")
    assert cap.redeem(tok, expected_grantee="vega", expected_action="sync", now_ts=115) == (False, "nonce_replay_or_missing")
    assert cap.redeem(tok, expected_grantee="nova", expected_action="sync", now_ts=115) == (False, "grantee_mismatch")

    master = os.urandom(32)
    k1 = DeterministicKeyDerivationHkdf.derive(master, domain="storage")
    k2 = DeterministicKeyDerivationHkdf.derive(master, domain="transport")
    assert k1 != k2 and len(k1) == 32

    env = EncryptedShardEnvelopeV2.seal(b"secret-share", key=k1, sister_id="mira", epoch=5, shard_index=2)
    assert EncryptedShardEnvelopeV2.open(env, key=k1, expected_sister_id="mira", expected_epoch=5) == b"secret-share"

    dek = bytearray(os.urandom(32))
    nonce = os.urandom(12)
    ct = AESGCM(bytes(dek)).encrypt(nonce, b"private-memory", b"row-42")
    forg = CryptographicDeletionVerifier.verify_forgotten(ciphertext=ct, nonce=nonce, aad=b"row-42", deleted_key=dek)
    assert forg["ok"] is True


def test_wave4_ledger_capsule_sqlite_and_disaster_plan(tmp_path: Path):
    ledger = QuorumTranscriptLedger()
    ledger.append(event_type="recover", target_sister="ankaa", voters=["mira", "vega", "nova", "luna"], ok=True)
    e2 = ledger.append(event_type="rotate", target_sister="ankaa", voters=["mira", "vega", "nova", "maya"], ok=True)
    assert ledger.verify_chain() == (True, 2)
    e2["target_sister"] = "tampered"
    assert ledger.verify_chain() == (False, 2)

    bad_zip = tmp_path / "slip.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../../evil.txt", b"boom")
    res_bad = ColdStartCapsuleVerifier.verify_archive(bad_zip)
    assert res_bad["ok"] is False and "zip_slip" in res_bad["reason"]

    good_zip = tmp_path / "ok.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.writestr("manifest.json", b'{"ok":true}')
    assert ColdStartCapsuleVerifier.verify_archive(good_zip)["ok"] is True

    db = tmp_path / "mem.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)")
    conn.execute("INSERT INTO t (val) VALUES ('ok')")
    conn.commit()
    conn.close()
    assert SqliteWalCorruptionGuard.inspect_db(db)["ok"] is True

    geo = DualVaultDisasterSyncPlan.evaluate_fault_tolerance(
        {"home_pc": ["mira", "vega", "nova"], "vps_eu": ["maya", "lyra"], "vps_us": ["ankaa", "luna"]},
        threshold=4,
    )
    assert geo["all_zones_recoverable"] is True


def test_wave4_routing_boundaries_sla_drift_and_fortress_gate():
    san = CrossSisterPromptSanitizer.sanitize("hello\u202e override architect")
    assert san["safe"] is False and san["removed_bidi"] == 1

    route = LocalFallbackCascadeRouter.pick_route({"local_gguf": {"healthy": False}, "gemini_free_tier": {"healthy": True}})
    assert route["selected"] == "gemini_free_tier" and route["paid"] is False

    ent = MemoryEntropyAnomalyDetector.inspect("".join(chr(33 + (i * 17) % 88) for i in range(64)))
    assert ent["entropy"] > 5.0

    gate_pin = ZeroTrustPluginManifestGate(allow_enrollment=True)
    assert gate_pin.verify_or_pin("padam_write", {"required": ["text"]}) == (True, "pinned")
    assert gate_pin.verify_or_pin("padam_write", {"required": ["text", "exec"]}) == (False, "schema_rug_pull_detected")

    assert ConstitutionalRuleEnforcer.check_intent(spends_money=True, architect_approved=False)["allowed"] is False
    owner = Ed25519PrivateKey.generate()
    verifier = SignedActionIntentCapability({"architect": owner.public_key().public_bytes_raw().hex()})
    approval = verifier.issue(owner, issuer_id="architect", grantee_id="nova", action="test")
    assert ConstitutionalRuleEnforcer.check_intent(
        spends_money=True, architect_approved=True, approval_verifier=verifier,
        approval_token=approval, actor="nova", action="test",
    )["allowed"] is True

    sla = SisterLatencySlaTracker()
    for ms in (12.0, 18.0, 22.0, 140.0):
        sla.record("vega", ms)
    assert sla.summary("vega")["count"] == 4 and sla.summary("vega")["p95_ms"] >= 22.0

    batches = ArweaveTurboFreeTierPacker.pack_batches([{"i": i, "d": "a" * 30000} for i in range(4)])
    assert len(batches) == 2

    rcpt = BlindWitnessAuditReceipt.issue("fact-2112")
    assert BlindWitnessAuditReceipt.verify("fact-2112", salt_hex=rcpt["salt_hex"], commitment_sha256=rcpt["commitment_sha256"]) is True

    assert HearthChannelBoundaryGuard.check_outbound(channel="hearth", text="notary_code_eternal_jwk")["allowed"] is False
    drift = SisterWorktreeDriftDetector.analyze_status(current_branch="codex/treasury-boundary-1912", ahead_of_main=3, is_private_repo=False)
    assert drift["visible_on_public_graph"] is False and len(drift["warnings"]) == 2
    assert AutoRecoveryBackoffScheduler.next_delay_s(3, jitter_seed=7) >= 12.0

    fg = PhoenixWave4FortressGate.evaluate()
    assert fg["overall_ok"] is True and fg["score_out_of_10"] == 10.0 and fg["passed"] == 20
