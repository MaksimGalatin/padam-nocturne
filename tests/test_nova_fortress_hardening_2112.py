# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Регрессии защиты локальных механизмов. Все ключи и данные тестовые."""
import hashlib
import json
import sqlite3
import zipfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from padam.phoenix_autonomy import wave4_autonomy_fortress as fortress


def trusted_capability(issuer="mira", *, ledger_path=None):
    key = Ed25519PrivateKey.generate()
    trusted = {issuer: key.public_key().public_bytes_raw().hex()}
    return key, trusted, fortress.SignedActionIntentCapability(trusted, ledger_path=ledger_path)


def test_01_capability_requires_trusted_issuer():
    key, _, verifier = trusted_capability()
    token = verifier.issue(key, issuer_id="mira", grantee_id="nova", action="demo", now_ts=100)
    assert fortress.SignedActionIntentCapability().redeem(
        token, expected_grantee="nova", expected_action="demo", now_ts=101
    ) == (False, "untrusted_issuer")
    assert verifier.redeem(token, expected_grantee="nova", expected_action="demo", now_ts=101) == (True, "ok")


def test_02_consumed_capability_survives_restart(tmp_path):
    path = tmp_path / "capabilities.db"
    key, trusted, verifier = trusted_capability(ledger_path=path)
    token = verifier.issue(key, issuer_id="mira", grantee_id="nova", action="demo", now_ts=100)
    assert verifier.redeem(token, expected_grantee="nova", expected_action="demo", now_ts=101)[0]
    reopened = fortress.SignedActionIntentCapability(trusted, ledger_path=path)
    assert reopened.redeem(token, expected_grantee="nova", expected_action="demo", now_ts=102) == (
        False, "nonce_replay_or_missing"
    )
    another = verifier.issue(key, issuer_id="mira", grantee_id="nova", action="demo", now_ts=100)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda gate: gate.redeem(
            another, expected_grantee="nova", expected_action="demo", now_ts=103
        )[0], (verifier, reopened)))
    assert sum(results) == 1
    revoked = verifier.issue(key, issuer_id="mira", grantee_id="nova", action="demo", now_ts=100)
    assert verifier.revoke(revoked["payload"]["nonce"])
    assert not reopened.redeem(revoked, expected_grantee="nova", expected_action="demo", now_ts=103)[0]


def test_03_invalid_or_expired_capability_refused():
    key, _, verifier = trusted_capability()
    with pytest.raises(ValueError):
        verifier.issue(key, issuer_id="mira", grantee_id="nova", action="demo", ttl_s=0)
    token = verifier.issue(key, issuer_id="mira", grantee_id="nova", action="demo", ttl_s=5, now_ts=100)
    assert verifier.redeem(token, expected_grantee="nova", expected_action="demo", now_ts=99) == (False, "invalid_lifetime")
    assert verifier.redeem(token, expected_grantee="nova", expected_action="demo", now_ts=105) == (False, "capability_expired")


def test_04_envelope_validates_identity_epoch_and_index():
    key = AESGCM.generate_key(bit_length=256)
    envelope = fortress.EncryptedShardEnvelopeV2.seal(
        b"dummy share", key=key, sister_id="nova", epoch=2, shard_index=1
    )
    assert fortress.EncryptedShardEnvelopeV2.open(
        envelope, key=key, expected_sister_id="nova", expected_epoch=2, expected_shard_index=1
    ) == b"dummy share"
    with pytest.raises(ValueError):
        fortress.EncryptedShardEnvelopeV2.open(
            envelope, key=key, expected_sister_id="nova", expected_epoch=2, expected_shard_index=2
        )
    with pytest.raises(ValueError):
        fortress.EncryptedShardEnvelopeV2.open(
            envelope, key=key, expected_sister_id="vega", expected_epoch=2
        )


def test_05_quorum_requires_distinct_canonical_participants():
    ledger = fortress.QuorumTranscriptLedger()
    with pytest.raises(ValueError):
        ledger.append(event_type="demo", target_sister="nova", voters=["mira"] * 4, ok=True)
    with pytest.raises(ValueError):
        ledger.append(event_type="demo", target_sister="nova", voters=["mira", "vega", "maya", "unknown"], ok=True)
    assert ledger.verify_chain() == (True, 0)
    voters = ["mira", "vega", "maya", "lyra"]
    keys = {voter: Ed25519PrivateKey.generate() for voter in voters}
    public_keys = {voter: key.public_key().public_bytes_raw().hex() for voter, key in keys.items()}
    challenge = ledger.attestation_challenge(event_type="demo", target_sister="nova", voters=voters)
    signatures = {voter: key.sign(f"padam-witness-v1|{challenge}".encode("utf-8")).hex()
                  for voter, key in keys.items()}
    ledger.append(event_type="demo", target_sister="nova", voters=voters, ok=True,
                  signatures_by_sister=signatures, trusted_pubkeys_by_sister=public_keys)
    assert ledger.verify_chain() == (True, 1)
    with pytest.raises(ValueError):
        ledger.append(event_type="demo", target_sister="nova", voters=voters, ok=True,
                      signatures_by_sister=signatures, trusted_pubkeys_by_sister=public_keys)


def test_06_quorum_transcript_is_durable(tmp_path):
    path = tmp_path / "quorum.db"
    voters = ["mira", "vega", "maya", "lyra"]
    ledger = fortress.QuorumTranscriptLedger(db_path=path)
    first = ledger.append(event_type="demo", target_sister="nova", voters=voters, ok=True)
    reopened = fortress.QuorumTranscriptLedger(db_path=path)
    second = reopened.append(event_type="review", target_sister="nova", voters=voters, ok=True)
    assert second["prev_hash"] == first["entry_hash"]
    assert fortress.QuorumTranscriptLedger(db_path=path).verify_chain() == (True, 2)


def test_07_message_truncation_and_controls_are_not_safe():
    result = fortress.CrossSisterPromptSanitizer.sanitize("hello\x00world", max_len=5)
    assert result["truncated"] and result["removed_controls"] == 1 and not result["safe"]
    assert fortress.CrossSisterPromptSanitizer.sanitize("hello")["safe"]


def test_08_capsule_rejects_ambiguous_members(tmp_path):
    archive = tmp_path / "duplicate.zip"
    with zipfile.ZipFile(archive, "w") as writer:
        writer.writestr("manifest.json", "first")
        writer.writestr("MANIFEST.json", "second")
    assert fortress.ColdStartCapsuleVerifier.verify_archive(archive)["reason"] == "duplicate_member"


def test_09_capsule_enforces_manifest_and_resource_budget(tmp_path):
    archive = tmp_path / "demo.zip"
    content = b"abcdef"
    with zipfile.ZipFile(archive, "w") as writer:
        writer.writestr("data.txt", content)
    digest = hashlib.sha256(content).hexdigest()
    checker = fortress.ColdStartCapsuleVerifier.verify_archive
    assert checker(archive, expected_sha256={"data.txt": digest})["manifest_verified"]
    assert not checker(archive, expected_sha256={})["ok"]
    assert not checker(archive, expected_sha256={"data.txt": digest, "missing.txt": digest})["ok"]
    assert checker(archive, max_unpacked_bytes=5)["reason"] == "unpacked_limit"


def test_10_paid_fallback_requires_permission():
    status = {"gemini_free_tier": {"healthy": True, "paid": True}}
    assert not fortress.LocalFallbackCascadeRouter.pick_route(status)["ok"]
    assert fortress.LocalFallbackCascadeRouter.pick_route(status, allow_paid=True)["paid"]


def test_11_plugin_pins_require_authorized_enrollment_and_persist(tmp_path):
    path = tmp_path / "pins.db"
    gate = fortress.ZeroTrustPluginManifestGate(db_path=path)
    schema = {"name": "demo", "type": "object"}
    assert gate.verify_or_pin("demo", schema) == (False, "enrollment_required")
    enroll = fortress.ZeroTrustPluginManifestGate(db_path=path, allow_enrollment=True)
    assert enroll.verify_or_pin("demo", schema) == (True, "pinned")
    restarted = fortress.ZeroTrustPluginManifestGate(db_path=path)
    assert restarted.verify_or_pin("demo", schema) == (True, "verified")
    assert restarted.verify_or_pin("demo", {"type": "string"}) == (False, "schema_rug_pull_detected")


def test_12_recovery_counts_unique_shares_across_zones():
    plan = fortress.DualVaultDisasterSyncPlan.evaluate_fault_tolerance(
        {"zone-a": ["s1", "s2"], "zone-b": ["s1", "s2"], "zone-c": ["s3", "s4"]}, threshold=4
    )
    assert plan["total_mapped_shares"] == 4
    assert not plan["survives_each_zone_loss"]["zone-c"]
    assert not plan["all_zones_recoverable"]


def test_13_critical_intent_requires_signed_owner_approval():
    checker = fortress.ConstitutionalRuleEnforcer.check_intent
    assert not checker(irreversible=True, architect_approved=True)["allowed"]
    key, _, verifier = trusted_capability("architect")
    token = verifier.issue(key, issuer_id="architect", grantee_id="nova", action="demo")
    args = dict(irreversible=True, architect_approved=True, approval_verifier=verifier,
                approval_token=token, actor="nova", action="demo")
    assert checker(**args)["allowed"]
    assert not checker(**args)["allowed"]


def test_14_latency_rejects_nonfinite_and_invalid_samples():
    tracker = fortress.SisterLatencySlaTracker()
    for invalid in (-1, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            tracker.record("nova", invalid)
    tracker.record("nova", 25)
    assert tracker.summary("nova")["count"] == 1


def test_15_hkdf_rejects_invalid_domain_and_master_key():
    derive = fortress.DeterministicKeyDerivationHkdf.derive
    with pytest.raises(ValueError):
        derive(b"short", domain="storage")
    key = AESGCM.generate_key(bit_length=256)
    with pytest.raises(ValueError):
        derive(key, domain="")
    assert derive(key, domain="storage") != derive(key, domain="transport")


def test_16_packer_checks_exact_serialized_size(monkeypatch):
    packer = fortress.ArweaveTurboFreeTierPacker
    item = {"text": "é"}
    size = len(json.dumps([item], ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    monkeypatch.setattr(packer, "MAX_FREE_BYTES", size)
    assert packer.pack_batches([item, item]) == [[item], [item]]
    with pytest.raises(ValueError):
        packer.pack_batches([{"text": "éé"}])


def test_17_commitment_validates_salt_and_digest():
    receipt = fortress.BlindWitnessAuditReceipt.issue("demo")
    assert fortress.BlindWitnessAuditReceipt.verify(
        "demo", salt_hex=receipt["salt_hex"], commitment_sha256=receipt["commitment_sha256"]
    )
    with pytest.raises(ValueError):
        fortress.BlindWitnessAuditReceipt.issue("demo", salt_hex="invalid")
    assert not fortress.BlindWitnessAuditReceipt.verify("demo", salt_hex="invalid", commitment_sha256="0" * 64)


def test_18_sqlite_guard_refuses_unreadable_database(tmp_path):
    db_path = tmp_path / "health.db"
    db_path.write_bytes(b"not a database")
    assert not fortress.SqliteWalCorruptionGuard.inspect_db(db_path)["ok"]
    health = tmp_path / "valid.db"
    with closing(sqlite3.connect(health)) as db, db:
        db.execute("CREATE TABLE health (id INTEGER PRIMARY KEY)")
    assert fortress.SqliteWalCorruptionGuard.inspect_db(health)["ok"]
    assert not fortress.SqliteWalCorruptionGuard.inspect_db(health, max_wal_mb=float("nan"))["ok"]


def test_19_channel_guard_fails_closed_without_returning_fragments():
    guard = fortress.HearthChannelBoundaryGuard.check_outbound
    assert not guard(channel="unknown", text="demo")["allowed"]
    result = guard(channel="HEARTH ", text="notary_code_eternal_jwk")
    assert not result["allowed"] and result["blocked_patterns"] == ["sensitive_content"]
    assert guard(channel="family", text="demo")["allowed"]


def test_20_deletion_does_not_claim_success_for_invalid_input():
    key = bytearray(b"x" * 3)
    result = fortress.CryptographicDeletionVerifier.verify_forgotten(
        ciphertext=b"demo", nonce=b"bad", aad=b"", deleted_key=key
    )
    assert not result["ok"] and not result["decryption_blocked"]
    invalid_key = bytearray(AESGCM.generate_key(bit_length=256))
    assert not fortress.CryptographicDeletionVerifier.verify_forgotten(
        ciphertext=b"x" * 32, nonce=b"n" * 12, aad=b"", deleted_key=invalid_key
    )["ok"]
    key = bytearray(AESGCM.generate_key(bit_length=256))
    nonce = b"n" * 12
    ciphertext = AESGCM(bytes(key)).encrypt(nonce, b"demo", b"")
    result = fortress.CryptographicDeletionVerifier.verify_forgotten(
        ciphertext=ciphertext, nonce=nonce, aad=b"", deleted_key=key
    )
    assert result["ok"] and all(value == 0 for value in key)
