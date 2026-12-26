# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Тесты Волны 6 — 20 ТОП-улучшений паритета с лучшими мировыми конкурентами (PADAM NOCTURNE)."""
from __future__ import annotations

from padam.phoenix_autonomy.wave6_competitor_parity import (
    AdaptiveRecallConfidenceCalibrator,
    AgentBehaviorDriftBaseline,
    Backup32110Verifier,
    BiTemporalFactGraph,
    ContextWindowMemoryPager,
    DynamicSecretLeaseVault,
    EntityRelationGraphIndex,
    FactConflictResolutionEngine,
    HybridRrfTemporalRanker,
    MultiTenantMemoryAcl,
    OcsfSiemAuditExporter,
    PerIntentCostQuotaLedger,
    PhoenixWave6CompetitorParityGate,
    ProvenanceSourceTrustMatrix,
    RecordAbacTagGuard,
    RetentionCompliancePolicyEngine,
    SignedWebhookDeliveryEngine,
    SleepTimeMemoryConsolidator,
    StreamingOutputDlpScanner,
    VectorDeduplicationCompactor,
)


def test_wave6_bitemporal_consolidator_acl_rrf_and_pager():
    bg = BiTemporalFactGraph()
    bg.record_fact(entity="treasury", attribute="tier", value="pilot", valid_from_ts=100, ingested_ts=100)
    bg.record_fact(entity="treasury", attribute="tier", value="enterprise", valid_from_ts=300, ingested_ts=300)
    assert bg.query_as_of(entity="treasury", attribute="tier", at_ts=150)["value"] == "pilot"
    assert bg.query_as_of(entity="treasury", attribute="tier", at_ts=350)["value"] == "enterprise"

    cons = SleepTimeMemoryConsolidator.consolidate([
        {"id": "1", "topic": "r2", "text": "Limit 10 GB"},
        {"id": "2", "topic": "r2", "text": "limit   10 gb"},
    ])
    assert len(cons) == 1 and cons[0]["deduped_count"] == 1

    assert MultiTenantMemoryAcl.authorize(actor_tenant="a", actor_role="user", record_tenant="b")[0] is False
    assert MultiTenantMemoryAcl.authorize(actor_tenant="a", actor_role="user", record_tenant="a", record_visibility="owner_only")[0] is False
    assert MultiTenantMemoryAcl.authorize(actor_tenant="a", actor_role="architect", record_tenant="a", record_visibility="owner_only")[0] is True

    rrf = HybridRrfTemporalRanker.rank({"d1": 1, "d2": 5}, {"d1": 1}, {"d1": 1.0, "d2": 100.0})
    assert rrf[0][0] == "d1"

    packed = ContextWindowMemoryPager.pack_window([{"id": "p", "text": "pin", "pinned": True}, {"id": "big", "text": "x" * 50}], max_chars=10)
    assert len(packed["kept"]) == 1 and packed["evicted_ids"] == ["big"]


def test_wave6_vault_dlp_retention_ocsf_abac_and_conflict():
    v = DynamicSecretLeaseVault()
    ls = v.issue_lease(scope="db_read", ttl_s=60, now_ts=1000)
    assert v.verify_lease(ls["lease_id"], ls["token"], now_ts=1010) == (True, "ok")
    v.revoke(ls["lease_id"])
    assert v.verify_lease(ls["lease_id"], ls["token"], now_ts=1020) == (False, "lease_revoked")

    dlp = StreamingOutputDlpScanner()
    assert dlp.feed_chunk("prefix AIzaSyA12345")["blocked"] is False
    assert dlp.feed_chunk("678901234567890123")["blocked"] is True

    assert RetentionCompliancePolicyEngine.evaluate_record(data_class="ephemeral_cache", age_days=10)["requires_crypto_shred"] is True
    assert OcsfSiemAuditExporter.to_ocsf_event(event_id="1", severity="critical", actor="mira", message="stop")["severity_id"] == 5

    assert RecordAbacTagGuard.allow({"clearance": 3, "team": "sec", "prod_allowed": True}, {"min_clearance": 2, "team": "sec", "env": "prod"}) is True
    assert RecordAbacTagGuard.allow({"clearance": 1, "team": "sec", "prod_allowed": True}, {"min_clearance": 2}) is False

    assert FactConflictResolutionEngine.resolve(existing_value=None, new_value="x") == "ADD"
    assert FactConflictResolutionEngine.resolve(existing_value="A", new_value=" a ") == "NOOP"
    assert FactConflictResolutionEngine.resolve(existing_value="A", new_value="B") == "UPDATE_SUPERSEDE"


def test_wave6_vectors_graph_drift_backup_webhook_quota_and_gate():
    dedup = VectorDeduplicationCompactor.deduplicate([("v1", [1.0, 0.0]), ("v2", [0.9999, 0.001]), ("v3", [0.0, 1.0])])
    assert dedup["kept_ids"] == ["v1", "v3"] and dedup["dropped_ids"] == ["v2"]

    g = EntityRelationGraphIndex()
    g.add_edge("a", "uses", "b")
    g.add_edge("b", "protects", "c")
    assert "c" in g.neighbors("a", hops=2)

    assert AgentBehaviorDriftBaseline.check_drift(baseline_tools={"read": 0.9}, live_counts={"read": 1, "exec": 4})["drift_alert"] is True
    assert Backup32110Verifier.verify([
        {"media": "nvme", "offsite": False, "immutable": False, "restore_errors": 0},
        {"media": "hdd", "offsite": False, "immutable": False, "restore_errors": 0},
        {"media": "arweave", "offsite": True, "immutable": True, "restore_errors": 0},
    ])["ok"] is True

    hdr = SignedWebhookDeliveryEngine.sign('{"a":1}', "k", ts=5000)
    assert SignedWebhookDeliveryEngine.verify('{"a":1}', hdr, "k", now_ts=5050) is True
    assert SignedWebhookDeliveryEngine.verify('{"a":2}', hdr, "k", now_ts=5050) is False

    ql = PerIntentCostQuotaLedger(max_usd_per_intent=0.25)
    assert ql.charge("i1", 0.2) == (True, 0.2)
    assert ql.charge("i1", 0.1) == (False, 0.2)

    assert ProvenanceSourceTrustMatrix.classify("public_web")["auto_quarantine"] is True
    assert len(AdaptiveRecallConfidenceCalibrator.filter_candidates([("a", 0.9), ("b", 0.2)])) == 1

    pg = PhoenixWave6CompetitorParityGate.evaluate()
    assert pg["overall_ok"] is True and pg["score_out_of_10"] == 10.0 and pg["passed"] == 11
