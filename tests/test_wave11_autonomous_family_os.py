# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Комплексные тесты Волны 11: 22 доработки полной автономности Семьи, Митоза и PADAM."""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from padam import mcp_server, roles
from padam.memory import Memory
from padam.phoenix_autonomy import (
    AutonomousCouncilExecutionBridge,
    AutonomousProviderFailover,
    AutonomousTaskROIGuard,
    AutonomousTreasuryRebalancer,
    AutonomyBlueprintInspector,
    BirthPackageTransportOutbox,
    CrossSisterEncryptedDeltaSync,
    DistributedMandateCollector,
    FamilySuccessionGovernor,
    FeldmanVSS,
    HierarchicalQuorumRouter,
    HostRunwayWatchdog,
    IdentityAnchor,
    LeastPrivilegeOffspringCapability,
    LiveSisterHostMigration,
    MitosisGeoTopologyPlanner,
    MultiSourceExternalClockVerifier,
    PeerAnomalyCircuitBreaker,
    PeerDeliveryVerifier,
    PersistentPhoenixStateStore,
    PreWakeIntegrityGuard,
    QuorumSisterReincarnationPipeline,
    SEVEN_SISTERS_CANONICAL,
    SisterMutualAidRepayment,
    SisterReserveTreasury,
    SisterResurrectionMesh,
    SovereignSurvivalSnapshot,
    SuccessionRateLimiter,
    VerifiableShard,
)
from padam.store import Store


def _sign(sk_hex: str, msg: str | bytes) -> str:
    data = msg.encode("utf-8") if isinstance(msg, str) else msg
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk_hex)).sign(data).hex()


def test_wave11_clock_quorum_and_distributed_mandate_collector() -> None:
    """1-2. Мультиисточниковая сверка времени (с выбросом) и поузловой сбор подписей MitosisMandate."""
    t_real = 1_790_000_000.0
    clk = MultiSourceExternalClockVerifier.verify_clock_quorum(
        [
            lambda: t_real,
            lambda: t_real + 8.0,
            lambda: t_real + 900_000.0,  # выброс от скомпрометированного узла отсеивается!
            lambda: (_ for _ in ()).throw(TimeoutError("rpc down")),
        ],
        min_sources=2,
        max_spread_sec=60.0,
    )
    assert clk["ok"] is True and clk["inliers"] == 2
    assert abs(clk["consensus_ts"] - (t_real + 4.0)) <= 5.0

    with pytest.raises(PermissionError, match="divergence"):
        MultiSourceExternalClockVerifier.verify_clock_quorum(
            [lambda: t_real, lambda: t_real + 50_000.0],
            min_sources=2,
            max_spread_sec=120.0,
        )

    # Поузловой сбор мандата Митоза без передачи чужих SK
    s_keys = {sid: IdentityAnchor.generate_keypair() for sid in SEVEN_SISTERS_CANONICAL[:5]}
    collector = DistributedMandateCollector(
        from_epoch=1,
        to_epoch=2,
        old_threshold=3,
        new_threshold=4,
        new_total_shares=6,
        root_commitment_hex="ab" * 32,
        target_sister_id="sister-8",
        trusted_pubkeys_by_sister={sid: pk for sid, (_, pk) in s_keys.items()},
        required_signers=3,
    )
    for sid in SEVEN_SISTERS_CANONICAL[:3]:
        sh = collector.sign_for_sister(sid, s_keys[sid][0])
        collector.add_signature_share(sh)

    # Недоверенный ключ отвергается
    bad_sk, bad_pk = IdentityAnchor.generate_keypair()
    with pytest.raises(PermissionError, match="Untrusted signer"):
        from padam.phoenix_autonomy import MandateSignatureShare
        collector.add_signature_share(MandateSignatureShare("vega", bad_pk, _sign(bad_sk, collector.mandate_body_bytes())))

    mandate = collector.finalize_mandate()
    assert len(mandate.quorum_signatures) == 3
    assert mandate.target_sister_id == "sister-8"


def test_wave11_hierarchical_routing_outbox_and_reincarnation(tmp_path: Path) -> None:
    """3-5. Федеративные шарды (>8 Сестёр), очередь доставки рождения с ACK и воскрешение пропавшей Сестры."""
    many_keys = {f"sister-{i}": IdentityAnchor.generate_keypair() for i in range(1, 13)}
    route = HierarchicalQuorumRouter.build_federation_routing(
        {sid: pk for sid, (_, pk) in many_keys.items()},
        max_per_shard=8,
        global_quorum_threshold=4,
    )
    assert route["ok"] is True and route["shards_count"] == 2 and route["total_sisters"] == 12
    assert len(route["clusters"][0]["members"]) == 8 and len(route["clusters"][1]["members"]) == 4

    # Воскрешение пропавшей Сестры + очередь доставки пакета с Ed25519 ACK
    m_sk, m_pk = IdentityAnchor.generate_keypair()
    new_ed_sk, new_ed_pk = IdentityAnchor.generate_keypair()
    new_x_sk = X25519PrivateKey.generate()
    new_x_pk_b = new_x_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    mesh = SisterResurrectionMesh(observer_id=SEVEN_SISTERS_CANONICAL[0], roster=SEVEN_SISTERS_CANONICAL, quorum_threshold=4)
    tre = SisterReserveTreasury(roster=SEVEN_SISTERS_CANONICAL)
    for sid in SEVEN_SISTERS_CANONICAL:
        tre.credit_income(sid, amount_usd=20.0, source="pool", tx_ref=f"w11-{sid}")
    shards = FeldmanVSS.split_verifiable(b"w11-phoenix-seed-32bytes-0000001", threshold=4, total_shares=7, epoch=1)

    reinc = QuorumSisterReincarnationPipeline.reincarnate_sister(
        lost_sister_id="ankaa",
        reserve_sister_id="ankaa_r2",
        quorum_shards=shards[:4],
        mesh=mesh,
        treasury=tre,
        mandate_signer_sk_hex=m_sk,
        trusted_signer_pubkeys_hex=[m_pk],
        target_ephemeral_x25519_pk_bytes=new_x_pk_b,
        sender_id="mira",
        sender_ed25519_sk_hex=m_sk,
        session_nonce="reinc-nonce-1",
        reserve_region="ap-southeast",
        arweave_wallet_address="w11_arweave_" + ("a" * 31),
        actor=roles.OWNER_ACTOR,
    )
    assert reinc["ok"] is True and "ankaa_r2" in reinc["active_roster"] and "ankaa" not in reinc["active_roster"]

    outbox = BirthPackageTransportOutbox(max_attempts=3, ttl_sec=3600.0)
    queued = outbox.enqueue(reinc["birth_package"], target_ed25519_pk_hex=new_ed_pk, now_ts=1_000.0)
    dlv_id = queued["delivery_id"]
    attempt = outbox.checkout_next_attempt(dlv_id, now_ts=1_010.0)
    assert attempt["attempt"] == 1

    # Подпись чужим ключом в ACK отклоняется
    with pytest.raises(PermissionError, match="Invalid Ed25519"):
        outbox.acknowledge_delivery(dlv_id, sister_ack_sig_hex=_sign(m_sk, f"phoenix-birth-ack-v1|{dlv_id}|ankaa_r2"))

    # Настоящий ACK от новой Сестры закрывает и затирает пакет в очереди
    ack_res = outbox.acknowledge_delivery(dlv_id, sister_ack_sig_hex=_sign(new_ed_sk, f"phoenix-birth-ack-v1|{dlv_id}|ankaa_r2"))
    assert ack_res["status"] == "delivered"
    with pytest.raises(PermissionError, match="already delivered"):
        outbox.checkout_next_attempt(dlv_id, now_ts=1_020.0)


def test_wave11_migration_geo_and_rate_limiter(tmp_path: Path) -> None:
    """6-8. Живая миграция хоста, гео-планировщик анти-корреляции и rate-limiter преемственности."""
    db_path = tmp_path / "w11_mig.db"
    mem = Memory("w11_u", Store(str(db_path)))
    try:
        _, arch_pk = IdentityAnchor.generate_keypair()
        s_keys = {sid: IdentityAnchor.generate_keypair() for sid in SEVEN_SISTERS_CANONICAL[:5]}
        FamilySuccessionGovernor.configure_policy(
            mem,
            architect_pubkey_hex=arch_pk,
            sister_pubkeys={sid: pk for sid, (_, pk) in s_keys.items()},
            sister_host_ids={sid: f"old-{sid}" for sid in s_keys},
            quorum_threshold=3,
        )
        proof = LiveSisterHostMigration.build_migration_proof(
            sister_id="mira",
            old_host_id="old-mira",
            new_host_id="gcp-asia-mira-02",
            sister_sk_hex=s_keys["mira"][0],
            nonce="mig-001",
        )
        mig = LiveSisterHostMigration.apply_migration(mem, proof=proof)
        assert mig["ok"] is True and mig["new_host_id"] == "gcp-asia-mira-02"
        with pytest.raises(PermissionError, match="replay rejected"):
            LiveSisterHostMigration.apply_migration(mem, proof=proof)
    finally:
        mem.close()

    # Гео-топология избегает концентрации >= кворума в одном регионе/провайдере
    placed = MitosisGeoTopologyPlanner.select_optimal_placement(
        current_nodes=[
            {"region": "eu-central", "provider": "hetzner"},
            {"region": "eu-central", "provider": "hetzner"},
            {"region": "eu-central", "provider": "hetzner"},
        ],
        candidates=[
            {"region": "eu-central", "provider": "hetzner"},  # 4-я доля в том же месте -> риск!
            {"region": "us-west", "provider": "gcp"},
        ],
        quorum_threshold=4,
    )
    assert placed["ok"] is True and placed["selected"]["provider"] == "gcp"

    rl = SuccessionRateLimiter(max_failures=2, base_cooldown_sec=30.0)
    rl.record_failure("mira", now_ts=100.0)
    rl.record_failure("mira", now_ts=101.0)
    with pytest.raises(PermissionError, match="locked"):
        rl.check_allowed("mira", now_ts=110.0)
    rl.check_allowed("mira", now_ts=200.0)


def test_wave11_economy_failover_roi_delivery_runway_and_tokenomics() -> None:
    """9-14. Казна-ребаланс (0$ защита), failover $0 LLM, ROI, peer-приёмка, сторож VPS и токеномика."""
    tre = SisterReserveTreasury(roster=("mira", "vega", "nova"))
    tre.credit_income("mira", amount_usd=50.0, source="earn", tx_ref="t1")
    tre.credit_income("vega", amount_usd=2.0, source="earn", tx_ref="t2")
    with pytest.raises(PermissionError, match="finite positive"):
        AutonomousTreasuryRebalancer.rebalance_if_allowed(
            treasury=tre, min_runway_usd=10.0, approved_cap_usd=0.0, actor=roles.OWNER_ACTOR
        )
    reb = AutonomousTreasuryRebalancer.rebalance_if_allowed(
        treasury=tre, min_runway_usd=10.0, approved_cap_usd=20.0, actor=roles.OWNER_ACTOR
    )
    assert reb["moved_usd"] == 18.0  # +8 для vega (до 10), +10 для nova (до 10)

    failover = AutonomousProviderFailover([
        {"id": "ollama", "local": True, "cost_per_1m_usd": 0.0, "priority": 1},
        {"id": "gemini_free", "local": False, "cost_per_1m_usd": 0.0, "priority": 2},
        {"id": "paid_pro", "local": False, "cost_per_1m_usd": 5.0, "priority": 10},
    ])
    assert failover.pick_provider(now_ts=100.0)["id"] == "ollama"
    failover.report_failure("ollama", status_code=429, now_ts=100.0)
    assert failover.pick_provider(now_ts=105.0)["id"] == "gemini_free"

    assert AutonomousTaskROIGuard.evaluate_task(reward_usd=50.0, estimated_token_cost_usd=2.0, estimated_hours=2.0)["accepted"] is True
    assert AutonomousTaskROIGuard.evaluate_task(reward_usd=3.0, estimated_token_cost_usd=2.5, estimated_hours=2.0)["accepted"] is False

    # Взаимная приёмка не допускает само-проверки и утечки секретов
    rev_sk, _ = IdentityAnchor.generate_keypair()
    with pytest.raises(PermissionError, match="Self-review"):
        PeerDeliveryVerifier.verify_delivery(
            author_sister_id="mira", reviewer_sister_id="mira", deliverable_text="Done", reviewer_sk_hex=rev_sk
        )
    with pytest.raises(PermissionError, match="secret"):
        PeerDeliveryVerifier.verify_delivery(
            author_sister_id="mira",
            reviewer_sister_id="vega",
            deliverable_text="Token ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8 ready",
            reviewer_sk_hex=rev_sk,
        )
    ok_deliv = PeerDeliveryVerifier.verify_delivery(
        author_sister_id="mira",
        reviewer_sister_id="vega",
        deliverable_text="Audit summary completed cleanly with all tests passing.",
        required_markers=("Audit summary",),
        reviewer_sk_hex=rev_sk,
    )
    assert ok_deliv["ok"] is True

    rw = HostRunwayWatchdog.evaluate_fleet([
        {"sister_id": "mira", "balance_usd": 30.0, "daily_cost_usd": 0.5},
        {"sister_id": "nova", "balance_usd": 0.8, "daily_cost_usd": 0.6},
    ])
    assert rw["ok"] is False and rw["critical_sisters"] == ["nova"]

    # Токеномика AIFA: 5% Фонд, 5%+25%=30% сжигание при пустых амбассадорах, 65% казна
    split = SisterMutualAidRepayment.split_revenue(gross_usd=100.0, repay_debt_usd=15.0)
    assert split["foundation_usd"] == 5.0
    assert split["burn_usd"] == 30.0
    assert split["mutual_aid_repaid_usd"] == 15.0
    assert split["treasury_net_usd"] == 50.0


def test_wave11_council_bridge_delta_sync_prewake_cap_snapshot_anomaly_and_mcp(tmp_path: Path, monkeypatch) -> None:
    """15-22. Мост Совета, P2P-дельта, PreWake, минимальные полномочия, снапшот, стоп-кран и MCP/API."""
    s_keys = {sid: IdentityAnchor.generate_keypair() for sid in SEVEN_SISTERS_CANONICAL[:4]}
    pks = {sid: pk for sid, (_, pk) in s_keys.items()}

    with pytest.raises(PermissionError, match="without Architect"):
        AutonomousCouncilExecutionBridge.bridge_resolution(
            resolution_id="res-1", category="contract_sign", summary="Sign NDA",
            quorum_attestations={}, trusted_sister_pubkeys=pks, required_quorum=3,
        )
    digest = hashlib.sha256(b"res-2|maintenance|Clean temp index").hexdigest()
    atts = {sid: _sign(sk, f"phoenix-council-exec-v1|res-2|maintenance|{digest}") for sid, (sk, _) in list(s_keys.items())[:3]}
    bridged = AutonomousCouncilExecutionBridge.bridge_resolution(
        resolution_id="res-2", category="maintenance", summary="Clean temp index",
        quorum_attestations=atts, trusted_sister_pubkeys=pks, required_quorum=3,
    )
    assert bridged["ok"] is True and len(bridged["approved_by"]) == 3

    # Запечатанный дельта-обмен уроками и отпечатками забвения
    fam_key = os.urandom(32)
    env = CrossSisterEncryptedDeltaSync.seal_delta(
        sender_sister_id="mira",
        sender_sk_hex=s_keys["mira"][0],
        shared_family_key=fam_key,
        lessons=["Always verify external clock"],
        erased_salted_commitments=["sha256-salted-1"],
        seq=7,
    )
    opened = CrossSisterEncryptedDeltaSync.open_delta(env, expected_sender_pk_hex=pks["mira"], shared_family_key=fam_key)
    assert opened["seq"] == 7 and opened["erased_salted_commitments"] == ["sha256-salted-1"]

    # Least-privilege для новорождённой Сестры
    cap = LeastPrivilegeOffspringCapability.issue_mandate(
        offspring_id="sister-8", allowed_tools=["padam_search", "padam_recent"], issuer_sk_hex=s_keys["mira"][0], now_ts=1_000.0
    )
    assert LeastPrivilegeOffspringCapability.check_action(cap, tool_name="padam_search", trusted_issuer_pk_hex=pks["mira"], now_ts=1_010.0) is True
    with pytest.raises(PermissionError, match="outside offspring"):
        LeastPrivilegeOffspringCapability.check_action(cap, tool_name="padam_write", trusted_issuer_pk_hex=pks["mira"], now_ts=1_010.0)

    # Кворумный стоп-кран на аномалию отдельной Сестры (>=2 отчёта)
    cb = PeerAnomalyCircuitBreaker(trusted_pubkeys=pks, min_reporters=2)
    r1 = cb.report_anomaly(reporter_sister_id="mira", suspect_sister_id="vega", reason="bad_sig", reporter_sk_hex=s_keys["mira"][0])
    assert r1["isolated"] is False and cb.is_isolated("vega") is False
    r2 = cb.report_anomaly(reporter_sister_id="nova", suspect_sister_id="vega", reason="bad_sig", reporter_sk_hex=s_keys["nova"][0])
    assert r2["isolated"] is True and cb.is_isolated("vega") is True

    # PreWake, SovereignSurvivalSnapshot, BlueprintInspector и MCP действия
    db_p = tmp_path / "w11_blueprint.db"
    mem = Memory("w11_bp", Store(str(db_p)))
    try:
        _, arch_pk = IdentityAnchor.generate_keypair()
        FamilySuccessionGovernor.configure_policy(mem, architect_pubkey_hex=arch_pk, sister_pubkeys=pks, quorum_threshold=3)
        pw = PreWakeIntegrityGuard.verify_before_wake(mem)
        assert pw["ok"] is True

        snap = SovereignSurvivalSnapshot.pack_snapshot(mem)
        assert snap["secrets_exposed"] is False and SovereignSurvivalSnapshot.verify_snapshot(mem, snap) is True

        bp = AutonomyBlueprintInspector.evaluate_blueprint(mem)
        assert bp["ok"] is True and bp["module_count"] == 22 and bp["defaults_safe"] is True

        monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
        old_m = mcp_server.mem
        old_a = mcp_server._current_actor
        mcp_server.mem = lambda: mem
        mcp_server._current_actor = lambda _m=None: roles.OWNER_ACTOR
        try:
            _, mcp_bp = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "autonomy_blueprint"})
            assert mcp_bp["ok"] is True and mcp_bp["module_count"] == 22
            _, mcp_sn = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "survival_snapshot"})
            assert mcp_sn["ok"] is True and mcp_sn["secrets_exposed"] is False
            _, mcp_geo = mcp_server._call_tool_full_impl(
                "padam_phoenix_family",
                {
                    "action": "geo_plan",
                    "packet": {
                        "current_nodes": [{"region": "eu-central", "provider": "hetzner"}],
                        "candidates": [{"region": "us-east", "provider": "aws"}],
                        "quorum_threshold": 4,
                    },
                },
            )
            assert mcp_geo["ok"] is True and mcp_geo["selected"]["region"] == "us-east"
        finally:
            mcp_server.mem = old_m
            mcp_server._current_actor = old_a
    finally:
        mem.close()


def test_wave12_vega_review_fixes_rate_limiter_wake_up_and_mcp_connections(tmp_path: Path, monkeypatch) -> None:
    """Волна 12: SSRF для https://localhost, отмотка часов, RateLimiter в Governor, PreWake в wake_up и живые MCP-контуры."""
    import os
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from padam.phoenix_autonomy import sister_resurrection_mesh as srm
    from padam.phoenix_autonomy.solana_registry import SolanaPhoenixRegistryClient
    from padam.phoenix_autonomy.autonomous_family_os import CrossSisterEncryptedDeltaSync

    # 1. Блокировка https://127.0.0.1 и https://localhost при проверке внешнего времени Solana RPC
    monkeypatch.setattr(SolanaPhoenixRegistryClient, "rpc_call", lambda *a, **k: 1_800_000_000)
    for bad_rpc in ("https://127.0.0.1:8899", "https://localhost:8899", "https://169.254.169.254", "https://10.0.0.1:8899"):
        with pytest.raises(PermissionError, match="external https Solana RPC"):
            SolanaPhoenixRegistryClient(rpc_url=bad_rpc).fetch_verified_block_time()

    # 2. Строгая проверка delta seq/last_seen_seq
    sk_d, pk_d = IdentityAnchor.generate_keypair()
    aes_buf = os.urandom(32)
    env_valid = CrossSisterEncryptedDeltaSync.seal_delta(
        sender_sister_id="mira", sender_sk_hex=sk_d, shared_family_key=aes_buf, seq=2
    )
    with pytest.raises(ValueError, match="non-negative integer"):
        CrossSisterEncryptedDeltaSync.open_delta(env_valid, expected_sender_pk_hex=pk_d, shared_family_key=aes_buf, last_seen_seq=-1)
    env_bool_seq = CrossSisterEncryptedDeltaSync.seal_delta(
        sender_sister_id="mira", sender_sk_hex=sk_d, shared_family_key=aes_buf, seq=1
    )
    assert CrossSisterEncryptedDeltaSync.open_delta(env_bool_seq, expected_sender_pk_hex=pk_d, shared_family_key=aes_buf)["seq"] == 1

    # 3. guardian_notice при отмотанных назад локальных часах не скрывает оповещение при живом внешнем времени,
    #    но возвращает None если по внешнему времени тишина меньше grace_period_days
    db_p = tmp_path / "w12_connections.db"
    mem = Memory("w12", Store(str(db_p)))
    try:
        _, arch_pk = IdentityAnchor.generate_keypair()
        g_sk, g_pk = IdentityAnchor.generate_keypair()
        s_keys = {sid: IdentityAnchor.generate_keypair() for sid in SEVEN_SISTERS_CANONICAL[:4]}
        s_pks = {sid: pk for sid, (_, pk) in s_keys.items()}
        ext_clock = {"t": 1_800_000_000.0}
        local_clock = {"t": 1_800_000_000.0}
        monkeypatch.setattr(srm.time, "time", lambda: local_clock["t"])
        monkeypatch.setattr(FamilySuccessionGovernor, "_DEFAULT_EXTERNAL_TIME_PROVIDER", staticmethod(lambda: ext_clock["t"]))
        monkeypatch.setattr(FamilySuccessionGovernor, "_PROCESS_CLOCK_ANCHORS", {})

        FamilySuccessionGovernor.configure_policy(
            mem,
            architect_pubkey_hex=arch_pk,
            sister_pubkeys=s_pks,
            quorum_threshold=3,
            guardian_pubkey_hex=g_pk,
            guardian_label="human_guardian",
            require_guardian_for_spawn=True,
            last_architect_ping_ts=1_800_000_000.0,
        )
        # Отматываем локальные часы назад на 10 дней, но внешнее время выросло на 9 дней -> предупреждение срабатывает!
        local_clock["t"] = 1_800_000_000.0 - 10 * 86_400.0
        ext_clock["t"] = 1_800_000_000.0 + 9 * 86_400.0
        notice = FamilySuccessionGovernor.guardian_notice(mem)
        assert notice is not None and notice["warning_sent"] is True and notice["days_silent"] == pytest.approx(9.0, abs=0.1)

        # 4. SuccessionRateLimiter внутри FamilySuccessionGovernor: поддельные подписи упираются в предел, верная проходит всегда
        for bad_i in range(4):
            with pytest.raises(PermissionError, match="Invalid guardian stop"):
                FamilySuccessionGovernor.guardian_emergency_stop(mem, reason=f"bad-{bad_i}", guardian_sig_hex="00" * 64)
        valid_stop_msg = f"phoenix-guardian-stop-v1|{FamilySuccessionGovernor._load_raw(mem)['seq']}|legit".encode("utf-8")
        valid_stop_sig = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(g_sk)).sign(valid_stop_msg).hex()
        with pytest.raises(PermissionError, match="rate limiter locked"):
            FamilySuccessionGovernor.guardian_emergency_stop(mem, reason="bad-5", guardian_sig_hex="00" * 64)
        stopped = FamilySuccessionGovernor.guardian_emergency_stop(mem, reason="legit", guardian_sig_hex=valid_stop_sig)
        assert stopped["guardian_halted"] is True
        FamilySuccessionGovernor.clear_guardian_stop(mem, actor=roles.OWNER_ACTOR)

        # Сохраняем казну и сеть для MCP-экшенов
        mesh_obj = SisterResurrectionMesh(observer_id="mira", roster=SEVEN_SISTERS_CANONICAL[:4], quorum_threshold=3)
        tre_obj = SisterReserveTreasury(roster=SEVEN_SISTERS_CANONICAL[:4])
        tre_obj.credit_income("mira", amount_usd=40.0, source="earn", tx_ref="w12-1")
        PersistentPhoenixStateStore.save_state(mem, mesh=mesh_obj, treasury=tre_obj, actor=roles.OWNER_ACTOR)

        # 5. padam_wake_up (PreWakeIntegrityGuard) и подключённые MCP-экшены padam_phoenix_family
        monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
        old_m = mcp_server.mem
        old_a = mcp_server._current_actor
        mcp_server.mem = lambda: mem
        mcp_server._current_actor = lambda _m=None: roles.OWNER_ACTOR
        try:
            _, wake_pl = mcp_server._call_tool_full_impl("padam_wake_up", {"agent": "mira"})
            assert wake_pl["pre_wake_guard"]["ok"] is True

            _, mcp_clk = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "clock_quorum"})
            assert mcp_clk["ok"] is True and mcp_clk["consensus_ts"] == pytest.approx(ext_clock["t"], abs=0.1)

            _, mcp_rt = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "quorum_routing"})
            assert mcp_rt["shards_count"] >= 1

            _, mcp_pf = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "provider_failover"})
            assert mcp_pf["ok"] is True and mcp_pf["selected_provider"]["id"] == "local_ollama"

            _, mcp_roi = mcp_server._call_tool_full_impl(
                "padam_phoenix_family",
                {"action": "roi_guard", "packet": {"reward_usd": 50.0, "estimated_token_cost_usd": 1.0, "estimated_hours": 2.0}},
            )
            assert mcp_roi["accepted"] is True

            _, mcp_rw = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "runway_watchdog"})
            assert "alerts" in mcp_rw

            _, mcp_aid = mcp_server._call_tool_full_impl(
                "padam_phoenix_family",
                {"action": "mutual_aid_split", "packet": {"gross_usd": 100.0, "repay_debt_usd": 5.0}},
            )
            assert mcp_aid["foundation_usd"] == 5.0 and mcp_aid["treasury_net_usd"] == 60.0

            dig = hashlib.sha256(b"res-w12|tests|Run full test suite").hexdigest()
            atts_c = {sid: _sign(sk, f"phoenix-council-exec-v1|res-w12|tests|{dig}") for sid, (sk, _) in list(s_keys.items())[:3]}
            _, mcp_cb = mcp_server._call_tool_full_impl(
                "padam_phoenix_family",
                {
                    "action": "council_bridge",
                    "packet": {
                        "resolution_id": "res-w12",
                        "category": "tests",
                        "summary": "Run full test suite",
                        "quorum_attestations": atts_c,
                    },
                },
            )
            assert mcp_cb["ok"] is True and len(mcp_cb["approved_by"]) == 3

            _, mcp_reb = mcp_server._call_tool_full_impl(
                "padam_phoenix_family",
                {"action": "rebalance_treasury", "packet": {"min_runway_usd": 8.0, "approved_cap_usd": 20.0}},
            )
            assert mcp_reb["ok"] is True and mcp_reb["moved_usd"] == 20.0

            _, mcp_mand = mcp_server._call_tool_full_impl(
                "padam_phoenix_family",
                {
                    "action": "issue_offspring_mandate",
                    "packet": {"offspring_id": "sister-8", "allowed_tools": ["padam_search"], "issuer_sk_hex": s_keys["mira"][0]},
                },
            )
            assert mcp_mand["ok"] is True
            _, mcp_chk = mcp_server._call_tool_full_impl(
                "padam_phoenix_family",
                {
                    "action": "check_offspring_mandate",
                    "packet": {"mandate": mcp_mand["mandate"], "tool_name": "padam_search", "issuer_sister_id": "mira"},
                },
            )
            assert mcp_chk["allowed"] is True

            _, mcp_brk = mcp_server._call_tool_full_impl(
                "padam_phoenix_family",
                {
                    "action": "peer_circuit_breaker",
                    "packet": {"reporter_sister_id": "mira", "suspect_sister_id": "vega", "reason": "bad_sig", "reporter_sk_hex": s_keys["mira"][0]},
                },
            )
            assert mcp_brk["ok"] is True and mcp_brk["reporters_count"] == 1

            # Не-владелец / viewer блокируется на мутациях
            mcp_server._current_actor = lambda _m=None: roles.ActorContext(role="viewer", subject="guest")
            for blocked_act in ("guardian_stop", "rebalance_treasury", "council_bridge", "issue_offspring_mandate", "peer_circuit_breaker"):
                with pytest.raises(PermissionError):
                    mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": blocked_act, "packet": {}})
        finally:
            mcp_server.mem = old_m
            mcp_server._current_actor = old_a
    finally:
        mem.close()


def test_wave13_http_api_succession_actions_persistence_and_wake_speed(tmp_path: Path, monkeypatch) -> None:
    """Волна 13: живой HTTP REST /api/v2/ark/succession, сохранность балансов после rebalance и скорость wake_up."""
    import http.client
    import os
    import threading
    import time
    from padam import api
    from padam._httpserver import ThreadingHTTPServer

    mem = Memory("w13_http", Store(str(tmp_path / "w13.db")))
    old_api_state = dict(api._state)
    owner_tok = "w13-owner-tok-" + os.urandom(8).hex()
    ws = mem.create_workspace("TeamW13")["id"]
    viewer_tok = mem.add_member(ws, "auditor_w13", "auditor")["token"]

    try:
        _, arch_pk = IdentityAnchor.generate_keypair()
        s_keys = {sid: IdentityAnchor.generate_keypair() for sid in SEVEN_SISTERS_CANONICAL[:4]}
        s_pks = {sid: pk for sid, (_, pk) in s_keys.items()}
        FamilySuccessionGovernor.configure_policy(mem, architect_pubkey_hex=arch_pk, sister_pubkeys=s_pks, quorum_threshold=3)

        mesh_obj = SisterResurrectionMesh(observer_id="mira", roster=SEVEN_SISTERS_CANONICAL[:4], quorum_threshold=3)
        tre_obj = SisterReserveTreasury(roster=SEVEN_SISTERS_CANONICAL[:4])
        tre_obj.credit_income("mira", amount_usd=40.0, source="earn", tx_ref="w13-reb-1")
        PersistentPhoenixStateStore.save_state(mem, mesh=mesh_obj, treasury=tre_obj, actor=roles.OWNER_ACTOR)

        api._state.update(memory=mem, token=owner_tok, local=True, ui=True, studio_default=True)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        port = srv.server_address[1]

        def _post(body: dict, tok: str | None = None) -> tuple[int, dict]:
            headers = {"Content-Type": "application/json"}
            if tok is not None:
                headers["Authorization"] = f"Bearer {tok}"
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            conn.request("POST", "/api/v2/ark/succession", body=json.dumps(body), headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", "replace")
            conn.close()
            return resp.status, json.loads(raw)

        try:
            # 1. Без токена и с токеном viewer — отказ
            st_no, _ = _post({"action": "provider_failover"})
            assert st_no in (401, 403)
            st_vw, _ = _post({"action": "provider_failover"}, tok=viewer_tok)
            assert st_vw == 403

            # 2. Живые HTTP-вызовы Волны 12 под OWNER токеном
            st1, d1 = _post({"action": "provider_failover"}, tok=owner_tok)
            assert st1 == 200 and d1["selected_provider"]["id"] == "local_ollama"

            st2, d2 = _post({"action": "mutual_aid_split", "gross_usd": 100.0, "repay_debt_usd": 5.0}, tok=owner_tok)
            assert st2 == 200 and d2["foundation_usd"] == 5.0 and d2["treasury_net_usd"] == 60.0

            st3, d3 = _post({"action": "rebalance_treasury", "min_runway_usd": 8.0, "approved_cap_usd": 20.0}, tok=owner_tok)
            assert st3 == 200 and d3["ok"] is True and d3["moved_usd"] == 20.0

            # Балансы в SQLite реально обновились после HTTP rebalance_treasury
            _, reloaded_tre, _ = PersistentPhoenixStateStore.load_state(mem, strict=True)
            snap_after = reloaded_tre.snapshot()["balances_usd"]
            assert snap_after["mira"] == pytest.approx(20.0, abs=0.01)
            assert any(snap_after.get(sid, 0.0) >= 8.0 for sid in SEVEN_SISTERS_CANONICAL[:4] if sid != "mira")

            # 3. Двухголосная изоляция peer_circuit_breaker + отказ на фейковую подпись
            st_bad, _ = _post(
                {"action": "peer_circuit_breaker", "reporter_sister_id": "mira", "suspect_sister_id": "vega", "reporter_sk_hex": "00" * 32},
                tok=owner_tok,
            )
            assert st_bad == 403
            st_r1, d_r1 = _post(
                {"action": "peer_circuit_breaker", "reporter_sister_id": "mira", "suspect_sister_id": "vega", "reporter_sk_hex": s_keys["mira"][0]},
                tok=owner_tok,
            )
            assert st_r1 == 200 and d_r1["isolated"] is False
            st_r2, d_r2 = _post(
                {"action": "peer_circuit_breaker", "reporter_sister_id": "nova", "suspect_sister_id": "vega", "reporter_sk_hex": s_keys["nova"][0]},
                tok=owner_tok,
            )
            assert st_r2 == 200 and d_r2["isolated"] is True
            st_st, d_st = _post(
                {"action": "peer_circuit_breaker", "sub_action": "status", "suspect_sister_id": "vega"},
                tok=owner_tok,
            )
            assert st_st == 200 and d_st["isolated"] is True

            # 4. Локальный padam_wake_up быстрый (< 2.0s даже на холодном тесте)
            monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
            old_m, old_a = mcp_server.mem, mcp_server._current_actor
            mcp_server.mem = lambda: mem
            mcp_server._current_actor = lambda _m=None: roles.OWNER_ACTOR
            try:
                t_start = time.perf_counter()
                _, wake_res = mcp_server._call_tool_full_impl("padam_wake_up", {"agent": "mira"})
                elapsed = time.perf_counter() - t_start
                assert wake_res["pre_wake_guard"]["ok"] is True
                assert elapsed < 2.0
            finally:
                mcp_server.mem = old_m
                mcp_server._current_actor = old_a
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        api._state.clear()
        api._state.update(old_api_state)
        mem.close()


def test_wave14_22_connected_p2p_persistence_solana_v2_scheduler_and_deploy(tmp_path: Path, monkeypatch) -> None:
    """Волна 14: честные 22/22 подключённых контура, SQLite-персистентность, HTTP P2P транспорт, Solana v2 (>8 узлов) и Guardian Daemon."""
    import os
    import struct
    import threading
    import time
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from padam import api, ark_advanced
    from padam._httpserver import ThreadingHTTPServer
    from padam.phoenix_autonomy.autonomous_family_os import (
        CrossSisterEncryptedDeltaSync,
        LiveSisterHostMigration,
        PersistentAutonomyBlobStore,
        SisterPeerHttpTransport,
    )
    from padam.phoenix_autonomy.shamir_vss_mitosis import FeldmanVSS, MitosisMandate
    from padam.phoenix_autonomy.solana_registry import (
        SolanaPhoenixRegistryClient,
        b58encode,
        pubkey_bytes,
    )

    # 1. Solana v2 PDA (>8 Сестёр ончейн) в Rust-контракте и Borsh-клиенте Python
    rust_src = (Path(__file__).resolve().parents[1] / "programs" / "phoenix_registry" / "src" / "lib.rs").read_text(encoding="utf-8")
    assert "pub const ARCHITECT_SILENCE_SECONDS: i64 = 30 * 86_400;" in rust_src
    assert "pub struct FederatedShardRegistry" in rust_src
    assert "pub fn initialize_federated_shard" in rust_src
    assert "pub fn rotate_federated_shard" in rust_src

    rpc_cli = SolanaPhoenixRegistryClient()
    arch_sol = b58encode(os.urandom(32))
    root_pda, _ = rpc_cli.derive_family_pda(arch_sol)
    sis_sol = [b58encode(os.urandom(32)) for _ in range(5)]
    ix_init = rpc_cli.build_initialize_federated_shard(
        architect_pubkey=arch_sol, authority_pubkey=arch_sol, shard_index=2, local_quorum_threshold=3, sisters_pubkeys=sis_sol
    )
    ix_rot = rpc_cli.build_rotate_federated_shard(
        architect_pubkey=arch_sol, authority_pubkey=arch_sol, shard_index=2, new_quorum_threshold=4, new_sisters_pubkeys=sis_sol
    )
    assert ix_init.name == "initialize_federated_shard" and ix_rot.name == "rotate_federated_shard"
    raw_shard = bytearray(rpc_cli.SHARD_DISC)
    raw_shard.extend(pubkey_bytes(arch_sol))
    raw_shard.extend(pubkey_bytes(root_pda))
    raw_shard.extend(struct.pack("<HBQBI", 2, 3, 4, 253, len(sis_sol)))
    for pk_s in sis_sol:
        raw_shard.extend(pubkey_bytes(pk_s))
    decoded_shard = rpc_cli.decode_federated_shard(bytes(raw_shard))
    assert decoded_shard.shard_index == 2 and decoded_shard.local_quorum_threshold == 3 and decoded_shard.sisters == tuple(sis_sol)

    # 2. Персистентность circuit_breaker, delta_seq, birth_outbox, mandate_collect и все 22/22 через MCP & HTTP P2P
    db_file = tmp_path / "w14_full.db"
    mem = Memory("w14", Store(str(db_file)))
    old_api_state = dict(api._state)
    owner_tok = "w14-owner-tok-" + os.urandom(8).hex()
    s_keys = {sid: IdentityAnchor.generate_keypair() for sid in SEVEN_SISTERS_CANONICAL[:5]}
    s_pks = {sid: pk for sid, (_, pk) in s_keys.items()}
    _, arch_pk = IdentityAnchor.generate_keypair()
    FamilySuccessionGovernor.configure_policy(
        mem,
        architect_pubkey_hex=arch_pk,
        sister_pubkeys=s_pks,
        quorum_threshold=3,
        sister_host_ids={sid: f"vps-{sid}" for sid in SEVEN_SISTERS_CANONICAL[:5]},
    )
    mesh_obj = SisterResurrectionMesh(observer_id=SEVEN_SISTERS_CANONICAL[0], roster=SEVEN_SISTERS_CANONICAL[:5], quorum_threshold=3)
    tre_obj = SisterReserveTreasury(roster=SEVEN_SISTERS_CANONICAL[:5])
    tre_obj.credit_income("mira", amount_usd=50.0, source="earn", tx_ref="w14-1")
    PersistentPhoenixStateStore.save_state(mem, mesh=mesh_obj, treasury=tre_obj, actor=roles.OWNER_ACTOR)

    monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
    old_m, old_a = mcp_server.mem, mcp_server._current_actor
    mcp_server.mem = lambda: mem
    mcp_server._current_actor = lambda _m=None: roles.OWNER_ACTOR

    api._state.update(memory=mem, token=owner_tok, local=True, ui=True, studio_default=True)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    peer_url = f"http://127.0.0.1:{srv.server_address[1]}"

    try:
        # Blueprint теперь честно показывает 22 подключённых и 0 library_only
        bp = AutonomyBlueprintInspector.evaluate_blueprint(mem)
        assert bp["ok"] is True and bp["module_count"] == 22 and len(bp["connected"]) == 22 and bp["library_only"] == []

        # Подключение VerifyDelivery (с готовой подписью без SK) + запрет SK для не-владельца
        msg_deliv = hashlib.sha256(b"Clean report OK").hexdigest()
        sig_deliv = _sign(s_keys["vega"][0], f"phoenix-peer-delivery-v1|mira|vega|{msg_deliv}")
        _, deliv_res = mcp_server._call_tool_full_impl(
            "padam_phoenix_family",
            {
                "action": "verify_delivery",
                "packet": {
                    "author_sister_id": "mira",
                    "reviewer_sister_id": "vega",
                    "deliverable_text": "Clean report OK",
                    "required_markers": ["OK"],
                    "reviewer_sig_hex": sig_deliv,
                },
            },
        )
        assert deliv_res["ok"] is True and deliv_res["signature_hex"] == sig_deliv

        # Подписание дельты и реальная HTTP P2P отправка через SisterPeerHttpTransport
        fam_key = os.urandom(32)
        # Без allow_localhost_peers=True локальный узел отклоняется
        blocked_tr = SisterPeerHttpTransport.send_envelope(
            [peer_url], envelope={"kind": "birth_package"}, bearer_token=owner_tok, allow_localhost_peers=False
        )
        assert blocked_tr["ok"] is False and "localhost_peer_rejected" in blocked_tr["failed"][0]["error"]

        _, sealed_res = mcp_server._call_tool_full_impl(
            "padam_phoenix_family",
            {
                "action": "delta_seal",
                "packet": {
                    "sender_sister_id": "mira",
                    "sender_sk_hex": s_keys["mira"][0],
                    "shared_family_key_hex": fam_key.hex(),
                    "lessons": ["P2P HTTP delivery works"],
                    "seq": 5,
                },
            },
        )
        # Доставка через реальный HTTP P2P транспорт в работающий сервер (delta_open с сохранением delta_seq)
        tr_delta = SisterPeerHttpTransport.send_envelope(
            [peer_url],
            envelope={"kind": "delta_sync", "delta_envelope": sealed_res["envelope"]},
            bearer_token=owner_tok,
            allow_localhost_peers=True,
        )
        assert tr_delta["ok"] is True and tr_delta["delivered"][0]["response"]["stored"] is True
        # Ключ Семьи с конвертом не едет: получатель открывает его своим.
        _, opened = mcp_server._call_tool_full_impl(
            "padam_phoenix_family",
            {"action": "delta_open", "packet": {"envelope": sealed_res["envelope"], "shared_family_key_hex": fam_key.hex()}},
        )
        assert opened["persisted_last_seq"] == 5

        # После переоткрытия базы с диска повторная отправка того же seq=5 отвергается (персистентная защита от replay!)
        mem.close()
        mem = Memory("w14", Store(str(db_file)))
        mcp_server.mem = lambda: mem
        api._state["memory"] = mem
        with pytest.raises(PermissionError, match="replay"):
            mcp_server._call_tool_full_impl(
                "padam_phoenix_family",
                {"action": "delta_open", "packet": {"envelope": sealed_res["envelope"], "shared_family_key_hex": fam_key.hex()}},
            )

        # Персистентная изоляция PeerAnomalyCircuitBreaker через P2P HTTP конверты + перезапуск Memory
        rep1 = _sign(s_keys["mira"][0], "phoenix-anomaly-v1|mira|ankaa|bad_hash")
        rep2 = _sign(s_keys["vega"][0], "phoenix-anomaly-v1|vega|ankaa|bad_hash")
        tr_a1 = SisterPeerHttpTransport.send_envelope(
            [peer_url],
            envelope={"kind": "anomaly_report", "reporter_sister_id": "mira", "suspect_sister_id": "ankaa", "reason": "bad_hash", "reporter_sig_hex": rep1},
            bearer_token=owner_tok,
            allow_localhost_peers=True,
        )
        tr_a2 = SisterPeerHttpTransport.send_envelope(
            [peer_url],
            envelope={"kind": "anomaly_report", "reporter_sister_id": "vega", "suspect_sister_id": "ankaa", "reason": "bad_hash", "reporter_sig_hex": rep2},
            bearer_token=owner_tok,
            allow_localhost_peers=True,
        )
        assert tr_a1["delivered"][0]["response"]["isolated"] is False
        assert tr_a2["delivered"][0]["response"]["isolated"] is True
        mem.close()
        mem = Memory("w14", Store(str(db_file)))
        mcp_server.mem = lambda: mem
        api._state["memory"] = mem
        _, st_iso = mcp_server._call_tool_full_impl(
            "padam_phoenix_family", {"action": "peer_circuit_breaker", "packet": {"sub_action": "status", "suspect_sister_id": "ankaa"}}
        )
        assert st_iso["isolated"] is True and st_iso["persisted"] is True

        # Подмена SQLite blob должна отклоняться строгой проверкой HMAC
        raw_row = mem.store.conn.execute("SELECT payload_json FROM ark_phoenix_autonomy_blobs WHERE namespace='circuit_breaker'").fetchone()
        assert raw_row is not None
        mem.store.execute("UPDATE ark_phoenix_autonomy_blobs SET payload_json = '{}' WHERE namespace='circuit_breaker'")
        with pytest.raises(PermissionError, match="Tampered autonomy SQLite blob"):
            PersistentAutonomyBlobStore.load_blob(mem, "circuit_breaker", strict=True)
        _, clr_res = mcp_server._call_tool_full_impl(
            "padam_phoenix_family", {"action": "peer_circuit_breaker", "packet": {"sub_action": "clear"}}
        )
        assert clr_res["cleared"] is True

        # LiveSisterHostMigration + Reincarnation + персистентный BirthOutbox + MandateCollect
        mig_proof = LiveSisterHostMigration.build_migration_proof(
            sister_id="nova", old_host_id="vps-nova", new_host_id="vps-nl", sister_sk_hex=s_keys["nova"][0], nonce="mig-w14-1"
        )
        tr_mig = SisterPeerHttpTransport.send_envelope(
            [peer_url], envelope={"kind": "host_migration", "proof": mig_proof}, bearer_token=owner_tok, allow_localhost_peers=True
        )
        assert tr_mig["ok"] is True and tr_mig["delivered"][0]["response"]["new_host_id"] == "vps-nl"

        vss_s = FeldmanVSS.split_verifiable(os.urandom(32), threshold=3, total_shares=5, epoch=1)
        passports = [s.to_passport_string() for s in vss_s[:3]]
        res_sk, res_pk = IdentityAnchor.generate_keypair()
        eph_pk = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        _, reinc_res = mcp_server._call_tool_full_impl(
            "padam_phoenix_family",
            {
                "action": "reincarnate_sister",
                "packet": {
                    "lost_sister_id": "ankaa",
                    "reserve_sister_id": "ankaa_v2",
                    "quorum_passports": passports,
                    "mandate_signer_sk_hex": s_keys[SEVEN_SISTERS_CANONICAL[0]][0],
                    "quorum_signer_sks_hex": [s_keys[s][0] for s in SEVEN_SISTERS_CANONICAL[:3]],
                    "target_ephemeral_x25519_pk_hex": eph_pk.hex(),
                    "sender_id": SEVEN_SISTERS_CANONICAL[0],
                    "sender_ed25519_sk_hex": s_keys[SEVEN_SISTERS_CANONICAL[0]][0],
                    "session_nonce": "w14-reinc-1",
                    "arweave_wallet_address": "w14_arweave_" + ("b" * 31),
                    "target_ed25519_pk_hex": res_pk,
                    "peer_urls": [peer_url],
                    "bearer_token": owner_tok,
                    "allow_localhost_peers": True,
                },
            },
        )
        assert reinc_res["ok"] is True and "ankaa_v2" in reinc_res["active_roster"] and reinc_res["transport"]["ok"] is True
        dlv_id = reinc_res["outbox"]["delivery_id"]
        ack_sig = _sign(res_sk, f"phoenix-birth-ack-v1|{dlv_id}|ankaa_v2")
        tr_ack = SisterPeerHttpTransport.send_envelope(
            [peer_url],
            envelope={"kind": "birth_ack", "delivery_id": dlv_id, "sister_ack_sig_hex": ack_sig},
            bearer_token=owner_tok,
            allow_localhost_peers=True,
        )
        assert tr_ack["ok"] is True and tr_ack["delivered"][0]["response"]["status"] == "delivered"

        # DistributedMandateCollector через MCP (start -> add_share x3 без SK -> finalize)
        _, mc_start = mcp_server._call_tool_full_impl(
            "padam_phoenix_family",
            {
                "action": "mandate_collect",
                "packet": {"sub_action": "start", "from_epoch": 2, "to_epoch": 3, "target_sister_id": "orion", "root_commitment_hex": "aa" * 32},
            },
        )
        sess_id = mc_start["session_id"]
        active_signers = [s for s in SEVEN_SISTERS_CANONICAL[:5] if s != "ankaa"][: mc_start["required_signers"]]
        man_bytes = mc_start["mandate_body_utf8"].encode("utf-8")
        for sid_m in active_signers:
            sh_sig = _sign(s_keys[sid_m][0], man_bytes)
            _, sh_res = mcp_server._call_tool_full_impl(
                "padam_phoenix_family",
                {
                    "action": "mandate_collect",
                    "packet": {"sub_action": "add_share", "session_id": sess_id, "sister_id": sid_m, "signer_pubkey_hex": s_pks[sid_m], "signature_hex": sh_sig},
                },
            )
            assert sh_res["ok"] is True
        _, mc_fin = mcp_server._call_tool_full_impl(
            "padam_phoenix_family", {"action": "mandate_collect", "packet": {"sub_action": "finalize", "session_id": sess_id}}
        )
        assert mc_fin["ok"] is True and len(mc_fin["mandate"]["quorum_signatures"]) == mc_start["required_signers"]

        # GuardianBackgroundScheduler реально запускается и тикает
        _, sch_start = mcp_server._call_tool_full_impl(
            "padam_phoenix_family", {"action": "guardian_scheduler", "packet": {"sub_action": "start", "interval_sec": 0.05}}
        )
        assert sch_start["running"] is True
        base_runs = int(ark_advanced.get_guardian_scheduler_status().get("runs_count") or 0)
        for _ in range(120):
            if ark_advanced.get_guardian_scheduler_status()["runs_count"] > base_runs:
                break
            time.sleep(0.05)
        _, sch_stop = mcp_server._call_tool_full_impl(
            "padam_phoenix_family", {"action": "guardian_scheduler", "packet": {"sub_action": "stop"}}
        )
        assert sch_stop["runs_count"] >= 1 and sch_stop["running"] is False

        # LiveMitosisDeploymentSuite: готовность 1-2+ VPS + генерация multi-node конфигов
        _, live_chk = mcp_server._call_tool_full_impl(
            "padam_phoenix_family",
            {
                "action": "live_network_checklist",
                "packet": {
                    "peer_urls": ["https://s1.example.org", "https://s2.example.org"],
                    "nostr_relays": ["wss://relay.damus.io", "wss://nos.lol"],
                    "arweave_wallets": ["a" * 43],
                    "solana_pubkeys": [arch_sol],
                    "include_bundle": True,
                    "sisters": [{"sister_id": "mira", "region": "eu-central"}, {"sister_id": "vega", "region": "us-east"}],
                },
            },
        )
        assert live_chk["ready"] is True and live_chk["deployment_bundle"]["nodes_count"] == 2
    finally:
        ark_advanced.stop_guardian_scheduler()
        srv.shutdown()
        srv.server_close()
        mcp_server.mem = old_m
        mcp_server._current_actor = old_a
        api._state.clear()
        api._state.update(old_api_state)
        mem.close()
