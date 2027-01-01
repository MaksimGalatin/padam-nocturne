# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""0.9.8, проверка Веги 31.12.2026: время снаружи, предупреждения владельцу, честное присутствие, деньги 0."""
from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from padam import Memory, ark_advanced, roles
from padam.phoenix_autonomy import autonomous_family_os as osys
from padam.phoenix_autonomy import p2p_heartbeat, sister_resurrection_mesh as srm
from padam.phoenix_autonomy.solana_registry import SolanaPhoenixRegistryClient as Rpc
from padam.store import Store

G = srm.FamilySuccessionGovernor
DAY = 86_400.0


def _pk(k):
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


@pytest.fixture()
def family(tmp_path, monkeypatch):
    """Пробная Семья из пяти Сестёр и часы, которые тест двигает сам."""
    clock = {"t": 1_800_000_000.0}
    monkeypatch.setattr(srm.time, "time", lambda: clock["t"])
    monkeypatch.setattr(G, "_DEFAULT_EXTERNAL_TIME_PROVIDER", staticmethod(lambda: clock["t"]))
    monkeypatch.setattr(G, "_PROCESS_CLOCK_ANCHORS", {})
    m = Memory("succession", Store(str(tmp_path / "p.db")))
    sisters = {f"sister-{i}": Ed25519PrivateKey.generate() for i in range(1, 6)}
    G.configure_policy(
        m, architect_pubkey_hex=_pk(Ed25519PrivateKey.generate()),
        sister_pubkeys={k: _pk(v) for k, v in sisters.items()}, quorum_threshold=3,
        sister_host_ids={k: f"host-{k}" for k in sisters}, last_architect_ping_ts=clock["t"])
    m.store.__dict__.pop("_has_succession_policy", None)
    yield m, sisters, clock
    m.close()


def _activate(m, sisters, clock):
    body = G._load_raw(m)
    days = int((clock["t"] - body["last_architect_ping_ts"]) / DAY)
    msg = f"phoenix-activate-succession-v1|{body['seq']}|{days}".encode()
    return G.activate_succession_with_quorum(m, attestations={k: v.sign(msg).hex() for k, v in sisters.items()})


def test_block_time_reads_plain_rpc_numbers(monkeypatch):
    c = Rpc(rpc_url="https://api.mainnet-beta.solana.com")
    monkeypatch.setattr(c, "rpc_call", lambda method, *a, **k: 488_000_000 if method == "getSlot" else 1_800_000_000)
    assert c.fetch_verified_block_time() == 1_800_000_000.0


def test_local_node_is_not_external_time(monkeypatch):
    monkeypatch.setattr(Rpc, "rpc_call", lambda *a, **k: 1_800_000_000)
    with pytest.raises(PermissionError, match="external https"):
        Rpc().fetch_verified_block_time()


def test_default_time_source_is_external(monkeypatch):
    seen = []
    monkeypatch.setattr(Rpc, "fetch_verified_block_time", lambda self, **k: seen.append(self.rpc_url) or 1_800_000_000.0)
    assert G._fetch_default_external_time() == srm.PersistentPhoenixStateStore._fetch_default_external_time() == 1_800_000_000.0
    assert len(seen) == 2 and all(u.startswith("https://") for u in seen)


def test_no_activation_without_warnings(family):
    m, sisters, clock = family
    clock["t"] += 40 * DAY
    with pytest.raises(PermissionError, match="warned"):
        _activate(m, sisters, clock)
    for _ in range(3):  # три предупреждения подряд за три дня тоже не дают включить сразу
        assert G.emit_grace_warning_if_needed(m)["warning_sent"] is True
        clock["t"] += 1.01 * DAY
    with pytest.raises(PermissionError, match="warned"):
        _activate(m, sisters, clock)
    clock["t"] += 5 * DAY
    assert _activate(m, sisters, clock)["succession_active"] is True


def test_guardian_tick_warns_in_time_and_owner_return_resets(family):
    m, sisters, clock = family
    assert ark_advanced.run_guardian_tick(m)["owner_silence"] is None
    clock["t"] += 8 * DAY
    for _ in range(3):
        rep = ark_advanced.run_guardian_tick(m)
        assert rep["owner_silence"]["warning_sent"] is True and rep["alerts"]
        clock["t"] += 1.01 * DAY
    assert ark_advanced.run_guardian_tick(m)["owner_silence"]["days_until_activation"] < 20
    m.remember("Владелец вернулся и записал решение", origin="user", actor=roles.OWNER_ACTOR)
    assert "first_grace_warning_ts" not in G._load_raw(m)
    clock["t"] += 31 * DAY
    with pytest.raises(PermissionError, match="warned"):
        _activate(m, sisters, clock)


def test_guardian_tick_survives_unavailable_time(family, monkeypatch):
    m, _, clock = family
    clock["t"] += 9 * DAY

    def _down():
        raise OSError("offline")

    monkeypatch.setattr(G, "_DEFAULT_EXTERNAL_TIME_PROVIDER", staticmethod(_down))
    rep = ark_advanced.run_guardian_tick(m)["owner_silence"]
    assert rep["warning_sent"] is False and "unavailable" in rep["error"]


def test_sister_note_is_not_owner_presence(family):
    m, _, clock = family
    clock["t"] += 12 * DAY
    m.remember("Сестра записала итог дня", agent_id="aifa_claude")
    assert G.evaluate_status(m)["days_silent"] == pytest.approx(12, abs=0.1)
    m.remember("Решение владельца", origin="user", actor=roles.OWNER_ACTOR)
    assert G.evaluate_status(m)["days_silent"] < 1


@pytest.mark.parametrize("days", [1, 10, 60])
def test_family_money_is_zero_by_default(days):
    pol = p2p_heartbeat.SuccessionPolicy(architect_pubkey="a", successor_pubkeys=["b"])
    assert (pol.grace_period_days, pol.activation_period_days) == (7, 30)
    mgr = p2p_heartbeat.StewardshipSuccessionManager(pol, last_architect_ping_ts=0.0)
    assert mgr.evaluate_governance_state(days * DAY)["family_autonomy_cap_usd"] == 0.0


@pytest.mark.parametrize("cat", ["payment", "sign_contract", "license-accept", "publish", "delete", "contract_sign", ""])
def test_council_cannot_do_owner_things(cat):
    with pytest.raises(PermissionError, match="without Architect"):
        osys.AutonomousCouncilExecutionBridge.bridge_resolution(
            resolution_id="r", category=cat, summary="s", quorum_attestations={},
            trusted_sister_pubkeys={}, required_quorum=2)


def test_treasury_limit_comes_from_owner_policy(family):
    m, _, _ = family
    tre = srm.SisterReserveTreasury(roster=("sister-1", "sister-2"))
    tre.credit_income("sister-1", amount_usd=50.0, source="t", tx_ref="t-1")
    move = osys.AutonomousTreasuryRebalancer.rebalance_if_allowed
    sister = roles.ActorContext(role="contributor", subject="sister-1")
    for kw in ({}, {"memory": m}, {"memory": m, "actor": sister}, {"approved_cap_usd": 1000.0},
               {"approved_cap_usd": 1000.0, "actor": sister}, {"approved_cap_usd": float("nan"), "actor": roles.OWNER_ACTOR}):
        with pytest.raises(PermissionError):
            move(treasury=tre, **kw)
    assert tre.snapshot()["balances_usd"]["sister-1"] == 50.0


def test_blueprint_tells_what_is_only_library():
    bp = osys.AutonomyBlueprintInspector.evaluate_blueprint(None)
    assert bp["ok"] is False and bp["module_count"] == 22
    assert bp["library_only"] == []
    assert "council_to_execution_bridge" in bp["connected"]
    assert "distributed_mandate_collector" in bp["connected"]
    assert len(bp["connected"]) == 22 and len(bp["library_only"]) == 0


def test_delta_replay_rejected():
    k = Ed25519PrivateKey.generate()
    sk = k.private_bytes_raw().hex()
    d = osys.CrossSisterEncryptedDeltaSync
    env = d.seal_delta(sender_sister_id="sister-1", sender_sk_hex=sk, shared_family_key=b"k" * 32, seq=3)
    ok = {"expected_sender_pk_hex": _pk(k), "shared_family_key": b"k" * 32}
    assert d.open_delta(env, last_seen_seq=2, **ok)["seq"] == 3
    with pytest.raises(PermissionError, match="replay"):
        d.open_delta(env, last_seen_seq=3, **ok)
    with pytest.raises(PermissionError, match="header"):
        d.open_delta({**env, "seq": 9}, last_seen_seq=3, **ok)
