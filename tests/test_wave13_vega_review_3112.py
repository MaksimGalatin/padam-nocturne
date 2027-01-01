# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""0.9.8, проверка Веги волн 12–13 (31.12.2026): чужие неверные подписи не запирают Семью и кнопку «СТОП»."""
from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from padam import roles
from padam.phoenix_autonomy import autonomous_family_os as osys
from padam.phoenix_autonomy.solana_registry import SolanaPhoenixRegistryClient as Rpc
from test_succession_owner_first_3112 import DAY, G, _activate, _pk, family  # noqa: F401

AGENT = roles.ActorContext(role="contributor", subject="sister-9", workspace_id=None, via_token=True)


def test_bad_signatures_never_lock_guardian_stop(family):
    m, sisters, clock = family
    guardian = Ed25519PrivateKey.generate()
    G.configure_policy(
        m, architect_pubkey_hex=_pk(Ed25519PrivateKey.generate()),
        sister_pubkeys={k: _pk(v) for k, v in sisters.items()}, quorum_threshold=3,
        guardian_pubkey_hex=_pk(guardian),
        sister_host_ids={k: f"host-{k}" for k in sisters}, last_architect_ping_ts=clock["t"])
    for _ in range(12):
        with pytest.raises(PermissionError):
            G.guardian_emergency_stop(m, reason="stop", guardian_sig_hex="00" * 64)
    seq = int(G._load_raw(m)["seq"])
    sig = guardian.sign(f"phoenix-guardian-stop-v1|{seq}|stop".encode()).hex()
    G.guardian_emergency_stop(m, reason="stop", guardian_sig_hex=sig)
    assert G._load_raw(m)["guardian_halted"] is True


def test_bad_signatures_never_lock_real_quorum(family):
    m, sisters, clock = family
    clock["t"] += 31 * DAY
    for _ in range(3):
        assert G.emit_grace_warning_if_needed(m)["warning_sent"] is True
        clock["t"] += 4 * DAY
    for _ in range(12):
        with pytest.raises(PermissionError):
            G.activate_succession_with_quorum(m, attestations={k: "00" * 64 for k in sisters})
    assert _activate(m, sisters, clock)["succession_active"] is True


@pytest.mark.parametrize("who", [None, AGENT])
def test_agent_cannot_point_program_to_foreign_host(monkeypatch, who):
    seen = []
    monkeypatch.setattr(Rpc, "fetch_verified_block_time", lambda self, **k: seen.append(self.rpc_url) or 1.0)
    with pytest.raises(PermissionError):
        osys.dispatch_family_os_action("clock_quorum", {"rpc_urls": ["https://evil.example/x"], "min_sources": 1}, actor=who)
    assert seen == []


def test_private_key_is_not_accepted_from_agent(family):
    m, sisters, _ = family
    with pytest.raises(PermissionError, match="private key"):
        osys.dispatch_family_os_action(
            "peer_circuit_breaker",
            {"reporter_sister_id": "sister-1", "suspect_sister_id": "sister-2", "reporter_sk_hex": "11" * 32},
            memory=m, actor=AGENT)


def test_signed_report_works_without_private_key(family):
    m, sisters, _ = family
    for rep, isolated in (("sister-1", False), ("sister-3", True)):
        sig = sisters[rep].sign(f"phoenix-anomaly-v1|{rep}|sister-2|bad".encode()).hex()
        pkt = {"reporter_sister_id": rep, "suspect_sister_id": "sister-2", "reason": "bad", "reporter_sig_hex": sig}
        assert osys.dispatch_family_os_action("peer_circuit_breaker", pkt, memory=m, actor=AGENT)["isolated"] is isolated
    with pytest.raises(PermissionError):
        osys.dispatch_family_os_action("peer_circuit_breaker", {**pkt, "reason": "other"}, memory=m, actor=AGENT)
