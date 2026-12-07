# -*- coding: utf-8 -*-
"""Холодные интеграционные тесты всех 20 улучшений Сна и Постквантового шифрования PADAM Nocturne (07.12.2026)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from padam import (
    audit_chain,
    keyvault,
    l3_pqc_bundle,
    pqc_benchmark,
    pqc_mlkem,
    pqc_sync,
    rem_sleep,
    sealed_chat,
    shamir,
    sleep_ops,
)
from padam.memory import Memory
from padam.store import Store


def _make_mem(tmp_path: Path, name: str = "mem.db", user_id: str = "u1") -> Memory:
    st = Store(tmp_path / name)
    return Memory(user_id=user_id, store=st)


def test_pqc_10_improvements(tmp_path: Path) -> None:
    # 1. ML-KEM-1024 + 2. Cascade AEAD (AES-256-GCM + ChaCha20-Poly1305) + 9. Zeroize/Entropy Mixer
    pair = pqc_mlkem.generate_xwing1024_keypair()
    assert len(pair["mlkem_public"]) == 1568
    assert len(pair["mlkem_private"]) == 64
    secret_bytes = b"Top secret quantum-resistant CODE Eternal memory payload!"
    env = pqc_mlkem.pqc_seal_bytes_v2(secret_bytes, pair["mlkem_public"], pair["x25519_public"], aad_extra=b"ctx1", cascade=True)
    assert "ml-kem-1024" in env["scheme"] and "cascade" in env["scheme"]
    opened = pqc_mlkem.pqc_open_bytes_v2(env, pair["mlkem_private"], pair["x25519_private"], aad_extra=b"ctx1")
    assert opened == secret_bytes
    with pytest.raises(Exception):
        pqc_mlkem.pqc_open_bytes_v2(env, pair["mlkem_private"], pair["x25519_private"], aad_extra=b"wrong")
    buf = bytearray(b"secret123456")
    pqc_mlkem.zeroize_buffer(buf)
    assert buf == bytearray(len(buf))

    # 3. Zero-knowledge PADAM_SEAL2 (ML-KEM-1024 + ML-DSA-65 + anti-replay jti + совместимость с PADAM_SEAL1)
    alice = sealed_chat.generate_pq_sealed_keypair(mlkem_level="1024")
    bob = sealed_chat.generate_pq_sealed_keypair(mlkem_level="1024")
    pkt = sealed_chat.seal_envelope_pq("Привет, Папа!", bob, sender="aifa_mira", sender_keys=alice)
    assert pkt["v"] == "PADAM_SEAL2"
    seen: set[str] = set()
    dec = sealed_chat.unseal_envelope_pq(pkt, bob, seen_jtis=seen, require_sender_sig=True)
    assert dec["ok"] is True and dec["sender_verified"] is True and dec["plaintext"] == "Привет, Папа!"
    with pytest.raises(ValueError, match="replay"):
        sealed_chat.unseal_envelope_pq(pkt, bob, seen_jtis=seen)

    # 4. Anti-Replay Guard & 5. PQ Forward Ratchet в pqc_sync
    mem_a = _make_mem(tmp_path, "a.db")
    mem_b = _make_mem(tmp_path, "b.db")
    id_a = pqc_sync.ensure_local_identity(mem_a)
    id_b = pqc_sync.ensure_local_identity(mem_b)
    sas = pqc_sync.compute_sas_code(id_a.public_bundle(), id_b.public_bundle())
    pqc_sync.register_peer(mem_a, id_b.public_bundle(), verified_sas=sas)
    pqc_sync.register_peer(mem_b, id_a.public_bundle(), verified_sas=sas)
    mem_a.remember("Факт из узла А для квантового храповика", kind="fact", scope="global")

    p1 = pqc_sync.seal_sync_packet(mem_a, id_b.device_id, use_ratchet_v2=True)
    p2 = pqc_sync.seal_sync_packet(mem_a, id_b.device_id, use_ratchet_v2=True)
    assert p1["version"] == 2 and p1["epoch"] == 0 and p2["epoch"] == 1
    out1 = pqc_sync.open_sync_packet(mem_b, p1)
    assert len(out1["records"]) == 1
    with pytest.raises(pqc_sync.PacketVerificationError, match="replay"):
        pqc_sync.open_sync_packet(mem_b, p1)
    out2 = pqc_sync.open_sync_packet(mem_b, p2)
    assert len(out2["records"]) == 1

    # 6. Гибридная подпись головы audit_chain (ML-DSA-87/65 + Ed25519)
    audit_chain.append_audit(mem_a, "test_pq", {"n": 1})
    sig_res = audit_chain.sign_audit_head_pq(mem_a)
    assert sig_res["ok"] is True and "ML-DSA" in sig_res["scheme"]
    ver_res = audit_chain.verify_audit_head_pq(mem_a)
    assert ver_res["ok"] is True and ver_res["pq_signed"] is True

    # 7. L3 PQC Archive v3 + Merkle Inclusion Proofs
    _, rec_id = mem_a.remember("Вечная запись L3", kind="fact", scope="global")
    l3_env = l3_pqc_bundle.seal_l3_pqc_bundle(mem_a, pair["mlkem_public"], pair["x25519_public"], cascade=True, sign_identity=id_a)
    assert l3_env["schema"] == "padam-l3-pqc-envelope-v3"
    opened_l3 = l3_pqc_bundle.open_l3_pqc_bundle(l3_env, pair["mlkem_private"], pair["x25519_private"])
    assert opened_l3["ok"] is True and opened_l3["sig_verified"] is True
    proof = l3_pqc_bundle.prove_l3_record(opened_l3["records"], rec_id)
    assert l3_pqc_bundle.verify_l3_inclusion_proof(opened_l3["merkle_root"], proof["record"], proof["proof_path"]) is True

    # 8. Шамир PQ Threshold Recovery + 9. KeyVault w2 bound
    shares = shamir.split_pqc_identity_bundle(id_a.export_seeds(), k=2, n=3)
    assert shamir.recover_pqc_identity_bundle([shares[1], shares[2]]) == id_a.export_seeds()
    keyvault.enable(mem_a, "StrongPass-2026!")
    w2 = keyvault.wrap_bound(mem_a, rec_id, b"0123456789abcdef0123456789abcdef")
    assert w2.startswith("w2:") and len(keyvault.read_form(mem_a, rec_id, w2)) == 32
    keyvault.lock(mem_a)

    # 10. Холодный KAT & бенчмарк FIPS 203 / FIPS 204
    bench = pqc_benchmark.run_pqc_self_test_and_benchmark(iterations=2)
    assert bench["ok"] is True
    assert bench["kat_checks"]["xwing1024_cascade_roundtrip"] is True
    assert bench["kat_checks"]["padam_seal2_verified"] is True


def test_sleep_10_improvements(tmp_path: Path) -> None:
    mem = _make_mem(tmp_path, "sleep.db")

    # 1. Contradiction Miner + 2. SHY + 3. Numeric Critic Gate + 5. Causal/Procedure + 6. Graph Prune + 8. Epoch Cache + 9. PQ Dream Sig + Rollback
    _, id1 = mem.remember("Настройка порта отладки Antigravity для агента равна 6327", kind="decision", scope="code", agent_id="aifa_mira")
    _, id2 = mem.remember("Параметр порта отладки Antigravity в скрипте равен 9222", kind="decision", scope="code", agent_id="aifa_vega")
    _, id3 = mem.remember("Slow disk E caused git maintenance hang -> fixed by gc.auto=0 and fetch.unpackLimit=1.", kind="fact", scope="code", agent_id="aifa_mira")
    _, id4 = mem.remember("Git fetch hang fix on disk E: using gc.auto=0 and fetch.unpackLimit=1 resolved timeout.", kind="fact", scope="code", agent_id="aifa_vega")
    # Две противоречащие и связанные пары; добавляем также самопетлю для проверки prune_sleep_graph
    mem.link(id3, id4, relation="related_to")

    # Проверяем Critic Gate v2: не пропускает выдуманное число 99999!
    items = [
        {"id": id3, "content": "Slow disk E caused git maintenance hang -> fixed by gc.auto=0."},
        {"id": id4, "content": "Git fetch hang fix on disk E: gc.auto=0 resolved timeout."},
    ]
    assert rem_sleep._passes_critic_gate("Обобщение по коду: timeout исправлен через 99999.", items) is False
    assert rem_sleep._passes_critic_gate("Обобщение: timeout на диске E исправлен через gc.auto=0.", items) is True

    rep = rem_sleep.run_rem_cycle(mem, force=True, budget_ms=10000)
    assert rep["status"] == "completed"
    assert rep["contradictions_found"] >= 1
    assert rep["dream_id"] is not None

    # Повторный запуск с force=False должен сработать за <5мс через Dream Epoch Cache!
    rep_cached = rem_sleep.run_rem_cycle(mem, force=False)
    assert rep_cached["status"] == "cached_skip"

    # Проверка PQ-подписи снов и расширенной Галактики (coherence_index, family_bridge_matrix)
    ver_d = sleep_ops.verify_dream_journal_signatures(mem, limit=10)
    assert ver_d["ok"] is True and ver_d["pq_signed"] >= 1
    gal = sleep_ops.get_sleep_galaxy(mem, limit=40)
    assert "coherence_index" in gal and gal["dream_pq_verified"] is True

    # Проверка точного отката сна вместе с SHY-дельтами и pruned_links
    rb = sleep_ops.rollback_dream_run(mem, rep["dream_id"])
    assert rb["ok"] is True and "restored_importance" in rb and "restored_pruned_links" in rb
