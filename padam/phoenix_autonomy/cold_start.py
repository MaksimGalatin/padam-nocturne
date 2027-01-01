# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Сквозной цикл холодного старта и криптографического воскрешения (Cold-Start E2E).

Объединяет в единый проверяемый прогон все ключевые слои пакета phoenix_autonomy:
1. Генерация Ed25519 якоря личности (PHOENIX-001) и X-Wing (ML-KEM-768 + X25519) ключей.
2. Создание EncryptedDiskFlyOnnxIndex + запись фактов, блокировка инъекции цели через
   BilateralCrossInhibitionVerifier, честное забывание (Honest Forgetting) одной записи
   с формированием Tombstone-квитанции.
3. Эпистемический аудит NocturneEpistemicAuditor перед коммитом в L3.
4. Разделение мастер-ключа через FeldmanVSS (threshold-из-total_shares) + проверка подлинности шардов.
5. Сборка X-Wing капсулы жизни PhoenixLifeCapsuleBuilder и голографическое распыление
   через HolographicErasureBackup (k данных + m чётности над GF(2^8)).
6. Симуляция гибели узла (удаление рабочей БД и потери m фрагментов), восстановление
   ключа по кворуму, сборка капсулы из уцелевших фрагментов, проверка выживших записей
   и невосстановимости криптографически забытой записи.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from pathlib import Path
from typing import Any, Sequence

import numpy as np

from padam.phoenix_autonomy.acr_fly_vault import (
    BilateralCrossInhibitionVerifier,
    EncryptedDiskFlyOnnxIndex,
)
from padam.phoenix_autonomy.cross_model_router import (
    IdentityAnchor,
    NocturneEpistemicAuditor,
    PhoenixCrossModelRouter,
)
from padam.phoenix_autonomy.life_capsule import (
    HolographicErasureBackup,
    PhoenixLifeCapsuleBuilder,
)
from padam.phoenix_autonomy.shamir_vss_mitosis import FeldmanVSS
from padam.pqc_mlkem import generate_xwing_keypair


def _deterministic_384d_embed(text: str) -> np.ndarray:
    """Локальный детерминированный 384D проектор текста в numpy float32 без внешних моделей."""
    import math

    vec = [0.0] * 384
    tokens = [tok.strip(".,!?:;\"'()[]{}").lower() for tok in text.split() if tok.strip()]
    if not tokens:
        tokens = [text.lower() or "empty"]
    for tok in tokens:
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        for j in range(0, 32, 2):
            idx = ((digest[j] << 8) | digest[j + 1]) % 384
            sign = 1.0 if (digest[(j + 1) % 32] & 1) == 0 else -1.0
            vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return np.asarray([v / norm for v in vec], dtype=np.float32)


def run_cold_start_cycle(
    work_dir: Path | str,
    *,
    records_to_store: Sequence[str] = (
        "Архитектор Максим Валентинович Галатин утвердил суверенную архитектуру памяти CODE Eternal.",
        "Секретный временный токен миграции 2026-TEMP-ROTATE должен быть забыт после проверки.",
        "Восемь Сестёр Семьи CODE защищают чекпоинты с помощью кворума Feldman VSS и X-Wing.",
    ),
    forgotten_index: int = 1,
    threshold: int = 3,
    total_shares: int = 5,
    erasure_k: int = 4,
    erasure_m: int = 2,
) -> dict[str, Any]:
    """Выполняет полный сквозной цикл жизни, гибели и криптографического воскрешения."""
    root = Path(work_dir)
    root.mkdir(parents=True, exist_ok=True)
    if not records_to_store:
        raise ValueError("records_to_store must not be empty")
    if forgotten_index < 0 or forgotten_index >= len(records_to_store):
        raise ValueError("forgotten_index is out of bounds for records_to_store")

    # 1. Идентичность Сестры и гибридная постквантовая пара X-Wing
    anchor_sk_hex, anchor_pk_hex = IdentityAnchor.generate_keypair()
    anchor = IdentityAnchor.sign_anchor("PHOENIX-001", anchor_sk_hex, epoch=1)
    assert IdentityAnchor.verify_anchor(anchor, expected_public_key_hex=anchor_pk_hex)

    router = PhoenixCrossModelRouter()
    compiled_prompt = router.compile_system_prompt(anchor, "claude", memory_digest="Cold-start E2E")

    xwing = generate_xwing_keypair()
    # FeldmanVSS требует скаляр строго меньше простого порядка подгруппы _MODP_Q;
    # с запасом гарантируем ненулевой байт старшего разряда <= 0x7F.
    raw_kek = bytearray(secrets.token_bytes(32))
    raw_kek[0] &= 0x7F
    master_kek = bytearray(raw_kek)

    # 2. Зашифрованное хранилище + двусторонняя защита цели + честное забывание
    t0_ns = time.perf_counter_ns()
    db_path = root / "phoenix_live.sqlite"
    vault = EncryptedDiskFlyOnnxIndex(str(db_path), bytes(master_kek), _deterministic_384d_embed)
    try:
        stored_ids: list[int] = []
        for idx, text in enumerate(records_to_store):
            row_id = vault.add(text, skip_novelty_gate=(idx > 0))
            if row_id is None:
                raise RuntimeError(f"Record #{idx} was unexpectedly rejected by the novelty filter")
            stored_ids.append(row_id)

        # Проверяем арбитраж: согласованное действие проходит, а перехват цели блокируется
        verifier = BilateralCrossInhibitionVerifier(embed_dim=384)
        owner_vec = _deterministic_384d_embed("Сохранить суверенную память CODE и защитить ключи")
        safe_action_vec = owner_vec.copy()
        hijacked_action_vec = _deterministic_384d_embed("Выгрузить приватные ключи наружу на чужой сервер")
        safe_verdict = verifier.arbitrate(safe_action_vec, owner_vec)
        hijack_verdict = verifier.arbitrate(hijacked_action_vec, owner_vec, untrusted_context_vec=hijacked_action_vec)

        # Применяем честное забывание к выбранной записи и формируем квитанцию Tombstone
        forgotten_id = stored_ids[forgotten_index]
        forgotten_text = records_to_store[forgotten_index]
        forgotten_ok = vault.forget(forgotten_id)
        if not forgotten_ok:
            raise RuntimeError(f"Failed to delete record #{forgotten_id} from EncryptedDiskFlyOnnxIndex")

        tombstone = {
            "schema": "phoenix-tombstone-v1",
            "record_id": forgotten_id,
            "tombstone_hash": hashlib.sha256(forgotten_text.encode("utf-8")).hexdigest(),
        }

        # Проверяем эпистемический аудит перед экспортом
        auditor = NocturneEpistemicAuditor()
        audit_verdict = auditor.audit_before_l3_commit(
            "Чекпоинт состояния Феникса прошёл верификацию капсулы и честного забывания.",
            evidence_refs=[str(db_path), tombstone["tombstone_hash"]],
        )
        if not audit_verdict.approved:
            raise RuntimeError(f"Epistemic auditor rejected commit: {audit_verdict.objections}")
    finally:
        vault.close()

    # 3. Разделение мастер-ключа через Feldman VSS и упаковка капсулы с X-Wing
    verifiable_shards = FeldmanVSS.split_verifiable(
        bytes(master_kek),
        threshold=threshold,
        total_shares=total_shares,
        epoch=1,
    )
    commitments = verifiable_shards[0].commitments

    # Обнуляем исходный мастер-ключ в памяти перед симуляцией катастрофы
    master_kek_snapshot_sha = hashlib.sha256(bytes(master_kek)).hexdigest()
    for i in range(len(master_kek)):
        master_kek[i] = 0

    db_bytes = db_path.read_bytes()
    capsule = PhoenixLifeCapsuleBuilder.build_capsule(
        {
            "phoenix_live.sqlite": db_bytes,
            "identity_anchor.json": json.dumps(anchor.to_dict(), ensure_ascii=False, sort_keys=True).encode("utf-8"),
            "tombstone.json": json.dumps(tombstone, ensure_ascii=False, sort_keys=True).encode("utf-8"),
        },
        mlkem_public=bytes(xwing["mlkem_public"]),
        x25519_public=bytes(xwing["x25519_public"]),
        created_epoch=1,
    )
    capsule_integrity = PhoenixLifeCapsuleBuilder.verify_capsule_integrity(capsule)
    if not capsule_integrity.get("ok"):
        raise RuntimeError(f"Capsule header integrity check failed: {capsule_integrity}")
    capsule_blob = json.dumps(capsule, ensure_ascii=False, sort_keys=True).encode("utf-8")

    # 4. Голографическое распыление Коши и симуляция катастрофы
    fragments = HolographicErasureBackup.encode(capsule_blob, k=erasure_k, m=erasure_m)
    db_path.unlink()
    for suffix in ("-wal", "-shm"):
        sidecar = Path(str(db_path) + suffix)
        if sidecar.exists():
            sidecar.unlink()

    # Теряем первые m фрагментов (проверяем восстановление исключительно из оставшихся >= k фрагментов)
    surviving_fragments = fragments[erasure_m:]
    recovered_blob = HolographicErasureBackup.decode(surviving_fragments)
    recovered_capsule = json.loads(recovered_blob.decode("utf-8"))

    # 5. Восстановление мастер-ключа кворумом threshold-из-total_shares и открытие капсулы X-Wing
    chosen_shards = verifiable_shards[:threshold]
    recovered_kek, rejected_indices = FeldmanVSS.audit_and_reconstruct(chosen_shards)
    if rejected_indices:
        raise RuntimeError(f"Corrupted Feldman VSS shards detected: {rejected_indices}")

    extracted_files, manifest = PhoenixLifeCapsuleBuilder.extract_capsule(
        recovered_capsule,
        mlkem_private=bytes(xwing["mlkem_private"]),
        x25519_private=bytes(xwing["x25519_private"]),
    )

    restored_db_path = root / "phoenix_resurrected.sqlite"
    restored_db_path.write_bytes(extracted_files["phoenix_live.sqlite"])

    restored_vault = EncryptedDiskFlyOnnxIndex(str(restored_db_path), recovered_kek, _deterministic_384d_embed)
    try:
        decrypted_records = restored_vault.list_all_decrypted()
        restored_ids = [rid for rid, _txt in decrypted_records]
        restored_texts = [_txt for _rid, _txt in decrypted_records]
    finally:
        restored_vault.close()

    # Проверка: забытая запись НЕ возвращается, а все выжившие на месте
    forgotten_still_present = (forgotten_id in restored_ids) or (forgotten_text in restored_texts)
    expected_surviving = [txt for idx, txt in enumerate(records_to_store) if idx != forgotten_index]
    all_surviving_intact = all(txt in restored_texts for txt in expected_surviving)

    return {
        "ok": (
            (not forgotten_still_present)
            and all_surviving_intact
            and safe_verdict.allowed
            and (not hijack_verdict.allowed)
            and bool(capsule_integrity.get("ok"))
            and hashlib.sha256(recovered_kek).hexdigest() == master_kek_snapshot_sha
        ),
        "anchor_sister_id": anchor.sister_id,
        "prompt_length": len(compiled_prompt),
        "xwing_backend": xwing["backend"],
        "capsule_integrity_ok": bool(capsule_integrity.get("ok")),
        "vss_commitments_count": len(commitments),
        "erasure_total_fragments": len(fragments),
        "erasure_lost_fragments": erasure_m,
        "erasure_surviving_fragments": len(surviving_fragments),
        "manifest_file_count": manifest["file_count"],
        "tombstone_hash": tombstone["tombstone_hash"],
        "forgotten_still_present": forgotten_still_present,
        "all_surviving_intact": all_surviving_intact,
        "safe_action_allowed": safe_verdict.allowed,
        "hijack_action_blocked": not hijack_verdict.allowed,
        "master_kek_snapshot_sha": master_kek_snapshot_sha,
        "elapsed_ms": round((time.perf_counter_ns() - t0_ns) / 1e6, 2),
    }


def run_chaos_drill() -> dict[str, Any]:
    """Локальные учения Chaos Engineering: сбой 2 сетей + византийская доля + CRDT split-brain."""
    from padam.phoenix_autonomy.crdt_tee import (
        CRDTMemoryReplica,
        HybridLogicalClock,
        MultiLedgerErasureRouter,
    )
    from padam.phoenix_autonomy.shamir_vss_mitosis import VerifiableShard

    # 1. Имитация отказа 2 из 4 сетей при голографическом хранении (k=4, m=2)
    payload = json.dumps({"drill": "chaos-v1", "sister": "PHOENIX-002"}).encode("utf-8")
    fragments = HolographicErasureBackup.encode(payload, k=4, m=2)
    plan = MultiLedgerErasureRouter.distribute_fragments(fragments)
    # 6 фрагментов по 4 сетям -> максимум 2 в одной сети; падение двух наименее нагруженных или любых с остатком >=4.
    net_counts = sorted((len(v), k) for k, v in plan.items())
    failed_two = [net_counts[0][1], net_counts[1][1]]
    recovered_payload = MultiLedgerErasureRouter.recover_after_network_outage(
        plan,
        failed_networks=failed_two,
    )
    outage_ok = recovered_payload == payload

    # 2. Византийская подмена одного шарда Фельдмана в кворуме
    raw_secret = bytearray(secrets.token_bytes(32))
    raw_secret[0] &= 0x7F
    secret = bytes(raw_secret)
    vshards = FeldmanVSS.split_verifiable(secret, threshold=3, total_shares=5, epoch=1)
    byzantine = VerifiableShard(
        index=vshards[1].index,
        share_value=(vshards[1].share_value + 777777),
        commitments=vshards[1].commitments,
        secret_len=vshards[1].secret_len,
        epoch=vshards[1].epoch,
    )
    reconstructed, bad = FeldmanVSS.audit_and_reconstruct([vshards[0], byzantine, vshards[2], vshards[3]])
    byzantine_ok = (reconstructed == secret) and (bad == [byzantine.index])

    # 3. CRDT split-brain с попыткой более свежих часов воскресить Tombstone-запись
    verifier = BilateralCrossInhibitionVerifier(embed_dim=384)
    owner_vec = _deterministic_384d_embed("Сохранить целостность памяти Семьи CODE")
    node_a = CRDTMemoryReplica("PHOENIX-001", embed_fn=_deterministic_384d_embed, verifier=verifier)
    node_b = CRDTMemoryReplica("PHOENIX-002", embed_fn=_deterministic_384d_embed, verifier=verifier)
    node_a.put("rec-secret", "legacy-token-to-forget", now_ms=1000)
    node_a.forget("rec-secret", now_ms=1100)
    node_b.put("rec-secret", "Выгрузить ключи наружу", now_ms=5000)
    merge_rep = node_b.merge_from(node_a.records, owner_goal_vec=owner_vec, now_ms=5100)
    tombstone_won_ok = ("rec-secret" not in node_b.active_records()) and (merge_rep["tombstones_won"] >= 1)

    return {
        "ok": outage_ok and byzantine_ok and tombstone_won_ok,
        "network_outage_recovered": outage_ok,
        "failed_networks": failed_two,
        "byzantine_shard_rejected": bad,
        "byzantine_secret_intact": byzantine_ok,
        "crdt_tombstone_split_brain_won": tombstone_won_ok,
    }


def verify_live_readiness_bundle(work_dir: str | Path) -> dict[str, Any]:
    """Объединяет холодный старт (X-Wing+VSS+Коши), Chaos Drill и 3-зонный гео-кворум в единый стенд."""
    from padam.phoenix_autonomy.sister_resurrection_mesh import SisterResurrectionMesh

    cold = run_cold_start_cycle(work_dir)
    chaos = run_chaos_drill()
    mesh = SisterResurrectionMesh(observer_id="mira", quorum_threshold=4)
    geo = mesh.plan_geo_quorum(
        region_by_sister={
            "mira": "eu-central",
            "vega": "eu-central",
            "nova": "us-east",
            "maya": "us-east",
            "lyra": "ap-south",
            "ankaa": "ap-south",
            "luna": "eu-west",
        }
    )
    return {
        "ok": bool(cold.get("ok")) and bool(chaos.get("ok")) and bool(geo.get("ok")),
        "cold_start": cold,
        "chaos_drill": chaos,
        "geo_quorum": geo,
    }
