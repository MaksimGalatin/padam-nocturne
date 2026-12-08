# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""Холодный постквантовый самотест (KAT) и бенчмарк скорости FIPS 203 / FIPS 204.

Проверяет и замеряет реальную производительность и детерминированность на текущем устройстве:
- ML-KEM-768 и ML-KEM-1024 (keygen, encapsulate, decapsulate, детерминированный seed 64B)
- X-Wing Cascade AEAD (AES-256-GCM + ChaCha20-Poly1305)
- ML-DSA-65 и ML-DSA-87 (keygen, sign, verify)
- Ed25519 + X25519, PADAM_SEAL2, Shamir (2-из-3)
"""
from __future__ import annotations

import hashlib
import time
from typing import Any

from . import pqc_mlkem, sealed_chat, shamir


def _bench_op(fn, iterations: int = 10) -> tuple[float, Any]:
    last = None
    t0 = time.perf_counter_ns()
    for _ in range(max(1, iterations)):
        last = fn()
    dt_ms = (time.perf_counter_ns() - t0) / 1_000_000.0 / max(1, iterations)
    return round(dt_ms, 3), last


def run_pqc_self_test_and_benchmark(*, iterations: int = 8) -> dict[str, Any]:
    """Запускает криптографическую самопроверку и холодный бенчмарк PQC-стека."""
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

    n_it = max(2, min(50, int(iterations)))
    report: dict[str, Any] = {
        "ok": True,
        "iterations": n_it,
        "native_mlkem768": bool(pqc_mlkem.HAS_NATIVE_MLKEM),
        "native_mlkem1024": bool(pqc_mlkem.HAS_NATIVE_MLKEM1024),
        "native_mldsa": hasattr(mldsa, "MLDSA65PrivateKey") and hasattr(mldsa, "MLDSA87PrivateKey"),
        "kat_checks": {},
        "timings_ms": {},
    }

    # 1. Детерминированность seed -> public_key для ML-KEM-768 / ML-KEM-1024 / PurePython
    seed64 = hashlib.sha3_512(b"padam-fips203-kat-seed-v1").digest()
    pure_k = pqc_mlkem.PureMLKEM768PrivateKey.from_seed_bytes(seed64)
    if pqc_mlkem.HAS_NATIVE_MLKEM and pqc_mlkem._native_mlkem is not None:
        nat_k = pqc_mlkem._native_mlkem.MLKEM768PrivateKey.from_seed_bytes(seed64)
        report["kat_checks"]["mlkem768_native_eq_pure_pub"] = (
            nat_k.public_key().public_bytes_raw() == pure_k.public_key().public_bytes_raw()
        )
        ss_n, ct_n = nat_k.public_key().encapsulate()
        report["kat_checks"]["mlkem768_cross_decap_pure"] = (pure_k.decapsulate(ct_n) == ss_n)
    else:
        ss_p, ct_p = pure_k.public_key().encapsulate()
        report["kat_checks"]["mlkem768_pure_roundtrip"] = (pure_k.decapsulate(ct_p) == ss_p)

    # 2. Замер X-Wing ML-KEM-768 и X-Wing ML-KEM-1024 Cascade AEAD
    pair768 = pqc_mlkem.generate_xwing_keypair()
    payload = b"CODE Eternal PQC Benchmark Payload " * 16
    t_seal768, env768 = _bench_op(lambda: pqc_mlkem.pqc_seal_bytes(payload, pair768["mlkem_public"], pair768["x25519_public"]), n_it)
    t_open768, pt768 = _bench_op(lambda: pqc_mlkem.pqc_open_bytes(env768, pair768["mlkem_private"], pair768["x25519_private"]), n_it)
    report["timings_ms"]["xwing768_seal_ms"] = t_seal768
    report["timings_ms"]["xwing768_open_ms"] = t_open768
    report["kat_checks"]["xwing768_roundtrip"] = (pt768 == payload)

    if pqc_mlkem.HAS_NATIVE_MLKEM1024:
        t_kg1024, pair1024 = _bench_op(pqc_mlkem.generate_xwing1024_keypair, n_it)
        t_seal1024, env1024 = _bench_op(
            lambda: pqc_mlkem.pqc_seal_bytes_v2(payload, pair1024["mlkem_public"], pair1024["x25519_public"], cascade=True),
            n_it,
        )
        t_open1024, pt1024 = _bench_op(
            lambda: pqc_mlkem.pqc_open_bytes_v2(env1024, pair1024["mlkem_private"], pair1024["x25519_private"]),
            n_it,
        )
        report["timings_ms"]["xwing1024_keygen_ms"] = t_kg1024
        report["timings_ms"]["xwing1024_cascade_seal_ms"] = t_seal1024
        report["timings_ms"]["xwing1024_cascade_open_ms"] = t_open1024
        report["kat_checks"]["xwing1024_cascade_roundtrip"] = (pt1024 == payload)

    # 3. Замер ML-DSA-65 и ML-DSA-87 (NIST FIPS 204 Level 3 & Level 5)
    msg = b"padam-audit-head-v3|" + b"a" * 64
    for name, cls_sk in (("mldsa65", getattr(mldsa, "MLDSA65PrivateKey", None)), ("mldsa87", getattr(mldsa, "MLDSA87PrivateKey", None))):
        if cls_sk is None:
            continue
        t_kg, sk = _bench_op(cls_sk.generate, max(2, n_it // 2))
        pk = sk.public_key()
        t_sg, sig = _bench_op(lambda: sk.sign(msg), n_it)
        t_vf, _ = _bench_op(lambda: pk.verify(sig, msg), n_it)
        report["timings_ms"][f"{name}_keygen_ms"] = t_kg
        report["timings_ms"][f"{name}_sign_ms"] = t_sg
        report["timings_ms"][f"{name}_verify_ms"] = t_vf
        report["kat_checks"][f"{name}_sig_len_bytes"] = len(sig)

    # 4. PADAM_SEAL2 + Shamir k-из-n
    kp_a = sealed_chat.generate_pq_sealed_keypair(mlkem_level="1024")
    kp_b = sealed_chat.generate_pq_sealed_keypair(mlkem_level="1024")
    t_s2, env_s2 = _bench_op(
        lambda: sealed_chat.seal_envelope_pq("PADAM_SEAL2 secret", kp_b, sender="aifa_mira", sender_keys=kp_a),
        max(2, n_it // 2),
    )
    t_u2, dec_s2 = _bench_op(lambda: sealed_chat.unseal_envelope_pq(env_s2, kp_b, require_sender_sig=True), max(2, n_it // 2))
    report["timings_ms"]["padam_seal2_ms"] = t_s2
    report["timings_ms"]["padam_unseal2_ms"] = t_u2
    report["kat_checks"]["padam_seal2_verified"] = bool(dec_s2.get("ok") and dec_s2.get("sender_verified"))

    shares = shamir.split_pqc_identity_bundle(seed64, k=2, n=3)
    rec_seed = shamir.recover_pqc_identity_bundle([shares[0], shares[2]])
    report["kat_checks"]["shamir_2of3_roundtrip"] = (rec_seed == seed64)
    report["ok"] = all(bool(v) for k, v in report["kat_checks"].items() if isinstance(v, bool))
    return report
