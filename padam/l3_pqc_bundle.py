# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Постквантовый конверт для вечного архива L3 (L3 PQC Archive Envelope, пункт 11).

Гарантии:
- Полностью локальная сборка за $0 поверх `padam/pqc_mlkem.py` (эталон `cryptography` с 64B seed,
  или запасной PurePython ML-KEM-768).
- Ни одна сетевая отправка в Arweave / Solana здесь не выполняется; флаги-замки
  `PADAM_ALLOW_SOVEREIGN_L3=1` и `ARWEAVE_MIRROR=1` остаются закрытыми по умолчанию.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any

from . import pqc_mlkem, safety


def _l3_leaf_hash(rec: dict[str, Any]) -> str:
    return hashlib.sha256(b"\x00" + json.dumps(rec, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()


def _l3_merkle_root(leaves_hex: list[str]) -> str:
    if not leaves_hex:
        return hashlib.sha256(b"\x02empty-l3-bundle-v2").hexdigest()
    lvl = [bytes.fromhex(h) for h in leaves_hex]
    while len(lvl) > 1:
        nxt = [hashlib.sha256(b"\x01" + lvl[i] + lvl[i + 1]).digest() for i in range(0, len(lvl) - 1, 2)]
        if len(lvl) % 2 == 1:
            nxt.append(lvl[-1])  # нечётный поднимается без дублирования
        lvl = nxt
    return lvl[0].hex()


def seal_l3_pqc_bundle(
    memory,
    mlkem_public: bytes,
    x25519_public: bytes,
    *,
    scope: str | None = None,
    cascade: bool = False,
    sign_identity=None,
) -> dict[str, Any]:
    """Собирает активные записи памяти и запечатывает их в постквантовый конверт L3 (Merkle v3 + каскад + ML-DSA подпись)."""
    sql = "SELECT id, scope, kind, content, created_at, owner_sig FROM memory WHERE user_id = ? AND status = 'active'"
    params: list[Any] = [memory.user_id]
    if scope:
        sql += " AND scope = ?"
        params.append(scope)
    sql += " ORDER BY created_at ASC, id ASC"
    rows = memory.store.conn.execute(sql, params).fetchall()

    records = []
    leaves: list[str] = []
    for r in rows:
        clean_content, _ = safety.redact(str(r["content"] or ""))
        rec = {
            "id": str(r["id"]),
            "scope": str(r["scope"]),
            "kind": str(r["kind"]),
            "content": clean_content,
            "created_at": str(r["created_at"]),
            "owner_sig": r["owner_sig"],
        }
        records.append(rec)
        leaves.append(_l3_leaf_hash(rec))

    merkle_root = _l3_merkle_root(leaves)
    bundle_plain = {
        "schema": "padam-l3-pqc-bundle-v2",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "merkle_root": merkle_root,
        "records_count": len(records),
        "records": records,
    }
    raw = json.dumps(bundle_plain, ensure_ascii=False, sort_keys=True).encode("utf-8")
    if len(mlkem_public) == 1568 or cascade:
        pqc_env = pqc_mlkem.pqc_seal_bytes_v2(raw, mlkem_public, x25519_public, aad_extra=merkle_root.encode("ascii"), cascade=cascade)
    else:
        pqc_env = pqc_mlkem.pqc_seal_bytes(raw, mlkem_public, x25519_public)

    # Опциональная гибридная подпись корня Меркла (Ed25519 + ML-DSA-65)
    root_sig = None
    if sign_identity is not None:
        import base64
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        msg = f"padam-l3-root-v3|{merkle_root}|{len(records)}".encode("utf-8")
        ed_sig = sign_identity.sig_ed25519.sign(msg)
        ed_pub = sign_identity.sig_ed25519.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        dsa_sig = sign_identity.sig_mldsa.sign(msg) if getattr(sign_identity, "sig_mldsa", None) is not None else b""
        dsa_pub = (
            sign_identity.sig_mldsa.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            if getattr(sign_identity, "sig_mldsa", None) is not None
            else b""
        )
        root_sig = {
            "scheme": "ed25519+mldsa65" if dsa_sig else "ed25519",
            "ed25519_sig_b64": base64.b64encode(ed_sig).decode("ascii"),
            "ed25519_pub_b64": base64.b64encode(ed_pub).decode("ascii"),
            "mldsa65_sig_b64": base64.b64encode(dsa_sig).decode("ascii") if dsa_sig else "",
            "mldsa65_pub_b64": base64.b64encode(dsa_pub).decode("ascii") if dsa_pub else "",
        }

    return {
        "ok": True,
        "schema": "padam-l3-pqc-envelope-v3" if root_sig or len(mlkem_public) == 1568 or cascade else "padam-l3-pqc-envelope-v2",
        "merkle_root": merkle_root,
        "records_count": len(records),
        "root_signature": root_sig,
        "network_uploaded": False,
        "locks": {
            "PADAM_ALLOW_SOVEREIGN_L3": os.environ.get("PADAM_ALLOW_SOVEREIGN_L3", "0"),
            "ARWEAVE_MIRROR": os.environ.get("ARWEAVE_MIRROR", "0"),
        },
        "pqc_envelope": pqc_env,
    }


def open_l3_pqc_bundle(
    envelope_bundle: dict[str, Any],
    mlkem_private: bytes,
    x25519_private: bytes,
    *,
    require_signature: bool = False,
) -> dict[str, Any]:
    """Расшифровывает (v1/v2/v3) и проверяет целостность корня Меркла + опциональной подписи ML-DSA L3 PQC-конверта."""
    root_sig = envelope_bundle.get("root_signature")
    if require_signature and not (isinstance(root_sig, dict) and root_sig.get("ed25519_sig_b64")):
        raise ValueError("L3 PQC bundle requires root_signature")
    sig_verified = False
    if isinstance(root_sig, dict) and root_sig:
        if not (root_sig.get("ed25519_sig_b64") and root_sig.get("ed25519_pub_b64")):
            raise ValueError("L3 PQC bundle root_signature missing Ed25519 signature or public key")
        import base64
        from cryptography.hazmat.primitives.asymmetric import ed25519
        msg = f"padam-l3-root-v3|{envelope_bundle.get('merkle_root')}|{envelope_bundle.get('records_count')}".encode("utf-8")
        ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(root_sig["ed25519_pub_b64"])).verify(
            base64.b64decode(root_sig["ed25519_sig_b64"]), msg
        )
        scheme_sig = str(root_sig.get("scheme") or "")
        has_dsa_sig = bool(root_sig.get("mldsa65_sig_b64"))
        has_dsa_pub = bool(root_sig.get("mldsa65_pub_b64"))
        if has_dsa_sig != has_dsa_pub:
            raise ValueError("L3 PQC bundle root_signature has incomplete ML-DSA-65 fields")
        if ("mldsa65" in scheme_sig or (require_signature and not scheme_sig)) and not (has_dsa_sig and has_dsa_pub):
            raise ValueError("L3 PQC bundle missing required ML-DSA-65 signature fields")
        if has_dsa_sig and has_dsa_pub:
            from cryptography.hazmat.primitives.asymmetric import mldsa
            mldsa.MLDSA65PublicKey.from_public_bytes(base64.b64decode(root_sig["mldsa65_pub_b64"])).verify(
                base64.b64decode(root_sig["mldsa65_sig_b64"]), msg
            )
        sig_verified = True

    pqc_env = envelope_bundle["pqc_envelope"]
    scheme = str(pqc_env.get("scheme") or "")
    if scheme.endswith("-v2"):
        raw = pqc_mlkem.pqc_open_bytes_v2(
            pqc_env,
            mlkem_private,
            x25519_private,
            aad_extra=str(envelope_bundle.get("merkle_root") or "").encode("ascii"),
        )
    else:
        raw = pqc_mlkem.pqc_open_bytes(pqc_env, mlkem_private, x25519_private)
    bundle = json.loads(raw.decode("utf-8"))

    schema = str(bundle.get("schema") or "")
    recs = bundle.get("records") or []
    if schema == "padam-l3-pqc-bundle-v2":
        leaves = [_l3_leaf_hash(rec) for rec in recs]
        calc_root = _l3_merkle_root(leaves)
    else:
        leaves = [
            hashlib.sha256(json.dumps(rec, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
            for rec in recs
        ]
        if leaves:
            lvl = list(leaves)
            while len(lvl) > 1:
                if len(lvl) % 2 == 1:
                    lvl.append(lvl[-1])
                lvl = [hashlib.sha256((lvl[i] + ":" + lvl[i + 1]).encode("utf-8")).hexdigest() for i in range(0, len(lvl), 2)]
            calc_root = lvl[0]
        else:
            calc_root = hashlib.sha256(b"empty-l3-bundle").hexdigest()

    if calc_root != envelope_bundle.get("merkle_root") or calc_root != bundle.get("merkle_root"):
        raise ValueError("L3 PQC bundle Merkle root mismatch")

    return {
        "ok": True,
        "verified": True,
        "sig_verified": sig_verified,
        "merkle_root": calc_root,
        "records_count": len(bundle.get("records") or []),
        "records": bundle.get("records") or [],
    }


def prove_l3_record(records: list[dict[str, Any]], record_id: str) -> dict[str, Any]:
    """Строит выборочное доказательство Меркла (Merkle Inclusion Proof) для одной записи без раскрытия остальных."""
    idx = next((i for i, r in enumerate(records) if str(r.get("id")) == str(record_id)), -1)
    if idx < 0:
        raise ValueError(f"record_id {record_id} not found in bundle")
    lvl = [bytes.fromhex(_l3_leaf_hash(r)) for r in records]
    path: list[dict[str, str]] = []
    cur = idx
    while len(lvl) > 1:
        is_right = (cur % 2) == 1
        sib = cur - 1 if is_right else cur + 1
        if sib < len(lvl):
            path.append({"dir": "left" if is_right else "right", "hash": lvl[sib].hex()})
        nxt = [hashlib.sha256(b"\x01" + lvl[i] + lvl[i + 1]).digest() for i in range(0, len(lvl) - 1, 2)]
        if len(lvl) % 2 == 1:
            nxt.append(lvl[-1])
        lvl = nxt
        cur //= 2
    return {
        "record": records[idx],
        "leaf_hash": _l3_leaf_hash(records[idx]),
        "proof_path": path,
        "merkle_root": lvl[0].hex(),
    }


def verify_l3_inclusion_proof(merkle_root: str, record: dict[str, Any], proof_path: list[dict[str, str]]) -> bool:
    """Автономно проверяет принадлежность одной записи к корню Меркла L3 без расшифровки всего архива."""
    cur = bytes.fromhex(_l3_leaf_hash(record))
    for step in proof_path:
        sib = bytes.fromhex(str(step["hash"]))
        if step["dir"] == "left":
            cur = hashlib.sha256(b"\x01" + sib + cur).digest()
        else:
            cur = hashlib.sha256(b"\x01" + cur + sib).digest()
    return cur.hex() == str(merkle_root or "")
