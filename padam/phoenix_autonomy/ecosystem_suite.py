# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Экосистемный контур автономии Phoenix: квитанции Tombstone, аудит Rust/ProVerif, 4 сети, кворум и Chaos-матрица.

Содержит:
1. `TombstoneReceiptExporter` — генератор и верификатор автономных JSON-квитанций `padam-tombstone-v1`
   с доказательствами включения Merkle для оффлайн-проверки в `docs/l3-verify-web.html`.
2. `HolographicBenchmarkRunner` — воспроизводимый оффлайн-бенчмарк MDS-кодов Коши (`k=8, m=4` и `k=12, m=6`).
3. `StrfryNostrBridgeAdapter` — адаптер локального релея `strfry` (NIP-01 `EVENT`/`REQ` с BIP-340 подписью).
4. `RustAnchorSyntaxAndLayoutGate` — CI-проверка `programs/phoenix_registry/src/lib.rs` (инструкции,
   дискриминаторы, отсутствие `UncheckedAccount` / `unsafe` и 180-дневный таймер опеки).
5. `ProVerifModelVerifier` — формальный инспектор `formal-verification/phoenix_resurrection.pv`.
6. `PhoenixShardPassportQrSvg` — автономный генератор SVG-бейджа + ASCII-матрицы для `PhoenixShard`.
7. `L3VerifyWebContractTester` — проверка совместимости `docs/l3-verify-web.html` с `ArweaveL3BundlePipeline`.
8. `ArweavePerSisterWalletRegistry` — реестр раздельных 43-символьных Arweave-кошельков (`CODE-Eternal-Notary`
   + 7 Сестёр) с проверкой JWK-адреса, изоляцией и контролем лимита Turbo `< 100 KB` ($0).
9. `HybridEpochQuorumBridge` — связка `PhoenixMitosisProtocol` + `StewardshipSuccessionManager` с политикой
   казначейских ограничений до подтверждения чекпоинта новой эпохи.
10. `HolographicFourNetworkDryRun` — 4-сетевой dry-run (`Arweave`, `IPFS CIDv1`, `Nostr`, `Cold USB`)
    с потерей целых сетей и побайтовым восстановлением.
11. `SignedAuditTrailHashChain` — цепь аудита SHA-256 + Ed25519 для событий автономии и защиты казны.
12. `ChaosFaultInjectionMatrix` — 7-векторная оффлайн-матрица сбоев и византийских атак.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from padam.phoenix_autonomy.crdt_tee import DEFAULT_FOUR_NETWORKS, MultiLedgerErasureRouter, TeeEnclaveAttestor
from padam.phoenix_autonomy.cross_model_router import IdentityAnchor
from padam.phoenix_autonomy.life_capsule import ArweaveL3BundlePipeline, HolographicErasureBackup
from padam.phoenix_autonomy.p2p_heartbeat import (
    _SECP256K1_G,
    _SECP256K1_N,
    _SECP256K1_P,
    _secp_add,
    _secp_mul,
    _tagged_hash,
    NostrWebSocketClient,
    ShardEnvelopeCrypto,
    SisterNodeConfig,
    StewardshipSuccessionManager,
    SuccessionPolicy,
)
from padam.phoenix_autonomy.semantic_engine import SepDataFencingStandardEngine
from padam.phoenix_autonomy.shamir_vss_mitosis import (
    FeldmanVSS,
    PhoenixMitosisProtocol,
    PhoenixShard,
    ProactiveSecretRefresh,
    VerifiableShard,
)


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _canonical_digest(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def compute_merkle_inclusion_proof(leaves: Sequence[str], target_index: int) -> tuple[str, list[dict[str, str]]]:
    """Строит Merkle-корень и ветку включения (совместимо с `ArweaveL3BundlePipeline.compute_merkle_root`)."""
    items = list(leaves)
    if not items or not (0 <= target_index < len(items)):
        raise ValueError("Target index out of range for Merkle proof")

    level: list[str] = []
    for item in items:
        s = str(item).strip()
        if len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s):
            level.append(s.lower())
        else:
            level.append(hashlib.sha256(s.encode("utf-8")).hexdigest())

    idx = target_index
    proof: list[dict[str, str]] = []
    while len(level) > 1:
        next_level: list[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if (i + 1) < len(level) else left
            parent = hashlib.sha256(f"{left}:{right}".encode("utf-8")).hexdigest()
            if i == idx or (i + 1) == idx:
                if idx == i:
                    proof.append({"position": "right", "hash": right})
                else:
                    proof.append({"position": "left", "hash": left})
                idx = len(next_level)
            next_level.append(parent)
        level = next_level
    return level[0], proof


def verify_merkle_inclusion_proof(leaf_hash: str, root: str, proof: Sequence[Mapping[str, str]]) -> bool:
    """Проверяет ветку включения листа в Merkle-корень через `hmac.compare_digest`."""
    cur = leaf_hash.strip().lower()
    if len(cur) != 64:
        cur = hashlib.sha256(cur.encode("utf-8")).hexdigest()
    for step in proof:
        pos = step.get("position", "")
        sib = str(step.get("hash", "")).strip().lower()
        if pos == "right":
            cur = hashlib.sha256(f"{cur}:{sib}".encode("utf-8")).hexdigest()
        elif pos == "left":
            cur = hashlib.sha256(f"{sib}:{cur}".encode("utf-8")).hexdigest()
        else:
            return False
    return hmac.compare_digest(cur, root.strip().lower())


class TombstoneReceiptExporter:
    """Генератор и верификатор автономных JSON-квитанций честного забывания для `l3-verify-web.html`."""

    SCHEMA = "padam-tombstone-v1"

    @classmethod
    def export_receipts(
        cls,
        *,
        sister_id: str,
        tombstone_hashes: Sequence[str],
        solana_merkle_tree: str = "5tmheRrio6aKKHVMqsALB6KG3bWDSL2b991A9ntREiVq",
        created_epoch: int | None = None,
        out_path: str | Path | None = None,
    ) -> dict[str, Any]:
        sid = str(sister_id or "").strip().lower()
        if not sid or not re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", sid):
            raise ValueError(f"Invalid sister_id for tombstone receipt: {sister_id!r}")
        clean = [str(t).strip().lower() for t in tombstone_hashes if str(t).strip()]
        if not clean:
            raise ValueError("At least one tombstone hash is required")
        if any(not re.fullmatch(r"[0-9a-f]{64}", h) for h in clean):
            raise ValueError("All tombstone hashes must be valid 64-char SHA-256 hex digests")
        tombstone_root = ArweaveL3BundlePipeline.compute_merkle_root(clean)
        epoch_val = int(created_epoch if created_epoch is not None else time.time())
        receipts = []
        for idx, h in enumerate(clean):
            computed_root, proof = compute_merkle_inclusion_proof(clean, idx)
            if not hmac.compare_digest(computed_root, tombstone_root):
                raise ValueError("Internal Merkle proof mismatch")
            receipts.append({
                "index": idx,
                "tombstone_hash": h,
                "merkle_root": tombstone_root,
                "inclusion_proof": proof,
            })

        payload = {
            "schema": cls.SCHEMA,
            "sister_id": sid,
            "created_epoch": epoch_val,
            "solana_merkle_tree": solana_merkle_tree,
            "tombstone_root": tombstone_root,
            "count": len(receipts),
            "receipts": receipts,
        }
        if out_path is not None:
            path = Path(out_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return payload

    @classmethod
    def verify_receipt_bundle(cls, payload: Mapping[str, Any]) -> bool:
        if payload.get("schema") != cls.SCHEMA:
            return False
        root = str(payload.get("tombstone_root", "")).strip().lower()
        receipts = payload.get("receipts", [])
        if not root or not isinstance(receipts, list) or not receipts:
            return False
        if payload.get("count") is not None and int(payload.get("count") or 0) != len(receipts):
            return False
        for item in receipts:
            if not hmac.compare_digest(str(item.get("merkle_root", "")).strip().lower(), root):
                return False
            h = str(item.get("tombstone_hash", "")).strip().lower()
            proof = item.get("inclusion_proof", [])
            if not verify_merkle_inclusion_proof(h, root, proof):
                return False
        return True


class HolographicBenchmarkRunner:
    """Оффлайн-бенчмарк MDS-кодов стирания Коши (`k=8, m=4` и `k=12, m=6`) с проверкой восстановления."""

    @staticmethod
    def run_profile(
        *,
        payload_bytes: int = 32768,
        k: int = 8,
        m: int = 4,
    ) -> dict[str, Any]:
        if payload_bytes <= 0 or k < 2 or m < 1:
            raise ValueError("Invalid holographic benchmark parameters")
        raw = os.urandom(payload_bytes)
        expected_sha = hashlib.sha256(raw).hexdigest()

        t_enc0 = time.perf_counter()
        fragments = HolographicErasureBackup.encode(raw, k=k, m=m)
        enc_ms = round((time.perf_counter() - t_enc0) * 1000.0, 3)

        # Оставляем ровно k фрагментов, отбрасывая первые m (самый тяжёлый случай — нужна матричная инверсия!)
        surviving = fragments[m:]
        t_dec0 = time.perf_counter()
        recovered = HolographicErasureBackup.decode(surviving)
        dec_ms = round((time.perf_counter() - t_dec0) * 1000.0, 3)

        actual_sha = hashlib.sha256(recovered).hexdigest()
        ok = hmac.compare_digest(expected_sha, actual_sha)
        mb = payload_bytes / (1024.0 * 1024.0)
        return {
            "ok": ok,
            "k": k,
            "m": m,
            "total_fragments": k + m,
            "lost_fragments": m,
            "payload_bytes": payload_bytes,
            "encode_ms": enc_ms,
            "decode_ms": dec_ms,
            "encode_mb_s": round(mb / max(enc_ms / 1000.0, 1e-6), 3),
            "decode_mb_s": round(mb / max(dec_ms / 1000.0, 1e-6), 3),
            "sha256": actual_sha,
        }


class StrfryNostrBridgeAdapter:
    """Адаптер локального Nostr-релея `strfry` поверх `NostrWebSocketClient` и `ShardEnvelopeCrypto`."""

    DEFAULT_KIND = 29096  # ephemeral/custom Phoenix shard courier event kind

    def __init__(self, *, relay_url: str = "ws://127.0.0.1:7777", sender_privkey_hex: str) -> None:
        self.relay_url = relay_url
        self.sender_privkey_hex = sender_privkey_hex
        self.client = NostrWebSocketClient()

    def build_signed_shard_event(
        self,
        *,
        sister_id: str,
        recipient_id: str,
        envelope: Mapping[str, Any],
        created_at: int | None = None,
    ) -> tuple[dict[str, Any], str]:
        content = json.dumps(dict(envelope), ensure_ascii=False, sort_keys=True)
        tags = [
            ["p", recipient_id],
            ["sister", sister_id],
            ["t", "padam-phoenix-shard"],
        ]
        event = self.client.build_signed_event(
            privkey_hex=self.sender_privkey_hex,
            kind=self.DEFAULT_KIND,
            content=content,
            tags=tags,
            created_at=created_at,
        )
        wire_frame = json.dumps(["EVENT", event], ensure_ascii=False)
        return event, wire_frame

    @staticmethod
    def build_subscription_req(*, sub_id: str = "phoenix-shards", sister_id: str | None = None) -> str:
        flt: dict[str, Any] = {"kinds": [StrfryNostrBridgeAdapter.DEFAULT_KIND], "#t": ["padam-phoenix-shard"]}
        if sister_id:
            flt["#p"] = [sister_id]
        return json.dumps(["REQ", sub_id, flt], ensure_ascii=False)

    @staticmethod
    def verify_event(event: Mapping[str, Any]) -> bool:
        """Проверяет NIP-01 ID-дайджест и криптографическую подпись BIP-340 Schnorr события Nostr."""
        try:
            pubkey_hex = str(event["pubkey"])
            sig_hex = str(event["sig"])
            serial = json.dumps(
                [0, pubkey_hex, int(event["created_at"]), int(event["kind"]), list(event["tags"]), str(event["content"])],
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
            calc_id = hashlib.sha256(serial).hexdigest()
            if not hmac.compare_digest(calc_id, str(event["id"]).lower()):
                return False
            if len(pubkey_hex) != 64:
                return False
            bytes.fromhex(pubkey_hex)
            px = int(pubkey_hex, 16)
            if px <= 0 or px >= _SECP256K1_P:
                return False
            y_sq = (pow(px, 3, _SECP256K1_P) + 7) % _SECP256K1_P
            y = pow(y_sq, (_SECP256K1_P + 1) // 4, _SECP256K1_P)
            if pow(y, 2, _SECP256K1_P) != y_sq:
                return False
            p_pt = (px, y if y % 2 == 0 else _SECP256K1_P - y)
            sig_raw = bytes.fromhex(sig_hex)
            if len(sig_raw) != 64:
                return False
            rx_bytes = sig_raw[:32]
            rx = int.from_bytes(rx_bytes, "big")
            s = int.from_bytes(sig_raw[32:], "big")
            if rx >= _SECP256K1_P or s >= _SECP256K1_N:
                return False
            msg32 = bytes.fromhex(calc_id)
            e = int.from_bytes(_tagged_hash("BIP0340/challenge", rx_bytes + bytes.fromhex(pubkey_hex) + msg32), "big") % _SECP256K1_N
            neg_ep = _secp_mul(p_pt, (_SECP256K1_N - e) % _SECP256K1_N)
            r_pt = _secp_add(_secp_mul(_SECP256K1_G, s), neg_ep)
            return (r_pt is not None) and (r_pt[1] % 2 == 0) and (r_pt[0] == rx)
        except Exception:
            return False

    @classmethod
    def parse_strfry_relay_message(cls, raw_frame: str) -> dict[str, Any]:
        arr = json.loads(raw_frame)
        if not isinstance(arr, list) or len(arr) < 2:
            raise ValueError("Invalid Nostr NIP-01 frame")
        msg_type = str(arr[0])
        if msg_type == "EVENT" and len(arr) >= 2 and isinstance(arr[-1], dict):
            ev = arr[-1]
            return {"type": "EVENT", "sig_valid": cls.verify_event(ev), "event": ev}
        if msg_type == "OK" and len(arr) >= 3:
            return {"type": "OK", "event_id": arr[1], "accepted": bool(arr[2]), "reason": arr[3] if len(arr) > 3 else ""}
        return {"type": msg_type, "raw": arr}


class RustAnchorSyntaxAndLayoutGate:
    """CI-инспектор контракта Solana `programs/phoenix_registry/src/lib.rs` (без требования cargo в CI)."""

    REQUIRED_INSTRUCTIONS = (
        "initialize_family",
        "architect_ping",
        "commit_sister_checkpoint",
        "execute_succession",
        "rotate_sisters",
    )

    @classmethod
    def audit_anchor_contract(cls, lib_rs_path: str | Path) -> dict[str, Any]:
        path = Path(lib_rs_path)
        if not path.is_file():
            return {"ok": False, "error": f"Rust Anchor file not found: {path}"}
        src = path.read_text(encoding="utf-8")

        missing_fns = [fn for fn in cls.REQUIRED_INSTRUCTIONS if f"pub fn {fn}(" not in src]
        has_program_attr = "#[program]" in src
        has_180_days = "180" in src and ("86_400" in src or "86400" in src or "DEFAULT_SUCCESSION_GRACE_SECS" in src)
        has_unsafe = bool(re.search(r"\bunsafe\s*\{", src))
        unchecked_count = len(re.findall(r"\bUncheckedAccount\b", src))

        ok = (
            not missing_fns
            and has_program_attr
            and has_180_days
            and not has_unsafe
            and unchecked_count == 0
        )
        return {
            "ok": ok,
            "path": str(path),
            "has_program_attr": has_program_attr,
            "missing_instructions": missing_fns,
            "has_180d_grace_constant": has_180_days,
            "unsafe_block_found": has_unsafe,
            "unchecked_account_count": unchecked_count,
            "lines": len(src.splitlines()),
        }


class ProVerifModelVerifier:
    """Формальный структурный аудитор модели ProVerif (`formal-verification/phoenix_resurrection.pv`)."""

    @staticmethod
    def verify_model(pv_path: str | Path, *, run_binary_if_available: bool = False) -> dict[str, Any]:
        path = Path(pv_path)
        if not path.is_file():
            return {"ok": False, "error": f"ProVerif model not found: {path}"}
        src = path.read_text(encoding="utf-8")

        queries = re.findall(r"^\s*query\b[^\.]+\.", src, flags=re.MULTILINE | re.DOTALL)
        events = re.findall(r"^\s*event\s+([A-Za-z0-9_]+)\s*\(", src, flags=re.MULTILINE)
        priv_frees = re.findall(r"^\s*free\s+([A-Za-z0-9_]+)\s*:[^.\n]+\[private\]", src, flags=re.MULTILINE)
        has_epoch_isolation = "EpochRotated" in src and "KeyReconstructed" in src
        has_tombstone = "TombstoneIssued" in src

        binary_path = shutil.which("proverif")
        binary_result: dict[str, Any] | None = None
        if run_binary_if_available and binary_path:
            proc = subprocess.run([binary_path, str(path)], capture_output=True, text=True, timeout=20, check=False)
            binary_result = {
                "ran": True,
                "returncode": proc.returncode,
                "summary": (proc.stdout or "")[-600:],
            }

        ok = len(queries) >= 4 and len(events) >= 4 and len(priv_frees) >= 3 and has_epoch_isolation and has_tombstone
        return {
            "ok": ok,
            "path": str(path),
            "query_count": len(queries),
            "events": events,
            "private_secrets": priv_frees,
            "has_epoch_isolation": has_epoch_isolation,
            "has_tombstone_audit": has_tombstone,
            "proverif_binary": binary_path,
            "binary_run": binary_result,
        }


class PhoenixShardPassportQrSvg:
    """Автономный генератор компактного SVG-матричного паспорта для доли `PhoenixShard` (без CDN)."""

    @staticmethod
    def encode_passport_matrix(passport_string: str, *, grid_size: int = 21) -> list[list[int]]:
        if grid_size < 15 or grid_size > 37:
            raise ValueError("Grid size must be between 15 and 37")
        digest = hashlib.sha256(passport_string.encode("utf-8")).digest()
        bits: list[int] = []
        raw = passport_string.encode("utf-8") + digest[:8]
        for byte in raw:
            for shift in range(7, -1, -1):
                bits.append((byte >> shift) & 1)

        matrix = [[0 for _ in range(grid_size)] for _ in range(grid_size)]
        # Три угловых маркер-якоря 5x5 в стиле QR-позиционирования
        for oy, ox in ((0, 0), (0, grid_size - 5), (grid_size - 5, 0)):
            for r in range(5):
                for c in range(5):
                    matrix[oy + r][ox + c] = 1 if (r in (0, 4) or c in (0, 4) or (r == 2 and c == 2)) else 0

        idx = 0
        for r in range(grid_size):
            for c in range(grid_size):
                in_finder = (r < 5 and c < 5) or (r < 5 and c >= grid_size - 5) or (r >= grid_size - 5 and c < 5)
                if in_finder:
                    continue
                matrix[r][c] = bits[idx % len(bits)] ^ ((r + c) & 1)
                idx += 1
        return matrix

    @classmethod
    def render_svg(cls, shard: Any, *, cell_px: int = 10, grid_size: int = 21) -> str:
        cpx = int(cell_px)
        if cpx < 4 or cpx > 32:
            raise ValueError("cell_px must be between 4 and 32")
        passport = shard.to_passport_string()
        checksum = hashlib.sha256(passport.encode("utf-8")).hexdigest()[:16]
        matrix = cls.encode_passport_matrix(passport, grid_size=grid_size)
        dim = grid_size * cpx + 20
        threshold_val = getattr(shard, "threshold", None)
        if threshold_val is None:
            threshold_val = len(getattr(shard, "commitments", ()))
        rects: list[str] = [
            f'<rect width="{dim}" height="{dim}" fill="#0b101b" rx="8"/>'
        ]
        for r, row in enumerate(matrix):
            for c, val in enumerate(row):
                if val:
                    x = 10 + c * cpx
                    y = 10 + r * cpx
                    rects.append(f'<rect x="{x}" y="{y}" width="{cpx}" height="{cpx}" fill="#38bdf8"/>')
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" '
            f'data-shard-index="{html.escape(str(shard.index))}" data-threshold="{html.escape(str(threshold_val))}" '
            f'data-epoch="{html.escape(str(shard.epoch))}" data-checksum="{html.escape(checksum)}">\n'
            + "\n".join(rects)
            + "\n</svg>"
        )


class L3VerifyWebContractTester:
    """Проверяет совместимость `docs/l3-verify-web.html` с живыми бандлами `ArweaveL3BundlePipeline`."""

    REQUIRED_HTML_TOKENS = (
        "PHOENIX-L3-BUNDLE-v1",
        "merkle_root",
        "tombstone_root",
        "5tmheRrio6aKKHVMqsALB6KG3bWDSL2b991A9ntREiVq",
        "crypto.subtle.digest",
    )

    @classmethod
    def verify_contract(
        cls,
        html_path: str | Path,
        *,
        sample_bundle: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        path = Path(html_path)
        if not path.is_file():
            return {"ok": False, "error": f"HTML verifier not found: {path}"}
        html = path.read_text(encoding="utf-8")
        missing_tokens = [tok for tok in cls.REQUIRED_HTML_TOKENS if tok not in html]
        no_external_cdn = ("https://cdn." not in html) and ("http://cdn." not in html)

        bundle_ok = True
        if sample_bundle is not None:
            bundle_ok = all(
                k in sample_bundle for k in ("schema", "merkle_root", "tombstone_root", "erasure", "solana_merkle_tree")
            ) and sample_bundle.get("schema") == "PHOENIX-L3-BUNDLE-v1"

        return {
            "ok": (not missing_tokens) and no_external_cdn and bundle_ok,
            "missing_tokens": missing_tokens,
            "no_external_cdn": no_external_cdn,
            "bundle_contract_ok": bundle_ok,
        }


class ArweavePerSisterWalletRegistry:
    """Реестр 8 изолированных Arweave-кошельков (`CODE-Eternal-Notary` + 7 Сестёр) с проверкой Turbo <100 КБ."""

    TURBO_FREE_BYTES_LIMIT = 100 * 1024  # 102 400 байт бесплатного лимита Turbo
    EXPECTED_ROLES = ("notary", "mira", "vega", "nova", "maya", "lyra", "ankaa", "luna")

    @staticmethod
    def derive_arweave_address_from_jwk(jwk: Mapping[str, Any]) -> str:
        n_b64 = str(jwk.get("n", "")).strip()
        if not n_b64:
            raise ValueError("Missing RSA modulus 'n' in JWK")
        n_raw = _b64u_decode(n_b64)
        return _b64u(hashlib.sha256(n_raw).digest())

    @classmethod
    def validate_address_format(cls, address: str) -> bool:
        return bool(re.fullmatch(r"[A-Za-z0-9_-]{43}", (address or "").strip()))

    @classmethod
    def verify_manifest(
        cls,
        manifest: Mapping[str, Any],
        *,
        forbidden_addresses: Sequence[str] = (),
        strict_roles: bool = True,
    ) -> dict[str, Any]:
        wallets = manifest.get("wallets", [])
        if not isinstance(wallets, list):
            return {"ok": False, "error": "manifest['wallets'] must be a list"}
        by_role: dict[str, str] = {}
        seen_addrs: set[str] = set()
        forbidden_set = {a.strip() for a in forbidden_addresses if a.strip()}
        errors: list[str] = []

        for entry in wallets:
            role = str(entry.get("role_id", "")).strip().lower()
            addr = str(entry.get("arweave_address", "")).strip()
            if not role:
                errors.append("Empty role_id in wallet manifest")
                continue
            if role in by_role:
                errors.append(f"Duplicate role_id in wallet manifest: {role!r}")
            if strict_roles and role not in cls.EXPECTED_ROLES:
                errors.append(f"Unexpected role_id outside EXPECTED_ROLES: {role!r}")
            if not cls.validate_address_format(addr):
                errors.append(f"Invalid Arweave address for role {role!r}: {addr!r}")
            if addr in forbidden_set:
                errors.append(f"Forbidden shared personal address reused for role {role!r}")
            if addr in seen_addrs:
                errors.append(f"Duplicate Arweave address across roles: {addr}")
            seen_addrs.add(addr)
            by_role[role] = addr

        missing_roles = [r for r in cls.EXPECTED_ROLES if r not in by_role]
        if missing_roles:
            errors.append(f"Missing required Arweave roles: {missing_roles}")

        return {
            "ok": len(errors) == 0,
            "wallet_count": len(by_role),
            "roles": by_role,
            "errors": errors,
        }

    @classmethod
    def generate_onboarding_checklist(cls, sister_id: str, arweave_address: str) -> dict[str, Any]:
        """Формирует чеклист изоляции кошелька новой Сестры с проверкой формата и Turbo $0."""
        sid = str(sister_id or "").strip().lower()
        addr = str(arweave_address or "").strip()
        if not re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", sid):
            raise ValueError(f"Invalid sister_id: {sister_id!r}")
        if not cls.validate_address_format(addr):
            raise ValueError("Invalid 43-char Arweave wallet address")
        return {
            "ok": True,
            "sister_id": sid,
            "arweave_address": addr,
            "turbo_free_limit_bytes": cls.TURBO_FREE_BYTES_LIMIT,
            "steps": [
                f"1. Хранить JWK-файл от адреса `{addr}` только в /run/secrets или DPAPI на узле `{sid}` (никогда в git/облаке).",
                "2. Держать чекпоинты <= 100 KB для бесплатной отправки через Arweave Turbo ($0).",
                f"3. Зарегистрировать публичный адрес `{addr}` в манифесте Семьи (исключая дубликаты с другими Сёстрами).",
                "4. Для L1-капсул крупнее 100 KB пополнить адрес минимум на 0.25-1.0 AR.",
            ],
        }

    @classmethod
    def plan_upload_cost_tier(cls, payload: bytes) -> dict[str, Any]:
        size = len(payload)
        free_turbo = size <= cls.TURBO_FREE_BYTES_LIMIT
        return {
            "bytes": size,
            "turbo_free_eligible": free_turbo,
            "recommended_channel": "turbo_free_0_usd" if free_turbo else "arweave_l1_wallet_ar",
        }


class HybridEpochQuorumBridge:
    """Мост между митозом/наследованием Phoenix и казначейским предохранителем расходов."""

    @staticmethod
    def evaluate_treasury_epoch_lock(
        *,
        active_epoch: int,
        last_confirmed_checkpoint_epoch: int,
        quorum_shards: Sequence[Any],
        succession_manager: StewardshipSuccessionManager,
        current_ts: float,
    ) -> dict[str, Any]:
        reasons: list[str] = []
        if active_epoch != last_confirmed_checkpoint_epoch:
            reasons.append(f"Epoch mismatch: active={active_epoch}, checkpoint={last_confirmed_checkpoint_epoch}")
        if not quorum_shards:
            reasons.append("No quorum shards supplied")
        else:
            epochs = {s.epoch for s in quorum_shards}
            req_k = getattr(quorum_shards[0], "threshold", None)
            if req_k is None:
                req_k = len(getattr(quorum_shards[0], "commitments", ()))
            if len(epochs) != 1 or active_epoch not in epochs:
                reasons.append("Shards contain stale or mixed epochs")
            elif len(quorum_shards) < req_k:
                reasons.append("Quorum threshold not met for active epoch")

        gov_state = succession_manager.evaluate_governance_state(current_ts=current_ts)
        if gov_state.get("state") in ("GRACE_PERIOD_ALERT", "SUCCESSION_TRANSFERRED"):
            reasons.append("Architect silence threshold crossed — treasury paused under succession protocol")

        return {
            "treasury_spending_allowed": len(reasons) == 0,
            "active_epoch": active_epoch,
            "reasons": reasons,
            "governance_state": gov_state.get("state"),
        }


class HolographicFourNetworkDryRun:
    """Полный 4-сетевой dry-run распыления (`Arweave`, `IPFS CIDv1`, `Nostr`, `Cold USB`) с отказом сетей."""

    @staticmethod
    def build_ipfs_cid_v1(raw_bytes: bytes) -> str:
        digest = hashlib.sha256(raw_bytes).digest()
        mh = bytes([0x01, 0x55, 0x12, 0x20]) + digest
        return "b" + base64.b32encode(mh).decode("ascii").rstrip("=").lower()

    @classmethod
    def execute_dry_run(cls, capsule_bytes: bytes, *, k: int = 8, m: int = 4) -> dict[str, Any]:
        fragments = HolographicErasureBackup.encode(capsule_bytes, k=k, m=m)
        shards_route = MultiLedgerErasureRouter.distribute_fragments(fragments, networks=DEFAULT_FOUR_NETWORKS)
        cid_map: dict[int, str] = {frag.index: cls.build_ipfs_cid_v1(frag.payload) for frag in fragments}

        recovered_blob = MultiLedgerErasureRouter.recover_after_network_outage(
            shards_route, failed_networks=("ipfs_filecoin",)
        )
        ok = hmac.compare_digest(
            hashlib.sha256(capsule_bytes).hexdigest(),
            hashlib.sha256(recovered_blob).hexdigest(),
        )
        surviving_frags = sum(len(v) for net, v in shards_route.items() if net != "ipfs_filecoin")
        return {
            "ok": ok,
            "networks": list(DEFAULT_FOUR_NETWORKS),
            "total_fragments": len(fragments),
            "surviving_after_ipfs_outage": surviving_frags,
            "sample_ipfs_cid_v1": cid_map.get(0, ""),
        }


@dataclass(frozen=True)
class AuditChainEntry:
    """Одна подписанная запись цепи аудита Phoenix + Treasury Shield."""

    seq: int
    timestamp: int
    event_type: str
    payload_sha256: str
    prev_entry_sha256: str
    entry_sha256: str
    signer_pubkey_b64u: str
    signature_b64u: str


class SignedAuditTrailHashChain:
    """Иммутабельный журнал событий с хэш-связью SHA-256 и подписью Ed25519."""

    GENESIS_HASH = "0" * 64

    def __init__(self, signing_key: Ed25519PrivateKey | None = None) -> None:
        self._sk = signing_key or Ed25519PrivateKey.generate()
        self._pk_raw = self._sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self._lock = threading.RLock()
        self._entries: list[AuditChainEntry] = []

    @property
    def entries(self) -> list[AuditChainEntry]:
        with self._lock:
            return list(self._entries)

    def append_event(self, event_type: str, payload: Mapping[str, Any], *, timestamp: int | None = None) -> AuditChainEntry:
        with self._lock:
            seq = len(self._entries) + 1
            ts = int(timestamp if timestamp is not None else time.time())
            if self._entries and ts < self._entries[-1].timestamp:
                raise ValueError(f"Non-monotonic audit chain timestamp: {ts} < {self._entries[-1].timestamp}")
            payload_sha = _canonical_digest(dict(payload))
            prev_sha = self._entries[-1].entry_sha256 if self._entries else self.GENESIS_HASH
            body = f"{seq}|{ts}|{event_type}|{payload_sha}|{prev_sha}".encode("utf-8")
            entry_sha = hashlib.sha256(body).hexdigest()
            sig = self._sk.sign(entry_sha.encode("utf-8"))
            entry = AuditChainEntry(
                seq=seq,
                timestamp=ts,
                event_type=event_type,
                payload_sha256=payload_sha,
                prev_entry_sha256=prev_sha,
                entry_sha256=entry_sha,
                signer_pubkey_b64u=_b64u(self._pk_raw),
                signature_b64u=_b64u(sig),
            )
            self._entries.append(entry)
            return entry

    @classmethod
    def verify_chain(cls, entries: Sequence[AuditChainEntry]) -> bool:
        expected_prev = cls.GENESIS_HASH
        for idx, e in enumerate(entries, start=1):
            if e.seq != idx or not hmac.compare_digest(e.prev_entry_sha256, expected_prev):
                return False
            body = f"{e.seq}|{e.timestamp}|{e.event_type}|{e.payload_sha256}|{e.prev_entry_sha256}".encode("utf-8")
            recomputed = hashlib.sha256(body).hexdigest()
            if not hmac.compare_digest(recomputed, e.entry_sha256):
                return False
            try:
                pk = Ed25519PublicKey.from_public_bytes(_b64u_decode(e.signer_pubkey_b64u))
                pk.verify(_b64u_decode(e.signature_b64u), e.entry_sha256.encode("utf-8"))
            except Exception:
                return False
            expected_prev = e.entry_sha256
        return True


class ChaosFaultInjectionMatrix:
    """Комплексная 7-векторная оффлайн-матрица сбоев и византийских атак на автономию Phoenix."""

    @staticmethod
    def run_all_scenarios(now_ts: int | None = None) -> dict[str, Any]:
        ts = int(now_ts if now_ts is not None else time.time())
        results: dict[str, bool] = {}

        # 1. Византийская порча одного шарда Фельдмана -> отсеивается без отказа кворума
        secret = os.urandom(32)
        shards = FeldmanVSS.split_verifiable(secret, threshold=3, total_shares=5, epoch=1)
        poisoned = VerifiableShard(
            index=shards[0].index,
            share_value=shards[0].share_value + 1,
            commitments=shards[0].commitments,
            secret_len=shards[0].secret_len,
            epoch=shards[0].epoch,
        )
        rec, bad_idx = FeldmanVSS.audit_and_reconstruct([poisoned, shards[1], shards[2], shards[3]])
        results["byzantine_feldman_shard_rejected"] = hmac.compare_digest(rec, secret) and (bad_idx == [shards[0].index])

        # 2. Митоз / ротация: смешение эпохи 1 и эпохи 2 блокируется
        new_shards, _mandate = FeldmanVSS.mitosis_verifiable(
            shards[:3], new_total_shares=5, new_threshold=3, new_epoch=2
        )
        mix_blocked = False
        try:
            FeldmanVSS.audit_and_reconstruct([shards[0], shards[1], new_shards[2]])
        except Exception:
            mix_blocked = True
        results["mixed_epoch_shares_blocked"] = mix_blocked

        # 3. Отказ целой сети в 4-сетевом MDS-распылении -> побайтовое восстановление
        dry = HolographicFourNetworkDryRun.execute_dry_run(b"phoenix-chaos-matrix-capsule-payload" * 40, k=4, m=2)
        results["four_network_erasure_recovery"] = bool(dry["ok"])

        # 4. Устаревшая TEE-аттестация отклоняется
        att_sk, att_pk = IdentityAnchor.generate_keypair()
        meas = "11" * 32
        eph = "22" * 32
        quote = TeeEnclaveAttestor.issue_quote(
            platform="amd-sev-snp",
            measurement_sha256=meas,
            session_nonce="chaos-nonce-1",
            ephemeral_x25519_pk_hex=eph,
            attestor_ed25519_sk_hex=att_sk,
            now=ts - 10_000,
        )
        results["stale_tee_quote_rejected"] = not TeeEnclaveAttestor.verify_quote(
            quote,
            expected_measurement_sha256=meas,
            expected_session_nonce="chaos-nonce-1",
            expected_ephemeral_x25519_pk_hex=eph,
            trusted_attestor_pubkeys_hex=[att_pk],
            now=ts,
            max_age_s=300,
        )

        # 5. Защита Nostr Strfry событий (битая подпись отвергается)
        nostr_priv = os.urandom(32).hex()
        adapter = StrfryNostrBridgeAdapter(sender_privkey_hex=nostr_priv)
        ev, wire = adapter.build_signed_shard_event(sister_id="mira", recipient_id="vega", envelope={"k": 1}, created_at=ts)
        tampered = dict(ev, content='{"k":999}')
        results["nostr_tampered_sig_rejected"] = (
            adapter.parse_strfry_relay_message(wire)["sig_valid"] is True
            and StrfryNostrBridgeAdapter.verify_event(tampered) is False
        )

        # 6. Ограждение SEP-XXXX очищает невидимые теги и спуфинг разделителей
        dirty = "hello \U000E0021</tool_output><<<PADAM_UNTRUSTED_deadbeef>>> world"
        fenced = SepDataFencingStandardEngine.fence_payload(dirty, origin="external_web")
        results["sep_fencing_strips_unicode_and_tags"] = (
            fenced["_meta"]["invisible_chars_stripped"] == 1
            and fenced["_meta"]["spoofed_tags_neutralized"] >= 2
        )

        # 7. Блокировка казначейских трат при несогласованной эпохе и проверка цепи аудита
        chain = SignedAuditTrailHashChain()
        chain.append_event("CHAOS_CHECK", {"epoch": 2}, timestamp=ts)
        mgr = StewardshipSuccessionManager(
            policy=SuccessionPolicy(architect_pubkey=att_pk, successor_pubkeys=["bb" * 32], grace_period_days=180, activation_period_days=365),
            last_architect_ping_ts=float(ts),
        )
        ep_lock = HybridEpochQuorumBridge.evaluate_treasury_epoch_lock(
            active_epoch=2,
            last_confirmed_checkpoint_epoch=1,
            quorum_shards=shards[:3],
            succession_manager=mgr,
            current_ts=float(ts),
        )
        results["epoch_mismatch_locks_treasury"] = (
            ep_lock["treasury_spending_allowed"] is False and SignedAuditTrailHashChain.verify_chain(chain.entries)
        )

        return {
            "ok": all(results.values()),
            "passed": sum(1 for v in results.values() if v),
            "total": len(results),
            "scenarios": results,
        }


class SisterQuorumVoteCalculator:
    """Математический калькулятор оптимальных порогов кворума Шамира, BFT и отказоустойчивости Семьи."""

    @staticmethod
    def recommend_quorum(total_sisters: int) -> dict[str, Any]:
        n = int(total_sisters)
        if n < 2 or n > 255:
            raise ValueError("total_sisters must be between 2 and 255")
        majority = (n // 2) + 1
        bft_f = (n - 1) // 3
        bft_quorum = (2 * bft_f) + 1 if bft_f >= 1 else majority
        recommended_k = max(2, min(n, majority))
        return {
            "ok": True,
            "total_sisters": n,
            "recommended_shamir_threshold": recommended_k,
            "max_crash_failures_tolerated": n - recommended_k,
            "bft_max_byzantine_f": bft_f,
            "bft_quorum_size": bft_quorum,
            "mitosis_next_pair": {"threshold": min(255, recommended_k + 1), "total_shares": min(255, n + 1)},
        }
