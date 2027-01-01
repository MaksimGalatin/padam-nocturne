# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Капсула жизни (PHOENIX-CAPSULE-v1) и голографическое помехоустойчивое распыление (MDS Коши GF256).

Содержит:
- PhoenixLifeCapsuleBuilder: детерминированный tar.gz архив состояния (база данных,
  якорь личности и контрольные суммы manifest.json) + AES-256-GCM с обёрткой
  сессионного ключа через постквантовый гибрид X-Wing (ML-KEM-768 + X25519) из padam.pqc_mlkem.
- HolographicErasureBackup: настоящий систематический MDS-код стирания на матрице Коши
  над полем GF(2^8) (k фрагментов данных + m фрагментов чётности, точное восстановление
  при потере любых m фрагментов с проверкой SHA-256 каждого фрагмента и общего блоба).
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import io
import json
import secrets
import struct
import tarfile
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from padam.phoenix_autonomy.shamir_vss_mitosis import GF256
from padam.pqc_mlkem import pqc_open_bytes, pqc_seal_bytes


CAPSULE_SCHEMA = "PHOENIX-CAPSULE-v1"
_CAPSULE_AAD = b"PHOENIX-CAPSULE-v1-AEAD"

# Предвычисленная таблица умножения GF(256) для ускорения векторного умножения фрагментов.
_GF_MUL_TABLES: tuple[bytes, ...] = tuple(
    bytes(GF256.mul(coeff, val) for val in range(256)) for coeff in range(256)
)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _build_deterministic_tar_gz(files: Mapping[str, bytes], *, created_epoch: int) -> tuple[bytes, dict[str, str]]:
    """Собирает воспроизводимый tar.gz архив с manifest.json и SHA-256 каждого файла."""
    clean_files: dict[str, bytes] = {}
    file_hashes: dict[str, str] = {}
    for rel_path, content in sorted(files.items()):
        norm = rel_path.strip().lstrip("/\\").replace("\\", "/")
        if not norm or ".." in norm.split("/"):
            raise ValueError(f"Invalid relative filename in capsule: {rel_path!r}")
        if norm == "manifest.json":
            raise ValueError("Filename 'manifest.json' is reserved for the capsule manifest")
        raw = bytes(content)
        clean_files[norm] = raw
        file_hashes[norm] = _sha256_hex(raw)

    manifest = {
        "schema": CAPSULE_SCHEMA,
        "created_epoch": int(created_epoch),
        "file_count": len(clean_files),
        "files_sha256": file_hashes,
    }
    manifest_bytes = json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        all_entries = [("manifest.json", manifest_bytes)] + list(clean_files.items())
        for name, data in all_entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            tf.addfile(info, io.BytesIO(data))

    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb", mtime=0) as gz:
        gz.write(tar_buf.getvalue())
    return gz_buf.getvalue(), file_hashes


def _extract_verified_tar_gz(archive_bytes: bytes) -> tuple[dict[str, bytes], dict[str, Any]]:
    """Распаковывает tar.gz с ограничением размера против zip-бомб и проверкой путей/SHA-256 по manifest.json."""
    max_tar_bytes = 64 * 1024 * 1024
    chunks: list[bytes] = []
    total = 0
    with gzip.GzipFile(fileobj=io.BytesIO(archive_bytes), mode="rb") as gz:
        while True:
            chunk = gz.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_tar_bytes:
                raise ValueError("Capsule archive exceeds maximum decompressed size limit")
            chunks.append(chunk)
    tar_raw = b"".join(chunks)
    extracted: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            mname = str(member.name or "").replace("\\", "/")
            if "\x00" in mname or mname.startswith("/") or (len(mname) > 1 and mname[1] == ":") or ".." in mname.split("/"):
                raise ValueError(f"Unsafe capsule entry path: {member.name!r}")
            fobj = tf.extractfile(member)
            if fobj is None:
                continue
            extracted[mname] = fobj.read()

    if "manifest.json" not in extracted:
        raise ValueError("Required manifest.json is missing from capsule")
    manifest = json.loads(extracted.pop("manifest.json").decode("utf-8"))
    if manifest.get("schema") != CAPSULE_SCHEMA:
        raise ValueError(f"Unsupported capsule schema: {manifest.get('schema')}")

    expected_hashes: dict[str, str] = manifest.get("files_sha256", {})
    if set(extracted.keys()) != set(expected_hashes.keys()):
        raise ValueError("Capsule file inventory does not match manifest.json")

    for name, expected_hex in expected_hashes.items():
        actual_hex = _sha256_hex(extracted[name])
        if actual_hex != expected_hex:
            raise ValueError(f"Integrity check failed for file '{name}' inside capsule")

    return extracted, manifest


class PhoenixLifeCapsuleBuilder:
    """Сборщик и распаковщик постквантовых капсул жизни PHOENIX-CAPSULE-v1."""

    @staticmethod
    def _capsule_aad(created_epoch: int, files_sha256: Mapping[str, Any]) -> bytes:
        canon = json.dumps(
            {"created_epoch": int(created_epoch), "files_sha256": {str(k): str(v) for k, v in sorted(files_sha256.items())}},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return _CAPSULE_AAD + b"|" + hashlib.sha256(canon).hexdigest().encode("ascii")

    @staticmethod
    def build_capsule(
        files: Mapping[str, bytes],
        *,
        mlkem_public: bytes | None = None,
        x25519_public: bytes | None = None,
        symmetric_kek: bytes | None = None,
        created_epoch: int = 1,
        prefer_native_pqc: bool = True,
        creator_ed25519_sk_hex: str | None = None,
    ) -> dict[str, Any]:
        """Собирает зашифрованную капсулу с X-Wing (ML-KEM-768 + X25519) или AES-GCM KEK."""
        if (mlkem_public is None or x25519_public is None) and symmetric_kek is None:
            raise ValueError("Either X-Wing public keys (mlkem_public + x25519_public) or symmetric_kek must be provided")

        archive_bytes, file_hashes = _build_deterministic_tar_gz(files, created_epoch=created_epoch)
        aad = PhoenixLifeCapsuleBuilder._capsule_aad(int(created_epoch), file_hashes)
        cek = bytearray(secrets.token_bytes(32))
        try:
            payload_nonce = secrets.token_bytes(12)
            encrypted_archive = AESGCM(bytes(cek)).encrypt(payload_nonce, archive_bytes, aad)

            envelope: dict[str, Any] = {
                "schema": CAPSULE_SCHEMA,
                "aad_v": 2,
                "created_epoch": int(created_epoch),
                "archive_sha256": _sha256_hex(archive_bytes),
                "file_count": len(file_hashes),
                "files_sha256": file_hashes,
                "payload_nonce_b64": base64.b64encode(payload_nonce).decode("ascii"),
                "payload_ciphertext_b64": base64.b64encode(encrypted_archive).decode("ascii"),
            }

            if mlkem_public is not None and x25519_public is not None:
                envelope["key_wrap_mode"] = "xwing-mlkem768-x25519"
                envelope["xwing_envelope"] = pqc_seal_bytes(
                    bytes(cek),
                    mlkem_public,
                    x25519_public,
                    prefer_native=prefer_native_pqc,
                )
            else:
                assert symmetric_kek is not None
                if len(symmetric_kek) != 32:
                    raise ValueError("symmetric_kek must be exactly 32 bytes")
                kek_nonce = secrets.token_bytes(12)
                wrapped = AESGCM(symmetric_kek).encrypt(kek_nonce, bytes(cek), aad + b"-KEK")
                envelope["key_wrap_mode"] = "aes256gcm-kek"
                envelope["kek_wrap"] = {
                    "nonce_b64": base64.b64encode(kek_nonce).decode("ascii"),
                    "ciphertext_b64": base64.b64encode(wrapped).decode("ascii"),
                }
            if creator_ed25519_sk_hex:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
                from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
                sk_ed = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(str(creator_ed25519_sk_hex).strip()))
                pk_hex = sk_ed.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
                sign_body = json.dumps(
                    {
                        "schema": CAPSULE_SCHEMA,
                        "created_epoch": int(created_epoch),
                        "archive_sha256": envelope["archive_sha256"],
                        "files_sha256": file_hashes,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
                envelope["creator_pubkey_ed25519"] = pk_hex
                envelope["creator_sig_ed25519"] = sk_ed.sign(b"PHOENIX-CAPSULE-CREATOR-v1|" + sign_body).hex()
            return envelope
        finally:
            for i in range(len(cek)):
                cek[i] = 0

    @staticmethod
    def extract_capsule(
        envelope: Mapping[str, Any],
        *,
        mlkem_private: bytes | None = None,
        x25519_private: bytes | None = None,
        symmetric_kek: bytes | None = None,
        prefer_native_pqc: bool = True,
        min_expected_epoch: int | None = None,
        expected_creator_ed25519_pk_hex: str | None = None,
    ) -> tuple[dict[str, bytes], dict[str, Any]]:
        """Расшифровывает капсулу и проверяет контрольные суммы, эпоху и опциональную подпись создателя."""
        if envelope.get("schema") != CAPSULE_SCHEMA:
            raise ValueError(f"Unknown capsule schema: {envelope.get('schema')}")
        ep_hdr = int(envelope.get("created_epoch") or 0)
        if min_expected_epoch is not None and ep_hdr < int(min_expected_epoch):
            raise ValueError(f"Capsule epoch rollback rejected: {ep_hdr} < {int(min_expected_epoch)}")
        if expected_creator_ed25519_pk_hex is not None:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            got_pk = str(envelope.get("creator_pubkey_ed25519") or "").lower()
            got_sig = str(envelope.get("creator_sig_ed25519") or "")
            if not got_pk or not got_sig or not hmac.compare_digest(got_pk, str(expected_creator_ed25519_pk_hex).lower()):
                raise PermissionError("Missing or mismatched capsule creator pubkey/signature")
            sign_body = json.dumps(
                {
                    "schema": CAPSULE_SCHEMA,
                    "created_epoch": ep_hdr,
                    "archive_sha256": str(envelope.get("archive_sha256") or ""),
                    "files_sha256": dict(envelope.get("files_sha256") or {}),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(got_pk)).verify(
                    bytes.fromhex(got_sig),
                    b"PHOENIX-CAPSULE-CREATOR-v1|" + sign_body,
                )
            except (ValueError, InvalidSignature) as exc:
                raise PermissionError(f"Invalid capsule creator Ed25519 signature: {exc}") from exc

        aad = (
            PhoenixLifeCapsuleBuilder._capsule_aad(ep_hdr, envelope.get("files_sha256") or {})
            if int(envelope.get("aad_v") or 1) >= 2
            else _CAPSULE_AAD
        )
        mode = envelope.get("key_wrap_mode")
        if mode == "xwing-mlkem768-x25519":
            if mlkem_private is None or x25519_private is None:
                raise ValueError("mlkem_private and x25519_private are required to extract X-Wing capsule")
            cek = bytearray(
                pqc_open_bytes(
                    envelope["xwing_envelope"],
                    mlkem_private,
                    x25519_private,
                    prefer_native=prefer_native_pqc,
                )
            )
        elif mode == "aes256gcm-kek":
            if symmetric_kek is None or len(symmetric_kek) != 32:
                raise ValueError("32-byte symmetric_kek is required for extraction")
            wrap = envelope["kek_wrap"]
            cek = bytearray(
                AESGCM(symmetric_kek).decrypt(
                    base64.b64decode(wrap["nonce_b64"]),
                    base64.b64decode(wrap["ciphertext_b64"]),
                    aad + b"-KEK",
                )
            )
        else:
            raise ValueError(f"Unsupported key wrap mode: {mode}")

        try:
            payload_nonce = base64.b64decode(envelope["payload_nonce_b64"])
            payload_ct = base64.b64decode(envelope["payload_ciphertext_b64"])
            archive_bytes = AESGCM(bytes(cek)).decrypt(payload_nonce, payload_ct, aad)
        finally:
            for i in range(len(cek)):
                cek[i] = 0

        if _sha256_hex(archive_bytes) != envelope.get("archive_sha256"):
            raise ValueError("Decrypted archive SHA-256 does not match capsule header")

        extracted, manifest = _extract_verified_tar_gz(archive_bytes)
        man_ep = int(manifest.get("created_epoch") or 0)
        if ep_hdr and man_ep != ep_hdr:
            raise ValueError(f"Capsule header created_epoch ({ep_hdr}) != manifest created_epoch ({man_ep})")
        if min_expected_epoch is not None and man_ep < int(min_expected_epoch):
            raise ValueError(f"Capsule manifest epoch rollback rejected: {man_ep} < {int(min_expected_epoch)}")
        return extracted, manifest

    @staticmethod
    def verify_capsule_integrity(
        envelope: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Проверяет структуру и заголовки капсулы Phoenix Life без расшифровки секретного содержимого."""
        if not isinstance(envelope, Mapping):
            raise ValueError("Capsule envelope must be a mapping")
        schema = str(envelope.get("schema") or "")
        mode = str(envelope.get("key_wrap_mode") or "")
        archive_sha = str(envelope.get("archive_sha256") or "")
        req_fields = ("schema", "key_wrap_mode", "payload_nonce_b64", "payload_ciphertext_b64", "archive_sha256")
        missing = [f for f in req_fields if not envelope.get(f)]
        if mode == "xwing-mlkem768-x25519" and not isinstance(envelope.get("xwing_envelope"), Mapping):
            missing.append("xwing_envelope")
        if mode == "aes256gcm-kek" and not isinstance(envelope.get("kek_wrap"), Mapping):
            missing.append("kek_wrap")
        valid_sha = len(archive_sha) == 64 and all(c in "0123456789abcdefABCDEF" for c in archive_sha)
        b64_ok = True
        try:
            nonce_b = base64.b64decode(str(envelope.get("payload_nonce_b64") or ""), validate=True)
            ct_b = base64.b64decode(str(envelope.get("payload_ciphertext_b64") or ""), validate=True)
            if len(nonce_b) != 12 or len(ct_b) < 16:
                b64_ok = False
        except Exception:
            nonce_b, ct_b, b64_ok = b"", b"", False
        supported_mode = mode in ("xwing-mlkem768-x25519", "aes256gcm-kek")
        ok = (not missing) and valid_sha and b64_ok and supported_mode and (schema == CAPSULE_SCHEMA)
        return {
            "ok": ok,
            "schema": schema,
            "key_wrap_mode": mode,
            "missing_fields": missing,
            "archive_sha256_valid": valid_sha,
            "ciphertext_bytes": len(ct_b),
            "nonce_ok": len(nonce_b) == 12,
        }


@dataclass(frozen=True)
class ErasureFragment:
    """Отдельный фрагмент систематического MDS-кода Коши над GF(2^8)."""

    index: int
    k: int
    m: int
    original_size: int
    fragment_sha256: str
    root_sha256: str
    payload: bytes

    def to_json_dict(self) -> dict[str, Any]:
        """Сериализует фрагмент в переносимый словарь JSON."""
        return {
            "schema": "phoenix-erasure-cauchy-gf256-v1",
            "index": self.index,
            "k": self.k,
            "m": self.m,
            "original_size": self.original_size,
            "fragment_sha256": self.fragment_sha256,
            "root_sha256": self.root_sha256,
            "payload_b64": base64.b64encode(self.payload).decode("ascii"),
        }

    @classmethod
    def from_json_dict(cls, data: Mapping[str, Any]) -> "ErasureFragment":
        """Восстанавливает фрагмент из JSON-словаря."""
        if data.get("schema") != "phoenix-erasure-cauchy-gf256-v1":
            raise ValueError(f"Unsupported fragment schema: {data.get('schema')}")
        return cls(
            index=int(data["index"]),
            k=int(data["k"]),
            m=int(data["m"]),
            original_size=int(data["original_size"]),
            fragment_sha256=str(data["fragment_sha256"]),
            root_sha256=str(data["root_sha256"]),
            payload=base64.b64decode(str(data["payload_b64"])),
        )


def _cauchy_encoding_row(row_idx: int, k: int) -> list[int]:
    """Строит строку (k+m) x k систематической матрицы Коши над GF(2^8)."""
    if row_idx < k:
        row = [0] * k
        row[row_idx] = 1
        return row
    # x_i = row_idx (от k до k+m-1), y_j = j (от 0 до k-1); все значения различны при k+m <= 256.
    return [GF256.div(1, row_idx ^ j) for j in range(k)]


def _invert_gf256_matrix(matrix: list[list[int]]) -> list[list[int]]:
    """Обращает квадратную матрицу k x k над GF(2^8) методом Гаусса-Жордана."""
    n = len(matrix)
    aug = [list(row) + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(matrix)]

    for col in range(n):
        pivot_row = None
        for r in range(col, n):
            if aug[r][col] != 0:
                pivot_row = r
                break
        if pivot_row is None:
            raise ValueError("Erasure submatrix is singular and cannot be inverted")
        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]

        pivot_val = aug[col][col]
        if pivot_val != 1:
            inv_pivot = GF256.div(1, pivot_val)
            tbl = _GF_MUL_TABLES[inv_pivot]
            aug[col] = [tbl[v] for v in aug[col]]

        for r in range(n):
            if r == col or aug[r][col] == 0:
                continue
            factor = aug[r][col]
            tbl = _GF_MUL_TABLES[factor]
            row_r = aug[r]
            row_c = aug[col]
            for c in range(2 * n):
                row_r[c] ^= tbl[row_c[c]]

    return [row[n:] for row in aug]


def _linear_combine_blocks(coeffs: Sequence[int], blocks: Sequence[bytes]) -> bytes:
    """Вычисляет линейную комбинацию блоков равной длины над GF(2^8)."""
    block_len = len(blocks[0])
    out = bytearray(block_len)
    for coeff, block in zip(coeffs, blocks):
        if coeff == 0:
            continue
        if coeff == 1:
            for idx in range(block_len):
                out[idx] ^= block[idx]
            continue
        tbl = _GF_MUL_TABLES[coeff]
        for idx in range(block_len):
            out[idx] ^= tbl[block[idx]]
    return bytes(out)


class HolographicErasureBackup:
    """Систематический MDS-кодек стирания Коши над GF(2^8) для голографического бэкапа."""

    @staticmethod
    def encode(raw_blob: bytes, *, k: int = 4, m: int = 2) -> list[ErasureFragment]:
        """Кодирует блоб в k фрагментов данных + m фрагментов чётности (итого k+m <= 256)."""
        if k < 1 or m < 1:
            raise ValueError("Parameters k and m must be >= 1")
        if k + m > 256:
            raise ValueError("Sum k + m in GF(2^8) cannot exceed 256")

        data = bytes(raw_blob)
        original_size = len(data)
        root_sha256 = _sha256_hex(data)

        # Дополняем размер до кратности k, храня исходную длину отдельно в метаданных фрагмента.
        rem = original_size % k
        padded = data if rem == 0 else data + b"\x00" * (k - rem)
        if not padded:
            padded = b"\x00" * k
        block_len = len(padded) // k

        data_blocks = [padded[i * block_len : (i + 1) * block_len] for i in range(k)]
        fragments: list[ErasureFragment] = []
        for idx in range(k + m):
            if idx < k:
                payload = data_blocks[idx]
            else:
                coeffs = _cauchy_encoding_row(idx, k)
                payload = _linear_combine_blocks(coeffs, data_blocks)
            fragments.append(
                ErasureFragment(
                    index=idx,
                    k=k,
                    m=m,
                    original_size=original_size,
                    fragment_sha256=_sha256_hex(payload),
                    root_sha256=root_sha256,
                    payload=payload,
                )
            )
        return fragments

    @staticmethod
    def decode(fragments: Sequence[ErasureFragment]) -> bytes:
        """Восстанавливает исходный блоб из любых >= k корректных фрагментов, отсеивая битые осколки."""
        if not fragments:
            raise ValueError("Fragment list is empty")
        if len(fragments) > 256:
            raise ValueError("Too many fragments")

        # Сначала отбираем фрагменты с валидным SHA-256 и разумным размером блока; при византийском мусоре ищем версию большинства.
        digest_ok: list[ErasureFragment] = []
        for frag in fragments:
            fk = int(frag.k)
            fm = int(frag.m)
            fsize = int(frag.original_size)
            blen = len(frag.payload)
            if fk < 1 or fm < 1 or fk + fm > 256 or fsize < 0 or fsize > 64 * 1024 * 1024:
                continue
            if blen <= 0 or blen > 16 * 1024 * 1024 or fsize > fk * blen:
                continue
            if not (0 <= frag.index < fk + fm):
                continue
            if hmac.compare_digest(_sha256_hex(frag.payload), str(frag.fragment_sha256)):
                digest_ok.append(frag)

        if not digest_ok:
            # Сохраняем точную диагностику для вырожденного входа
            first = fragments[0]
            k0, m0, s0 = int(first.k), int(first.m), int(first.original_size)
            if k0 < 1 or m0 < 1 or k0 + m0 > 256 or s0 < 0 or s0 > 64 * 1024 * 1024 or len(first.payload) <= 0 or s0 > k0 * len(first.payload):
                raise ValueError("Invalid erasure metadata (k, m, or original_size)")
            raise ValueError("Checksum mismatch or no valid erasure fragments")

        by_version: dict[tuple[int, int, int, str, int], list[ErasureFragment]] = {}
        for frag in digest_ok:
            key = (int(frag.k), int(frag.m), int(frag.original_size), str(frag.root_sha256), len(frag.payload))
            by_version.setdefault(key, []).append(frag)

        best_key, best_group = max(by_version.items(), key=lambda kv: len(kv[1]))
        k, m, original_size, root_sha256, _block_len = best_key
        unique_valid: dict[int, ErasureFragment] = {}
        for frag in best_group:
            if frag.index in unique_valid and not hmac.compare_digest(unique_valid[frag.index].payload, frag.payload):
                raise ValueError(f"Conflicting valid fragments submitted for index #{frag.index}")
            unique_valid[frag.index] = frag

        if len(unique_valid) < k:
            raise ValueError(f"Insufficient fragments for recovery: got {len(unique_valid)}, need at least {k}")

        # Быстрый путь: если присутствуют все систематические фрагменты 0..k-1, собираем без инверсии матрицы.
        if all(i in unique_valid for i in range(k)):
            recovered_padded = b"".join(unique_valid[i].payload for i in range(k))
        else:
            chosen_indices = sorted(unique_valid.keys())[:k]
            chosen_blocks = [unique_valid[idx].payload for idx in chosen_indices]
            submatrix = [_cauchy_encoding_row(idx, k) for idx in chosen_indices]
            inv_matrix = _invert_gf256_matrix(submatrix)
            recovered_blocks = [_linear_combine_blocks(inv_row, chosen_blocks) for inv_row in inv_matrix]
            recovered_padded = b"".join(recovered_blocks)

        recovered = recovered_padded[:original_size]
        if not hmac.compare_digest(_sha256_hex(recovered), str(root_sha256)):
            raise ValueError("Recovered blob SHA-256 does not match expected root hash")
        return recovered


class ArweaveL3BundlePipeline:
    """Единый конвейер сборки L3-бандла (Merkle + Tombstone + X-Wing капсула + MDS Коши) для верификатора."""

    @staticmethod
    def compute_merkle_root(leaves: Sequence[str]) -> str:
        """Вычисляет SHA-256 Merkle Root, совместимый с браузерным верификатором l3-verify-web.html."""
        items = list(leaves)
        if not items:
            return _sha256_hex(b"EMPTY-MERKLE-TREE")
        level: list[str] = []
        for item in items:
            s = str(item).strip()
            if len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s):
                level.append(s.lower())
            else:
                level.append(_sha256_hex(s.encode("utf-8")))
        while len(level) > 1:
            next_level: list[str] = []
            for i in range(0, len(level), 2):
                left = level[i]
                right = level[i + 1] if (i + 1) < len(level) else left
                next_level.append(_sha256_hex(f"{left}:{right}".encode("utf-8")))
            level = next_level
        return level[0]

    @classmethod
    def build_l3_bundle(
        cls,
        *,
        files: Mapping[str, bytes],
        active_leaves: Sequence[str],
        tombstone_hashes: Sequence[str],
        mlkem_public: bytes | None = None,
        x25519_public: bytes | None = None,
        symmetric_kek: bytes | None = None,
        created_epoch: int = 1,
        erasure_k: int = 4,
        erasure_m: int = 2,
        shard_passports: Sequence[str] = (),
        solana_merkle_tree: str = "5tmheRrio6aKKHVMqsALB6KG3bWDSL2b991A9ntREiVq",
    ) -> dict[str, Any]:
        """Упаковывает капсулу, фрагменты стирания и корни Merkle/Tombstone в готовый JSON для Arweave/Web."""
        clean_tombstones = [str(t).strip().lower() for t in tombstone_hashes if str(t).strip()]
        merkle_root = cls.compute_merkle_root(active_leaves)
        tombstone_root = cls.compute_merkle_root(clean_tombstones)

        capsule = PhoenixLifeCapsuleBuilder.build_capsule(
            files,
            mlkem_public=mlkem_public,
            x25519_public=x25519_public,
            symmetric_kek=symmetric_kek,
            created_epoch=created_epoch,
        )
        capsule_blob = json.dumps(capsule, ensure_ascii=False, sort_keys=True).encode("utf-8")
        fragments = HolographicErasureBackup.encode(capsule_blob, k=erasure_k, m=erasure_m)

        return {
            "schema": "PHOENIX-L3-BUNDLE-v1",
            "created_epoch": int(created_epoch),
            "solana_merkle_tree": solana_merkle_tree,
            "merkle_root": merkle_root,
            "active_leaves": list(active_leaves),
            "tombstone_root": tombstone_root,
            "tombstones": clean_tombstones,
            "capsule_header": {
                "schema": capsule["schema"],
                "created_epoch": capsule["created_epoch"],
                "archive_sha256": capsule["archive_sha256"],
                "file_count": capsule["file_count"],
                "files_sha256": capsule["files_sha256"],
                "key_wrap_mode": capsule["key_wrap_mode"],
            },
            "erasure": {
                "k": erasure_k,
                "m": erasure_m,
                "total_fragments": len(fragments),
                "capsule_blob_sha256": _sha256_hex(capsule_blob),
                "fragments": [f.to_json_dict() for f in fragments],
            },
            "shard_passports": list(shard_passports),
        }
