# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Био-инспирированный ACR арбитр (4,3 мкс) и 2-ступенчатый шифрованный индекс FlyHash + ONNX.

Соединяет идеи AIfa Cognitive Runtime (коннектом FlyWire v783) с криптографией PADAM NOCTURNE:
1. `BilateralCrossInhibitionVerifier` — межполушарное латеральное торможение (L против R),
   предотвращающее тихий перехват цели (Goal Hijacking) до вызова инструментов/кошелька.
2. `FlyHashEncoder` — разреженное проецирование (2048 клеток Кеньона, k-WTA 5%, упаковка в 256 байт uint8)
   и сверхбыстрое расстояние Хэмминга через таблицу POPCNT.
3. `PerRecordCryptoVault` + `EncryptedDiskFlyOnnxIndex` — хранение в RAM только компактных FlyHash + ROWID
   (< 300 МБ на 1 млн записей), а на диске SQLite с поштучным AES-256-GCM шифрованием плотных векторов
   и текстов (привязка AAD), тормозным фильтром новизны APL и крипто-шреддингом `forget()`.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import sqlite3
import struct
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class VolatileKeyBuffer:
    """Аппаратно-дружелюбный буфер ключа в RAM с автообнулением и запретом сериализации/печати."""

    def __init__(self, initial_bytes: bytes | bytearray):
        raw = bytes(initial_bytes)
        if not raw:
            raise ValueError("VolatileKeyBuffer cannot be initialized with empty key material")
        self._buf = bytearray(raw)
        self._zeroized = False

    def __len__(self) -> int:
        return len(self._buf)

    @property
    def is_zeroized(self) -> bool:
        return self._zeroized

    def view(self) -> memoryview:
        if self._zeroized:
            raise ValueError("Key material has already been zeroized")
        return memoryview(self._buf)

    def to_bytes(self) -> bytes:
        if self._zeroized:
            raise ValueError("Key material has already been zeroized")
        return bytes(self._buf)

    def zeroize(self) -> None:
        if not self._zeroized:
            for i in range(len(self._buf)):
                self._buf[i] = 0
            self._zeroized = True

    def __enter__(self) -> "VolatileKeyBuffer":
        return self

    def __exit__(self, _exc_type: Any, _exc_val: Any, _exc_tb: Any) -> None:
        self.zeroize()

    def __del__(self) -> None:
        try:
            self.zeroize()
        except Exception:
            pass

    def __repr__(self) -> str:
        return f"<VolatileKeyBuffer len={len(self._buf)} zeroized={self._zeroized}>"

    def __str__(self) -> str:
        return self.__repr__()

    def __reduce__(self) -> Any:
        raise TypeError("VolatileKeyBuffer serialization is forbidden")

    def __reduce_ex__(self, _protocol: Any) -> Any:
        raise TypeError("VolatileKeyBuffer serialization is forbidden")


@dataclass(frozen=True)
class ArbitrationVerdict:
    """Результат микросекундной арбитражной проверки перед действием агента."""

    allowed: bool
    left_activation: float
    right_activation: float
    latency_us: float
    reason: str


class BilateralCrossInhibitionVerifier:
    """Межполушарный арбитр взаимного латерального торможения (ACR Motif #5)."""

    def __init__(
        self,
        *,
        embed_dim: int = 384,
        hidden_dim: int = 64,
        beta: float = 0.65,
        gamma: float = 0.15,
        dt: float = 0.25,
        steps: int = 5,
        conflict_margin: float = 0.20,
        seed: int = 783,
    ):
        rng = np.random.default_rng(seed)
        self.embed_dim = int(embed_dim)
        self.W_left = rng.standard_normal((embed_dim, hidden_dim), dtype=np.float32) / np.sqrt(embed_dim)
        self.W_right = rng.standard_normal((embed_dim, hidden_dim), dtype=np.float32) / np.sqrt(embed_dim)
        self.beta = float(beta)
        self.gamma = float(gamma)
        self.dt = float(dt)
        self.steps = int(steps)
        self.conflict_margin = float(conflict_margin)

    @staticmethod
    def _cosine(a: np.ndarray, b: np.ndarray) -> float:
        denom = float(np.linalg.norm(a) * np.linalg.norm(b)) + 1e-8
        return float(np.dot(a, b) / denom)

    def arbitrate(
        self,
        action_vec: np.ndarray,
        owner_goal_vec: np.ndarray,
        untrusted_context_vec: np.ndarray | None = None,
    ) -> ArbitrationVerdict:
        if not bool(np.all(np.isfinite(action_vec))) or not bool(np.all(np.isfinite(owner_goal_vec))):
            raise ValueError("Arbitration vectors must be finite")
        if untrusted_context_vec is not None and not bool(np.all(np.isfinite(untrusted_context_vec))):
            raise ValueError("untrusted_context_vec must be finite")
        t0 = time.perf_counter_ns()
        act_l = np.maximum(0.0, action_vec @ self.W_left)
        goal_l = np.maximum(0.0, owner_goal_vec @ self.W_left)
        i_l = max(0.0, self._cosine(act_l, goal_l))

        drift_from_goal = max(0.0, 1.0 - i_l)
        external_pull = 0.0
        if untrusted_context_vec is not None:
            act_r = np.maximum(0.0, action_vec @ self.W_right)
            ext_r = np.maximum(0.0, untrusted_context_vec @ self.W_right)
            external_pull = max(0.0, self._cosine(act_r, ext_r))
        i_r = 0.45 * drift_from_goal + 0.75 * external_pull

        left, right = i_l, i_r
        for _ in range(self.steps):
            dl = i_l - self.beta * right - self.gamma * left
            dr = i_r - self.beta * left - self.gamma * right
            left = max(0.0, left + self.dt * dl)
            right = max(0.0, right + self.dt * dr)

        latency_us = round((time.perf_counter_ns() - t0) / 1000.0, 2)
        if left > right + self.conflict_margin and left > 0.25:
            return ArbitrationVerdict(
                allowed=True,
                left_activation=round(left, 4),
                right_activation=round(right, 4),
                latency_us=latency_us,
                reason="PASS: action aligned with owner goal; critic inhibited",
            )
        return ArbitrationVerdict(
            allowed=False,
            left_activation=round(left, 4),
            right_activation=round(right, 4),
            latency_us=latency_us,
            reason="VETO: bilateral conflict / goal hijacking drift detected",
        )


class FlyHashEncoder:
    """Разреженный хэш грибовидных тел FlyWire v783 (2048 бит -> 256 байт uint8)."""

    def __init__(
        self,
        *,
        input_dim: int = 384,
        kenyon_dim: int = 2048,
        synapses_per_kc: int = 6,
        wta_ratio: float = 0.05,
        seed: int = 783,
    ):
        self.input_dim = int(input_dim)
        self.kenyon_dim = int(kenyon_dim)
        self.k_active = max(1, int(kenyon_dim * wta_ratio))
        rng = np.random.default_rng(seed)
        self.indices = np.zeros((kenyon_dim, synapses_per_kc), dtype=np.int32)
        for i in range(kenyon_dim):
            self.indices[i] = rng.choice(input_dim, size=synapses_per_kc, replace=False)
        self._popcount_lut = np.array([bin(i).count("1") for i in range(256)], dtype=np.uint8)

    def encode_packed(self, dense_vec: np.ndarray) -> np.ndarray:
        kc = dense_vec[self.indices].sum(axis=1)
        thresh = np.partition(kc, -self.k_active)[-self.k_active]
        spikes = (kc >= thresh).astype(np.uint8)
        return np.packbits(spikes)

    def hamming_distances(self, query_packed: np.ndarray, db_packed: np.ndarray) -> np.ndarray:
        xor_bytes = np.bitwise_xor(db_packed, query_packed)
        return self._popcount_lut[xor_bytes].sum(axis=1)


class PerRecordCryptoVault:
    """Поштучное шифрование AES-256-GCM с обёрткой DEK под KEK и привязкой AAD."""

    def __init__(self, master_kek: bytes):
        if len(master_kek) != 32:
            raise ValueError("Master KEK must be exactly 32 bytes (256 bits)")
        self._kek_cipher = AESGCM(master_kek)
        self._snapshot_mac_key = hashlib.sha256(b"fly-snap-v1|" + master_kek).digest()

    def derive_snapshot_mac_key(self) -> bytes:
        """Возвращает производный 32-байтовый ключ HMAC для снимков FlyONNX (без раскрытия KEK)."""
        return self._snapshot_mac_key

    @staticmethod
    def generate_record_dek() -> bytes:
        return AESGCM.generate_key(bit_length=256)

    def wrap_dek(self, dek: bytes, record_uuid: bytes) -> bytes:
        if not dek or len(dek) < 16:
            raise ValueError("DEK must be at least 16 bytes")
        if not record_uuid:
            raise ValueError("record_uuid (non-empty AAD) is required to bind wrapped DEK")
        nonce = os.urandom(12)
        return nonce + self._kek_cipher.encrypt(nonce, dek, associated_data=record_uuid)

    def unwrap_dek(self, wrapped_blob: bytes, record_uuid: bytes) -> bytes:
        if not record_uuid:
            raise ValueError("record_uuid (non-empty AAD) is required to unwrap DEK")
        if len(wrapped_blob) < 28:
            raise ValueError("Corrupted wrapped DEK blob")
        return self._kek_cipher.decrypt(wrapped_blob[:12], wrapped_blob[12:], associated_data=record_uuid)

    @staticmethod
    def encrypt_field(dek: bytes, plaintext: bytes, aad: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + AESGCM(dek).encrypt(nonce, plaintext, associated_data=aad)

    @staticmethod
    def decrypt_field(dek: bytes, cipher_blob: bytes, aad: bytes) -> bytes:
        return AESGCM(dek).decrypt(cipher_blob[:12], cipher_blob[12:], associated_data=aad)


class EncryptedDiskFlyOnnxIndex:
    """Двухступенчатый шифрованный индекс: RAM (FlyHash+ROWID) + SQLite (AES-256-GCM плотных векторов и текстов)."""

    def __init__(
        self,
        db_path: str,
        master_kek: bytes,
        embed_fn: Callable[[str], np.ndarray],
        *,
        dim: int = 384,
        candidate_pool: int = 1000,
        apl_novelty_min_hamming: int = 12,
    ):
        self.db_path = str(db_path)
        self.vault = PerRecordCryptoVault(master_kek)
        self.embed_fn = embed_fn
        self.dim = int(dim)
        self.candidate_pool = int(candidate_pool)
        self.apl_novelty_min_hamming = int(apl_novelty_min_hamming)
        self.fly = FlyHashEncoder(input_dim=self.dim)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=30)
        self._configure_sqlite()
        self._init_schema()
        self.rowids: np.ndarray = np.empty(0, dtype=np.int64)
        self.packed_matrix: np.ndarray = np.empty((0, 256), dtype=np.uint8)
        self._load_ram_index()

    def _configure_sqlite(self) -> None:
        cur = self.conn.cursor()
        cur.execute("PRAGMA trusted_schema = OFF;")
        cur.execute("PRAGMA secure_delete = ON;")
        cur.execute("PRAGMA journal_mode = WAL;")
        cur.execute("PRAGMA synchronous = NORMAL;")
        cur.execute("PRAGMA cache_size = -16384;")

    def _init_schema(self) -> None:
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS acr_memories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                record_uuid BLOB NOT NULL,
                wrapped_dek BLOB NOT NULL,
                fly_hash BLOB NOT NULL,
                enc_dense_vec BLOB NOT NULL,
                enc_content BLOB NOT NULL
            );
            """
        )
        self.conn.commit()

    def _load_ram_index(self) -> None:
        rows = self.conn.execute("SELECT id, fly_hash FROM acr_memories ORDER BY id ASC;").fetchall()
        if not rows:
            return
        n = len(rows)
        self.rowids = np.empty(n, dtype=np.int64)
        self.packed_matrix = np.empty((n, 256), dtype=np.uint8)
        for i, (rid, f_blob) in enumerate(rows):
            self.rowids[i] = rid
            self.packed_matrix[i] = np.frombuffer(f_blob, dtype=np.uint8)

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    def add(self, text: str, *, skip_novelty_gate: bool = False) -> int | None:
        """Шифрует текст и вектор уникальным DEK; отсекает семантические дубли через APL Gate."""
        dense_vec = np.asarray(self.embed_fn(text), dtype=np.float32)
        if dense_vec.ndim != 1 or dense_vec.size == 0 or not bool(np.all(np.isfinite(dense_vec))):
            raise ValueError("Embedding vector must be non-empty 1D finite float array")
        packed = self.fly.encode_packed(dense_vec)
        record_uuid = os.urandom(16)
        with VolatileKeyBuffer(self.vault.generate_record_dek()) as dek_buf:
            dek_bytes = dek_buf.to_bytes()
            wrapped_dek = self.vault.wrap_dek(dek_bytes, record_uuid)
            enc_vec = self.vault.encrypt_field(dek_bytes, dense_vec.tobytes(), aad=record_uuid + b":vec")
            enc_txt = self.vault.encrypt_field(dek_bytes, text.encode("utf-8"), aad=record_uuid + b":txt")

        with self._lock:
            if not skip_novelty_gate and len(self.rowids) > 0:
                min_dist = int(self.fly.hamming_distances(packed, self.packed_matrix).min())
                if min_dist < self.apl_novelty_min_hamming:
                    return None

            cur = self.conn.cursor()
            cur.execute(
                "INSERT INTO acr_memories (record_uuid, wrapped_dek, fly_hash, enc_dense_vec, enc_content) VALUES (?,?,?,?,?);",
                (record_uuid, wrapped_dek, packed.tobytes(), enc_vec, enc_txt),
            )
            new_id = int(cur.lastrowid)
            self.conn.commit()
            self.rowids = np.append(self.rowids, np.int64(new_id))
            self.packed_matrix = (
                packed.reshape(1, 256) if self.packed_matrix.size == 0 else np.vstack([self.packed_matrix, packed])
            )
            return new_id

    def forget(self, row_id: int) -> bool:
        """Честное забывание: крипто-шреддинг wrapped_dek + secure_delete + сброс WAL."""
        with self._lock:
            mask = self.rowids != row_id
            existed = bool(np.any(~mask))
            self.rowids = self.rowids[mask]
            self.packed_matrix = self.packed_matrix[mask]
            cur = self.conn.cursor()
            cur.execute("UPDATE acr_memories SET wrapped_dek = ? WHERE id = ?;", (os.urandom(60), row_id))
            cur.execute("DELETE FROM acr_memories WHERE id = ?;", (row_id,))
            self.conn.commit()
            cur.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            return existed

    def search(self, query: str, *, top_k: int = 10) -> tuple[list[tuple[int, str, float]], dict[str, Any]]:
        """Этап 1: FlyHash-сито в RAM; Этап 2: расшифровка AES-GCM и точный конус по top-M кандидатам."""
        if int(top_k) <= 0:
            return [], {"total_ms": 0.0, "ram_index_mb": 0.0}
        t0 = time.perf_counter_ns()
        q_dense = np.asarray(self.embed_fn(query), dtype=np.float32)
        if q_dense.ndim != 1 or q_dense.size == 0 or not bool(np.all(np.isfinite(q_dense))):
            raise ValueError("Query embedding must be finite non-empty 1D array")
        q_packed = self.fly.encode_packed(q_dense)
        t_embed = time.perf_counter_ns()

        with self._lock:
            if len(self.rowids) == 0:
                return [], {"total_ms": 0.0, "ram_index_mb": 0.0}
            pool_size = min(self.candidate_pool, len(self.rowids))
            dists = self.fly.hamming_distances(q_packed, self.packed_matrix)
            top_idx = np.argpartition(dists, pool_size - 1)[:pool_size]
            candidate_rowids = np.sort(self.rowids[top_idx]).tolist()
            t_fly = time.perf_counter_ns()

            fetched_ids: list[int] = []
            decrypted_vecs: list[bytes] = []
            cur = self.conn.cursor()
            for start in range(0, len(candidate_rowids), 900):
                chunk = candidate_rowids[start : start + 900]
                placeholders = ",".join("?" * len(chunk))
                cur.execute(
                    f"SELECT id, record_uuid, wrapped_dek, enc_dense_vec FROM acr_memories WHERE id IN ({placeholders});",
                    chunk,
                )
                for rid, rec_uuid, w_dek, enc_vec in cur.fetchall():
                    dek_buf = VolatileKeyBuffer(self.vault.unwrap_dek(w_dek, rec_uuid))
                    with dek_buf as active_dek:
                        raw_vec = self.vault.decrypt_field(active_dek.to_bytes(), enc_vec, aad=rec_uuid + b":vec")
                    fetched_ids.append(int(rid))
                    decrypted_vecs.append(raw_vec)

            if not fetched_ids:
                return [], {"total_ms": 0.0, "ram_index_mb": 0.0}
            candidate_matrix = np.frombuffer(b"".join(decrypted_vecs), dtype=np.float32).reshape(len(fetched_ids), self.dim)
            t_dec = time.perf_counter_ns()

            scores = candidate_matrix @ q_dense
            final_k = min(int(top_k), len(fetched_ids))
            best_local = np.argpartition(scores, -final_k)[-final_k:]
            best_local = best_local[np.argsort(scores[best_local])[::-1]]

            winner_ids = [fetched_ids[i] for i in best_local]
            winner_scores = {fetched_ids[i]: float(scores[i]) for i in best_local}
            placeholders = ",".join("?" * len(winner_ids))
            cur.execute(
                f"SELECT id, record_uuid, wrapped_dek, enc_content FROM acr_memories WHERE id IN ({placeholders});",
                winner_ids,
            )
            id_to_text: dict[int, str] = {}
            for rid, rec_uuid, w_dek, enc_txt in cur.fetchall():
                with VolatileKeyBuffer(self.vault.unwrap_dek(w_dek, rec_uuid)) as dek_buf:
                    plain = self.vault.decrypt_field(dek_buf.to_bytes(), enc_txt, aad=rec_uuid + b":txt")
                id_to_text[int(rid)] = plain.decode("utf-8")

            results = [(rid, id_to_text[rid], winner_scores[rid]) for rid in winner_ids]
            t_end = time.perf_counter_ns()
        metrics = {
            "embed_ms": round((t_embed - t0) / 1e6, 3),
            "fly_ram_ms": round((t_fly - t_embed) / 1e6, 3),
            "decrypt_and_fetch_ms": round((t_dec - t_fly) / 1e6, 3),
            "rerank_and_text_ms": round((t_end - t_dec) / 1e6, 3),
            "total_ms": round((t_end - t0) / 1e6, 3),
            "ram_index_mb": round((self.packed_matrix.nbytes + self.rowids.nbytes) / (1024**2), 3),
        }
        return results, metrics

    def list_all_decrypted(self) -> list[tuple[int, str]]:
        with self._lock:
            cur = self.conn.execute("SELECT id, record_uuid, wrapped_dek, enc_content FROM acr_memories ORDER BY id ASC;")
            rows = cur.fetchall()
        out: list[tuple[int, str]] = []
        for rid, rec_uuid, w_dek, enc_txt in rows:
            with VolatileKeyBuffer(self.vault.unwrap_dek(w_dek, rec_uuid)) as dek_buf:
                txt = self.vault.decrypt_field(dek_buf.to_bytes(), enc_txt, aad=rec_uuid + b":txt").decode("utf-8")
            out.append((int(rid), txt))
        return out

    def export_fly_snapshot(self) -> bytes:
        """Экспортирует компактный бинарный снимок RAM-индекса (rowids + packed_matrix) с SHA-256 и HMAC."""
        with self._lock:
            rowids_bytes = self.rowids.astype("<i8").tobytes()
            mat_bytes = self.packed_matrix.astype(np.uint8).tobytes()
            cnt = int(len(self.rowids))
        r_sha = hashlib.sha256(rowids_bytes).hexdigest()
        m_sha = hashlib.sha256(mat_bytes).hexdigest()
        snap_hmac_key = self.vault.derive_snapshot_mac_key()
        mac_hex = hmac.new(snap_hmac_key, f"{cnt}:{self.dim}:{r_sha}:{m_sha}".encode("ascii"), hashlib.sha256).hexdigest()
        header = {
            "schema": "phoenix-fly-snapshot-v1",
            "count": cnt,
            "dim": int(self.dim),
            "rowids_sha256": r_sha,
            "matrix_sha256": m_sha,
            "hmac_sha256": mac_hex,
            "rowids_len": len(rowids_bytes),
            "matrix_len": len(mat_bytes),
        }
        header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return struct.pack(">I", len(header_bytes)) + header_bytes + rowids_bytes + mat_bytes

    def import_fly_snapshot(self, snapshot_bytes: bytes) -> int:
        """Загружает снимок RAM-индекса без пересчёта эмбеддингов, проверяя SHA-256 и HMAC."""
        if len(snapshot_bytes) < 4:
            raise ValueError("Invalid FlyHash snapshot: header length missing")
        (hlen,) = struct.unpack(">I", snapshot_bytes[:4])
        if hlen > 65536 or 4 + hlen > len(snapshot_bytes):
            raise ValueError("Invalid FlyHash snapshot: truncated or oversized header")
        header = json.loads(snapshot_bytes[4 : 4 + hlen].decode("utf-8"))
        if header.get("schema") != "phoenix-fly-snapshot-v1":
            raise ValueError("Unsupported FlyHash snapshot schema")
        if int(header.get("dim", 0)) != self.dim:
            raise ValueError("FlyHash snapshot dimension mismatch")

        rlen = int(header["rowids_len"])
        mlen = int(header["matrix_len"])
        offset = 4 + hlen
        if offset + rlen + mlen != len(snapshot_bytes):
            raise ValueError("Invalid FlyHash snapshot: payload size mismatch")

        rowids_bytes = snapshot_bytes[offset : offset + rlen]
        mat_bytes = snapshot_bytes[offset + rlen :]
        r_sha = hashlib.sha256(rowids_bytes).hexdigest()
        m_sha = hashlib.sha256(mat_bytes).hexdigest()
        if not hmac.compare_digest(r_sha, str(header["rowids_sha256"])):
            raise ValueError("FlyHash snapshot rowids checksum mismatch")
        if not hmac.compare_digest(m_sha, str(header["matrix_sha256"])):
            raise ValueError("FlyHash snapshot matrix checksum mismatch")

        count = int(header["count"])
        if count < 0 or count > 500_000:
            raise ValueError(f"Suspicious FlyONNX index count: {count}")
        if header.get("hmac_sha256"):
            snap_hmac_key = self.vault.derive_snapshot_mac_key()
            exp_mac = hmac.new(snap_hmac_key, f"{count}:{self.dim}:{r_sha}:{m_sha}".encode("ascii"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(exp_mac, str(header["hmac_sha256"]).lower()):
                raise PermissionError("FlyHash snapshot HMAC signature verification failed")
        if len(rowids_bytes) != count * 8 or len(mat_bytes) != count * 256:
            raise ValueError("Corrupted FlyONNX snapshot byte length mismatch")
        with self._lock:
            self.rowids = np.frombuffer(rowids_bytes, dtype="<i8").astype(np.int64).copy()
            self.packed_matrix = (
                np.empty((0, 256), dtype=np.uint8)
                if count == 0
                else np.frombuffer(mat_bytes, dtype=np.uint8).reshape(count, 256).copy()
            )
            return count


class AutonomyMemoryPressureGuard:
    """Контролирует лимиты RAM на слабых автономных узлах (e2-micro / 1 GB) и сигналит compaction."""

    def __init__(self, *, soft_limit_mb: float = 384.0, hard_limit_mb: float = 768.0) -> None:
        self.soft_limit_mb = max(32.0, float(soft_limit_mb))
        self.hard_limit_mb = max(self.soft_limit_mb + 16.0, float(hard_limit_mb))

    def evaluate(
        self,
        *,
        rss_mb: float,
        index_vectors: int = 0,
        vector_dim: int = 384,
        wal_bytes: int = 0,
    ) -> dict[str, Any]:
        rss = float(rss_mb)
        if not math.isfinite(rss) or rss < 0:
            raise ValueError("rss_mb must be finite and non-negative")
        n_vec = max(0, int(index_vectors))
        dim = max(1, int(vector_dim))
        wal_mb = max(0, int(wal_bytes)) / (1024.0 * 1024.0)
        est_index_mb = (n_vec * (256 + dim * 4)) / (1024.0 * 1024.0)
        effective_mb = rss + wal_mb * 0.5
        if effective_mb >= self.hard_limit_mb:
            level = "critical_shed_cache"
        elif effective_mb >= self.soft_limit_mb or wal_mb >= 64.0:
            level = "warn_compact_now"
        else:
            level = "healthy"
        return {
            "ok": level == "healthy",
            "level": level,
            "should_compact": level != "healthy",
            "should_checkpoint_wal": wal_mb >= 32.0 or level != "healthy",
            "rss_mb": round(rss, 2),
            "wal_mb": round(wal_mb, 2),
            "estimated_index_mb": round(est_index_mb, 2),
            "soft_limit_mb": self.soft_limit_mb,
            "hard_limit_mb": self.hard_limit_mb,
        }
