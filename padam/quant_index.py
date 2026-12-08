# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""Квантизованный векторный индекс (1-bit binary + int8 + точный float32 rerank).

Позволяет на больших базах (100k+ записей) отбирать кандидатов сначала по
бинарному Хэммингу (32x экономия памяти), затем по int8 (4x экономия),
и только для топ-финалистов считать точное скалярное произведение float32.

По умолчанию выключено (PADAM_QUANT_INDEX=0).
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Callable

import numpy as np

# Таблица popcount для каждого байта 0..255 (чистый NumPy, без C-расширений)
_POPCOUNT_LUT = np.array([bin(i).count("1") for i in range(256)], dtype=np.uint8)


def quantize_int8(M: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Симметричная построчная квантизация float32 -> (int8, float32_scales)."""
    arr = np.asarray(M, dtype=np.float32)
    max_abs = np.max(np.abs(arr), axis=1, keepdims=True)
    scales = np.where(max_abs > 1e-8, max_abs / 127.0, 1.0).astype(np.float32)
    q8 = np.clip(np.rint(arr / scales), -127, 127).astype(np.int8)
    return q8, scales.reshape(-1)


def binarize_matrix(M: np.ndarray) -> np.ndarray:
    """Упаковка знаковых битов float32 -> uint8 (в 32 раза меньше RAM)."""
    return np.packbits((np.asarray(M, dtype=np.float32) > 0).astype(np.uint8), axis=1)


class QuantizedIndex:
    """Трёхступенчатый индекс: 1-bit Hamming -> int8 dot -> точный float32 rerank.

    Поддерживает дисковый кэш (`.qidx.npz` с меткой `memory_stamp()`) и отложенную
    догрузку float32-векторов только для ~400 финалистов через `vector_loader(ids)`.
    """

    def __init__(
        self,
        M: np.ndarray | None,
        ids: list[str],
        *,
        bits: np.ndarray | None = None,
        q8: np.ndarray | None = None,
        scales: np.ndarray | None = None,
        dim: int = 0,
        vector_loader: Callable[[list[str]], dict[str, np.ndarray]] | None = None,
    ) -> None:
        self.ids = list(ids)
        self.count = len(self.ids)
        self.vector_loader = vector_loader
        if M is not None:
            self.M: np.ndarray | None = np.asarray(M, dtype=np.float32)
            self.dim = self.M.shape[1] if self.M.ndim == 2 else int(dim)
            self.bits = binarize_matrix(self.M) if self.count else np.empty((0, 0), dtype=np.uint8)
            self.q8, self.scales = (
                quantize_int8(self.M)
                if self.count
                else (np.empty((0, 0), dtype=np.int8), np.empty((0,), dtype=np.float32))
            )
        else:
            self.M = None
            self.dim = int(dim)
            self.bits = np.asarray(bits, dtype=np.uint8) if bits is not None else np.empty((0, 0), dtype=np.uint8)
            self.q8 = np.asarray(q8, dtype=np.int8) if q8 is not None else np.empty((0, 0), dtype=np.int8)
            self.scales = np.asarray(scales, dtype=np.float32) if scales is not None else np.empty((0,), dtype=np.float32)

    def save_cache(self, path: str | Path, stamp: str | int = "") -> Path:
        """Атомарно сохраняет квантизованный индекс на диск без pickle."""
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(p.suffix + f".tmp.{os.getpid()}")
        try:
            with open(tmp, "wb") as fh:
                np.savez(
                    fh,
                    bits=self.bits,
                    q8=self.q8,
                    scales=self.scales,
                    ids=np.array(self.ids, dtype=np.str_),
                    dim=np.array([self.dim], dtype=np.int32),
                    stamp=np.array([str(stamp)], dtype=np.str_),
                )
            os.replace(tmp, p)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except Exception:
                pass
            raise
        return p

    @classmethod
    def load_cache(
        cls,
        path: str | Path,
        expected_stamp: str | int | None = None,
        *,
        vector_loader: Callable[[list[str]], dict[str, np.ndarray]] | None = None,
    ) -> QuantizedIndex | None:
        """Загружает квантизованный индекс с диска при совпадении `stamp`."""
        p = Path(path)
        if not p.is_file():
            return None
        try:
            with np.load(p, allow_pickle=False) as zf:
                file_stamp = str(zf["stamp"][0]) if "stamp" in zf and zf["stamp"].size else ""
                if expected_stamp is not None and file_stamp != str(expected_stamp):
                    return None
                ids = [str(x) for x in zf["ids"].tolist()]
                dim = int(zf["dim"][0]) if "dim" in zf and zf["dim"].size else 0
                bits = np.array(zf["bits"], copy=True)
                q8 = np.array(zf["q8"], copy=True)
                scales = np.array(zf["scales"], copy=True)
        except Exception:
            return None
        if len(ids) != bits.shape[0] or len(ids) != q8.shape[0] or len(ids) != scales.shape[0]:
            return None
        return cls(None, ids, bits=bits, q8=q8, scales=scales, dim=dim, vector_loader=vector_loader)

    def _exact_scores_for_indices(self, indices: np.ndarray, q: np.ndarray, approx_scores: np.ndarray | None = None) -> np.ndarray:
        """Точное скалярное произведение float32 для выбранных индексов (из self.M или vector_loader)."""
        if self.M is not None:
            return np.clip(self.M[indices] @ q, -1.0, 1.0)
        if self.vector_loader is not None:
            target_ids = [self.ids[int(i)] for i in indices]
            loaded = self.vector_loader(target_ids) or {}
            vecs: list[np.ndarray] = []
            valid_pos: list[int] = []
            for pos, rid in enumerate(target_ids):
                v = loaded.get(rid)
                if v is not None and v.shape == (self.dim,):
                    vecs.append(np.asarray(v, dtype=np.float32))
                    valid_pos.append(pos)
            out = np.zeros(len(indices), dtype=np.float32)
            if vecs:
                sims = np.clip(np.stack(vecs) @ q, -1.0, 1.0)
                for p, s in zip(valid_pos, sims):
                    out[p] = float(s)
            return out
        if approx_scores is not None:
            return np.clip(approx_scores, -1.0, 1.0)
        q_max = float(np.max(np.abs(q)))
        q_scale = (q_max / 127.0) if q_max > 1e-8 else 1.0
        q_i8 = np.clip(np.rint(q / q_scale), -127, 127).astype(np.int32)
        return np.clip(
            (self.q8[indices].astype(np.int32) @ q_i8).astype(np.float32) * self.scales[indices] * q_scale,
            -1.0,
            1.0,
        )

    def search_with_scores(
        self,
        query_vec: np.ndarray,
        limit: int,
        *,
        prefilter_k: int = 400,
        min_sim: float = 0.0,
    ) -> list[tuple[str, float]]:
        """Возвращает пары (record_id, cosine_score) с батчевым расчётом Хэмминга для экономии RAM."""
        if limit <= 0 or self.count == 0 or query_vec is None or query_vec.size == 0:
            return []
        q = np.asarray(query_vec, dtype=np.float32)
        if q.shape[0] != self.dim or float(np.linalg.norm(q)) <= 1e-12:
            return []

        if self.count <= prefilter_k:
            idx_all = np.arange(self.count, dtype=np.int64)
            sims = self._exact_scores_for_indices(idx_all, q)
            pos = np.nonzero(sims > min_sim)[0]
            if not pos.size:
                return []
            order = pos[np.argsort(-sims[pos], kind="stable")][:limit]
            return [(self.ids[int(i)], float(sims[int(i)])) for i in order]

        # Ступень 1: 1-bit Hamming distance кусками (без пиковой аллокации 2D-буфера на больших базах)
        q_bits = np.packbits((q > 0).astype(np.uint8))
        hamming = np.empty(self.count, dtype=np.int32)
        chunk = 8192
        for start in range(0, self.count, chunk):
            end = min(self.count, start + chunk)
            hamming[start:end] = np.sum(_POPCOUNT_LUT[self.bits[start:end] ^ q_bits], axis=1, dtype=np.int32)
        k1 = min(self.count, max(prefilter_k * 2, limit * 16))
        cand1 = np.argpartition(hamming, k1 - 1)[:k1]

        # Ступень 2: int8 dot product на cand1
        q_max = float(np.max(np.abs(q)))
        q_scale = (q_max / 127.0) if q_max > 1e-8 else 1.0
        q_i8 = np.clip(np.rint(q / q_scale), -127, 127).astype(np.int32)
        approx = (self.q8[cand1].astype(np.int32) @ q_i8).astype(np.float32) * self.scales[cand1] * q_scale
        k2 = min(cand1.size, max(prefilter_k, limit * 8))
        if cand1.size > k2:
            sub = np.argpartition(-approx, k2 - 1)[:k2]
            cand2 = cand1[sub]
            cand2_approx = approx[sub]
        else:
            cand2 = cand1
            cand2_approx = approx

        # Ступень 3: точный float32 rerank на финалистах (M[cand2] или точечный vector_loader)
        sims = self._exact_scores_for_indices(cand2, q, approx_scores=cand2_approx)
        pos_mask = sims > min_sim
        if not np.any(pos_mask):
            return []
        pos_idx = cand2[pos_mask]
        pos_sims = sims[pos_mask]
        order = pos_idx[np.argsort(-pos_sims, kind="stable")][:limit]
        score_map = {int(idx): float(sc) for idx, sc in zip(pos_idx, pos_sims)}
        return [(self.ids[int(i)], score_map[int(i)]) for i in order]

    def search(self, query_vec: np.ndarray, limit: int, *, prefilter_k: int = 400, min_sim: float = 0.0) -> list[str]:
        return [rid for rid, _ in self.search_with_scores(query_vec, limit, prefilter_k=prefilter_k, min_sim=min_sim)]
