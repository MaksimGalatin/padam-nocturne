# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Служебный модуль расширенных операций «Сна» (NREM + REM, карта мыслей, утренний консилиум, откат).

Вынесен в отдельный модуль, чтобы не перегружать `nocturne.py`, `rem_sleep.py` и `api.py`:
- таблица `dream_journal` для полной истории и безопасного отката ночных циклов;
- таблица `rem_state` для умного окна REM-сна (без потери новых записей);
- `rank_conflicts`: утренний консилиум для споров с прозрачным ранжированием победителя;
- `build_last_dream_digest`: компактный дайджест последнего сна (<= 800 симв.) для `wake_up_briefing`;
- `get_sleep_galaxy`: узлы и рёбра карты мыслей Семьи для интерактивного экрана Студии;
- `rollback_dream_run` / `resolve_conflict_one_click` / `sleep_insight_action`;
- `system_cpu_load_pct`: бережный измеритель загрузки ЦП для циркадного авто-сна.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import integrity, roles, safety
from .store import new_id, now_iso
from .i18n import t as _msg


def ensure_sleep_tables(conn) -> None:
    """Гарантирует наличие таблиц `dream_journal`, `rem_state`, `dream_epoch_cache` и PQ-колонки в БД."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS dream_journal (
            id                    TEXT PRIMARY KEY,
            user_id               TEXT NOT NULL,
            cycle_type            TEXT NOT NULL,
            nocturne_run_id       TEXT,
            scope                 TEXT,
            created_at            TEXT NOT NULL,
            episodes_sampled      INTEGER NOT NULL DEFAULT 0,
            archived_count        INTEGER NOT NULL DEFAULT 0,
            duplicates_compressed INTEGER NOT NULL DEFAULT 0,
            links_discovered      INTEGER NOT NULL DEFAULT 0,
            family_bridges        INTEGER NOT NULL DEFAULT 0,
            insights_created      INTEGER NOT NULL DEFAULT 0,
            conflicts_count       INTEGER NOT NULL DEFAULT 0,
            summary_json          TEXT,
            rolled_back           INTEGER NOT NULL DEFAULT 0,
            pq_sig_json           TEXT
        )"""
    )
    cols = {r[1] for r in conn.execute("PRAGMA table_info(dream_journal)").fetchall()}
    if "pq_sig_json" not in cols:
        conn.execute("ALTER TABLE dream_journal ADD COLUMN pq_sig_json TEXT")
    conn.execute(
        """CREATE INDEX IF NOT EXISTS dream_journal_user_dt
           ON dream_journal (user_id, created_at DESC)"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS rem_state (
            memory_id   TEXT PRIMARY KEY,
            user_id     TEXT NOT NULL,
            last_rem_at TEXT NOT NULL,
            rem_count   INTEGER NOT NULL DEFAULT 1
        )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS rem_state_user_at
           ON rem_state (user_id, last_rem_at ASC)"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS dream_epoch_cache (
            user_id          TEXT NOT NULL,
            scope            TEXT NOT NULL,
            epoch_hash       TEXT NOT NULL,
            last_dream_at    TEXT NOT NULL,
            PRIMARY KEY (user_id, scope)
        )"""
    )


def user_idle_seconds() -> float | None:
    """Возвращает время простоя клавиатуры/мыши пользователя в секундах (Windows GetLastInputInfo)."""
    if sys.platform != "win32":
        return None
    try:
        class _LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint32), ("dwTime", ctypes.c_uint32)]

        lii = _LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(_LASTINPUTINFO)
        if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            return None
        tick = int(ctypes.windll.kernel32.GetTickCount64() & 0xFFFFFFFF)
        delta_ms = (tick - int(lii.dwTime)) & 0xFFFFFFFF
        return round(delta_ms / 1000.0, 2)
    except Exception:
        return None


def wal_size_bytes(store) -> int:
    """Возвращает размер *-wal файла SQLite в байтах (0 для :memory: или отсутствующего файла)."""
    try:
        p = Path(str(store.path) + "-wal")
        return int(p.stat().st_size) if p.is_file() else 0
    except Exception:
        return 0


def system_cpu_load_pct(sample_s: float = 0.05) -> float:
    """Возвращает текущую загрузку ЦП (0..100%) без внешних зависимостей ($0)."""
    if sys.platform == "win32":
        try:
            class _FILETIME(ctypes.Structure):
                _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]

            def _ft_int(ft: _FILETIME) -> int:
                return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)

            k32 = ctypes.windll.kernel32
            idle1, kern1, user1 = _FILETIME(), _FILETIME(), _FILETIME()
            idle2, kern2, user2 = _FILETIME(), _FILETIME(), _FILETIME()
            if not k32.GetSystemTimes(ctypes.byref(idle1), ctypes.byref(kern1), ctypes.byref(user1)):
                return 0.0
            time.sleep(max(0.02, min(0.25, float(sample_s))))
            if not k32.GetSystemTimes(ctypes.byref(idle2), ctypes.byref(kern2), ctypes.byref(user2)):
                return 0.0
            d_idle = _ft_int(idle2) - _ft_int(idle1)
            d_kern = _ft_int(kern2) - _ft_int(kern1)
            d_user = _ft_int(user2) - _ft_int(user1)
            total = d_kern + d_user
            if total <= 0:
                return 0.0
            busy = max(0, total - d_idle)
            return round(min(100.0, max(0.0, (busy / total) * 100.0)), 1)
        except Exception:
            return 0.0
    try:
        load1 = os.getloadavg()[0]
        cpus = os.cpu_count() or 1
        return round(min(100.0, max(0.0, (load1 / cpus) * 100.0)), 1)
    except Exception:
        return 0.0


def _score_conflict_record(rec: dict[str, Any]) -> tuple[float, list[str]]:
    """Вычисляет прозрачный вес доверия к записи-кандидату внутри спора."""
    score = 0.0
    reasons: list[str] = []
    origin = str(rec.get("origin") or "").strip().lower()
    if origin == "user":
        score += 40.0
        reasons.append(_msg("слово владельца (user)", "the owner's word (user)"))
    elif origin in ("tool", "external"):
        score += 12.0
    else:
        score += 8.0
    if rec.get("anchor_tx"):
        score += 25.0
        reasons.append(_msg("крипто-якорь L3", "L3 cryptographic anchor"))
    conf = float(rec.get("confidence") or 0.5)
    score += conf * 15.0
    acc = int(rec.get("access_count") or 0)
    if acc > 0:
        score += min(10.0, acc * 0.8)
        reasons.append(f"обращений={acc}")
    imp = float(rec.get("importance") or 0.5)
    score += imp * 5.0
    refuted = int(rec.get("refuted_count") or 0)
    if refuted > 0:
        score -= min(30.0, refuted * 10.0)
        reasons.append(_msg(f"опровержений={refuted}", f"refutations={refuted}"))
    ts = str(rec.get("last_confirmed_at") or rec.get("created_at") or "")
    # Небольшой бонус за свежесть, чтобы при равенстве прочего побеждала более свежая запись
    if ts:
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            age_days = max(0.0, (datetime.now(timezone.utc) - dt).total_seconds() / 86400.0)
            score += max(0.0, 5.0 - min(5.0, age_days * 0.05))
        except Exception:
            pass
    if not reasons:
        reasons.append(f"confidence={conf:.2f}")
    return round(score, 2), reasons


def rank_conflicts(mem, raw_conflicts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Ранжирует споры для Утреннего консилиума, сохраняя обратную совместимость ключей."""
    if not raw_conflicts:
        return []
    all_ids = list({str(r["id"]) for c in raw_conflicts for r in (c.get("records") or []) if r.get("id")})
    meta_by_id: dict[str, dict[str, Any]] = {}
    if all_ids:
        placeholders = ",".join("?" * len(all_ids))
        rows = mem.store.query(
            f"""SELECT id, scope, kind, content, origin, confidence, importance,
                       access_count, refuted_count, anchor_tx, created_at, last_confirmed_at
                FROM memory WHERE +user_id = ? AND id IN ({placeholders})""",
            (mem.user_id, *all_ids),
        )
        for row in rows:
            meta_by_id[str(row["id"])] = dict(row)

    ranked: list[dict[str, Any]] = []
    for c in raw_conflicts:
        recs = list(c.get("records") or [])
        enriched: list[dict[str, Any]] = []
        for r in recs:
            rid = str(r.get("id") or "")
            full = dict(meta_by_id.get(rid) or r)
            sc, reasons = _score_conflict_record(full)
            clean_txt, _ = safety.redact(str(full.get("content") or ""))
            enriched.append({
                "id": rid,
                "content": safety.clean(clean_txt[:240]),
                "origin": str(full.get("origin") or ""),
                "confidence": round(float(full.get("confidence") or 0.5), 2),
                "created_at": str(full.get("created_at") or ""),
                "anchor_tx": full.get("anchor_tx"),
                "score": sc,
                "reasons": reasons,
            })
        enriched.sort(key=lambda x: (-x["score"], x["created_at"]))
        winner = enriched[0] if enriched else None
        ids = [x["id"] for x in enriched]
        ranked.append({
            "key": c.get("key") or "",
            "scope": c.get("scope") or "global",
            "detected": c.get("detected"),
            "ids": ids,
            "recommended_id": winner["id"] if winner else None,
            "recommendation_reason": ", ".join(winner["reasons"]) if winner else "",
            "records": enriched,
        })
    return ranked


def _sign_dream_payload(mem, did: str, created_at: str, cycle_type: str, summary_json_str: str) -> str:
    """Подписывает запись журнала снов гибридной постквантовой подписью Ed25519 + ML-DSA-65."""
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except Exception:
        mldsa = None  # type: ignore[assignment]

    key, _ = integrity.owner_key(mem.store)
    sum_hash = hashlib.sha3_256(summary_json_str.encode("utf-8")).hexdigest()
    msg = f"padam-dream-v2|{mem.user_id}|{did}|{created_at}|{cycle_type}|{sum_hash}".encode("utf-8")

    seed32 = hashlib.sha3_256(b"padam-dream-ed25519|" + key + b"|" + str(mem.user_id).encode("utf-8")).digest()
    ed_sk = ed25519.Ed25519PrivateKey.from_private_bytes(seed32)
    ed_pub = ed_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ed_sig = ed_sk.sign(msg)

    dsa_pub = b""
    dsa_sig = b""
    dsa_alg = "none"
    if mldsa is not None and hasattr(mldsa, "MLDSA65PrivateKey"):
        dsa_seed = hashlib.sha3_256(b"padam-dream-mldsa65|" + seed32).digest()
        dsa_sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(dsa_seed)
        dsa_pub = dsa_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        dsa_sig = dsa_sk.sign(msg)
        dsa_alg = "ML-DSA-65"

    return json.dumps(
        {
            "scheme": f"ed25519+{dsa_alg}" if dsa_sig else "ed25519",
            "sum_sha3": sum_hash,
            "ed25519_pub_b64": base64.b64encode(ed_pub).decode("ascii"),
            "ed25519_sig_b64": base64.b64encode(ed_sig).decode("ascii"),
            "mldsa_alg": dsa_alg,
            "mldsa_pub_b64": base64.b64encode(dsa_pub).decode("ascii") if dsa_pub else "",
            "mldsa_sig_b64": base64.b64encode(dsa_sig).decode("ascii") if dsa_sig else "",
        },
        ensure_ascii=False,
    )


def verify_dream_journal_signatures(mem, *, limit: int = 30) -> dict[str, Any]:
    """Проверяет постквантовые подписи последних записей `dream_journal`."""
    from cryptography.hazmat.primitives.asymmetric import ed25519
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except Exception:
        mldsa = None  # type: ignore[assignment]

    with mem.store._lock:
        ensure_sleep_tables(mem.store.conn)
        rows = mem.store.conn.execute(
            """SELECT id, cycle_type, created_at, summary_json, pq_sig_json
               FROM dream_journal WHERE user_id = ? ORDER BY created_at DESC LIMIT ?""",
            (mem.user_id, max(1, min(100, int(limit)))),
        ).fetchall()

    checked = 0
    pq_signed = 0
    invalid: list[str] = []
    for r in rows:
        checked += 1
        pq_raw = r["pq_sig_json"]
        if not pq_raw:
            continue
        pq_signed += 1
        try:
            sig_obj = json.loads(pq_raw)
            sum_hash = hashlib.sha3_256(str(r["summary_json"] or "{}").encode("utf-8")).hexdigest()
            if sum_hash != sig_obj.get("sum_sha3"):
                invalid.append(str(r["id"]))
                continue
            msg = f"padam-dream-v2|{mem.user_id}|{r['id']}|{r['created_at']}|{r['cycle_type']}|{sum_hash}".encode("utf-8")
            ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(sig_obj["ed25519_pub_b64"])).verify(
                base64.b64decode(sig_obj["ed25519_sig_b64"]), msg
            )
            if sig_obj.get("mldsa_alg") == "ML-DSA-65" and mldsa is not None and sig_obj.get("mldsa_sig_b64"):
                mldsa.MLDSA65PublicKey.from_public_bytes(base64.b64decode(sig_obj["mldsa_pub_b64"])).verify(
                    base64.b64decode(sig_obj["mldsa_sig_b64"]), msg
                )
        except Exception:
            invalid.append(str(r["id"]))

    return {"ok": len(invalid) == 0, "checked": checked, "pq_signed": pq_signed, "invalid_ids": invalid}


def prune_sleep_graph(mem) -> list[dict[str, str]]:
    """Чистит граф `memory_link` от самопетель и слабых дублей `related_to` там, где уже есть `cause` или `family_bridge`."""
    pruned: list[dict[str, str]] = []
    with mem.store._lock:
        rows = mem.store.conn.execute(
            """SELECT l.src, l.dst, l.relation, l.created_at
               FROM memory_link l
               JOIN memory m1 ON m1.id = l.src AND m1.user_id = ?
               JOIN memory m2 ON m2.id = l.dst AND m2.user_id = ?""",
            (mem.user_id, mem.user_id),
        ).fetchall()
        strong_pairs: set[tuple[str, str]] = set()
        for r in rows:
            rel = str(r["relation"] or "")
            if rel in ("cause", "family_bridge"):
                strong_pairs.add((str(r["src"]), str(r["dst"])))
                strong_pairs.add((str(r["dst"]), str(r["src"])))
        for r in rows:
            src, dst, rel = str(r["src"]), str(r["dst"]), str(r["relation"] or "")
            if src == dst or (rel == "related_to" and (src, dst) in strong_pairs):
                mem.store.conn.execute(
                    "DELETE FROM memory_link WHERE src = ? AND dst = ? AND relation = ?",
                    (src, dst, rel),
                )
                pruned.append({"source": src, "target": dst, "relation": rel, "created_at": str(r["created_at"] or now_iso())})
        if pruned:
            mem.store.conn.commit()
    return pruned


def compute_sleep_epoch_hash(mem, scope: str | None) -> str:
    """Быстрый отпечаток активной памяти и связей для кэша эпох сна."""
    sc_sql = " AND scope = ?" if scope else ""
    sc_args = (scope,) if scope else ()
    r = mem.store.one(
        f"""SELECT COUNT(*) AS cnt, MAX(created_at) AS max_dt, COALESCE(SUM(importance), 0) AS sum_imp
            FROM memory WHERE user_id = ? AND status = 'active' {sc_sql}""",
        (mem.user_id, *sc_args),
    )
    lk = mem.store.one("SELECT COUNT(*) AS lcnt FROM memory_link")
    raw = f"{mem.user_id}|{scope or '__all__'}|{r['cnt'] if r else 0}|{r['max_dt'] if r else ''}|{round(float(r['sum_imp'] or 0), 4) if r else 0}|{lk['lcnt'] if lk else 0}"
    return hashlib.sha3_256(raw.encode("utf-8")).hexdigest()[:24]


def record_dream_journal(
    mem,
    *,
    cycle_type: str,
    nocturne_run_id: str | None = None,
    scope: str | None = None,
    episodes_sampled: int = 0,
    archived_count: int = 0,
    duplicates_compressed: int = 0,
    links_discovered: int = 0,
    family_bridges: int = 0,
    insights_created: int = 0,
    conflicts_count: int = 0,
    summary_payload: dict[str, Any] | None = None,
) -> str:
    """Сохраняет запись о завершённом цикле сна с гибридной PQ-подписью и возвращает её ID."""
    did = new_id()
    created_ts = now_iso()
    sum_str = json.dumps(summary_payload or {}, ensure_ascii=False)
    try:
        pq_sig_str = _sign_dream_payload(mem, did, created_ts, str(cycle_type), sum_str)
    except Exception:
        pq_sig_str = None
    with mem.store._lock:
        ensure_sleep_tables(mem.store.conn)
        mem.store.conn.execute(
            """INSERT INTO dream_journal (
                   id, user_id, cycle_type, nocturne_run_id, scope, created_at,
                   episodes_sampled, archived_count, duplicates_compressed,
                   links_discovered, family_bridges, insights_created,
                   conflicts_count, summary_json, rolled_back, pq_sig_json
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)""",
            (
                did,
                mem.user_id,
                str(cycle_type),
                nocturne_run_id,
                scope or "all",
                created_ts,
                int(episodes_sampled or 0),
                int(archived_count or 0),
                int(duplicates_compressed or 0),
                int(links_discovered or 0),
                int(family_bridges or 0),
                int(insights_created or 0),
                int(conflicts_count or 0),
                sum_str,
                pq_sig_str,
            ),
        )
        mem.store.conn.commit()
    return did


def list_dream_journal(mem, *, limit: int = 20) -> list[dict[str, Any]]:
    """Возвращает последние записи журнала снов (NREM + REM) в обратном хронологическом порядке."""
    with mem.store._lock:
        ensure_sleep_tables(mem.store.conn)
        rows = mem.store.conn.execute(
            """SELECT id, cycle_type, nocturne_run_id, scope, created_at,
                      episodes_sampled, archived_count, duplicates_compressed,
                      links_discovered, family_bridges, insights_created,
                      conflicts_count, summary_json, rolled_back, pq_sig_json
               FROM dream_journal
               WHERE user_id = ?
               ORDER BY created_at DESC LIMIT ?""",
            (mem.user_id, max(1, min(100, int(limit)))),
        ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        try:
            payload = json.loads(r["summary_json"] or "{}")
        except Exception:
            payload = {}
        pq_scheme = ""
        if r["pq_sig_json"]:
            try:
                pq_scheme = str(json.loads(r["pq_sig_json"]).get("scheme") or "")
            except Exception:
                pq_scheme = ""
        out.append({
            "id": str(r["id"]),
            "cycle_type": str(r["cycle_type"]),
            "nocturne_run_id": r["nocturne_run_id"],
            "scope": str(r["scope"] or "all"),
            "created_at": str(r["created_at"]),
            "episodes_sampled": int(r["episodes_sampled"] or 0),
            "archived_count": int(r["archived_count"] or 0),
            "duplicates_compressed": int(r["duplicates_compressed"] or 0),
            "links_discovered": int(r["links_discovered"] or 0),
            "family_bridges": int(r["family_bridges"] or 0),
            "insights_created": int(r["insights_created"] or 0),
            "conflicts_count": int(r["conflicts_count"] or 0),
            "rolled_back": bool(r["rolled_back"]),
            "pq_scheme": pq_scheme,
            "summary": payload,
        })
    return out


def rollback_dream_run(mem, dream_id: str | None = None) -> dict[str, Any]:
    """Откатывает указанный (или последний неоткаченный) цикл сна без потери исходных записей."""
    with mem.store._lock:
        ensure_sleep_tables(mem.store.conn)
        if dream_id:
            row = mem.store.conn.execute(
                "SELECT * FROM dream_journal WHERE id = ? AND user_id = ?",
                (dream_id, mem.user_id),
            ).fetchone()
        else:
            row = mem.store.conn.execute(
                "SELECT * FROM dream_journal WHERE user_id = ? AND rolled_back = 0 ORDER BY created_at DESC LIMIT 1",
                (mem.user_id,),
            ).fetchone()
        if not row:
            return {"ok": False, "error": "dream_run_not_found"}
        if int(row["rolled_back"] or 0) == 1:
            return {"ok": False, "error": "already_rolled_back", "dream_id": str(row["id"])}

        try:
            payload = json.loads(row["summary_json"] or "{}")
        except Exception:
            payload = {}

        restored_dups = 0
        restored_archived = 0
        removed_insights = 0
        removed_links = 0
        restored_episodes = 0

        # 1. Восстановление сжатых REM-дубликатов
        for comp in (payload.get("compressed") or []):
            drop_id = comp.get("dropped_id")
            if drop_id:
                cur = mem.store.conn.execute(
                    "UPDATE memory SET status = 'active', superseded_by = NULL WHERE id = ? AND user_id = ? AND status = 'superseded'",
                    (drop_id, mem.user_id),
                )
                restored_dups += max(0, cur.rowcount or 0)

        # 2. Восстановление заархивированных гигиеной NREM записей
        for aid in (payload.get("archived_ids") or []):
            cur = mem.store.conn.execute(
                "UPDATE memory SET status = 'active' WHERE id = ? AND user_id = ? AND status = 'archived'",
                (aid, mem.user_id),
            )
            restored_archived += max(0, cur.rowcount or 0)

        # 3. Удаление / отмена созданных за цикл инсайтов и записей NREM
        created_ids = list(payload.get("created_ids") or [])
        for ins in (payload.get("insights") or []):
            if isinstance(ins, dict) and ins.get("id"):
                created_ids.append(ins["id"])
        for cid in dict.fromkeys(str(x) for x in created_ids if x):
            mem.store.conn.execute(
                "UPDATE memory SET status = 'active', superseded_by = NULL WHERE superseded_by = ? AND user_id = ?",
                (cid, mem.user_id),
            )
            mem.store.conn.execute("DELETE FROM anchor_key WHERE memory_id = ?", (cid,))
            mem.store.conn.execute("DELETE FROM memory_link WHERE src = ? OR dst = ?", (cid, cid))
            cur = mem.store.conn.execute("DELETE FROM memory WHERE id = ? AND user_id = ?", (cid, mem.user_id))
            removed_insights += max(0, cur.rowcount or 0)

        # 4. Снятие открытых во сне рёбер (links + family_bridges)
        for lk in list(payload.get("links") or []) + list(payload.get("bridges") or []):
            if isinstance(lk, dict) and lk.get("source") and lk.get("target"):
                rel = lk.get("relation")
                if rel:
                    cur = mem.store.conn.execute(
                        "DELETE FROM memory_link WHERE src = ? AND dst = ? AND relation = ?",
                        (lk["source"], lk["target"], rel),
                    )
                else:
                    cur = mem.store.conn.execute(
                        "DELETE FROM memory_link WHERE src = ? AND dst = ?",
                        (lk["source"], lk["target"]),
                    )
                removed_links += max(0, cur.rowcount or 0)

        # 5. Возврат эпизодов в буфер (processed = 0), если в summary записаны episode_ids
        for eid in (payload.get("episode_ids") or []):
            cur = mem.store.conn.execute(
                "UPDATE episode SET processed = 0 WHERE id = ? AND user_id = ? AND processed = 1",
                (eid, mem.user_id),
            )
            restored_episodes += max(0, cur.rowcount or 0)

        # 6. Откат дельт importance от SHY-гомеостаза и восстановление очищенных рёбер
        restored_imp = 0
        for d in (payload.get("importance_deltas") or []):
            if isinstance(d, dict) and d.get("id") and d.get("old") is not None:
                cur = mem.store.conn.execute(
                    "UPDATE memory SET importance = ? WHERE id = ? AND user_id = ?",
                    (float(d["old"]), str(d["id"]), mem.user_id),
                )
                restored_imp += max(0, cur.rowcount or 0)

        restored_pruned = 0
        for plk in (payload.get("pruned_links") or []):
            if isinstance(plk, dict) and plk.get("source") and plk.get("target"):
                mem.store.conn.execute(
                    "INSERT OR IGNORE INTO memory_link (src, dst, relation, created_at) VALUES (?, ?, ?, ?)",
                    (plk["source"], plk["target"], str(plk.get("relation") or "related_to"), str(plk.get("created_at") or now_iso())),
                )
                restored_pruned += 1

        mem.store.conn.execute(
            "UPDATE dream_journal SET rolled_back = 1 WHERE id = ? AND user_id = ?",
            (row["id"], mem.user_id),
        )
        mem.store.conn.commit()
        mem.__dict__.pop("_ккэш", None)

    mem._log_audit(
        "dream_rollback",
        str(row["id"]),
        actor="owner",
        outcome="ok",
        detail=f"dups={restored_dups} arch={restored_archived} insights={removed_insights} links={removed_links} imp={restored_imp}",
    )
    return {
        "ok": True,
        "dream_id": str(row["id"]),
        "restored_duplicates": restored_dups,
        "restored_archived": restored_archived,
        "removed_insights": removed_insights,
        "removed_links": removed_links,
        "restored_episodes": restored_episodes,
        "restored_importance": restored_imp,
        "restored_pruned_links": restored_pruned,
    }


def resolve_conflict_one_click(
    mem,
    *,
    keep_id: str,
    drop_ids: list[str],
    actor: roles.ActorContext | None = None,
) -> dict[str, Any]:
    """Разрешает спор в 1 клик: оставляет `keep_id` активной, остальные переводит в `superseded`."""
    roles.require_owner(actor, "resolve_conflict")
    keep_id = str(keep_id or "").strip()
    drops = [str(d).strip() for d in (drop_ids or []) if str(d).strip() and str(d).strip() != keep_id]
    if not keep_id or not drops:
        raise ValueError("keep_id and at least one drop_id are required")
    row_keep = mem.store.one(
        "SELECT id, status FROM memory WHERE id = ? AND user_id = ? AND status = 'active'",
        (keep_id, mem.user_id),
    )
    if not row_keep:
        raise ValueError("keep_id not found or inactive")
    updated = 0
    with mem.store._lock:
        for did in drops:
            cur = mem.store.conn.execute(
                "UPDATE memory SET status = 'superseded', superseded_by = ?, valid_to = COALESCE(valid_to, ?) "
                "WHERE id = ? AND user_id = ? AND status = 'active'",
                (keep_id, now_iso(), did, mem.user_id),
            )
            if cur.rowcount:
                updated += int(cur.rowcount)
                mem.store.conn.execute(
                    "INSERT OR IGNORE INTO memory_link (src, dst, relation, created_at) VALUES (?, ?, 'correction', ?)",
                    (did, keep_id, now_iso()),
                )
        mem.store.conn.commit()
    mem.__dict__.pop("_ккэш", None)
    mem.__dict__.pop("_conflicts_cache", None)
    try:
        mem.confirm(keep_id, actor=actor)
    except Exception:
        pass
    mem._log_audit("conflict_resolve", keep_id, actor=actor.role if actor else "owner", outcome="ok", detail=f"dropped={','.join(drops)}")
    return {"ok": True, "kept_id": keep_id, "superseded_count": updated, "dropped_ids": drops}


def sleep_insight_action(mem, *, memory_id: str, action: str, actor: roles.ActorContext | None = None) -> dict[str, Any]:
    """Действие с инсайтом REM в Студии: 'confirm' (подтвердить) или 'archive' (в архив)."""
    roles.require_owner(actor, "sleep_insight_action")
    mid = str(memory_id or "").strip()
    act = str(action or "").strip().lower()
    if not mid or act not in ("confirm", "archive"):
        raise ValueError("memory_id and action ('confirm'|'archive') are required")
    row = mem.store.one(
        "SELECT id, kind, status FROM memory WHERE id = ? AND user_id = ?",
        (mid, mem.user_id),
    )
    if not row:
        raise ValueError("memory record not found")
    if act == "confirm":
        ok = mem.confirm(mid, actor=actor)
        return {"ok": bool(ok), "id": mid, "action": "confirmed"}
    if row["kind"] in ("identity", "preference"):
        raise PermissionError("protected kinds cannot be archived")
    with mem.store._lock:
        mem.store.conn.execute(
            "UPDATE memory SET status = 'archived' WHERE id = ? AND user_id = ?",
            (mid, mem.user_id),
        )
        mem.store.conn.commit()
    mem.__dict__.pop("_ккэш", None)
    mem._log_audit("sleep_insight_archive", mid, actor=actor.role if actor else "owner", outcome="ok")
    return {"ok": True, "id": mid, "action": "archived"}


def build_last_dream_digest(mem, *, workspace_path: str | None = None, max_chars: int = 800) -> dict[str, Any]:
    """Собирает живой компактный утренний журнал сна (до ~200 токенов) для wake_up_briefing."""
    journal = list_dream_journal(mem, limit=4)
    latest = next((j for j in journal if not j["rolled_back"]), None)

    recent_insights = mem.store.query(
        """SELECT id, scope, content, created_at FROM memory
           WHERE user_id = ? AND status = 'active' AND agent_id = 'padam-rem-sleep'
           ORDER BY created_at DESC LIMIT 3""",
        (mem.user_id,),
    )
    ins_list = []
    for r in recent_insights:
        clean_t, _ = safety.redact(str(r["content"] or ""))
        ins_list.append({"id": str(r["id"]), "scope": str(r["scope"]), "text": safety.clean(clean_t[:140])})

    raw_conflicts = mem.conflicts()
    ranked_conflicts = rank_conflicts(mem, raw_conflicts[:3])

    stale_pins: list[dict[str, Any]] = []
    try:
        from . import code_anchor as _ca
        recent_ids = [str(r["id"]) for r in mem.store.query(
            "SELECT id FROM memory WHERE user_id = ? AND status = 'active' ORDER BY created_at DESC LIMIT 30",
            (mem.user_id,),
        )]
        if recent_ids:
            pmap = _ca.get_pins_for_memory_ids(mem, recent_ids, repo_root=workspace_path or ".")
            for mid, pins in pmap.items():
                for p in pins:
                    if p.get("status") == "stale":
                        stale_pins.append({"memory_id": mid, "file_path": p.get("file_path")})
    except Exception:
        stale_pins = []

    if latest:
        parts = [
            f"last_sleep={latest['created_at'][:16]} ({latest['cycle_type']})",
            f"sampled={latest['episodes_sampled']} compressed={latest['duplicates_compressed']} archived={latest['archived_count']}",
            f"links={latest['links_discovered']} bridges={latest['family_bridges']} insights={latest['insights_created']}",
            f"conflicts={len(raw_conflicts)} stale_pins={len(stale_pins)}",
        ]
    else:
        parts = [
            "last_sleep=none",
            f"active_insights={len(ins_list)} conflicts={len(raw_conflicts)} stale_pins={len(stale_pins)}",
        ]
    for it in ins_list[:2]:
        parts.append(f"insight[{it['scope']}]: {it['text'][:110]}")
    if ranked_conflicts:
        top_c = ranked_conflicts[0]
        parts.append(f"top_conflict[{top_c['scope']}]: {top_c['key']} rec={top_c['recommended_id']}")
    if stale_pins:
        files = ", ".join(str(x.get("file_path") or "") for x in stale_pins[:3])
        parts.append(f"STALE_CODE_PIN: {files}")

    digest_text = " | ".join(parts)
    if len(digest_text) > max_chars:
        digest_text = digest_text[: max(80, max_chars - 3)] + "..."

    return {
        "has_sleep": bool(latest),
        "latest_cycle": latest,
        "recent_insights": ins_list,
        "conflicts_count": len(raw_conflicts),
        "top_conflicts": ranked_conflicts[:3],
        "stale_code_pins": stale_pins[:5],
        "digest_text": digest_text,
        "estimated_tokens": max(1, (len(digest_text) + 3) // 4),
    }


def get_sleep_galaxy(mem, *, limit: int = 80, actor: roles.ActorContext | None = None) -> dict[str, Any]:
    """Возвращает граф кластеров мыслей, инсайтов REM и мостов Семьи (`family_bridge`) для Студии."""
    cap = max(12, min(150, int(limit)))
    vis_sql, vis_params, _ = roles.visibility_sql(actor)
    # Берём приоритетно: инсайты REM, записи с мостами Семьи, последние активные разных агентов
    rows = mem.store.query(
        f"""SELECT id, scope, kind, content, agent_id, origin, importance, created_at
           FROM memory
           WHERE user_id = ? AND status = 'active' AND (quarantine_reason IS NULL OR quarantine_reason = ''){vis_sql}
           ORDER BY (CASE WHEN agent_id = 'padam-rem-sleep' THEN 0 ELSE 1 END),
                    importance DESC, created_at DESC
           LIMIT ?""",
        (mem.user_id, *vis_params, cap),
    )
    node_ids = {str(r["id"]) for r in rows}
    nodes: list[dict[str, Any]] = []
    for r in rows:
        clean_t, _ = safety.redact(str(r["content"] or ""))
        ag = str(r["agent_id"] or "").strip() or ("owner" if r["origin"] == "user" else "agent")
        nodes.append({
            "id": str(r["id"]),
            "scope": str(r["scope"]),
            "kind": str(r["kind"]),
            "agent_id": ag,
            "is_insight": ag == "padam-rem-sleep",
            "importance": round(float(r["importance"] or 0.5), 2),
            "label": safety.clean(clean_t[:90]),
            "content": safety.clean(clean_t[:320]),
            "created_at": str(r["created_at"]),
        })

    edges: list[dict[str, Any]] = []
    deg: dict[str, int] = {nid: 0 for nid in node_ids}
    node_agent = {n["id"]: n["agent_id"] for n in nodes}
    family_bridge_matrix: dict[str, int] = {}
    contradiction_cnt = 0
    if node_ids:
        placeholders = ",".join("?" * len(node_ids))
        ids_tuple = tuple(node_ids)
        link_rows = mem.store.query(
            f"""SELECT src, dst, relation, created_at FROM memory_link
                WHERE src IN ({placeholders}) AND dst IN ({placeholders})""",
            ids_tuple + ids_tuple,
        )
        for lr in link_rows:
            s_id, t_id = str(lr["src"]), str(lr["dst"])
            rel = str(lr["relation"] or "derived")
            edges.append({
                "source": s_id,
                "target": t_id,
                "relation": rel,
                "created_at": str(lr["created_at"] or ""),
            })
            deg[s_id] = deg.get(s_id, 0) + 1
            deg[t_id] = deg.get(t_id, 0) + 1
            if rel == "contradiction":
                contradiction_cnt += 1
            elif rel == "family_bridge":
                pair = " ↔ ".join(sorted([node_agent.get(s_id, "?"), node_agent.get(t_id, "?")]))
                family_bridge_matrix[pair] = family_bridge_matrix.get(pair, 0) + 1

    connected = sum(1 for v in deg.values() if v > 0)
    coherence_index = round(
        max(0.0, min(100.0, (connected / max(1, len(nodes))) * 75.0 + min(25.0, len(edges) * 1.5) - contradiction_cnt * 4.0)),
        1,
    ) if nodes else 100.0
    for n in nodes:
        n["degree"] = deg.get(n["id"], 0)

    sig_check = verify_dream_journal_signatures(mem, limit=10)
    return {
        "nodes": nodes,
        "edges": edges,
        "coherence_index": coherence_index,
        "family_bridge_matrix": family_bridge_matrix,
        "dream_pq_verified": bool(sig_check.get("ok")),
        "dream_pq_signed_count": int(sig_check.get("pq_signed") or 0),
    }
