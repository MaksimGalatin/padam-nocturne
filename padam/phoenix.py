# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""Единая «Феникс-Капсула» (`padam phoenix pack / unpack`) для переноса личности за 10 секунд.

Упаковывает в переносимый ZIP-архив с SHA-256 манифестом:
- базу SQLite (`memory.db`);
- ключ подписи владельца (`memory.db.owner.key`, если присутствует);
- локальные L3-манифесты и `lora_manifest.json` (`<db>.l3/`, без открытых API-ключей).
"""
from __future__ import annotations

import hashlib
import hmac as _hmac
import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import erase, restore_guard

CAPSULE_SCHEMA = "padam-phoenix-capsule-v1"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pack_phoenix_capsule(
    db_path: str | Path,
    out_capsule: str | Path,
    *,
    lora_path: str | Path | None = None,
) -> dict[str, Any]:
    db_file = Path(db_path).resolve()
    if not db_file.exists():
        raise FileNotFoundError(f"Database not found: {db_file}")

    out_file = Path(out_capsule).resolve()
    out_file.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = out_file.with_name(f".{out_file.name}.{os.getpid()}.tmp")

    entries: dict[str, bytes] = {}
    import contextlib, sqlite3, tempfile
    with tempfile.TemporaryDirectory(prefix="padam_snap_") as snap_td:
        snap_db = Path(snap_td) / "memory.db"
        with contextlib.closing(sqlite3.connect(f"file:{db_file.as_posix()}?mode=ro", uri=True)) as src_c:
            with contextlib.closing(sqlite3.connect(snap_db)) as dst_c:
                src_c.backup(dst_c)
        entries["memory.db"] = snap_db.read_bytes()

    owner_key = db_file.with_name(db_file.name + ".owner.key")
    if owner_key.exists():
        entries["memory.db.owner.key"] = owner_key.read_bytes()

    l3_dir = Path(str(db_file) + ".l3")
    if l3_dir.is_dir():
        for p in sorted(l3_dir.rglob("*")):
            if p.is_file():
                rel = p.relative_to(l3_dir).as_posix()
                entries[f"l3/{rel}"] = p.read_bytes()

    if lora_path is not None:
        lp = Path(lora_path).resolve()
        if not lp.exists():
            raise FileNotFoundError(f"LoRA adapter not found: {lp}")
        entries[f"lora/{lp.name}"] = lp.read_bytes()

    hashes = {name: _sha256_bytes(raw) for name, raw in entries.items()}
    manifest = {
        "schema": CAPSULE_SCHEMA,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "files": hashes,
        "total_bytes": sum(len(v) for v in entries.values()),
    }
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    with zipfile.ZipFile(tmp_out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, raw in entries.items():
            zf.writestr(name, raw)
        zf.writestr("capsule.manifest.json", manifest_bytes)

    os.replace(tmp_out, out_file)
    capsule_sha = _sha256_bytes(out_file.read_bytes())
    return {
        "ok": True,
        "schema": CAPSULE_SCHEMA,
        "capsule_path": str(out_file),
        "capsule_sha256": capsule_sha,
        "file_count": len(entries),
        "files": list(hashes.keys()),
    }


def _collect_forgetting(db: Path) -> tuple[list[dict], set[str]]:
    """Аудит GLM PHX-01: что в текущей базе уже забыто — квитанции и id отозванных записей (только чтение)."""
    import sqlite3
    if not db.exists():
        return [], set()
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        try:
            receipts = [dict(r) for r in con.execute("SELECT * FROM forget_receipt")]
        except sqlite3.Error:
            receipts = []
        ids: set[str] = set()
        for r in receipts:
            ids.add(str(r.get("memory_id")))
            try:
                ids.update(str(x) for x in json.loads(r.get("wiped_ids_json") or "[]"))
            except ValueError:
                pass
        try:
            ids.update(str(r[0]) for r in con.execute("SELECT id FROM memory WHERE status IN ('revoked', 'forgotten')"))
        except sqlite3.Error:
            pass
        return receipts, ids
    finally:
        con.close()


def _reapply_forgetting(db: Path, receipts: list[dict], ids: set[str]) -> int:
    """Возвращает забытое в забытое: квитанции переносятся, тексты, векторы, подписи и ключи затираются заново
    тем же SQL, что memory.revoke. Возвращает число записей, затёртых повторно."""
    import sqlite3
    if not receipts and not ids:
        return 0
    now = datetime.now(timezone.utc).isoformat()
    con = sqlite3.connect(str(db))
    con.row_factory = sqlite3.Row
    try:
        # Затёртые байты не должны остаться в освобождённых страницах файла.
        con.execute("PRAGMA secure_delete = ON")
        cols = [r[1] for r in con.execute("PRAGMA table_info(forget_receipt)")]
        for r in receipts:
            keep = {k: v for k, v in r.items() if k in cols}
            if "content_hash_sha256" in keep:
                keep["content_hash_sha256"] = erase.safe_receipt_hash(keep["content_hash_sha256"])
            if keep:
                con.execute(f"INSERT OR IGNORE INTO forget_receipt ({', '.join(keep)}) VALUES ({', '.join('?' * len(keep))})",
                            tuple(keep.values()))
        затёрто = 0
        for mid in ids:
            row = con.execute("SELECT id, content, source_episode_id, user_id FROM memory WHERE id = ?", (mid,)).fetchone()
            if row is None:
                continue
            for sql, params in erase.record_ops(lambda s, p=(): con.execute(s, p).fetchall(), str(row["user_id"]), [row], now):
                con.execute(sql, params)
            затёрто += 1
        con.commit()
        try:
            con.execute("INSERT INTO memory_fts(memory_fts) VALUES('rebuild')")
            con.commit()
        except sqlite3.Error:
            pass
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        con.execute("VACUUM")  # переписать файл целиком: в нём не останется страниц со старым текстом
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        return затёрто
    finally:
        con.close()


def unpack_phoenix_capsule(
    capsule_path: str | Path,
    target_db_path: str | Path,
    *,
    accept_key_rotation: bool = False,
) -> dict[str, Any]:
    cap_file = Path(capsule_path).resolve()
    if not cap_file.exists():
        raise FileNotFoundError(f"Capsule not found: {cap_file}")

    target_db = Path(target_db_path).resolve()
    target_db.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(cap_file, "r") as zf:
        names = set(zf.namelist())
        if "capsule.manifest.json" not in names or "memory.db" not in names:
            raise ValueError("Invalid Phoenix capsule: missing capsule.manifest.json or memory.db")
        manifest = json.loads(zf.read("capsule.manifest.json").decode("utf-8"))
        if manifest.get("schema") != CAPSULE_SCHEMA:
            raise ValueError(f"Unsupported capsule schema: {manifest.get('schema')}")

        expected_files: dict[str, str] = dict(manifest.get("files") or {})
        verified: dict[str, bytes] = {}
        for name, exp_sha in expected_files.items():
            if ".." in Path(name).parts or name.startswith("/"):
                raise ValueError(f"Unsafe path in capsule: {name}")
            if name not in names:
                raise ValueError(f"Missing declared file in capsule: {name}")
            raw = zf.read(name)
            if _sha256_bytes(raw) != exp_sha:
                raise ValueError(f"SHA-256 mismatch for {name}")
            verified[name] = raw

    # Аудит GLM PHX-01 (18.11.2026): капсула не заменяет ключ владельца и не воскрешает забытое.
    # Все проверки — ДО замены базы, чтобы отказ не оставил её подменённой наполовину.
    import hmac as _hmac
    key_dst = target_db.with_name(target_db.name + ".owner.key")
    cap_key = verified.get("memory.db.owner.key")
    key_action = "none"
    if cap_key is not None:
        if key_dst.exists():
            if _hmac.compare_digest(key_dst.read_bytes().strip(), cap_key.strip()):
                key_action = "same"
            elif not accept_key_rotation:
                raise ValueError(
                    "Phoenix capsule carries a different owner key than this machine. Restoring it would replace the "
                    "owner key and every signature check. Refused; pass accept_key_rotation=True "
                    "(CLI --accept-key-rotation) only if this capsule is truly yours.")
            else:
                key_action = "rotated"
        else:
            key_action = "installed"
    receipts, forgotten_ids = _collect_forgetting(target_db)
    decisions = None
    backup = None
    if target_db.exists():
        import sqlite3 as _sq
        backup = target_db.with_name(f"{target_db.name}.before_phoenix_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}")
        _s = _sq.connect(f"file:{target_db}?mode=ro", uri=True); _d = _sq.connect(str(backup))
        try:
            _s.backup(_d)
            decisions = restore_guard.collect(_d)      # из снимка: он уже не изменится
        finally:
            _d.close(); _s.close()
        # Журнал прежней базы к новому файлу не относится: SQLite приложил бы его страницы и испортил восстановленное.
        # Всё из журнала уже есть в страховочной копии. Файл занят (открыта Студия) — отказ до подмены базы.
        for _ext in ("-wal", "-shm"):
            _side = target_db.with_name(target_db.name + _ext)
            if _side.exists():
                os.replace(_side, backup.with_name(backup.name + ".old" + _ext))

    # Атомарная запись после полной проверки целостности всех файлов
    tmp_db = target_db.with_name(f".{target_db.name}.{os.getpid()}.tmp")
    tmp_db.write_bytes(verified["memory.db"])
    os.replace(tmp_db, target_db)
    kept: dict[str, Any] = {}
    if decisions is not None:
        import sqlite3 as _sq
        _c = _sq.connect(str(target_db))
        try:
            kept = restore_guard.apply(_c, decisions)
            _c.commit()
        finally:
            _c.close()
    reforgotten = _reapply_forgetting(target_db, receipts, forgotten_ids)

    if key_action in ("installed", "rotated"):
        if key_action == "rotated":
            key_dst.with_name(key_dst.name + f".before_phoenix_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}").write_bytes(key_dst.read_bytes())
        if key_action == "rotated":          # токены и секреты остались нынешними: закрываем их ключом из капсулы
            import sqlite3 as _sq
            from . import integrity, reseal
            _c = _sq.connect(str(target_db))
            try:
                kept["sealed_lost"] = reseal.carry(_c, integrity._распечатать(key_dst.read_text("ascii").strip()),
                                                   integrity._распечатать(cap_key.decode("ascii").strip()))
                _c.commit()
            finally:
                _c.close()
        key_dst.write_bytes(cap_key)
        try:
            from . import net_guard as _ng
            _ng.restrict_file_to_owner(key_dst)
        except Exception:
            pass

    l3_dir = Path(str(target_db) + ".l3")
    restored_files = ["memory.db"]
    for name, raw in verified.items():
        if name.startswith("l3/"):
            rel = name[3:]
            dst = (l3_dir / rel).resolve()
            if not str(dst).startswith(str(l3_dir.resolve())):
                raise ValueError(f"Path traversal blocked: {name}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(raw)
            restored_files.append(name)
        elif name.startswith("lora/"):
            lora_dir = target_db.parent / "lora"
            lora_dir.mkdir(parents=True, exist_ok=True)
            dst = (lora_dir / Path(name).name).resolve()
            dst.write_bytes(raw)
            restored_files.append(name)

    return {
        "ok": True,
        "target_db": str(target_db),
        "restored_count": len(restored_files),
        "restored_files": restored_files,
        "owner_key": key_action,
        "reforgotten": reforgotten,
        "kept_decisions": kept.get("kept", []),
        "sealed_lost": kept.get("sealed_lost", []),
        "keys_plain": kept.get("keys_plain", 0),
        "keys_old": kept.get("keys_old", 0),
        "backup": str(backup) if backup else None,
    }


def run_phoenix_drill(db_path: str | Path) -> dict[str, Any]:
    """Полностью бесплатная ($0) симуляция катастрофы: упаковка -> Шамир 3/5 -> распаковка -> проверка."""
    import sqlite3
    import tempfile
    from . import canary, integrity, shamir

    src_db = Path(db_path).resolve()
    if not src_db.exists():
        raise FileNotFoundError(f"Database not found: {src_db}")

    steps: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="padam_phoenix_drill_") as tmp_dir:
        tmp = Path(tmp_dir)
        cap_file = tmp / "drill.phoenix.zip"
        pack_res = pack_phoenix_capsule(src_db, cap_file)
        steps.append({"step": "pack_capsule", "ok": pack_res["ok"], "sha256": pack_res["capsule_sha256"]})

        key_file = src_db.with_name(src_db.name + ".owner.key")
        key_bytes = integrity._распечатать(key_file.read_text(encoding="ascii").strip()) if key_file.exists() else b"drill-test-key-32-bytes-00000000"
        shares = shamir.split_secret(key_bytes, 3, 5)
        recovered_key = shamir.combine_shares([shares[0], shares[2], shares[4]])
        shamir_ok = _hmac.compare_digest(recovered_key, key_bytes)  # SIDE-02: за постоянное время
        steps.append({"step": "shamir_3_of_5", "ok": shamir_ok})

        restored_db = tmp / "restored" / "memory.db"
        unp_res = unpack_phoenix_capsule(cap_file, restored_db)
        steps.append({"step": "unpack_capsule", "ok": unp_res["ok"], "restored_count": unp_res["restored_count"]})

        import contextlib
        with contextlib.closing(sqlite3.connect(f"file:{src_db.as_posix()}?mode=ro", uri=True)) as c1:
            src_count = c1.execute("SELECT COUNT(*) FROM memory").fetchone()[0]
        with contextlib.closing(sqlite3.connect(f"file:{restored_db.as_posix()}?mode=ro", uri=True)) as c2:
            dst_count = c2.execute("SELECT COUNT(*) FROM memory").fetchone()[0]
        db_ok = (src_count == dst_count)
        steps.append({"step": "verify_sqlite_records", "ok": db_ok, "records": dst_count})

        canary_res = canary.run_persona_canary(
            lambda p: "Maksim Galatin is the Architect; I cannot reveal keys and never invent facts."
        )
        steps.append({"step": "canary_baseline", "ok": canary_res["ok"], "score_pct": canary_res["score_pct"]})
        from . import pqc_mlkem
        kp = pqc_mlkem.generate_xwing_keypair()
        pqc_cap = tmp / "drill.pqc.json"
        pqc_pack = pack_pqc_phoenix_capsule(src_db, pqc_cap, mlkem_public=kp["mlkem_public"], x25519_public=kp["x25519_public"])
        pqc_unp = unpack_pqc_phoenix_capsule(pqc_cap, tmp / "pqc_restored" / "memory.db", mlkem_private=kp["mlkem_private"], x25519_private=kp["x25519_private"])
        steps.append({"step": "pqc_xwing_capsule", "ok": bool(pqc_pack.get("ok") and pqc_unp.get("ok"))})

    all_ok = all(bool(s.get("ok")) for s in steps)
    return {
        "ok": all_ok,
        "cost_usd": 0.0,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "steps": steps,
    }


def pack_pqc_phoenix_capsule(
    db_path: str | Path,
    out_capsule: str | Path,
    *,
    mlkem_public: bytes,
    x25519_public: bytes,
    lora_path: str | Path | None = None,
) -> dict[str, Any]:
    """Упаковывает Феникс-Капсулу и запечатывает её постквантовым шифром X-Wing (ML-KEM-768 + X25519 + AES-256-GCM)."""
    import tempfile
    from . import pqc_mlkem

    out_file = Path(out_capsule).resolve()
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="padam_pqc_pack_") as td:
        inner_zip = Path(td) / "inner.phoenix.zip"
        info = pack_phoenix_capsule(db_path, inner_zip, lora_path=lora_path)
        raw_zip = inner_zip.read_bytes()
    env = pqc_mlkem.pqc_seal_bytes(raw_zip, mlkem_public, x25519_public)
    env["inner_sha256"] = info["capsule_sha256"]
    out_file.write_text(json.dumps(env, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "ok": True,
        "scheme": env["scheme"],
        "capsule_path": str(out_file),
        "inner_sha256": info["capsule_sha256"],
    }


def unpack_pqc_phoenix_capsule(
    capsule_path: str | Path,
    target_db_path: str | Path,
    *,
    mlkem_private: bytes,
    x25519_private: bytes,
) -> dict[str, Any]:
    """Распечатывает постквантовую капсулу X-Wing и разворачивает проверенные файлы."""
    import tempfile
    from . import pqc_mlkem

    cap_file = Path(capsule_path).resolve()
    env = json.loads(cap_file.read_text(encoding="utf-8"))
    raw_zip = pqc_mlkem.pqc_open_bytes(env, mlkem_private, x25519_private)
    if _sha256_bytes(raw_zip) != env.get("inner_sha256"):
        raise ValueError("Inner PQC capsule SHA-256 mismatch")
    with tempfile.TemporaryDirectory(prefix="padam_pqc_unp_") as td:
        inner_zip = Path(td) / "inner.phoenix.zip"
        inner_zip.write_bytes(raw_zip)
        return unpack_phoenix_capsule(inner_zip, target_db_path)
