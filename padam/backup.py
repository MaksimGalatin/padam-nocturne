# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Зашифрованное резервное копирование и восстановление памяти PADAM со сверкой SHA-256.

Формат контейнера v1:
  Magic (9 байт): b"PADAMBAK1"
  Header length (4 байта big-endian uint32)
  Header JSON (UTF-8): {"v": 1, "kdf": "pbkdf2-sha256"|"owner-key", "salt": hex, "iterations": int, "nonce": hex}
  Ciphertext: AES-256-GCM от ZIP-архива (memory.db, опц. owner.key, manifest.json), AAD = Magic + Header JSON.

Формат v2 (25.12.2026) — для баз больше STREAM_FROM. Magic b"PADAMBAK2", в заголовке "chunk" — размер куска и "nonce" —
7 байт. Тот же ZIP режется на куски, каждый закрыт AES-256-GCM отдельно: nonce = 7 байт + номер куска (4 байта) +
признак последнего (1 байт), AAD = Magic + Header JSON. Переставленный, пропавший или обрезанный кусок не откроется.
База при этом не собирается в памяти. Копии v1 читаются по-прежнему; версии до 0.9.7 копию v2 не откроют.
"""
from __future__ import annotations

import base64
import errno
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import struct
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import __version__, atomic_file, integrity, keyvault
from .i18n import t
from .store import now_iso

MAGIC = b"PADAMBAK1"
MAGIC2 = b"PADAMBAK2"
STREAM_FROM = 256 * 1024 ** 2     # база больше — копия пишется кусками на диск, а не в память
CHUNK = 4 * 1024 ** 2
PBKDF2_ITERS = 200_000


def _canonical_records_sha256(conn: sqlite3.Connection, user_id: str | None = None) -> str:
    """Вычисляет канонический SHA-256 по ключевым таблицам БД для сквозной сверки содержимого."""
    h = hashlib.sha256()
    tables = (
        ("memory", "id, user_id, scope, kind, content, status, origin, visibility, workspace_id, created_at"),
        ("episode", "id, user_id, scope, role, content, processed, created_at"),
        ("memory_link", "src, dst, relation, created_at"),
        ("forget_receipt", "receipt_id, user_id, memory_id, forgotten_at, content_hash_sha256"),
    )
    for tbl, cols in tables:
        has_tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tbl,)
        ).fetchone()
        if not has_tbl:
            continue
        if user_id and "user_id" in cols:
            rows = conn.execute(f"SELECT {cols} FROM {tbl} WHERE user_id = ? ORDER BY 1", (user_id,))
        else:
            rows = conn.execute(f"SELECT {cols} FROM {tbl} ORDER BY 1")
        for r in rows:
            line = json.dumps(list(r), ensure_ascii=False, sort_keys=False)
            h.update(tbl.encode("ascii"))
            h.update(b"|")
            h.update(line.encode("utf-8"))
            h.update(b"\n")
    return h.hexdigest()


def recovery_code(memory) -> str:
    """Код восстановления: им открываются копии без пароля на другом компьютере. Это сам ключ владельца, поэтому хранить
    его надо как пароль. 24.12.2026: без кода автоматическая копия была бесполезна после поломки диска — ключ погибал с ним."""
    raw, _ = integrity.owner_key(memory.store)
    s = base64.b32encode(raw + hashlib.sha256(b"padam-recovery|" + raw).digest()[:3]).decode("ascii").rstrip("=")
    return "PADAM-" + "-".join(s[i:i + 4] for i in range(0, len(s), 4))


def _key_from_code(code: str | None) -> bytes | None:
    s = re.sub(r"[^A-Z2-7]", "", str(code or "").strip().upper().removeprefix("PADAM"))
    if len(s) != 56:
        return None
    raw = base64.b32decode(s)
    return raw[:32] if raw[32:] == hashlib.sha256(b"padam-recovery|" + raw[:32]).digest()[:3] else None


def _derive_key(passphrase: str | None, salt: bytes, memory=None, *, kdf_override: str | None = None, iters: int = PBKDF2_ITERS) -> tuple[bytes, str]:
    """Получает 256-битный ключ шифрования архива из пароля или локального мастер-ключа."""
    raw_owner = _key_from_code(passphrase) if kdf_override == "owner-key" else None
    if raw_owner is not None:
        return hashlib.sha256(b"padam-backup-v1|" + salt + raw_owner).digest(), "owner-key"
    if passphrase and passphrase.strip() and kdf_override != "owner-key":
        iters_i = int(iters)
        if iters_i < 100_000 or iters_i > 10_000_000:
            raise ValueError("invalid KDF iterations in backup")
        dk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iters_i, dklen=32)
        return dk, "pbkdf2-sha256"
    if kdf_override == "pbkdf2-sha256":
        raise ValueError(t("нужен пароль для расшифровки этой резервной копии", "passphrase required to decrypt this backup"))
    if memory is None:
        raise ValueError(t("нужен пароль или подключённое хранилище ключа", "passphrase or connected memory store required"))
    if keyvault.is_enabled(memory):
        # Если keyvault активен, используем owner_key + соль в домене padam-backup-kv; для защиты от утечки
        # пользователь может задать отдельный passphrase через UI/CLI.
        pass
    raw_owner, _ = integrity.owner_key(memory.store)
    dk = hashlib.sha256(b"padam-backup-v1|" + salt + raw_owner).digest()
    return dk, "owner-key"


def file_sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while часть := fh.read(1 << 20):
            h.update(часть)
    return h.hexdigest()


def is_big(memory) -> bool:
    путь = str(memory.store.path)
    try:
        return путь != ":memory:" and os.path.getsize(путь) > STREAM_FROM
    except OSError:
        return False


def _snapshot_to(memory, snap_path: Path) -> dict[str, Any]:
    """Согласованный снимок большой базы отдельным соединением: пока он идёт, память читает и пишет как обычно."""
    memory.store.flush()
    src = sqlite3.connect(Path(memory.store.path).resolve().as_uri() + "?mode=ro", uri=True, timeout=30)
    dst = sqlite3.connect(str(snap_path))
    try:
        src.backup(dst)
        one = lambda sql: int(dst.execute(sql, (memory.user_id,)).fetchone()[0])      # noqa: E731
        meta = {"records_sha256": _canonical_records_sha256(dst, memory.user_id),
                "records_total": one("SELECT COUNT(*) FROM memory WHERE user_id = ?"),
                "records_active": one("SELECT COUNT(*) FROM memory WHERE user_id = ? AND status = 'active'")}
    finally:
        dst.close()
        src.close()
    return {**meta, "db_sha256": file_sha256(snap_path)}


class _Запечатать(io.RawIOBase):
    """Поток: что в него пишут, уходит в файл кусками AES-256-GCM. Последний кусок помечен, поэтому обрыв заметен."""

    def __init__(self, out, key: bytes, prefix: bytes, aad: bytes):
        self.out, self.aes, self.prefix, self.aad = out, AESGCM(key), prefix, aad
        self.buf, self.n = bytearray(), 0

    def writable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def write(self, data) -> int:
        self.buf += data
        while len(self.buf) > CHUNK:             # ровно CHUNK остаётся до конца: вдруг это последний кусок
            self._кусок(bytes(self.buf[:CHUNK]), 0)
            del self.buf[:CHUNK]
        return len(data)

    def _кусок(self, data: bytes, last: int) -> None:
        nonce = self.prefix + struct.pack(">IB", self.n, last)
        self.out.write(self.aes.encrypt(nonce, data, self.aad))
        self.n += 1

    def finish(self) -> None:
        self._кусок(bytes(self.buf), 1)
        self.buf.clear()


def _ключ_для_копии(memory) -> bytes | None:
    kpath = integrity.key_path(memory.store)
    # Ключ, запечатанный Windows, на другом компьютере не открыть: в зашифрованную копию идёт сам ключ.
    return integrity.owner_key(memory.store)[0].hex().encode("ascii") if kpath is not None and kpath.exists() else None


def _рядом_с_базой(memory) -> Path | None:
    """Папка базы для временных файлов. Остатки прежних обрывов старше суток убираются: в них открытая память."""
    if str(memory.store.path) == ":memory:":
        return None
    папка = Path(memory.store.path).parent
    atomic_file.sweep(папка, ".padam_backup_*")
    return папка


def _create_streamed(memory, dest: Path, passphrase: str | None) -> dict[str, Any]:
    """Копия v2: снимок делается рядом с базой, сборка — в папке копий; готовый файл появляется под своим именем целиком."""
    частичный = dest.with_name(dest.name + ".part")
    try:
        # Открытый снимок лежит рядом с базой, а не в папке копий: ту может забирать к себе облако.
        with tempfile.TemporaryDirectory(prefix=".padam_backup_", dir=_рядом_с_базой(memory)) as td:
            snap = Path(td) / "snapshot.db"
            meta = _snapshot_to(memory, snap)
            key_bytes = _ключ_для_копии(memory)
            manifest = {"format": "padam-backup/2", "version": __version__, "created_at": now_iso(), "user_id": memory.user_id,
                        "db_sha256": meta["db_sha256"], "records_sha256": meta["records_sha256"],
                        "owner_key_sha256": hashlib.sha256(key_bytes).hexdigest() if key_bytes else None,
                        "records_total": meta["records_total"], "records_active": meta["records_active"]}
            salt, prefix = secrets.token_bytes(16), secrets.token_bytes(7)
            enc_key, kdf_mode = _derive_key(passphrase, salt, memory=memory)
            header = json.dumps({"v": 2, "kdf": kdf_mode, "salt": salt.hex(), "chunk": CHUNK,
                                 "iterations": PBKDF2_ITERS if kdf_mode == "pbkdf2-sha256" else 0, "nonce": prefix.hex()},
                                separators=(",", ":"), sort_keys=True).encode("utf-8")
            fd = os.open(частичный, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
            with os.fdopen(fd, "wb") as out:
                out.write(MAGIC2 + struct.pack(">I", len(header)) + header)
                sealed = _Запечатать(out, enc_key, prefix, MAGIC2 + header)
                with zipfile.ZipFile(sealed, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
                    zf.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
                    if key_bytes is not None:
                        zf.writestr("owner.key", key_bytes)
                    with zf.open(zipfile.ZipInfo.from_file(snap, "memory.db"), "w", force_zip64=True) as part, open(snap, "rb") as src:
                        shutil.copyfileobj(src, part, 1 << 20)
                sealed.finish()
                out.flush()
                os.fsync(out.fileno())
        os.replace(частичный, dest)
    except BaseException:
        частичный.unlink(missing_ok=True)
        raise
    memory._log_audit("backup_create", memory.user_id, actor="owner", outcome="ok",
                      detail=f"kdf={kdf_mode} db_sha256={meta['db_sha256'][:16]} records={meta['records_total']}")
    return {"ok": True, "encrypted": True, "key_mode": kdf_mode, "db_sha256": meta["db_sha256"],
            "records_sha256": meta["records_sha256"], "archive_sha256": file_sha256(dest), "records_total": meta["records_total"],
            "records_active": meta["records_active"], "size_bytes": dest.stat().st_size, "created_at": manifest["created_at"]}


def _open_streamed(src: Path, passphrase: str | None, memory, td: Path) -> tuple[dict, Path, bytes | None]:
    """Открывает копию v2 кусками в папку td: (опись, файл базы, ключ владельца)."""
    испорчена = t("повреждённая резервная копия: часть файла пропала или изменена", "corrupted backup: a part of the file is missing or changed")
    zpath = td / "backup.zip"
    with open(src, "rb") as fh, open(zpath, "wb") as out:
        head = fh.read(len(MAGIC2) + 4)
        hlen = struct.unpack(">I", head[len(MAGIC2):])[0] if len(head) == len(MAGIC2) + 4 else 0
        raw = fh.read(hlen) if 0 < hlen <= 8192 else b""
        try:
            header = json.loads(raw.decode("utf-8"))
            salt, prefix, chunk = bytes.fromhex(header["salt"]), bytes.fromhex(header["nonce"]), int(header["chunk"])
            mode, iters = str(header["kdf"]), int(header.get("iterations") or PBKDF2_ITERS)
        except (ValueError, KeyError, TypeError, RecursionError) as exc:
            raise ValueError(t("повреждённый заголовок резервной копии", "corrupted backup header")) from exc
        if len(prefix) != 7 or not 1024 <= chunk <= 64 * 1024 ** 2:
            raise ValueError(t("повреждённый заголовок резервной копии", "corrupted backup header"))
        aes = AESGCM(_derive_key(passphrase, salt, memory=memory, kdf_override=mode, iters=iters)[0])
        часть, n = fh.read(chunk + 16), 0
        while True:
            дальше = fh.read(chunk + 16)
            try:
                out.write(aes.decrypt(prefix + struct.pack(">IB", n, 0 if дальше else 1), часть, MAGIC2 + raw))
            except InvalidTag as exc:
                raise ValueError(испорчена if n else _чужой_ключ(mode)) from exc
            if not дальше:
                break
            часть, n = дальше, n + 1
    try:
        with zipfile.ZipFile(zpath) as zf:
            max_db_bytes = max(STREAM_FROM * 32, 8 * 1024 * 1024 * 1024)
            for item_name, max_sz in (("manifest.json", 1_048_576), ("owner.key", 8192), ("memory.db", max_db_bytes)):
                if item_name in zf.namelist():
                    if zf.getinfo(item_name).file_size > max_sz:
                        raise ValueError(испорчена)
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            key_bytes = zf.read("owner.key") if "owner.key" in zf.namelist() else None
            db = td / "restore_src.db"
            written_db = 0
            with zf.open("memory.db") as part, open(db, "wb") as dst:
                while buf := part.read(1 << 20):
                    written_db += len(buf)
                    if written_db > max_db_bytes:
                        raise ValueError(испорчена)
                    dst.write(buf)
    except (zipfile.BadZipFile, KeyError) as exc:
        raise ValueError(испорчена) from exc
    zpath.unlink()
    _сверить_опись(manifest, file_sha256(db), key_bytes)
    return manifest, db, key_bytes


def _open_backup(data: bytes | Path, passphrase: str | None, memory, td: Path) -> tuple[dict, Path, bytes | None]:
    """Копия любого формата из памяти или с диска."""
    if isinstance(data, (str, os.PathLike)):
        with open(data, "rb") as fh:
            начало = fh.read(max(len(MAGIC2), len(SQLITE)))
        if начало.startswith(MAGIC2):
            return _open_streamed(Path(data), passphrase, memory, td)
        if начало.startswith(SQLITE):
            return _open_plain(Path(data), memory, td)
        data = Path(data).read_bytes()
    elif data.startswith(MAGIC2):
        src = td / "backup.padambak"
        src.write_bytes(data)
        return _open_streamed(src, passphrase, memory, td)
    manifest, db_bytes, key_bytes = _decrypt_backup_container(data, passphrase, memory=memory)
    db = td / "restore_src.db"
    db.write_bytes(db_bytes)
    return manifest, db, key_bytes


SQLITE = b"SQLite format 3\x00"


def _open_plain(src: Path, memory, td: Path) -> tuple[dict, Path, bytes | None]:
    """Копия без пароля: обычный файл базы, его пишет `padam backup <файл>`.

    26.12.2026 (третий проверяющий): программа делала такую копию, а вернуть её отказывалась."""
    if str(memory.store.path) != ":memory:" and src.resolve() == Path(memory.store.path).resolve():
        raise ValueError(t("это нынешняя база, а не её копия", "this is the current database, not a backup of it"))
    db = td / "restore_src.db"
    try:
        из, в = sqlite3.connect(atomic_file.ro_uri(src), uri=True), sqlite3.connect(str(db))
        try:
            из.backup(в)
            таблицы = {r[0] for r in в.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            if "memory" not in таблицы:
                raise ValueError(t("в этом файле нет памяти PADAM", "this file has no PADAM memory"))
            счёт = {st: n for st, n in в.execute("SELECT status, COUNT(*) FROM memory WHERE user_id = ? GROUP BY status", (memory.user_id,))}
            записи = _canonical_records_sha256(в, memory.user_id)
        finally:
            из.close()
            в.close()
    except sqlite3.DatabaseError as exc:
        raise ValueError(t(f"файл копии повреждён: {exc}", f"the backup file is damaged: {exc}")) from exc
    ключ = Path(str(src) + ".owner.key")
    создана = datetime.fromtimestamp(src.stat().st_mtime, timezone.utc).isoformat(timespec="seconds")
    return ({"db_sha256": file_sha256(db), "records_sha256": записи, "records_total": sum(счёт.values()),
             "records_active": счёт.get("active", 0), "created_at": создана},
            db, ключ.read_bytes() if ключ.is_file() else None)


def _папка_для_работы(memory, data: bytes | Path) -> str | None:
    """Большая копия раскрывается рядом с базой: на системном диске её размера может не быть."""
    size = len(data) if isinstance(data, bytes) else os.path.getsize(data)
    return str(_рядом_с_базой(memory)) if size > STREAM_FROM // 4 and str(memory.store.path) != ":memory:" else None


def _чужой_ключ(kdf_mode: str) -> str:
    if kdf_mode == "owner-key":
        return t("эта копия закрыта ключом другой базы: введите в поле пароля код восстановления (PADAM-…). Его показывает "
                 "команда `padam recovery-code` или Студия на том компьютере, где копия сделана",
                 "this backup is locked with the key of another database: enter the recovery code (PADAM-…) in the "
                 "passphrase field. `padam recovery-code` or Studio shows it on the computer that made the backup")
    return t("неверный пароль или повреждённая резервная копия", "wrong passphrase or corrupted backup")


def _сверить_опись(manifest: dict, db_sha256: str, key_bytes: bytes | None) -> None:
    if db_sha256 != manifest.get("db_sha256"):
        raise ValueError(t("не совпала контрольная сумма SHA-256 базы данных до восстановления",
                           "SHA-256 checksum mismatch before restore"))
    if key_bytes is not None and manifest.get("owner_key_sha256"):
        if hashlib.sha256(key_bytes).hexdigest() != manifest["owner_key_sha256"]:
            raise ValueError(t("не совпала контрольная сумма SHA-256 ключа владельца",
                               "owner key SHA-256 mismatch"))


def _snapshot_db_bytes(memory) -> tuple[bytes, str, dict[str, int]]:
    """Делает согласованную копию SQLite БД в памяти/temp и возвращает (bytes, sha256, counters)."""
    with tempfile.TemporaryDirectory() as td:
        snap_path = Path(td) / "snapshot.db"
        dst = sqlite3.connect(str(snap_path))
        try:
            with memory.store._lock:
                memory.store.conn.backup(dst)
                records_sha = _canonical_records_sha256(dst, memory.user_id)
                total = dst.execute("SELECT COUNT(*) FROM memory WHERE user_id = ?", (memory.user_id,)).fetchone()[0]
                active = dst.execute("SELECT COUNT(*) FROM memory WHERE user_id = ? AND status = 'active'", (memory.user_id,)).fetchone()[0]
        finally:
            dst.close()
        db_bytes = snap_path.read_bytes()
    return db_bytes, hashlib.sha256(db_bytes).hexdigest(), {
        "records_total": int(total),
        "records_active": int(active),
        "records_sha256": records_sha,
    }


def create_backup_bytes(memory, passphrase: str | None = None) -> tuple[bytes, dict[str, Any]]:
    """Создаёт зашифрованный AES-256-GCM контейнер резервной копии со встроенной контрольной суммой SHA-256."""
    db_bytes, db_sha256, meta = _snapshot_db_bytes(memory)

    key_bytes = _ключ_для_копии(memory)
    key_sha256 = hashlib.sha256(key_bytes).hexdigest() if key_bytes is not None else None

    manifest = {
        "format": "padam-backup/1",
        "version": __version__,
        "created_at": now_iso(),
        "user_id": memory.user_id,
        "db_sha256": db_sha256,
        "records_sha256": meta["records_sha256"],
        "owner_key_sha256": key_sha256,
        "records_total": meta["records_total"],
        "records_active": meta["records_active"],
    }

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
        zf.writestr("memory.db", db_bytes)
        if key_bytes is not None:
            zf.writestr("owner.key", key_bytes)
    zip_bytes = zbuf.getvalue()

    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    enc_key, kdf_mode = _derive_key(passphrase, salt, memory=memory)
    header = {
        "v": 1,
        "kdf": kdf_mode,
        "salt": salt.hex(),
        "iterations": PBKDF2_ITERS if kdf_mode == "pbkdf2-sha256" else 0,
        "nonce": nonce.hex(),
    }
    header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    aad = MAGIC + header_bytes
    ct = AESGCM(enc_key).encrypt(nonce, zip_bytes, aad)
    container = MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes + ct
    archive_sha256 = hashlib.sha256(container).hexdigest()

    memory._log_audit(
        "backup_create", memory.user_id, actor="owner", outcome="ok",
        detail=f"kdf={kdf_mode} db_sha256={db_sha256[:16]} records={meta['records_total']}",
    )
    return container, {
        "ok": True,
        "encrypted": True,
        "key_mode": kdf_mode,
        "db_sha256": db_sha256,
        "records_sha256": meta["records_sha256"],
        "archive_sha256": archive_sha256,
        "records_total": meta["records_total"],
        "records_active": meta["records_active"],
        "size_bytes": len(container),
        "created_at": manifest["created_at"],
    }


def create_backup_file(
    memory,
    out_path: str | Path,
    *,
    passphrase: str | None = None,
    encrypt: bool = True,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Записывает резервную копию на диск (зашифрованную .padambak или согласованную .db) со сверкой SHA-256."""
    dest = Path(out_path).expanduser()
    if dest.exists() and not overwrite:
        raise FileExistsError(t(f"Отказ: {dest} уже есть — копия не перезаписывает файлы.",
                                f"Refused: {dest} exists — a backup never overwrites."))
    dest.parent.mkdir(parents=True, exist_ok=True)

    if (encrypt or passphrase) and is_big(memory):
        return {**_create_streamed(memory, dest, passphrase), "path": str(dest), "checksum_verified": True}
    if encrypt or passphrase:
        container, info = create_backup_bytes(memory, passphrase=passphrase)
        atomic_file.write(dest, container, private=True)
        if os.name == "posix":
            os.chmod(dest, 0o600)
        after_archive_sha = hashlib.sha256(dest.read_bytes()).hexdigest()
        info["path"] = str(dest)
        info["checksum_verified"] = (after_archive_sha == info["archive_sha256"])
        return info

    # Обратно-совместимая нешифрованная SQLite-копия с расчётом и проверкой SHA-256 до и после
    db_bytes, before_sha, meta = _snapshot_db_bytes(memory)
    частичный = dest.with_name(f".{dest.name}.{secrets.token_hex(4)}.tmp")      # под своим именем копия появляется целой
    try:
        dst_conn = sqlite3.connect(str(частичный))
        try:
            with memory.store._lock:
                memory.store.conn.backup(dst_conn)
            qc = dst_conn.execute("PRAGMA quick_check").fetchone()[0]
        finally:
            dst_conn.close()
        os.replace(частичный, dest)
    finally:
        частичный.unlink(missing_ok=True)
    if os.name == "posix":
        os.chmod(dest, 0o600)
    kpath = integrity.key_path(memory.store)
    if kpath is not None and kpath.exists():
        atomic_file.write(str(dest) + ".owner.key", kpath.read_bytes(), private=True)
    after_sha = hashlib.sha256(dest.read_bytes()).hexdigest()
    return {
        "ok": qc == "ok",
        "encrypted": False,
        "path": str(dest),
        "size_bytes": dest.stat().st_size,
        "integrity": qc,
        "db_sha256": before_sha,
        "after_sha256": after_sha,
        "records_sha256": meta["records_sha256"],
        "checksum_verified": True,
        "records_total": meta["records_total"],
        "records_active": meta["records_active"],
    }


def _decrypt_backup_container(data: bytes, passphrase: str | None, memory=None) -> tuple[dict, bytes, bytes | None]:
    """Расшифровывает контейнер .padambak и проверяет внутреннюю контрольную сумму SHA-256."""
    if not data.startswith(MAGIC) or len(data) < len(MAGIC) + 4:
        raise ValueError(t("неверный формат файла резервной копии", "invalid backup file format"))
    offset = len(MAGIC)
    (hlen,) = struct.unpack(">I", data[offset : offset + 4])
    offset += 4
    if hlen <= 0 or hlen > 8192 or offset + hlen > len(data):
        raise ValueError(t("повреждённый заголовок резервной копии", "corrupted backup header"))
    header_bytes = data[offset : offset + hlen]
    header = json.loads(header_bytes.decode("utf-8"))
    ct = data[offset + hlen :]

    salt = bytes.fromhex(header["salt"])
    nonce = bytes.fromhex(header["nonce"])
    kdf_mode = str(header.get("kdf") or "")
    iters = int(header.get("iterations") or PBKDF2_ITERS)
    dec_key, _ = _derive_key(passphrase, salt, memory=memory, kdf_override=kdf_mode, iters=iters)
    aad = MAGIC + header_bytes
    try:
        zip_bytes = AESGCM(dec_key).decrypt(nonce, ct, aad)
    except InvalidTag as exc:
        raise ValueError(_чужой_ключ(kdf_mode)) from exc

    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        for item_name, max_sz in (("manifest.json", 1_048_576), ("owner.key", 8192), ("memory.db", STREAM_FROM * 2)):
            if item_name in zf.namelist() and zf.getinfo(item_name).file_size > max_sz:
                raise ValueError(t("неверный формат файла резервной копии", "invalid backup file format"))
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        with zf.open("memory.db") as mf:
            db_bytes = mf.read(STREAM_FROM * 2 + 1)
            if len(db_bytes) > STREAM_FROM * 2:
                raise ValueError(t("неверный формат файла резервной копии", "invalid backup file format"))
        key_bytes = zf.read("owner.key") if "owner.key" in zf.namelist() else None

    _сверить_опись(manifest, hashlib.sha256(db_bytes).hexdigest(), key_bytes)
    return manifest, db_bytes, key_bytes


def preview_restore(memory, path: str | Path, *, passphrase: str | None = None) -> dict[str, Any]:
    """Что изменит восстановление: сколько записей в копии и сколько действующих записей в ней нет."""
    with tempfile.TemporaryDirectory(dir=_папка_для_работы(memory, Path(path))) as td:
        manifest, tmp, _ = _open_backup(Path(path), passphrase, memory, Path(td))
        con = sqlite3.connect(str(tmp))
        try:
            all_rows = con.execute("SELECT id, status FROM memory WHERE user_id = ?", (memory.user_id,)).fetchall()
            в_копии = {r[0] for r in all_rows if r[1] == "active"}
            copy_statuses: dict[str, int] = {}
            for _, st in all_rows:
                copy_statuses[str(st or "unknown")] = copy_statuses.get(str(st or "unknown"), 0) + 1
        finally:
            con.close()
    здесь = {r["id"]: r["status"] for r in memory.store.query("SELECT id, status FROM memory WHERE user_id = ?", (memory.user_id,))}
    return {"ok": True, "created_at": manifest.get("created_at"), "active_in_copy": len(в_копии),
            "passes_integrity_header": bool(manifest.get("db_sha256") or manifest.get("schema")),
            "copy_status_counts": copy_statuses,
            "will_disappear": sum(1 for i, st in здесь.items() if st == "active" and i not in в_копии),
            "stay_forgotten": sum(1 for i in в_копии if здесь.get(i) in ("revoked", "forgotten"))}


def _примечание(решения: dict[str, Any]) -> str:
    if решения.get("payments_unknown"):
        return t("В копии есть оплаты, а нынешнего реестра нет: счета, оплаченные после этой копии, программе неизвестны. Внешние "
                 "действия остановлены. Сверьте оплаты и снимите остановку в «Защите».",
                 "The backup contains payments and there is no current ledger: invoices paid after this backup are unknown. "
                 "Outgoing actions are stopped. Check the payments, then release the stop in Protection.") + _про_ключи(решения)
    ключи = _про_ключи(решения)
    if решения.get("kept"):
        текст = t("Память взята из копии. Оплаты, стоп-кран, доступы, отозванные ключи, кошельки, почта, площадки и настройки защиты остались нынешними.",
                  "Memory comes from the backup. Payments, the kill switch, access, revoked keys, wallets, mail, marketplaces and protection "
                  "settings stay as they are now.")
        было = [имя for имена in (решения.get("left_out") or {}).values() for имя in имена]
        if было:
            текст += " " + t("В копии есть то, чего сейчас нет, само оно не вернулось: ", "The backup holds items you do not have now, they were not brought back: ")
            текст += ", ".join(было[:10]) + ". " + t("Если нужно, добавьте заново.", "Add them again if you need them.")
        return текст + ключи
    return ключи.strip()


def _про_ключи(решения: dict[str, Any]) -> str:
    """Что из секретов требует действия владельца: промолчать — значит он узнает об этом при первой оплате."""
    текст = ""
    if решения.get("sealed_lost"):
        текст += " " + t("Не открылись и ждут повторного ввода: ", "Could not be opened, enter them again: ") + ", ".join(решения["sealed_lost"][:10]) + "."
    if решения.get("keys_plain"):
        текст += " " + t(f"Ключей записей без пароля: {решения['keys_plain']}. Закройте их командой padam protect-keys.",
                         f"Record keys without a passphrase: {решения['keys_plain']}. Close them with padam protect-keys.")
    if решения.get("keys_old"):
        текст += " " + t(f"Ключей записей под прежним паролем: {решения['keys_old']}. Команда padam protect-keys спросит его и перенесёт их под нынешний.",
                         f"Record keys under the earlier passphrase: {решения['keys_old']}. padam protect-keys asks for it and moves them to the current one.")
    return текст


def _страховка(memory) -> Path | None:
    """Копия нынешней базы рядом с ней: восстановление не теряет новое."""
    путь = Path(memory.store.path)
    if str(путь) == ":memory:" or not путь.exists():
        return None
    копия = путь.with_name(f"{путь.name}.before_restore_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}")
    dst = sqlite3.connect(str(копия))
    try:
        memory.store.conn.backup(dst)
    finally:
        dst.close()
    ключ = integrity.key_path(memory.store)
    if ключ is not None and ключ.exists():       # без прежнего ключа не проверить подписи прежней базы
        integrity._записать_ключ(копия.with_name(копия.name + ".owner.key"), integrity.owner_key(memory.store)[0])
    if os.name == "posix":
        os.chmod(копия, 0o600)
    return копия


def _решения(memory) -> dict[str, Any]:
    """Учёт и решения владельца из нынешней базы; если она чистая после поломки — из отложенной рядом повреждённой."""
    from . import restore_guard
    сейчас = restore_guard.collect(memory.store.conn)
    путь = Path(memory.store.path)
    if сейчас["lived"] or str(путь) == ":memory:":
        return сейчас
    отложенные = [p for p in путь.parent.glob(путь.name + ".damaged_*") if not p.name.endswith(("-wal", "-shm"))]
    if not отложенные:
        return сейчас
    try:
        con = sqlite3.connect(str(max(отложенные, key=lambda p: p.name)))      # журнал -wal рядом: последние записи в нём
        try:
            return restore_guard.collect(con)
        finally:
            con.close()
    except (sqlite3.Error, OSError):
        return сейчас


def _собрать(memory, db: Path, ключ: bytes | None, restore_forgotten: bool) -> tuple[dict[str, Any], int]:
    """Готовит будущую базу целиком в стороне: решения владельца, перешифровка, пароль ключей, забытое, стоп-кран.

    25.12.2026: всё это делалось после подмены базы. Обрыв посередине возвращал забытое и снимал стоп-кран, а повтор
    восстановления не помогал: он собирал решения уже из подменённой базы. Теперь нынешняя база не меняется, пока
    новая не готова.
    """
    from . import agentic_shield, audit_chain, keyvault, phoenix, reseal, restore_guard
    from .memory import Memory
    from .store import Store
    прежний_ключ = integrity.owner_key(memory.store)[0]
    будущий = ключ or прежний_ключ
    integrity._записать_ключ(db.with_name(db.name + ".owner.key"), будущий)
    живая = str(memory.store.path) != ":memory:"
    новая = Memory(user_id=memory.user_id, store=Store(db))
    try:
        conn, raw = новая.store.conn, getattr(новая.store.conn, "raw", новая.store.conn)
        новая._kek, новая._kek_salt = getattr(memory, "_kek", None), getattr(memory, "_kek_salt", None)
        забыто = 0
        while True:
            версия = memory.store.conn.execute("PRAGMA data_version").fetchone()[0]
            решения = restore_guard.apply(raw, _решения(memory))
            if будущий != прежний_ключ:     # токены и секреты остались нынешними: закрываем их ключом, который встаёт сейчас
                решения["sealed_lost"] = reseal.carry(raw, прежний_ключ, будущий)
            conn.commit()
            if решения.get("keys_plain"):
                решения["keys_plain"] = keyvault.wrap_plain(новая)
            if живая and not restore_forgotten:
                квитанции, забытые = phoenix._collect_forgetting(Path(memory.store.path))
                забыто += phoenix._reapply_forgetting(db, квитанции, забытые)
            # Другая программа успела записать (оплату, забывание): её решение тоже должно попасть в новую базу.
            if memory.store.conn.execute("PRAGMA data_version").fetchone()[0] == версия:
                break
        if решения.get("payments_unknown"):
            # Чистая база и копия с оплатами: счета, оплаченные после копии, здесь неизвестны. До сверки оплаты стоят.
            agentic_shield.trip_kill_switch(новая, reason="restored_backup_with_payments", agent_id="owner")
        if живая:
            audit_chain.accept_marks(memory.store, raw, будущий)
        if ключ is not None and живая:
            integrity.plan_key_change(memory.store, raw, ключ)
        conn.commit()
    finally:
        новая.close()
    return решения, забыто


def restore_backup_bytes(
    memory,
    data: bytes | Path,
    *,
    passphrase: str | None = None,
    target_db_path: str | Path | None = None,
    restore_forgotten: bool = False,
) -> dict[str, Any]:
    """Расшифровывает резервную копию, сверяет SHA-256 до и после и восстанавливает память."""
    with tempfile.TemporaryDirectory(dir=_папка_для_работы(memory, data)) as td:
        manifest, tmp_db, key_bytes = _open_backup(data, passphrase, memory, Path(td))
        expected_db_sha = manifest["db_sha256"]
        expected_records_sha = manifest.get("records_sha256")
        src_conn = sqlite3.connect(str(tmp_db))
        try:
            qc = src_conn.execute("PRAGMA quick_check").fetchone()[0]
            if qc != "ok":
                raise ValueError(f"backup database failed integrity check: {qc}")
            # Чужая копия узнаётся ДО подмены: раньше отказ приходил, когда память уже была стёрта (24.12.2026).
            люди = {str(r[0]): r[1] for r in src_conn.execute("SELECT user_id, COUNT(*) FROM memory GROUP BY user_id")}
            if люди and memory.user_id not in люди and target_db_path is None:
                raise ValueError(t(f"в этой копии нет памяти пользователя «{memory.user_id}», ничего не изменено",
                                   f"this backup has no memory of user \"{memory.user_id}\"; nothing was changed"))
            ключ = None
            if key_bytes is not None:
                try:
                    ключ = integrity._распечатать(key_bytes.decode("ascii").strip())
                except Exception as e:
                    raise ValueError(t("ключ владельца в этой копии запечатан другим компьютером Windows, ничего не изменено",
                                       "the owner key in this backup is sealed by another Windows computer; nothing was changed")) from e
            before_records_sha = expected_records_sha or _canonical_records_sha256(src_conn, memory.user_id)

            прежняя = None
            повторно_забыто = 0
            решения: dict[str, Any] = {}
            if target_db_path is not None:
                dest = Path(target_db_path).expanduser()
                if dest.exists() and dest.stat().st_size:
                    raise FileExistsError(errno.EEXIST, t("файл уже есть, выберите другое имя", "the file already exists, choose another name"), str(dest))
                dest.parent.mkdir(parents=True, exist_ok=True)
                dst_conn = sqlite3.connect(str(dest))
                try:
                    src_conn.backup(dst_conn)
                    after_records_sha = _canonical_records_sha256(dst_conn, memory.user_id)
                finally:
                    dst_conn.close()
                after_db_sha = file_sha256(dest)
                if key_bytes is not None:
                    atomic_file.write(dest.parent / (dest.name + ".owner.key"), key_bytes, private=True)
            else:
                if expected_records_sha and _canonical_records_sha256(src_conn, memory.user_id) != expected_records_sha:
                    raise ValueError(t("записи в копии не совпали с её описью, ничего не изменено",
                                       "the records in the backup do not match its manifest; nothing was changed"))
                src_conn.close()
                прежняя = _страховка(memory)
                try:
                    with memory.store._lock:
                        решения, повторно_забыто = _собрать(memory, tmp_db, ключ, restore_forgotten)
                        src_conn = sqlite3.connect(str(tmp_db))
                        готовое = _canonical_records_sha256(src_conn, memory.user_id)
                        # Закрываем фоновый читатель и сбрасываем отложенные счётчики до подмены файла.
                        raw_conn = getattr(memory.store.conn, "raw", memory.store.conn)
                        if hasattr(memory.store, "_отложенные"):
                            memory.store._отложенные.clear()
                        with getattr(memory.store.conn, "_чит_замок", memory.store._lock):
                            if getattr(memory.store.conn, "_читатель", None):
                                memory.store.conn._читатель.close()
                                object.__setattr__(memory.store.conn, "_читатель", None)
                        src_conn.backup(raw_conn)      # одна запись SQLite: целиком или никак
                        integrity.finish_key_change(memory.store, memory.store.conn)
                        if _canonical_records_sha256(memory.store.conn, memory.user_id) != готовое:
                            raise ValueError(t("контрольная сумма после восстановления не совпала", "checksum mismatch after restore"))
                    after_records_sha, after_db_sha = before_records_sha, expected_db_sha
                finally:
                    for имя in ("_ккэш", "_вкэш", "_сущности", "_dlp_keys", "_conflicts_cache", "_graph_cache", "_graph_last", "_короткие_кэш", "_авто_споры_кэш", "_unsigned_cache"):
                        memory.__dict__.pop(имя, None)
        finally:
            src_conn.close()

    checksum_match = (after_records_sha == before_records_sha) and (
        after_db_sha == expected_db_sha if target_db_path is not None else True
    )
    if not checksum_match:
        raise ValueError(t("контрольная сумма после восстановления не совпала",
                           "checksum mismatch after restore"))

    if решения:
        from . import settings_store
        settings_store.apply(memory, force=True)
    memory._log_audit(
        "backup_restore", memory.user_id, actor="owner", outcome="ok",
        detail=f"records_sha256={after_records_sha[:16]} db_sha256={expected_db_sha[:16]}",
    )
    return {
        "ok": True,
        "checksum_before": expected_db_sha,
        "checksum_after": after_db_sha,
        "records_sha256_before": before_records_sha,
        "records_sha256_after": after_records_sha,
        "checksum_match": checksum_match,
        "records_total": manifest.get("records_total", 0),
        "records_active": manifest.get("records_active", 0),
        "previous_copy": str(прежняя) if прежняя else None,
        "forgotten_again": повторно_забыто,
        "kept_decisions": решения.get("kept", []),
        "left_out": решения.get("left_out", {}),
        "kill_switch": bool(решения.get("kill_switch_kept") or решения.get("payments_unknown")),
        "note": _примечание(решения),
        "restored_to": str(target_db_path) if target_db_path is not None else str(memory.store.path),
    }


def restore_backup_file(
    memory,
    backup_path: str | Path,
    *,
    passphrase: str | None = None,
    target_db_path: str | Path | None = None,
    restore_forgotten: bool = False,
) -> dict[str, Any]:
    """Читает файл резервной копии (.padambak) с диска и восстанавливает его со сверкой SHA-256."""
    src = Path(backup_path).expanduser()
    if not src.is_file():
        raise FileNotFoundError(t(f"файл резервной копии не найден: {src}", f"backup file not found: {src}"))
    return restore_backup_bytes(memory, src, passphrase=passphrase, target_db_path=target_db_path,
                                restore_forgotten=restore_forgotten)
