# SPDX-License-Identifier: LicenseRef-PADAM-1.3
# -*- coding: utf-8 -*-
"""Хранилище суверенной политики, анти-откат эпох, привязка к хосту и цепь аудита (SovereignPolicyVault).

Обеспечивает:
- строгий разбор JSON без дублей ключей, NaN/Infinity и переполнения глубины;
- проверку прав доступа к файлам и запрет симлинков (POSIX + Windows);
- кроссплатформенный отпечаток хоста (Windows MachineGuid / Linux machine-id / macOS IOPlatformUUID);
- монотонный анти-откат `policy_epoch` и фиксацию `payment_authority` (`local` | `treasury`);
- хеш-цепь аудита `tamper_evident_ledger` с проверкой целостности и контрольными точками.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
import sqlite3
import stat
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any

from .. import payment_gate as _pg


class VaultError(ValueError):
    """Ошибка проверки или целостности хранилища суверенной политики."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def get_hardware_fingerprint() -> str:
    """Возвращает устойчивый SHA-256 отпечаток машины кроссплатформенно (без падений в контейнерах)."""
    raw_parts: list[str] = [platform.system(), platform.machine()]
    if os.name == "nt":
        try:
            import winreg  # type: ignore

            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:
                guid, _ = winreg.QueryValueEx(key, "MachineGuid")
                if guid:
                    raw_parts.append(f"win:{guid}")
        except OSError:
            pass
    else:
        for candidate in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                val = Path(candidate).read_text(encoding="utf-8").strip()
                if val:
                    raw_parts.append(f"linux:{val}")
                    break
            except OSError:
                continue
    raw_parts.append(f"node:{uuid.getnode():012x}")
    return hashlib.sha256("|".join(raw_parts).encode("utf-8")).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    """Каноническая сериализация JSON с сортировкой ключей без пробелов."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def seal_policy_hmac(body: dict[str, Any], key: bytes, *, hardware_id: str | None = None) -> dict[str, Any]:
    """Подписывает тело политики ключом владельца HMAC-SHA512 (опционально с привязкой к хосту)."""
    if not key or len(key) < 16:
        raise VaultError("policy_key", "HMAC sealing key must be at least 16 bytes")
    payload = {k: v for k, v in body.items() if k != "sig"}
    if hardware_id is not None:
        payload["hardware_id"] = hardware_id
    payload["sig"] = hmac.new(key, canonical_json_bytes(payload), hashlib.sha512).hexdigest()
    return payload


def read_safe_policy_file(path: Path) -> dict[str, Any]:
    """Открывает файл политики без следования симлинкам и с проверкой прав на POSIX."""
    if not isinstance(path, Path):
        path = Path(path)
    if path.is_symlink() or (path.parent.exists() and path.parent.is_symlink()):
        raise VaultError("policy_symlink", f"policy path or its parent is a symlink: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise VaultError("policy_missing", f"cannot open policy file safely ({type(exc).__name__})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VaultError("policy_file", "policy target must be a regular file")
        if os.name != "nt":
            if st.st_mode & 0o022:
                raise VaultError("policy_writable", "policy file is writable by group or others")
            if st.st_uid not in (0, os.getuid()):
                raise VaultError("policy_owner", "policy file is not owned by the current user or root")
            pst = os.stat(path.parent)
            if pst.st_mode & 0o022:
                raise VaultError("policy_writable", "policy directory is writable by group or others")
        raw = os.read(fd, 1_048_577)
        if len(raw) > 1_048_576:
            raise VaultError("json_size", "policy file exceeds 1 MB")
        text = raw.decode("utf-8")
    except VaultError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise VaultError("policy_read", f"failed reading policy ({type(exc).__name__})") from None
    finally:
        os.close(fd)

    try:
        parsed = _pg.strict_json_loads(text)
    except _pg.GateError as exc:
        raise VaultError(exc.code, exc.message) from None
    if not isinstance(parsed, dict):
        raise VaultError("policy_value", "policy JSON root must be an object")
    return parsed


class SovereignPolicyVault:
    """SQLite-сейф политики, анти-отката эпох и криптографически сцепленного журнала аудита."""

    def __init__(self, db_path: str | Path, *, hmac_key: bytes | None = None):
        self.db_path = str(db_path)
        self._hmac_key = hmac_key
        if self.db_path != ":memory:":
            p = Path(self.db_path)
            if p.is_symlink():
                raise VaultError("db_symlink", "vault database path cannot be a symlink")
            p.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, isolation_level="IMMEDIATE", check_same_thread=False,
                                     timeout=30)     # как у основной базы: при давке запись журнала не теряется
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute("PRAGMA trusted_schema = OFF")
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS payment_gate_epoch (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                epoch INTEGER NOT NULL,
                payment_authority TEXT NOT NULL DEFAULT 'local'
            );
            CREATE TABLE IF NOT EXISTS vault_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                hardware_id TEXT NOT NULL DEFAULT '',
                policy_digest TEXT NOT NULL DEFAULT '',
                updated_at REAL NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS tamper_evident_ledger (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL,
                details_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );
            """
        )
        cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(payment_gate_epoch)").fetchall()}
        if "payment_authority" not in cols:
            self._conn.execute("ALTER TABLE payment_gate_epoch ADD COLUMN payment_authority TEXT NOT NULL DEFAULT 'local'")
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "SovereignPolicyVault":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def current_state(self) -> dict[str, Any]:
        """Возвращает сохранённую эпоху, полномочия и привязку оборудования."""
        row = self._conn.execute(
            "SELECT epoch, payment_authority FROM payment_gate_epoch WHERE id = 1"
        ).fetchone()
        meta = self._conn.execute(
            "SELECT hardware_id, policy_digest, updated_at FROM vault_meta WHERE id = 1"
        ).fetchone()
        return {
            "epoch": int(row["epoch"]) if row else 0,
            "payment_authority": str(row["payment_authority"]) if row else "local",
            "hardware_id": str(meta["hardware_id"]) if meta else "",
            "policy_digest": str(meta["policy_digest"]) if meta else "",
            "updated_at": float(meta["updated_at"]) if meta else 0.0,
        }

    def verify_and_commit_policy(
        self,
        policy_doc: dict[str, Any],
        *,
        key: bytes | None = None,
        require_signed: bool = True,
        bind_hardware: bool = False,
        expected_hardware_id: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Проверяет подпись, отпечаток железа и монотонно фиксирует эпоху и режим полномочий."""
        use_key = key if key is not None else self._hmac_key
        body = {k: v for k, v in policy_doc.items() if k != "sig"}
        signed = False
        if "sig" in policy_doc or use_key is not None:
            if not use_key:
                raise VaultError("policy_key", "policy carries signature or requires key, but key is missing")
            expected_sig = hmac.new(use_key, canonical_json_bytes(body), hashlib.sha512).hexdigest()
            if not hmac.compare_digest(str(policy_doc.get("sig", "")), expected_sig):
                raise VaultError("policy_signature", "policy HMAC-SHA512 signature mismatch")
            signed = True
        if require_signed and not signed:
            raise VaultError("policy_unsigned", "unsigned policy rejected by SovereignPolicyVault")

        epoch = body.get("epoch", 0)
        if isinstance(epoch, bool) or not isinstance(epoch, int) or not 0 <= epoch < 2 ** 63:
            raise VaultError("policy_value", "epoch must be an integer in [0, 2^63)")
        authority = str(body.get("payment_authority", "local"))
        if authority not in ("local", "treasury"):
            raise VaultError("policy_value", "payment_authority must be 'local' or 'treasury'")
        if authority == "treasury" and (not signed or epoch <= 0):
            raise VaultError("policy_authority", "treasury authority requires signed policy with positive epoch")

        hw_actual = get_hardware_fingerprint() if expected_hardware_id is None else expected_hardware_id
        doc_hw = body.get("hardware_id")
        if bind_hardware or doc_hw is not None:
            if not isinstance(doc_hw, str) or not hmac.compare_digest(doc_hw, hw_actual):
                raise VaultError("hardware_mismatch", "policy hardware_id does not match current host fingerprint")

        digest = hashlib.sha256(canonical_json_bytes(body)).hexdigest()
        now_ts = time.time() if now is None else float(now)

        row = self._conn.execute(
            "SELECT epoch, payment_authority FROM payment_gate_epoch WHERE id = 1"
        ).fetchone()
        seen_epoch = int(row["epoch"]) if row else 0
        seen_auth = str(row["payment_authority"]) if row else "local"

        if epoch < seen_epoch:
            raise VaultError("policy_rollback", f"epoch {epoch} is older than recorded {seen_epoch}")
        if authority != seen_auth and (not signed or epoch <= seen_epoch):
            raise VaultError("policy_authority", "authority transition requires strictly greater signed epoch")

        if signed and (epoch > seen_epoch or row is None):
            self._conn.execute(
                "INSERT INTO payment_gate_epoch (id, epoch, payment_authority) VALUES (1, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET epoch = excluded.epoch, payment_authority = excluded.payment_authority",
                (epoch, authority),
            )
            self._conn.execute(
                "INSERT INTO vault_meta (id, hardware_id, policy_digest, updated_at) VALUES (1, ?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET hardware_id = excluded.hardware_id, "
                "policy_digest = excluded.policy_digest, updated_at = excluded.updated_at",
                (hw_actual if bind_hardware or doc_hw else "", digest, now_ts),
            )
            self._conn.commit()
            self.append_audit(
                "policy_committed",
                "owner",
                {"epoch": epoch, "payment_authority": authority, "policy_digest": digest},
                now=now_ts,
            )

        return {
            "ok": True,
            "signed": signed,
            "epoch": epoch,
            "payment_authority": authority,
            "policy_digest": digest,
            "hardware_bound": bool(doc_hw),
        }

    def _compute_entry_hash(self, ts: float, action: str, actor: str, details_json: str, prev_hash: str) -> str:
        msg = f"{prev_hash}|{ts:.6f}|{action}|{actor}|{details_json}".encode("utf-8")
        if self._hmac_key:
            return hmac.new(self._hmac_key, msg, hashlib.sha512).hexdigest()
        return hashlib.sha256(msg).hexdigest()

    def append_audit(
        self,
        action: str,
        actor: str,
        details: dict[str, Any],
        *,
        now: float | None = None,
    ) -> str:
        """Добавляет запись в криптографически сцепленный журнал аудита."""
        now_ts = time.time() if now is None else float(now)
        # Чтение хвоста и запись идут под одной блокировкой: иначе два процесса продолжат цепь от одной записи.
        if not self._conn.in_transaction:
            self._conn.execute("BEGIN IMMEDIATE")
        last = self._conn.execute(
            "SELECT entry_hash FROM tamper_evident_ledger ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = str(last["entry_hash"]) if last else "GENESIS"
        details_json = json.dumps(details, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        entry_hash = self._compute_entry_hash(now_ts, action, actor, details_json, prev_hash)
        self._conn.execute(
            "INSERT INTO tamper_evident_ledger (ts, action, actor, details_json, prev_hash, entry_hash) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (now_ts, action, actor, details_json, prev_hash, entry_hash),
        )
        self._conn.commit()
        return entry_hash

    def verify_audit_chain(self) -> dict[str, Any]:
        """Проверяет целостность каждой ссылки и подписи хеш-цепи аудита от начала до конца."""
        rows = self._conn.execute(
            "SELECT seq, ts, action, actor, details_json, prev_hash, entry_hash "
            "FROM tamper_evident_ledger ORDER BY seq ASC"
        ).fetchall()
        expected_prev = "GENESIS"
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return {"ok": False, "broken_seq": int(row["seq"]), "reason": "prev_hash_mismatch", "count": len(rows)}
            recomputed = self._compute_entry_hash(
                float(row["ts"]),
                str(row["action"]),
                str(row["actor"]),
                str(row["details_json"]),
                expected_prev,
            )
            if not hmac.compare_digest(str(row["entry_hash"]), recomputed):
                return {"ok": False, "broken_seq": int(row["seq"]), "reason": "entry_hash_tampered", "count": len(rows)}
            expected_prev = recomputed
        return {"ok": True, "count": len(rows), "tail_hash": expected_prev}

    def export_checkpoint(self) -> dict[str, Any]:
        """Экспортирует проверяемую контрольную точку конца журнала аудита."""
        chain = self.verify_audit_chain()
        if not chain["ok"]:
            raise VaultError("audit_tampered", f"cannot checkpoint broken ledger at seq {chain.get('broken_seq')}")
        state = self.current_state()
        return {
            "format": "padam-vault-checkpoint-v1",
            "count": chain["count"],
            "tail_hash": chain["tail_hash"],
            "epoch": state["epoch"],
            "payment_authority": state["payment_authority"],
        }

    def verify_checkpoint(self, checkpoint: dict[str, Any]) -> bool:
        """Сверяет сохранённую ранее контрольную точку как префикс текущего журнала."""
        if checkpoint.get("format") != "padam-vault-checkpoint-v1":
            raise VaultError("checkpoint_format", "unsupported vault checkpoint format")
        count = int(checkpoint.get("count", -1))
        tail_hash = str(checkpoint.get("tail_hash", ""))
        chain = self.verify_audit_chain()
        if not chain["ok"]:
            raise VaultError("audit_tampered", "audit chain verification failed")
        if count == 0:
            return tail_hash == "GENESIS"
        if count > chain["count"]:
            raise VaultError("audit_truncated", f"ledger has {chain['count']} rows, checkpoint expects >= {count}")
        row = self._conn.execute(
            "SELECT entry_hash FROM tamper_evident_ledger ORDER BY seq ASC LIMIT 1 OFFSET ?",
            (count - 1,),
        ).fetchone()
        if not row or not hmac.compare_digest(str(row["entry_hash"]), tail_hash):
            raise VaultError("checkpoint_mismatch", "checkpoint prefix hash does not match ledger history")
        return True
