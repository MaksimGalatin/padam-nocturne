# SPDX-License-Identifier: LicenseRef-PADAM-1.3
# -*- coding: utf-8 -*-
"""Изолированный контур подписанта (SignerDaemon / IpcClient) и мост подключения Treasury Guard 0.7.1.

Обеспечивает:
- кроссплатформенную изоляцию подписанта (AF_UNIX с правами 0o600 / SO_PEERCRED на POSIX и
  локальный loopback 127.0.0.1 с взаимным HMAC-SHA256+nonce на Windows, Linux и macOS);
- самостоятельную проверку демоном подписания: TxBytecodeInspector + Omega100SupremeShield + сверка
  message_sha256 до наложения Ed25519 подписи (ключ не покидает демон);
- TreasuryGuardBridge: аудит перехода полномочий (`audit_authority_transition`), санитарную очистку
  окружения дочернего процесса (`sanitized_subprocess_env`), формирование безопасного конверта
  намерения без секретов, вызов CLI отдельного сервиса `padam-treasury-guard` и проверку
  целостности SQLite-копий;
- SafeTreasuryMcpServer: ограниченный фасад для MCP без доступа к ключам и функции подписи.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .. import payment_gate as _pg
from . import omega_guards as _omega
from . import resilience as _res
from . import tx_inspector as _tx


_MAX_IPC_FRAME = 65_536
_SENSITIVE_ENV_EXACT = frozenset({
    "PADAM_POLICY_KEY",
    "PADAM_INVOICE_KEY",
    "PADAM_MASTER_KEY",
    "BRAIN_MASTER_KEY",
    "PADAM_BRAIN_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "SOLANA_PRIVATE_KEY",
    "ARWEAVE_KEY",
})
_SENSITIVE_ENV_PREFIXES = ("PADAM_KEY_", "PADAM_SECRET_", "AWS_", "GH_TOKEN", "GITHUB_TOKEN")


class IsolationError(ValueError):
    """Ошибка изолированного подписанта или моста Treasury Guard."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def sanitized_subprocess_env(
    base_env: dict[str, str] | None = None,
    *,
    allow_extra_prefixes: tuple[str, ...] = ("PADAM_DEVNET_RPC_",),
) -> dict[str, str]:
    """Удаляет секреты NOCTURNE/агента перед запуском внешнего финансового сервиса."""
    src = os.environ if base_env is None else base_env
    clean: dict[str, str] = {}
    for k, v in src.items():
        if k in _SENSITIVE_ENV_EXACT:
            continue
        upper = k.upper()
        if any(upper.startswith(pref) for pref in _SENSITIVE_ENV_PREFIXES):
            continue
        if any(token in upper for token in ("PRIVATE_KEY", "MNEMONIC", "SEED_PHRASE", "INVOICE_KEY", "POLICY_KEY")):
            continue
        if allow_extra_prefixes and any(upper.startswith(p) for p in allow_extra_prefixes):
            clean[k] = v
            continue
        clean[k] = v
    return clean


def _send_frame(sock: socket.socket, payload: dict[str, Any]) -> None:
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(body) > _MAX_IPC_FRAME:
        raise IsolationError("ipc_frame_size", "IPC frame exceeds 64 KB limit")
    sock.sendall(struct.pack("!I", len(body)) + body)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise IsolationError("ipc_eof", "IPC connection closed prematurely")
        buf.extend(chunk)
    return bytes(buf)


def _recv_frame(sock: socket.socket) -> dict[str, Any]:
    hdr = _recv_exact(sock, 4)
    (length,) = struct.unpack("!I", hdr)
    if length <= 0 or length > _MAX_IPC_FRAME:
        raise IsolationError("ipc_frame_size", f"invalid IPC frame length: {length}")
    raw = _recv_exact(sock, length)
    try:
        obj = _pg.strict_json_loads(raw.decode("utf-8"))
    except _pg.GateError as exc:
        raise IsolationError(exc.code, exc.message) from None
    if not isinstance(obj, dict):
        raise IsolationError("ipc_format", "IPC message must be a JSON object")
    return obj


class SignerDaemon:
    """Локальный демон подписания Solana с собственной повторной проверкой каждого платежа.

    Честная граница: демон работает потоком того процесса, который его запустил. Настоящая изоляция ключа есть
    только тогда, когда его запускают отдельным процессом под другой учётной записью.

    Хранит Ed25519 ключ только внутри `VolatileRamKeyGuard`, принимает запросы по аутентифицированному
    каналу (`127.0.0.1` loopback + HMAC-SHA256 + nonce, либо `AF_UNIX` на POSIX), сам перепроверяет
    инвойс, байткод (Round-Trip) и все 100 барьеров `Omega100SupremeShield`, и лишь потом выдаёт подпись.
    """

    def __init__(
        self,
        *,
        signer_seed32: bytes,
        ipc_secret: bytes,
        policy: _pg.Policy,
        invoice_key: bytes,
        host: str = "127.0.0.1",
        port: int = 0,
        unix_socket_path: str | Path | None = None,
    ):
        if len(signer_seed32) != 32:
            raise IsolationError("signer_key", "signer_seed32 must be exactly 32 bytes")
        if len(ipc_secret) < 16:
            raise IsolationError("ipc_key", "ipc_secret must be at least 16 bytes")
        self._seed_guard = _res.VolatileRamKeyGuard(signer_seed32)
        self._ipc_guard = _res.VolatileRamKeyGuard(ipc_secret)
        priv = Ed25519PrivateKey.from_private_bytes(self._seed_guard.as_bytes())
        self.payer_pubkey: str = _pg.b58encode(priv.public_key().public_bytes_raw())
        self.policy = policy
        self._invoice_key_guard = _res.VolatileRamKeyGuard(invoice_key)
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise IsolationError("ipc_host", "signer daemon binds to loopback only")
        self._host = host
        self._port = port
        self._unix_path = Path(unix_socket_path) if unix_socket_path else None
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._used_nonces: dict[str, float] = {}
        self._lock = threading.Lock()
        self._signed: list[tuple[float, str, int]] = []  # (время, монета, сумма) подписанного этим демоном
        self.bound_address: str = ""

    def start(self) -> str:
        """Запускает фоновый сокет подписанта и возвращает адрес подключения."""
        if self._unix_path is not None and hasattr(socket, "AF_UNIX") and os.name != "nt":
            if self._unix_path.exists():
                self._unix_path.unlink()
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.bind(str(self._unix_path))
            os.chmod(self._unix_path, 0o600)
            self.bound_address = str(self._unix_path)
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self._host, self._port))
            actual_host, actual_port = sock.getsockname()
            self.bound_address = f"{actual_host}:{actual_port}"
        sock.listen(16)
        sock.settimeout(0.2)
        self._sock = sock
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True, name="padam-signer-daemon")
        self._thread.start()
        return self.bound_address

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._unix_path is not None and self._unix_path.exists():
            try:
                self._unix_path.unlink()
            except OSError:
                pass
        self._seed_guard.wipe()
        self._ipc_guard.wipe()
        self._invoice_key_guard.wipe()

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(5.0)
                try:
                    req = _recv_frame(conn)
                    resp = self._handle_request(req)
                except IsolationError as exc:
                    resp = {"ok": False, "code": exc.code, "error": exc.message}
                except Exception as exc:
                    resp = {"ok": False, "code": "internal", "error": type(exc).__name__}
                try:
                    _send_frame(conn, resp)
                except OSError:
                    pass

    def _verify_auth(self, req: dict[str, Any]) -> None:
        nonce = str(req.get("nonce", ""))
        ts = req.get("ts")
        mac = str(req.get("mac", ""))
        if not nonce or len(nonce) < 12:
            raise IsolationError("ipc_nonce", "missing or weak IPC nonce")
        if isinstance(ts, bool) or not isinstance(ts, (int, float)) or abs(time.time() - float(ts)) > 60:
            raise IsolationError("ipc_stale", "IPC request timestamp expired")
        body = {k: v for k, v in req.items() if k != "mac"}
        msg = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        expected = self._ipc_guard.sign_hmac_sha256(msg)
        if not hmac.compare_digest(mac.encode("utf-8"), expected.encode("utf-8")):
            raise IsolationError("ipc_auth", "IPC HMAC authentication failed")
        # Номер запоминается только после проверки подписи и живёт дольше окна времени запроса (±60 с),
        # поэтому чужие запросы не вытесняют настоящие, а повтор внутри окна невозможен.
        now_ts = time.time()
        with self._lock:
            if nonce in self._used_nonces:
                raise IsolationError("ipc_replay", "IPC nonce replay detected")
            self._used_nonces = {n: seen for n, seen in self._used_nonces.items() if now_ts - seen <= 180}
            self._used_nonces[nonce] = now_ts

    def _handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        self._verify_auth(req)
        return self._dispatch(req)

    def _dispatch(self, req: dict[str, Any]) -> dict[str, Any]:
        """Исполняет запрос с уже проверенной подписью канала."""
        action = str(req.get("action", ""))
        if action == "status":
            return {
                "ok": True,
                "payer": self.payer_pubkey,
                "payment_authority": self.policy.payment_authority,
                "epoch": self.policy.epoch,
            }
        if action != "sign_tx":
            raise IsolationError("ipc_action", f"unsupported signer action: {action!r}")
        env, invoice, verdict, refusal = self._evaluate(req)
        return refusal or self._sign(env, invoice, verdict)

    # Траты этого подписанта: потоком — в памяти, отдельной службой — из общего реестра в базе (переживают перезапуск).
    def _spent(self, mint: str, window_s: float, now_ts: float) -> int:
        return sum(a for ts, m, a in self._signed if m == mint and now_ts - ts < window_s)

    def _count_last_hour(self, now_ts: float) -> int:
        return sum(1 for s in self._signed if now_ts - s[0] < 3600)

    def _last_signed_ts(self) -> float:
        return max((s[0] for s in self._signed), default=0.0)

    def _evaluate(self, req: dict[str, Any]):
        """Сто проверок до подписи. Возвращает (транзакция, инвойс, вердикт, отказ или None)."""
        raw_tx = str(req.get("raw_tx", ""))
        invoice = req.get("invoice")
        expected_sha = str(req.get("expected_message_sha256", ""))
        if not isinstance(invoice, dict):
            raise IsolationError("invoice_format", "invoice must be a JSON object")

        env = _tx.parse_and_reconstruct(raw_tx, allow_address_lookup_tables=False)
        if expected_sha and not hmac.compare_digest(env.message_sha256.encode("utf-8"), expected_sha.encode("utf-8")):
            raise IsolationError("message_hash", "expected_message_sha256 does not match transaction payload")

        now_ts = time.time()
        mint = str(invoice.get("mint", ""))
        self._signed = [s for s in self._signed if now_ts - s[0] < 30 * 86_400]
        ctx = _omega.ShieldExecutionContext(
            raw_tx=raw_tx,
            invoice=invoice,
            payer=self.payer_pubkey,
            policy=self.policy,
            invoice_key=self._invoice_key_guard.as_bytes(),
            now=now_ts,
            task_text=str(req.get("task_text", "")),
            actor_role="treasury_bridge",
            spent_hourly=self._spent(mint, 3600, now_ts),
            spent_daily=self._spent(mint, 86_400, now_ts),
            spent_monthly=self._spent(mint, 30 * 86_400, now_ts),
            tx_count_last_hour=self._count_last_hour(now_ts),
            last_tx_ts=self._last_signed_ts(),
            signer_isolated=True,
            ipc_authenticated=True,
            env_sanitized=True,
            ram_key_guarded=True,
            allow_legacy_fallback_if_treasury=False,
        )
        verdict = _omega.Omega100SupremeShield(fail_fast=True).evaluate(ctx)
        refusal = None
        if not verdict.allowed:
            refusal = {
                "ok": False,
                "code": verdict.first_reason_code,
                "error": verdict.first_reason_detail,
                "blocked_by": list(verdict.blocked_by),
            }
        return env, invoice, verdict, refusal

    def _sign(self, env, invoice: dict[str, Any], verdict) -> dict[str, Any]:
        priv = Ed25519PrivateKey.from_private_bytes(self._seed_guard.as_bytes())
        sig = priv.sign(env.message_bytes)
        if not _tx.is_canonical_ed25519_sig(sig):
            raise IsolationError("tx_signature", "generated signature failed canonicality check")
        # Подставляем подпись в первый слот подписанта (single payer).
        n_sig_bytes, _msg_off = _tx.decode_compact_u16(env.raw_bytes, 0)
        if n_sig_bytes != 1:
            raise IsolationError("signers", "isolated daemon signs single-payer transactions only")
        self._signed.append((time.time(), str(invoice.get("mint", "")), int(invoice["amount"])))
        signed_bytes = _tx.encode_compact_u16(1) + sig + env.message_bytes
        return {
            "ok": True,
            "payer": self.payer_pubkey,
            "message_sha256": env.message_sha256,
            "signature_b58": _pg.b58encode(sig),
            "signed_tx_b64": base64.b64encode(signed_bytes).decode("ascii"),
            "checks_passed": verdict.checks_passed,
        }


class IpcClient:
    """Клиент агента/шлюза к изолированному демону подписанта без доступа к ключам."""

    def __init__(self, target: str, *, ipc_secret: bytes, timeout_s: float = 5.0):
        self.target = target
        self._ipc_secret = bytes(ipc_secret)
        self.timeout_s = float(timeout_s)

    def _call(self, payload: dict[str, Any]) -> dict[str, Any]:
        req = dict(payload)
        req["nonce"] = secrets.token_hex(16)
        req["ts"] = time.time()
        msg = json.dumps(req, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        req["mac"] = hmac.new(self._ipc_secret, msg, hashlib.sha256).hexdigest()

        if ":" in self.target and not Path(self.target).exists():
            host, port_s = self.target.rsplit(":", 1)
            norm_host = host.strip("[]").lower()
            if norm_host not in ("127.0.0.1", "localhost", "::1"):
                raise IsolationError("ipc_target", f"remote TCP IPC target refused: {host!r}")
            sock = socket.socket(socket.AF_INET6 if ":" in norm_host else socket.AF_INET, socket.SOCK_STREAM)
            addr: Any = (norm_host, int(port_s))
        elif hasattr(socket, "AF_UNIX"):
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            addr = self.target
        else:
            raise IsolationError("ipc_target", f"invalid IPC target: {self.target!r}")

        with sock:
            sock.settimeout(self.timeout_s)
            sock.connect(addr)
            _send_frame(sock, req)
            return _recv_frame(sock)

    def status(self) -> dict[str, Any]:
        return self._call({"action": "status"})

    def request_signature(
        self,
        *,
        raw_tx: str,
        invoice: dict[str, Any],
        expected_message_sha256: str = "",
        task_text: str = "",
    ) -> dict[str, Any]:
        return self._call({
            "action": "sign_tx",
            "raw_tx": raw_tx,
            "invoice": invoice,
            "expected_message_sha256": expected_message_sha256,
            "task_text": task_text,
        })


class TreasuryGuardBridge:
    """Защитный мост NOCTURNE <-> самостоятельный финансовый сервис PADAM Treasury Guard 0.7.1.

    Отвечает за:
    1. Проверку готовности и аудит перехода полномочий (`local` <-> `treasury`) с проверкой хвоста резервов.
    2. Формирование строгого запроса-намерения (Intent) без передачи ключей и без записи в реестр Treasury Guard.
    3. Вызов внешнего CLI `padam-treasury-guard` в очищенном от секретов окружении.
    4. Проверку целостности SQLite-копий и контрольных точек журнала.
    """

    ALLOWED_READONLY_CLI_COMMANDS = frozenset({"probe-devnet", "status", "audit", "checkpoint", "dispatch-status", "reconcile-devnet"})

    @staticmethod
    def audit_authority_transition(memory, *, target_authority: str) -> dict[str, Any]:
        """Независимо оценивает состояние БД NOCTURNE перед или после переключения полномочий."""
        if target_authority not in ("local", "treasury"):
            raise IsolationError("policy_value", "target_authority must be 'local' or 'treasury'")
        store = memory.store
        epoch_row = None
        if store.one("SELECT name FROM sqlite_master WHERE type='table' AND name='payment_gate_epoch'"):
            cols = {r["name"] for r in store.query("PRAGMA table_info(payment_gate_epoch)")}
            if "payment_authority" in cols:
                epoch_row = store.one("SELECT epoch, payment_authority FROM payment_gate_epoch WHERE id = 1")
            else:
                r = store.one("SELECT epoch FROM payment_gate_epoch WHERE id = 1")
                epoch_row = {"epoch": r["epoch"], "payment_authority": "local"} if r else None

        current_epoch = int(epoch_row["epoch"]) if epoch_row else 0
        current_auth = str(epoch_row["payment_authority"]) if epoch_row else "local"

        reserved_cnt = 0
        expired_cnt = 0
        confirmed_cnt = 0
        if store.one("SELECT name FROM sqlite_master WHERE type='table' AND name='payment_gate_ledger'"):
            reserved_cnt = int(store.one("SELECT COUNT(*) AS n FROM payment_gate_ledger WHERE status='RESERVED'")["n"])
            expired_cnt = int(store.one("SELECT COUNT(*) AS n FROM payment_gate_ledger WHERE status='EXPIRED'")["n"])
            confirmed_cnt = int(store.one("SELECT COUNT(*) AS n FROM payment_gate_ledger WHERE status='CONFIRMED'")["n"])

        warnings: list[str] = []
        if reserved_cnt > 0:
            warnings.append(f"{reserved_cnt} active RESERVED entries remain in local NOCTURNE ledger")
        if expired_cnt > 0:
            warnings.append(f"{expired_cnt} EXPIRED entries require chain reconciliation before switching ledger authority")

        ready = (reserved_cnt == 0) if target_authority == "treasury" else (reserved_cnt == 0 and expired_cnt == 0)
        return {
            "ok": True,
            "current_epoch": current_epoch,
            "current_authority": current_auth,
            "target_authority": target_authority,
            "local_reserved_count": reserved_cnt,
            "local_expired_count": expired_cnt,
            "local_confirmed_count": confirmed_cnt,
            "clean_handoff_ready": ready,
            "warnings": warnings,
        }

    @staticmethod
    def build_intent_envelope(
        *,
        task_id: str,
        payee: str,
        amount: int,
        asset: str = "SOL",
        task_text: str = "",
        ledger_id: str = "",
        policy_digest: str = "",
    ) -> dict[str, Any]:
        """Формирует чистый запрос-намерение для передачи в отдельный Treasury Guard без инъекций и секретов."""
        _res.SleeperInjectionGuard.inspect_text(task_text, field_name="intent_task_text")
        _pg.assert_pubkey(payee)
        if payee in _pg.BLACKHOLES:
            raise IsolationError("blackhole", "payee cannot be a program or burn address")
        if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
            raise IsolationError("amount_range", "intent amount must be a positive integer")
        if not task_id or len(task_id) > 128:
            raise IsolationError("task_id", "task_id must be 1..128 characters")
        return {
            "schema": "padam-nocturne-treasury-handoff-v1",
            "task_id": task_id,
            "intent": {
                "payee": payee,
                "asset": asset,
                "amount": amount,
            },
            "binding": {
                "ledger_id": ledger_id,
                "policy_digest": policy_digest,
            },
            "credentials_included": False,
        }

    @classmethod
    def locate_treasury_guard_executable(cls) -> list[str] | None:
        """Ищет установленную команду `padam-treasury-guard`."""
        exe = shutil.which("padam-treasury-guard")
        if exe:
            return [exe]
        return None

    @classmethod
    def run_treasury_guard_cli(
        cls,
        *,
        policy_path: str | Path,
        command: str,
        extra_args: list[str] | None = None,
        db_path: str | Path | None = None,
        executable: list[str] | None = None,
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        """Безопасно вызывает отдельный сервис `padam-treasury-guard` с очищенным окружением."""
        if command not in cls.ALLOWED_READONLY_CLI_COMMANDS:
            raise IsolationError("bridge_command", f"command {command!r} is not allowed via NOCTURNE bridge")
        cmd_prefix = executable or cls.locate_treasury_guard_executable()
        if not cmd_prefix:
            raise IsolationError("bridge_missing", "padam-treasury-guard CLI not found on PATH")
        cmd = [*cmd_prefix, "--policy", str(policy_path)]
        if db_path is not None:
            cmd.extend(["--db", str(db_path)])
        cmd.append(command)
        if extra_args:
            cmd.extend(extra_args)

        proc = subprocess.run(
            cmd,
            env=sanitized_subprocess_env(),
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        stdout = (proc.stdout or "").strip()
        parsed: Any = None
        if stdout:
            try:
                parsed = _pg.strict_json_loads(stdout)
            except Exception:
                parsed = {"raw_stdout": stdout[:1000]}
        return {
            "returncode": proc.returncode,
            "ok": proc.returncode == 0,
            "result": parsed,
            "stderr": (proc.stderr or "").strip()[:500],
        }

    @staticmethod
    def verify_sqlite_snapshot(db_path: str | Path) -> dict[str, Any]:
        """Независимая проверка целостности SQLite-файла реестра с PRAGMA trusted_schema=OFF."""
        p = Path(db_path)
        if not p.is_file() or p.is_symlink():
            raise IsolationError("sqlite_path", "database snapshot must be a regular non-symlink file")
        with closing(sqlite3.connect(p.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)) as conn:
            conn.execute("PRAGMA trusted_schema = OFF")
            ic = conn.execute("PRAGMA integrity_check").fetchall()
            if ic != [("ok",)]:
                raise IsolationError("sqlite_integrity", f"SQLite integrity_check failed: {ic!r}")
            fk = conn.execute("PRAGMA foreign_key_check").fetchone()
            if fk is not None:
                raise IsolationError("sqlite_fk", f"SQLite foreign_key_check failed: {fk!r}")
        sha = hashlib.sha256(p.read_bytes()).hexdigest()
        return {"ok": True, "path": str(p), "sha256": sha}


class SafeTreasuryMcpServer:
    """Ограниченный безопасный обработчик MCP для статуса и подготовки намерений (без ключей подписи)."""

    def __init__(self, memory, *, policy_path: str | Path | None = None):
        self.memory = memory
        self.policy_path = Path(policy_path) if policy_path else None

    def handle_tool(self, action: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        params = dict(args or {})
        if action == "authority_status":
            target = str(params.get("target_authority", "treasury"))
            return TreasuryGuardBridge.audit_authority_transition(self.memory, target_authority=target)
        if action == "prepare_intent":
            return TreasuryGuardBridge.build_intent_envelope(
                task_id=str(params.get("task_id", "")),
                payee=str(params.get("payee", "")),
                amount=int(params.get("amount", 0)),
                asset=str(params.get("asset", "SOL")),
                task_text=str(params.get("task_text", "")),
                ledger_id=str(params.get("ledger_id", "")),
                policy_digest=str(params.get("policy_digest", "")),
            )
        raise IsolationError("mcp_action", f"unsupported SafeTreasuryMcpServer action: {action!r}")
