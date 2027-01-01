# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Служба подписи платежей — отдельный процесс, который запускает Guard (23.12.2026).

Агент живёт в одном процессе, ключ кошелька — в другом. Агент может только попросить: «вот транзакция, вот счёт с
подписью владельца». Служба сама сверяет счёт, политику, потолки по общему реестру в базе и сто признаков
транзакции и лишь потом подписывает. Ключ в процесс агента не попадает ни на миг.

Где лежит ключ: `~/.padam/guard_signer.vault`. В Windows файл запечатан учётной записью (DPAPI): копия на чужом
компьютере не откроется. В macOS и Linux это файл с правами 0600.

Граница честно: программа с правами самого владельца может прочитать файл тем же способом, что и служба. От неё
отделяет только другая учётная запись или аппаратный кошелёк; крупные суммы держите там, а здесь — рабочий остаток.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from . import payment_gate as _pg
from ._no_window import NO_WINDOW
from .treasury_shield.signer_isolation import IpcClient, IsolationError, SignerDaemon, sanitized_subprocess_env

VAULT, STATE, POLICY = "guard_signer.vault", "guard_signer.json", "payment_policy.json"


def folder() -> Path:
    return Path(os.environ.get("PADAM_GUARD_DIR") or Path.home() / ".padam")


def _write_private(path: Path, text: str) -> None:
    """Запись через временный файл: обрыв питания не оставит половину ключа."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    try:
        from . import net_guard as _ng
        _ng.restrict_file_to_owner(path)
    except Exception:
        pass


# --- ключи -----------------------------------------------------------------------------------------------------------

def is_set_up() -> bool:
    return (folder() / VAULT).is_file()


def _seal(raw: bytes) -> str:
    if sys.platform == "win32":
        from . import hardware_seal
        return "dpapi:" + base64.b64encode(hardware_seal._dpapi_protect(raw)).decode("ascii")
    return "file:" + base64.b64encode(raw).decode("ascii")


def _open_vault() -> dict[str, bytes]:
    p = folder() / VAULT
    if p.is_symlink() or not p.is_file():
        raise IsolationError("vault_missing", "the payment key is not set up: run `padam guard setup`")
    kind, _, body = p.read_text(encoding="ascii").strip().partition(":")
    raw = base64.b64decode(body)
    if kind == "dpapi":
        from . import hardware_seal
        raw = hardware_seal._dpapi_unprotect(raw)
    elif kind != "file":
        raise IsolationError("vault_format", "unknown payment key format")
    d = json.loads(raw)
    return {k: bytes.fromhex(d[k]) for k in ("seed", "policy_key", "invoice_key")}


def setup(*, payees: list[str], per_tx_cap: int, daily_cap: int, monthly_cap: int = 0, rpc_url: str = "",
          max_tx_per_hour: int = 10) -> dict[str, Any]:
    """Создаёт ключ кошелька, ключи счетов и политики и подписанную политику. Существующий ключ не заменяет никогда."""
    if is_set_up():
        raise IsolationError("vault_exists", "the payment key already exists: it may hold money and is never replaced")
    if (folder() / POLICY).exists():
        raise IsolationError("policy_exists", f"{folder() / POLICY} already exists: move it away first")
    if not payees:
        raise IsolationError("payee", "name at least one payee: without a list of payees nothing can be paid")
    for a in payees:
        _pg.assert_pubkey(a)
    if per_tx_cap <= 0 or daily_cap < per_tx_cap:
        raise IsolationError("caps", "the per-payment cap must be positive and not above the daily cap")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    keys = {"seed": secrets.token_bytes(32), "policy_key": secrets.token_bytes(32), "invoice_key": secrets.token_bytes(32)}
    pub = Ed25519PrivateKey.from_private_bytes(keys["seed"]).public_key().public_bytes_raw()
    now = int(time.time())
    body: dict[str, Any] = {
        "allowed_destinations": sorted(set(payees)), "per_tx_cap": int(per_tx_cap), "daily_cap": int(daily_cap),
        "monthly_cap": int(monthly_cap or daily_cap * 30), "max_tx_per_hour": int(max_tx_per_hour),
        "payee_added_at": {a: now for a in sorted(set(payees))}, "epoch": 1,
    }
    if rpc_url:
        body["rpc_url"] = rpc_url
    policy = _pg.seal_policy(body, keys["policy_key"])
    _write_private(folder() / VAULT, _seal(json.dumps({k: v.hex() for k, v in keys.items()}).encode("ascii")))
    if _open_vault() != keys:                           # не читается обратно — ключа нет, и денег на нём быть не должно
        raise IsolationError("vault_write", "the payment key could not be read back; do not send money to it")
    _write_private(folder() / POLICY, json.dumps(policy, ensure_ascii=True, indent=2))
    return {"payer": _pg.b58encode(pub), "policy": str(folder() / POLICY), "payees": body["allowed_destinations"],
            "recovery": _pg.b58encode(keys["seed"] + pub)}


def sign_invoice(invoice: dict[str, Any]) -> dict[str, Any]:
    """Подпись счёта ключом владельца из хранилища. Зовётся только командой владельца с подтверждением в терминале."""
    return _pg.sign_invoice(invoice, _open_vault()["invoice_key"])


# --- служба ----------------------------------------------------------------------------------------------------------

class GuardSigner(SignerDaemon):
    """Подписант с общим реестром трат: потолки одни на службу и на встроенный шлюз и переживают перезапуск."""

    def __init__(self, memory: Any, **kw: Any):
        super().__init__(**kw)
        self.memory = memory
        self._ledger = _pg.Ledger(memory.store)

    def _spent(self, mint: str, window_s: float, now_ts: float) -> int:
        return self._ledger.committed(now_ts - window_s, mint, now_ts)

    def _count_last_hour(self, now_ts: float) -> int:
        return self._ledger.count_since(now_ts - 3600)

    def _last_signed_ts(self) -> float:
        return self._ledger.last_time()

    def _dispatch(self, req: dict[str, Any]) -> dict[str, Any]:
        action = str(req.get("action", ""))
        if action not in ("check_tx", "sign_tx"):
            return super()._dispatch(req)
        from . import agentic_shield, guard_runtime
        if not guard_runtime.is_on(self.memory):
            return {"ok": False, "code": "guard_off", "error": "Guard is off: payments are refused"}
        if agentic_shield.is_lockdown_active(self.memory):
            return {"ok": False, "code": "kill_switch", "error": "the kill switch is active: payments are refused"}
        # Политика перечитывается на каждый платёж: владелец мог убрать получателя минуту назад.
        try:
            self.policy = load_policy()
        except _pg.GateError as exc:
            return {"ok": False, "code": exc.code, "error": exc.message}
        env, invoice, verdict, refusal = self._evaluate(req)
        if refusal:
            return refusal
        if action == "check_tx":
            return {"ok": True, "allowed": True, "signed": False, "payer": self.payer_pubkey,
                    "message_sha256": env.message_sha256, "checks_passed": verdict.checks_passed}
        try:
            decision = _pg.check(self.memory, str(req.get("raw_tx", "")), invoice, policy=self.policy,
                                 invoice_key=self._invoice_key_guard.as_bytes(), payer=self.payer_pubkey)
        except _pg.GateError as exc:
            return {"ok": False, "code": exc.code, "error": exc.message}
        res = self._sign(env, invoice, verdict)
        return {**res, "signed": True, "reservation_id": decision["reservation_id"]}


def load_policy(keys: dict[str, bytes] | None = None) -> _pg.Policy:
    return _pg.Policy.load(folder() / POLICY, (keys or _open_vault())["policy_key"], require_signed=True)


def _read_state() -> dict[str, Any]:
    try:
        d = json.loads((folder() / STATE).read_text(encoding="ascii"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _client(timeout_s: float = 2.0) -> IpcClient | None:
    st = _read_state()
    if not st.get("address") or not st.get("ipc"):
        return None
    return IpcClient(str(st["address"]), ipc_secret=bytes.fromhex(str(st["ipc"])), timeout_s=timeout_s)


def status() -> dict[str, Any]:
    """Живая ли служба: спрашивается у неё самой, а не по файлу состояния."""
    base = {"running": False, "set_up": is_set_up()}
    c = _client()
    if c is None:
        return base
    try:
        r = c.status()
    except (OSError, ValueError):
        return base
    return {**base, "running": bool(r.get("ok")), "payer": r.get("payer"), "payment_authority": r.get("payment_authority"),
            "epoch": r.get("epoch"), "pid": _read_state().get("pid")}


def request(*, raw_tx: str, invoice: dict[str, Any], task_text: str = "", sign: bool = False) -> dict[str, Any]:
    c = _client(timeout_s=30.0)
    if c is None:
        return {"ok": False, "code": "signer_off", "error": "the signing service is not running"}
    try:
        return c._call({"action": "sign_tx" if sign else "check_tx", "raw_tx": raw_tx, "invoice": invoice,
                        "task_text": task_text})
    except (OSError, ValueError) as exc:
        return {"ok": False, "code": "signer_unreachable", "error": type(exc).__name__}


def ensure_running(memory: Any, *, wait_s: float = 8.0) -> bool:
    """Поднимает службу, если ключ и политика есть, а процесса нет. Без ключа ничего не делает."""
    path = str(getattr(memory.store, "path", "") or "")
    if path in ("", ":memory:") or not is_set_up() or not (folder() / POLICY).is_file():
        return False
    if status()["running"]:
        return True
    cmd = [sys.executable, "-m", "padam.signer_service", "--db", path, "--user", str(memory.user_id)]
    env = sanitized_subprocess_env()
    env["PYTHONPATH"] = os.pathsep.join([str(Path(__file__).resolve().parents[1]), env.get("PYTHONPATH", "")]).rstrip(os.pathsep)
    kw: dict[str, Any] = dict(NO_WINDOW) if os.name == "nt" else {"start_new_session": True}
    subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)
    end = time.monotonic() + wait_s
    while time.monotonic() < end:
        if status()["running"]:
            return True
        time.sleep(0.15)
    return False


def stop() -> bool:
    """Просит службу завершиться: она выходит, когда её файл состояния исчезает."""
    p = folder() / STATE
    if not p.exists():
        return False
    p.replace(p.with_name(STATE + ".stopped"))
    return True


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="padam.signer_service")
    ap.add_argument("--db", required=True)
    ap.add_argument("--user", default="default")
    a = ap.parse_args(argv)
    from .memory import Memory
    from .store import Store
    keys = _open_vault()
    policy = load_policy(keys)
    if status()["running"]:
        return 0
    memory = Memory(user_id=a.user, store=Store(a.db))
    ipc = secrets.token_bytes(32)
    daemon = GuardSigner(memory, signer_seed32=keys["seed"], ipc_secret=ipc, policy=policy, invoice_key=keys["invoice_key"])
    keys.clear()
    address = daemon.start()
    state = folder() / STATE
    _write_private(state, json.dumps({"address": address, "pid": os.getpid(), "ipc": ipc.hex(),
                                      "payer": daemon.payer_pubkey, "started_at": int(time.time())}))
    try:
        while _read_state().get("pid") == os.getpid():     # чужой файл или его нет — служба больше не нужна
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        daemon.stop()
        memory.store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
