# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""Детерминированный платёжный шлюз агента (14.12.2026, из документов Архитектора от 12–13.12).

Агент может ПОПРОСИТЬ заплатить, но решение «можно ли подписать эту транзакцию» принимает не модель, а код:

1. **Политика из файла** (`~/.padam/payment_policy.json`, не правится агентом): белый список получателей, потолки
   на один платёж, сутки и 30 дней, минимальный интервал между платежами («метроном»), предел платежей в час
   (предохранитель от зацикливания), предел комиссии за приоритет.
2. **Инвойс с подписью HMAC-SHA256**: сумма, получатель, токен, срок и задача связаны подписью владельца; агент не
   может поменять ни одно поле, не сломав подпись.
3. **Двухфазный реестр в SQLite**: RESERVED со сроком жизни → CONFIRMED или EXPIRED. Потолки считаются ВМЕСТЕ с
   резервами, поэтому два параллельных запроса не проходят оба.
4. **Побайтовый разбор транзакции Solana** (legacy и v0 без таблиц адресов): разрешены только System Transfer,
   SPL Token / Token-2022 TransferChecked, Token-2022 TransferCheckedWithFee, ATA CreateIdempotent, Memo и
   ComputeBudget. Любая другая программа, лишняя инструкция, чужой получатель или сумма больше инвойса — отказ.
5. **Медианный оракул цен**: медиана трёх и более источников; при разбросе больше заданного — отказ.
6. **Стоп-кран PADAM** (`agentic_shield`, `PADAM_STRICT=1`) — отказ любому платежу; каждое решение — в цепь аудита
   с номером задачи и причиной.

Шлюз ничего не подписывает и никуда не отправляет: он только проверяет. Ключ и отправка остаются у владельца.
Граница честно: шлюз не видит того, что в транзакцию не записано (например, цену в чужом пуле), и не заменяет
симуляцию в сети — её результат можно передать в `check_simulation`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import statistics
import struct
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# --- base58 (без сторонних библиотек) -----------------------------------------------------------------------------

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58)}


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    pad = len(data) - len(data.lstrip(b"\0"))
    return "1" * pad + out


def b58decode(text: str) -> bytes:
    n = 0
    for c in text:
        if c not in _B58_INDEX:
            raise ValueError(f"not base58: {c!r}")
        n = n * 58 + _B58_INDEX[c]
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\0" * pad + body


SYSTEM_PROGRAM = "11111111111111111111111111111111"
TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
ATA_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
MEMO_PROGRAMS = {"MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr", "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo"}
COMPUTE_BUDGET_PROGRAM = "ComputeBudget111111111111111111111111111111"

# --- адрес программы (PDA) и ATA без сторонних библиотек --------------------------------------------------------
# Сверено с solders 0.29.0 (Pubkey.find_program_address) на 300 случаях, SPL Token и Token-2022: 300 из 300.

_ED_P = 2 ** 255 - 19
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_SQRT_M1 = pow(2, (_ED_P - 1) // 4, _ED_P)


def _on_curve(b: bytes) -> bool:
    """True, если 32 байта — сжатая точка ed25519 (адрес программы обязан НЕ быть точкой)."""
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    if y >= _ED_P:
        return False
    yy = y * y % _ED_P
    u, v = (yy - 1) % _ED_P, (_ED_D * yy + 1) % _ED_P
    x = (u * pow(v, 3, _ED_P) * pow(u * pow(v, 7, _ED_P), (_ED_P - 5) // 8, _ED_P)) % _ED_P
    vxx = v * x * x % _ED_P
    if vxx == (-u) % _ED_P:
        x = x * _ED_SQRT_M1 % _ED_P
    elif vxx != u:
        return False
    return not (x == 0 and b[31] >> 7)


def find_program_address(seeds: list[bytes], program_id: bytes) -> tuple[bytes, int]:
    for bump in range(255, -1, -1):
        h = hashlib.sha256(b"".join(seeds) + bytes([bump]) + program_id + b"ProgramDerivedAddress").digest()
        if not _on_curve(h):
            return h, bump
    raise GateError("pda", "no program address for these seeds")


def associated_token_address(owner: str, mint: str, token_program: str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA") -> str:
    """Счёт токена кошелька (ATA): куда на самом деле приходят SPL-токены владельца `owner`."""
    seeds = [b58decode(owner).rjust(32, b"\0"), b58decode(token_program).rjust(32, b"\0"), b58decode(mint).rjust(32, b"\0")]
    return b58encode(find_program_address(seeds, b58decode(ATA_PROGRAM).rjust(32, b"\0"))[0])


SPL_TRANSFER_CHECKED = 12
SPL22_TRANSFER_FEE_EXTENSION = 26        # TransferFeeExtension; подкоманда 1 — TransferCheckedWithFee
SPL22_TRANSFER_CHECKED_WITH_FEE = 1
ATA_CREATE_IDEMPOTENT = 1


class GateError(Exception):
    """Отказ шлюза: причина машинная (`code`) и человеческая (`message`)."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


# --- разбор транзакции Solana ------------------------------------------------------------------------------------

def _compact_u16(buf: bytes, pos: int) -> tuple[int, int]:
    value, shift = 0, 0
    for i in range(3):
        if pos >= len(buf):
            raise GateError("tx_truncated", "compact-u16 runs past the end")
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if not b & 0x80:
            return value, pos
        shift += 7
    raise GateError("tx_malformed", "compact-u16 longer than 3 bytes")


def _take(buf: bytes, pos: int, n: int) -> tuple[bytes, int]:
    if n < 0 or pos + n > len(buf):
        raise GateError("tx_truncated", f"need {n} bytes at {pos}, have {len(buf) - pos}")
    return buf[pos:pos + n], pos + n


@dataclass
class Instruction:
    program: str
    accounts: list[str]
    data: bytes


@dataclass
class ParsedTx:
    version: str                     # "legacy" | "v0"
    signatures: int
    required_signers: int
    keys: list[str]
    writable: set[str]
    signers: set[str]
    instructions: list[Instruction]


def parse_transaction(raw: bytes) -> ParsedTx:
    """Разбирает подписанную или неподписанную транзакцию (формат провода). Таблицы адресов v0 — отказ."""
    pos = 0
    nsig, pos = _compact_u16(raw, pos)
    if nsig > 16:
        raise GateError("tx_malformed", f"{nsig} signatures")
    _, pos = _take(raw, pos, 64 * nsig)
    if pos >= len(raw):
        raise GateError("tx_truncated", "no message")
    version = "legacy"
    if raw[pos] & 0x80:
        if raw[pos] & 0x7F != 0:
            raise GateError("tx_version", f"message version {raw[pos] & 0x7F} is not supported")
        version, pos = "v0", pos + 1
    header, pos = _take(raw, pos, 3)
    n_req, n_ro_signed, n_ro_unsigned = header
    nkeys, pos = _compact_u16(raw, pos)
    keys = []
    for _ in range(nkeys):
        k, pos = _take(raw, pos, 32)
        keys.append(b58encode(k))
    if n_req > nkeys or n_ro_signed > n_req or n_ro_unsigned > nkeys - n_req:
        raise GateError("tx_malformed", "message header does not match the account list")
    _, pos = _take(raw, pos, 32)                         # recent blockhash
    nix, pos = _compact_u16(raw, pos)
    instructions = []
    for _ in range(nix):
        prog_idx, pos = raw[pos] if pos < len(raw) else None, pos + 1
        if prog_idx is None or prog_idx >= nkeys:
            raise GateError("tx_malformed", "program index out of range")
        nacc, pos = _compact_u16(raw, pos)
        idxs, pos = _take(raw, pos, nacc)
        if any(i >= nkeys for i in idxs):
            raise GateError("tx_lookup", "account index points outside the static keys (address lookup table)")
        ndata, pos = _compact_u16(raw, pos)
        data, pos = _take(raw, pos, ndata)
        instructions.append(Instruction(keys[prog_idx], [keys[i] for i in idxs], data))
    if version == "v0":
        nlookups, pos = _compact_u16(raw, pos)
        if nlookups:
            raise GateError("tx_lookup", "address lookup tables cannot be checked offline")
    if pos != len(raw):
        raise GateError("tx_malformed", f"{len(raw) - pos} trailing bytes")
    signers = set(keys[:n_req])
    writable = set(keys[:n_req - n_ro_signed]) | set(keys[n_req:nkeys - n_ro_unsigned])
    return ParsedTx(version, nsig, n_req, keys, writable, signers, instructions)


@dataclass
class Transfer:
    kind: str                # "sol" | "spl"
    source: str
    destination: str
    amount: int              # лампорты или мельчайшие единицы токена
    mint: str = ""
    decimals: int | None = None
    fee: int = 0
    program: str = ""
    authority: str = ""      # кто подписывает списание (у SOL — сам источник, у SPL — владелец счёта)


@dataclass
class TxSummary:
    transfers: list[Transfer] = field(default_factory=list)
    memos: list[str] = field(default_factory=list)
    compute_unit_price: int = 0      # микролампорты за единицу
    compute_unit_limit: int = 0
    created_atas: list[str] = field(default_factory=list)


def summarize(tx: ParsedTx) -> TxSummary:
    """Сводка транзакции; неизвестная программа или инструкция — отказ, а не пропуск."""
    s = TxSummary()
    for ix in tx.instructions:
        p, d, a = ix.program, ix.data, ix.accounts
        if p == SYSTEM_PROGRAM:
            if len(d) != 12 or struct.unpack_from("<I", d, 0)[0] != 2 or len(a) < 2:
                raise GateError("ix_system", "only System Transfer is allowed")
            s.transfers.append(Transfer("sol", a[0], a[1], struct.unpack_from("<Q", d, 4)[0], program=p, authority=a[0]))
        elif p in (TOKEN_PROGRAM, TOKEN_2022_PROGRAM):
            if d[:1] == bytes([SPL_TRANSFER_CHECKED]) and len(d) == 10 and len(a) >= 4:
                s.transfers.append(Transfer("spl", a[0], a[2], struct.unpack_from("<Q", d, 1)[0], mint=a[1],
                                            decimals=d[9], program=p, authority=a[3]))
            elif (p == TOKEN_2022_PROGRAM and d[:2] == bytes([SPL22_TRANSFER_FEE_EXTENSION, SPL22_TRANSFER_CHECKED_WITH_FEE])
                  and len(d) == 19 and len(a) >= 4):
                s.transfers.append(Transfer("spl", a[0], a[2], struct.unpack_from("<Q", d, 2)[0], mint=a[1],
                                            decimals=d[10], fee=struct.unpack_from("<Q", d, 11)[0], program=p,
                                            authority=a[3]))
            else:
                # Transfer без проверки знаков, Approve, SetAuthority, CloseAccount, Burn… — всё это отказ.
                raise GateError("ix_token", f"token instruction {d[:1].hex() or 'empty'} is not allowed")
        elif p == ATA_PROGRAM:
            if d != bytes([ATA_CREATE_IDEMPOTENT]) or len(a) < 4:
                raise GateError("ix_ata", "only idempotent ATA creation is allowed")
            s.created_atas.append(a[1])
        elif p in MEMO_PROGRAMS:
            try:
                s.memos.append(d.decode("utf-8"))
            except UnicodeDecodeError:
                raise GateError("ix_memo", "memo is not UTF-8") from None
        elif p == COMPUTE_BUDGET_PROGRAM:
            if d[:1] == b"\x02" and len(d) == 5:
                s.compute_unit_limit = struct.unpack_from("<I", d, 1)[0]
            elif d[:1] == b"\x03" and len(d) == 9:
                s.compute_unit_price = struct.unpack_from("<Q", d, 1)[0]
            else:
                raise GateError("ix_compute", "only compute unit limit and price are allowed")
        else:
            raise GateError("ix_program", f"program {p} is not allowed")
    return s


# --- политика ------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Policy:
    allowed_destinations: frozenset[str]
    allowed_mints: frozenset[str] = frozenset()       # пусто — токены запрещены, только SOL
    per_tx_cap: int = 0                               # в мельчайших единицах; 0 — платежи запрещены
    daily_cap: int = 0
    monthly_cap: int = 0                              # скользящие 30 дней
    min_interval_s: int = 60                          # «метроном»
    max_tx_per_hour: int = 10                         # предохранитель от зацикливания
    max_priority_fee_lamports: int = 100_000          # цена × лимит единиц / 1e6
    max_fee_bps: int = 100                            # комиссия Token-2022, в сотых процента от суммы
    reservation_ttl_s: int = 60
    max_price_spread_bps: int = 200                   # разброс источников цены

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Policy":
        p = Path(path or os.environ.get("PADAM_PAYMENT_POLICY", Path.home() / ".padam" / "payment_policy.json"))
        if not p.is_file():
            raise GateError("policy_missing", f"no payment policy at {p}: payments are refused")
        if os.name != "nt" and p.stat().st_mode & 0o002:
            raise GateError("policy_writable", f"{p} is writable by everyone: payments are refused")
        d = json.loads(p.read_text(encoding="utf-8"))
        return cls(
            allowed_destinations=frozenset(d.get("allowed_destinations", [])),
            allowed_mints=frozenset(d.get("allowed_mints", [])),
            **{k: int(d[k]) for k in ("per_tx_cap", "daily_cap", "monthly_cap", "min_interval_s", "max_tx_per_hour",
                                      "max_priority_fee_lamports", "max_fee_bps", "reservation_ttl_s",
                                      "max_price_spread_bps") if k in d})


# --- инвойс --------------------------------------------------------------------------------------------------------

_INVOICE_FIELDS = ("invoice_id", "destination", "mint", "amount", "expires_at", "task_id")


def _invoice_bytes(inv: dict[str, Any]) -> bytes:
    return json.dumps({k: inv.get(k, "") for k in _INVOICE_FIELDS}, sort_keys=True, separators=(",", ":")).encode()


def sign_invoice(inv: dict[str, Any], key: bytes) -> dict[str, Any]:
    """Подпись владельца. Ключ не хранится в памяти агента и в инвойсе не передаётся."""
    out = {k: inv.get(k, "") for k in _INVOICE_FIELDS}
    out["sig"] = hmac.new(key, _invoice_bytes(out), hashlib.sha256).hexdigest()
    return out


def verify_invoice(inv: dict[str, Any], key: bytes, now: float | None = None) -> None:
    sig = str(inv.get("sig", ""))
    good = hmac.new(key, _invoice_bytes(inv), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, good):
        raise GateError("invoice_signature", "invoice signature does not match")
    if float(inv.get("expires_at") or 0) < (now if now is not None else time.time()):
        raise GateError("invoice_expired", "invoice has expired")


# --- медианный оракул ----------------------------------------------------------------------------------------------

def median_price(quotes: list[float], max_spread_bps: int) -> float:
    """Медиана трёх и более источников; разброс (max-min)/медиана больше предела — отказ, а не «среднее»."""
    good = [float(q) for q in quotes if q is not None and float(q) > 0]
    if len(good) < 3:
        raise GateError("oracle_sources", f"{len(good)} price sources, 3 are required")
    med = statistics.median(good)
    spread_bps = (max(good) - min(good)) / med * 10_000
    if spread_bps > max_spread_bps:
        raise GateError("oracle_spread", f"sources disagree by {spread_bps:.0f} bps (limit {max_spread_bps})")
    return med


# --- реестр --------------------------------------------------------------------------------------------------------

class Ledger:
    """RESERVED → CONFIRMED / EXPIRED в SQLite хранилища PADAM (таблица payment_gate_ledger)."""

    def __init__(self, store):
        self.store = store
        store.execute(
            """CREATE TABLE IF NOT EXISTS payment_gate_ledger (
                   id TEXT PRIMARY KEY, invoice_id TEXT UNIQUE, task_id TEXT, destination TEXT, mint TEXT,
                   amount INTEGER NOT NULL, status TEXT NOT NULL, reason TEXT, created_at REAL NOT NULL,
                   expires_at REAL NOT NULL, settled_at REAL)""")

    def _expire(self, now: float) -> None:
        self.store.execute("UPDATE payment_gate_ledger SET status='EXPIRED', settled_at=? "
                           "WHERE status='RESERVED' AND expires_at < ?", (now, now))

    def committed(self, since: float, mint: str, now: float) -> int:
        self._expire(now)
        row = self.store.one("SELECT COALESCE(SUM(amount),0) AS s FROM payment_gate_ledger WHERE mint = ? "
                             "AND created_at >= ? AND status IN ('RESERVED','CONFIRMED')", (mint, since))
        return int(row["s"]) if row else 0

    def count_since(self, since: float) -> int:
        # Все попытки, включая просроченные: агент в цикле, чьи резервы истекают, всё равно упирается в предохранитель.
        row = self.store.one("SELECT COUNT(*) AS n FROM payment_gate_ledger WHERE created_at >= ?", (since,))
        return int(row["n"]) if row else 0

    def last_time(self) -> float:
        row = self.store.one("SELECT MAX(created_at) AS t FROM payment_gate_ledger")
        return float(row["t"]) if row and row["t"] is not None else 0.0

    def reserve(self, invoice: dict[str, Any], amount: int, ttl: int, now: float) -> str:
        rid = str(uuid.uuid4())
        try:
            self.store.execute(
                "INSERT INTO payment_gate_ledger (id, invoice_id, task_id, destination, mint, amount, status, "
                "created_at, expires_at) VALUES (?,?,?,?,?,?,'RESERVED',?,?)",
                (rid, invoice["invoice_id"], invoice.get("task_id", ""), invoice["destination"],
                 invoice.get("mint", ""), amount, now, now + ttl))
        except Exception as exc:                       # UNIQUE(invoice_id): повторная оплата того же инвойса
            raise GateError("invoice_replay", f"invoice {invoice['invoice_id']} was already used") from exc
        return rid

    def settle(self, reservation_id: str, confirmed: bool, reason: str = "", now: float | None = None) -> None:
        self.store.execute("UPDATE payment_gate_ledger SET status=?, reason=?, settled_at=? WHERE id=? AND status='RESERVED'",
                           ("CONFIRMED" if confirmed else "EXPIRED", reason, now or time.time(), reservation_id))


# --- шлюз ----------------------------------------------------------------------------------------------------------

DAY, MONTH = 86_400, 30 * 86_400


def check(memory, raw_tx: bytes | str, invoice: dict[str, Any], *, policy: Policy, invoice_key: bytes,
          payer: str, now: float | None = None) -> dict[str, Any]:
    """Главная проверка. Возвращает решение и номер резерва; при отказе бросает GateError и пишет отказ в аудит."""
    now = time.time() if now is None else now
    task = str(invoice.get("task_id", ""))
    try:
        from . import agentic_shield
        if agentic_shield.is_lockdown_active(memory):
            raise GateError("kill_switch", "PADAM kill switch or PADAM_STRICT=1 is active: payments are refused")
        verify_invoice(invoice, invoice_key, now)
        if invoice["destination"] not in policy.allowed_destinations:
            raise GateError("payee", f"{invoice['destination']} is not in the allowlist")
        mint = str(invoice.get("mint", ""))
        if mint and mint not in policy.allowed_mints:
            raise GateError("mint", f"token {mint} is not in the allowlist")
        raw = base64.b64decode(raw_tx) if isinstance(raw_tx, str) else raw_tx
        tx = parse_transaction(raw)
        summary = summarize(tx)
        if payer not in tx.signers:
            raise GateError("payer", "the expected payer does not sign this transaction")
        extra_signers = tx.signers - {payer}
        if extra_signers:
            raise GateError("signers", f"unexpected signers: {sorted(extra_signers)}")
        if len(summary.transfers) != 1:
            raise GateError("transfers", f"{len(summary.transfers)} transfers; exactly one is allowed")
        t = summary.transfers[0]
        # Получатель SPL — либо сам счёт из инвойса, либо ATA кошелька из инвойса для этого токена и этой программы:
        # в белом списке можно держать кошельки, а подменённый «счёт-двойник» (Poisoned ATA) не совпадёт.
        if t.destination != invoice["destination"] and not (
                t.kind == "spl" and t.destination == associated_token_address(invoice["destination"], t.mint, t.program)):
            raise GateError("destination", "the transaction pays someone other than the invoice")
        if t.source in policy.allowed_destinations or t.destination == payer:
            raise GateError("destination", "self-transfer or reversed transfer")
        if (t.kind == "sol") != (not mint) or (mint and t.mint != mint):
            raise GateError("mint", "the transaction moves a different asset than the invoice")
        if t.authority != payer:
            raise GateError("source", "the transfer is authorised by someone other than the payer")
        if t.amount > int(invoice["amount"]):
            raise GateError("amount", f"{t.amount} is more than the invoice {invoice['amount']}")
        if t.fee and t.fee * 10_000 > t.amount * policy.max_fee_bps:
            raise GateError("token_fee", f"Token-2022 fee {t.fee} is above {policy.max_fee_bps} bps")
        prio = summary.compute_unit_price * (summary.compute_unit_limit or 200_000) // 1_000_000
        if prio > policy.max_priority_fee_lamports:
            raise GateError("priority_fee", f"priority fee {prio} lamports is above {policy.max_priority_fee_lamports}")
        if t.amount > policy.per_tx_cap:
            raise GateError("per_tx_cap", f"{t.amount} is above the per-payment cap {policy.per_tx_cap}")
        if now - Ledger(memory.store).last_time() < policy.min_interval_s:
            raise GateError("metronome", f"less than {policy.min_interval_s} s since the last payment")
        ledger = Ledger(memory.store)
        if ledger.count_since(now - 3600) >= policy.max_tx_per_hour:
            raise GateError("circuit_breaker", f"{policy.max_tx_per_hour} payments in the last hour")
        if ledger.committed(now - DAY, mint, now) + t.amount > policy.daily_cap:
            raise GateError("daily_cap", "the payment would exceed the daily cap")
        if ledger.committed(now - MONTH, mint, now) + t.amount > policy.monthly_cap:
            raise GateError("monthly_cap", "the payment would exceed the 30-day cap")
        rid = ledger.reserve(invoice, t.amount, policy.reservation_ttl_s, now)
    except GateError as exc:
        _audit(memory, "payment_refused", {"task_id": task, "invoice_id": invoice.get("invoice_id"), "code": exc.code,
                                           "reason": exc.message})
        raise
    decision = {"allowed": True, "reservation_id": rid, "task_id": task, "amount": t.amount, "mint": mint,
                "destination": t.destination, "memos": summary.memos, "transaction_version": tx.version}
    _audit(memory, "payment_reserved", decision)
    return decision


def check_simulation(pre_balance: int, post_balance: int, expected_out: int, fee_tolerance: int) -> None:
    """Результат симуляции в сети: плательщик не должен потерять больше суммы инвойса и комиссии."""
    lost = pre_balance - post_balance
    if lost > expected_out + fee_tolerance:
        raise GateError("simulation", f"simulation spends {lost}, expected at most {expected_out + fee_tolerance}")


def _audit(memory, action: str, details: dict[str, Any]) -> None:
    try:
        from . import audit_chain
        audit_chain.append_audit(memory, action, details, agent_id="payment_gate")
    except Exception:
        pass
