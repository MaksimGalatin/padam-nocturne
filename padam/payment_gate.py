# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""Детерминированный платёжный шлюз агента (14.12.2026, из документов Архитектора от 12–13.12).

Агент может ПОПРОСИТЬ заплатить, но решение «можно ли подписать эту транзакцию» принимает не модель, а код:

1. **Политика из файла** (`~/.padam/payment_policy.json`, не правится агентом): белый список получателей, потолки
   на один платёж, сутки и 30 дней, минимальный интервал между платежами («метроном»), предел платежей в час
   (предохранитель от зацикливания), предел комиссии за приоритет.
2. **Инвойс с подписью HMAC-SHA256**: сумма, получатель, токен, срок и задача связаны подписью владельца; агент не
   может поменять ни одно поле, не сломав подпись.
3. **Двухфазный реестр в SQLite**: RESERVED со сроком жизни → CONFIRMED, EXPIRED (исход неизвестен) или FAILED.
   Потолки считаются ВМЕСТЕ с резервами и просроченными (EXPIRED) резервами: одобренная транзакция может попасть в
   сеть и после срока резерва. Освобождает потолок только FAILED — его ставит владелец, проверив сеть, и не раньше,
   чем истёк blockhash транзакции. Проверка и резерв идут под одним замком (поток и процесс), поэтому два
   параллельных запроса не проходят оба.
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
import contextlib
import hashlib
import hmac
import json
import os
import re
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
    # 14.12.2026: сеть Solana не принимает пакет больше 1232 байт (IPv6 MTU 1280 − заголовки). Больше — это не
    # транзакция, а попытка протащить через разбор то, что сеть всё равно отвергнет.
    if len(raw) > 1232:
        raise GateError("tx_too_large", f"{len(raw)} bytes, the network limit is 1232")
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
    # 14.12.2026: слотов подписи ровно столько, сколько обязательных подписантов (так проверяет и сама сеть); лишний
    # слот — место для подписи, которую никто не заявлял.
    if nsig != n_req:
        raise GateError("tx_malformed", f"{nsig} signature slots for {n_req} required signers")
    if n_req < 1:
        raise GateError("tx_malformed", "no fee payer")
    bh, pos = _take(raw, pos, 32)                        # recent blockhash
    if bh == bytes(32):
        raise GateError("tx_malformed", "recent blockhash is all zeros")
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
    # 16.12.2026 (ревью PG-4): все шесть счетов инструкции — плательщик аренды, ATA, кошелёк, токен, System, программа
    # токена; проверка в check() связывает их с самим платежом.
    created_atas: list[tuple[str, ...]] = field(default_factory=list)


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
            if d != bytes([ATA_CREATE_IDEMPOTENT]) or len(a) != 6:
                raise GateError("ix_ata", "only idempotent ATA creation is allowed")
            s.created_atas.append(tuple(a))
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
    # 14.12.2026, вечер — из «монолита» документов 12–13.12, переложено на PADAM:
    hourly_cap: int = 0                               # потолок расхода за скользящий час (Velocity Burn Guard); 0 — выкл.
    min_amount: int = 0                               # порог «пыли» (Dust Floor)
    amount_step: int = 0                              # сумма кратна шагу: младшие разряды не несут скрытых данных
    mint_decimals: tuple = ()                         # ((mint, decimals), …): подмена знаков после запятой — отказ
    payee_added_at: tuple = ()                        # ((адрес, unix-время), …) — когда получатель попал в список
    payee_timelock_s: int = 0                         # новый получатель действует только через столько секунд
    # 16.12.2026 (ревью PG-5): по умолчанию «hash» — memo публичен навсегда, свободный текст надо включать явно.
    memo_mode: str = "hash"                           # "none" | "hash" (только хеш инвойса) | "any" (без секретов)
    epoch: int = 0                                    # номер версии политики; откат на меньший — отказ
    # 15.12.2026: узел Solana задаёт владелец в подписанной политике. Указан — пробный перевод и свежесть баланса
    # проверяются при КАЖДОМ платеже; агент не может ни пропустить проверку, ни подставить свой узел.
    rpc_url: str = ""
    # 16.12.2026 (ревью PG-7): токены Token-2022, про которые владелец знает, что у них НЕТ расширения TransferFee.
    # Только для них разрешён простой TransferChecked; остальным — TransferCheckedWithFee с проверкой max_fee_bps.
    fee_free_mints: frozenset[str] = frozenset()

    @classmethod
    def load(cls, path: str | Path | None = None, key: bytes | None = None) -> "Policy":
        """Политика из файла. С ключом владельца (или PADAM_POLICY_KEY) — только подписанная HMAC-SHA512."""
        p = Path(path or os.environ.get("PADAM_PAYMENT_POLICY", Path.home() / ".padam" / "payment_policy.json"))
        if not p.is_file():
            raise GateError("policy_missing", f"no payment policy at {p}: payments are refused")
        if p.is_symlink():
            raise GateError("policy_symlink", f"{p} is a symbolic link: payments are refused")
        if os.name != "nt" and p.stat().st_mode & 0o022:
            raise GateError("policy_writable", f"{p} is writable by group or others: payments are refused")
        d = strict_json_loads(p.read_text(encoding="utf-8"))
        key = key if key is not None else (os.environ.get("PADAM_POLICY_KEY", "").encode() or None)
        if key is not None or "sig" in d:
            if key is None:
                raise GateError("policy_key", "the policy is signed but PADAM_POLICY_KEY is not set")
            body = {k: v for k, v in d.items() if k != "sig"}
            if not hmac.compare_digest(str(d.get("sig", "")), seal_policy_sig(body, key)):
                raise GateError("policy_signature", "policy signature does not match: payments are refused")
        for a in (list(d.get("allowed_destinations", [])) + list(d.get("allowed_mints", []))
                  + list(d.get("fee_free_mints", []))):
            assert_pubkey(a)
        if d.get("memo_mode", "hash") not in ("none", "hash", "any"):
            raise GateError("policy_value", "memo_mode must be none, hash or any")
        return cls(
            allowed_destinations=frozenset(d.get("allowed_destinations", [])),
            allowed_mints=frozenset(d.get("allowed_mints", [])),
            mint_decimals=tuple(sorted((str(k), int(v)) for k, v in dict(d.get("mint_decimals", {})).items())),
            payee_added_at=tuple(sorted((str(k), int(v)) for k, v in dict(d.get("payee_added_at", {})).items())),
            memo_mode=str(d.get("memo_mode", "hash")),
            fee_free_mints=frozenset(d.get("fee_free_mints", [])),
            rpc_url=_rpc_url(d.get("rpc_url", "")),
            **{k: _int_field(d, k) for k in ("per_tx_cap", "daily_cap", "monthly_cap", "min_interval_s",
                                             "max_tx_per_hour", "max_priority_fee_lamports", "max_fee_bps",
                                             "reservation_ttl_s", "max_price_spread_bps", "hourly_cap", "min_amount", "amount_step",
                                             "payee_timelock_s", "epoch") if k in d})


def _rpc_url(v: Any) -> str:
    """Адрес узла: https, либо http только для узла на этом же компьютере; пусто — без сети."""
    from urllib.parse import urlparse
    if v in ("", None):
        return ""
    u = urlparse(v) if isinstance(v, str) else None
    local = bool(u) and u.hostname in ("127.0.0.1", "localhost", "::1")
    if not u or not u.hostname or u.username or u.password or not (u.scheme == "https" or (u.scheme == "http" and local)):
        raise GateError("policy_value", "rpc_url must be an https address (http only for this computer)")
    return v


def _int_field(d: dict, k: str) -> int:
    v = d[k]
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v < 2 ** 64:
        raise GateError("policy_value", f"{k} must be a whole number between 0 and 2^64")
    return v


def seal_policy_sig(body: dict[str, Any], key: bytes) -> str:
    """HMAC-SHA512 по каноническому JSON политики (ключи по порядку, без пробелов)."""
    return hmac.new(key, json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(),
                    hashlib.sha512).hexdigest()


def seal_policy(body: dict[str, Any], key: bytes) -> dict[str, Any]:
    out = {k: v for k, v in body.items() if k != "sig"}
    out["sig"] = seal_policy_sig(out, key)
    return out


# --- строгий JSON, формат адресов, «чёрные дыры» ------------------------------------------------------------------

_MAX_JSON_BYTES = 1 << 20
_MAX_JSON_DEPTH = 20


def strict_json_loads(text: str) -> Any:
    """JSON без дублей ключей (подмена значения вторым ключом), без NaN/Infinity, с пределом размера и глубины."""
    if len(text.encode("utf-8")) > _MAX_JSON_BYTES:
        raise GateError("json_size", "JSON is larger than 1 MB")

    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            raise GateError("json_duplicate_key", f"duplicate keys: {sorted({k for k in keys if keys.count(k) > 1})}")
        return dict(items)

    def no_const(c):
        raise GateError("json_constant", f"{c} is not allowed")

    data = json.loads(text, object_pairs_hook=pairs, parse_constant=no_const)

    def depth(x, n=0):
        if n > _MAX_JSON_DEPTH:
            raise GateError("json_depth", f"nesting deeper than {_MAX_JSON_DEPTH}")
        for v in (x.values() if isinstance(x, dict) else x if isinstance(x, list) else ()):
            depth(v, n + 1)

    depth(data)
    return data


def assert_pubkey(addr: Any) -> str:
    """Строгий формат адреса Solana: base58 и ровно 32 байта."""
    if not isinstance(addr, str) or not 32 <= len(addr) <= 44:
        raise GateError("address_format", f"not a Solana address: {str(addr)[:60]!r}")
    try:
        raw = b58decode(addr)
    except ValueError:
        raise GateError("address_format", f"not base58: {addr[:60]!r}") from None
    if len(raw) != 32 or b58encode(raw) != addr:
        raise GateError("address_format", f"not a canonical 32-byte address: {addr[:60]!r}")
    return addr


# Адреса, отправка на которые — это сжигание: программы и известный «сжигатель».
BLACKHOLES = frozenset({SYSTEM_PROGRAM, "1nc1nerator11111111111111111111111111111111", TOKEN_PROGRAM, TOKEN_2022_PROGRAM,
                        ATA_PROGRAM, COMPUTE_BUDGET_PROGRAM, *MEMO_PROGRAMS})


def expected_memo(invoice: dict[str, Any]) -> str:
    """Memo в режиме «hash»: первые 32 знака SHA-256 от номера инвойса и задачи — ни слова текста наружу."""
    return hashlib.sha256(f"{invoice.get('invoice_id', '')}|{invoice.get('task_id', '')}".encode()).hexdigest()[:32]


def is_wallet_address(addr: str) -> bool:
    """Кошелёк — точка ed25519 (есть закрытый ключ); адрес программы (PDA, ATA) — вне кривой."""
    return _on_curve(b58decode(addr).rjust(32, b"\0"))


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

# 16.12.2026 (ревью PG-1): транзакция без durable nonce (AdvanceNonce шлюз не пропускает) может попасть в сеть, пока
# жив её blockhash: 150 блоков, обычно 60–90 с, при пропущенных слотах дольше. Резерв «не прошла» (FAILED) принимается
# не раньше, чем через столько секунд после резерва: blockhash в транзакции не моложе самого резерва.
FAIL_SETTLE_AFTER_S = 300

# Статусы, которые занимают потолки: всё, кроме FAILED. EXPIRED — «исход неизвестен», а не «денег не ушло».
_COUNTED = "('RESERVED','EXPIRED','CONFIRMED')"


class Ledger:
    """RESERVED → CONFIRMED / EXPIRED / FAILED в SQLite хранилища PADAM (таблица payment_gate_ledger).

    EXPIRED значит только «срок резерва вышел без подтверждения»: транзакция могла попасть в сеть позже, поэтому сумма
    остаётся в потолках. Позднее подтверждение переводит EXPIRED в CONFIRMED. Освобождает потолок только FAILED: его
    ставит владелец (`owner_checked=True`), проверив подпись в сети, и не раньше FAIL_SETTLE_AFTER_S после резерва.
    """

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
                             f"AND created_at >= ? AND status IN {_COUNTED}", (mint, since))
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

    def settle(self, reservation_id: str, confirmed: bool, reason: str = "", now: float | None = None, *,
               owner_checked: bool = False) -> None:
        """Подтверждение (CONFIRMED) — в любой момент, и после истечения резерва. «Не прошла» (FAILED, потолок
        освобождается) — только с `owner_checked=True` (владелец проверил сеть) и после FAIL_SETTLE_AFTER_S."""
        now = time.time() if now is None else now
        if confirmed:
            self.store.execute("UPDATE payment_gate_ledger SET status='CONFIRMED', reason=?, settled_at=? "
                               "WHERE id=? AND status IN ('RESERVED','EXPIRED')", (reason, now, reservation_id))
            return
        if not owner_checked:
            raise GateError("settle_unverified", "only the owner, after checking the signature on chain, may mark a "
                                                 "payment as failed: until then it keeps counting toward the caps")
        row = self.store.one("SELECT created_at FROM payment_gate_ledger WHERE id = ?", (reservation_id,))
        if row is None:
            return
        if now - float(row["created_at"]) < FAIL_SETTLE_AFTER_S:
            raise GateError("settle_too_early", f"the transaction can still land: mark it failed no earlier than "
                                                f"{FAIL_SETTLE_AFTER_S} s after the reservation")
        self.store.execute("UPDATE payment_gate_ledger SET status='FAILED', reason=?, settled_at=? "
                           "WHERE id=? AND status IN ('RESERVED','EXPIRED')", (reason, now, reservation_id))


@contextlib.contextmanager
def _gate_lock(store):
    """16.12.2026 (ревью PG-2): одна проверка с резервом за раз. Потоки одного процесса (REST делит один Store) ждут на
    замке файла так же, как другие процессы: у каждого вызова свой дескриптор. Замок хранилища берётся следом, чтобы
    чтения и вставка не перемежались с чужими записями в том же соединении."""
    path = str(getattr(store, "path", ":memory:"))
    fd = None
    if path != ":memory:":
        try:
            fd = os.open(path + ".paylock", os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            if os.name == "nt":
                import msvcrt
                for attempt in range(6):                        # LK_LOCK сам ждёт ~10 с, потом OSError
                    try:
                        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                        break
                    except OSError:
                        if attempt == 5:
                            raise
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError as exc:
            if fd is not None:
                os.close(fd)
            raise GateError("ledger_lock", f"the payment ledger lock is unavailable ({type(exc).__name__}): "
                                           "payments are refused") from None
    try:
        with getattr(store, "_lock", None) or contextlib.nullcontext():
            yield
    finally:
        if fd is not None:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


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
        amount_raw = invoice.get("amount")
        if isinstance(amount_raw, bool) or not isinstance(amount_raw, int) or not 0 < amount_raw < 2 ** 64:
            raise GateError("amount_range", "invoice amount must be a whole number between 1 and 2^64-1")
        assert_pubkey(invoice["destination"])
        if invoice["destination"] in BLACKHOLES:
            raise GateError("blackhole", "the destination is a program or burn address")
        if invoice["destination"] not in policy.allowed_destinations:
            raise GateError("payee", f"{invoice['destination']} is not in the allowlist")
        added = dict(policy.payee_added_at).get(invoice["destination"])
        if policy.payee_timelock_s and (added is None or now - added < policy.payee_timelock_s):
            # Таймлок: получатель, добавленный «прямо сейчас» (подменой или уговорами), ещё не действует.
            raise GateError("payee_timelock", f"payee is active only {policy.payee_timelock_s} s after it was added")
        mint = str(invoice.get("mint", ""))
        if mint:
            assert_pubkey(mint)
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
        if t.destination != invoice["destination"]:
            if not (t.kind == "spl" and t.destination == associated_token_address(invoice["destination"], t.mint, t.program)):
                raise GateError("destination", "the transaction pays someone other than the invoice")
            if not is_wallet_address(invoice["destination"]):
                # ATA выводится только из кошелька: адрес программы в роли «владельца» — подлог.
                raise GateError("curve_domain", "an associated token account can only belong to a wallet address")
        if t.source in policy.allowed_destinations or t.destination == payer:
            raise GateError("destination", "self-transfer or reversed transfer")
        if (t.kind == "sol") != (not mint) or (mint and t.mint != mint):
            raise GateError("mint", "the transaction moves a different asset than the invoice")
        if t.authority != payer:
            raise GateError("source", "the transfer is authorised by someone other than the payer")
        if t.amount > int(invoice["amount"]):
            raise GateError("amount", f"{t.amount} is more than the invoice {invoice['amount']}")
        if t.amount < policy.min_amount:
            raise GateError("dust", f"{t.amount} is below the dust floor {policy.min_amount}")
        # 14.12.2026 (документы Папы, «Amount Quantization»): агент под чужим влиянием может кодировать данные в младших
        # разрядах суммы — каждый перевод уносит несколько бит наружу, навсегда и публично.
        if policy.amount_step > 1 and t.amount % policy.amount_step:
            raise GateError("amount_step", f"{t.amount} is not a multiple of {policy.amount_step}")
        want_dec = dict(policy.mint_decimals).get(t.mint)
        if t.kind == "spl" and want_dec is not None and t.decimals != want_dec:
            raise GateError("decimals", f"token decimals {t.decimals} do not match the policy ({want_dec})")
        _check_memos(summary.memos, invoice, policy)
        _check_atas(summary.created_atas, t, invoice, payer)
        if t.program == TOKEN_2022_PROGRAM and t.fee == 0 and t.mint not in policy.fee_free_mints:
            # 16.12.2026 (ревью PG-7): простой TransferChecked на токене с расширением TransferFee всё равно удерживает
            # комиссию токена, а шлюз видел бы fee = 0 и пропускал проверку max_fee_bps. Офлайн расширение не видно,
            # поэтому Token-2022 платит через TransferCheckedWithFee, кроме токенов, которые владелец назвал
            # беспошлинными (`fee_free_mints`).
            raise GateError("token_fee", "Token-2022 payments must use TransferCheckedWithFee unless the policy lists "
                                         "the mint in fee_free_mints")
        if t.fee and t.fee * 10_000 > t.amount * policy.max_fee_bps:
            raise GateError("token_fee", f"Token-2022 fee {t.fee} is above {policy.max_fee_bps} bps")
        prio = summary.compute_unit_price * (summary.compute_unit_limit or 200_000) // 1_000_000
        if prio > policy.max_priority_fee_lamports:
            raise GateError("priority_fee", f"priority fee {prio} lamports is above {policy.max_priority_fee_lamports}")
        if policy.rpc_url:
            _check_network(policy.rpc_url, raw, tx, t, payer, prio, now, policy.max_fee_bps)
        if t.amount > policy.per_tx_cap:
            raise GateError("per_tx_cap", f"{t.amount} is above the per-payment cap {policy.per_tx_cap}")
        ledger = Ledger(memory.store)
        # 16.12.2026 (ревью PG-2): чтения потолков и вставка резерва — под одним замком; иначе параллельные запросы
        # видят один и тот же «остаток» и проходят все. Сеть (_check_network) — до замка: она медленная.
        with _gate_lock(memory.store):
            _check_policy_epoch(memory, policy)
            if now - ledger.last_time() < policy.min_interval_s:
                raise GateError("metronome", f"less than {policy.min_interval_s} s since the last payment")
            if ledger.count_since(now - 3600) >= policy.max_tx_per_hour:
                raise GateError("circuit_breaker", f"{policy.max_tx_per_hour} payments in the last hour")
            if policy.hourly_cap and ledger.committed(now - 3600, mint, now) + t.amount > policy.hourly_cap:
                raise GateError("hourly_cap", "the payment would exceed the hourly spending cap")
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
                "destination": t.destination, "memos": summary.memos, "transaction_version": tx.version,
                "simulated": bool(policy.rpc_url)}
    _audit(memory, "payment_reserved", decision)
    return decision


def _check_atas(created: list[tuple[str, ...]], t: Transfer, invoice: dict[str, Any], payer: str) -> None:
    """16.12.2026 (ревью PG-4): создать можно только счёт, на который идёт этот платёж, и не больше одного. Иначе
    одобренный платёж оплачивает аренду чужих счетов (около 0,002 SOL каждый), и ни один потолок её не считает."""
    if len(created) > 1:
        raise GateError("ix_ata", f"{len(created)} ATA creations; at most one per payment")
    for funder, ata, wallet, mint, system, token_program in created:
        if (t.kind != "spl" or funder != payer or ata != t.destination or wallet != invoice["destination"]
                or mint != t.mint or system != SYSTEM_PROGRAM or token_program != t.program
                or ata != associated_token_address(wallet, mint, token_program)):
            raise GateError("ix_ata", "the ATA creation does not belong to this payment")


def _check_policy_epoch(memory, policy: Policy) -> None:
    """Защита от отката политики: эпоха не может стать меньше уже виденной (Anti-Rollback Monotonic Epoch)."""
    store = memory.store
    store.execute("CREATE TABLE IF NOT EXISTS payment_gate_epoch (id INTEGER PRIMARY KEY CHECK (id = 1), epoch INTEGER NOT NULL)")
    row = store.one("SELECT epoch FROM payment_gate_epoch WHERE id = 1")
    seen = int(row["epoch"]) if row else 0
    if policy.epoch < seen:
        raise GateError("policy_rollback", f"policy epoch {policy.epoch} is older than the one already seen ({seen})")
    if policy.epoch > seen or row is None:
        store.execute("INSERT INTO payment_gate_epoch (id, epoch) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET epoch = excluded.epoch",
                      (policy.epoch,))


# 16.12.2026 (ревью PG-5): ключи, которые safety.redact не узнаёт. Ed25519-ключ Solana — 32 или 64 байта: в hex это
# 64/128 знаков (разделители не спасают), в виде массива solana-keygen — 64 числа, в base58 — 43–88 знаков подряд.
_HEX_RUN = re.compile(r"[0-9a-fA-F]{32,}")
_HEX_SEPARATORS = re.compile(r"[\s,;:.'\"`|_\-]+|0[xX]")
_BYTE_LIST = re.compile(r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])")
_B58_RUN = re.compile(r"[1-9A-HJ-NP-Za-km-z]{40,}")


def _memo_looks_like_key(m: str) -> bool:
    """Шестнадцатеричный ключ (и разбитый пробелами или запятыми), массив байт, длинный base58."""
    if _HEX_RUN.search(m) or _HEX_RUN.search(_HEX_SEPARATORS.sub("", m)):
        return True
    if len(_BYTE_LIST.findall(m)) >= 16 and re.search(r"\d\s*,\s*\d", m):
        return True
    return bool(_B58_RUN.search(m))


def _check_memos(memos: list[str], invoice: dict[str, Any], policy: Policy) -> None:
    """Memo публичен навсегда: в режиме «none» его нет, в «hash» — только хеш инвойса, в «any» — без секретов.

    16.12.2026 (ревью PG-5): не больше одного memo на платёж — иначе ключ режется на части, и каждая проходит фильтр."""
    if len(memos) > 1:
        raise GateError("memo", f"{len(memos)} memos; at most one per payment")
    if policy.memo_mode == "none" and memos:
        raise GateError("memo", "memos are not allowed by the policy")
    if policy.memo_mode == "hash" and any(m != expected_memo(invoice) for m in memos):
        raise GateError("memo", "only the invoice hash may be written into the memo")
    if policy.memo_mode == "any":
        from . import safety
        for m in memos:
            if len(m) > 256:
                raise GateError("memo", "memo is longer than 256 characters")
            if safety.redact(m)[1] or _memo_looks_like_key(m):
                raise GateError("memo_secret", "the memo contains something that looks like a secret")


def check_simulation(pre_balance: int, post_balance: int, expected_out: int, fee_tolerance: int) -> None:
    """Результат симуляции в сети: плательщик не должен потерять больше суммы инвойса и комиссии."""
    lost = pre_balance - post_balance
    if lost > expected_out + fee_tolerance:
        raise GateError("simulation", f"simulation spends {lost}, expected at most {expected_out + fee_tolerance}")


# --- сеть: живые цены и симуляция (только чтение; ничего не подписывается и не отправляется) ---------------------

def _http_json(url: str, body: dict | None = None, timeout: float = 8.0) -> Any:
    import urllib.request
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json",
                                                          "User-Agent": "padam-payment-gate"})
    with urllib.request.urlopen(req, timeout=timeout) as r:            # noqa: S310 — адреса заданы кодом, не агентом
        if r.status != 200:
            raise GateError("http", f"{url.split('/')[2]} answered {r.status}")
        return json.loads(r.read(_MAX_JSON_BYTES).decode("utf-8"))


SOL_PRICE_SOURCES = {
    "coingecko": ("https://api.coingecko.com/api/v3/simple/price?ids=solana&vs_currencies=usd",
                  lambda j: j["solana"]["usd"]),
    "binance": ("https://api.binance.com/api/v3/ticker/price?symbol=SOLUSDT", lambda j: j["price"]),
    "kraken": ("https://api.kraken.com/0/public/Ticker?pair=SOLUSD", lambda j: next(iter(j["result"].values()))["c"][0]),
    "coinbase": ("https://api.coinbase.com/v2/prices/SOL-USD/spot", lambda j: j["data"]["amount"]),
}


def fetch_sol_quotes(fetch=_http_json) -> dict[str, float]:
    """Цена SOL в долларах из независимых источников. Упавший источник просто не участвует в медиане."""
    out = {}
    for name, (url, pick) in SOL_PRICE_SOURCES.items():
        try:
            v = float(pick(fetch(url)))
            if v > 0 and v == v and v != float("inf"):
                out[name] = v
        except Exception:
            continue
    return out


def sol_price_usd(max_spread_bps: int = 200, fetch=_http_json) -> tuple[float, dict[str, float]]:
    quotes = fetch_sol_quotes(fetch)
    return median_price(list(quotes.values()), max_spread_bps), quotes


MAINNET_GENESIS = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"


def _rpc(rpc_url: str, method: str, params: list, fetch=_http_json) -> Any:
    j = fetch(rpc_url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    if not isinstance(j, dict) or j.get("jsonrpc") != "2.0" or ("result" in j) == ("error" in j):
        raise GateError("rpc_envelope", f"{method}: malformed JSON-RPC answer")
    if "error" in j:
        raise GateError("rpc_error", f"{method}: {str(j['error'])[:200]}")
    return j["result"]


def _balance_of(acc: dict | None) -> tuple[int, int | None]:
    """(лампорты, количество токена или None) из ответа RPC с данными в base64."""
    if not acc:
        return 0, None
    lamports = int(acc.get("lamports", 0))
    data = acc.get("data")
    raw = base64.b64decode(data[0]) if isinstance(data, list) and data else b""
    if acc.get("owner") in (TOKEN_PROGRAM, TOKEN_2022_PROGRAM) and len(raw) >= 72:
        return lamports, struct.unpack_from("<Q", raw, 64)[0]       # счёт токена: mint 0..32, owner 32..64, amount 64..72
    return lamports, None


def _slot(res: Any, method: str) -> int:
    ctx = res.get("context") if isinstance(res, dict) else None
    slot = ctx.get("slot") if isinstance(ctx, dict) else None
    if not isinstance(slot, int) or slot <= 0:
        raise GateError("stale_snapshot", f"{method}: the answer does not say which slot it describes")
    return slot


def _check_fresh(rpc_url: str, slot: int, max_age_s: float, now: float, fetch) -> None:
    """Возраст снимка по времени блока. Отставший узел показывает старый баланс — двойная трата проходит симуляцию."""
    for s in range(slot, max(0, slot - 5), -1):                 # пропущенный слот времени не имеет — берём предыдущий
        try:
            bt = _rpc(rpc_url, "getBlockTime", [s], fetch)
        except GateError as exc:
            if exc.code == "rpc_error":
                continue
            raise
        if isinstance(bt, int) and bt > 0:
            age = now - bt
            if age > max_age_s or age < -60:
                raise GateError("stale_snapshot", f"the balance snapshot is {age:.0f} s old (at most {max_age_s:.0f} s)")
            return
    raise GateError("stale_snapshot", "no block time for the snapshot slot")


def simulate_balances(rpc_url: str, raw_tx: str, accounts: list[str], *, expected_genesis: str = MAINNET_GENESIS,
                      max_age_s: float = 90.0, now: float | None = None,
                      fetch=_http_json) -> dict[str, dict[str, int | None]]:
    """Балансы до и после симуляции транзакции в сети (подпись не проверяется, blockhash подменяется сетью).

    14.12.2026 (документы Папы): читается подтверждённое (finalized), снимок не старше max_age_s по времени блока, а
    симуляция идёт не дальше 300 слотов (~2 минуты) от снимка — иначе «до» и «после» описывают разное состояние."""
    for a in accounts:
        assert_pubkey(a)
    genesis = _rpc(rpc_url, "getGenesisHash", [], fetch)
    if not hmac.compare_digest(str(genesis), expected_genesis):
        raise GateError("cluster", f"RPC serves cluster {genesis}, expected {expected_genesis}")
    pre_res = _rpc(rpc_url, "getMultipleAccounts", [accounts, {"encoding": "base64", "commitment": "finalized"}], fetch)
    pre_slot = _slot(pre_res, "getMultipleAccounts")
    if max_age_s > 0:
        _check_fresh(rpc_url, pre_slot, max_age_s, time.time() if now is None else now, fetch)
    pre = pre_res["value"]
    sim = _rpc(rpc_url, "simulateTransaction", [raw_tx, {"encoding": "base64", "sigVerify": False,
                                                         "replaceRecentBlockhash": True, "commitment": "finalized",
                                                         "accounts": {"encoding": "base64", "addresses": accounts}}], fetch)
    if abs(_slot(sim, "simulateTransaction") - pre_slot) > 300:
        raise GateError("stale_snapshot", "the simulation and the balance snapshot are too far apart")
    value = sim.get("value") or {}
    if value.get("err") is not None:
        raise GateError("simulation_failed", f"the network refused the simulation: {str(value['err'])[:200]}")
    post = value.get("accounts") or []
    out = {}
    for a, before, after in zip(accounts, pre, post):
        (l0, t0), (l1, t1) = _balance_of(before), _balance_of(after)
        out[a] = {"lamports_before": l0, "lamports_after": l1, "token_before": t0, "token_after": t1}
    return out


def check_balance_deltas(deltas: dict[str, dict[str, int | None]], *, payer: str, payer_token: str | None,
                         destination: str, amount: int, fee_tolerance: int, max_fee_bps: int | None = None) -> None:
    """Знак и размер изменений (Signed Delta Direction): плательщик теряет не больше, получатель получает не меньше.

    16.12.2026 (ревью PG-7): с `max_fee_bps` получатель обязан получить не меньше суммы минус допустимая комиссия
    токена (для SOL — 0 bps, то есть всю сумму); без него, как раньше, — хоть что-то."""
    p = deltas[payer]
    sol_lost = p["lamports_before"] - p["lamports_after"]
    if payer_token is None:
        if sol_lost > amount + fee_tolerance:
            raise GateError("simulation", f"payer loses {sol_lost} lamports, at most {amount + fee_tolerance} expected")
        got = deltas[destination]["lamports_after"] - deltas[destination]["lamports_before"]
    else:
        if sol_lost > fee_tolerance:
            raise GateError("simulation", f"a token payment also spends {sol_lost} lamports")
        pt = deltas[payer_token]
        lost = (pt["token_before"] or 0) - (pt["token_after"] or 0)
        if lost > amount:
            raise GateError("simulation", f"payer loses {lost} tokens, at most {amount} expected")
        d = deltas[destination]
        got = (d["token_after"] or 0) - (d["token_before"] or 0)
    if got <= 0:
        raise GateError("simulation", "the destination does not receive anything")
    if max_fee_bps is not None and got < amount - amount * max_fee_bps // 10_000:
        raise GateError("simulation", f"the destination receives {got}, less than the invoice allows "
                                      f"({amount} minus {max_fee_bps} bps)")


def _check_network(rpc_url: str, raw: bytes, tx: ParsedTx, t: Transfer, payer: str, priority_fee: int, now: float,
                   max_fee_bps: int = 0) -> None:
    """Пробный перевод в сети до резерва. Узел молчит или отвечает непонятно — отказ: непроверенное не подписывается."""
    accounts = [payer, t.destination] if t.kind == "sol" else [payer, t.source, t.destination]
    # комиссия сети + приоритет; новый счёт получателя (ATA) стоит аренды около 0,002 SOL
    tolerance = 10_000 * max(1, tx.signatures) + priority_fee
    if any(i.program == ATA_PROGRAM for i in tx.instructions):      # не больше одной, и только счёт этого платежа (PG-4)
        tolerance += 3_000_000
    try:
        deltas = simulate_balances(rpc_url, base64.b64encode(raw).decode(), accounts, now=now, fetch=_http_json)
        check_balance_deltas(deltas, payer=payer, payer_token=None if t.kind == "sol" else t.source,
                             destination=t.destination, amount=t.amount, fee_tolerance=tolerance,
                             max_fee_bps=0 if t.kind == "sol" else max_fee_bps)
    except GateError:
        raise
    except Exception as exc:
        raise GateError("rpc_unreachable", f"the network check failed ({type(exc).__name__}): payments are refused") from None


def _audit(memory, action: str, details: dict[str, Any]) -> None:
    try:
        from . import audit_chain
        audit_chain.append_audit(memory, action, details, agent_id="payment_gate")
    except Exception:
        pass
