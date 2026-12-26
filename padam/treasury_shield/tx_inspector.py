# SPDX-License-Identifier: LicenseRef-PADAM-1.3
# -*- coding: utf-8 -*-
"""Побайтовый инспектор транзакций Solana (Legacy + MessageV0) с Round-Trip реконструкцией.

Реализует канонический разбор транзакций Solana без сторонних парсеров:
- проверка каноничности Compact-U16 и отсутствие хвостовых байтов;
- побайтовая Round-Trip реконструкция тела сообщения (`reconstruct == original`);
- поддержка System Transfer, SPL TransferChecked, Token-2022 TransferCheckedWithFee (op 26),
  ATA CreateIdempotent, ComputeBudget (limit + price) и Memo;
- настраиваемый режим Memo (`none` | `hash` | `padam` | `invoice` | `any`);
- каноническая проверка Ed25519 подписей (`0 < S < L`) и опциональная криптографическая верификация;
- квантование суммы (`amount_step`) и Compute Units (`cu_step`) против стеганографии.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .. import payment_gate as _pg

# Порядок группы Ed25519 (RFC 8032): каноническая подпись обязана иметь 0 < S < _ED25519_L.
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493

_PADAM_MEMO_RE = re.compile(
    r"^PADAM-(?P<cluster>[A-Z0-9_-]{3,20})\|(?P<invoice>[A-Za-z0-9_.:-]{1,64})\|(?P<digest>[0-9a-f]{16,64})$"
)
_EXTERNAL_INVOICE_MEMO_RE = re.compile(r"^[A-Za-z0-9_.:/|=+\- ]{1,128}$")

# Идентификаторы программ и инструкции берутся напрямую из проверенного базового модуля payment_gate.
SYSTEM_PROGRAM = _pg.SYSTEM_PROGRAM
TOKEN_PROGRAM = _pg.TOKEN_PROGRAM
TOKEN_2022_PROGRAM = _pg.TOKEN_2022_PROGRAM
ATA_PROGRAM = _pg.ATA_PROGRAM
MEMO_PROGRAMS = _pg.MEMO_PROGRAMS
COMPUTE_BUDGET_PROGRAM = _pg.COMPUTE_BUDGET_PROGRAM


class InspectorError(ValueError):
    """Отказ побайтового инспектора транзакций с точным кодом причины."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def encode_compact_u16(n: int) -> bytes:
    """Каноническое кодирование Compact-U16 в 1–3 байта."""
    if isinstance(n, bool) or not isinstance(n, int) or not 0 <= n <= 0xFFFF:
        raise InspectorError("tx_compact_u16", f"Compact-U16 out of range: {n!r}")
    out = bytearray()
    val = n
    while True:
        elem = val & 0x7F
        val >>= 7
        if val:
            out.append(elem | 0x80)
        else:
            out.append(elem)
            return bytes(out)


def decode_compact_u16(buf: bytes, pos: int) -> tuple[int, int]:
    """Каноническое декодирование Compact-U16 с запретом сверхдлинных представлений."""
    val = 0
    for shift_idx in range(3):
        if pos >= len(buf):
            raise InspectorError("tx_truncated", "unexpected end of message in Compact-U16")
        b = buf[pos]
        pos += 1
        if shift_idx == 2 and b > 0x03:
            raise InspectorError("tx_compact_u16", "non-canonical 3-byte Compact-U16 overflow")
        val |= (b & 0x7F) << (7 * shift_idx)
        if not (b & 0x80):
            # Запрещаем неканоническое представление с ведущими нулями (например, 0x80 0x00 для 0).
            if shift_idx > 0 and encode_compact_u16(val) != buf[pos - shift_idx - 1 : pos]:
                raise InspectorError("tx_compact_u16", "overlong non-canonical Compact-U16 encoding")
            return val, pos
    raise InspectorError("tx_compact_u16", "Compact-U16 exceeds 3 bytes")


def is_canonical_ed25519_sig(sig: bytes) -> bool:
    """Проверяет длину 64 байта, ненулевой R/S и строго 0 < S < L (anti-malleability)."""
    if not isinstance(sig, (bytes, bytearray)) or len(sig) != 64:
        return False
    if sig == b"\x00" * 64:
        return False
    s_scalar = int.from_bytes(sig[32:64], "little")
    return 0 < s_scalar < _ED25519_L


def verify_ed25519_signature(pubkey_b58: str, message_bytes: bytes, sig: bytes) -> bool:
    """Криптографическая проверка подписи Ed25519 вместе с проверкой каноничности S."""
    if not is_canonical_ed25519_sig(sig):
        return False
    try:
        raw_pub = _pg.b58decode(pubkey_b58).rjust(32, b"\0")
        if len(raw_pub) != 32:
            return False
        pub = Ed25519PublicKey.from_public_bytes(raw_pub)
        pub.verify(bytes(sig), message_bytes)
        return True
    except (InvalidSignature, ValueError):
        return False


@dataclass(frozen=True)
class ParsedLookupTable:
    """Описание одной Address Lookup Table (ALT) внутри MessageV0."""

    account_key: str
    writable_indexes: tuple[int, ...]
    readonly_indexes: tuple[int, ...]


@dataclass(frozen=True)
class ParsedInstruction:
    """Разобранная инструкция Solana."""

    program_index: int
    program_id: str
    account_indexes: tuple[int, ...]
    accounts: tuple[str, ...]
    data: bytes


@dataclass(frozen=True)
class ParsedEnvelope:
    """Полная разобранная транзакция Solana (legacy или v0) с метаданными Round-Trip."""

    version: str                    # "legacy" | "v0"
    signatures: tuple[bytes, ...]
    num_required_signatures: int
    num_readonly_signed: int
    num_readonly_unsigned: int
    account_keys: tuple[str, ...]
    recent_blockhash_bytes: bytes
    recent_blockhash: str
    instructions: tuple[ParsedInstruction, ...]
    address_table_lookups: tuple[ParsedLookupTable, ...]
    message_offset: int
    raw_bytes: bytes
    message_bytes: bytes
    reconstructed_message_bytes: bytes
    round_trip_match: bool
    writable_accounts: frozenset[str]
    signer_accounts: frozenset[str]
    message_sha256: str


@dataclass
class InspectedSummary:
    """Семантическая сводка инструкций транзакции после инспекции."""

    transfers: list[_pg.Transfer] = field(default_factory=list)
    memos: list[str] = field(default_factory=list)
    created_atas: list[tuple[str, ...]] = field(default_factory=list)
    compute_unit_limit: int = 0
    compute_unit_price: int = 0
    has_explicit_cu_limit: bool = False
    has_explicit_cu_price: bool = False


def reconstruct_message_bytes(
    *,
    version: str,
    num_required_signatures: int,
    num_readonly_signed: int,
    num_readonly_unsigned: int,
    account_keys: tuple[str, ...],
    recent_blockhash_bytes: bytes,
    instructions: tuple[ParsedInstruction, ...],
    address_table_lookups: tuple[ParsedLookupTable, ...],
) -> bytes:
    """Побайтово восстанавливает тело сообщения Solana для проверки Round-Trip равенства."""
    out = bytearray()
    if version == "v0":
        out.append(0x80)
    elif version != "legacy":
        raise InspectorError("tx_version", f"unsupported transaction version: {version!r}")

    out.extend((num_required_signatures, num_readonly_signed, num_readonly_unsigned))
    out.extend(encode_compact_u16(len(account_keys)))
    for key_b58 in account_keys:
        raw_k = _pg.b58decode(key_b58).rjust(32, b"\0")
        if len(raw_k) != 32:
            raise InspectorError("address_format", f"invalid 32-byte key during reconstruction: {key_b58!r}")
        out.extend(raw_k)

    if len(recent_blockhash_bytes) != 32:
        raise InspectorError("tx_blockhash", "recent blockhash must be 32 bytes")
    out.extend(recent_blockhash_bytes)

    out.extend(encode_compact_u16(len(instructions)))
    for ix in instructions:
        if not 0 <= ix.program_index < len(account_keys):
            raise InspectorError("tx_malformed", "instruction program index out of range")
        out.append(ix.program_index)
        out.extend(encode_compact_u16(len(ix.account_indexes)))
        out.extend(ix.account_indexes)
        out.extend(encode_compact_u16(len(ix.data)))
        out.extend(ix.data)

    if version == "v0":
        out.extend(encode_compact_u16(len(address_table_lookups)))
        for alt in address_table_lookups:
            raw_alt = _pg.b58decode(alt.account_key).rjust(32, b"\0")
            if len(raw_alt) != 32:
                raise InspectorError("address_format", "invalid ALT address")
            out.extend(raw_alt)
            out.extend(encode_compact_u16(len(alt.writable_indexes)))
            out.extend(alt.writable_indexes)
            out.extend(encode_compact_u16(len(alt.readonly_indexes)))
            out.extend(alt.readonly_indexes)

    return bytes(out)


def parse_and_reconstruct(
    raw_tx: bytes | str,
    *,
    allow_address_lookup_tables: bool = False,
) -> ParsedEnvelope:
    """Разбирает транзакцию Solana и проверяет побайтовое совпадение Round-Trip реконструкции."""
    if isinstance(raw_tx, str):
        try:
            raw = base64.b64decode(raw_tx, validate=True)
        except Exception as exc:
            raise InspectorError("tx_encoding", f"invalid base64 transaction: {type(exc).__name__}") from None
    else:
        raw = bytes(raw_tx)

    if len(raw) < 70 or len(raw) > 2048:
        raise InspectorError("tx_size", f"transaction byte size {len(raw)} out of safe bounds [70, 2048]")

    pos = 0
    nsig, pos = decode_compact_u16(raw, pos)
    if nsig == 0 or pos + 64 * nsig > len(raw):
        raise InspectorError("tx_malformed", "invalid signature count or truncated signatures")

    sigs: list[bytes] = []
    for _ in range(nsig):
        sigs.append(raw[pos : pos + 64])
        pos += 64

    msg_offset = pos
    if msg_offset >= len(raw):
        raise InspectorError("tx_malformed", "missing message body")

    prefix = raw[pos]
    if prefix & 0x80:
        ver_num = prefix & 0x7F
        if ver_num != 0:
            raise InspectorError("tx_version", f"unsupported versioned message v{ver_num}")
        version = "v0"
        pos += 1
    else:
        version = "legacy"

    if pos + 3 > len(raw):
        raise InspectorError("tx_malformed", "truncated message header")
    n_req, n_ro_signed, n_ro_unsigned = raw[pos], raw[pos + 1], raw[pos + 2]
    pos += 3

    if n_req != nsig:
        raise InspectorError(
            "tx_signers_mismatch",
            f"signature slots ({nsig}) do not match header num_required_signatures ({n_req})",
        )
    if n_ro_signed > n_req:
        raise InspectorError("tx_header", "num_readonly_signed exceeds num_required_signatures")

    nkeys, pos = decode_compact_u16(raw, pos)
    if nkeys < n_req or n_req + n_ro_unsigned > nkeys or pos + 32 * nkeys + 32 > len(raw):
        raise InspectorError("tx_malformed", "invalid account key table or header counts")

    keys: list[str] = []
    for _ in range(nkeys):
        keys.append(_pg.b58encode(raw[pos : pos + 32]))
        pos += 32

    if len(set(keys)) != len(keys):
        raise InspectorError("tx_duplicate_keys", "duplicate account keys in message header")

    recent_blockhash_bytes = raw[pos : pos + 32]
    pos += 32
    recent_blockhash = _pg.b58encode(recent_blockhash_bytes)

    nix, pos = decode_compact_u16(raw, pos)
    if nix == 0 or nix > 32:
        raise InspectorError("tx_instructions", f"instruction count {nix} out of bounds [1, 32]")

    parsed_ix: list[ParsedInstruction] = []
    for _ in range(nix):
        if pos >= len(raw):
            raise InspectorError("tx_truncated", "unexpected end of message in instruction")
        prog_idx = raw[pos]
        pos += 1
        if prog_idx >= nkeys:
            raise InspectorError("tx_malformed", "program_id index out of range")
        n_acc, pos = decode_compact_u16(raw, pos)
        if pos + n_acc > len(raw):
            raise InspectorError("tx_truncated", "truncated instruction account indexes")
        acc_indexes = tuple(raw[pos : pos + n_acc])
        pos += n_acc
        if any(idx >= nkeys for idx in acc_indexes):
            raise InspectorError("tx_malformed", "instruction account index out of range")
        dlen, pos = decode_compact_u16(raw, pos)
        if pos + dlen > len(raw):
            raise InspectorError("tx_truncated", "truncated instruction data")
        data = raw[pos : pos + dlen]
        pos += dlen
        parsed_ix.append(
            ParsedInstruction(
                program_index=prog_idx,
                program_id=keys[prog_idx],
                account_indexes=acc_indexes,
                accounts=tuple(keys[idx] for idx in acc_indexes),
                data=data,
            )
        )

    alt_tables: list[ParsedLookupTable] = []
    if version == "v0":
        n_alt, pos = decode_compact_u16(raw, pos)
        if n_alt > 0 and not allow_address_lookup_tables:
            raise InspectorError("tx_v0_lookup", "MessageV0 AddressLookupTables are forbidden by policy")
        for _ in range(n_alt):
            if pos + 32 > len(raw):
                raise InspectorError("tx_truncated", "truncated ALT account key")
            alt_key = _pg.b58encode(raw[pos : pos + 32])
            pos += 32
            nw, pos = decode_compact_u16(raw, pos)
            if pos + nw > len(raw):
                raise InspectorError("tx_truncated", "truncated ALT writable indexes")
            w_idx = tuple(raw[pos : pos + nw])
            pos += nw
            nr, pos = decode_compact_u16(raw, pos)
            if pos + nr > len(raw):
                raise InspectorError("tx_truncated", "truncated ALT readonly indexes")
            r_idx = tuple(raw[pos : pos + nr])
            pos += nr
            alt_tables.append(ParsedLookupTable(alt_key, w_idx, r_idx))

    if pos != len(raw):
        raise InspectorError("tx_trailing_bytes", f"{len(raw) - pos} trailing bytes after message end")

    keys_t = tuple(keys)
    ix_t = tuple(parsed_ix)
    alt_t = tuple(alt_tables)
    msg_bytes = raw[msg_offset:]
    rebuilt = reconstruct_message_bytes(
        version=version,
        num_required_signatures=n_req,
        num_readonly_signed=n_ro_signed,
        num_readonly_unsigned=n_ro_unsigned,
        account_keys=keys_t,
        recent_blockhash_bytes=recent_blockhash_bytes,
        instructions=ix_t,
        address_table_lookups=alt_t,
    )
    rt_ok = hmac.compare_digest(msg_bytes, rebuilt)
    if not rt_ok:
        raise InspectorError("tx_roundtrip_mismatch", "reconstructed message bytes differ from input payload")

    writable = frozenset(keys[: n_req - n_ro_signed]) | frozenset(keys[n_req : nkeys - n_ro_unsigned])
    signers = frozenset(keys[:n_req])
    msg_sha = hashlib.sha256(msg_bytes).hexdigest()

    return ParsedEnvelope(
        version=version,
        signatures=tuple(sigs),
        num_required_signatures=n_req,
        num_readonly_signed=n_ro_signed,
        num_readonly_unsigned=n_ro_unsigned,
        account_keys=keys_t,
        recent_blockhash_bytes=recent_blockhash_bytes,
        recent_blockhash=recent_blockhash,
        instructions=ix_t,
        address_table_lookups=alt_t,
        message_offset=msg_offset,
        raw_bytes=raw,
        message_bytes=msg_bytes,
        reconstructed_message_bytes=rebuilt,
        round_trip_match=rt_ok,
        writable_accounts=writable,
        signer_accounts=signers,
        message_sha256=msg_sha,
    )


def summarize_envelope(env: ParsedEnvelope) -> InspectedSummary:
    """Извлекает и жестко валидирует набор инструкций транзакции Solana."""
    s = InspectedSummary()
    for ix in env.instructions:
        p, d, a = ix.program_id, ix.data, ix.accounts
        if p == SYSTEM_PROGRAM:
            if len(d) != 12 or struct.unpack_from("<I", d, 0)[0] != 2 or len(a) < 2:
                raise InspectorError("ix_system", "only System Transfer (opcode 2) is allowed")
            s.transfers.append(
                _pg.Transfer("sol", a[0], a[1], struct.unpack_from("<Q", d, 4)[0], program=p, authority=a[0])
            )
        elif p in (TOKEN_PROGRAM, TOKEN_2022_PROGRAM):
            if d[:1] == bytes([_pg.SPL_TRANSFER_CHECKED]) and len(d) == 10 and len(a) >= 4:
                s.transfers.append(
                    _pg.Transfer(
                        "spl",
                        a[0],
                        a[2],
                        struct.unpack_from("<Q", d, 1)[0],
                        mint=a[1],
                        decimals=d[9],
                        program=p,
                        authority=a[3],
                    )
                )
            elif (
                p == TOKEN_2022_PROGRAM
                and d[:2] == bytes([_pg.SPL22_TRANSFER_FEE_EXTENSION, _pg.SPL22_TRANSFER_CHECKED_WITH_FEE])
                and len(d) == 19
                and len(a) >= 4
            ):
                s.transfers.append(
                    _pg.Transfer(
                        "spl",
                        a[0],
                        a[2],
                        struct.unpack_from("<Q", d, 2)[0],
                        mint=a[1],
                        decimals=d[10],
                        fee=struct.unpack_from("<Q", d, 11)[0],
                        program=p,
                        authority=a[3],
                    )
                )
            else:
                raise InspectorError("ix_token", f"forbidden token opcode: {d[:2].hex() or 'empty'}")
        elif p == ATA_PROGRAM:
            if d != bytes([_pg.ATA_CREATE_IDEMPOTENT]) or len(a) != 6:
                raise InspectorError("ix_ata", "only Associated Token Account CreateIdempotent (opcode 1) is allowed")
            s.created_atas.append(tuple(a))
        elif p in MEMO_PROGRAMS:
            try:
                s.memos.append(d.decode("utf-8"))
            except UnicodeDecodeError:
                raise InspectorError("ix_memo", "memo instruction is not valid UTF-8") from None
        elif p == COMPUTE_BUDGET_PROGRAM:
            if d[:1] == b"\x02" and len(d) == 5:
                if s.has_explicit_cu_limit:
                    raise InspectorError("ix_compute", "duplicate SetComputeUnitLimit instruction")
                s.compute_unit_limit = struct.unpack_from("<I", d, 1)[0]
                s.has_explicit_cu_limit = True
            elif d[:1] == b"\x03" and len(d) == 9:
                if s.has_explicit_cu_price:
                    raise InspectorError("ix_compute", "duplicate SetComputeUnitPrice instruction")
                s.compute_unit_price = struct.unpack_from("<Q", d, 1)[0]
                s.has_explicit_cu_price = True
            else:
                raise InspectorError("ix_compute", "only SetComputeUnitLimit and SetComputeUnitPrice are allowed")
        else:
            raise InspectorError("ix_program", f"program {p} is outside the strict allowlist")
    return s


def validate_memo_text(memo: str, *, mode: str, invoice: dict[str, Any], cluster: str = "MAINNET") -> None:
    """Проверяет текст Memo согласно режиму политики без утечки секретов и инъекций."""
    if mode == "none":
        raise InspectorError("memo", "memo instructions are disabled by policy")
    if mode == "hash":
        if memo != _pg.expected_memo(invoice):
            raise InspectorError("memo", "memo does not match expected invoice SHA-256 prefix")
        return
    if mode == "padam":
        m = _PADAM_MEMO_RE.fullmatch(memo)
        if not m:
            raise InspectorError("memo", "memo must match strict PADAM-<CLUSTER>|<INVOICE>|<HEX> format")
        if m.group("cluster") != cluster.upper():
            raise InspectorError("memo", f"memo cluster {m.group('cluster')} != {cluster.upper()}")
        if m.group("invoice") != str(invoice.get("invoice_id", "")):
            raise InspectorError("memo", "memo invoice_id mismatch")
        return
    if mode == "invoice":
        if not _EXTERNAL_INVOICE_MEMO_RE.fullmatch(memo):
            raise InspectorError("memo", "external invoice memo contains disallowed characters or exceeds 128 chars")
        if _pg._memo_looks_like_key(memo):
            raise InspectorError("memo_secret", "external invoice memo resembles cryptographic key material")
        return
    if mode == "any":
        if len(memo) > 256:
            raise InspectorError("memo", "memo exceeds 256 characters")
        from .. import safety
        if safety.redact(memo)[1] or _pg._memo_looks_like_key(memo):
            raise InspectorError("memo_secret", "memo contains secret-like material")
        return
    raise InspectorError("policy_value", f"unknown memo mode: {mode!r}")


def inspect_transaction(
    raw_tx: bytes | str,
    *,
    invoice: dict[str, Any],
    payer: str,
    allowed_destinations: frozenset[str],
    allowed_mints: frozenset[str] = frozenset(),
    mint_decimals: dict[str, int] | None = None,
    fee_free_mints: frozenset[str] = frozenset(),
    max_fee_bps: int = 100,
    max_priority_fee_lamports: int = 100_000,
    min_amount: int = 0,
    amount_step: int = 0,
    cu_step: int = 0,
    memo_mode: str = "hash",
    cluster: str = "MAINNET",
    require_valid_signatures: bool = False,
) -> tuple[ParsedEnvelope, InspectedSummary]:
    """Полная детерминированная инспекция транзакции Solana с Round-Trip и проверкой Ed25519."""
    env = parse_and_reconstruct(raw_tx, allow_address_lookup_tables=False)
    summary = summarize_envelope(env)

    if payer not in env.signer_accounts:
        raise InspectorError("payer", "expected payer is not a required signer")
    extra_signers = env.signer_accounts - {payer}
    if extra_signers:
        raise InspectorError("signers", f"unexpected required signers: {sorted(extra_signers)}")

    if require_valid_signatures:
        for idx, signer_key in enumerate(env.account_keys[: env.num_required_signatures]):
            if idx >= len(env.signatures) or not verify_ed25519_signature(
                signer_key, env.message_bytes, env.signatures[idx]
            ):
                raise InspectorError("tx_signature", f"non-canonical or invalid Ed25519 signature for {signer_key}")
    else:
        # Даже в preflight-режиме (до подписи владельцем) отбрасываем неканонические НЕнулевые подписи.
        for sig in env.signatures:
            if sig != b"\x00" * 64 and not is_canonical_ed25519_sig(sig):
                raise InspectorError("tx_signature_malleable", "non-canonical Ed25519 signature scalar S")

    if len(summary.transfers) != 1:
        raise InspectorError("transfers", f"expected exactly 1 transfer instruction, found {len(summary.transfers)}")
    t = summary.transfers[0]

    if t.source not in env.writable_accounts or t.destination not in env.writable_accounts:
        raise InspectorError("tx_malformed", "transfer source or destination is read-only")

    dest_inv = str(invoice["destination"])
    if dest_inv in _pg.BLACKHOLES:
        raise InspectorError("blackhole", "destination is a system/program/burn address")
    if dest_inv not in allowed_destinations:
        raise InspectorError("payee", "destination is not in allowlist")

    if t.destination != dest_inv:
        if not (t.kind == "spl" and t.destination == _pg.associated_token_address(dest_inv, t.mint, t.program)):
            raise InspectorError("destination", "transaction destination does not match invoice")
        if not _pg.is_wallet_address(dest_inv):
            raise InspectorError("curve_domain", "ATA owner must be an Ed25519 wallet point on curve")

    if t.source in allowed_destinations or t.destination == payer:
        raise InspectorError("destination", "self-transfer or reversed payment direction forbidden")

    inv_mint = str(invoice.get("mint", ""))
    if (t.kind == "sol") != (not inv_mint) or (inv_mint and t.mint != inv_mint):
        raise InspectorError("mint", "transaction asset does not match invoice mint")
    if inv_mint and inv_mint not in allowed_mints:
        raise InspectorError("mint", "mint is not in allowlist")
    if t.authority != payer:
        raise InspectorError("source", "transfer authority differs from payer")

    if t.amount > int(invoice["amount"]):
        raise InspectorError("amount", "transfer amount exceeds invoice amount")
    if t.amount < min_amount:
        raise InspectorError("dust", f"transfer amount {t.amount} is below dust floor {min_amount}")
    if amount_step > 1 and t.amount % amount_step:
        raise InspectorError("amount_step", f"amount {t.amount} violates quantization step {amount_step}")

    if t.kind == "spl" and mint_decimals and t.mint in mint_decimals:
        if t.decimals != mint_decimals[t.mint]:
            raise InspectorError("decimals", f"token decimals {t.decimals} != expected {mint_decimals[t.mint]}")

    if len(summary.memos) > 1:
        raise InspectorError("memo", "at most one memo instruction per transaction")
    for memo_str in summary.memos:
        validate_memo_text(memo_str, mode=memo_mode, invoice=invoice, cluster=cluster)

    if len(summary.created_atas) > 1:
        raise InspectorError("ix_ata", "at most one ATA creation per transaction")
    for funder, ata, wallet, mint_a, sys_prog, tok_prog in summary.created_atas:
        if (
            t.kind != "spl"
            or funder != payer
            or ata != t.destination
            or wallet != dest_inv
            or mint_a != t.mint
            or sys_prog != SYSTEM_PROGRAM
            or tok_prog != t.program
            or ata != _pg.associated_token_address(wallet, mint_a, tok_prog)
        ):
            raise InspectorError("ix_ata", "ATA creation instruction does not match payment recipient")

    if t.program == TOKEN_2022_PROGRAM and t.fee == 0 and t.mint not in fee_free_mints:
        raise InspectorError("token_fee", "Token-2022 requires TransferCheckedWithFee unless mint is in fee_free_mints")
    if t.fee and t.fee * 10_000 > t.amount * max_fee_bps:
        raise InspectorError("token_fee", f"Token-2022 fee {t.fee} exceeds {max_fee_bps} bps")

    if summary.compute_unit_price and not summary.compute_unit_limit:
        raise InspectorError("priority_fee", "SetComputeUnitPrice requires explicit SetComputeUnitLimit")
    if cu_step > 1 and summary.compute_unit_limit and summary.compute_unit_limit % cu_step:
        raise InspectorError("cu_step", f"ComputeUnitLimit {summary.compute_unit_limit} violates quantization {cu_step}")
    prio_lamports = -(-summary.compute_unit_price * summary.compute_unit_limit // 1_000_000)
    if prio_lamports > max_priority_fee_lamports:
        raise InspectorError("priority_fee", f"priority fee {prio_lamports} exceeds {max_priority_fee_lamports}")

    return env, summary
