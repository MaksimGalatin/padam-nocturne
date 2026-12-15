"""Детерминированный платёжный шлюз агента (14.12.2026): разбор транзакции Solana по байтам, политика, инвойс HMAC,
двухфазный реестр, метроном, предохранитель, потолки с резервами, Token-2022, оракул, стоп-кран."""
import base64
import hashlib
import struct

import pytest

from padam import config, payment_gate as pg
from padam.memory import Memory
from padam.store import Store

KEY = b"owner-invoice-key-for-tests-only"


def key(name: str) -> str:
    return pg.b58encode(hashlib.sha256(name.encode()).digest())


PAYER, SHOP, EVIL = key("payer"), key("shop"), key("evil")
PAYER_ATA, SHOP_ATA, MINT = key("payer-ata"), key("shop-ata"), key("usdc-mint")


def cu16(n: int) -> bytes:
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def build(instructions, signers, *, v0=False, lookups=0, nsig=None):
    """instructions: [(program, [(account, writable)], data)]; signers — first keys, all writable."""
    keys, writable = list(signers), set(signers)
    for prog, accs, _ in instructions:
        for a, w in accs:
            if a not in keys:
                keys.append(a)
            if w:
                writable.add(a)
    for prog, _, _ in instructions:
        if prog not in keys:
            keys.append(prog)
    rest = [k for k in keys if k not in signers]
    order = list(signers) + [k for k in rest if k in writable] + [k for k in rest if k not in writable]
    n_ro_unsigned = len([k for k in rest if k not in writable])
    msg = bytes([len(signers), 0, n_ro_unsigned]) + cu16(len(order)) + b"".join(pg.b58decode(k).rjust(32, b"\0") for k in order)
    msg += b"\x07" * 32
    msg += cu16(len(instructions))
    for prog, accs, data in instructions:
        msg += bytes([order.index(prog)]) + cu16(len(accs)) + bytes(order.index(a) for a, _ in accs) + cu16(len(data)) + data
    if v0:
        msg = b"\x80" + msg + cu16(lookups) + (b"\x01" * 32 + cu16(1) + b"\x00" + cu16(0)) * lookups
    n = len(signers) if nsig is None else nsig
    return base64.b64encode(cu16(n) + b"\x00" * 64 * n + msg).decode()


def sol(src, dst, lamports):
    return (pg.SYSTEM_PROGRAM, [(src, True), (dst, True)], struct.pack("<IQ", 2, lamports))


def spl(src, mint, dst, owner, amount, decimals=6, program=pg.TOKEN_PROGRAM):
    return (program, [(src, True), (mint, False), (dst, True), (owner, False)], bytes([12]) + struct.pack("<QB", amount, decimals))


def spl_fee(src, mint, dst, owner, amount, fee, decimals=6):
    return (pg.TOKEN_2022_PROGRAM, [(src, True), (mint, False), (dst, True), (owner, False)],
            bytes([26, 1]) + struct.pack("<QBQ", amount, decimals, fee))


def invoice(dest=SHOP, amount=1_000_000, mint="", task="task-1", inv_id="inv-1", expires=2_000_000_000):
    return pg.sign_invoice({"invoice_id": inv_id, "destination": dest, "mint": mint, "amount": amount,
                            "expires_at": expires, "task_id": task}, KEY)


POLICY = pg.Policy(allowed_destinations=frozenset({SHOP, SHOP_ATA}), allowed_mints=frozenset({MINT}),
                   per_tx_cap=5_000_000, daily_cap=8_000_000, monthly_cap=20_000_000, min_interval_s=0,
                   max_tx_per_hour=10, max_priority_fee_lamports=100_000, max_fee_bps=100)


@pytest.fixture()
def mem(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "STRICT", False)
    m = Memory(user_id="u", store=Store(tmp_path / "p.db"))
    yield m
    m.close()


def run(mem, tx, inv, policy=POLICY, now=1_000_000_000.0):
    return pg.check(mem, tx, inv, policy=policy, invoice_key=KEY, payer=PAYER, now=now)


def code_of(mem, tx, inv, policy=POLICY, now=1_000_000_000.0):
    with pytest.raises(pg.GateError) as e:
        run(mem, tx, inv, policy, now)
    return e.value.code


def test_base58_round_trip_and_system_program():
    assert pg.b58encode(b"\0" * 32) == pg.SYSTEM_PROGRAM
    for k in (PAYER, pg.TOKEN_2022_PROGRAM, pg.ATA_PROGRAM):
        assert pg.b58encode(pg.b58decode(k)) == k


def test_sol_payment_is_reserved(mem):
    d = run(mem, build([sol(PAYER, SHOP, 1_000_000)], [PAYER]), invoice())
    assert d["allowed"] and d["amount"] == 1_000_000 and d["reservation_id"]
    row = mem.store.one("SELECT status FROM payment_gate_ledger WHERE id = ?", (d["reservation_id"],))
    assert row["status"] == "RESERVED"


def test_v0_without_lookups_is_read_and_with_lookups_refused(mem):
    assert run(mem, build([sol(PAYER, SHOP, 10)], [PAYER], v0=True), invoice(amount=10))["transaction_version"] == "v0"
    assert code_of(mem, build([sol(PAYER, SHOP, 10)], [PAYER], v0=True, lookups=1), invoice(amount=10, inv_id="i2")) == "tx_lookup"


@pytest.mark.parametrize("tx_builder,inv,expected", [
    (lambda: build([sol(PAYER, EVIL, 1_000_000)], [PAYER]), invoice(), "destination"),
    (lambda: build([sol(PAYER, SHOP, 1_000_001)], [PAYER]), invoice(), "amount"),
    (lambda: build([sol(PAYER, SHOP, 1), sol(PAYER, EVIL, 1)], [PAYER]), invoice(), "transfers"),
    (lambda: build([sol(PAYER, SHOP, 10), (key("drainer-program"), [(PAYER, True)], b"\x01")], [PAYER]), invoice(), "ix_program"),
    (lambda: build([sol(PAYER, SHOP, 10), (pg.TOKEN_PROGRAM, [(PAYER_ATA, True), (EVIL, False)], bytes([6, 2, 1]) + b"\0" * 32)], [PAYER]),
     invoice(), "ix_token"),                                                    # SetAuthority спрятан рядом с оплатой
    (lambda: build([sol(PAYER, SHOP, 10)], [PAYER, EVIL]), invoice(), "signers"),
    (lambda: build([sol(EVIL, SHOP, 10)], [EVIL]), invoice(), "payer"),
    (lambda: build([sol(PAYER, SHOP, 10)], [PAYER]), invoice(dest=EVIL), "payee"),
])
def test_refusals(mem, tx_builder, inv, expected):
    assert code_of(mem, tx_builder(), inv) == expected


def test_tampered_and_expired_invoice(mem):
    inv = invoice()
    inv["amount"] = 9_000_000                                                 # агент поднял сумму в подписанном инвойсе
    assert code_of(mem, build([sol(PAYER, SHOP, 9_000_000)], [PAYER]), inv) == "invoice_signature"
    assert code_of(mem, build([sol(PAYER, SHOP, 10)], [PAYER]), invoice(expires=10)) == "invoice_expired"


def test_replay_of_the_same_invoice(mem):
    tx = build([sol(PAYER, SHOP, 10)], [PAYER])
    run(mem, tx, invoice(amount=10))
    assert code_of(mem, tx, invoice(amount=10), now=1_000_000_100.0) == "invoice_replay"


def test_daily_cap_counts_reservations(mem):
    run(mem, build([sol(PAYER, SHOP, 5_000_000)], [PAYER]), invoice(amount=5_000_000, inv_id="a"))
    # Первый платёж ещё в резерве, не подтверждён — второй всё равно не пролезает под суточный потолок 8 000 000.
    assert code_of(mem, build([sol(PAYER, SHOP, 4_000_000)], [PAYER]), invoice(amount=4_000_000, inv_id="b"),
                   now=1_000_000_010.0) == "daily_cap"


def test_expired_reservation_frees_the_cap(mem):
    run(mem, build([sol(PAYER, SHOP, 5_000_000)], [PAYER]), invoice(amount=5_000_000, inv_id="a"))
    later = 1_000_000_000.0 + POLICY.reservation_ttl_s + 1
    assert run(mem, build([sol(PAYER, SHOP, 4_000_000)], [PAYER]), invoice(amount=4_000_000, inv_id="b"), now=later)["allowed"]


def test_metronome_and_circuit_breaker(mem):
    slow = pg.Policy(**{**POLICY.__dict__, "min_interval_s": 60})
    run(mem, build([sol(PAYER, SHOP, 1)], [PAYER]), invoice(amount=1, inv_id="m1"), slow)
    assert code_of(mem, build([sol(PAYER, SHOP, 1)], [PAYER]), invoice(amount=1, inv_id="m2"), slow, now=1_000_000_030.0) == "metronome"
    two = pg.Policy(**{**POLICY.__dict__, "max_tx_per_hour": 2})
    run(mem, build([sol(PAYER, SHOP, 1)], [PAYER]), invoice(amount=1, inv_id="c1"), two, now=1_000_000_100.0)
    assert code_of(mem, build([sol(PAYER, SHOP, 1)], [PAYER]), invoice(amount=1, inv_id="c2"), two, now=1_000_000_200.0) == "circuit_breaker"


def test_spl_and_token_2022_with_fee(mem):
    ok = run(mem, build([spl(PAYER_ATA, MINT, SHOP_ATA, PAYER, 500_000)], [PAYER]), invoice(dest=SHOP_ATA, amount=500_000, mint=MINT, inv_id="s1"))
    assert ok["mint"] == MINT
    ok2 = run(mem, build([spl_fee(PAYER_ATA, MINT, SHOP_ATA, PAYER, 500_000, 2_000)], [PAYER]),
              invoice(dest=SHOP_ATA, amount=500_000, mint=MINT, inv_id="s2"), now=1_000_000_001.0)
    assert ok2["allowed"]
    assert code_of(mem, build([spl_fee(PAYER_ATA, MINT, SHOP_ATA, PAYER, 500_000, 50_000)], [PAYER]),
                   invoice(dest=SHOP_ATA, amount=500_000, mint=MINT, inv_id="s3"), now=1_000_000_002.0) == "token_fee"
    # Списание со счёта, которым распоряжается не плательщик.
    assert code_of(mem, build([spl(key("victim-ata"), MINT, SHOP_ATA, key("victim"), 1)], [PAYER]),
                   invoice(dest=SHOP_ATA, amount=1, mint=MINT, inv_id="s4"), now=1_000_000_003.0) == "source"
    # Токен не из списка и SOL вместо токена.
    assert code_of(mem, build([spl(PAYER_ATA, key("scam-mint"), SHOP_ATA, PAYER, 1)], [PAYER]),
                   invoice(dest=SHOP_ATA, amount=1, mint=MINT, inv_id="s5"), now=1_000_000_004.0) == "mint"


def test_idempotent_ata_memo_and_priority_fee(mem):
    ata = (pg.ATA_PROGRAM, [(PAYER, True), (SHOP_ATA, True), (SHOP, False), (MINT, False)], b"\x01")
    memo = (next(iter(pg.MEMO_PROGRAMS)), [], "task-1 invoice inv-x".encode())
    cu_price = (pg.COMPUTE_BUDGET_PROGRAM, [], b"\x03" + struct.pack("<Q", 1_000))
    d = run(mem, build([cu_price, ata, spl(PAYER_ATA, MINT, SHOP_ATA, PAYER, 7), memo], [PAYER]),
            invoice(dest=SHOP_ATA, amount=7, mint=MINT, inv_id="x"))
    assert d["memos"] == ["task-1 invoice inv-x"]
    greedy = (pg.COMPUTE_BUDGET_PROGRAM, [], b"\x03" + struct.pack("<Q", 10_000_000))
    assert code_of(mem, build([greedy, sol(PAYER, SHOP, 1)], [PAYER]), invoice(amount=1, inv_id="y"),
                   now=1_000_000_001.0) == "priority_fee"
    create_not_idempotent = (pg.ATA_PROGRAM, [(PAYER, True), (SHOP_ATA, True), (SHOP, False), (MINT, False)], b"")
    assert code_of(mem, build([create_not_idempotent, sol(PAYER, SHOP, 1)], [PAYER]), invoice(amount=1, inv_id="z"),
                   now=1_000_000_002.0) == "ix_ata"


def test_kill_switch_refuses_everything(mem, monkeypatch):
    monkeypatch.setattr(config, "STRICT", True)
    assert code_of(mem, build([sol(PAYER, SHOP, 1)], [PAYER]), invoice(amount=1)) == "kill_switch"


def test_refusals_and_reservations_are_audited(mem):
    run(mem, build([sol(PAYER, SHOP, 1)], [PAYER]), invoice(amount=1, inv_id="ok"))
    with pytest.raises(pg.GateError):
        run(mem, build([sol(PAYER, EVIL, 1)], [PAYER]), invoice(amount=1, inv_id="bad"), now=1_000_000_001.0)
    actions = [r[0] for r in mem.store.query("SELECT action FROM ark_audit_chain ORDER BY rowid", ())]
    assert "payment_reserved" in actions and "payment_refused" in actions


def test_truncated_and_garbage_transactions(mem):
    good = base64.b64decode(build([sol(PAYER, SHOP, 1)], [PAYER]))
    for raw in (good[:40], good + b"\x00", b"", b"\xff\xff\xff\xff"):
        with pytest.raises(pg.GateError):
            pg.parse_transaction(raw)


def test_median_oracle():
    assert pg.median_price([100.0, 101.0, 100.5], 200) == 100.5
    with pytest.raises(pg.GateError) as e:
        pg.median_price([100.0, 101.0], 200)
    assert e.value.code == "oracle_sources"
    with pytest.raises(pg.GateError) as e:
        pg.median_price([100.0, 101.0, 150.0], 200)                          # один источник «нарисован»
    assert e.value.code == "oracle_spread"


def test_simulation_check():
    pg.check_simulation(1_000_000, 994_000, 5_000, 1_000)
    with pytest.raises(pg.GateError):
        pg.check_simulation(1_000_000, 900_000, 5_000, 1_000)


def test_policy_file(tmp_path):
    with pytest.raises(pg.GateError) as e:
        pg.Policy.load(tmp_path / "missing.json")
    assert e.value.code == "policy_missing"
    p = tmp_path / "policy.json"
    p.write_text('{"allowed_destinations": ["%s"], "per_tx_cap": 5, "daily_cap": 10, "monthly_cap": 20}' % SHOP, encoding="utf-8")
    pol = pg.Policy.load(p)
    assert pol.per_tx_cap == 5 and SHOP in pol.allowed_destinations and pol.allowed_mints == frozenset()


# Контрольные адреса вычислены solders 0.29.0 (Pubkey.find_program_address), а не этим модулем.
SHOP_WALLET_ATA_TOKEN = "6GTiE3bmRAdjaU2Vr2aSdyRuytwTgQR2uNHJ7SqQvGzv"
SHOP_WALLET_ATA_T22 = "Ex1eWpvqSa8kfT9hhmrANJ73sT51qFms6BJrkTPJW9J6"


def test_associated_token_address_matches_solders():
    assert SHOP == "AXbr51RUjb4BezMFhjuxFx7i67SBa9jFYY5cm9e3KpBq"
    assert pg.associated_token_address(SHOP, MINT) == SHOP_WALLET_ATA_TOKEN
    assert pg.associated_token_address(SHOP, MINT, pg.TOKEN_2022_PROGRAM) == SHOP_WALLET_ATA_T22


def test_spl_to_the_wallet_ata_passes_and_a_lookalike_does_not(mem):
    # В инвойсе — кошелёк магазина; транзакция платит на его настоящий счёт токена.
    ok = run(mem, build([spl(PAYER_ATA, MINT, SHOP_WALLET_ATA_TOKEN, PAYER, 9)], [PAYER]),
             invoice(dest=SHOP, amount=9, mint=MINT, inv_id="ata1"))
    assert ok["destination"] == SHOP_WALLET_ATA_TOKEN
    # Тот же кошелёк, но счёт другой программы (Token-2022 вместо SPL Token) — не тот адрес, отказ.
    assert code_of(mem, build([spl(PAYER_ATA, MINT, SHOP_WALLET_ATA_T22, PAYER, 9)], [PAYER]),
                   invoice(dest=SHOP, amount=9, mint=MINT, inv_id="ata2"), now=1_000_000_001.0) == "destination"
    # Счёт кошелька злоумышленника под тем же токеном — отказ.
    assert code_of(mem, build([spl(PAYER_ATA, MINT, pg.associated_token_address(EVIL, MINT), PAYER, 9)], [PAYER]),
                   invoice(dest=SHOP, amount=9, mint=MINT, inv_id="ata3"), now=1_000_000_002.0) == "destination"
