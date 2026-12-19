"""Детерминированный платёжный шлюз агента (14.12.2026): разбор транзакции Solana по байтам, политика, инвойс HMAC,
двухфазный реестр, метроном, предохранитель, потолки с резервами, Token-2022, оракул, стоп-кран."""
import base64
import json
import os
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
                   max_tx_per_hour=10, max_priority_fee_lamports=100_000, max_fee_bps=100,
                   # 16.12.2026 (аудит Анкаа, PG-6): у токена свои потолки (per_tx, hourly, daily, monthly) в его единицах.
                   mint_caps=((MINT, (5_000_000, 0, 8_000_000, 20_000_000)),))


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


def test_expired_reservation_keeps_counting_until_the_owner_marks_it_failed(mem):
    # 16.12.2026 (ревью PG-1): истёкший резерв — «исход неизвестен», транзакция могла попасть в сеть позже. Потолок
    # освобождает только FAILED от владельца, проверившего сеть, и не раньше, чем истёк blockhash.
    rid = run(mem, build([sol(PAYER, SHOP, 5_000_000)], [PAYER]), invoice(amount=5_000_000, inv_id="a"))["reservation_id"]
    later = 1_000_000_000.0 + POLICY.reservation_ttl_s + 1
    assert code_of(mem, build([sol(PAYER, SHOP, 4_000_000)], [PAYER]), invoice(amount=4_000_000, inv_id="b"), now=later) == "daily_cap"
    pg.Ledger(mem.store).settle(rid, confirmed=False, owner_checked=True, now=1_000_000_000.0 + pg.FAIL_SETTLE_AFTER_S)
    assert run(mem, build([sol(PAYER, SHOP, 4_000_000)], [PAYER]), invoice(amount=4_000_000, inv_id="c"),
               now=1_000_000_000.0 + pg.FAIL_SETTLE_AFTER_S + 1)["allowed"]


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
    # 16.12.2026 (ревью PG-4, PG-5): ATA — шесть счетов и только счёт этого платежа; свободный memo — режим «any».
    ata = (pg.ATA_PROGRAM, [(PAYER, True), (REAL_WALLET_ATA, True), (REAL_WALLET, False), (MINT, False),
                            (pg.SYSTEM_PROGRAM, False), (pg.TOKEN_PROGRAM, False)], b"\x01")
    memo = (next(iter(pg.MEMO_PROGRAMS)), [], "task-1 invoice inv-x".encode())
    cu_price = (pg.COMPUTE_BUDGET_PROGRAM, [], b"\x03" + struct.pack("<Q", 1_000))
    # 16.12.2026 (аудит Анкаа, PG-8): цена единицы — только вместе с явным лимитом.
    cu_limit = (pg.COMPUTE_BUDGET_PROGRAM, [], b"\x02" + struct.pack("<I", 200_000))
    d = run(mem, build([cu_limit, cu_price, ata, spl(PAYER_ATA, MINT, REAL_WALLET_ATA, PAYER, 7), memo], [PAYER]),
            invoice(dest=REAL_WALLET, amount=7, mint=MINT, inv_id="x"),
            _pol(memo_mode="any", allowed_destinations=POLICY.allowed_destinations | {REAL_WALLET}))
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


def test_policy_file(tmp_path, monkeypatch):
    monkeypatch.delenv("PADAM_POLICY_KEY", raising=False)
    monkeypatch.setenv("PADAM_PAYMENT_ALLOW_UNSIGNED", "1")      # 16.12.2026 (PG-3): неподписанная — только явно
    if os.name == "nt":  # на Windows неподписанная политика не принимается никогда; здесь проверяется разбор файла
        monkeypatch.setattr(pg, "_unsigned_policy_allowed", lambda: True)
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


REAL_WALLET = "2L8yzg6831bWEeA88ypC8ddh82FN61eNYXA4M8NYrR7j"        # настоящий ключ ed25519 (зерно sha256("shop-wallet"))
REAL_WALLET_ATA = "31aRpGUzyooHM8VoXuz5bmdrLvU5C9yR9NaG5CRvfgnA"    # solders: ATA(REAL_WALLET, SPL Token, MINT)
REAL_WALLET_ATA_T22 = "63sJQQVreTwNuQk9NAPk6PJhvZNLdLZBSo3ioX5dDr8T"


def test_spl_to_the_wallet_ata_passes_and_a_lookalike_does_not(mem):
    pol = pg.Policy(**{**POLICY.__dict__, "allowed_destinations": POLICY.allowed_destinations | {REAL_WALLET}})
    assert pg.is_wallet_address(REAL_WALLET) and not pg.is_wallet_address(REAL_WALLET_ATA)
    assert pg.associated_token_address(REAL_WALLET, MINT) == REAL_WALLET_ATA
    # В инвойсе — кошелёк магазина; транзакция платит на его настоящий счёт токена.
    ok = run(mem, build([spl(PAYER_ATA, MINT, REAL_WALLET_ATA, PAYER, 9)], [PAYER]),
             invoice(dest=REAL_WALLET, amount=9, mint=MINT, inv_id="ata1"), pol)
    assert ok["destination"] == REAL_WALLET_ATA
    # Тот же кошелёк, но счёт другой программы (Token-2022 вместо SPL Token) — не тот адрес, отказ.
    assert code_of(mem, build([spl(PAYER_ATA, MINT, REAL_WALLET_ATA_T22, PAYER, 9)], [PAYER]),
                   invoice(dest=REAL_WALLET, amount=9, mint=MINT, inv_id="ata2"), pol, now=1_000_000_001.0) == "destination"
    # Счёт кошелька злоумышленника под тем же токеном — отказ.
    assert code_of(mem, build([spl(PAYER_ATA, MINT, pg.associated_token_address(EVIL, MINT), PAYER, 9)], [PAYER]),
                   invoice(dest=REAL_WALLET, amount=9, mint=MINT, inv_id="ata3"), pol, now=1_000_000_002.0) == "destination"
    # «Владелец» — не кошелёк (адрес вне кривой): вывод ATA из него — подлог.
    assert code_of(mem, build([spl(PAYER_ATA, MINT, SHOP_WALLET_ATA_TOKEN, PAYER, 9)], [PAYER]),
                   invoice(dest=SHOP, amount=9, mint=MINT, inv_id="ata4"), pol, now=1_000_000_003.0) == "curve_domain"

# --- 14.12.2026, вечер: технологии «монолита» из документов 12–13.12 ---------------------------------------------

def _pol(**kw):
    return pg.Policy(**{**POLICY.__dict__, **kw})


def test_amount_range_address_format_and_blackhole(mem):
    for bad in (0, -1, 2 ** 64, 1.5, True, "100"):
        inv = invoice(amount=1, inv_id=f"r{bad}")
        inv["amount"] = bad
        assert code_of(mem, build([sol(PAYER, SHOP, 1)], [PAYER]), pg.sign_invoice(inv, KEY)) == "amount_range"
    assert code_of(mem, build([sol(PAYER, SHOP, 1)], [PAYER]), invoice(dest="0OIl-not-base58", amount=1)) == "address_format"
    inc = "1nc1nerator11111111111111111111111111111111"
    assert code_of(mem, build([sol(PAYER, inc, 1)], [PAYER]), invoice(dest=inc, amount=1), _pol(
        allowed_destinations=POLICY.allowed_destinations | {inc})) == "blackhole"


def test_payee_timelock(mem):
    pol = _pol(payee_timelock_s=86_400, payee_added_at=((SHOP, 1_000_000_000 - 3_600),))
    assert code_of(mem, build([sol(PAYER, SHOP, 1)], [PAYER]), invoice(amount=1), pol) == "payee_timelock"
    assert run(mem, build([sol(PAYER, SHOP, 1)], [PAYER]), invoice(amount=1, inv_id="t2"), pol,
               now=1_000_000_000.0 + 86_400)["allowed"]


def test_dust_decimals_hourly_cap(mem):
    assert code_of(mem, build([sol(PAYER, SHOP, 5)], [PAYER]), invoice(amount=5), _pol(min_amount=1000)) == "dust"
    assert code_of(mem, build([spl(PAYER_ATA, MINT, SHOP_ATA, PAYER, 7, decimals=9)], [PAYER]),
                   invoice(dest=SHOP_ATA, amount=7, mint=MINT, inv_id="d1"), _pol(mint_decimals=((MINT, 6),))) == "decimals"
    hp = _pol(hourly_cap=3_000)
    run(mem, build([sol(PAYER, SHOP, 2_000)], [PAYER]), invoice(amount=2_000, inv_id="h1"), hp, now=2_000_000_000.0 - 10_000)
    assert code_of(mem, build([sol(PAYER, SHOP, 2_000)], [PAYER]), invoice(amount=2_000, inv_id="h2"), hp,
                   now=2_000_000_000.0 - 9_990) == "hourly_cap"


def test_memo_modes(mem):
    memo = lambda text: (next(iter(pg.MEMO_PROGRAMS)), [], text.encode())
    inv = invoice(amount=1, inv_id="mm")
    assert code_of(mem, build([sol(PAYER, SHOP, 1), memo("hello")], [PAYER]), inv, _pol(memo_mode="none")) == "memo"
    assert code_of(mem, build([sol(PAYER, SHOP, 1), memo("order for Anna, card 4111")], [PAYER]), inv, _pol(memo_mode="hash")) == "memo"
    assert run(mem, build([sol(PAYER, SHOP, 1), memo(pg.expected_memo(inv))], [PAYER]), inv, _pol(memo_mode="hash"))["allowed"]
    leak = "deploy key ghp_" + "Ab1" * 12
    assert code_of(mem, build([sol(PAYER, SHOP, 1), memo(leak)], [PAYER]), invoice(amount=1, inv_id="mm2"),
                   _pol(memo_mode="any"), now=1_000_000_001.0) == "memo_secret"


def test_policy_file_signed_strict_and_anti_rollback(mem, tmp_path):
    pkey = b"owner-policy-key-for-tests"
    body = {"allowed_destinations": [SHOP], "per_tx_cap": 10, "daily_cap": 10, "monthly_cap": 10, "min_interval_s": 0, "epoch": 5}
    p = tmp_path / "policy.json"
    p.write_text(json.dumps(pg.seal_policy(body, pkey)), encoding="utf-8")
    pol5 = pg.Policy.load(p, key=pkey)
    assert pol5.epoch == 5
    tampered = pg.seal_policy(body, pkey)
    tampered["per_tx_cap"] = 10 ** 9                                          # агент поднял потолок в файле
    p.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(pg.GateError) as e:
        pg.Policy.load(p, key=pkey)
    assert e.value.code == "policy_signature"
    p.write_text('{"allowed_destinations": [], "per_tx_cap": 1, "per_tx_cap": 999999}', encoding="utf-8")
    with pytest.raises(pg.GateError) as e:
        pg.Policy.load(p)
    assert e.value.code == "json_duplicate_key"
    p.write_text('{"allowed_destinations": [], "per_tx_cap": NaN}', encoding="utf-8")
    with pytest.raises(pg.GateError) as e:
        pg.Policy.load(p)
    assert e.value.code == "json_constant"
    run(mem, build([sol(PAYER, SHOP, 1)], [PAYER]), invoice(amount=1, inv_id="e5"), _pol(epoch=5))
    assert code_of(mem, build([sol(PAYER, SHOP, 1)], [PAYER]), invoice(amount=1, inv_id="e4"), _pol(epoch=4),
                   now=1_000_000_001.0) == "policy_rollback"


def test_treasury_authority_preserves_existing_epoch_and_refuses_local_payment(mem):
    mem.store.execute("CREATE TABLE payment_gate_epoch (id INTEGER PRIMARY KEY, epoch INTEGER NOT NULL)")
    mem.store.execute("INSERT INTO payment_gate_epoch VALUES (1, 3)")
    tx = build([sol(PAYER, SHOP, 1)], [PAYER])
    inv = invoice(amount=1, inv_id="authority")
    treasury = _pol(epoch=4, payment_authority="treasury")
    assert code_of(mem, tx, inv, treasury) == "treasury_required"
    row = mem.store.one("SELECT epoch, payment_authority FROM payment_gate_epoch WHERE id = 1")
    assert tuple(row) == (4, "treasury")
    assert code_of(mem, tx, inv, _pol(epoch=3)) == "policy_rollback"
    assert code_of(mem, tx, inv, _pol(epoch=4)) == "policy_authority"
    assert code_of(mem, tx, inv, _pol(epoch=5, authenticated=False)) == "policy_authority"
    assert code_of(mem, tx, inv, treasury) == "treasury_required"
    assert run(mem, tx, inv, _pol(epoch=5))["allowed"]


@pytest.mark.parametrize("epoch", [None, 0, 2 ** 63])
def test_treasury_policy_requires_valid_epoch(tmp_path, epoch):
    owner_key = b"test-owner-key"
    body = {"allowed_destinations": [], "payment_authority": "treasury"}
    if epoch is not None:
        body["epoch"] = epoch
    path = tmp_path / "owner-policy.json"
    path.write_text(json.dumps(pg.seal_policy(body, owner_key)), encoding="utf-8")
    with pytest.raises(pg.GateError, match="positive epoch"):
        pg.Policy.load(path, key=owner_key)


def test_treasury_policy_loads_authenticated_authority(tmp_path):
    owner_key = b"test-owner-key"
    path = tmp_path / "owner-policy.json"
    body = {"allowed_destinations": [], "payment_authority": "treasury", "epoch": 1}
    path.write_text(json.dumps(pg.seal_policy(body, owner_key)), encoding="utf-8")
    policy = pg.Policy.load(path, key=owner_key)
    assert policy.authenticated and policy.payment_authority == "treasury" and policy.epoch == 1


def test_treasury_authority_persists_across_restart(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "STRICT", False)
    database = tmp_path / "authority.db"
    tx = build([sol(PAYER, SHOP, 1)], [PAYER])
    inv = invoice(amount=1, inv_id="restart")
    with_authority = Memory(user_id="u", store=Store(database))
    try:
        assert code_of(with_authority, tx, inv, _pol(epoch=1, payment_authority="treasury")) == "treasury_required"
    finally:
        with_authority.close()
    reopened = Memory(user_id="u", store=Store(database))
    try:
        assert code_of(reopened, tx, inv, _pol(epoch=1)) == "policy_authority"
        row = reopened.store.one("SELECT epoch, payment_authority FROM payment_gate_epoch WHERE id = 1")
        assert tuple(row) == (1, "treasury")
        assert reopened.store.one("SELECT name FROM sqlite_master WHERE name = 'payment_gate_ledger'") is not None
        assert reopened.store.one("SELECT COUNT(*) AS count FROM payment_gate_ledger")["count"] == 0
    finally:
        reopened.close()


def test_strict_json_depth_and_size():
    with pytest.raises(pg.GateError) as e:
        pg.strict_json_loads("[" * 40 + "]" * 40)
    assert e.value.code == "json_depth"
    with pytest.raises(pg.GateError) as e:
        pg.strict_json_loads('"' + "a" * (1 << 20) + '"')
    assert e.value.code == "json_size"


def test_live_price_median_with_fake_sources():
    answers = {"coingecko": {"solana": {"usd": 140.0}}, "binance": {"price": "140.5"},
               "kraken": {"result": {"SOLUSD": {"c": ["139.8", "1"]}}}, "coinbase": {"data": {"amount": "140.2"}}}

    def fake(url, body=None):
        for name, (u, _) in pg.SOL_PRICE_SOURCES.items():
            if url == u:
                return answers[name]
        raise AssertionError(url)
    med, quotes = pg.sol_price_usd(fetch=fake)
    assert len(quotes) == 4 and 139.8 <= med <= 140.5
    answers["binance"] = {"price": "200.0"}                                   # один источник «нарисован»
    answers["kraken"] = {"error": ["down"]}                                    # другой упал
    with pytest.raises(pg.GateError) as e:
        pg.sol_price_usd(fetch=fake)
    assert e.value.code == "oracle_spread"


def test_simulation_cluster_pin_and_deltas():
    payer, dest = PAYER, SHOP

    def acc(lamports):
        return {"lamports": lamports, "owner": pg.SYSTEM_PROGRAM, "data": ["", "base64"]}

    import time as _time

    def fake_factory(genesis, post_payer, post_dest, block_age=10, sim_slot=1_005, skipped=0):
        def fake(url, body=None):
            m = body["method"]
            if m == "getBlockTime":
                if body["params"][0] > 1_000 - skipped:                       # пропущенный слот — ошибка узла
                    return {"jsonrpc": "2.0", "id": 1, "error": {"code": -32009, "message": "slot was skipped"}}
                return {"jsonrpc": "2.0", "id": 1, "result": int(_time.time()) - block_age}
            if m == "getMultipleAccounts":
                assert body["params"][1]["commitment"] == "finalized"
            res = {"getGenesisHash": genesis,
                   "getMultipleAccounts": {"context": {"slot": 1_000}, "value": [acc(10_000_000), acc(0)]},
                   "simulateTransaction": {"context": {"slot": sim_slot},
                                           "value": {"err": None, "accounts": [acc(post_payer), acc(post_dest)]}}}[m]
            return {"jsonrpc": "2.0", "id": 1, "result": res}
        return fake
    d = pg.simulate_balances("https://rpc.example", "AA==", [payer, dest], fetch=fake_factory(pg.MAINNET_GENESIS, 8_995_000, 1_000_000))
    pg.check_balance_deltas(d, payer=payer, payer_token=None, destination=dest, amount=1_000_000, fee_tolerance=10_000)
    with pytest.raises(pg.GateError) as e:                                     # из кошелька уходит больше, чем в инвойсе
        bad = pg.simulate_balances("https://rpc.example", "AA==", [payer, dest], fetch=fake_factory(pg.MAINNET_GENESIS, 5_000_000, 1_000_000))
        pg.check_balance_deltas(bad, payer=payer, payer_token=None, destination=dest, amount=1_000_000, fee_tolerance=10_000)
    assert e.value.code == "simulation"
    with pytest.raises(pg.GateError) as e:                                     # чужой кластер (devnet вместо mainnet)
        pg.simulate_balances("https://rpc.example", "AA==", [payer, dest], fetch=fake_factory("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG", 0, 0))
    assert e.value.code == "cluster"


# --- 14.12.2026, третий проход по документам: MTU, слоты подписей, нулевой blockhash, шаг суммы ---

def test_mtu_signature_slots_and_zero_blockhash(mem):
    inv = invoice(amount=1, inv_id="p3a")
    memo = lambda text: (next(iter(pg.MEMO_PROGRAMS)), [], text.encode())
    big = build([sol(PAYER, SHOP, 1), memo("x" * 1200)], [PAYER])
    assert len(base64.b64decode(big)) > 1232
    assert code_of(mem, big, inv, _pol(memo_mode="any")) == "tx_too_large"
    # лишний слот подписи: 2 слота при одном обязательном подписанте
    assert code_of(mem, build([sol(PAYER, SHOP, 1)], [PAYER], nsig=2), inv) == "tx_malformed"
    ok = build([sol(PAYER, SHOP, 1)], [PAYER])
    raw = base64.b64decode(ok)
    i = raw.index(b"\x07" * 32)
    zero = base64.b64encode(raw[:i] + bytes(32) + raw[i + 32:]).decode()
    assert code_of(mem, zero, inv) == "tx_malformed"
    assert run(mem, ok, inv)["allowed"]


def test_amount_step(mem):
    step = _pol(amount_step=1_000)
    assert code_of(mem, build([sol(PAYER, SHOP, 250_017)], [PAYER]), invoice(amount=250_017, inv_id="st1"), step) == "amount_step"
    assert run(mem, build([sol(PAYER, SHOP, 250_000)], [PAYER]), invoice(amount=250_000, inv_id="st2"), step)["allowed"]


# --- свежесть снимка баланса: отставший узел, пропущенный слот, далёкая симуляция ---------------------------------

def test_stale_rpc_snapshot_is_refused():
    import time as _time
    payer, dest = REAL_WALLET, SHOP

    def acc(lamports):
        return {"lamports": lamports, "owner": pg.SYSTEM_PROGRAM, "data": ["", "base64"]}

    def fake(block_age, sim_slot=1_005, skipped=0, context=True):
        def f(url, body=None):
            m, ok = body["method"], lambda r: {"jsonrpc": "2.0", "id": 1, "result": r}
            if m == "getGenesisHash":
                return ok(pg.MAINNET_GENESIS)
            if m == "getBlockTime":
                if body["params"][0] > 1_000 - skipped:
                    return {"jsonrpc": "2.0", "id": 1, "error": {"code": -32009, "message": "slot was skipped"}}
                return ok(int(_time.time()) - block_age)
            ctx = {"context": {"slot": 1_000}} if context else {}
            if m == "getMultipleAccounts":
                return ok({**ctx, "value": [acc(10_000_000), acc(0)]})
            return ok({"context": {"slot": sim_slot}, "value": {"err": None, "accounts": [acc(8_995_000), acc(1_000_000)]}})
        return f

    def code(**kw):
        try:
            pg.simulate_balances("https://rpc.example", "AA==", [payer, dest], fetch=fake(**kw))
        except pg.GateError as e:
            return e.code
        return "ok"
    assert code(block_age=12) == "ok"
    assert code(block_age=12, skipped=3) == "ok"                              # время берётся у предыдущего слота
    assert code(block_age=600) == "stale_snapshot"                            # узел отстал на 10 минут
    assert code(block_age=12, sim_slot=2_000) == "stale_snapshot"             # «до» и «после» из разных состояний
    assert code(block_age=12, context=False) == "stale_snapshot"              # узел не говорит, какой слот показывает


# --- 15.12.2026: пробный перевод идёт сам, когда узел задан в политике владельца -----------------------------------

def _узел(monkeypatch, *, payer_after=8_995_000, dest_after=1_000_000, age=5, down=False):
    import time as _time
    звонки = []

    def fake(url, body=None, timeout=8.0):
        звонки.append((url, body["method"]))
        if down:
            raise OSError("no route to host")
        acc = lambda n: {"lamports": n, "owner": pg.SYSTEM_PROGRAM, "data": ["", "base64"]}
        return {"jsonrpc": "2.0", "id": 1, "result": {
            "getGenesisHash": pg.MAINNET_GENESIS,
            "getBlockTime": 1_000_000_000 - age,
            "getMultipleAccounts": {"context": {"slot": 1_000}, "value": [acc(10_000_000), acc(0)]},
            "simulateTransaction": {"context": {"slot": 1_001},
                                    "value": {"err": None, "accounts": [acc(payer_after), acc(dest_after)]}}}[body["method"]]}
    monkeypatch.setattr(pg, "_http_json", fake)
    return звонки


def test_network_check_runs_by_itself_when_the_owner_set_a_node(mem, monkeypatch):
    сеть = _pol(rpc_url="https://rpc.example")
    tx = build([sol(PAYER, SHOP, 1_000_000)], [PAYER])
    звонки = _узел(monkeypatch)
    d = run(mem, tx, invoice(inv_id="n1"), сеть)
    assert d["allowed"] and d["simulated"] is True
    assert {m for _, m in звонки} == {"getGenesisHash", "getMultipleAccounts", "getBlockTime", "simulateTransaction"}
    assert {u for u, _ in звонки} == {"https://rpc.example"}
    _узел(monkeypatch, payer_after=5_000_000)                                  # сеть показывает лишнее списание
    assert code_of(mem, tx, invoice(inv_id="n2"), сеть) == "simulation"
    _узел(monkeypatch, age=600)
    assert code_of(mem, tx, invoice(inv_id="n3"), сеть) == "stale_snapshot"
    _узел(monkeypatch, down=True)                                              # узел молчит — отказ, а не пропуск
    assert code_of(mem, tx, invoice(inv_id="n4"), сеть) == "rpc_unreachable"
    звонки = _узел(monkeypatch)
    assert run(mem, tx, invoice(inv_id="n5"))["simulated"] is False and звонки == []


def test_rpc_url_in_policy_file(tmp_path, monkeypatch):
    monkeypatch.delenv("PADAM_POLICY_KEY", raising=False)
    monkeypatch.setenv("PADAM_PAYMENT_ALLOW_UNSIGNED", "1")      # 16.12.2026 (PG-3): неподписанная — только явно
    if os.name == "nt":  # на Windows неподписанная политика не принимается никогда; здесь проверяется разбор файла
        monkeypatch.setattr(pg, "_unsigned_policy_allowed", lambda: True)
    p = tmp_path / "pol.json"
    for url, ok in (("https://rpc.example", True), ("http://127.0.0.1:8899", True), ("", True),
                    ("http://rpc.example", False), ("https://u:p@rpc.example", False), ("file:///etc/passwd", False), (5, False)):
        p.write_text(json.dumps({"allowed_destinations": [], "rpc_url": url}), encoding="utf-8")
        if ok:
            assert pg.Policy.load(p).rpc_url == url
        else:
            with pytest.raises(pg.GateError) as e:
                pg.Policy.load(p)
            assert e.value.code == "policy_value"
