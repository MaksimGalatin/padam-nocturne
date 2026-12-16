"""16.12.2026: ревью платёжного шлюза (PG-1, PG-2, PG-4, PG-5, PG-6, PG-7). Каждый тест падает на коде 0.9.6
(76c48cd) и проходит после исправления."""
import argparse
import json
import os
import struct
import threading
import time
from pathlib import Path

import pytest

from padam import cli, config, payment_gate as pg
from padam.memory import Memory
from padam.store import Store

from test_payment_gate_1412 import (KEY, MINT, PAYER, PAYER_ATA, POLICY, REAL_WALLET, REAL_WALLET_ATA, SHOP, SHOP_ATA,
                                    build, invoice, key, sol, spl, spl_fee)

T0 = 1_000_000_000.0


@pytest.fixture()
def mem(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "STRICT", False)
    m = Memory(user_id="u", store=Store(tmp_path / "p.db"))
    yield m
    m.close()


def _pol(**kw):
    return pg.Policy(**{**POLICY.__dict__, **kw})


def run(mem, tx, inv, policy=POLICY, now=T0):
    return pg.check(mem, tx, inv, policy=policy, invoice_key=KEY, payer=PAYER, now=now)


def code_of(mem, tx, inv, policy=POLICY, now=T0):
    with pytest.raises(pg.GateError) as e:
        run(mem, tx, inv, policy, now)
    return e.value.code


def _status(mem, rid):
    return mem.store.one("SELECT status FROM payment_gate_ledger WHERE id = ?", (rid,))["status"]


# --- PG-1: просроченный или «не прошедший» резерв продолжает занимать потолок ---------------------------------------

def test_pg1_expired_reservation_still_counts_toward_daily_cap(mem):
    # daily_cap 8 000 000: 5 000 000 + 4 000 000 не помещаются, даже когда первый резерв просрочен.
    run(mem, build([sol(PAYER, SHOP, 5_000_000)], [PAYER]), invoice(amount=5_000_000, inv_id="e1"))
    later = T0 + POLICY.reservation_ttl_s + 1
    assert code_of(mem, build([sol(PAYER, SHOP, 4_000_000)], [PAYER]), invoice(amount=4_000_000, inv_id="e2"),
                   now=later) == "daily_cap"


def test_pg1_report_scenario_four_payments_stay_within_the_cap(mem):
    # Ревью: четыре платежа по 5 000 000 при daily_cap 8 000 000 — одобрено 20 000 000. Теперь — не больше потолка.
    pol = _pol(daily_cap=8_000_000, monthly_cap=8_000_000)
    approved = 0
    for i in range(4):
        now = T0 + i * 61
        try:
            d = run(mem, build([sol(PAYER, SHOP, 5_000_000)], [PAYER]), invoice(amount=5_000_000, inv_id=f"r{i}"), pol, now)
            approved += d["amount"]
        except pg.GateError:
            pass
        rid = mem.store.one("SELECT id FROM payment_gate_ledger WHERE invoice_id = ?", (f"r{i}",))
        if rid:
            with pytest.raises(pg.GateError):                           # агент «объявляет» платёж несостоявшимся
                pg.Ledger(mem.store).settle(rid["id"], confirmed=False, reason="agent says it failed", now=now + 1)
    assert approved <= 8_000_000


def test_pg1_failed_needs_the_owner_and_an_expired_blockhash(mem):
    rid = run(mem, build([sol(PAYER, SHOP, 5_000_000)], [PAYER]), invoice(amount=5_000_000, inv_id="f1"))["reservation_id"]
    led = pg.Ledger(mem.store)
    with pytest.raises(pg.GateError) as e:
        led.settle(rid, confirmed=False, now=T0 + 10)
    assert e.value.code == "settle_unverified" and _status(mem, rid) == "RESERVED"
    with pytest.raises(pg.GateError) as e:                                # blockhash ещё может быть жив
        led.settle(rid, confirmed=False, owner_checked=True, now=T0 + pg.FAIL_SETTLE_AFTER_S - 1)
    assert e.value.code == "settle_too_early"
    led.settle(rid, confirmed=False, owner_checked=True, now=T0 + pg.FAIL_SETTLE_AFTER_S)
    assert _status(mem, rid) == "FAILED"
    # FAILED освобождает потолок.
    assert run(mem, build([sol(PAYER, SHOP, 5_000_000)], [PAYER]), invoice(amount=5_000_000, inv_id="f2"),
               now=T0 + pg.FAIL_SETTLE_AFTER_S + 1)["allowed"]


def test_pg1_late_confirmation_of_an_expired_reservation(mem):
    rid = run(mem, build([sol(PAYER, SHOP, 1_000)], [PAYER]), invoice(amount=1_000, inv_id="l1"))["reservation_id"]
    run(mem, build([sol(PAYER, SHOP, 1_000)], [PAYER]), invoice(amount=1_000, inv_id="l2"), now=T0 + 120)   # просрочит l1
    assert _status(mem, rid) == "EXPIRED"
    pg.Ledger(mem.store).settle(rid, confirmed=True, now=T0 + 130)
    assert _status(mem, rid) == "CONFIRMED"


def test_pg1_cli_pay_settle_failed_requires_the_owner_flag(mem, capsys):
    rid = run(mem, build([sol(PAYER, SHOP, 1_000)], [PAYER]), invoice(amount=1_000, inv_id="c1"),
              now=time.time())["reservation_id"]                       # команда сверяется с настоящими часами
    rc = cli.cmd_pay_settle(mem, argparse.Namespace(reservation_id=rid, failed=True, reason="agent says it failed"))
    assert rc == 2 and _status(mem, rid) == "RESERVED"
    capsys.readouterr()
    # С флагом владельца и вскоре после резерва — тоже отказ: транзакция ещё может попасть в сеть.
    rc = cli.cmd_pay_settle(mem, argparse.Namespace(reservation_id=rid, failed=True, reason="", owner_checked_chain=True))
    assert rc == 2 and _status(mem, rid) == "RESERVED"
    assert json.loads(capsys.readouterr().out)["code"] == "settle_too_early"


# --- PG-2: проверка и резерв — одна атомарная операция ------------------------------------------------------------

ONE_ONLY = dict(per_tx_cap=5_000_000, daily_cap=5_000_000, monthly_cap=5_000_000, max_tx_per_hour=1, min_interval_s=60)


def _slow_reserve(monkeypatch, delay=0.02):
    """Задержка перед INSERT: окно гонки становится шире, исход — детерминированным."""
    orig = pg.Ledger.reserve

    def slow(self, *a, **k):
        time.sleep(delay)
        return orig(self, *a, **k)
    monkeypatch.setattr(pg.Ledger, "reserve", slow)


def test_pg2_parallel_threads_cannot_both_pass_a_cap(mem, monkeypatch):
    _slow_reserve(monkeypatch)
    pol = _pol(**ONE_ONLY)
    allowed, barrier = [], threading.Barrier(8)

    def worker(i):
        barrier.wait()
        try:
            allowed.append(run(mem, build([sol(PAYER, SHOP, 5_000_000)], [PAYER]),
                               invoice(amount=5_000_000, inv_id=f"t{i}"), pol))
        except pg.GateError:
            pass
    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert len(allowed) == 1


def _proc_worker(db, i, q):
    config.STRICT = False
    orig = pg.Ledger.reserve

    def slow(self, *a, **k):
        time.sleep(0.05)
        return orig(self, *a, **k)
    pg.Ledger.reserve = slow
    m = Memory(user_id="u", store=Store(db))
    try:
        pg.check(m, build([sol(PAYER, SHOP, 5_000_000)], [PAYER]), invoice(amount=5_000_000, inv_id=f"p{i}"),
                 policy=_pol(**ONE_ONLY), invoice_key=KEY, payer=PAYER, now=T0)
        q.put(1)
    except pg.GateError:
        q.put(0)
    finally:
        m.close()


@pytest.mark.skipif(os.name != "posix", reason="fork")
def test_pg2_parallel_processes_cannot_both_pass_a_cap(tmp_path, monkeypatch):
    import multiprocessing as mp
    monkeypatch.setattr(config, "STRICT", False)
    db = tmp_path / "race.db"
    warm = Memory(user_id="u", store=Store(db))                       # схема и строка щита создаются до гонки:
    from padam import agentic_shield                                  # первая вставка shield_state сама не атомарна
    agentic_shield.is_lockdown_active(warm)
    warm.close()
    ctx = mp.get_context("fork")
    q = ctx.Queue()
    procs = [ctx.Process(target=_proc_worker, args=(db, i, q)) for i in range(6)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(60)
    assert sum(q.get(timeout=5) for _ in procs) == 1


# --- PG-4: создать можно только счёт этого платежа, и один ---------------------------------------------------------

def _ata(funder, wallet, mint=MINT, token_program=pg.TOKEN_PROGRAM, ata=None):
    ata = ata or pg.associated_token_address(wallet, mint, token_program)
    return (pg.ATA_PROGRAM, [(funder, True), (ata, True), (wallet, False), (mint, False), (pg.SYSTEM_PROGRAM, False),
                             (token_program, False)], b"\x01")


def _wallet_pol(**kw):
    return _pol(allowed_destinations=POLICY.allowed_destinations | {REAL_WALLET}, **kw)


def test_pg4_only_the_payments_own_ata_may_be_created(mem):
    pay = spl(PAYER_ATA, MINT, REAL_WALLET_ATA, PAYER, 9)
    inv = lambda i: invoice(dest=REAL_WALLET, amount=9, mint=MINT, inv_id=i)
    assert run(mem, build([_ata(PAYER, REAL_WALLET), pay], [PAYER]), inv("a0"), _wallet_pol())["allowed"]
    attacker = [key(f"attacker-wallet-{n}") for n in range(3)]
    # Лишние ATA чужих кошельков в том же одобренном платеже (ревью: восемь штук проходили).
    extra = [_ata(PAYER, w) for w in attacker]
    assert code_of(mem, build([_ata(PAYER, REAL_WALLET), *extra, pay], [PAYER]), inv("a1"), _wallet_pol(),
                   now=T0 + 1) == "ix_ata"
    # Одна ATA, но не получателя.
    assert code_of(mem, build([_ata(PAYER, attacker[0]), pay], [PAYER]), inv("a2"), _wallet_pol(), now=T0 + 2) == "ix_ata"
    # Две одинаковые ATA получателя — тоже больше одной.
    assert code_of(mem, build([_ata(PAYER, REAL_WALLET), _ata(PAYER, REAL_WALLET), pay], [PAYER]), inv("a3"),
                   _wallet_pol(), now=T0 + 3) == "ix_ata"
    # ATA к платежу в SOL не относится.
    assert code_of(mem, build([_ata(PAYER, REAL_WALLET), sol(PAYER, SHOP, 1)], [PAYER]), invoice(amount=1, inv_id="a4"),
                   _wallet_pol(), now=T0 + 4) == "ix_ata"
    # Неполная инструкция (4 счёта) — отказ.
    short = (pg.ATA_PROGRAM, [(PAYER, True), (REAL_WALLET_ATA, True), (REAL_WALLET, False), (MINT, False)], b"\x01")
    assert code_of(mem, build([short, pay], [PAYER]), inv("a5"), _wallet_pol(), now=T0 + 5) == "ix_ata"


# --- PG-5: memo по умолчанию — хеш, один memo, ключи в hex и массивах ---------------------------------------------

MEMO_PROGRAM = sorted(pg.MEMO_PROGRAMS)[0]


def memo(text):
    return (MEMO_PROGRAM, [], text.encode())


def test_pg5_default_memo_mode_is_hash(mem, tmp_path, monkeypatch):
    assert pg.Policy(allowed_destinations=frozenset()).memo_mode == "hash"
    monkeypatch.delenv("PADAM_POLICY_KEY", raising=False)
    monkeypatch.setenv("PADAM_PAYMENT_ALLOW_UNSIGNED", "1")      # PG-3: неподписанная политика — только явно
    if os.name == "nt":  # на Windows неподписанная политика не принимается никогда; здесь проверяется memo_mode
        monkeypatch.setattr(pg, "_unsigned_policy_allowed", lambda: True)
    p = tmp_path / "policy.json"
    p.write_text(json.dumps({"allowed_destinations": [SHOP], "per_tx_cap": 5}), encoding="utf-8")
    p.chmod(0o600)
    assert pg.Policy.load(p).memo_mode == "hash"
    assert code_of(mem, build([sol(PAYER, SHOP, 1), memo("free text")], [PAYER]), invoice(amount=1, inv_id="h1")) == "memo"


def test_pg5_one_memo_and_key_shapes_are_refused(mem):
    pol = _pol(memo_mode="any")
    secret = bytes(range(1, 33))
    hexkey = secret.hex()
    shapes = {
        "hex key": hexkey,
        "hex key split by spaces": " ".join(hexkey[i:i + 8] for i in range(0, 64, 8)),
        "keygen JSON array": json.dumps(list(secret + secret)),
        "base58 seed": pg.b58encode(secret),
    }
    for n, (name, text) in enumerate(shapes.items()):
        assert code_of(mem, build([sol(PAYER, SHOP, 1), memo(text)], [PAYER]), invoice(amount=1, inv_id=f"k{n}"), pol,
                       now=T0 + n) == "memo_secret", name
    # Ключ, разрезанный на два memo, — отказ уже по числу memo.
    assert code_of(mem, build([sol(PAYER, SHOP, 1), memo(hexkey[:32]), memo(hexkey[32:])], [PAYER]),
                   invoice(amount=1, inv_id="k9"), pol, now=T0 + 9) == "memo"
    assert code_of(mem, build([sol(PAYER, SHOP, 1), memo("a"), memo("b")], [PAYER]), invoice(amount=1, inv_id="k10"),
                   pol, now=T0 + 10) == "memo"
    # Обычный текст в режиме «any» проходит.
    assert run(mem, build([sol(PAYER, SHOP, 1), memo("order 42, two cups of coffee")], [PAYER]),
               invoice(amount=1, inv_id="k11"), pol, now=T0 + 11)["allowed"]


# --- PG-6: потолки на каждый токен в его единицах — записано в документации ---------------------------------------

def test_pg6_per_asset_caps_are_documented():
    doc = (Path(__file__).resolve().parents[1] / "docs" / "PAYMENT_GATE.md").read_text(encoding="utf-8")
    assert "Caps are per asset" in doc and "base units" in doc and "no price" in doc.lower()


# --- PG-7: Token-2022 и комиссия токена ----------------------------------------------------------------------------

def test_pg7_plain_transfer_checked_on_token_2022_needs_a_fee_free_mint(mem):
    plain22 = spl(PAYER_ATA, MINT, SHOP_ATA, PAYER, 500_000, program=pg.TOKEN_2022_PROGRAM)
    assert code_of(mem, build([plain22], [PAYER]), invoice(dest=SHOP_ATA, amount=500_000, mint=MINT, inv_id="z1")) == "token_fee"
    assert run(mem, build([plain22], [PAYER]), invoice(dest=SHOP_ATA, amount=500_000, mint=MINT, inv_id="z2"),
               _pol(fee_free_mints=frozenset({MINT})), now=T0 + 1)["allowed"]
    # TransferCheckedWithFee по-прежнему проходит в пределах max_fee_bps и отвергается выше.
    assert run(mem, build([spl_fee(PAYER_ATA, MINT, SHOP_ATA, PAYER, 500_000, 2_000)], [PAYER]),
               invoice(dest=SHOP_ATA, amount=500_000, mint=MINT, inv_id="z3"), now=T0 + 2)["allowed"]
    # Обычный SPL Token не затронут.
    assert run(mem, build([spl(PAYER_ATA, MINT, SHOP_ATA, PAYER, 7)], [PAYER]),
               invoice(dest=SHOP_ATA, amount=7, mint=MINT, inv_id="z4"), now=T0 + 3)["allowed"]


def test_pg7_simulation_requires_the_payee_to_receive_the_amount_minus_the_allowed_fee():
    payer, src, dst = key("p"), key("src"), key("dst")

    def deltas(got):
        return {payer: {"lamports_before": 10_000_000, "lamports_after": 9_995_000, "token_before": None, "token_after": None},
                src: {"lamports_before": 0, "lamports_after": 0, "token_before": 2_000_000, "token_after": 1_000_000},
                dst: {"lamports_before": 0, "lamports_after": 0, "token_before": 0, "token_after": got}}
    pg.check_balance_deltas(deltas(990_000), payer=payer, payer_token=src, destination=dst, amount=1_000_000,
                            fee_tolerance=10_000, max_fee_bps=100)
    with pytest.raises(pg.GateError) as e:                              # получатель получает 1 из 1 000 000
        pg.check_balance_deltas(deltas(1), payer=payer, payer_token=src, destination=dst, amount=1_000_000,
                                fee_tolerance=10_000, max_fee_bps=100)
    assert e.value.code == "simulation"
