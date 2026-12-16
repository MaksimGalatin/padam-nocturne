"""16.12.2026 (аудит Анкаа): платёжный шлюз, второй проход — PG-3, PG-6 … PG-13 из ревью платёжного шлюза.

Каждый тест падает на коде 0a7ac79 (ankaa/audit-096) и проходит после исправления. Политики собираются через `_pol`,
который отбрасывает поля, которых нет в Policy: так тест на старом коде доходит до проверки и падает на ней, а не на
конструкторе."""
import argparse
import base64
import dataclasses
import hashlib
import json
import os
import struct
import time
from pathlib import Path

import pytest

from padam import cli, config, payment_gate as pg
from padam.memory import Memory
from padam.store import Store

from test_payment_gate_1412 import KEY, MINT, PAYER, PAYER_ATA, SHOP, SHOP_ATA, build, cu16, invoice, key, sol, spl

T0 = 1_000_000_000.0
POLICY_KEY = b"owner-policy-key-for-tests-0123"
_FIELDS = {f.name for f in dataclasses.fields(pg.Policy)}


def _pol(**kw):
    base = dict(allowed_destinations=frozenset({SHOP, SHOP_ATA}), allowed_mints=frozenset({MINT}),
                per_tx_cap=5_000_000, daily_cap=8_000_000, monthly_cap=20_000_000, min_interval_s=0,
                max_tx_per_hour=100, max_priority_fee_lamports=100_000, max_fee_bps=100,
                mint_caps=((MINT, (5_000_000, 0, 8_000_000, 20_000_000)),))
    base.update(kw)
    return pg.Policy(**{k: v for k, v in base.items() if k in _FIELDS})


@pytest.fixture()
def mem(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "STRICT", False)
    monkeypatch.delenv("PADAM_POLICY_KEY", raising=False)
    monkeypatch.delenv("PADAM_PAYMENT_POLICY", raising=False)
    monkeypatch.delenv("PADAM_PAYMENT_ALLOW_UNSIGNED", raising=False)
    m = Memory(user_id="u", store=Store(tmp_path / "p.db"))
    yield m
    m.close()


def run(mem, tx, inv, policy, now=T0):
    return pg.check(mem, tx, inv, policy=policy, invoice_key=KEY, payer=PAYER, now=now)


def code_of(mem, tx, inv, policy, now=T0):
    with pytest.raises(pg.GateError) as e:
        run(mem, tx, inv, policy, now)
    return e.value.code


def _policy_file(dirpath: Path, body: dict, *, signed: bool, name="payment_policy.json") -> Path:
    dirpath.mkdir(parents=True, exist_ok=True)
    dirpath.chmod(0o700)
    p = dirpath / name
    p.write_text(json.dumps(pg.seal_policy(body, POLICY_KEY) if signed else body), encoding="utf-8")
    p.chmod(0o600)
    return p


def _load_code(*a, **k):
    with pytest.raises(pg.GateError) as e:
        pg.Policy.load(*a, **k)
    return e.value.code


def _refusals(mem):
    return [json.loads(r[0]) for r in mem.store.query(
        "SELECT details FROM ark_audit_chain WHERE action = 'payment_refused' ORDER BY rowid", ())]


SOL_BODY = {"allowed_destinations": [SHOP], "per_tx_cap": 5_000_000, "daily_cap": 8_000_000, "monthly_cap": 8_000_000,
            "min_interval_s": 0}


# --- PG-3: CLI и политика доверяли тому, кто их запускает ---------------------------------------------------------

def test_pg3_unsigned_policy_is_refused_unless_the_owner_opts_in(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "STRICT", False)
    monkeypatch.delenv("PADAM_POLICY_KEY", raising=False)
    monkeypatch.delenv("PADAM_PAYMENT_ALLOW_UNSIGNED", raising=False)
    p = _policy_file(tmp_path / "pol", SOL_BODY, signed=False)
    assert _load_code(p) == "policy_unsigned"
    monkeypatch.setenv("PADAM_PAYMENT_ALLOW_UNSIGNED", "1")           # явное (и более слабое) разрешение владельца
    if os.name == "nt":
        assert _load_code(p) == "policy_unsigned"                      # на Windows разрешение не действует вовсе
    else:
        pol = pg.Policy.load(p)
        assert pol.per_tx_cap == 5_000_000 and pol.authenticated is False
        monkeypatch.setattr(config, "STRICT", True)                    # под PADAM_STRICT разрешение не действует
        assert _load_code(p) == "policy_unsigned"
    monkeypatch.setattr(config, "STRICT", False)
    signed = _policy_file(tmp_path / "pol2", SOL_BODY, signed=True)
    assert pg.Policy.load(signed, key=POLICY_KEY).authenticated is True


def test_pg3_policy_path_from_the_caller_must_be_signed(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "STRICT", False)
    monkeypatch.delenv("PADAM_POLICY_KEY", raising=False)
    monkeypatch.setenv("PADAM_PAYMENT_ALLOW_UNSIGNED", "1")
    agent = _policy_file(tmp_path / "agent", {**SOL_BODY, "allowed_destinations": [key("evil")]}, signed=False)
    monkeypatch.setenv("PADAM_PAYMENT_POLICY", str(agent))
    assert _load_code() == "policy_unsigned"                           # путь из окружения — только подписанный
    owner = _policy_file(tmp_path / "owner", SOL_BODY, signed=True)
    monkeypatch.setenv("PADAM_PAYMENT_POLICY", str(owner))
    assert pg.Policy.load(key=POLICY_KEY).authenticated is True
    monkeypatch.setattr(config, "STRICT", True)
    assert _load_code(key=POLICY_KEY) == "policy_path"                 # под PADAM_STRICT путь из окружения не берётся


def _pay_check(mem, tmp_path, monkeypatch, capsys, policy_path, dest=SHOP, amount=1_000, inv_id="cli-1"):
    monkeypatch.setenv("PADAM_INVOICE_KEY", KEY.decode())
    inv = tmp_path / f"{inv_id}.json"
    inv.write_text(json.dumps(invoice(dest=dest, amount=amount, inv_id=inv_id, expires=int(time.time()) + 600)))
    capsys.readouterr()
    rc = cli.cmd_pay_check(mem, argparse.Namespace(tx=build([sol(PAYER, dest, amount)], [PAYER]), invoice=str(inv),
                                                   payer=PAYER, policy=policy_path))
    return rc, json.loads(capsys.readouterr().out)


def test_pg3_pay_check_policy_flag_accepts_only_a_signed_policy(mem, tmp_path, monkeypatch, capsys):
    evil = key("evil")
    agent = _policy_file(tmp_path / "agent", {**SOL_BODY, "allowed_destinations": [evil], "epoch": 999}, signed=False)
    monkeypatch.setenv("PADAM_PAYMENT_ALLOW_UNSIGNED", "1")            # даже с ним: путь задал вызывающий
    rc, out = _pay_check(mem, tmp_path, monkeypatch, capsys, str(agent), dest=evil, inv_id="cli-evil")
    assert rc == 2 and out["code"] == "policy_unsigned"
    monkeypatch.setattr(config, "STRICT", True)
    rc, out = _pay_check(mem, tmp_path, monkeypatch, capsys, str(agent), dest=evil, inv_id="cli-strict")
    assert rc == 2 and out["code"] == "policy_path"


@pytest.mark.skipif(os.name == "nt", reason="на Windows неподписанная политика не принимается вовсе")
def test_pg3_epoch_of_an_unsigned_policy_is_not_persisted(mem, tmp_path, monkeypatch):
    monkeypatch.setenv("PADAM_PAYMENT_ALLOW_UNSIGNED", "1")
    agent = _policy_file(tmp_path / "agent", {**SOL_BODY, "epoch": 999}, signed=False)
    assert run(mem, build([sol(PAYER, SHOP, 1)], [PAYER]), invoice(amount=1, inv_id="ep1"), pg.Policy.load(agent))["allowed"]
    owner = _policy_file(tmp_path / "owner", {**SOL_BODY, "epoch": 3}, signed=True)
    pol3 = pg.Policy.load(owner, key=POLICY_KEY)
    # Эпоха 999 неподписанного файла не заперла настоящую политику владельца.
    assert run(mem, build([sol(PAYER, SHOP, 2)], [PAYER]), invoice(amount=2, inv_id="ep2"), pol3, now=T0 + 1)["allowed"]
    # А подписанная эпоха сохраняется: откат на 2 по-прежнему отказ.
    pol2 = pg.Policy.load(_policy_file(tmp_path / "old", {**SOL_BODY, "epoch": 2}, signed=True), key=POLICY_KEY)
    assert code_of(mem, build([sol(PAYER, SHOP, 3)], [PAYER]), invoice(amount=3, inv_id="ep3"), pol2, now=T0 + 2) == "policy_rollback"


class _FakeTty:
    def __init__(self, answer):
        self.answer, self.shown = answer, ""

    def write(self, s):
        self.shown += s

    def flush(self):
        pass

    def readline(self):
        return self.answer + "\n"

    def close(self):
        pass


def _tty(monkeypatch, answer):
    fake = _FakeTty(answer)
    monkeypatch.setattr(cli, "_open_owner_tty", lambda: (fake, fake), raising=False)
    return fake


def _no_tty(monkeypatch):
    def fail():
        raise OSError(6, "No such device or address: '/dev/tty'")
    monkeypatch.setattr(cli, "_open_owner_tty", fail, raising=False)


def test_pg3_pay_sign_needs_the_owner_at_a_terminal(mem, monkeypatch, capsys):
    monkeypatch.setenv("PADAM_INVOICE_KEY", KEY.decode())
    args = argparse.Namespace(destination=SHOP, amount=900_000_000, mint="", task="t", ttl=600, invoice_id="sg1")
    _no_tty(monkeypatch)                                               # агент без терминала: ключ в окружении есть
    capsys.readouterr()
    assert cli.cmd_pay_sign(mem, args) == 2
    assert '"sig"' not in capsys.readouterr().out
    _tty(monkeypatch, "1")                                             # набрана не та сумма
    assert cli.cmd_pay_sign(mem, args) == 2
    assert '"sig"' not in capsys.readouterr().out
    fake = _tty(monkeypatch, "900000000")
    assert cli.cmd_pay_sign(mem, args) == 0
    inv = json.loads(capsys.readouterr().out)
    assert inv["amount"] == 900_000_000 and inv["sig"]
    assert SHOP in fake.shown and "900000000" in fake.shown          # владелец видит получателя и сумму


def _pay_sign_in_a_pty(tmp_path, answer: bytes) -> tuple[int, str]:
    """Настоящая команда в настоящем псевдотерминале: проверяет сам путь /dev/tty, без подмены функций."""
    import pty
    import select
    import sys
    root = str(Path(__file__).resolve().parents[1])
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path), "PADAM_DB": str(tmp_path / "pty.db"),
           "PADAM_INVOICE_KEY": KEY.decode(), "PYTHONPATH": root, "PADAM_LANG": "en"}
    code = ("import sys; sys.path.insert(0, %r); from padam.cli import main; "
            "sys.argv = ['padam', 'pay-sign', '--destination', %r, '--amount', '777', '--task', 't']; "
            "sys.exit(main())") % (root, SHOP)
    pid, fd = pty.fork()
    if pid == 0:                                                            # pragma: no cover — дочерний процесс
        os.execve(sys.executable, [sys.executable, "-c", code], env)
    out, sent, deadline = b"", False, time.time() + 60
    while time.time() < deadline:
        if not select.select([fd], [], [], 0.5)[0]:
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
        if not sent and b"777" in out and out.rstrip().endswith(b":"):
            os.write(fd, answer + b"\n")
            sent = True
    _, st = os.waitpid(pid, 0)
    os.close(fd)
    return os.waitstatus_to_exitcode(st), out.decode("utf-8", "replace")


@pytest.mark.skipif(os.name == "nt", reason="псевдотерминал POSIX")
def test_pg3_pay_sign_real_terminal_prompt(tmp_path):
    rc, out = _pay_sign_in_a_pty(tmp_path, b"777")
    assert rc == 0 and SHOP in out and '"sig"' in out
    rc, out = _pay_sign_in_a_pty(tmp_path, b"778")
    assert rc == 2 and '"sig"' not in out


def test_pg3_pay_settle_needs_the_owner_at_a_terminal(mem, monkeypatch, capsys):
    now = time.time()
    rid = run(mem, build([sol(PAYER, SHOP, 1_234)], [PAYER]), invoice(amount=1_234, inv_id="st1"), _pol(),
              now=now - pg.FAIL_SETTLE_AFTER_S - 10)["reservation_id"]
    status = lambda: mem.store.one("SELECT status FROM payment_gate_ledger WHERE id = ?", (rid,))["status"]
    _no_tty(monkeypatch)
    capsys.readouterr()
    assert cli.cmd_pay_settle(mem, argparse.Namespace(reservation_id=rid, failed=False, reason="")) == 2
    assert cli.cmd_pay_settle(mem, argparse.Namespace(reservation_id=rid, failed=True, reason="", owner_checked_chain=True)) == 2
    assert status() in ("RESERVED", "EXPIRED")
    fake = _tty(monkeypatch, "1234")
    assert cli.cmd_pay_settle(mem, argparse.Namespace(reservation_id=rid, failed=True, reason="", owner_checked_chain=True)) == 0
    assert status() == "FAILED" and SHOP in fake.shown and "1234" in fake.shown


# --- PG-6: потолки токена — свои, в его единицах ------------------------------------------------------------------

def test_pg6_an_allowed_mint_needs_its_own_caps(mem, tmp_path, monkeypatch):
    spl_tx = build([spl(PAYER_ATA, MINT, SHOP_ATA, PAYER, 2_000)], [PAYER])
    # Токен разрешён, своих потолков нет — верхние (для SOL, 5 000 000 лампорт) к нему не применяются.
    assert code_of(mem, spl_tx, invoice(dest=SHOP_ATA, amount=2_000, mint=MINT, inv_id="m1"),
                   _pol(mint_caps=())) == "mint_caps"
    # Свои потолки токена: 1 000 единиц за платёж — 2 000 не проходит, хотя потолок SOL намного выше.
    tight = _pol(mint_caps=((MINT, (1_000, 0, 1_000, 1_000)),))
    assert code_of(mem, spl_tx, invoice(dest=SHOP_ATA, amount=2_000, mint=MINT, inv_id="m2"), tight, now=T0 + 1) == "per_tx_cap"
    assert run(mem, build([spl(PAYER_ATA, MINT, SHOP_ATA, PAYER, 1_000)], [PAYER]),
               invoice(dest=SHOP_ATA, amount=1_000, mint=MINT, inv_id="m3"), tight, now=T0 + 2)["allowed"]
    assert code_of(mem, build([spl(PAYER_ATA, MINT, SHOP_ATA, PAYER, 1)], [PAYER]),
                   invoice(dest=SHOP_ATA, amount=1, mint=MINT, inv_id="m4"), tight, now=T0 + 3) == "daily_cap"
    # Файл политики: разрешённый токен без mint_caps — отказ при загрузке.
    p = _policy_file(tmp_path / "pol", {**SOL_BODY, "allowed_mints": [MINT]}, signed=True)
    assert _load_code(p, key=POLICY_KEY) == "mint_caps"
    p = _policy_file(tmp_path / "pol2", {**SOL_BODY, "allowed_mints": [MINT],
                                         "mint_caps": {MINT: {"per_tx_cap": 7, "daily_cap": 8, "monthly_cap": 9}}}, signed=True)
    assert dict(pg.Policy.load(p, key=POLICY_KEY).mint_caps)[MINT] == (7, 0, 8, 9)


# --- PG-7: помощник симуляции по умолчанию требует всю сумму -------------------------------------------------------

def test_pg7_balance_delta_helper_defaults_to_the_full_amount():
    payer, src, dst = key("p"), key("src"), key("dst")
    deltas = {payer: {"lamports_before": 10_000_000, "lamports_after": 9_995_000, "token_before": None, "token_after": None},
              src: {"lamports_before": 0, "lamports_after": 0, "token_before": 2_000_000, "token_after": 1_000_000},
              dst: {"lamports_before": 0, "lamports_after": 0, "token_before": 0, "token_after": 1}}
    with pytest.raises(pg.GateError) as e:                               # 1 единица из 1 000 000, max_fee_bps не задан
        pg.check_balance_deltas(deltas, payer=payer, payer_token=src, destination=dst, amount=1_000_000,
                                fee_tolerance=10_000)
    assert e.value.code == "simulation"


# --- PG-8: комиссия за приоритет ----------------------------------------------------------------------------------

def _cu_price(p):
    return (pg.COMPUTE_BUDGET_PROGRAM, [], b"\x03" + struct.pack("<Q", p))


def _cu_limit(n):
    return (pg.COMPUTE_BUDGET_PROGRAM, [], b"\x02" + struct.pack("<I", n))


def test_pg8_price_without_limit_and_rounding(mem):
    # 500 000 мкл × лимит по умолчанию: шлюз считал 200 000 единиц (ровно 100 000 лампорт), сеть — до 1,4 млн.
    assert code_of(mem, build([_cu_price(500_000), sol(PAYER, SHOP, 1)], [PAYER]), invoice(amount=1, inv_id="f1"),
                   _pol()) == "priority_fee"
    # 999 мкл × 1 000 единиц = 0,999 лампорта: сеть округляет вверх до 1.
    assert code_of(mem, build([_cu_limit(1_000), _cu_price(999), sol(PAYER, SHOP, 1)], [PAYER]),
                   invoice(amount=1, inv_id="f2"), _pol(max_priority_fee_lamports=0), now=T0 + 1) == "priority_fee"
    assert run(mem, build([_cu_limit(200_000), _cu_price(500_000), sol(PAYER, SHOP, 1)], [PAYER]),
               invoice(amount=1, inv_id="f3"), _pol(), now=T0 + 2)["allowed"]


# --- PG-9: внутренние ошибки — тоже отказ с записью в аудит -------------------------------------------------------

def test_pg9_malformed_invoices_and_internal_errors_are_audited_refusals(mem, monkeypatch):
    tx = build([sol(PAYER, SHOP, 1_000)], [PAYER])
    inv = invoice(amount=1_000, inv_id="a1")
    inv["sig"] = "é" * 64
    assert code_of(mem, tx, inv, _pol()) == "invoice_signature"
    inv = pg.sign_invoice({"destination": SHOP, "amount": 1_000, "expires_at": 2_000_000_000, "task_id": "t"}, KEY)
    inv.pop("invoice_id")
    assert code_of(mem, tx, inv, _pol(), now=T0 + 1) == "invoice_format"

    def boom(_tx):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(pg, "summarize", boom)
    assert code_of(mem, tx, invoice(amount=1_000, inv_id="a3"), _pol(), now=T0 + 2) == "internal"
    codes = [r.get("code") for r in _refusals(mem)]
    assert codes[-3:] == ["invoice_signature", "invoice_format", "internal"]


# --- PG-10: файл политики ------------------------------------------------------------------------------------------

@pytest.mark.skipif(os.name == "nt", reason="права POSIX")
def test_pg10_policy_file_is_opened_without_following_links_and_its_folder_is_checked(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "STRICT", False)
    monkeypatch.delenv("PADAM_POLICY_KEY", raising=False)
    monkeypatch.setenv("PADAM_PAYMENT_ALLOW_UNSIGNED", "1")
    # Папка, доступная на запись всем: файл 0600, но его подменит любой.
    shared = tmp_path / "shared"
    p = _policy_file(shared, SOL_BODY, signed=False)
    shared.chmod(0o777)
    assert _load_code(p) == "policy_writable"
    shared.chmod(0o700)
    # Ссылку подставили между проверкой и чтением: проверка «не ссылка» уже прошла, открытие всё равно отказывает.
    attacker = _policy_file(tmp_path / "attacker", {**SOL_BODY, "per_tx_cap": 10 ** 12}, signed=False)
    p.unlink()
    p.symlink_to(attacker)
    monkeypatch.setattr(Path, "is_symlink", lambda self: False)
    assert _load_code(p) == "policy_symlink"


@pytest.mark.skipif(os.name == "nt" or os.geteuid() != 0, reason="чужой владелец файла задаётся только от root")
def test_pg10_policy_file_of_another_user_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "STRICT", False)
    monkeypatch.delenv("PADAM_POLICY_KEY", raising=False)
    monkeypatch.setenv("PADAM_PAYMENT_ALLOW_UNSIGNED", "1")
    p = _policy_file(tmp_path / "pol", SOL_BODY, signed=False)
    os.chown(p, 54321, 54321)
    assert _load_code(p) == "policy_owner"


# --- PG-11: разбор — так же строго, как сеть ---------------------------------------------------------------------

def _raw(tx_b64):
    return base64.b64decode(tx_b64)


def _parse_code(raw):
    with pytest.raises(pg.GateError) as e:
        pg.parse_transaction(raw)
    return e.value.code


def test_pg11_parser_is_as_strict_as_the_network(mem):
    good = _raw(build([sol(PAYER, SHOP, 1_000)], [PAYER]))
    pg.parse_transaction(good)
    assert _parse_code(b"\x81\x00" + good[1:]) == "tx_malformed"              # неканоническая запись числа 1
    ro_payer = bytearray(good)
    ro_payer[1 + 64 + 1] = 1                                                 # заголовок [1, 1, …]: плательщик только читает
    assert _parse_code(bytes(ro_payer)) == "tx_malformed"
    # Один адрес дважды в списке счетов.
    keys = [PAYER, SHOP, SHOP, pg.SYSTEM_PROGRAM]
    msg = bytes([1, 0, 1]) + cu16(len(keys)) + b"".join(pg.b58decode(k).rjust(32, b"\0") for k in keys) + b"\x07" * 32
    msg += cu16(1) + bytes([3]) + cu16(2) + bytes([0, 1]) + cu16(12) + struct.pack("<IQ", 2, 1_000)
    assert _parse_code(cu16(1) + b"\x00" * 64 + msg) == "tx_malformed"
    # Получатель только для чтения: перевод упадёт в сети, но резерв был бы занят.
    ro_dest = build([(pg.SYSTEM_PROGRAM, [(PAYER, True), (SHOP, False)], struct.pack("<IQ", 2, 1_000))], [PAYER])
    assert code_of(mem, ro_dest, invoice(amount=1_000, inv_id="ro"), _pol()) == "tx_malformed"
    pg.Ledger(mem.store)
    assert mem.store.one("SELECT COUNT(*) AS n FROM payment_gate_ledger")["n"] == 0


# --- PG-12: точки кривой — как в curve25519-dalek -------------------------------------------------------------------

P25519 = 2 ** 255 - 19


@pytest.mark.parametrize("y,sign", [(1, 1), (P25519 - 1, 1), (P25519, 0), (P25519 + 1, 0)])
def test_pg12_on_curve_edge_encodings_match_dalek(y, sign):
    b = bytearray((y & ((1 << 255) - 1)).to_bytes(32, "little"))
    b[31] |= sign << 7
    assert pg._on_curve(bytes(b)) is True                                     # solders/dalek: is_on_curve() == True
    try:
        from solders.pubkey import Pubkey
    except ImportError:
        return
    assert Pubkey(bytes(b)).is_on_curve() is True


# --- PG-13: решение привязано к байтам и к плательщику ------------------------------------------------------------

def test_pg13_decision_and_ledger_carry_message_hash_and_payer(mem):
    tx = build([sol(PAYER, SHOP, 1_000)], [PAYER])
    want = hashlib.sha256(_raw(tx)[1 + 64:]).hexdigest()                    # сообщение — всё после одной подписи
    d = run(mem, tx, invoice(amount=1_000, inv_id="h1"), _pol())
    assert d["message_sha256"] == want and d["payer"] == PAYER
    assert pg.message_sha256(tx) == want
    row = mem.store.one("SELECT payer, message_sha256 FROM payment_gate_ledger WHERE id = ?", (d["reservation_id"],))
    assert row["payer"] == PAYER and row["message_sha256"] == want
