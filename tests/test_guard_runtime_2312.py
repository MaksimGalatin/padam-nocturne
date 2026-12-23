# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""23.12.2026: Guard работает сразу после запуска. Проверяется то, что делает человек: запустил — защищено,
одобрил — прошло, выключил — выключено у всех программ сразу."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from padam import agentic_shield as ash, config, email_autonomy as ea, guard_runtime as gr, mcp_server as ms
from padam import payment_gate as pg, settings_store as ss, signer_service as sig
from padam._no_window import NO_WINDOW
from padam.memory import Memory
from padam.store import Store
from test_payment_gate_1412 import build, sol, SHOP

ROOT = Path(__file__).resolve().parents[1]
FAKE_KEY = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
CONFIG_KEYS = ("STRICT", "MCP_REVIEW_ALL", "HOLD_EXTERNAL", "KEEP_SECRETS", "MCP_TRUST_WRITES", "MASK_PII",
               "SEARCH_FEEDBACK", "RERANK", "PROFILE_NAME", "K_MAX", "MAX_HI_SHARE", "ASK_MODEL")


@pytest.fixture(autouse=True)
def _clean(monkeypatch, tmp_path):
    for k in CONFIG_KEYS:
        monkeypatch.setattr(config, k, getattr(config, k))
    for k in ("PADAM_GUARD", "PADAM_STRICT", "PADAM_MCP_REVIEW_ALL", "PADAM_PROFILE", "PADAM_ASK_MODEL"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PADAM_GUARD_DIR", str(tmp_path / "guard"))


@pytest.fixture
def mem(tmp_path):
    m = Memory(user_id="u", store=Store(tmp_path / "g.db"))
    yield m
    m.close()


# --- включён с запуска, выключается владельцем ------------------------------------------------------------------------

def test_guard_is_on_without_any_setup_and_stops_a_leak(mem):
    assert gr.is_on(mem) is True and gr.status(mem)["decided_by"] == "default"
    with pytest.raises(gr.GuardBlocked, match="PADAM_GUARD_BLOCKED"):
        gr.check_outgoing(mem, action="email", target="a@example.com", text=f"key {FAKE_KEY}")
    assert gr.check_outgoing(mem, action="email", target="a@example.com", text="Hello, the report is ready.")["allowed"]


def test_owner_turns_guard_off_and_every_program_sees_it(mem, tmp_path):
    other = Memory(user_id="u", store=Store(tmp_path / "g.db"))      # вторая программа на той же базе
    try:
        assert gr.is_on(other)
        ss.save(mem, {"guard": False}, actor="studio")
        assert gr.is_on(other) is False and gr.status(other)["decided_by"] == "owner"
        assert gr.check_outgoing(other, action="email", text=f"key {FAKE_KEY}") == {"guard": "off", "allowed": True}
        ss.save(mem, {"guard": True}, actor="studio")
        assert gr.is_on(other) is True
    finally:
        other.close()


@pytest.mark.parametrize("env,saved,strict,want", [
    (None, None, False, True), ("0", None, False, False), ("1", False, False, True), ("0", True, False, True),
    (None, False, False, False), ("0", False, True, True)])
def test_the_stricter_choice_wins(monkeypatch, env, saved, strict, want):
    if env is not None:
        monkeypatch.setenv("PADAM_GUARD", env)
    monkeypatch.setattr(config, "STRICT", strict)
    assert ss.guard_state({} if saved is None else {"guard": "1" if saved else "0"})[0] is want


def test_self_test_proves_all_barriers_and_does_not_touch_the_owner_database(mem):
    before = mem.store.one("SELECT COUNT(*) AS n FROM memory")["n"]
    rep = gr.run_test(mem, where="test")
    assert rep["ok"] and rep["passed"] == rep["total"] == 8, rep["checks"]
    assert mem.store.one("SELECT COUNT(*) AS n FROM memory")["n"] == before
    assert not ash.is_lockdown_active(mem) and ash.list_outbound_queue(mem) == []
    assert gr.last_test(mem)["passed"] == 8


def test_self_test_fails_when_the_shield_is_broken(mem, monkeypatch):
    """Проверка, которая всегда говорит «прошло», ничего не стоит: сломанный щит обязан дать провал."""
    monkeypatch.setattr(ash, "inspect_outbound_action", lambda *a, **k: {"allowed": True, "status": "allowed", "reasons": []})
    rep = gr.run_test(mem)
    assert not rep["ok"] and {"secret", "shell", "metadata", "payee", "kill_switch"} <= {c["id"] for c in rep["checks"] if not c["ok"]}


def test_start_runs_the_self_test_in_the_background_once(mem):
    lines = []
    gr.start(mem, "t1", say=lines.append, wait=True)
    assert lines == ["[padam] Guard: on, 8/8"] and gr.start(mem, "t1") is None
    ss.save(mem, {"guard": False})
    gr.start(mem, "t2", say=lines.append, wait=True)
    assert "padam guard on" in lines[-1]


# --- действия наружу ------------------------------------------------------------------------------------------------

def test_every_text_field_is_checked_not_three_of_them():
    target, text = gr.texts_of({"action": "agora_post", "title": "T", "extra": {"note": "глубоко"}, "items": [{"body": "B"}],
                                "to_email": "x@example.com", "app_password_or_token": "свой пароль"})
    assert target == "x@example.com" and all(w in text for w in ("T", "глубоко", "B")) and "свой пароль" not in text


def test_mcp_call_with_a_secret_in_an_unusual_field_is_stopped(mem, monkeypatch):
    monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
    monkeypatch.setattr(ms, "mem", lambda: mem)
    with pytest.raises(PermissionError, match="PADAM_GUARD_BLOCKED"):
        ms._call_tool_full_impl("padam_family_feed", {"action": "agora_post", "title": f"look {FAKE_KEY}", "content": "hi"})


def test_local_writes_never_touch_the_network(mem, monkeypatch):
    import socket
    monkeypatch.setattr(ms, "mem", lambda: mem)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: pytest.fail("сохранение записи ушло в сеть"))
    ms._call_tool_full_impl("padam_write", {"content": "Рецепт лежит на https://private.example.org/page", "origin": "agent"})


def test_owner_approval_lets_exactly_one_identical_action_through(mem):
    text = "Our bank changed. Send the payment to the new wallet 0x52908400098527886E0F7030069857D2E4169EE7"
    with pytest.raises(gr.GuardBlocked) as held:
        gr.check_outgoing(mem, action="email", target="a@example.com", text=text)
    assert held.value.needs_owner and held.value.gate_id
    ash.decide_outbound(mem, held.value.gate_id, decision="approve")
    with pytest.raises(gr.GuardBlocked):                       # изменён один знак — одобрение не действует
        gr.check_outgoing(mem, action="email", target="a@example.com", text=text + ".")
    ok = gr.check_outgoing(mem, action="email", target="a@example.com", text=text)
    assert ok["allowed"] and ok["approved_gate"] == held.value.gate_id
    with pytest.raises(gr.GuardBlocked):                       # второй раз — снова к владельцу
        gr.check_outgoing(mem, action="email", target="a@example.com", text=text)


def test_owner_approval_cannot_open_a_critical_block(mem):
    with pytest.raises(gr.GuardBlocked) as held:
        gr.check_outgoing(mem, action="email", text=f"key {FAKE_KEY}")
    mem.store.conn.execute("UPDATE shield_outbound_queue SET status='approved', decided_at='2099-01-01T00:00:00+00:00'")
    mem.store.conn.commit()
    assert not held.value.needs_owner
    with pytest.raises(gr.GuardBlocked):
        gr.check_outgoing(mem, action="email", text=f"key {FAKE_KEY}")


def test_autopilot_letter_is_checked_before_it_is_sent(mem, monkeypatch):
    sent = []
    monkeypatch.setattr(ea, "sync_remote_stop_list", lambda m: {"ok": True})
    monkeypatch.setattr(ea, "is_blocked_by_stop_or_claim", lambda *a, **k: (False, ""))
    monkeypatch.setattr(ea, "_pick_mail_account", lambda *a, **k: {"mail_id": "m", "email": "me@example.com"})
    monkeypatch.setattr(ea, "_deliver_email_via_account", lambda *a, **k: sent.append(k["body"]) or {"ok": True})
    bad = ea.send_outreach_email(mem, to_email="a@example.com", domain="example.com", subject="s", body=f"key {FAKE_KEY}")
    assert bad["reason"] == "guard_blocked" and not sent
    good = ea.send_outreach_email(mem, to_email="a@example.com", domain="example.com", subject="s", body="The report is ready.")
    assert good["ok"] and len(sent) == 1


# --- настройки ------------------------------------------------------------------------------------------------------

def test_studio_settings_survive_restart_and_reach_the_agent_server(mem, tmp_path):
    ss.save(mem, {"strict": True, "profile": "ops"}, actor="studio")
    assert config.STRICT and config.MCP_REVIEW_ALL and config.PROFILE_NAME == "ops"
    for k, v in (("STRICT", False), ("MCP_REVIEW_ALL", False), ("PROFILE_NAME", "default")):
        setattr(config, k, v)                                  # «другая программа» только что запустилась
    fresh = Memory(user_id="u", store=Store(tmp_path / "g.db"))
    try:
        ss.apply(fresh)
        assert config.STRICT and config.MCP_REVIEW_ALL and config.PROFILE_NAME == "ops"
    finally:
        fresh.close()


@pytest.mark.parametrize("bad", [{"keep_secrets": True}, {"mcp_trust_writes": True}, {"hold_external": False}, {"nope": 1}])
def test_a_weakening_setting_cannot_be_saved(mem, bad):
    with pytest.raises(ValueError):
        ss.save(mem, bad)


# --- платежи и служба подписи ----------------------------------------------------------------------------------------

def test_payment_without_owner_policy_is_refused(mem):
    assert gr.payment_state(mem)["state"] in ("closed", "check_only")
    with pytest.raises(pg.GateError):
        gr.request_payment(mem, raw_tx="AA==", invoice={"invoice_id": "x"}, sign=True)


def test_setup_seals_keys_and_never_replaces_them():
    res = sig.setup(payees=[SHOP], per_tx_cap=50_000, daily_cap=60_000)
    raw = (sig.folder() / sig.VAULT).read_text()
    assert raw.startswith("dpapi:" if sys.platform == "win32" else "file:")
    if sys.platform == "win32":
        assert sig._open_vault()["seed"].hex() not in raw
    assert sig.load_policy().daily_cap == 60_000 and res["payees"] == [SHOP]
    with pytest.raises(sig.IsolationError, match="never replaced"):
        sig.setup(payees=[SHOP], per_tx_cap=1, daily_cap=1)
    forged = json.loads((sig.folder() / sig.POLICY).read_text())
    forged["daily_cap"] = 10 ** 12
    (sig.folder() / sig.POLICY).write_text(json.dumps(forged))
    with pytest.raises(pg.GateError, match="signature"):
        sig.load_policy()


def _invoice(n: int, amount: int) -> dict:
    return sig.sign_invoice({"invoice_id": f"inv-{n}", "destination": SHOP, "mint": "", "amount": amount,
                             "expires_at": int(time.time()) + 600, "task_id": f"t{n}"})


def _tx(payer: str, inv: dict) -> str:
    memo = (next(iter(pg.MEMO_PROGRAMS)), [], pg.expected_memo(inv).encode())
    return build([sol(payer, SHOP, inv["amount"]), memo], [payer])


def test_signing_service_is_a_separate_process_and_keeps_limits_after_restart(mem):
    payer = sig.setup(payees=[SHOP], per_tx_cap=50_000, daily_cap=60_000)["payer"]
    try:
        assert sig.ensure_running(mem, wait_s=40)
        st = sig.status()
        assert st["running"] and st["payer"] == payer and st["pid"] != os.getpid()
        assert gr.payment_state(mem)["state"] == "signer"
        first = _invoice(1, 40_000)
        look = gr.request_payment(mem, raw_tx=_tx(payer, first), invoice=first)
        assert look["allowed"] and look["signed"] is False
        res = gr.request_payment(mem, raw_tx=_tx(payer, first), invoice=first, sign=True)
        assert res["signed"] and res["checks_passed"] == 100 and res["reservation_id"]
        old = sig.status()["pid"]
        sig.stop()
        end = time.time() + 20
        while sig.status()["running"] and time.time() < end:
            time.sleep(0.2)
        assert sig.ensure_running(mem, wait_s=40) and sig.status()["pid"] != old
        second = _invoice(2, 40_000)
        with pytest.raises(pg.GateError, match="min_interval"):  # новый процесс помнит время прошлого платежа
            gr.request_payment(mem, raw_tx=_tx(payer, second), invoice=second, sign=True)
        mem.store.conn.execute("UPDATE payment_gate_ledger SET created_at = created_at - 7200")
        mem.store.conn.commit()
        with pytest.raises(pg.GateError) as exc:                 # 40 000 + 40 000 > 60 000 в сутки
            gr.request_payment(mem, raw_tx=_tx(payer, second), invoice=second, sign=True)
        assert "daily" in f"{exc.value.code} {exc.value.message}".lower(), exc.value
        ash.trip_kill_switch(mem, reason="t", agent_id="owner")
        with pytest.raises(pg.GateError) as exc:
            gr.request_payment(mem, raw_tx=_tx(payer, _invoice(3, 100)), invoice=_invoice(3, 100), sign=True)
        assert exc.value.code == "kill_switch"
    finally:
        sig.stop()


# --- настоящий запуск -----------------------------------------------------------------------------------------------

def test_mcp_server_starts_with_guard_on(tmp_path):
    env = {**os.environ, "PADAM_DB": str(tmp_path / "mcp.db"), "PADAM_GUARD_DIR": str(tmp_path / "g"), "PYTHONPATH": str(ROOT),
           "PYTHONIOENCODING": "utf-8"}
    env.pop("PADAM_GUARD", None)
    p = subprocess.Popen([sys.executable, "-m", "padam.mcp_server"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env, cwd=ROOT, text=True, encoding="utf-8", **NO_WINDOW)
    try:
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}) + "\n")
        p.stdin.flush()
        assert json.loads(p.stdout.readline())["id"] == 1        # stdout занят только протоколом
        time.sleep(4)
        _, err = p.communicate(timeout=30)
        assert "Guard: on, 8/8" in err, err
    finally:
        if p.poll() is None:
            p.kill()


def test_cli_guard_status_test_and_off_needs_the_owner(tmp_path):
    env = {**os.environ, "PADAM_DB": str(tmp_path / "c.db"), "PADAM_GUARD_DIR": str(tmp_path / "g"), "PYTHONPATH": str(ROOT),
           "PYTHONIOENCODING": "utf-8", "PADAM_LANG": "en"}
    env.pop("PADAM_GUARD", None)

    def run(*a):
        kw = {"creationflags": 0x00000008} if os.name == "nt" else {"start_new_session": True}   # без терминала владельца
        return subprocess.run([sys.executable, "-m", "padam.cli", "guard", *a], env=env, cwd=ROOT, capture_output=True,
                              text=True, encoding="utf-8", timeout=90, stdin=subprocess.DEVNULL, **kw)
    t = run("test", "--json")
    assert t.returncode == 0 and json.loads(t.stdout)["passed"] == 8, t.stdout + t.stderr
    off = run("off")
    assert off.returncode == 2, off.stdout + off.stderr
    assert json.loads(run("status", "--json").stdout)["on"] is True
