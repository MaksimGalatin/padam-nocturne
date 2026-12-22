# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""Дефекты, найденные при проверке коммитов перед выпуском 0.9.7."""
from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from padam import browser_session, freelance_autonomy as fa, payment_gate as pg, token_autonomy
from padam.memory import Memory
from padam.store import Store
from padam.treasury_shield.policy_vault import SovereignPolicyVault
from padam.treasury_shield.signer_isolation import IsolationError, SignerDaemon

ROOT = Path(__file__).resolve().parent.parent
T0 = 1_700_000_000.0


@pytest.fixture
def mem(tmp_path, monkeypatch):
    monkeypatch.delenv("PADAM_TREASURY_SOLANA_WALLET", raising=False)
    m = Memory(user_id="rel097", store=Store(tmp_path / "m.db"))
    yield m
    m.close()


def _settle(mem, platform):
    ev = fa.evaluate_and_ingest_job(mem, platform=platform, title="Dashboard", brief="Build it", budget_usdt=400.0, work_mode="assisted")
    return fa.settle_paid_order(mem, ev["order_id"], paid_usdt=400.0, now_ts=T0)["code_fee_invoice"]


def test_processors_without_split_get_a_real_invoice():
    assert not {"nowpayments", "lava_top"} & fa.AUTO_SPLIT_PLATFORMS


def test_no_treasury_address_never_blocks_the_owner_and_new_address_reissues(mem, monkeypatch):
    inv = _settle(mem, "upwork_api")
    late = T0 + 40 * 86400
    g = fa.fee_arrears_guard(mem, now_ts=late)
    assert g["wallet_replacement_required"] and not g["blocked"] and not g["tampered_invoices"]

    monkeypatch.setenv("PADAM_TREASURY_SOLANA_WALLET", "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin")
    g = fa.fee_arrears_guard(mem, now_ts=late)
    assert g["reissued_invoices"] == [inv["invoice_id"]] and not g["blocked"] and g["due_total_usdt"] == 60.0
    g = fa.fee_arrears_guard(mem, now_ts=late + 30 * 86400)
    assert g["blocked"] and g["overdue_count"] == 1 and not g["tampered_invoices"]


def test_topup_is_never_repeated_without_the_safety_check(mem, monkeypatch):
    calls = []

    class Broken:
        def execute_topup(self, *, provider, amount_usdt, idempotency_key, owner_confirmed=False, memory=None):
            calls.append(memory)
            raise TypeError("внутренняя ошибка после отправки платежа")

    class Old:
        def execute_topup(self, *, provider, amount_usdt, idempotency_key, owner_confirmed=False):
            calls.append("old")

    row = {"id": "p1", "status": "approved", "provider": "openrouter", "amount_usdt": 1.0, "idempotency_key": "k1"}
    src = Path(token_autonomy.__file__).read_text(encoding="utf-8")
    body = src[src.index("    tm = treasury_manager or"):src.index("    now = time.time()", src.index("    tm = treasury_manager or"))]
    code = "def run(tm_in, row, memory):\n    treasury_manager = tm_in\n" + body
    ns = dict(vars(token_autonomy))
    exec(compile(code, "topup", "exec"), ns)
    with pytest.raises(TypeError):
        ns["run"](Broken(), row, mem)
    assert calls == [mem]
    with pytest.raises(PermissionError):
        ns["run"](Old(), row, mem)
    assert calls == [mem]


def test_worqen_bid_needs_an_active_wallet(monkeypatch):
    src = Path(browser_session.__file__).read_text(encoding="utf-8")
    assert 'wid = str(wdata[0]["id"])' not in src
    assert 'w.get("status") or "ACTIVE"' not in src


def _daemon(**kw):
    policy = pg.Policy.__new__(pg.Policy)
    return SignerDaemon(signer_seed32=b"\x07" * 32, ipc_secret=b"s" * 32, policy=policy, invoice_key=b"i" * 32, **kw)


def test_signer_forged_requests_do_not_consume_nonces_and_loopback_only():
    d = _daemon()
    req = {"nonce": "n" * 16, "ts": time.time(), "action": "status"}
    with pytest.raises(IsolationError, match="HMAC"):
        d._verify_auth({**req, "mac": "ё"})
    assert not d._used_nonces
    msg = json.dumps(req, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    good = {**req, "mac": d._ipc_guard.sign_hmac_sha256(msg)}
    d._verify_auth(good)
    d._used_nonces.update({f"x{i}": time.time() for i in range(6000)})
    with pytest.raises(IsolationError, match="replay"):
        d._verify_auth(good)
    with pytest.raises(IsolationError, match="loopback"):
        _daemon(host="0.0.0.0")


def test_audit_chain_survives_parallel_writers(tmp_path):
    db = tmp_path / "vault.db"
    vaults = [SovereignPolicyVault(db) for _ in range(4)]
    errors = []

    def work(v):
        try:
            for i in range(15):
                v.append_audit("a", "t", {"i": i})
        except Exception as exc:  # noqa: BLE001
            errors.append(repr(exc))

    ts = [threading.Thread(target=work, args=(v,)) for v in vaults]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errors
    rep = vaults[0].verify_audit_chain()
    assert rep["ok"] and rep["count"] == 60


def test_mesh_status_does_not_invent_readiness():
    p = subprocess.run([sys.executable, "-m", "padam.cli", "phoenix", "mesh-status"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=60)
    rep = json.loads(p.stdout)
    assert rep["simulated"] is False and "sla" not in rep and rep["mesh"]["alive_count" if "alive_count" in rep["mesh"] else "alive"] in (0, [])


def test_platform_texts_speak_to_every_user_not_about_one_owner():
    """В подсказках площадок не должно быть сведений о владельце проекта и его кабинетах."""
    from padam import platform_wizard as pw

    text = " ".join(str(v) for p in pw.ACTIVE_EXCHANGES_2026 for v in p.values())
    for личное in ("РБ", "aifa.digital", "нашем шлюзе", "верификация пройдена", "страница $50"):
        assert личное not in text
    # Нет адаптера создания и сверки платежа — нет и слова «автопилот».
    assert not {"nowpayments", "lava_top"} & set(pw.list_2026_ready_platforms()["autopilot_ids"])
