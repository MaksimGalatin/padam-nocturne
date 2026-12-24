# -*- coding: utf-8 -*-
"""ТОП-20 Сестры, п. 8, 10, 12: режим симуляции автопилота, потолок одной ставки, «СТОП ВСЁ»."""
import pytest

from padam import email_autonomy, freelance_autonomy, platform_wizard
from padam.memory import Memory
from padam.roles import ActorContext
from padam.store import Store


def _mem(tmp_path):
    return Memory(user_id="u", store=Store(tmp_path / "t20.db"))


def test_потолок_ставки_и_симуляция(tmp_path, monkeypatch):
    m = _mem(tmp_path)
    отправлено = []
    platform_wizard.set_browser_session_transport(lambda req: (отправлено.append(req), {"status_code": 200, "sent": True})[1])
    try:
        platform_wizard.set_platform_autopilot(m, platform_id="upwork", autopilot_enabled=True, daily_bid_limit=10, min_pause_s=0.0)
        monkeypatch.setenv("PADAM_AUTOPILOT_MAX_BID_USDT", "500")
        дорого = platform_wizard.dispatch_platform_autopilot_action(m, platform_id="upwork", title="Big", brief="Test brief", budget_usdt=900.0)
        assert дорого["sent"] is False and дорого["status"] == "bid_over_ceiling_needs_owner"
        assert not отправлено

        platform_wizard.set_autopilot_simulation(m, True)
        сим = platform_wizard.dispatch_platform_autopilot_action(m, platform_id="upwork", title="Sim", brief="Test brief", budget_usdt=250.0)
        assert сим["status"] == "simulated" and сим["sent"] is False
        assert not отправлено                               # наружу ничего не ушло
        сводка = platform_wizard.autopilot_simulation_report(m)
        assert сводка["would_send_bids"] == 1 and сводка["would_bid_usdt"] == 250.0

        агент = ActorContext(role="member", subject="agent-x", workspace_id="w")
        with pytest.raises(PermissionError):                # выйти из симуляции в бой может только владелец
            platform_wizard.set_autopilot_simulation(m, False, actor=агент)
    finally:
        platform_wizard.set_browser_session_transport(None)


def test_стоп_всё(tmp_path):
    m = _mem(tmp_path)
    email_autonomy.set_mail_transport(lambda req: {"ok": True})
    try:
        platform_wizard.set_platform_autopilot(m, platform_id="upwork", autopilot_enabled=True)
        email_autonomy.connect_mail_account(m, email="box@code.test", provider="gmail", app_password_or_token="s", daily_limit=10)
        freelance_autonomy.set_autopilot_state(m, running=True)
        агент = ActorContext(role="member", subject="agent-x", workspace_id="w")
        with pytest.raises(PermissionError):
            freelance_autonomy.stop_everything(m, actor=агент)
        r = freelance_autonomy.stop_everything(m)
        assert r["ok"] and r["platform_autopilots_disabled"] == 1 and r["mailboxes_paused"] == 1
        assert freelance_autonomy.get_autopilot_state(m)["autopilot_running"] in (0, False)
        assert platform_wizard.get_platform_autopilot_config(m, "upwork")["autopilot_enabled"] is False
    finally:
        email_autonomy.set_mail_transport(None)


@pytest.mark.parametrize("pid", [p["platform_id"] for p in platform_wizard.PLATFORM_CATALOG])
def test_catalog_autopilot_simulation_per_platform(tmp_path, pid):
    memory = _mem(tmp_path)
    try:
        platform_wizard.set_platform_autopilot(memory, platform_id=pid, autopilot_enabled=True)
        platform_wizard.set_autopilot_simulation(memory, True)
        result = platform_wizard.dispatch_platform_autopilot_action(
            memory, platform_id=pid, title="Local catalog check", brief="Test brief", budget_usdt=250.0)
        assert result["sent"] is False
        assert result["status"] == "simulated"
        assert platform_wizard.autopilot_simulation_report(memory)["would_send_bids"] == 1
    finally:
        memory.close()


def test_missing_external_receipt_does_not_repeat(tmp_path):
    memory = _mem(tmp_path)
    requests = []
    def transport(request):
        requests.append(request)
        return {"ok": True, "status_code": 200}
    platform_wizard.set_browser_session_transport(transport)
    try:
        platform_wizard.set_platform_autopilot(memory, platform_id="freelancer", autopilot_enabled=True)
        first = platform_wizard.dispatch_platform_autopilot_action(memory, platform_id="freelancer", title="Test job", brief="Test brief")
        assert first["status"] == "reconcile_bid" and not first["sent"]
        again = platform_wizard.dispatch_platform_autopilot_action(
            memory, platform_id="freelancer", order_id=first["order_id"])
        assert again["status"] == "reconcile_bid"
        assert len(requests) == 1
    finally:
        platform_wizard.set_browser_session_transport(None)
        memory.close()


def test_mcp_stdio_bounded_line_recovery(monkeypatch):
    import io
    import json
    from padam import config, mcp_server

    monkeypatch.setattr(config, "MAX_MCP_MESSAGE_BYTES", 256)
    huge_req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"pad": "x" * 400}}) + "\n"
    ok_req = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}) + "\n"
    stdin_buf = io.StringIO(huge_req + ok_req)
    stdout_buf = io.StringIO()

    rc = mcp_server._run_stdio_loop(stdin_buf, stdout_buf, async_mode=False)
    assert rc == 0
    lines = [json.loads(ln) for ln in stdout_buf.getvalue().splitlines() if ln.strip()]
    replies = [m for m in lines if "method" not in m]
    assert len(replies) == 2
    assert replies[0]["error"]["code"] == -32600
    assert replies[1]["id"] == 2 and replies[1]["result"] == {}


def test_ios_local_memory_store_transactions_and_content_sha():
    import pathlib

    swift = (
        pathlib.Path(__file__).resolve().parents[1] / "ios" / "PADAMStudio" / "LocalMemoryStore.swift"
    ).read_text(encoding="utf-8")
    assert 'execSQL("BEGIN IMMEDIATE;")' in swift
    assert 'execSQL("COMMIT;")' in swift
    assert 'execSQL("ROLLBACK;")' in swift
    assert "sqlite3_changes(db) == 1" in swift
    assert "Data(contentText.utf8)" in swift
    assert r"\(scope)" in swift
    assert "public func forget(id: String) throws -> String" in swift
