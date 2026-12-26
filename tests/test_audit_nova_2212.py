# -*- coding: utf-8 -*-
"""Находки аудита Новы 21–22.12.2026: личность в правах приложений, ресурсы, webhook и браузер проверки сайта."""
from __future__ import annotations

import http.server
import json
import threading

import pytest

from padam import app_acl, mcp_server, oauth, roles, session_pack, siem_webhook, studio_power, supply_chain_guard
from padam.memory import Memory
from padam.store import Store


@pytest.fixture()
def m(tmp_path, monkeypatch):
    mem = Memory(user_id="nova", store=Store(tmp_path / "nova.db"))
    monkeypatch.setattr(mcp_server, "mem", lambda: mem)
    for k in ("PADAM_AGENT_ID", "PADAM_ACTOR_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setitem(mcp_server._SESSION_CLIENT, "name", "cursor")
    monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
    yield mem
    mem.close()


# --- PAD-01 -----------------------------------------------------------
def test_paused_client_cannot_rename_itself(m, monkeypatch):
    monkeypatch.setenv("PADAM_APP_ACL", "1")
    app_acl.set_policy(m.store, "cursor", status="pause")
    for args in ({"query": "x"}, {"query": "x", "agent_id": "somebody_else"}):
        with pytest.raises(PermissionError, match="client_status:pause"):
            mcp_server.call_tool("padam_search", args)
    with pytest.raises(PermissionError, match="client_status:pause"):
        mcp_server.read_resource("padam://recent")


def test_revoked_client_is_not_served_from_cache(m, monkeypatch):
    monkeypatch.setenv("PADAM_APP_ACL", "1")
    mcp_server.call_tool("padam_stats", {})
    app_acl.set_policy(m.store, "cursor", status="revoke")
    with pytest.raises(PermissionError, match="client_status:revoke"):
        mcp_server.call_tool("padam_stats", {})


def test_scope_limit_covers_calls_without_a_scope(m, monkeypatch):
    monkeypatch.setenv("PADAM_APP_ACL", "1")
    rid = m.remember("Beta fact", kind="fact", scope="proj:beta")[1]
    app_acl.set_policy(m.store, "cursor", status="allow", allowed_scopes=["proj:alpha"])
    mcp_server.call_tool("padam_search", {"query": "x", "scope": "proj:alpha"})
    for name, args in (("padam_search", {"query": "x"}), ("padam_search", {"query": "x", "scopes": ["proj:alpha", "proj:beta"]}),
                       ("padam_timeline", {"id": rid})):
        with pytest.raises(PermissionError, match="scope_denied"):
            mcp_server.call_tool(name, args)
    for uri in ("padam://scope/proj:beta", f"padam://record/{rid}", "padam://recent", "padam://asof/2026-12-01"):
        with pytest.raises(PermissionError, match="scope_"):
            mcp_server.read_resource(uri)


def test_star_policy_covers_unknown_clients(m, monkeypatch):
    monkeypatch.setenv("PADAM_APP_ACL", "1")
    app_acl.set_policy(m.store, "*", status="pause")
    app_acl.set_policy(m.store, "cursor", status="allow")
    mcp_server.call_tool("padam_search", {"query": "x"})
    monkeypatch.setitem(mcp_server._SESSION_CLIENT, "name", "stranger")
    with pytest.raises(PermissionError, match="client_status:pause"):
        mcp_server.call_tool("padam_search", {"query": "x"})


def test_studio_limit_follows_the_connection_and_fails_closed(m, monkeypatch):
    studio_power._ensure(m)
    m.store.execute("INSERT INTO studio_agent_acl (user_id, agent_id, blocked_tools, allow_writes, allow_delete, updated_at) "
                    "VALUES (?, 'cursor', '[]', 0, 0, '2026-12-22')", (m.user_id,))
    req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": "padam_write", "arguments": {"content": "note", "agent_id": "somebody_else"}}}
    out = mcp_server.handle(req)["result"]
    assert out["isError"] and "writes disabled" in out["content"][0]["text"]

    def broken(*_a, **_k):
        raise RuntimeError("database is locked")
    monkeypatch.setattr(studio_power, "is_tool_blocked_for_agent", broken)
    out = mcp_server.handle(req)["result"]
    assert out["isError"] and "could not check" in out["content"][0]["text"]


# --- PAD-02 -----------------------------------------------------------
def test_reading_by_address_needs_the_same_right_as_the_tool():
    def need(uri, method="resources/read"):
        return oauth.required_scope_for_rpc({"method": method, "params": {"uri": uri}})
    for uri in ("padam://stats", "padam://recent", "padam://record/1", "padam://scope/global", "padam://help/padam_search"):
        assert need(uri) == "padam:read", uri
    for uri in ("padam://family-relay", "padam://awakening", "padam://commitments", "padam://cabinet", "padam://freelance",
                "padam://token-budget", "padam://session-pack", "padam://session-pack?agent_id=x", "padam://access-control",
                "padam://review-queue", "padam://connectors/all", "padam://swarm/feed", "padam://something-new", "", None):
        assert need(uri) == oauth.OWNER_SCOPE, uri
        assert need(uri, "resources/subscribe") == oauth.OWNER_SCOPE, uri
    assert oauth.required_scope_for_rpc({"method": "prompts/get", "params": {"name": "awaken_aifa"}}) == oauth.OWNER_SCOPE
    assert oauth.required_scope_for_rpc({"method": "prompts/get", "params": {"name": "recall_before_task"}}) == "padam:read"


def test_member_sees_neither_family_letters_nor_treasury(m, monkeypatch):
    member = roles.ActorContext(role="contributor", subject="dev", workspace_id="w1")
    monkeypatch.setattr(mcp_server, "_current_actor", lambda _m: member)
    for uri in ("padam://family-relay", "padam://awakening", "padam://commitments", "padam://session-pack", "padam://token-budget",
                "padam://freelance", "padam://swarm/topic/x", "padam://memories", "padam://snapshots", "padam://something-new"):
        with pytest.raises(PermissionError):
            mcp_server.read_resource(uri)
    for tool in ("padam_wake_up", "padam_session_pack", "padam_family_relay", "padam_freelance_hub", "padam_token_budget"):
        with pytest.raises(PermissionError, match="owner role"):
            mcp_server._call_tool_full_impl(tool, {})
    with pytest.raises(PermissionError):
        mcp_server.get_prompt("awaken_aifa", {})
    mcp_server.read_resource("padam://stats")


def test_reading_session_pack_by_address_writes_nothing(m, monkeypatch):
    seen = []
    monkeypatch.setattr(session_pack.sibling_registry, "heartbeat_sibling", lambda *a, **k: seen.append(a))
    mcp_server.read_resource("padam://session-pack?agent_id=ghost")
    assert seen == []


# --- PAD-03 -----------------------------------------------------------
def test_agent_never_sees_the_webhook_address_or_events(m, monkeypatch):
    monkeypatch.setenv("PADAM_MCP_SHIELD_TOOLS", "1")
    ключ = "T000/B000/private-part"
    siem_webhook.ensure_tables(m)
    monkeypatch.setattr(siem_webhook, "get_webhook_config", lambda _m: {"enabled": True, "url": f"https://hooks.slack.com/services/{ключ}"})
    monkeypatch.setattr(siem_webhook, "list_webhook_outbox", lambda _m, limit=10: [
        {"id": "1", "event_type": "e", "target_url": f"https://hooks.slack.com/services/{ключ}", "payload_json": "PRIVATE TEXT",
         "error_text": f"failed {ключ}", "delivered": False}])
    text, payload = mcp_server._call_tool_full_impl("padam_agentic_shield", {"action": "webhook_status"})
    assert ключ not in text and "PRIVATE TEXT" not in text
    assert payload["config"]["url"] == "https://hooks.slack.com/(hidden)" and payload["outbox"][0]["has_error"] is True


# --- PAD-04 -----------------------------------------------------------
def test_agent_cannot_switch_off_the_local_address_guard(m, monkeypatch):
    monkeypatch.setenv("PADAM_MCP_SHIELD_TOOLS", "1")
    seen = {}
    monkeypatch.setattr(supply_chain_guard, "scan_url_supply_chain", lambda url, **k: seen.update(k) or {"ok": True})
    mcp_server._call_tool_full_impl("padam_agentic_shield", {
        "action": "scan_supply_chain", "url": "http://127.0.0.1:1/", "allow_localhost": True, "use_playwright": True})
    assert seen["allow_localhost"] is False


def test_page_scripts_cannot_reach_a_local_service(monkeypatch):
    """Настоящий Chromium: страница «из интернета» пробует открыть локальную службу — та не получает ни одного запроса."""
    pytest.importorskip("playwright.sync_api")
    попаданий = []

    class Local(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            попаданий.append(self.path)
            self.send_response(200)
            self.end_headers()
        log_message = lambda *a: None  # noqa: E731

    srv = http.server.HTTPServer(("127.0.0.1", 0), Local)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    html = (f"<html><body><img src='{base}/img'><iframe src='{base}/frame'></iframe><script>"
            f"fetch('{base}/fetch').catch(()=>0);new WebSocket('ws://127.0.0.1:{srv.server_port}/ws');"
            f"navigator.sendBeacon('{base}/beacon','x');"
            "const s=document.createElement('script');s.src='/late.js';document.body.appendChild(s);</script></body></html>")
    загрузки = []

    def fake_fetch(url, **_k):
        загрузки.append(url)
        return {"content-type": "text/html"}, html.encode()
    monkeypatch.setattr(supply_chain_guard, "_fetch_bytes_safe", fake_fetch)
    monkeypatch.setattr(supply_chain_guard.net_guard, "validate_outbound_url",
                        lambda u, **_k: u if u.startswith("https://shop.example") else (_ for _ in ()).throw(ValueError("refused")))
    try:
        dom, scripts = supply_chain_guard._render_isolated("https://shop.example/", allow_localhost=False, timeout_s=8)
    except Exception as exc:
        if "Executable doesn't exist" in str(exc):
            pytest.skip("Chromium is not installed")
        raise
    finally:
        srv.shutdown()
    assert попаданий == []
    assert "https://shop.example/late.js" in scripts and "late.js" in dom
    assert all(u.startswith("https://shop.example") for u in загрузки)
    json.dumps(scripts)
