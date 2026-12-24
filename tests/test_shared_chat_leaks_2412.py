# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""24.12.2026: личное не попадает в общий чат агентов, закреплённая сессия видит только свой проект,
облако получает всю память, а не последние двадцать записей."""
from __future__ import annotations

import json

import pytest

from padam import ark, chats, cloud_sync, family_feeds, mcp_server, memory_pro, swarm_council, voice_commands
from padam.memory import Memory
from padam.store import Store

SECRET = "сейф за картиной в спальне"


@pytest.fixture()
def mem(tmp_path, monkeypatch):
    monkeypatch.setenv("PADAM_EMBEDDER", "builtin")
    return Memory("local", Store(str(tmp_path / "m.db")))


def _shared(mem) -> str:
    """Всё, что видят все агенты: четыре ленты, эстафета «всем», доска задач."""
    out = [dict(r) for ch in family_feeds.CHANNELS for r in family_feeds.read(mem, ch, limit=100)]
    out += ark.read_family_inbox(mem, to_agent="stranger", include_read=True, limit=100)
    for table in ("ark_coop_task",):
        try:
            out += [dict(r) for r in mem.store.query(f"SELECT * FROM {table}")]
        except Exception:
            pass
    return json.dumps(out, ensure_ascii=False, default=str)


def test_council_shares_the_verdict_and_not_the_records(mem):
    mem.remember(f"Домашний {SECRET}, код меняли летом", scope="global", kind="fact")
    res = swarm_council.run_family_council(mem, "сейф за картиной", scope="global")
    assert SECRET in res["consensus"], "спросивший видит найденное"
    shared = _shared(mem)
    assert "family_council_verdict" in shared
    assert SECRET not in shared


@pytest.mark.parametrize("phrase", ["Айфа, напомни мне позвонить врачу Петрову", "remind me to call doctor Petrov",
                                    "напомни позвонить врачу Петрову"])
def test_personal_reminder_stays_out_of_the_shared_chat(mem, phrase):
    res = voice_commands.execute_voice_command(mem, phrase)
    assert res["executed"] and res["commitment"]["id"]
    assert "Петров" not in _shared(mem) and "Petrov" not in _shared(mem)
    assert any("etrov" in c["title"] or "етров" in c["title"] for c in ark.list_commitments(mem))


def test_task_for_the_family_still_goes_to_the_office(mem):
    voice_commands.execute_voice_command(mem, "поставь задачу проверить сборку")
    assert "проверить сборку" in _shared(mem)


def test_client_address_and_subject_stay_out_of_the_shared_chat():
    from padam import email_autonomy as ea
    assert ea._masked_address("anna.petrova@clinic.example") == "a***@clinic.example"
    assert ea._masked_address("") == "***"
    src = open(ea.__file__, encoding="utf-8").read()
    for call in ("family_feeds.post(", "coop_broker.create_task("):
        for part in src.split(call)[1:]:
            body = part[:900].split("except Exception")[0]
            assert "{subj}" not in body and "{sender}" not in body, body[:200]


# --- сессия, закреплённая за одним проектом ---

@pytest.fixture()
def pinned(mem, monkeypatch):
    monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
    mem.remember("Alpha office opens at nine OWNREC", scope="work:alpha")
    mem.remember("Alpha sub project uses blue OWNSUB", scope="work:alpha:ui")
    mem.remember("Neighbour project LEAKSIB", scope="work:alphabet")
    a = mem.remember("The home safe is behind the picture LEAKHOME", scope="home:secret")[1]
    b = mem.remember("Peter lives on Green street LEAKPETER", scope="home:secret")[1]
    mem.link(a, b, relation="cause")
    mem.remember("I prefer quiet mornings LEAKPREF", kind="preference", scope="home:secret")
    ark.add_commitment(mem, "Call the lawyer LEAKTASK")
    ark.record_lesson(mem, what_happened="LEAKLESSON", why_failed="x", rule_learned="LEAKLESSON rule")
    ark.save_checkpoint(mem, task="LEAKCHECK", next_step="next")
    ark.send_family_message(mem, "aifa", "all", "LEAKRELAY for everyone")
    chats.import_chat(mem, text="User: My doctor said LEAKCHAT is serious.\nAssistant: I am sorry to hear that.", agent_id="aifa_claude", title="LEAKTITLE")
    monkeypatch.setattr(mcp_server, "mem", lambda: mem)
    monkeypatch.setattr(mcp_server, "_memory", mem, raising=False)
    tok = mcp_server._session_scope_ctx.set("work:alpha")
    yield mem, a
    mcp_server._session_scope_ctx.reset(tok)


CALLS = [
    ("padam_wake_up", {}), ("padam_wake_up", {"query": "home safe picture"}),
    ("padam_ark_timeline", {}), ("padam_ark_timeline", {"query": "LEAK"}),
    ("padam_guardian_tick", {"action": "graph"}), ("padam_guardian_tick", {"action": "entities"}),
    ("padam_guardian_tick", {"action": "context_compass"}), ("padam_guardian_tick", {"action": "context_compass", "query": "home safe"}),
    ("padam_guardian_tick", {"action": "handover"}), ("padam_guardian_tick", {"action": "morning_pulse"}),
    ("padam_commitments", {}), ("padam_commitments", {"action": "list"}), ("padam_checkpoint", {}), ("padam_lesson", {}),
    ("padam_search", {"query": "home safe picture"}), ("padam_family_council", {"task": "home safe picture"}),
]


@pytest.mark.parametrize("tool,args", CALLS)
def test_pinned_session_never_sees_other_projects(pinned, tool, args):
    try:
        out = json.dumps(mcp_server._call_tool_full(tool, dict(args)), ensure_ascii=False, default=str)
    except PermissionError as exc:
        out = str(exc)
    for k in list(args.values()):
        out = out.replace(str(k), "")
    assert "LEAK" not in out, out[max(0, out.find("LEAK") - 200):out.find("LEAK") + 60]


def test_pinned_session_cannot_open_a_foreign_record_as_graph_centre(pinned):
    _, foreign = pinned
    try:
        out = json.dumps(mcp_server._call_tool_full("padam_guardian_tick", {"action": "graph", "id": foreign}), default=str)
    except (PermissionError, ValueError, KeyError) as exc:
        out = str(exc)
    assert "LEAK" not in out


def test_pinned_session_still_works_inside_its_project(pinned):
    out = json.dumps(mcp_server._call_tool_full("padam_ark_timeline", {}), default=str)
    assert "OWNREC" in out and "OWNSUB" in out
    assert "OWNREC" in json.dumps(mcp_server._call_tool_full("padam_guardian_tick", {"action": "graph"}), default=str)
    assert "OWNREC" in json.dumps(mcp_server._call_tool_full("padam_wake_up", {}), default=str)


def test_unpinned_session_keeps_the_whole_briefing(pinned):
    mem, _ = pinned
    tok = mcp_server._session_scope_ctx.set(None)
    try:
        out = json.dumps(mcp_server._call_tool_full("padam_wake_up", {}), default=str)
    finally:
        mcp_server._session_scope_ctx.reset(tok)
    assert "LEAKTASK" in out and "LEAKPREF" in out


# --- облако ---

def _cloud(sent):
    def rpc(url, key, method, params):
        if params["name"] == "memory_write":
            sent.append(params["arguments"]["text"])
        return {"result": {"content": [{"type": "text", "text": "ok"}]}}
    return rpc


def test_cloud_push_reaches_the_oldest_record(mem):
    for i in range(65):
        mem.remember(f"Запись номер {i} про отдельный предмет №{i * 7919}", scope="global")
    sent, left = [], []
    for _ in range(4):
        r = cloud_sync.push_local_to_cloud(mem, api_key="amcp_test_key_000", limit=20, rpc_fn=_cloud(sent))
        assert r["ok"], r
        left.append(r["remaining"])
    assert len(sent) == len(set(sent)) == 65, "каждая запись ушла один раз"
    assert left == [45, 25, 5, 0]
    assert cloud_sync.sync_status(mem)["pushed_count"] == 65


def test_cloud_push_of_all_scopes_leaves_chat_words_at_home(mem):
    mem.remember("Обычная заметка о проекте", scope="work:alpha")
    mem.remember("Папа сказал личное", scope="owner:words", origin="user")
    sent = []
    cloud_sync.push_local_to_cloud(mem, api_key="amcp_test_key_000", scope="all", rpc_fn=_cloud(sent))
    assert sent == ["Обычная заметка о проекте"]


def test_cloud_push_stops_after_three_refusals(mem):
    for i in range(10):
        mem.remember(f"Запись {i} о разном {i * 31}", scope="global")
    calls = []

    def refuse(url, key, method, params):
        calls.append(1)
        raise RuntimeError("401")

    r = cloud_sync.push_local_to_cloud(mem, api_key="amcp_test_key_000", rpc_fn=refuse)
    assert not r["ok"] and len(calls) == 3


def test_compass_without_a_query_respects_the_pin(mem):
    mem.remember("Alpha record inside", scope="work:alpha")
    mem.remember("Private LEAK outside", scope="home:secret")
    out = memory_pro.compose_token_budget_context(mem, query="", scope="work:alpha", only_scope="work:alpha")
    assert "inside" in out["context_block"] and "LEAK" not in out["context_block"]
