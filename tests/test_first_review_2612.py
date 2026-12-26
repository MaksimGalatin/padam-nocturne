# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""26.12.2026: находки проверяющего — обмен устройств целиком или никак, поиск во время записи, понятные ошибки API."""
import http.client
import json
import sys
import threading
import time
from datetime import datetime

import pytest

from padam import api, config, embeddings, live_mesh, migrate
from padam._httpserver import ThreadingHTTPServer
from padam.memory import Memory
from padam.store import Store


def _mem(path, user="same"):
    return Memory(user_id=user, store=Store(path))


def _pair(a, b):
    na = live_mesh.get_or_create_node_identity(a, device_name="A")
    nb = live_mesh.get_or_create_node_identity(b, device_name="B", device_type="phone")
    i = live_mesh.initiate_pairing(a, nb)
    c = live_mesh.accept_pairing_invite(b, i["pairing_invite"])
    live_mesh.confirm_peer_sas(a, nb["node_id"], i["sas_code"])
    live_mesh.confirm_peer_sas(b, na["node_id"], c["sas_code"])
    return na, nb


def _active(m):
    return sorted(r["content"] for r in m.store.query("SELECT content FROM memory WHERE status = 'active'"))


def test_a_delta_cut_in_the_middle_leaves_nothing_and_can_be_sent_again(tmp_path, monkeypatch):
    a, b = _mem(tmp_path / "a.db"), _mem(tmp_path / "b.db")
    _, nb = _pair(a, b)
    ids = [a.remember(f"Shared fact number {i} about gardens")[1] for i in range(3)]
    live_mesh.apply_mesh_delta(b, live_mesh.export_mesh_delta(a, peer_id=nb["node_id"]))
    before = _active(b)
    a.revoke(ids[0])
    a.correct(ids[1], "Shared fact number 1 is about lakes now")
    a.remember("The second wave is about hills")
    packet = live_mesh.export_mesh_delta(a, peer_id=nb["node_id"])

    calls = {"n": 0}
    real = live_mesh.classify.разобрать_факт

    def boom(text):
        calls["n"] += 1
        raise OSError("power is gone")
    monkeypatch.setattr(live_mesh.classify, "разобрать_факт", boom)
    with pytest.raises(OSError):
        live_mesh.apply_mesh_delta(b, packet)
    monkeypatch.setattr(live_mesh.classify, "разобрать_факт", real)
    assert calls["n"] and _active(b) == before and not b.store.conn.in_transaction

    assert live_mesh.apply_mesh_delta(b, packet)["ok"]
    assert _active(b) == _active(a) != before
    with pytest.raises(PermissionError, match="replay"):
        live_mesh.apply_mesh_delta(b, packet)


def test_search_does_not_wait_for_a_write_of_another_thread(tmp_path):
    m = _mem(tmp_path / "p.db")
    m.remember("Neutral fact about gardens")
    m.recall("gardens")
    held, free = threading.Event(), threading.Event()

    def writer():
        with m.store._lock:
            m.store.conn.execute("UPDATE memory SET importance = 0.9")
            held.set()
            free.wait(20)
            m.store.conn.commit()
    th = threading.Thread(target=writer)
    th.start()
    try:
        assert held.wait(5)
        t = time.perf_counter()
        found = m.recall("gardens")
        assert time.perf_counter() - t < 5 and found
        assert m.store.one("SELECT importance v FROM memory")["v"] == 0.5      # видно только сохранённое
    finally:
        free.set()
        th.join()
    assert m.store.one("SELECT importance v FROM memory")["v"] == 0.9
    m.remember("Another fact about lakes")               # очередь статистики сброшена, база жива
    m.store.flush()
    assert m.store._отложенные == []
    m.close()
    (tmp_path / "p.db").rename(tmp_path / "moved.db")    # второе соединение закрыто вместе с первым


def test_a_thread_sees_its_own_unsaved_changes(tmp_path):
    m = _mem(tmp_path / "p.db")
    m.remember("Neutral fact about gardens")
    seen = []
    with m.store._lock:
        m.store.conn.execute("UPDATE memory SET importance = 0.9")
        assert m.store.conn.прочитать(m.store.path, "SELECT 1", ()) is None
        seen.append(m.store.one("SELECT importance v FROM memory")["v"])
        m.store.conn.rollback()
    assert seen == [0.9] and m.store.one("SELECT importance v FROM memory")["v"] == 0.5


def test_forget_leaves_no_text_when_the_second_connection_was_used(tmp_path):
    m = _mem(tmp_path / "p.db")
    _, mid = m.remember("The word heliotropium lives here")
    for _ in range(3):
        m.store.conn.прочитать(m.store.path, "SELECT content FROM memory", ())
    m.revoke(mid)
    m.close()
    assert not any(b"heliotropium" in f.read_bytes() for f in tmp_path.iterdir() if f.is_file())


def test_a_damaged_node_key_asks_to_pair_again(tmp_path):
    a, b = _mem(tmp_path / "a.db"), _mem(tmp_path / "b.db")
    _pair(a, b)
    assert [p["trusted"] for p in live_mesh.list_peers(a)] == [1]
    live_mesh._node_key_path(a.store).write_text("{broken", encoding="utf-8")
    p, = live_mesh.list_peers(a)
    assert p["trusted"] == 0 and p["pair_again"]
    live_mesh.get_or_create_node_identity(a)
    assert a.store.one("SELECT trusted v FROM ark_mesh_peer")["v"] == 0


def test_a_huge_record_is_refused_at_once(tmp_path):
    m = _mem(tmp_path / "p.db")
    with pytest.raises(ValueError, match=str(config.MAX_RECORD_CHARS)):
        m.remember("word " * 300_000)


def test_a_date_written_for_a_person_is_local(monkeypatch):
    from datetime import datetime
    local = datetime(2026, 7, 5, 14, 30).astimezone()
    assert datetime.fromisoformat(migrate._ts("07/05/2026 2:30 PM")) == local
    assert migrate._ts("2026-07-05T14:30:00") == "2026-07-05T14:30:00+00:00"      # выгрузка сервера


def test_an_agent_cannot_start_a_model_download(tmp_path, monkeypatch):
    from padam import device_mesh_swarm, mcp_server
    started = []
    monkeypatch.setattr(device_mesh_swarm, "pull_local_ollama_model", lambda *a, **k: started.append(1))
    monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
    m = _mem(tmp_path / "p.db")
    monkeypatch.setattr(mcp_server, "_memory", m)
    with pytest.raises(PermissionError, match="owner-only"):
        mcp_server.call_tool("padam_phoenix_family", {"action": "pull_ollama", "model_name": "any"})
    assert not started


TOKEN = "test-owner-local"


@pytest.fixture
def ask(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "OLLAMA_URL", "http://127.0.0.1:9")
    monkeypatch.setattr(embeddings, "_check_ollama", lambda: False)
    m = _mem(tmp_path / "p.db")
    old = dict(api._state)
    api._state.update(memory=m, token=TOKEN, local=True, ui=True)
    s = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()

    def call(method, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", s.server_address[1], timeout=30)
        c.request(method, path, None if body is None else json.dumps(body),
                  {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
        r = c.getresponse()
        out = r.status, json.loads(r.read() or b"{}")
        c.close()
        return out
    yield call
    s.shutdown()
    s.server_close()
    api._state.clear()
    api._state.update(old)
    m.close()


BIG = 2 ** 70


@pytest.mark.parametrize("path, body, code", [
    ("/write", {"content": "Neutral fact", "scope": None}, 400),
    ("/refute", {"id": BIG}, 400),
    ("/restore", {"id": BIG}, 400),
    ("/api/v2/chats/sync-local", {"claude_projects_dir": 5}, 400),
    ("/api/v2/shield/capabilities", {"action": "issue", "allowed_tools": 5}, 400),
    ("/api/v2/brain/phoenix-pack", {"out_path": "no/such/dir\x00/a.zip"}, 400),
    ("/api/v2/brain/phoenix-restore", {"capsule": "no_such_file.phx", "path": "no_such_file.phx"}, (400, 404)),
])
def test_a_wrong_field_is_not_an_internal_error(ask, path, body, code):
    status, answer = ask("POST", path, body)
    assert status in (code if isinstance(code, tuple) else (code, 404)), answer
    assert "constraint" not in str(answer) and "object has no attribute" not in str(answer), answer


def test_a_long_check_reports_its_progress_and_runs_once(ask, monkeypatch):
    from padam import aifa_sec_bridge
    go, runs = threading.Event(), []

    def slow(**kw):
        runs.append(1)
        go.wait(20)
        return {"summary": {"grade": "A"}}
    monkeypatch.setattr(aifa_sec_bridge, "get_aifa_security_report", slow)
    path = "/api/v2/aifa-security/run"
    api._долгие.clear()
    first = ask("POST", path, {"wait": False})
    second = ask("POST", path, {"wait": False})
    assert first[0] == second[0] == 202 and second[1]["running"] and second[1]["elapsed_s"] >= 1
    go.set()
    assert ask("POST", path, {}) == (200, {"summary": {"grade": "A"}})
    assert runs == [1]


def test_a_closed_tab_leaves_no_trace_in_the_log(capfd):
    """26.12.2026: каждая закрытая вкладка с потоком событий оставляла в журнале трассу на сорок строк."""
    import socket
    import struct
    server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    s = socket.create_connection(("127.0.0.1", server.server_port), timeout=5)
    s.sendall(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n")
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh" if sys.platform == "win32" else "ii", 1, 0))
    s.close()                                          # обрыв без прощания, как при гибели браузера
    time.sleep(0.6)
    server.shutdown()
    assert "Traceback" not in capfd.readouterr().err


def test_dates_written_with_a_comma_keep_their_day():
    for text in ("31.12.2026, 23:59", "31.12.2026 23:59", "31/12/2026, 23:59", "12/31/2026, 11:59 PM"):
        back = datetime.fromisoformat(migrate._ts(text)).astimezone()
        assert (back.year, back.month, back.day, back.hour, back.minute) == (2026, 12, 31, 23, 59), text


def test_forget_reaches_the_notes_in_obsidian_and_sync_goes_on(tmp_path):
    """26.12.2026: заметка забытой записи оставалась с полным текстом, а сверка после этого падала каждый раз."""
    from padam import obsidian_sync
    m, vault = _mem(tmp_path / "o.db"), tmp_path / "vault"
    first = m.remember("The quokkafest meeting is on Friday", scope="s")[1]
    second = m.remember("Quokkafest tickets are in the blue folder", scope="s")[1]
    third = m.remember("Tea is in the cupboard", scope="s")[1]
    m.store.execute("INSERT INTO memory_link (src, dst, relation, created_at) VALUES (?, ?, 'related', '2026-12-26')", (first, third))
    obsidian_sync.sync_obsidian(m, vault, force=True)
    obsidian_sync.sync_obsidian(m, vault, force=True)
    assert m.store.one("SELECT content FROM memory WHERE id = ?", (first,))[0] == "The quokkafest meeting is on Friday"   # без строки Links
    edited = next(p for p in vault.glob("*.md") if "tickets" in p.read_text("utf-8"))
    m.revoke(first)
    m.revoke(second)
    edited.write_text(edited.read_text("utf-8") + "\nMy own long note\n", "utf-8")
    res = obsidian_sync.sync_obsidian(m, vault, force=True)
    assert res["forgotten_removed"] == 1 and res["forgotten_but_kept"] == [edited.name] and not res["pending_delete_confirmation"]
    assert edited.exists() and not any("meeting" in p.read_text("utf-8") for p in vault.glob("*.md"))
    assert m.store.one("SELECT status FROM memory WHERE id = ?", (second,))[0] == "revoked"
    assert obsidian_sync.sync_obsidian(m, vault, force=True)["forgotten_removed"] == 0
    marks = [tuple(r) for r in m.store.query("SELECT rel_path, last_sha256 FROM obsidian_sync_state WHERE rec_id IN (?, ?)", (first, second))]
    assert [r[0] for r in marks] == ["", ""] and all(r[1].startswith("t1:") for r in marks)


def test_an_old_database_loses_the_note_names_of_forgotten_records(tmp_path):
    from padam import obsidian_sync
    m, vault = _mem(tmp_path / "o.db"), tmp_path / "vault"
    rec = m.remember("The quokkafest meeting is on Friday")[1]
    obsidian_sync.sync_obsidian(m, vault, force=True)
    old = tuple(m.store.one("SELECT rel_path, last_sha256 FROM obsidian_sync_state"))
    m.revoke(rec)
    m.store.execute("UPDATE obsidian_sync_state SET rel_path = ?, last_sha256 = ?", old)        # так оставляла 0.9.6
    m.store.close()
    m = _mem(tmp_path / "o.db")
    assert m.store.one("SELECT rel_path FROM obsidian_sync_state")[0] == ""
    assert obsidian_sync.sync_obsidian(m, vault, force=True)["forgotten_removed"] == 1 and not list(vault.glob("*.md"))


@pytest.mark.parametrize("way", ["forget", "other device", "panic"])
def test_forget_leaves_the_rule_files_of_agents(tmp_path, way):
    """26.12.2026: строка забытой записи оставалась в CLAUDE.md, и агент продолжал её читать."""
    from padam import memory_pro
    m, project = _mem(tmp_path / "r.db"), tmp_path / "project"
    project.mkdir()
    (project / "CLAUDE.md").write_bytes("# My own rules\r\nKeep it short\r\n".encode())
    rec = m.remember("The quokkafest meeting is on Friday", kind="decision")[1]
    m.remember("Tea is in the cupboard", kind="fact")
    memory_pro.sync_ide_rules_file(m, target="claude", project_dir=str(project))
    assert b"quokkafest" in (project / "CLAUDE.md").read_bytes()
    if way == "forget":
        m.revoke(rec)
    elif way == "other device":
        m.erase_by_remote([rec])
    else:
        m.panic(wipe_local=True)
    text = (project / "CLAUDE.md").read_text("utf-8")
    assert "quokkafest" not in text and "Keep it short" in text and ("cupboard" in text) == (way != "panic")
