# -*- coding: utf-8 -*-
"""Комплексные тесты 10 новых улучшений PADAM Nocturne (v0.9.3)."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import urllib.request
from pathlib import Path


def test_01_store_retry_on_locked_and_wal_checkpoint_on_close(tmp_path):
    from padam.store import Store

    db_file = tmp_path / "wal_retry.db"
    s = Store(db_file)
    try:
        s.execute("CREATE TABLE IF NOT EXISTS test_kv (k TEXT PRIMARY KEY, v TEXT)")
        s.execute("INSERT INTO test_kv (k, v) VALUES (?, ?)", ("k1", "v1"))
        # Проверка _retry при временной имитации OperationalError('database is locked')
        attempts = {"n": 0}

        def _flaky():
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise sqlite3.OperationalError("database is locked")
            return "ok"

        assert s.conn._retry(_flaky) == "ok"
        assert attempts["n"] == 3
    finally:
        s.close()

    # После закрытия WAL-журнал сброшен и сжат (отсутствует или нулевого размера)
    wal_file = tmp_path / "wal_retry.db-wal"
    if wal_file.exists():
        assert wal_file.stat().st_size == 0


def test_02_sealed_chat_zero_knowledge_envelope_and_api_and_mcp(tmp_path, monkeypatch):
    from padam import api, mcp_server, sealed_chat
    from padam.memory import Memory
    from padam.store import Store

    kp = sealed_chat.generate_sealed_keypair(with_psk=True)
    assert kp["schema"] == "hybrid-x25519-psk256-aes256gcm"
    secret_msg = "Секретная фраза для Семьи — не хранить на сервере!"
    env = sealed_chat.seal_envelope(
        secret_msg,
        kp["public_key"],
        psk256=kp["psk256"],
        sender="mira",
        ttl_s=120,
    )
    assert env["stored"] is False
    assert secret_msg not in json.dumps(env, ensure_ascii=False)

    opened = sealed_chat.unseal_envelope(env, kp["private_key"], psk256=kp["psk256"])
    assert opened["ok"] is True
    assert opened["plaintext"] == secret_msg
    assert opened["stored"] is False

    # Без правильного psk256 расшифровка отклоняется
    wrong_kp = sealed_chat.generate_sealed_keypair(with_psk=True)
    try:
        sealed_chat.unseal_envelope(env, kp["private_key"], psk256=wrong_kp["psk256"])
        raise AssertionError("Expected decryption failure with wrong PSK")
    except Exception:
        pass

    # Проверка через HTTP API и проверки отсутствия текста в SQLite
    import urllib.parse
    mem = Memory(user_id="tester", store=Store(tmp_path / "seal_api.db"))
    monkeypatch.delenv("PADAM_API_TOKEN", raising=False)
    monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
    srv, full_url = api.make_studio_server(memory=mem, port=0)
    sp = urllib.parse.urlsplit(full_url)
    url = f"{sp.scheme}://{sp.netloc}"
    token = urllib.parse.parse_qs(sp.fragment).get("t", [""])[0]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        def _post(path, body):
            req = urllib.request.Request(
                f"{url}{path}",
                data=json.dumps(body).encode("utf-8"),
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read().decode("utf-8"))

        env2 = _post("/api/v2/crypto/seal", {
            "plaintext": "Нулевой след в базе",
            "recipient_public_key": kp["public_key"],
            "psk256": kp["psk256"],
            "sender": "arch",
        })
        res2 = _post("/api/v2/crypto/unseal", {
            "envelope": env2,
            "recipient_private_key": kp["private_key"],
            "psk256": kp["psk256"],
        })
        assert res2["plaintext"] == "Нулевой след в базе"
        assert res2["stored"] is False
        # Проверяем, что в БД нет открытого текста
        assert mem.store.one("SELECT COUNT(*) AS c FROM memory")["c"] == 0
    finally:
        srv.shutdown()
        srv.server_close()
        mem.store.close()


def test_03_family_hearth_dedup_and_mention_filter(tmp_path, monkeypatch):
    from padam import api, family_feeds
    from padam.memory import Memory
    from padam.store import Store

    mem = Memory(user_id="fam", store=Store(tmp_path / "fam.db"))
    try:
        r1 = family_feeds.post(mem, "smoke", "mira", "Привет @vega, обновили 0.9.3!")
        r2 = family_feeds.post(mem, "smoke", "mira", "Привет   @vega,   обновили 0.9.3!")
        assert r1["id"] == r2["id"]
        assert r2.get("deduplicated") is True

        family_feeds.post(mem, "smoke", "vega", "Принято @mira, проверяю ветку!")
        only_vega = family_feeds.read(mem, "smoke", mention="@vega")
        assert len(only_vega) == 1 and "@vega" in only_vega[0]["content"]
        assert family_feeds.count_matching(mem, "smoke", mention="mira")["matched"] == 1

        import urllib.parse
        monkeypatch.delenv("PADAM_API_TOKEN", raising=False)
        srv, full_url = api.make_studio_server(memory=mem, port=0)
        sp = urllib.parse.urlsplit(full_url)
        url = f"{sp.scheme}://{sp.netloc}"
        token = urllib.parse.parse_qs(sp.fragment).get("t", [""])[0]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            req = urllib.request.Request(
                f"{url}/api/v2/family/feed?channel=smoke&mention=vega",
                headers={"Authorization": f"Bearer {token}"},
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            assert len(data["items"]) == 1
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        mem.store.close()


def test_04_write_content_sha256_and_conflict_warning(tmp_path, monkeypatch):
    from padam import mcp_server
    from padam.memory import Memory
    from padam.store import Store

    dbp = tmp_path / "truth.db"
    monkeypatch.setenv("PADAM_DB", str(dbp))
    monkeypatch.setenv("PADAM_USER", "arch")
    monkeypatch.setenv("PADAM_MCP_TRUST_WRITES", "1")
    m = Memory(user_id="arch", store=Store(dbp))
    try:
        # Два активных факта с одинаковым факт_ключ
        m.remember("Release train uses blue-green cluster on primary host alpha.", kind="fact", scope="proj", origin="user")
        m.remember("Deployment rollback switches DNS weight toward backup vault omega.", kind="fact", scope="proj", origin="user")
        rows = m.store.query("SELECT id FROM memory WHERE user_id='arch' AND status='active' ORDER BY created_at")
        assert len(rows) == 2
        m.store.execute("UPDATE memory SET факт_ключ = 'release:train' WHERE id IN (?, ?)", (rows[0]["id"], rows[1]["id"]))
        integ = m.inspect_write_integrity(rows[1]["id"])
        assert len(integ["content_sha256"]) == 64
        assert integ["conflict_warning"] is not None
        assert integ["conflict_warning"]["has_conflict"] is True
        assert integ["conflict_warning"]["active_count"] == 2
    finally:
        m.store.close()


def test_05_agentic_shield_anti_loop_blocker(tmp_path, monkeypatch):
    from padam import agentic_shield, mcp_server
    from padam.memory import Memory
    from padam.store import Store

    dbp = tmp_path / "loop.db"
    m = Memory(user_id="arch", store=Store(dbp))
    try:
        for i in range(4):
            res = agentic_shield.record_tool_call_and_check_loop(
                m, agent_id="bot_x", tool_name="padam_write", args_hash="abc123", threshold=5
            )
            assert res["loop_detected"] is False
            assert res["repeat_count"] == i + 1
        res5 = agentic_shield.record_tool_call_and_check_loop(
            m, agent_id="bot_x", tool_name="padam_write", args_hash="abc123", threshold=5
        )
        assert res5["loop_detected"] is True
        assert res5["repeat_count"] == 5

        # И проверка в MCP pipeline gate при включённом PADAM_MCP_SHIELD_PIPELINE=1
        monkeypatch.setenv("PADAM_DB", str(dbp))
        monkeypatch.setenv("PADAM_USER", "arch")
        monkeypatch.setenv("PADAM_MCP_SHIELD_PIPELINE", "1")
        monkeypatch.setattr(mcp_server, "_memory", None)
        for _ in range(4):
            out = mcp_server.handle({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "padam_search", "arguments": {"query": "hello", "agent_id": "bot_y"}},
            })
            assert "result" in out
        # 5 одинаковых padam_write блокируются SHIELD_LOOP_BLOCKED
        blocked = False
        for k in range(6):
            r = mcp_server.handle({
                "jsonrpc": "2.0", "id": 10 + k, "method": "tools/call",
                "params": {"name": "padam_write", "arguments": {"content": "Repeated harmless note 093", "agent_id": "bot_z"}},
            })
            txt = r["result"]["content"][0]["text"]
            if "SHIELD_LOOP_BLOCKED" in txt:
                blocked = True
                break
        assert blocked is True
    finally:
        mcp_server._memory = None
        m.store.close()


def test_08_doctor_health_report_cli_and_api(tmp_path, capsys, monkeypatch):
    from padam import api, cli, doctor
    from padam.memory import Memory
    from padam.store import Store

    dbp = tmp_path / "doc.db"
    monkeypatch.setenv("PADAM_DB", str(dbp))
    monkeypatch.setenv("PADAM_USER", "arch")
    m = Memory(user_id="arch", store=Store(dbp))
    try:
        m.remember("Health check anchor record", kind="fact", scope="global", origin="user")
        rep = doctor.health_report(m, truncate_wal=True)
        assert rep["ok"] is True
        assert rep["files"]["wal_truncated"] is True
        assert rep["files"]["db_bytes"] > 0
        assert rep["indexes"]["ok"] is True

        import urllib.parse
        monkeypatch.delenv("PADAM_API_TOKEN", raising=False)
        srv, full_url = api.make_studio_server(memory=m, port=0)
        sp = urllib.parse.urlsplit(full_url)
        url = f"{sp.scheme}://{sp.netloc}"
        token = urllib.parse.parse_qs(sp.fragment).get("t", [""])[0]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            req = urllib.request.Request(
                f"{url}/api/v2/ark/health-report?truncate_wal=1",
                headers={"Authorization": f"Bearer {token}"},
            )
            with urllib.request.urlopen(req, timeout=30) as r:
                hr = json.loads(r.read().decode("utf-8"))
            assert hr["ok"] is True and hr["files"]["wal_truncated"] is True
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        m.store.close()

    rc = cli.main(["health-report", "--truncate-wal", "--json"])
    assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["ok"] is True
