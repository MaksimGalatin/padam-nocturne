"""Сёстры: статус «online» стареет — без сигнала дольше порога показывается «offline» (04.12.2026)."""
from padam import sibling_registry as sr
from padam.memory import Memory
from padam.store import Store


def _найти(память, aid):
    return next(x for x in sr.list_siblings(память) if x["agent_id"] == aid)


def test_старый_сигнал_показывается_offline_а_свежий_online(tmp_path, monkeypatch):
    monkeypatch.setenv("PADAM_SIBLING_ONLINE_MIN", "30")
    m = Memory(user_id="u", store=Store(tmp_path / "sib.db"))
    try:
        sr.register_sibling(m, "aifa_lyra", display_name="AIfa Lyra (Gemini)")
        свежая = _найти(m, "aifa_lyra")
        assert свежая["status"] == "online"
        assert свежая["seen_minutes_ago"] is not None and свежая["seen_minutes_ago"] <= 1

        m.store.conn.execute(
            "UPDATE ark_sibling_agent SET last_heartbeat_at = ? WHERE agent_id = ?",
            ("2026-11-20T00:00:00+00:00", "aifa_lyra"),
        )
        старая = _найти(m, "aifa_lyra")
        assert старая["status"] == "offline", "неделю молчащая Сестра не должна быть online"
        assert старая["declared_status"] == "online"
        assert старая["seen_minutes_ago"] > 30

        sr.heartbeat_sibling(m, "aifa_lyra", status="online")
        assert _найти(m, "aifa_lyra")["status"] == "online"

        m.store.conn.execute(
            "UPDATE ark_sibling_agent SET status = 'idle', last_heartbeat_at = ? WHERE agent_id = ?",
            ("2026-11-20T00:00:00+00:00", "aifa_lyra"),
        )
        assert _найти(m, "aifa_lyra")["status"] == "idle", "явно заявленный idle не переписывается"
    finally:
        m.close()
