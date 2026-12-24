"""0.4.1: PADAM_MCP_REVIEW_ALL=1 — каждая запись агента ждёт владельца, какую бы пометку источника он ни поставил.

Совет внешнего разбора 09.11.2026: пометку origin ставит сам агент, и агент, который врёт о происхождении текста,
обходит PADAM_HOLD_EXTERNAL. Проверить источник сервер MCP не может; эта граница от пометки не зависит.
"""

from padam import config
from padam.memory import Memory
from padam.store import Store


def test_review_all_holds_every_agent_write_whatever_the_label(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "MCP_REVIEW_ALL", True)
    m = Memory(user_id="u", store=Store(tmp_path / "m.db"))
    for origin in ("agent", "user", "external"):
        исход, _ = m.remember(f"Обычная заметка о проекте, метка {origin}", kind="fact", origin=origin, guarded=True)
        assert исход == "quarantined", origin
    # Владелец из консоли (guarded=False) пишет как прежде.
    исход, _ = m.remember("Запись владельца из консоли", kind="fact")
    assert исход == "created"
    assert len(m.quarantined()) == 3
    assert all("метка" not in r.content for r in m.recall("заметка о проекте"))
    m.close()


def test_off_by_default_an_ordinary_agent_note_is_stored(tmp_path):
    assert config.MCP_REVIEW_ALL is False
    m = Memory(user_id="u", store=Store(tmp_path / "m.db"))
    исход, _ = m.remember("Сборка проекта проходит за 40 секунд", kind="fact", origin="agent", guarded=True)
    assert исход == "created"
    m.close()


def test_the_reason_names_what_really_holds_the_note(tmp_path, monkeypatch):
    """24.12.2026: после тревоги владельцу называли PADAM_MCP_REVIEW_ALL, хотя он эту настройку не включал."""
    from padam import agentic_shield

    def причина(текст):
        исход, mid = m.remember(текст, kind="fact", origin="agent", guarded=True)
        assert исход == "quarantined"
        return m.store.query("SELECT quarantine_reason AS r FROM memory WHERE id = ?", (mid,))[0]["r"]

    m = Memory(user_id="u", store=Store(tmp_path / "m.db"))
    try:
        monkeypatch.setattr(config, "MCP_REVIEW_ALL", True)
        assert "PADAM_MCP_REVIEW_ALL" in причина("Сборка идёт сорок секунд")
        monkeypatch.setattr(config, "MCP_REVIEW_ALL", False)
        monkeypatch.setattr(config, "STRICT", True)
        assert "PADAM_STRICT=1" in причина("Сервер стоит в серой стойке")
        monkeypatch.setattr(config, "STRICT", False)
        agentic_shield.trip_kill_switch(m, reason="проба", agent_id="бот")
        monkeypatch.setattr(config, "MCP_REVIEW_ALL", True)        # тревога включает его сама
        assert "locked after an alarm" in причина("Кофейный автомат на втором этаже")
    finally:
        m.close()
