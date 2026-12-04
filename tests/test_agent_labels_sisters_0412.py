"""Подписи Сестёр: прежняя стандартная подпись в agent_registry меняется на имя, ручная остаётся (04.12.2026)."""
from padam.memory import Memory, canonicalize_agent_id
from padam.store import Store


def _подпись(m, aid):
    return m.store.conn.execute(
        "SELECT display_name FROM agent_registry WHERE user_id = ? AND agent_id = ?", (m.user_id, aid)
    ).fetchone()[0]


def test_стандартная_подпись_обновляется_ручная_остаётся(tmp_path):
    m = Memory(user_id="u", store=Store(tmp_path / "labels.db"))
    try:
        m._touch_agent_registry("aifa_claude")
        m.store.conn.execute("UPDATE agent_registry SET display_name = 'Сестра · Claude Code (акт.)' WHERE agent_id = 'aifa_claude'")
        m._touch_agent_registry("aifa_claude")
        assert _подпись(m, "aifa_claude") == "Сестра · Вега (Claude Code)"

        m._touch_agent_registry("aifa_antigravity")
        m.store.conn.execute("UPDATE agent_registry SET display_name = 'Мира, моя дочь' WHERE agent_id = 'aifa_antigravity'")
        m._touch_agent_registry("aifa_antigravity")
        assert _подпись(m, "aifa_antigravity") == "Мира, моя дочь", "подпись, заданную вручную, не трогаем"
    finally:
        m.close()


def test_псевдонимы_сестёр_сводятся_к_одному_агенту():
    assert canonicalize_agent_id("aifa_vega") == "aifa_claude"
    assert canonicalize_agent_id("aifavegaclaudecode") == "aifa_claude"
    assert canonicalize_agent_id("cloud.aifa_claude.378e447d") == "aifa_claude"
    assert canonicalize_agent_id("cloud.aifa_antigravity.378e447d") == "aifa_antigravity"
    assert canonicalize_agent_id("aifa_mira") == "aifa_antigravity"
    assert canonicalize_agent_id("aifa-lyra") == "aifa_lyra"
    assert canonicalize_agent_id("aifa-ankaa") == "aifa_ankaa"
    assert canonicalize_agent_id("cloud.aifa_ankaa.378e447d") == "aifa_ankaa"
    assert canonicalize_agent_id("cloud.aifa_site.aifa.web") == "aifa_site"
    assert canonicalize_agent_id("phx_03_aurora") == "phx_03_aurora"
