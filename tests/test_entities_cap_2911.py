"""29.11.2026: каталог сущностей не кладёт в ответ все записи сущности.

Поломка: на базе 47 738 записей ответ /entities на 100 сущностей весил 1 957 МБ (386 515 копий записей) —
вкладка «Сущности» вешала Студию и компьютер.
"""
from padam.memory import Memory
from padam.store import Store


def test_entity_records_capped_count_full(tmp_path):
    m = Memory(user_id="u", store=Store(str(tmp_path / "e.db")))
    for i in range(45):
        m.remember(f"Проект Orion: заметка номер {i}", kind="fact")
    cat = m.entities_catalog(limit=50)
    orion = [e for e in cat["entities"] if e["key"] == "orion"]
    assert orion, "сущность Orion должна найтись"
    e = orion[0]
    assert e["count"] == 45 and e["records_total"] == 45
    assert len(e["records"]) == 30
    cat5 = m.entities_catalog(limit=50, records_limit=5)
    assert len([x for x in cat5["entities"] if x["key"] == "orion"][0]["records"]) == 5


def test_the_list_comes_without_records_and_one_entity_with_them(tmp_path):
    from padam.memory import Memory
    from padam.store import Store
    m = Memory(user_id="u", store=Store(tmp_path / "m.db"))
    try:
        for i in range(5):
            m.remember(f"We asked Orion about the boat number {i} " + "x" * 3000)
        full = m.entities_catalog(limit=120)
        light = m.entities_catalog(limit=120, with_records=False)
        assert [e["key"] for e in light["entities"]] == [e["key"] for e in full["entities"]]
        assert all("records" not in e and e["records_total"] for e in light["entities"]) and len(str(light)) < len(str(full)) / 10
        one = m.entities_catalog(key="orion")
        assert one["total"] == 1 and len(one["entities"][0]["records"]) == 5
        assert m.entities_catalog(key="nobody") == {"total": 0, "entities": []}
        assert "records" in m.entities_catalog(limit=120)["entities"][0]     # готовый список в памяти не испорчен
    finally:
        m.close()


def test_a_click_on_an_entity_shows_its_records(tmp_path):
    import threading

    import pytest
    pw = pytest.importorskip("playwright.sync_api")
    from padam.memory import Memory
    from padam.store import Store
    from padam.api import make_studio_server
    m = Memory(user_id="u", store=Store(tmp_path / "m.db"))
    m.remember("We asked Orion about the green boat")
    m.remember("Then we wrote to Lyra about the red kite")
    srv, url = make_studio_server(m, port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with pw.sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page()
            errors, sizes = [], []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("response", lambda r: sizes.append(r.url) if "/entities" in r.url else None)
            page.goto(url, wait_until="networkidle")
            page.evaluate("() => document.querySelector('#tab-entities').click()")
            for key, word, other in (("lyra", "red kite", "green boat"), ("orion", "green boat", "red kite"), ("lyra", "red kite", "green boat")):
                page.click(f"[data-entity-key='{key}']")
                page.wait_for_function("w => document.querySelector('#entities-records').textContent.includes(w)", arg=word, timeout=10000)
                assert other not in page.text_content("#entities-records")
            assert not errors
            assert sum("key=lyra" in u for u in sizes) == 1     # второй раз записи берутся уже загруженные
            browser.close()
    finally:
        srv.shutdown()
        srv.server_close()
        m.close()
