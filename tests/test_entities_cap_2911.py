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
