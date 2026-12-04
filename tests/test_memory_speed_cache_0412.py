# -*- coding: utf-8 -*-
"""04.12.2026: изолированная ревизия memory_stamp(), быстрая отсечка rank_entity и fold_diacritics."""
from padam import embeddings, family_feeds
from padam.memory import Memory
from padam.store import Store


def test_memory_cache_survives_family_feed_and_audit_from_other_conn(tmp_path):
    db_path = tmp_path / "shared.db"
    a = Memory(user_id="u", store=Store(db_path))
    b = Memory(user_id="u", store=Store(db_path))
    try:
        _, rid = a.remember("Release 0.9.2 ships PADAM License 1.1", kind="fact", scope="project:code")
        res1 = a.recall("License 1.1", scope="project:code", limit=5)
        assert res1 and res1[0].id == rid
        stamp_before = a.store.memory_stamp()
        cached_obj = id(next(iter(a.__dict__["_ккэш"].values()))[2])

        # Второе соединение пишет в посторонние таблицы (family_feed + audit_log) и обновляет access_count:
        # memory_stamp не меняется и 500MB-кэш _ккэш не сбрасывается.
        family_feeds.post(b, "office", "aifa_vega", "Синхронизация Очага без правки памяти")
        b.recall("License 1.1", scope="project:code", limit=5)
        b.store.flush()
        assert a.store.memory_stamp() == stamp_before
        res2 = a.recall("Release 0.9.2", scope="project:code", limit=5)
        assert res2 and res2[0].id == rid
        assert id(next(iter(a.__dict__["_ккэш"].values()))[2]) == cached_obj

        # Настоящая новая запись во втором соединении мгновенно сдвигает memory_stamp и видна сразу
        _, rid2 = b.remember("New Mexico LLC Entity ID 0008138873", kind="fact", scope="project:code")
        assert a.store.memory_stamp() != stamp_before
        res3 = a.recall("0008138873", scope="project:code", limit=5)
        assert any(r.id == rid2 for r in res3)
    finally:
        a.close()
        b.close()


def test_lru_cache_caps_loaded_scopes_to_four(tmp_path):
    m = Memory(user_id="u", store=Store(tmp_path / "lru.db"))
    try:
        for i in range(6):
            sc = f"scope_{i}"
            m.remember(f"Alpha topic {i} stored inside {sc}", kind="fact", scope=sc)
            m.recall("Alpha", scope=sc, limit=3)
        assert len(m.__dict__.get("_ккэш", {})) <= 4
    finally:
        m.close()


def test_fold_diacritics_fast_path_preserves_semantics():
    assert embeddings.fold_diacritics("Ёлка и мой йод — без искажений!") == "Елка и мой йод — без искажений!"
    assert embeddings.fold_diacritics("cédula ñ ü café Ёж") == "cedula n u cafe Еж"


def test_подпись_и_опровержение_сдвигают_ревизию_памяти(tmp_path):
    """04.12.2026 (приёмка Веги): owner_sig и refuted_count не были в триггере ревизии — кэш unsigned_protected устаревал."""
    from padam.memory import Memory
    from padam.store import Store
    st = Store(tmp_path / "rev.db")
    m = Memory("u", st)
    m.remember("запись для проверки ревизии", kind="fact")
    rid = st.conn.execute("SELECT id FROM memory ORDER BY rowid DESC LIMIT 1").fetchone()[0]
    for col, val in (("owner_sig", "sig-test"), ("refuted_count", 1), ("quarantine_reason", "test")):
        before = st.memory_stamp()
        st.conn.execute(f"UPDATE memory SET {col} = ? WHERE id = ?", (val, rid))
        st.conn.commit()
        assert st.memory_stamp() != before, col
    names = {r[0] for r in st.conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
    assert "memory_rev_update2" in names and "memory_rev_update" not in names


def test_ранний_триггер_ревизии_заменяется(tmp_path):
    """База с ранним memory_rev_update (без owner_sig) при открытии получает полный memory_rev_update2."""
    import sqlite3
    from padam.store import Store
    db = tmp_path / "old.db"
    Store(db)
    con = sqlite3.connect(db)
    con.execute("DROP TRIGGER IF EXISTS memory_rev_update2")
    con.execute("""CREATE TRIGGER memory_rev_update AFTER UPDATE OF content ON memory BEGIN
                   INSERT INTO _meta_rev(k, v) VALUES ('memory', 1) ON CONFLICT(k) DO UPDATE SET v = v + 1; END""")
    con.commit(); con.close()
    st = Store(db)
    names = {r[0] for r in st.conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
    assert "memory_rev_update2" in names and "memory_rev_update" not in names


def test_каталог_сущностей_кэшируется_и_видит_новое(tmp_path):
    """04.12.2026: каталог сущностей не пересчитывается без изменений памяти и сразу видит новую запись."""
    from padam.memory import Memory
    from padam.store import Store
    m = Memory("u", Store(tmp_path / "ent.db"))
    m.remember("Проект Orion работает на PostgreSQL", kind="fact")
    first = m.entities_catalog(limit=50)
    assert m.entities_catalog(limit=50) == first
    m.remember("Команда Vega выпускает Lyra", kind="fact")
    names = {e["key"] for e in m.entities_catalog(limit=50)["entities"]}
    assert "vega" in names or "lyra" in names
    assert any(e["key"] == "orion" for e in m.entities_catalog(query="ori")["entities"])


def test_граф_кэш_и_фоновое_обновление(tmp_path):
    """04.12.2026: граф отдаётся из кэша; после новой записи прежний граф отдаётся сразу, свежий — следом."""
    import time
    from padam.memory import Memory
    from padam.store import Store
    m = Memory("u", Store(tmp_path / "g.db"))
    m.remember("Первая запись графа", kind="fact")
    g1 = m.graph(limit=50)
    assert m.graph(limit=50) is g1
    m.remember("Вторая запись графа", kind="fact")
    g2 = m.graph(limit=50)
    assert g2 is g1
    for _ in range(100):
        if not m.__dict__.get("_graph_busy"):
            break
        time.sleep(0.05)
    g3 = m.graph(limit=50)
    assert g3 is not g1
    assert len(g3.get("nodes", [])) >= len(g1.get("nodes", []))
