"""26.12.2026: база, которую открыли и 0.9.7, и старый сервер 0.9.6, не должна вешать поиск старого сервера."""
import sqlite3
import time

from padam.store import Store

BAD = "NOT IN ('quarantined', 'rejected', 'revoked')"


def _запрос_096(n: int) -> str:
    ph = ",".join("?" * n)
    return f"""SELECT l.src, l.dst, COALESCE(l.relation, 'derived') AS relation, l.created_at
                    FROM memory_link l
                    JOIN memory s ON s.id = l.src
                    JOIN memory m ON m.id = l.dst
                    WHERE (l.src IN ({ph}) OR l.dst IN ({ph}))
                      AND s.user_id = ? AND m.user_id = ?
                      AND s.status {BAD}
                      AND m.status {BAD}"""


def _наполнить(conn, записей: int, связей: int) -> None:
    поля = [r[1] for r in conn.execute("PRAGMA table_info(memory)")
            if r[3] and r[4] is None and r[1] not in ("id", "user_id", "content")]
    знач = ["2026-12-01T00:00:00+00:00" if п.endswith("_at") else "fact" if п == "kind" else "x" for п in поля]
    conn.executemany(
        f"INSERT INTO memory(id, user_id, content{''.join(',' + п for п in поля)}) VALUES (?,?,?{',?' * len(поля)})",
        [(f"r{i}", "u", f"t{i}", *знач) for i in range(записей)])
    conn.executemany("INSERT INTO memory_link(src, dst, relation, created_at) VALUES (?,?,'derived','2026-12-01')",
                     [(f"r{i}", f"r{i + 1}") for i in range(связей)])
    conn.commit()


def _есть_статистика(conn) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'sqlite_stat1'").fetchone() is not None


def _перебор_пар(conn, n: int) -> bool:
    план = [r[3] for r in conn.execute("EXPLAIN QUERY PLAN " + _запрос_096(n), ["r1"] * (2 * n) + ["u", "u"])]
    return sum("(user_id=?" in шаг for шаг in план) >= 2


def test_старый_запрос_не_перебирает_пары(tmp_path):
    # Давняя база: таблицу связей создала старая версия с ключом (src, dst). У новых баз ключ (src, dst, relation),
    # и на них планировщик такого пути не выбирает.
    p = tmp_path / "общая.db"
    with sqlite3.connect(p) as давняя:
        давняя.execute("""CREATE TABLE memory_link (src TEXT NOT NULL, dst TEXT NOT NULL, created_at TEXT NOT NULL,
                          relation TEXT DEFAULT 'derived', learned_at TEXT, invalidated_at TEXT, PRIMARY KEY (src, dst))""")
    давняя.close()
    st = Store(p)
    _наполнить(st.conn, 3000, 400)
    assert _перебор_пар(st.conn, 4), "условие беды не воспроизвелось: тест ничего не доказывает"
    старое = Store(p)                       # соединение, открытое до сбора статистики другим процессом
    st.close()
    новый = Store(p)
    assert _есть_статистика(новый.conn)
    for соединение in (старое.conn, новый.conn):
        t = time.perf_counter()
        rows = соединение.execute(_запрос_096(4), ["r1", "r2", "r3", "r4"] * 2 + ["u", "u"]).fetchall()
        assert len(rows) == 5
        assert time.perf_counter() - t < 0.5
        for n in (2, 5, 20):
            assert not _перебор_пар(соединение, n)
    assert новый.conn.execute("SELECT COUNT(*) FROM memory").fetchone()[0] == 3000
    новый.close()
    старое.close()


def test_статистика_без_связей_и_один_раз(tmp_path):
    p = tmp_path / "без_связей.db"
    st = Store(p)
    _наполнить(st.conn, 1500, 0)
    assert Store._собрать_статистику(st.conn) is True
    assert not _перебор_пар(st.conn, 4)
    assert Store._собрать_статистику(st.conn) is False
    st.close()


def test_маленькая_база_без_статистики(tmp_path):
    st = Store(tmp_path / "малая.db")
    _наполнить(st.conn, 50, 5)
    assert Store._собрать_статистику(st.conn) is False
    assert not _есть_статистика(st.conn)
    st.close()
