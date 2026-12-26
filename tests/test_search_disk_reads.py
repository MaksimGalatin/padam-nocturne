"""24.12.2026: поиск не читает базу вразброс и не ждёт чужую запись.

В базе Семьи (58 603 записи, 298 в области global) один вопрос стоил 57–107 тысяч чтений: на SSD около секунды,
на занятом жёстком диске больше двух минут. На маленькой базе с одной областью этого не видно, поэтому здесь
проверяется план запросов, а не секунды.
"""
from __future__ import annotations

import sqlite3
import time

import pytest

from padam import retrieval
from padam.memory import Memory
from padam.store import Store

QUERY = "alpha report"


@pytest.fixture()
def mem(tmp_path):
    m = Memory("u1", Store(tmp_path / "m.db"))
    now = "2026-12-24T00:00:00+00:00"
    rows = [(f"w{i}", "u1", "work:reports", "fact", f"alpha report {i}", now, now, now) for i in range(900)]
    rows += [(f"g{i}", "u1", "global", "fact", f"alpha note about the long yearly report number {i} " + "word " * 60,
              now, now, now) for i in range(12)]
    rows += [("other", "u2", "global", "fact", "alpha report of another user", now, now, now)]
    with m.store.conn as c:
        c.executemany("INSERT INTO memory (id, user_id, scope, kind, content, created_at, last_seen_at, "
                      "last_confirmed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)
    yield m
    m.store.close()


def _plans(store, call):
    """Все запросы store.query за время вызова вместе с их планами."""
    seen, real = [], store.query

    def spy(sql, params=()):
        seen.append((sql, [r[3] for r in store.conn.execute("EXPLAIN QUERY PLAN " + sql, params).fetchall()]))
        return real(sql, params)

    store.query = spy
    try:
        return call(), seen
    finally:
        del store.query


def test_lexical_filters_scope_by_index_and_keeps_the_same_answer(mem):
    got, seen = _plans(mem.store, lambda: retrieval.rank_lexical(mem.store, "u1", "global", QUERY, 10))
    full = mem.store.conn.execute(
        """SELECT m.id FROM memory_fts f JOIN memory m ON m.rowid = f.rowid
           WHERE memory_fts MATCH '"alpha"* OR "report"*' AND m.user_id = 'u1' AND m.scope = 'global'
             AND m.status = 'active'""").fetchall()
    assert len(got) == 10 and set(got) <= {r[0] for r in full} and "other" not in got
    fallback = [plan for sql, plan in seen if "memory_fts" in sql and "memory m" in sql]
    assert fallback, "the fallback for a small scope must have been used"
    for plan in fallback:
        for step in plan:
            if step.startswith(("SEARCH m ", "SCAN m ")):
                assert "COVERING INDEX" in step, f"reads the big table row by row: {step}"


def test_graph_walk_starts_from_links_not_from_the_whole_memory(mem):
    with mem.store.conn as c:
        c.executemany("INSERT INTO memory_link (src, dst, created_at, relation) VALUES (?, ?, ?, 'derived')",
                      [(f"g{i}", f"g{i + 1}", "2026-12-24T00:00:00+00:00") for i in range(8)])
        c.execute("UPDATE memory SET supersedes = 'g11' WHERE id = 'g10'")
    graph, seen = _plans(mem.store, lambda: mem.expand_graph(["g3", "g11"], hops=2, max_neighbors=20))
    assert {n["id"] for n in graph["nodes"]} == {"g1", "g2", "g4", "g5", "g10"}
    for sql, plan in seen:
        for step in plan:
            whole = step.startswith(("SEARCH", "SCAN")) and " memory_link" not in step and (
                step.startswith("SCAN memory") or step.endswith("(user_id=?)"))
            assert not whole, f"walks every record of the user: {step}\n{sql}"


def test_search_does_not_wait_for_another_writer(mem, tmp_path):
    mem.recall(QUERY)
    mem.store._сброшено = time.monotonic() - 60          # пора сбрасывать статистику
    other = sqlite3.connect(str(tmp_path / "m.db"), isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    try:
        t0 = time.monotonic()
        assert mem.recall(QUERY)
        assert time.monotonic() - t0 < 5
        assert mem.store._отложенные, "the statistics stay queued while the database is busy"
    finally:
        other.execute("ROLLBACK")
        other.close()
    mem.store.flush()
    assert mem.store.one("SELECT SUM(searches) AS n FROM search_stats")["n"] == 2
    assert mem.store.conn.execute("PRAGMA busy_timeout").fetchone()[0] == 30000
