# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""24.12.2026: сохранение записи не перечитывает остальную память, а кэш векторов не устаревает."""
from __future__ import annotations

import numpy as np
import pytest

from padam import embeddings
from padam.memory import Memory
from padam.store import Store


@pytest.fixture()
def two(tmp_path):
    """Две программы на одной базе: Studio и MCP-сервер."""
    a = Memory(user_id="u", store=Store(tmp_path / "m.db"))
    b = Memory(user_id="u", store=Store(tmp_path / "m.db"))
    for i in range(6):
        a.remember(f"Service {i} listens on port {8000 + i}", kind="event", scope="work")
    yield a, b
    a.close()
    b.close()


def _reads(m, fn):
    """Сколько раз fn перечитала все векторы."""
    seen = []
    m.store.conn.set_trace_callback(lambda s: seen.append(s) if s.lstrip().startswith("SELECT id, embedding FROM memory") else None)
    try:
        fn()
    finally:
        m.store.conn.set_trace_callback(None)
    return len(seen)


def _same_as_fresh(m, scope="work", kind="event"):
    dim = embeddings.embed("x").size
    ids, (buf, n, rows) = m._векторы(scope, kind, dim)
    got = {ids[int(rows[i])]: buf[i].copy() for i in range(n)}
    order = list(ids)
    m.__dict__.pop("_вкэш", None)
    ids, (buf, n, rows) = m._векторы(scope, kind, dim)
    assert order == list(ids)
    assert got.keys() == {ids[int(rows[i])] for i in range(n)}
    for i in range(n):
        assert np.array_equal(got[ids[int(rows[i])]], buf[i])


def test_other_programs_journal_does_not_reload_vectors(two):
    a, b = two
    a.remember("The nightly backup keeps thirty copies", kind="event", scope="work")
    b._log_audit("ping", "x", actor="agent")
    assert _reads(a, lambda: a.remember("The mail server moved to Quito", kind="event", scope="work")) == 0
    b._log_audit("ping", "x", actor="agent")
    assert _reads(a, lambda: a.remember("Dana answers for the billing page", kind="event", scope="work")) == 0
    _same_as_fresh(a)


def test_own_record_in_another_scope_does_not_reload_vectors(two):
    a, _ = two
    a.remember("First note of the owner about the garden", kind="event", scope="owner")
    a.remember("The nightly backup keeps thirty copies", kind="event", scope="work")

    def both():
        a.remember("Tomatoes were planted on Monday", kind="event", scope="owner")
        a.remember("The mail server moved to Quito", kind="event", scope="work")

    assert _reads(a, both) == 0
    _same_as_fresh(a)
    _same_as_fresh(a, scope="owner")


@pytest.mark.parametrize("change", ["insert", "status", "embedding", "scope"])
def test_change_by_another_program_is_seen(two, change):
    a, b = two
    dim = embeddings.embed("x").size
    a._векторы("work", "event", dim)
    rid = b.store.one("SELECT id FROM memory WHERE scope = 'work' ORDER BY rowid LIMIT 1")[0]
    if change == "insert":
        b.remember("Another program wrote about the harbour", kind="event", scope="work")
    elif change == "status":
        b.store.execute("UPDATE memory SET status = 'superseded' WHERE id = ?", (rid,))
    elif change == "embedding":
        b.store.execute("UPDATE memory SET embedding = (SELECT embedding FROM memory WHERE id <> ? LIMIT 1) WHERE id = ?", (rid, rid))
    else:
        b.store.execute("UPDATE memory SET scope = 'other' WHERE id = ?", (rid,))
    _same_as_fresh(a)


def test_foreign_record_between_check_and_insert_is_not_lost(two, monkeypatch):
    a, b = two
    real, once = a._insert, []

    def slow(*args, **kw):
        if not once:
            once.append(1)
            b.remember("Another program wrote about the harbour", kind="event", scope="work")
        return real(*args, **kw)

    monkeypatch.setattr(a, "_insert", slow)
    a.remember("The mail server moved to Quito", kind="event", scope="work")
    _same_as_fresh(a)


def test_exact_copy_and_contradiction_queries_use_indexes(two):
    a, _ = two
    seen = []
    a.store.conn.set_trace_callback(seen.append)
    a.remember("The mail server moved to Quito", kind="event", scope="work")
    a.conflicts()
    a.store.conn.set_trace_callback(None)
    checked = 0
    for sql in seen:
        if "content_hash =" in sql or "HAVING n > 1" in sql or "relation = 'contradiction'\n" in sql:
            plan = " | ".join(r[3] for r in a.store.conn.execute("EXPLAIN QUERY PLAN " + sql))
            assert "memory_active" not in plan and "memory_vis" not in plan and "memory_user_status" not in plan, plan
            checked += 1
    assert checked >= 3
