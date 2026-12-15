# -*- coding: utf-8 -*-
"""15.12.2026: память называет спор о значении — порт, лимит, руководителя — и ничего не стирает."""
import pytest

from padam import value_conflicts as vc
from padam.memory import Memory
from padam.store import Store

СПОРЫ = [
    ("The server runs on port 8080", "The server runs on port 9090"),
    ("API timeout is 30 seconds", "API timeout is 60 seconds"),
    ("Alice leads Orion", "Bob leads Orion"),
    ("Alice leads the Orion project", "Bob is the lead of Orion project"),
    ("Анна возглавляет проект Орион", "Борис возглавляет Орион"),
    ("Сервером управляет Анна", "Сервером управляет Борис"),
    ("Лимит писем: 30 в день", "Лимит писем: 50 в день"),
    ("Ana lidera Orion", "Luis lidera Orion"),
    ("El puerto es 8080 en el servidor", "El puerto es 9090 en el servidor"),
    ("Orion的负责人是李明", "Orion的负责人是王芳"),
]
НЕ_СПОРЫ = [
    ("The test server runs on port 8080", "The main server runs on port 9090"),
    ("Alice leads Orion", "Bob leads Vega"),
    ("Alice leads Orion", "Alice leads Vega"),
    ("Анна ведёт Орион", "Анна ведёт Вегу"),
    ("Alice likes tea", "Bob likes tea"),
    ("Release 0.9.4 shipped", "Release 0.9.5 shipped"),
    ("Invoice 41 was paid", "Invoice 42 was paid"),
    ("Alice leads Orion", "Bob led Orion before her, he was the lead"),
    ("Run 12 passed on port 8080", "Run 13 passed on port 9090"),
    ("Alice and Bob lead Orion", "Alice leads Orion"),
    ("The server runs on port 8080", "The server runs on port 8080"),
]


def _зап(*тексты, scope="s"):
    return [{"id": f"id{i:06d}", "scope": scope, "content": t, "created_at": f"2026-12-15T00:00:0{i}"} for i, t in enumerate(тексты)]


@pytest.mark.parametrize("пара", СПОРЫ, ids=range(len(СПОРЫ)))
def test_спор_назван(пара):
    г = vc.найти(_зап(*пара))
    assert len(г) == 1 and г[0]["detected"] == "value" and [r["content"] for r in г[0]["records"]] == list(пара)


@pytest.mark.parametrize("пара", НЕ_СПОРЫ, ids=range(len(НЕ_СПОРЫ)))
def test_не_спор_не_назван(пара):
    assert vc.найти(_зап(*пара)) == []


def test_разные_области_и_журнал_значений_не_спор():
    assert vc.найти(_зап("Port is 1 here", scope="a") + [dict(r, id="z") for r in _зап("Port is 2 here", scope="b")]) == []
    assert vc.найти(_зап(*(f"The queue limit is {n}" for n in range(1, 9)))) == []


def test_память_называет_спор_и_оставляет_обе_записи(tmp_path, monkeypatch):
    m = Memory(user_id="u", store=Store(tmp_path / "v.db"))
    try:
        for t in ("The server runs on port 8080", "The server runs on port 9090", "Alice leads Orion", "Bob leads Orion"):
            m.remember(t, origin="user", scope="p")
        г = [g for g in m.conflicts() if g.get("detected") == "value"]
        assert len(г) == 2
        assert m.store.one("SELECT COUNT(*) AS n FROM memory WHERE status = 'active'")["n"] == 4
        monkeypatch.setenv("PADAM_AUTO_CONFLICTS", "0")
        m.remember("Пустая запись для нового отпечатка", origin="user")
        assert not [g for g in m.conflicts() if g.get("detected") == "value"]
    finally:
        m.close()
