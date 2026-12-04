# -*- coding: utf-8 -*-
"""01.12.2026: граф берёт узлы по рёбрам. Раньше брались случайные N связанных записей, и при тысячах связей
в граф попадали единицы рёбер (замер на копии базы: 8 из 8 080). Тест: 150 пар связей, предел 40 узлов —
каждый узел обязан прийти со своей связью, рёбер не меньше узлов/2."""
from __future__ import annotations

from pathlib import Path

from padam.memory import Memory
from padam.store import Store


def test_graph_nodes_come_with_their_edges(tmp_path: Path):
    m = Memory(user_id="g_u", store=Store(tmp_path / "g.db"))
    try:
        for i in range(150):
            _, a = m.remember(f"Запись-причина номер {i}: сторож проверяет журнал {i}.", kind="fact", origin="user")
            _, b = m.remember(f"Запись-следствие номер {i}: журнал {i} проверен сторожем.", kind="fact", origin="user")
            m.link(a, b, relation="cause")
        g = m.graph(limit=40, mode="all")
        ids = {n["id"] for n in g["nodes"]}
        assert len(ids) == 40
        концы = {x for e in g["edges"] for x in (e["source"], e["target"])}
        assert ids <= концы, "узел без единой связи"
        assert концы <= ids, "висячее ребро"
        assert len(g["edges"]) >= 20
    finally:
        m.close()
