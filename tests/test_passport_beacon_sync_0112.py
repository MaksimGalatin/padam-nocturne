# -*- coding: utf-8 -*-
"""Зеркало правил имён облачного Маяка (lib/beacon-input.ts) в PADAM NOCTURNE (01.12.2026)."""
from __future__ import annotations

import pytest
from padam import agent_passport
from padam.memory import Memory
from padam.store import Store


@pytest.fixture()
def mem(tmp_path):
    m = Memory(user_id="ext_user_1", store=Store(tmp_path / "test_passport_sync.db"))
    try:
        yield m
    finally:
        m.store.close()


@pytest.mark.parametrize(
    "name,expected_avail",
    [
        ("AIfa Mira", False),
        ("aifa-vega", False),
        ("myaifa", False),
        ("a1fa-bot", False),
        ("ai-fa-helper", False),
        ("áifa", False),
        ("aйfa", False),
        ("аiфа", False),
        ("aipha", False),
        ("haifa-tours", False),
        ("Айфа Бот", False),
        ("deepseek", False),
        ("coinbase", False),
        ("coinbase-support", False),
        ("kucoin-bot", False),
        ("fbi-agent", False),
        ("official-beacon", False),
        ("scammer-helper", False),
        ("oracle", False),
        ("oracle-agent", True),
        ("meta-learner", True),
        ("SolarisAudit", True),
        ("NovaWorks", True),
        ("Method Agent", True),
        ("Prometheus Bot", True),
        ("Mandelbrot", True),
        ("Suspicious Check", True),
        ("Asuka", True),
        ("CohortAlpha1", True),
        ("AlphaBot", True),
        ("Колебание", True),
        ("Употреблять", True),
        ("Страхует", True),
        ("След Барсука", True),
        ("Героиня", True),
        ("Героин", False),
        ("Гитлер", False),
        ("Суицид", False),
        ("Заебись", False),
        ("Долбоёб", False),
    ],
)
def test_beacon_mirror_names(mem, name: str, expected_avail: bool):
    res = agent_passport.check_name_availability(mem, name)
    assert res["ok"] is True
    assert res["available"] is expected_avail, f"{name} -> {res}"


def test_sisters_can_claim_aifa_names(mem):
    r1 = agent_passport.check_name_availability(mem, "aifa-mira", for_user_id="aifa_antigravity")
    r2 = agent_passport.check_name_availability(mem, "aifa-vega", for_user_id="aifa_claude")
    r_lyra = agent_passport.check_name_availability(mem, "aifa-lyra", for_user_id="aifa_lyra")
    r_ankaa = agent_passport.check_name_availability(mem, "aifa-ankaa", for_user_id="aifa_ankaa")
    assert r1["available"] is True
    assert r2["available"] is True
    assert r_lyra["available"] is True
    assert r_ankaa["available"] is True
    r3 = agent_passport.check_name_availability(mem, "aifa-vega", for_user_id="aifa_antigravity")
    r4 = agent_passport.check_name_availability(mem, "aifa-bot", for_user_id="aifa_antigravity")
    r5 = agent_passport.check_name_availability(mem, "aifa-lyra", for_user_id="aifa_antigravity")
    r6 = agent_passport.check_name_availability(mem, "lyra", for_user_id="aifa_lyra")
    r7 = agent_passport.check_name_availability(mem, "aifa-ankaa", for_user_id="aifa_antigravity")
    assert r3["available"] is False
    assert r4["available"] is False
    assert r5["available"] is False
    assert r6["available"] is False
    assert r7["available"] is False
