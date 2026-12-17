# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""16.12.2026: полночь по Гринвичу не меняет порядок в поиске и не прячет срок, который истекает сегодня.

Найдено прогоном на GitHub, который сам попал на полночь: запись, сделанная за секунду до неё, теряла надбавку «сегодня»,
а записи секундой позже её получали и обгоняли верный ответ."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from padam import config, memory as memory_module, morning_pulse
from padam.memory import Memory
from padam.store import Store


@pytest.fixture
def mem(tmp_path):
    m = Memory(user_id="u", store=Store(tmp_path / "n.db"))
    yield m
    m.close()


def test_two_records_around_midnight_keep_their_order(mem, monkeypatch):
    now = datetime(2026, 12, 17, 0, 0, 5, tzinfo=timezone.utc)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now if tz else now.replace(tzinfo=None)

    _, a = mem.remember("The harbour lamp is green and the harbour gate is open.", kind="fact", importance=0.6, origin="user")
    _, b = mem.remember("The harbour lamp is checked by the night crew of the port.", kind="fact", importance=0.6, origin="user")
    monkeypatch.setattr(memory_module, "datetime", Clock)

    def scores(first, second):
        for rid, t in ((a, first), (b, second)):
            mem.store.execute("UPDATE memory SET last_confirmed_at = ? WHERE id = ?", (t.isoformat(), rid))
        return {r.id: r.score for r in mem.recall("harbour lamp gate", limit=5)}

    before, after = now - timedelta(seconds=10), now - timedelta(seconds=1)      # 23:59:55 и 00:00:04
    same_side, across = scores(after, after), scores(before, after)
    assert across[a] == pytest.approx(same_side[a], rel=1e-3)
    assert across[b] == pytest.approx(same_side[b], rel=1e-3)


def test_freshness_fades_without_a_step():
    f = memory_module._надбавка_за_свежесть
    assert f(0) == f(12) == pytest.approx(config.SESSION_BOOST_TODAY)
    assert f(36) == f(1000) == 1.0
    assert f(-5) == pytest.approx(config.SESSION_BOOST_TODAY)               # часы другого устройства спешат
    values = [f(h / 10) for h in range(0, 400)]
    assert all(x >= y for x, y in zip(values, values[1:]))
    assert max(x - y for x, y in zip(values, values[1:])) < 0.001


def test_deadline_of_today_is_shown_by_the_local_calendar(mem, monkeypatch):
    class Evening(datetime):
        """19:30 в Гуаякиле: по Гринвичу уже следующий день."""
        @classmethod
        def now(cls, tz=None):
            t = datetime(2026, 12, 16, 19, 30, tzinfo=timezone(timedelta(hours=-5)))
            return t.astimezone(tz) if tz else _Local(t)

    class _Local:
        def __init__(self, t):
            self.t = t

        def astimezone(self):
            return self.t

    mem.remember("Send the signed contract to the port office by 2026-12-16.", kind="fact", importance=0.8, origin="user")
    monkeypatch.setattr(morning_pulse, "datetime", Evening)
    pulse = morning_pulse.build_morning_pulse(mem)
    assert any(d["date"] == "2026-12-16" and d["days_left"] == 0 for d in pulse["deadlines"]), pulse["deadlines"]
