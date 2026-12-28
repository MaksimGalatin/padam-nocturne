# -*- coding: utf-8 -*-
"""14.12.2026: запись агента не доводит диск до нуля; владелец пишет всегда (документы владельца, Disk Space Reserve)."""
import shutil

import pytest

from padam.memory import Memory
from padam.store import Store


def test_мало_места_агент_отклонён_владелец_нет(tmp_path, monkeypatch):
    mem = Memory(user_id="disk_owner", store=Store(tmp_path / "disk.db"))
    try:
        настоящий = shutil.disk_usage
        monkeypatch.setattr(shutil, "disk_usage", lambda p: настоящий(p)._replace(free=50 * 1024 * 1024))
        with pytest.raises(PermissionError, match="PADAM_DISK_LOW"):
            mem.remember("The client call moved to Friday", origin="agent", guarded=True, agent_id="a1")
        assert mem.remember("Любимый чай — улун", origin="user")[0] != "quarantined"
        # порог можно выключить
        mem.store._место_проверено = 0.0
        monkeypatch.setenv("PADAM_MIN_FREE_DISK_MB", "0")
        assert mem.remember("The client call moved to Friday at noon", origin="agent", guarded=True, agent_id="a1")[0] == "created"
    finally:
        mem.close()


def test_места_хватает_запись_проходит(tmp_path):
    mem = Memory(user_id="disk_owner2", store=Store(tmp_path / "ok.db"))
    try:
        assert mem.store.мало_места() is None
        assert mem.remember("The invoice was sent on Monday", origin="agent", guarded=True, agent_id="a1")[0] == "created"
    finally:
        mem.close()
