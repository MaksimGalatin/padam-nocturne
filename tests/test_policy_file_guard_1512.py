# -*- coding: utf-8 -*-
"""15.12.2026: файл платёжной политики — не ссылка и не доступен на запись чужим (код был, теста не было)."""
import json
import os
from pathlib import Path

import pytest

from padam import payment_gate as pg


def _файл(tmp_path):
    p = tmp_path / "payment_policy.json"
    p.write_text(json.dumps({"allowed_destinations": [], "per_tx_cap": 5}), encoding="utf-8")
    return p


def _код(p):
    with pytest.raises(pg.GateError) as e:
        pg.Policy.load(p)
    return e.value.code


def test_обычный_файл_читается_а_ссылка_отвергается(tmp_path, monkeypatch):
    monkeypatch.delenv("PADAM_POLICY_KEY", raising=False)
    monkeypatch.setenv("PADAM_PAYMENT_ALLOW_UNSIGNED", "1")      # 16.12.2026 (PG-3): неподписанная — только явно
    if os.name == "nt":  # на Windows неподписанная политика не принимается никогда; здесь проверяется разбор файла
        monkeypatch.setattr(pg, "_unsigned_policy_allowed", lambda: True)
    p = _файл(tmp_path)
    assert pg.Policy.load(p).per_tx_cap == 5
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == p)     # на Windows ссылку создаёт только администратор
    assert _код(p) == "policy_symlink"


@pytest.mark.skipif(os.name == "nt", reason="права POSIX")
def test_настоящая_ссылка_и_запись_для_всех(tmp_path, monkeypatch):
    monkeypatch.delenv("PADAM_POLICY_KEY", raising=False)
    monkeypatch.setenv("PADAM_PAYMENT_ALLOW_UNSIGNED", "1")      # 16.12.2026 (PG-3): неподписанная — только явно
    if os.name == "nt":  # на Windows неподписанная политика не принимается никогда; здесь проверяется разбор файла
        monkeypatch.setattr(pg, "_unsigned_policy_allowed", lambda: True)
    p = _файл(tmp_path)
    p.chmod(0o600)
    ссылка = tmp_path / "link.json"
    ссылка.symlink_to(p)
    assert _код(ссылка) == "policy_symlink"
    p.chmod(0o666)
    assert _код(p) == "policy_writable"
