# -*- coding: utf-8 -*-
"""09.12.2026, обход всех кнопок Студии: «⚡ Создать кошелёк ($0)» при запертых паролем ключах записей.

Было: адрес сохранялся основным кошельком, а шифрование секрета падало — секрет терялся навсегда, и деньги на
этот адрес было бы не достать; сервер отвечал 500. Стало: ключи проверяются до любой записи (в базе ничего не
появляется), а сбой после записи помечает адрес непригодным и возвращает прежний основной кошелёк.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from padam import family_admin, keyvault
from padam.memory import Memory
from padam.store import Store


def _основные(mem):
    return [w for w in family_admin.list_wallets(mem) if w["network"] == "USDT_TRC20" and w["is_primary"]]


def test_запертые_ключи_ничего_не_записывают(tmp_path: Path):
    mem = Memory(user_id="w_safe_1", store=Store(tmp_path / "w.db"))
    try:
        первый = family_admin.generate_offline_wallet(mem, network="USDT_TRC20", label="Первый", is_primary=True,
                                                      bind_to_exchanges=False)
        keyvault.enable(mem, "пароль-проверки-0912")
        keyvault.lock(mem)
        было = len(family_admin.list_wallets(mem))
        with pytest.raises(keyvault.Locked):
            family_admin.generate_offline_wallet(mem, network="USDT_TRC20", label="Второй", is_primary=True,
                                                 bind_to_exchanges=False)
        assert len(family_admin.list_wallets(mem)) == было          # новый адрес не появился
        осн = _основные(mem)
        assert [w["id"] for w in осн] == [первый["wallet_id"]]       # основной — прежний
    finally:
        mem.close()


def test_сбой_после_записи_помечает_адрес_и_возвращает_основной(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    mem = Memory(user_id="w_safe_2", store=Store(tmp_path / "w.db"))
    try:
        первый = family_admin.generate_offline_wallet(mem, network="USDT_TRC20", label="Первый", is_primary=True,
                                                      bind_to_exchanges=False)

        def _сбой(*a, **kw):
            raise RuntimeError("шифрование секрета не удалось")

        monkeypatch.setattr(family_admin, "_wrap_wallet_secret", _сбой)
        with pytest.raises(RuntimeError):
            family_admin.generate_offline_wallet(mem, network="USDT_TRC20", label="Второй", is_primary=True,
                                                 bind_to_exchanges=False)
        кошельки = family_admin.list_wallets(mem)
        сломанный = [w for w in кошельки if w["label"] == "Второй"]
        assert len(сломанный) == 1
        assert сломанный[0]["status"] == "failed_secret" and not сломанный[0]["is_primary"]
        assert [w["id"] for w in _основные(mem)] == [первый["wallet_id"]]
    finally:
        mem.close()
