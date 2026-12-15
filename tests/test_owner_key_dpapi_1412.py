"""Ключ владельца, запечатанный Windows DPAPI (14.12.2026, «Evil Maid / холодный диск»)."""
import sys

import pytest

from padam import integrity
from padam.store import Store


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI есть только в Windows")
def test_owner_key_sealed_with_dpapi(tmp_path, monkeypatch):
    st = Store(tmp_path / "m.db")
    monkeypatch.delenv("PADAM_OWNER_KEY_SEAL", raising=False)
    plain, created = integrity.owner_key(st)
    assert created and integrity.key_path(st).read_text().strip() == plain.hex()
    monkeypatch.setenv("PADAM_OWNER_KEY_SEAL", "dpapi")
    again, created2 = integrity.owner_key(st)                   # открытый ключ запечатывается на месте
    text = integrity.key_path(st).read_text().strip()
    assert again == plain and not created2 and text.startswith("dpapi:") and plain.hex() not in text
    monkeypatch.delenv("PADAM_OWNER_KEY_SEAL")
    assert integrity.owner_key(st)[0] == plain                  # запечатанный читается и без переменной
    st.close()


def test_without_seal_the_key_stays_hex(tmp_path, monkeypatch):
    monkeypatch.delenv("PADAM_OWNER_KEY_SEAL", raising=False)
    st = Store(tmp_path / "n.db")
    k, _ = integrity.owner_key(st)
    assert integrity.key_path(st).read_text().strip() == k.hex()
    st.close()
