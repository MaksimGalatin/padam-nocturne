"""31.12.2026: повреждённое состояние казны не перезаписывается пустым; один платёж не начисляется дважды."""
import json

import pytest

from padam import token_autonomy as ta
from padam.memory import Memory


@pytest.fixture()
def mem(tmp_path, monkeypatch):
    monkeypatch.setenv("PADAM_DB", str(tmp_path / "m.db"))
    monkeypatch.setenv("PADAM_HOME", str(tmp_path))
    return Memory("default")


def _row(m):
    return m.store.one("SELECT state_json, seq FROM ark_phoenix_mitosis_state", ())


def test_damaged_state_is_not_overwritten(mem):
    ta.allocate_earning_to_sister_reserve(mem, sister_id="vega", amount_usd=500, tx_ref="t1")
    doc = json.loads(_row(mem)["state_json"])
    doc["envelope_hmac_sha256"] = "0" * 64
    mem.store.conn.execute("UPDATE ark_phoenix_mitosis_state SET state_json = ?", (json.dumps(doc),))
    mem.store.conn.commit()
    before = _row(mem)["state_json"]
    with pytest.raises(PermissionError):
        ta.allocate_earning_to_sister_reserve(mem, sister_id="mira", amount_usd=1, tx_ref="t2")
    assert _row(mem)["state_json"] == before


def test_same_payment_is_credited_once(mem):
    ta.allocate_earning_to_sister_reserve(mem, sister_id="vega", amount_usd=5, tx_ref="t1")
    with pytest.raises(ValueError):
        ta.allocate_earning_to_sister_reserve(mem, sister_id="vega", amount_usd=5, tx_ref="t1")
    assert ta.allocate_earning_to_sister_reserve(mem, sister_id="vega", amount_usd=5, tx_ref="t2")["new_balance_usd"] == 10
