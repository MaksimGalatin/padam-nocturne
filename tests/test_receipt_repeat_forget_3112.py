"""31.12.2026: повторное «забудь» даёт честную квитанцию, и проверка её принимает; подделки поля отклоняются."""
import copy

import pytest

from padam import integrity, receipt_proof as rp
from padam.memory import Memory


@pytest.fixture()
def mem(tmp_path, monkeypatch):
    monkeypatch.setenv("PADAM_DB", str(tmp_path / "m.db"))
    monkeypatch.setenv("PADAM_HOME", str(tmp_path))
    return Memory("default")


def _add(m, text):
    m.remember(text)
    return m.store.one("SELECT id FROM memory WHERE content = ?", (text,))["id"]


def test_repeat_forget_receipt_is_valid(mem):
    a = _add(mem, "The office coffee machine is on the second floor.")
    _add(mem, "The train leaves at nine.")
    assert mem.revoke(a) and rp.verify(mem._last_receipt, strict=True)["ok"]
    assert "already_erased_ids" not in mem._last_receipt["erasure_proof"]
    assert mem.revoke(a)
    r = mem._last_receipt
    assert r["erasure_proof"]["already_erased_ids"] == [a] and r["erasure_proof"]["steps"] == []
    assert rp.verify(r, strict=True)["ok"]


def test_chain_partly_erased_and_forgeries(mem):
    a, b = _add(mem, "My favourite colour is green."), _add(mem, "The spare desk lamp is in room five.")
    mem.store.atomic([("UPDATE memory SET superseded_by=? WHERE id=?", (b, a)), ("UPDATE memory SET supersedes=? WHERE id=?", (a, b))])
    assert mem.revoke(a, cascade=False) and mem.revoke(b)
    r = mem._last_receipt
    assert rp.verify(r, strict=True)["ok"]
    key, _ = integrity.owner_key(mem.store)

    def forged(change):
        q = copy.deepcopy(r)
        change(q)
        s = rp.sign(q, key)
        q.update(s["signed"])
        q["signature"] = s["signature"]
        return rp.verify(q)["ok"]

    assert forged(lambda q: None)
    assert not forged(lambda q: q["erasure_proof"].update(already_erased_ids=[]))
    assert not forged(lambda q: q["erasure_proof"].update(already_erased_ids=list(q["wiped_ids"])))
    assert not forged(lambda q: q["erasure_proof"].update(already_erased_ids=["other"]))
    assert not forged(lambda q: q["erasure_proof"].update(already_erased_ids="x"))
    assert not forged(lambda q: q.update(wiped_ids=[*q["wiped_ids"], "extra"], wiped_count=q["wiped_count"] + 1))
