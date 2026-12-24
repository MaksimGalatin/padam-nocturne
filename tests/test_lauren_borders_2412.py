"""Гипотезы Lauren от 22.12.2026: граница полей в подписи владельца и самоподтверждение агента."""
import itertools

import pytest

from padam import config, integrity as I, mcp_server
from padam.memory import Memory
from padam.store import Store

КЛЮЧ, S = b"k" * 32, "\x1f"
ИМЕНА = ["id", "kind", "content", "scope", "user_id", "created_at", "status"]
ПОЛЯ = ["id1", "preference", "text", "global", "user", "2026-01-01", "active"]


def подпись(p):
    return I.sign(КЛЮЧ, *p[:3], scope=p[3], user_id=p[4], created_at=p[5], status=p[6])


def верна(sig, p, **к):
    return I.valid(КЛЮЧ, dict(zip(ИМЕНА, p), owner_sig=sig), **({"require_context": True} | к))


@pytest.mark.parametrize("i,назад", list(itertools.product(range(6), (False, True))))
def test_border_shift_breaks_signature(i, назад):
    a, b = list(ПОЛЯ), list(ПОЛЯ)
    a[i], a[i + 1] = f"X{S}Y", "Z"
    b[i], b[i + 1] = "X", f"Y{S}Z"
    если_подписано, подменено = (b, a) if назад else (a, b)
    sig = подпись(если_подписано)
    assert sig.startswith("v3:") and верна(sig, если_подписано) and not верна(sig, подменено)


def test_old_signature_with_separator_inside_is_refused():
    p = list(ПОЛЯ); p[3] = f"a{S}b"
    старая = "v2:{}:{}".format(I._core_hmac(КЛЮЧ, *p[:3]), I._full_hmac(КЛЮЧ, *p))
    assert not верна(старая, p)
    assert not верна(I._core_hmac(КЛЮЧ, *p[:3]), p)


def test_ordinary_records_keep_the_v2_signature():
    sig = подпись(ПОЛЯ)
    assert sig.startswith("v2:") and верна(sig, ПОЛЯ)
    for i in range(7):
        p = list(ПОЛЯ); p[i] += "x"
        assert not верна(sig, p), ИМЕНА[i]


@pytest.mark.parametrize("sig", ["", "v3:", "v3:a", "v3:a:b", "v3:a:b:c", "v2:a", "мусор"])
def test_broken_signature_is_refused_without_crash(sig):
    assert not верна(sig, ПОЛЯ)
    assert not верна(sig, ПОЛЯ, require_context=False)


@pytest.fixture
def mem(tmp_path, monkeypatch):
    monkeypatch.setenv("PADAM_HOME", str(tmp_path))
    m = Memory(store=Store(tmp_path / "m.db"))
    yield m
    m.store.close()


def дов(m, i):
    return round(m.store.one("SELECT confidence FROM memory WHERE id = ?", (i,))["confidence"], 4)


def test_signed_record_with_separator_in_scope_stays_trusted(mem):
    _, i = mem.remember("I prefer short answers.", kind="preference", scope=f"a{S}b", origin="user")
    mem.trust_protected()
    assert i not in [r["id"] for r in mem.unsigned_protected()]
    mem.store.execute("UPDATE memory SET scope = 'a' WHERE id = ?", (i,))
    assert i in [r["id"] for r in mem.unsigned_protected()]


@pytest.mark.parametrize("origin", ["agent", "external"])
def test_agent_cannot_confirm_its_way_to_full_confidence(mem, origin):
    _, i = mem.remember("The spare projector is in room nine.", kind="fact", origin=origin)
    for _ in range(12):
        assert mem.confirm(i, by_agent=True)
    assert дов(mem, i) == config.AGENT_CONFIRM_CAP
    for _ in range(3):
        mem.confirm(i)                                       # владелец поднимает до конца
    assert дов(mem, i) == 1.0
    mem.confirm(i, by_agent=True)
    assert дов(mem, i) == 1.0                                # подтверждение агента ничего не отнимает


def test_owner_record_still_reaches_full_confidence_over_mcp(mem):
    _, i = mem.remember("Мастерская открыта по средам.", kind="fact", origin="user")
    mem.refute(i, drop=0.1)
    for _ in range(3):
        mem.confirm(i, by_agent=True)
    assert дов(mem, i) == 1.0


def test_mcp_server_marks_the_confirmation_as_agents():
    import inspect
    assert "by_agent=True" in inspect.getsource(mcp_server)
