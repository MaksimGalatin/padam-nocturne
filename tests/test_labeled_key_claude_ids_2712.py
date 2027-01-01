"""Служебные номера Claude рядом со словом «ключ» — не секрет; настоящие ключи рядом с ними по-прежнему скрыты."""
import random
import string

import pytest

from padam.safety import redact

_R = random.Random(2712)


def _an(n):
    return "".join(_R.choice(string.ascii_letters + string.digits) for _ in range(n))


@pytest.mark.parametrize("prefix", ["session", "toolu", "msg", "req"])
@pytest.mark.parametrize("phrase", ["Ключ к разговору лежит в {}, открой его.", "The key session is {}"])
def test_public_id_stays_visible(prefix, phrase):
    for _ in range(50):
        text = phrase.format(f"{prefix}_01{_an(22)}")
        assert redact(text) == (text, {})


@pytest.mark.parametrize("value", [
    lambda: "session_" + _an(40),                 # длинный токен с той же приставкой
    lambda: "session_01" + _an(23),               # на знак длиннее точного формата
    lambda: "session_02" + _an(22),
    lambda: _an(32),
])
def test_real_secret_stays_masked(value):
    for _ in range(50):
        v = value()
        assert v not in redact(f"my secret key is {v}")[0]


def test_secret_next_to_public_id_is_masked():
    for _ in range(50):
        ident, v = f"session_01{_an(22)}", _an(32)
        out = redact(f"{ident}: the API key is {v}")[0]
        assert ident in out and v not in out
