# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Сторож секретов молчит на заготовках и столбцах да/нет, а настоящий ключ в том же месте закрывает (01.01.2027)."""
import pytest

from padam import safety

_КЛЮЧ = "q7Rt9vXz" + "2LmN8pKd4WsY"      # выдуманный, собран из частей, чтобы не мешать сканерам репозитория
_ИМЯ = "API_" + "TOKEN"

ТИХО = [
    _ИМЯ + "=${PADAM_API_TOKEN:?Set a strong >=16 char PADAM_API_TOKEN}",
    _ИМЯ + "=${API_TOKEN}",
    "DB_" + "PASSWORD=${DB_PASSWORD:-}",
    "[" + ", ".join(["true", "false", "false"] * 5) + "]",
    " ".join(["True", "False"] * 8),
]
ЗАКРЫТЬ = [
    _ИМЯ + "=${API_TOKEN:-" + _КЛЮЧ + "}",
    _ИМЯ + "=" + _КЛЮЧ,
    "abandon " * 11 + "about",
    "true winner thank year wave sausage worth useful legal winner thank yellow",
]


@pytest.mark.parametrize("текст", ТИХО)
def test_placeholder_is_not_a_secret(текст):
    assert safety.redact(текст) == (текст, {})


@pytest.mark.parametrize("текст", ЗАКРЫТЬ)
def test_real_value_is_still_masked(текст):
    закрыто, счёт = safety.redact(текст)
    assert счёт and _КЛЮЧ not in закрыто
