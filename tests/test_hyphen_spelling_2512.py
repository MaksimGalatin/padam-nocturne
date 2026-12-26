"""«wifi» и «Wi-Fi» — одно слово: в поиске и в каталоге сущностей (25.12.2026)."""
import pytest

from padam import retrieval as R
from padam.memory import Memory
from padam.store import Store


def _m(*texts):
    m = Memory("owner", store=Store(":memory:"))
    for x in texts:
        m.remember(x, kind="fact")
    return m


@pytest.mark.parametrize("вопрос, запись", [
    ("wifi", "Пароль от Wi-Fi лежит у соседа"),
    ("Wi-Fi", "Пароль от wifi лежит у соседа"),
    ("пароль wifi", "Код от Wi\u2011Fi записан на двери"),
    ("email", "Рабочий e-mail сменили в марте"),
    ("e-mail", "Рабочий email сменили в марте"),
    ("вайфай", "Вай-фай на даче слабый"),
    ("онлайн", "Он-лайн касса сломалась"),
])
def test_both_spellings_find_the_record(вопрос, запись):
    m = _m("Купить хлеб и молоко", "Созвон с Анной в среду", запись, "Собака гуляет утром", "Поезд уходит в семь")
    assert R.rank_lexical(m.store, "owner", "global", вопрос, 5)[0] == m.store.one(
        "SELECT id FROM memory WHERE content = ?", (запись,))["id"]
    assert R.query_term_coverage(вопрос.split()[-1], запись) == (1.0, 1.0)


def test_digits_and_plain_words_are_untouched():
    assert R.join_hyphens("10-2 и GPT-4, 2026-12-25") == "10-2 и GPT-4, 2026-12-25"
    assert R.query_match("договор аренды", "Договор аренды квартиры") == (1.0, 1.0, 1.0)
    assert not any("in to" in x for x in R._other_spellings("log into"))


def test_catalog_shows_one_entity():
    m = _m("Сегодня Wi-Fi снова упал", "Дома WiFi быстрый", "Кафе с Wi-Fi закрыто")
    for q in ("wifi", "Wi-Fi", "WIFI"):
        e = m.entities_catalog(query=q)["entities"]
        assert len(e) == 1 and e[0]["count"] == 3, (q, e)
    assert m.entities_catalog(key="wi-fi")["entities"][0]["records_total"] == 3
