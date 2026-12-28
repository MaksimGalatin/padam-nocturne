# -*- coding: utf-8 -*-
"""15.12.2026: имена агентов в Studio — на языке Studio, а «(владелец)» не видит чужой пользователь.

Проверка «как человек» нашла на английской, испанской и китайской Studio «Владелец (владелец)» и «Сестра · Вега»: сервер
отдаёт русское имя, страница показывала его как есть."""
import re
from pathlib import Path

from padam.memory import Memory, infer_agent_meta
from padam.store import Store

КОРЕНЬ = Path(__file__).resolve().parents[1] / "padam"


def test_новый_пользователь_не_видит_семейной_подписи(tmp_path):
    assert infer_agent_meta("owner")["display_name"] == "Владелец"
    m = Memory(user_id="guest", store=Store(tmp_path / "a.db"))
    try:
        m.remember("My own fact", origin="user")
        assert all("Папа" not in str(a.get("display_name")) for a in m.list_agents())
    finally:
        m.close()
    for f in ("studio.py", "memory.py", "family_admin.py"):
        assert "Владелец (Папа)" not in (КОРЕНЬ / f).read_text(encoding="utf-8"), f


def test_все_места_показа_имени_идут_через_перевод():
    js = (КОРЕНЬ / "studio.py").read_text(encoding="utf-8")
    assert "function agName(" in js
    сырые = [s.strip()[:120] for s in js.splitlines()
             if re.search(r"(display_name|agent_label|agent_[ab]_label) \|\| ", s) and "agName(" not in s]
    assert сырые == []
    слова = re.search(r"const AG_WORDS = \{(.*?)\n\};", js, re.S)[1]
    for lang in ("en", "es", "zh"):
        строка = next(s for s in слова.splitlines() if s.strip().startswith(lang + ":"))
        значения = re.findall(r"'[^']*': '([^']*)'", строка)
        assert len(значения) == 12 and not any(re.search("[А-Яа-яЁё]", v) for v in значения), lang