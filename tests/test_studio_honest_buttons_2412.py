# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""24.12.2026, обход всех кнопок: отказ не выглядит успехом, кнопка не пишет за человека того, чего не было."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from padam import i18n, studio

SRC = (Path(studio.__file__)).read_text(encoding="utf-8")
NODE = shutil.which("node")


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_refusal_is_shown_as_text_and_never_as_a_tick():
    start = SRC.index("function _plainTo(el, obj) {")
    body = SRC[start:SRC.index("\n}\n", start) + 3]
    js = ("const currentLang='en';const _famKey=k=>k,_famVal=v=>String(v);" + body +
          "const e={style:{}};_plainTo(e,{error:'refused'});const a=e.textContent;_plainTo(e,{ok:true});"
          "process.stdout.write(a+'|'+e.textContent)")
    out = subprocess.run([NODE, "-e", js], capture_output=True, text=True, encoding="utf-8", timeout=60).stdout
    assert "refused" in out.split("|")[0] and "✓" not in out.split("|")[0]
    assert out.split("|")[1] == "✓"


@pytest.mark.parametrize("fake", ["Проверены 12 коммерческих сайтов", "Выполнено по ТЗ заказа", "clinic-demo.example.com'"])
def test_buttons_do_not_send_invented_statements(fake):
    assert fake not in SRC


def test_window_code_has_no_untranslated_russian_phrases():
    allowed = re.compile(r"currentLang === 'ru'|\{ru: '|AG_WORDS|^  (en|es|zh): \{|детектор|усмотрение|деловой, конкретный|"
                         r"Вручную: |квит|_позже")
    js = SRC[SRC.index("async function _apiFetch"):SRC.index("if ($('earn-wiz-off-btn'))")]
    bad = []
    for line in js.split("\n"):
        code = re.sub(r"(?<![:'\"])//.*$", "", line)
        if re.search(r"""['"`][^'"`]*[А-Яа-яЁё]{3,}""", code) and not allowed.search(code):
            bad.append(code.strip()[:120])
    assert not bad, bad


def test_every_window_refusal_has_four_languages():
    for start, words in i18n._ERRORS.items():
        assert len(words) == 4 and all(w.strip() for w in words), start
        for code, want in zip(("ru", "en", "es", "zh"), words):
            with i18n.using_lang(code):
                assert i18n.human_error(start + " tail") == want
    assert i18n.human_error("something else") == "something else"
