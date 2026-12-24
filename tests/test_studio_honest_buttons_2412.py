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


@pytest.mark.parametrize("fake", ["Studio commitment", "Studio verified lesson", "Studio shared task", "Studio conflict case", "Position A'",
                                  "Owner evidence", "Owner resolution", "branch fact", "Kin ping", "client@example.com'", "CODE-REF'",
                                  "Completed via Studio", "Complex cross-AI architecture", "Client brief: audit", "budget_usdt || 10"])
def test_an_empty_field_never_becomes_a_ready_phrase(fake):
    assert fake not in SRC


def test_every_button_that_writes_asks_for_the_text():
    ready = re.findall(r"\$\('([\w-]+)'\)\.value \|\| ''\)\.trim\(\) \|\| '([^']+)'", SRC)
    # Имена и пути по умолчанию допустимы, фразы — нет.
    assert not [x for x in ready if " " in x[1]], ready
    assert "action: 'autopilot_dispatch', platform_id: pid, title, brief" in SRC, "отклик без настоящего заказа не уходит"


def test_offer_to_a_client_names_no_risks_without_a_check():
    from padam import security_sales
    empty = security_sales.build_b2b_security_proposal(None, client_name="Acme")["proposal_markdown"]
    assert "ROI" not in empty and "$12,000" not in empty and ("неизвестно" in empty or "unknown" in empty)
    checked = security_sales.build_b2b_security_proposal(None, client_name="Acme", findings_count=3)["proposal_markdown"]
    assert "**3**" in checked and ("а не замер" in checked or "not a measurement" in checked)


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


def test_people_see_words_not_field_names():
    keys = set()
    for call in re.finditer(r"_kv\([^;]*?\{(.*?)\n?\s*\}\s*(, k => [^)]*)?\);", SRC, re.S):
        if not call.group(2):
            keys |= set(re.findall(r"(?:^|[{,\n])\s*(\w+): ", call.group(1)))
    assert len(keys) > 60, "the tables must be found"
    for lang in studio.STRINGS:
        words = studio.STRINGS[lang]
        assert not [k for k in keys if not words.get("kv_" + k)], lang
        assert not [k for k in ("evaluated", "in_progress", "paid", "rejected_security") if not words.get("ost_" + k)], lang
    assert "'score=" not in SRC and "' · fee='" not in SRC
