# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""11.12.2026: окно согласия в приложении (WebView2) не открывало галочки — событие scroll от колеса доходило не
всегда, и человек не мог войти в Студию. Конец текста засчитывается по положению: кнопка «Пролистать до конца»,
колесо/клавиши/касание с проверкой в следующем кадре и запасная проверка раз в 500 мс, пока окно открыто."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
S = (ROOT / "padam" / "studio.py").read_text(encoding="utf-8")


def test_to_end_button_in_markup_and_four_languages():
    assert 'id="consent-to-end-btn" type="button" data-i18n="consent_to_end_btn"' in S
    assert S.count('"consent_to_end_btn":') == 4


def test_end_counted_by_position_not_only_scroll_event():
    for t in ("'wheel'", "'keyup'", "'pointerup'", "'touchend'"):
        assert t in S
    assert "_consentCheckScroll({ type: 'position' })" in S
    assert "_consentCheckScroll({ type: 'button' })" in S
    assert "_consentCheckScroll({ type: 'poll' })" in S


def test_poll_only_while_window_open_and_not_yet_read():
    i = S.index("_consentCheckScroll({ type: 'poll' })")
    кусок = S[i - 200:i]
    assert "!m.hidden" in кусок and "!_consent.scrolledToEnd" in кусок


def test_still_requires_reaching_the_end():
    # Смысл согласия не ослаблен: галочки открывает только достигнутый конец текста.
    assert "if (drawn && !_consent.noText && ((ev && atEnd) || fitsWhole)) _consent.scrolledToEnd = true;" in S
    assert "$(id).disabled = !_consent.scrolledToEnd;" in S


def test_hints_mention_button_in_four_languages():
    assert "кнопкой «Пролистать до конца»" in S
    assert "«Scroll to the end» button" in S
    assert "«Desplazar hasta el final»" in S
    assert "「滚动到末尾」" in S
