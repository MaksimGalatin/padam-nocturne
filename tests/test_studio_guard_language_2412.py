# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Блок Guard говорит на языке окна, а не на языке системы, и ни один раздел не шире экрана (найдено 24.12.2026)."""
from __future__ import annotations

import re
import threading

import pytest

from padam import guard_runtime
from padam.api import make_studio_server
from padam.memory import Memory
from padam.store import Store

LANGS = ("ru", "en", "es", "zh")


@pytest.fixture
def studio(tmp_path):
    pw = pytest.importorskip("playwright.sync_api")
    mem = Memory(user_id="guard-lang", store=Store(str(tmp_path / "g.db")))
    guard_runtime.run_test(mem, where="test")
    srv, url = make_studio_server(mem, port=0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        with pw.sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1280, "height": 900})
            page.goto(url, wait_until="networkidle")
            yield page
            browser.close()
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)
        mem.close()


def test_guard_box_speaks_the_language_of_the_window(studio) -> None:
    seen = {}
    for lang in LANGS:
        studio.click(f"#lang-{lang}")
        studio.evaluate("switchTab('settings')")
        studio.wait_for_function("l => document.documentElement.lang === l && document.querySelectorAll('#guard-checks li').length === 8", arg=lang)
        studio.evaluate("loadGuard()")
        studio.wait_for_timeout(600)
        seen[lang] = studio.inner_text("#guard-box")
    assert len(set(seen.values())) == 4
    for lang in ("en", "es", "zh"):
        assert not re.findall("[А-Яа-яЁё]{3,}", seen[lang]), seen[lang]
    assert "un correo normal pasa" in seen["es"] and "普通邮件可以发送" in seen["zh"]
    assert "обычное письмо проходит" in seen["ru"] and "an ordinary letter passes" in seen["en"]
    # Состояние платежей тоже по коду: в пустой базе политики нет.
    assert "no hay política del propietario" in seen["es"] and "没有所有者策略" in seen["zh"]


def test_no_section_is_wider_than_the_window(studio) -> None:
    tabs = studio.evaluate("[...new Set([...document.querySelectorAll('[data-tab]')].map(e => e.dataset.tab))]")
    assert len(tabs) >= 20
    wide = {}
    for tab in tabs:
        studio.evaluate("t => switchTab(t)", tab)
        studio.wait_for_timeout(500)
        extra = studio.evaluate("document.documentElement.scrollWidth - innerWidth")
        if extra > 1:
            wide[tab] = extra
    assert not wide
