# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""Переключатель автопилота в Studio показывает выбранную площадку и не врёт во время сохранения."""
from __future__ import annotations

import threading

import pytest

from padam import platform_wizard
from padam.memory import Memory
from padam.store import Store
from padam.api import make_studio_server

CHK = "#earn-wiz-autopilot-chk"
ACTION = "**/api/v2/ark/wizard/action"


@pytest.fixture
def studio(tmp_path):
    pw = pytest.importorskip("playwright.sync_api")
    mem = Memory(user_id="ap-switch", store=Store(str(tmp_path / "ap.db")))
    srv, url = make_studio_server(mem, port=0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        with pw.sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page()
            page.goto(url, wait_until="networkidle")
            page.click("#tab-earning")
            page.wait_for_function("() => document.querySelectorAll('#earn-wiz-platform option').length === 34")
            yield page, mem
            browser.close()
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)
        mem.close()


def _two_platforms(page) -> tuple[str, str]:
    ids = page.evaluate(
        "() => window._lastEarnSnap.platform_wizard.platforms.filter(p => !p.forbids_bots).map(p => p.platform_id)"
    )
    return ids[0], ids[1]


def test_switch_and_save_limits_follow_the_selected_platform(studio) -> None:
    page, mem = studio
    first, second = _two_platforms(page)
    page.select_option("#earn-wiz-platform", first)
    with page.expect_response(ACTION):
        page.check(CHK)
    page.wait_for_function(
        "id => window._lastEarnSnap.platform_wizard.autopilot_configs[id]?.autopilot_enabled", arg=first
    )
    page.select_option("#earn-wiz-platform", second)
    assert page.is_checked(CHK) is False
    with page.expect_response(ACTION):
        page.click("#earn-wiz-save-limits-btn")
    assert platform_wizard.get_platform_autopilot_config(mem, second)["autopilot_enabled"] is False
    page.select_option("#earn-wiz-platform", first)
    assert page.is_checked(CHK) is True


def test_refresh_during_saving_and_failed_switch_off(studio) -> None:
    page, _mem = studio
    first, _second = _two_platforms(page)
    page.select_option("#earn-wiz-platform", first)
    held = []
    page.route(ACTION, lambda route: held.append(route))
    page.check(CHK)
    page.evaluate("() => loadEarning()")
    assert page.is_checked(CHK) is True
    with page.expect_response(ACTION):
        held.pop().continue_()
    page.wait_for_function(
        "id => window._lastEarnSnap.platform_wizard.autopilot_configs[id]?.autopilot_enabled", arg=first
    )
    page.unroute(ACTION)
    page.route(ACTION, lambda route: route.abort())
    page.click(CHK)
    page.wait_for_function("() => window._earnApPending === false")
    assert page.is_checked(CHK) is True
