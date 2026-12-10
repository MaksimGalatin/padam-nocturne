# -*- coding: utf-8 -*-
"""09.12.2026: починки, найденные обходом всех 723 кнопок Студии в песочнице (поручение Папы «проверь каждую
кнопку, особенно Заработок»). Тест держит каждую, чтобы она не вернулась."""
from __future__ import annotations

import pytest

from padam import platform_wizard, studio


@pytest.fixture(scope="module")
def html() -> str:
    h, _ = studio.page()
    return h


def test_сверка_выплат_понимает_способ_подключения():
    # «Сверить выплату» отвечала «Неизвестная площадка: 'fiverr_desk'» — список на вкладке хранит способ подключения
    for способ, площадка in (("fiverr_desk", "fiverr"), ("upwork_api", "upwork"),
                             ("freelancer_api", "freelancer"), ("kwork_desk", "kwork")):
        assert platform_wizard.get_platform_spec(способ)["platform_id"] == площадка
    with pytest.raises(ValueError):
        platform_wizard.get_platform_spec("custom_webhook")


def test_пустое_поле_даёт_подсказку_а_не_голое_ошибка(html: str):
    for поле in ("needInput('earn-job-title')", "needInput('earn-job-brief')", "needInput('earn-sib-id')",
                 "needInput('asof-date')", "needInput('forget-id-input')"):
        assert поле in html, поле
    assert "{ say(S.failed, false); return; }" not in html
    assert "if (!dateVal) return;" not in html


def test_обновить_идёт_мимо_кэша(html: str):
    assert "$('btn-refresh').onclick = () => { _apiForget(); loadActiveTab(); };" in html


def test_у_владельца_нет_кнопок_отключить_удалить(html: str):
    assert "if (String(a.agent_id || '') !== 'owner') item.appendChild(actRow);" in html


def test_откат_сна_говорит_по_человечески_на_4_языках(html: str):
    for lang in ("ru", "en", "es", "zh"):
        assert studio.STRINGS[lang]["sleep_nothing_rollback"]
        assert studio.STRINGS[lang]["sleep_already_rolled"]
    assert "m === 'dream_run_not_found'" in html


def test_окна_голоса_и_qr_закрываются_escape(html: str):
    assert "for (const id of ['voice-cmd-modal', 'sync-qr-modal'])" in html


def test_заработок_показывает_понятный_текст_а_не_обрывок_json():
    """09.12.2026: _famShow выводил JSON.stringify(obj).slice(0, 320) в 121 месте Студии.
    Теперь: ошибка одной строкой, готовая фраза, «Название: значение»; JSON — в подсказке."""
    import re
    import shutil
    import subprocess
    from padam import studio

    html, _ = studio.page()
    assert "JSON.stringify(obj).slice(0, 320)" not in html
    assert "function _famKey" in html and "el.title = JSON.stringify(obj)" in html
    assert "\x08" not in html, "в странице не должно быть символов забоя"
    assert r"el.textContent = lines.join('\n') || '✓';" in html, "перевод строки должен быть записан как обратная косая и n"
    node = shutil.which("node")
    if node:
        code = "\n;\n".join(re.findall(r"<script(?![^>]*application/json)[^>]*>(.*?)</script>", html, re.S))
        r = subprocess.run([node, "--check", "-"], input=code, capture_output=True, text=True, encoding="utf-8")
        assert r.returncode == 0, r.stderr[:500]
