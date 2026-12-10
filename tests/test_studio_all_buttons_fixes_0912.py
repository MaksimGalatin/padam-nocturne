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


def test_тихие_кнопки_говорят_и_лицензия_в_пакете_1012():
    """10.12.2026: «тихие» кнопки из обхода 723 кнопок теперь отвечают человеку; сырого JSON в Студии нет;
    полный текст Лицензии лежит внутри пакета, и окно согласия находит его без файла LICENSE рядом."""
    import pathlib
    import shutil
    from padam import studio, terms_gate
    html, _ = studio.page()
    assert "textContent = JSON.stringify(" not in html
    for кусок in ("function _plainTo(el, obj)", "function _jumpTo(id, focus)", "function _saidRefreshed()",
                  "return needInput('search-input')", "return needInput('sh-mcp-input')", "S.tts_on", "S.filter_on"):
        assert кусок in html, кусок
    for фраза in ("Обновлено в", "Updated at", "Actualizado a las", "已更新于"):
        assert фраза in html, фраза
    pkg = pathlib.Path(terms_gate.__file__).resolve().parent
    assert (pkg / "LICENSE.txt").read_bytes().replace(b"\r\n", b"\n") == (pkg.parent / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
