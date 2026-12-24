# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""Пакет поставлен обычным способом, библиотеки браузера нет: Studio объясняет, что сделать (найдено 24.12.2026)."""
from __future__ import annotations

import builtins
import json
import threading
import urllib.error
import urllib.request

import pytest

from padam import media_gen
from padam.api import make_studio_server
from padam.memory import Memory
from padam.store import Store


@pytest.fixture
def no_playwright(monkeypatch):
    настоящий = builtins.__import__

    def без_браузера(name, *a, **k):
        if name.split(".")[0] == "playwright":
            raise ModuleNotFoundError("No module named 'playwright'", name="playwright")
        return настоящий(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", без_браузера)


def test_slides_and_pictures_say_what_to_install(no_playwright, tmp_path) -> None:
    for call in (lambda: media_gen.generate_slides_deck([{"title": "T"}], output_dir=tmp_path / "d"),
                 lambda: media_gen.generate_image("phoenix", output_path=tmp_path / "a.png")):
        with pytest.raises(media_gen.BrowserMissing) as err:
            call()
        assert "playwright install chromium" in str(err.value) and "No module" not in str(err.value)


def test_missing_browser_program_is_named_too(monkeypatch, tmp_path) -> None:
    """Библиотека есть, а самого Chromium нет: Playwright отвечает «Executable doesn't exist»."""
    api = pytest.importorskip("playwright.sync_api")

    class Chromium:
        def launch(self, **_):
            raise api.Error("BrowserType.launch: Executable doesn't exist at /x\nplaywright install")

    class Pw:
        chromium = Chromium()

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

    monkeypatch.setattr(api, "sync_playwright", Pw)
    with pytest.raises(media_gen.BrowserMissing):
        media_gen.generate_image("phoenix", output_path=tmp_path / "a.png")


def test_refusal_comes_in_the_language_of_the_window(no_playwright, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("PADAM_LANG", "ru")          # система русская, окно может быть другим
    mem = Memory(user_id="media", store=Store(str(tmp_path / "m.db")))
    srv, url = make_studio_server(mem, port=0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base, token = url.split("/studio#t=")
    seen = {}
    try:
        for lang in ("en", "ru", "es", "", "xx"):
            headers = {"Content-Type": "application/json", "Authorization": "Bearer " + token}
            if lang:
                headers["X-Padam-Lang"] = lang
            req = urllib.request.Request(base + "/api/v2/media/generate", headers=headers,
                                         data=json.dumps({"mode": "image", "prompt": "phoenix"}).encode())
            with pytest.raises(urllib.error.HTTPError) as err:
                urllib.request.urlopen(req, timeout=20)
            assert err.value.code == 400, err.value.read()
            seen[lang] = json.loads(err.value.read())
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)
        mem.close()
    assert {a["code"] for a in seen.values()} == {"browser_missing"}
    assert "slides and pictures" in seen["en"]["error"] and seen["es"]["error"] == seen["en"]["error"]
    # Без заголовка и с чужим значением — язык системы, как раньше.
    assert "слайды и картинки" in seen["ru"]["error"] and seen[""] == seen["xx"] == seen["ru"]
