# -*- coding: utf-8 -*-
"""26.12.2026: README на GitHub показывал картинку «v0.6.5», хотя вышла 0.9.7. Манифесты поднимал скрипт, а картинки,
сайт документации, чарт Helm и проект iOS — нет. Тест сверяет все эти места с версией пакета."""
import importlib.util
import re
from pathlib import Path

import padam

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("bump_version", ROOT / "scripts" / "bump_version.py")
bump = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bump)


def test_every_live_place_shows_the_package_version():
    плохие = []
    for rel, pat in bump.EVERY_FILES:
        text = (ROOT / rel).read_text(encoding="utf-8")
        found = [text[m.end(1):m.start(2)] for m in re.finditer(pat, text)]
        assert found, f"{rel}: the version is not found"
        плохие += [(rel, v) for v in found if v != padam.__version__]
    assert not плохие, плохие


def test_readme_pictures_exist_and_name_the_version():
    for name in ("README.md", "docs/REFERENCE.md", "README.ru.md", "README.es.md", "README.zh.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        pics = re.findall(r"padam-nocturne/main/(?:\./)?(docs/[\w./-]+\.(?:svg|gif|png))", text)
        assert pics, name
        for rel in pics:
            assert (ROOT / rel).is_file(), f"{name}: {rel}"
        assert f"docs/releases/{padam.__version__}" in text, f"{name}: no link to the page about {padam.__version__}"


def test_release_page_has_four_languages():
    d = ROOT / "docs" / "releases" / padam.__version__
    for name in ("README.md", "README.ru.md", "README.es.md", "README.zh.md"):
        assert padam.__version__ in (d / name).read_text(encoding="utf-8")
