# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""16.12.2026: папка-ссылка Windows (junction) не уводит чтение документов за пределы выбранной папки."""
from __future__ import annotations

import os
import sys

import pytest

from padam import doc_ingest
from padam.memory import Memory
from padam.store import Store

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="точки соединения есть только в Windows")


def _junction(target, link):
    import _winapi
    _winapi.CreateJunction(str(target), str(link))


@pytest.fixture
def place(tmp_path):
    inside, outside = tmp_path / "docs", tmp_path / "private"
    inside.mkdir()
    outside.mkdir()
    (inside / "ok.txt").write_text("The public note about the office opening hours.", encoding="utf-8")
    (outside / "ok.txt").write_text("Private text that must stay outside of the memory.", encoding="utf-8")
    return inside, outside


def test_junction_inside_the_folder_is_not_followed(place, tmp_path):
    inside, outside = place
    _junction(outside, inside / "link")
    mem = Memory(user_id="u", store=Store(tmp_path / "m.db"))
    try:
        rep = doc_ingest.ingest(mem, inside, collection="j")
        rows = [r["content"] for r in mem.store.query("SELECT content FROM memory")]
        assert any("public note" in c for c in rows) and not any("Private text" in c for c in rows)
        assert rep["chunks_written"] == 1
    finally:
        mem.store.close()


def test_open_inside_refuses_a_path_through_a_junction(place):
    inside, outside = place
    _junction(outside, inside / "link")
    with pytest.raises(OSError):
        doc_ingest._open_inside(inside.resolve(), "link/ok.txt")


def test_swap_back_after_opening_is_seen(place, monkeypatch):
    """Папку подменили на ссылку, файл открылся, папку вернули: путь снова чистый, но открыт чужой файл."""
    inside, outside = place
    sub = inside / "sub"
    _junction(outside, sub)
    base = inside.resolve()
    real_path = os.path.realpath
    monkeypatch.setattr(doc_ingest.os.path, "realpath",
                        lambda p, **kw: str(p) if str(p).endswith("ok.txt") else real_path(p, **kw))
    with pytest.raises(OSError):
        doc_ingest._open_inside(base, "sub/ok.txt")


def test_folder_that_is_itself_reached_through_a_junction_works(place, tmp_path):
    inside, _ = place
    _junction(inside, tmp_path / "alias")
    fd = doc_ingest._open_inside((tmp_path / "alias").resolve(), "ok.txt")
    try:
        assert b"public note" in os.read(fd, 100)
    finally:
        os.close(fd)
