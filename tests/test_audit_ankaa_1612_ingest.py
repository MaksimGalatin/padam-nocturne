"""16.12.2026: ревью загрузки документов (DI-1, DI-2, DI-3, DI-4, DI-5, DI-6). Каждый тест падает на коде 0.9.6
(76c48cd) и проходит после исправления."""
import os
import threading
import time
import zipfile

import pytest

from padam import doc_ingest
from padam.memory import Memory
from padam.store import Store

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


def _write_docx(path, body, *, extra=(), compression=zipfile.ZIP_DEFLATED, doctype=""):
    xml = f'<?xml version="1.0" encoding="UTF-8"?>{doctype}<w:document xmlns:w="{W}"><w:body>{body}</w:body></w:document>'
    with zipfile.ZipFile(path, "w", compression) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", xml)
        for name, data in extra:
            z.writestr(name, data)
    return path


def _texts(path):
    return [p.text for p in doc_ingest.extract(path).pieces]


def _mem(tmp_path):
    return Memory(user_id="u", store=Store(tmp_path / "d.db"))


# --- DI-1: вложенные абзацы ----------------------------------------------------------------------------------------

def test_di1_text_box_text_is_not_duplicated(tmp_path):
    body = ('<w:p><w:r><w:t>Outer</w:t></w:r><w:r><w:pict><w:txbxContent><w:p><w:r><w:t>Inner box</w:t></w:r></w:p>'
            '</w:txbxContent></w:pict></w:r></w:p><w:p><w:r><w:t>Hello </w:t></w:r><w:r><w:t>world</w:t></w:r></w:p>')
    assert _texts(_write_docx(tmp_path / "tb.docx", body)) == ["Outer", "Inner box", "Hello world"]


def test_di1_nested_paragraphs_are_linear(tmp_path):
    n = 4_000                        # было: 4,3 с и 8 002 000 знаков из файла в 595 байт
    body = "<w:p><w:r><w:t>x</w:t></w:r>" * n + "</w:p>" * n
    path = _write_docx(tmp_path / "nest.docx", body)
    t = time.monotonic()
    ex = doc_ingest.extract(path)
    took = time.monotonic() - t
    assert sum(len(p.text) for p in ex.pieces) == n
    assert took < 2.0, took


# --- DI-2: zip-бомба -------------------------------------------------------------------------------------------------

def test_di2_oversized_part_is_refused_before_inflating(tmp_path):
    # 65 МБ текста сжимаются в десятки килобайт; распакованная часть больше предела — отказ без распаковки.
    big = "<w:p><w:r><w:t>" + "A" * (65 << 20) + "</w:t></w:r></w:p>"
    path = _write_docx(tmp_path / "bomb.docx", big)
    assert path.stat().st_size < (1 << 20)
    with pytest.raises(ValueError):
        doc_ingest.extract(path)


def test_di2_total_uncompressed_size_and_entry_count_are_capped(tmp_path):
    filler = b"\0" * (60 << 20)
    path = _write_docx(tmp_path / "many_big.docx", "<w:p><w:r><w:t>ok</w:t></w:r></w:p>",
                       extra=[(f"word/media/f{i}.bin", filler) for i in range(5)])        # 300 МБ после распаковки
    with pytest.raises(ValueError):
        doc_ingest.extract(path)
    path = _write_docx(tmp_path / "many_entries.docx", "<w:p><w:r><w:t>ok</w:t></w:r></w:p>",
                       extra=[(f"x/{i}", b"") for i in range(10_001)])
    with pytest.raises(ValueError):
        doc_ingest.extract(path)


def test_di2_ingest_reports_the_bomb_and_goes_on(tmp_path):
    d = tmp_path / "docs"
    d.mkdir()
    _write_docx(d / "bomb.docx", "<w:p><w:r><w:t>" + "A" * (65 << 20) + "</w:t></w:r></w:p>")
    (d / "ok.txt").write_text("An ordinary note about the staging server in Frankfurt.\n", encoding="utf-8")
    m = _mem(tmp_path)
    try:
        box = {}
        worker = threading.Thread(target=lambda: box.update(rep=doc_ingest.ingest(m, d, collection="bomb")), daemon=True)
        worker.start()
        worker.join(20)                     # до исправления: больше 120 с и гигабайты памяти
        assert "rep" in box, "ingest did not finish in 20 s"
        rep = box["rep"]
        assert rep["files_skipped"].get("bomb.docx", "").startswith("unreadable")
        assert rep["files_ingested"] == 1
    finally:
        m.close()


# --- DI-3: квадратичные регулярные выражения и нарезка --------------------------------------------------------------

def test_di3_unclosed_comment_openers_are_linear(tmp_path):
    p = tmp_path / "notes.txt"
    p.write_text("<!--" * 40_000, encoding="utf-8")        # 160 КБ: было 48 с через padam ingest
    t = time.monotonic()
    ex = doc_ingest.extract(p)
    assert time.monotonic() - t < 1.0
    assert ex.hidden == [] and ex.pieces[0].text == "<!--" * 40_000   # как раньше: незакрытый «<!--» — текст


def test_di3_long_heading_line_is_linear_and_headings_and_comments_still_work(tmp_path):
    p = tmp_path / "readme.md"
    p.write_text("# a" + " " * 40_000 + "b\n\nbody text\n", encoding="utf-8")   # было 18 с
    t = time.monotonic()
    doc_ingest.extract(p)
    assert time.monotonic() - t < 1.0
    # Заголовок с хвостовыми «#» и закрытый комментарий разбираются как раньше.
    p = tmp_path / "a.md"
    p.write_text("# Head ##\n\nvisible <!-- secret note --> text\n", encoding="utf-8")
    ex = doc_ingest.extract(p)
    assert ex.hidden == ["secret note"]
    assert ex.pieces[0].locator == "§ Head" and "secret" not in ex.pieces[0].text


def test_di3_chunk_is_linear():
    t = time.monotonic()
    out = doc_ingest.chunk([doc_ingest.Piece("A" * (16 << 20), "")])          # было ~10 с (4 МБ — 0,6 с)
    assert time.monotonic() - t < 3.0
    assert len(out) == -(-((16 << 20) - 150) // 1050)            # шаг 1200 − 150 знаков перекрытия


# --- DI-4: видимый текст не считается скрытым ------------------------------------------------------------------------

def test_di4_half_opacity_and_small_but_visible_font_are_visible(tmp_path):
    p = tmp_path / "p.html"
    p.write_text("<html><body><p style='opacity:0.5'>Half transparent but visible.</p>"
                 "<p style='font-size:0.5em'>Small print is visible.</p>"
                 "<p style='opacity:0'>Truly invisible.</p><p style='font-size:0px'>Zero size.</p></body></html>",
                 encoding="utf-8")
    ex = doc_ingest.extract(p)
    text = " ".join(x.text for x in ex.pieces)
    assert "Half transparent" in text and "Small print" in text
    assert ex.hidden == ["Truly invisible.", "Zero size."]


def test_di4_vanish_switched_off_is_visible(tmp_path):
    body = ('<w:p><w:r><w:rPr><w:vanish w:val="0"/></w:rPr><w:t>Shown A.</w:t></w:r></w:p>'
            '<w:p><w:r><w:rPr><w:vanish w:val="false"/></w:rPr><w:t>Shown B.</w:t></w:r></w:p>'
            '<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>Hidden C.</w:t></w:r></w:p>'
            '<w:p><w:r><w:rPr><w:vanish w:val="1"/></w:rPr><w:t>Hidden D.</w:t></w:r></w:p>')
    ex = doc_ingest.extract(_write_docx(tmp_path / "v.docx", body))
    assert [p.text for p in ex.pieces] == ["Shown A.", "Shown B."]
    assert ex.hidden == ["Hidden C.", "Hidden D."]


# --- DI-5: жёсткая ссылка на файл вне папки --------------------------------------------------------------------------

@pytest.mark.skipif(not hasattr(os, "link"), reason="no hard links")
def test_di5_hard_link_is_skipped_and_reported(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("OUTSIDE-FILE-CONTENT lives in the home folder and must not be read.\n", encoding="utf-8")
    d = tmp_path / "docs"
    d.mkdir()
    try:
        os.link(outside, d / "hardlink.txt")
    except OSError:
        pytest.skip("hard links are not allowed here")
    (d / "ok.txt").write_text("An ordinary note about the staging server in Frankfurt.\n", encoding="utf-8")
    m = _mem(tmp_path)
    try:
        rep = doc_ingest.ingest(m, d, collection="links")
        assert "hard link" in rep["files_skipped"].get("hardlink.txt", "")
        stored = [r[0] for r in m.store.query("SELECT content FROM memory WHERE scope = ?", (rep["scope"],))]
        assert not any("OUTSIDE-FILE-CONTENT" in c for c in stored)
        assert any("Frankfurt" in c for c in stored)
    finally:
        m.close()


# --- DI-6: DTD в DOCX не нужен; с defusedxml он отвергается ---------------------------------------------------------

def test_di6_docx_with_entities_is_refused_when_defusedxml_is_available(tmp_path):
    pytest.importorskip("defusedxml")
    body = "<w:p><w:r><w:t>&e;</w:t></w:r></w:p>"
    path = _write_docx(tmp_path / "ent.docx", body, doctype='<!DOCTYPE w:document [<!ENTITY e "expanded entity">]>')
    with pytest.raises(Exception):
        doc_ingest.extract(path)
