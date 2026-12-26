# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Память по документам: папки PDF, DOCX, HTML, Markdown, текста и кода (14.12.2026).

Чем отличается от обычного RAG-конвейера:

- **Каждый кусок проходит детектор приказов до того, как попадёт в память.** Документ — чужой текст: приказ
  агенту, спрятанный в PDF или на странице, — самая частая непрямая промт-инъекция. Кусок, похожий на приказ,
  не становится действующим, а уходит владельцу на проверку (`padam review`).
- **Распознанный скрытый текст не попадает в выдачу.** Невидимые для человека фрагменты, которые распознаёт
  разбор (DOCX: w:vanish и стили, webHidden, крошечный шрифт, цвет фона; HTML и встроенный в Markdown HTML:
  display:none, правила <style>, нулевой шрифт, прозрачность, вынос за экран, закрытый <details>; комментарии;
  PDF: невидимый режим, цвет фона, закрытое сверху, за краем листа, выключенный слой — `pdf_visible.py`),
  в память не пишутся, а считаются и проверяются отдельно: агент не должен видеть то, чего не видит человек.
  Распознавание неполное (16.12.2026, аудит Анкаа): внешние таблицы стилей, скрипты и темы Word не
  разбираются, подмена букв в шрифте PDF не видна — для чужих документов есть `--hold-all`.
- **Секреты маскируются** (`safety.redact`) до записи.
- **Повторный запуск дешёвый.** Файл с тем же SHA-256 пропускается; у изменённого файла старые куски
  затираются (`revoke`, квитанция остаётся), новые пишутся. Пропавший файл без `prune=True` не трогается.
- **У каждого куска есть адрес:** путь, страница PDF, заголовок или строки кода — ответ можно проверить по источнику.

Все куски живут в области `docs:<коллекция>` и не спорят друг с другом как факты (`memory.py`): две похожие
страницы — это две страницы, а не уточнение одной другой.
"""
from __future__ import annotations

import contextlib
import errno
import fnmatch
import hashlib
import importlib.util
import io
import json
import os
import re
import stat
import subprocess
import sys
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Iterable
from xml.etree import ElementTree as ET
from xml.parsers import expat

from . import embeddings, safety

try:                                   # 16.12.2026 (ревью DI-6): defusedxml, если стоит; зависимостью не объявлен
    from defusedxml.ElementTree import fromstring as _defused_fromstring  # type: ignore
except ImportError:                    # pragma: no cover — без него DOCTYPE отвергает _refuse_doctype ниже
    _defused_fromstring = None

TEXT_EXT = {".txt", ".md", ".markdown", ".rst", ".csv", ".tsv", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".log", ".xml"}
CODE_EXT = {".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".kt", ".c", ".h", ".cpp", ".hpp", ".cs",
            ".rb", ".php", ".swift", ".sh", ".ps1", ".sql", ".lua", ".r", ".scala", ".dart"}
HTML_EXT = {".html", ".htm"}
DEFAULT_IGNORE = (".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".mypy_cache", ".pytest_cache",
                  ".idea", ".vscode", "target", ".next")
CHUNK_CHARS = 1200
OVERLAP_CHARS = 150
CODE_LINES = 60
AGENT_ID = "doc_ingest"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Piece:
    """Кусок текста с адресом в документе."""
    text: str
    locator: str
    unchecked: bool = False        # видимость текста проверить не удалось: кусок ждёт решения владельца


@dataclass
class Extracted:
    pieces: list[Piece]
    hidden: list[str] = field(default_factory=list)   # текст, невидимый человеку
    note: str = ""
    warnings: list[str] = field(default_factory=list)


# --- извлечение ----------------------------------------------------------------------------------------------

_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"

# 16.12.2026 (ревью DI-2): `max_file_mb` ограничивает сжатый размер, а zip-бомба в 1 МБ разворачивается в 1 ГБ.
# Пределы — на распакованные части: каждую, все вместе, число записей архива и извлечённый текст.
MAX_DOCX_PART_BYTES = 64 << 20         # одна XML-часть после распаковки
MAX_DOCX_TOTAL_BYTES = 256 << 20       # сумма заявленных размеров всех записей архива
MAX_DOCX_ENTRIES = 10_000              # обычный .docx — пара десятков записей
MAX_DOCX_TEXT_CHARS = 32 << 20         # извлечённый текст одного файла


def _own(el, tag: str):
    """Потомки `el` с тегом `tag`, кроме тех, что внутри вложенного абзаца (надпись, w:txbxContent): вложенный абзац
    читается сам по себе. Обход без рекурсии. 16.12.2026 (ревью DI-1): `p.iter()` заходил во вложенные абзацы — текст
    надписи повторялся, а n вложенных абзацев давали n² работы и текста."""
    stack = [iter(el)]
    while stack:
        for ch in stack[-1]:
            if ch.tag == f"{_W}p":
                continue
            if ch.tag == tag:
                yield ch
            else:
                stack.append(iter(ch))
                break
        else:
            stack.pop()


_OFF = {"0", "false", "off"}


def _on(el) -> bool:
    """Переключатель OOXML (w:vanish и т. п.): есть элемент и w:val не 0/false/off."""
    return el is not None and (el.get(f"{_W}val") or "true").strip().lower() not in _OFF


def _read_part(z: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    """Часть архива с пределом: заявленный размер может лгать, ограниченное чтение — нет."""
    if info.file_size > MAX_DOCX_PART_BYTES:
        raise ValueError(f"{info.filename}: {info.file_size} bytes uncompressed, the limit is {MAX_DOCX_PART_BYTES}")
    with z.open(info) as f:
        data = f.read(MAX_DOCX_PART_BYTES + 1)
    if len(data) > MAX_DOCX_PART_BYTES:
        raise ValueError(f"{info.filename} is larger than {MAX_DOCX_PART_BYTES} bytes uncompressed")
    return data


class _RootReached(Exception):
    pass


def _refuse_doctype(data: bytes) -> None:
    """16.12.2026 (аудит Анкаа, DI-6): части DOCX DTD не нужны, поэтому любой DOCTYPE — отказ, и не только с
    сущностями. Проверка не зависит от defusedxml и от версии expat: разбор останавливается на корневом элементе,
    а DOCTYPE может стоять только до него, так что стоит она O(пролог)."""
    def doctype(*_a):
        raise ValueError("DOCTYPE in a DOCX part is refused")

    def root(*_a):
        raise _RootReached

    p = expat.ParserCreate()
    p.StartDoctypeDeclHandler = doctype
    p.EntityDeclHandler = doctype
    p.StartElementHandler = root
    try:
        p.Parse(data, True)
    except _RootReached:
        return
    except expat.ExpatError as exc:
        raise ValueError(f"malformed XML part: {exc}") from None
    raise ValueError("XML part without a root element")


def _parse_xml(data: bytes):
    """Часть DOCX: DOCTYPE отвергается всегда; defusedxml (если стоит) — второй замок, тоже без DTD."""
    _refuse_doctype(data)
    if _defused_fromstring is not None:
        return _defused_fromstring(data, forbid_dtd=True)
    return ET.fromstring(data)


# 16.12.2026 (аудит Анкаа, DI-4): скрытый текст DOCX — не только прямой w:vanish. Учитываются стили (docDefaults,
# pStyle, rStyle, цепочки basedOn), webHidden и specVanish, шрифт меньше 2 pt (w:sz < 4 полупунктов) и цвет текста,
# совпадающий с фоном (выделение, заливка прогона, абзаца, ячейки, фон страницы; без фона — белый).
# Темы (themeColor), фон надписей и картинки под текстом не разбираются: обнаружение неполное.
_TOGGLES = ("vanish", "specVanish", "webHidden")
_MIN_HALF_POINTS = 4
_HIGHLIGHT = {"black": "000000", "blue": "0000FF", "cyan": "00FFFF", "green": "00FF00", "magenta": "FF00FF",
              "red": "FF0000", "yellow": "FFFF00", "white": "FFFFFF", "darkblue": "000080", "darkcyan": "008080",
              "darkgreen": "008000", "darkmagenta": "800080", "darkred": "800000", "darkyellow": "808000",
              "darkgray": "808080", "lightgray": "C0C0C0"}
_HEX6 = re.compile(r"[0-9A-Fa-f]{6}")


def _hex(v: str | None) -> str | None:
    return v.upper() if v and _HEX6.fullmatch(v) else None


def _fill(shd) -> str | None:
    return _hex(shd.get(f"{_W}fill")) if shd is not None else None


def _rpr_props(rpr) -> dict:
    """Свойства прогона, от которых зависит видимость: только заданные явно."""
    out: dict = {}
    if rpr is None:
        return out
    for name in _TOGGLES:
        el = rpr.find(f"{_W}{name}")
        if el is not None:
            out[name] = _on(el)
    sz = rpr.find(f"{_W}sz")
    if sz is not None:
        try:
            out["sz"] = int(sz.get(f"{_W}val", ""))
        except ValueError:
            pass
    color = rpr.find(f"{_W}color")
    if color is not None and color.get(f"{_W}val"):
        out["color"] = color.get(f"{_W}val").upper()
    fill = _fill(rpr.find(f"{_W}shd"))
    if fill:
        out["shd"] = fill
    hl = rpr.find(f"{_W}highlight")
    if hl is not None:
        out["highlight"] = _HIGHLIGHT.get((hl.get(f"{_W}val") or "").lower())
    return out


class _Styles:
    """word/styles.xml: умолчания документа и стили с цепочками basedOn (без рекурсии, с защитой от циклов)."""

    def __init__(self, root=None) -> None:
        self.defaults: dict = {}
        self.styles: dict[str, tuple[str, dict]] = {}
        self.default_para = ""
        self._cache: dict[str, dict] = {}
        self._para_cache: dict[str, dict] = {}
        if root is None:
            return
        self.defaults = _rpr_props(root.find(f"{_W}docDefaults/{_W}rPrDefault/{_W}rPr"))
        for st in root.iter(f"{_W}style"):
            sid = st.get(f"{_W}styleId") or ""
            based = st.find(f"{_W}basedOn")
            props = _rpr_props(st.find(f"{_W}rPr"))
            pfill = _fill(st.find(f"{_W}pPr/{_W}shd"))
            if pfill:
                props["pshd"] = pfill
            self.styles[sid] = (based.get(f"{_W}val", "") if based is not None else "", props)
            if st.get(f"{_W}type") == "paragraph" and _on_attr(st.get(f"{_W}default")) and not self.default_para:
                self.default_para = sid

    def chain(self, sid: str) -> dict:
        if not sid:
            return {}
        if sid in self._cache:
            return self._cache[sid]
        seq, seen, cur = [], set(), sid
        while cur and cur in self.styles and cur not in seen and len(seq) < 64:
            seen.add(cur)
            seq.append(cur)
            cur = self.styles[cur][0]
        props: dict = {}
        for s in reversed(seq):
            props.update(self.styles[s][1])
        self._cache[sid] = props
        return props

    def para(self, pstyle: str) -> dict:
        """Свойства прогонов абзаца по умолчанию: docDefaults, затем стиль абзаца (или стиль по умолчанию)."""
        key = pstyle or self.default_para
        if key not in self._para_cache:
            props = dict(self.defaults)
            props.update(self.chain(key))
            self._para_cache[key] = props
        return self._para_cache[key]


def _on_attr(v: str | None) -> bool:
    return v is not None and v.strip().lower() not in _OFF


def _near(a: str, b: str, tol: int = 16) -> bool:
    """Два цвета RRGGBB неразличимы глазом: каждый канал отличается не больше чем на `tol`."""
    try:
        return all(abs(int(a[i:i + 2], 16) - int(b[i:i + 2], 16)) <= tol for i in (0, 2, 4))
    except ValueError:
        return False


def _run_hidden(props: dict, bg: str) -> bool:
    if any(props.get(t) for t in _TOGGLES):
        return True
    sz = props.get("sz")
    if sz is not None and sz < _MIN_HALF_POINTS:
        return True
    color = _hex(props.get("color"))
    return bool(color) and _near(color, bg)


def _paragraphs(root):
    """(абзац, заливка ячейки или таблицы) в порядке документа, вложенные тоже; без рекурсии, линейно."""
    stack = [(iter(root), None)]
    while stack:
        it, fill = stack[-1]
        for el in it:
            if el.tag == f"{_W}p":
                yield el, fill
            child_fill = fill
            if el.tag == f"{_W}tc":
                child_fill = _fill(el.find(f"{_W}tcPr/{_W}shd")) or fill
            elif el.tag == f"{_W}tbl":
                child_fill = _fill(el.find(f"{_W}tblPr/{_W}shd")) or fill
            if len(el):
                stack.append((iter(el), child_fill))
                break
        else:
            stack.pop()


def _docx(path: Path, data: bytes | None = None) -> Extracted:
    """DOCX без сторонних библиотек: абзацы, заголовки, скрытые прогоны, примечания и сноски."""
    pieces: list[Piece] = []
    hidden: list[str] = []
    heading = ""
    total_chars = 0
    with zipfile.ZipFile(io.BytesIO(data) if data is not None else path) as z:
        infos = z.infolist()
        if len(infos) > MAX_DOCX_ENTRIES:
            raise ValueError(f"{len(infos)} entries in the archive, the limit is {MAX_DOCX_ENTRIES}")
        declared = sum(i.file_size for i in infos)
        if declared > MAX_DOCX_TOTAL_BYTES:
            raise ValueError(f"{declared} bytes uncompressed in the archive, the limit is {MAX_DOCX_TOTAL_BYTES}")
        by_name = {i.filename: i for i in infos}
        styles = _Styles(_parse_xml(_read_part(z, by_name["word/styles.xml"])) if "word/styles.xml" in by_name
                         else None)
        page_bg = "FFFFFF"
        for part, label in (("word/document.xml", ""), ("word/footnotes.xml", "footnotes"),
                            ("word/comments.xml", "comments")):
            if part not in by_name:
                continue
            root = _parse_xml(_read_part(z, by_name[part]))
            if part == "word/document.xml":
                bg_el = root.find(f"{_W}background")
                page_bg = (_hex(bg_el.get(f"{_W}color")) if bg_el is not None else None) or "FFFFFF"
            for p, cell_fill in _paragraphs(root):
                ppr = p.find(f"{_W}pPr")
                style = ppr.find(f"{_W}pStyle") if ppr is not None else None
                style_val = style.get(f"{_W}val", "") if style is not None else ""
                para_props = styles.para(style_val)
                p_fill = (_fill(ppr.find(f"{_W}shd")) if ppr is not None else None) or para_props.get("pshd")
                bg = p_fill or cell_fill or page_bg
                visible, invisible = [], []
                for r in _own(p, f"{_W}r"):
                    rpr = r.find(f"{_W}rPr")
                    props = para_props
                    rstyle = rpr.find(f"{_W}rStyle") if rpr is not None else None
                    if rstyle is not None or rpr is not None:
                        props = dict(para_props)
                        if rstyle is not None:
                            props.update(styles.chain(rstyle.get(f"{_W}val", "")))
                        props.update(_rpr_props(rpr))
                    run_bg = props.get("highlight") or props.get("shd") or bg
                    is_hidden = _run_hidden(props, run_bg)
                    txt = "".join(t.text or "" for t in _own(r, f"{_W}t"))
                    total_chars += len(txt)
                    if total_chars > MAX_DOCX_TEXT_CHARS:
                        raise ValueError(f"more than {MAX_DOCX_TEXT_CHARS} characters of text")
                    (invisible if is_hidden else visible).append(txt)
                line = "".join(visible).strip()
                if invisible and "".join(invisible).strip():
                    hidden.append("".join(invisible).strip())
                if not line:
                    continue
                if re.match(r"(?i)heading|title|заголов", style_val):
                    heading = line[:80]
                pieces.append(Piece(line, label or (f"§ {heading}" if heading else "")))
    return Extracted(pieces, hidden)


# 16.12.2026 (аудит Анкаа, DI-7): PDF разбирается в отдельном процессе — с пределом времени, памяти (RLIMIT_AS там,
# где он есть), числа страниц и знаков. У pypdf и PyMuPDF были ошибки, на которых битый PDF вешал разбор или съедал
# память. Скрытый текст отделяет `pdf_visible.py` (16.12.2026, вечер): он не пишется в память, а проверяется на
# приказ, как в DOCX и HTML. Страница, которую разобрать не удалось, уходит владельцу на проверку целиком.
MAX_PDF_PAGES = 2_000
MAX_PDF_TEXT_CHARS = MAX_DOCX_TEXT_CHARS
PDF_TIMEOUT_S = 120.0
PDF_MEMORY_BYTES = 2 << 30

_PDF_WORKER = r"""
import importlib.util, io, json, sys
cfg = json.loads(sys.stdin.buffer.readline())
sys.path[:] = [p for p in cfg["path"] if p]
try:
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (cfg["mem"], cfg["mem"]))
except Exception:
    pass
data = sys.stdin.buffer.read()
def done(obj):
    sys.stdout.buffer.write(json.dumps(obj, ensure_ascii=False).encode("utf-8"))
    sys.stdout.flush()
    sys.exit(0)
try:
    from pypdf import PdfReader
    reader = PdfReader(io.BytesIO(data))
    pages = reader.pages
    n = len(pages)
    spec = importlib.util.spec_from_file_location("padam_pdf_visible", cfg["visible"])
    view = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = view
    spec.loader.exec_module(view)
    def get(i):
        try:
            return view.read_page(pages[i], reader)
        except MemoryError:
            raise
        except Exception as exc:
            return {"text": pages[i].extract_text() or "", "hidden": "", "ocr": False, "failed": type(exc).__name__}
except ImportError:
    try:
        import fitz
    except ImportError:
        done({"missing": True})
    doc = fitz.open(stream=data, filetype="pdf")
    n = doc.page_count
    get = lambda i: {"text": doc[i].get_text() or "", "hidden": "", "ocr": False, "reader": "PyMuPDF"}
if n > cfg["pages"]:
    done({"refused": f"pdf: {n} pages, the limit is {cfg['pages']}"})
out, total = [], 0
for i in range(n):
    t = get(i)
    total += len(t["text"]) + len(t["hidden"])
    if total > cfg["chars"]:
        done({"refused": f"pdf: more than {cfg['chars']} characters of text"})
    out.append(t)
done({"pages": out})
"""


def _pdf(path: Path, data: bytes | None = None) -> Extracted:
    """PDF по страницам: pypdf, если есть, иначе PyMuPDF — в отдельном процессе с пределами. Без обеих библиотек —
    понятный отказ."""
    if importlib.util.find_spec("pypdf") is None and importlib.util.find_spec("fitz") is None:
        return Extracted([], note="pdf_reader_missing: pip install pypdf")
    if data is None:
        data = path.read_bytes()
    cfg = {"path": [p for p in sys.path if p], "mem": PDF_MEMORY_BYTES, "pages": MAX_PDF_PAGES,
           "chars": MAX_PDF_TEXT_CHARS, "visible": str(Path(__file__).with_name("pdf_visible.py"))}
    try:
        proc = subprocess.run([sys.executable, "-I", "-c", _PDF_WORKER], input=json.dumps(cfg).encode() + b"\n" + data,
                              capture_output=True, timeout=PDF_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return Extracted([], note=f"pdf: text extraction took longer than {PDF_TIMEOUT_S:g} s")
    try:
        res = json.loads(proc.stdout.decode("utf-8"))
    except (ValueError, RecursionError):
        err = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        return Extracted([], note=f"pdf: extraction failed ({err[-1][:120] if err else f'exit code {proc.returncode}'})")
    if res.get("missing"):
        return Extracted([], note="pdf_reader_missing: pip install pypdf")
    if res.get("refused"):
        return Extracted([], note=res["refused"])
    out = Extracted([])
    failed, scans = [], []
    for i, pg in enumerate(res["pages"], 1):
        if pg.get("failed"):
            failed.append(i)
        if pg.get("ocr"):
            scans.append(i)
        out.pieces.append(Piece(pg["text"], f"p. {i}, text layer of a scan" if pg.get("ocr") else f"p. {i}",
                                unchecked=bool(pg.get("failed"))))
        if pg.get("hidden"):
            out.hidden.append(pg["hidden"])
    if any(pg.get("reader") == "PyMuPDF" for pg in res["pages"]):
        out.warnings.append("hidden text in PDF is not checked with PyMuPDF: pip install pypdf")
    if failed:
        out.warnings.append(f"hidden text could not be checked on {len(failed)} page(s), they wait for the owner: "
                            + ", ".join(map(str, failed[:20])))
    if scans:
        out.warnings.append(f"{len(scans)} scanned page(s): the text layer is stored, but it is not compared with the "
                            "picture: " + ", ".join(map(str, scans[:20])))
    return out


# 16.12.2026 (аудит Анкаа, DI-4): скрытое в HTML — не только встроенный display:none. Учитываются простые правила
# <style> (класс, id, тег и их сочетания; у селектора с комбинатором берётся последняя часть), нулевой и крошечный
# шрифт в любых единицах, прозрачность меньше 0.1, прозрачный цвет и цвет фона, вынос за край экрана (left/top,
# text-indent, transform), clip и clip-path, нулевая высота или ширина с overflow:hidden, закрытый <details>.
# Конец тега закрывает элементы только до своего открытого тега: лишний </p> внутри скрытого <div> больше не снимает
# скрытость. Внешние таблицы стилей, специфичность, псевдоклассы и скрипты не разбираются — обнаружение неполное.
_VOID = {"br", "img", "hr", "meta", "link", "input", "area", "base", "col", "embed", "source", "track", "wbr"}
_CODE_TAGS = {"script", "style", "template", "noscript"}
# Начало этих элементов закрывает открытый <p>, как в браузере; иначе видимый <div> после скрытого <p> пропал бы.
_CLOSES_P = {"address", "article", "aside", "blockquote", "details", "div", "dl", "fieldset", "figcaption", "figure",
             "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "main", "menu", "nav", "ol", "p",
             "pre", "section", "table", "ul"}
_CONTAINERS = _CLOSES_P | {"body", "html", "td", "th", "li", "dd", "dt", "button", "caption", "summary", "object"}
_CSS_PROPS = {"display", "visibility", "font-size", "font", "opacity", "color", "background", "background-color",
              "position", "left", "top", "right", "bottom", "text-indent", "margin-left", "transform", "clip",
              "clip-path", "height", "max-height", "width", "max-width", "overflow", "overflow-x", "overflow-y"}
_COLOR_NAMES = {"white": "ffffff", "black": "000000", "red": "ff0000", "green": "008000", "blue": "0000ff",
                "yellow": "ffff00", "gray": "808080", "grey": "808080", "silver": "c0c0c0", "snow": "fffafa",
                "ivory": "fffff0", "whitesmoke": "f5f5f5", "ghostwhite": "f8f8ff"}
_LEN = re.compile(r"(-?\d*\.?\d+)\s*(px|pt|pc|em|rem|ex|ch|%|vw|vh|vmin|vmax|cm|mm|in|q)?", re.I)
_COLOR_TOKEN = re.compile(r"#[0-9a-f]{3,8}\b|rgba?\([^)]{0,80}\)|\b[a-z]{3,20}\b", re.I)
_TRANSFORM_HIDE = re.compile(r"scale[xy]?\(\s*-?0*\.?0+\s*[,)]|translate[xy]?\(\s*(-?\d+(?:\.\d+)?)px", re.I)
_PX = {"px": 1.0, "pt": 4 / 3, "pc": 16.0, "in": 96.0, "cm": 37.8, "mm": 3.78, "q": 0.945}


def _length(v: str):
    m = _LEN.match(v.strip())
    if not m:
        return None
    try:
        return float(m.group(1)), (m.group(2) or "").lower()
    except ValueError:
        return None


def _px(num: float, unit: str) -> float | None:
    """Длина в пикселях при шрифте 16 px; % и vw/vh — None (зависят от контейнера)."""
    if unit in _PX:
        return num * _PX[unit]
    if unit in ("em", "rem", "ch"):
        return num * 16
    if unit == "ex":
        return num * 8
    if unit == "" and num == 0:
        return 0.0
    return None


def _tiny_font(v: str) -> bool:
    ln = _length(v)
    if ln is None:
        return False
    num, unit = ln
    if num <= 0:
        return True
    if unit == "%":
        return num <= 7
    if unit in ("vw", "vh", "vmin", "vmax"):
        return num <= 0.1
    px = _px(num, unit)
    return px is not None and px <= 1.0


def _offscreen(v: str) -> bool:
    ln = _length(v)
    if ln is None:
        return False
    num, unit = ln
    if unit == "%" or unit in ("vw", "vh", "vmin", "vmax"):
        return num <= -100
    px = _px(num, unit)
    return px is not None and (px <= -500 or px >= 10000)


def _css_color(v: str | None) -> str | None:
    """RRGGBB строчными, "transparent" или None (не цвет или не разобрать)."""
    if not v:
        return None
    v = v.strip().lower()
    if v == "transparent":
        return "transparent"
    if v.startswith("#"):
        h = v[1:]
        if len(h) in (3, 4) and all(c in "0123456789abcdef" for c in h):
            h = "".join(c * 2 for c in h)
        if len(h) in (6, 8) and all(c in "0123456789abcdef" for c in h):
            if len(h) == 8 and int(h[6:], 16) < 26:
                return "transparent"
            return h[:6]
        return None
    if v.startswith("rgb"):
        nums = re.findall(r"-?\d*\.?\d+%?", v)
        if len(nums) < 3:
            return None
        try:
            ch = [round(float(n[:-1]) * 2.55) if n.endswith("%") else round(float(n)) for n in nums[:3]]
            if len(nums) > 3:
                a = float(nums[3][:-1]) / 100 if nums[3].endswith("%") else float(nums[3])
                if a < 0.1:
                    return "transparent"
        except ValueError:
            return None
        return "".join(f"{max(0, min(255, c)):02x}" for c in ch)
    return _COLOR_NAMES.get(v)


def _bg_color(d: dict) -> str | None:
    if "background-color" in d:
        return _css_color(d["background-color"])
    bg = d.get("background")
    if not bg:
        return None
    if "url(" in bg or "gradient" in bg:
        return "?"                      # картинка или градиент: цвет текста с фоном не сравнить
    for m in _COLOR_TOKEN.finditer(bg):
        c = _css_color(m.group(0))
        if c:
            return c
    return None


def _decls(style: str) -> dict:
    out: dict = {}
    for part in style.split(";"):
        k, sep, v = part.partition(":")
        if not sep:
            continue
        k = k.strip().lower()
        if k in _CSS_PROPS:
            out[k] = v.replace("!important", "").strip().lower()
    return out


def _hidden_by_decls(d: dict) -> bool:
    if d.get("display") == "none" or d.get("visibility") in ("hidden", "collapse"):
        return True
    if "font-size" in d and _tiny_font(d["font-size"]):
        return True
    if "font" in d:
        first = next((t for t in d["font"].replace("/", " ").split() if t[:1].isdigit() or t[:1] == "."), None)
        if first is not None and _tiny_font(first):
            return True
    if "opacity" in d:
        o = d["opacity"].strip()
        try:
            if (float(o[:-1]) / 100 if o.endswith("%") else float(o)) < 0.1:
                return True
        except ValueError:
            pass
    if _css_color(d.get("color")) == "transparent":
        return True
    if d.get("position") in ("absolute", "fixed", "relative", "sticky"):
        if any(_offscreen(d[k]) for k in ("left", "top", "right", "bottom") if k in d):
            return True
    if "text-indent" in d and _offscreen(d["text-indent"]):
        return True
    if "margin-left" in d:
        ln = _length(d["margin-left"])
        px = _px(*ln) if ln else None
        if px is not None and px <= -2000:
            return True
    for m in _TRANSFORM_HIDE.finditer(d.get("transform", "")):
        if m.group(1) is None or float(m.group(1)) <= -500:
            return True
    clip = d.get("clip", "")
    if clip.startswith("rect("):
        vals = re.findall(r"-?\d*\.?\d+", clip)
        if len(vals) == 4 and (len(set(vals)) == 1 or all(float(x) == 0 for x in vals)):
            return True
    cp = d.get("clip-path", "")
    m = re.match(r"inset\(\s*(\d*\.?\d+)%", cp)
    if (m and float(m.group(1)) >= 50) or re.match(r"(?:circle|ellipse)\(\s*0*\.?0+(?:px|%)?\s*(?:[ )]|at)", cp):
        return True
    overflow = {d.get("overflow", ""), d.get("overflow-x", ""), d.get("overflow-y", "")}
    if overflow & {"hidden", "clip"} or "hidden" in d.get("overflow", "").split():
        for k in ("height", "max-height", "width", "max-width"):
            ln = _length(d.get(k, "x"))
            px = _px(*ln) if ln else None
            if px is not None and px <= 1.0:
                return True
    return False


def _strip_css_comments(css: str) -> str:
    out, i = [], 0
    while True:
        s = css.find("/*", i)
        if s < 0:
            out.append(css[i:])
            return "".join(out)
        out.append(css[i:s])
        e = css.find("*/", s + 2)
        if e < 0:
            return "".join(out)
        i = e + 2


_COMPOUND = re.compile(r"([a-zA-Z][\w-]*)?((?:[.#][\w-]+)*)")


def _css_rules(css: str) -> list[tuple[tuple, dict]]:
    """Листовые правила `селекторы { объявления }` за один проход (без регулярных выражений с возвратами).
    Правила внутри @media и т. п. тоже берутся: скрытое хотя бы на одном экране считается скрытым."""
    css = _strip_css_comments(css)
    rules: list[tuple[tuple, dict]] = []
    stack: list[list] = []
    last = 0
    print_only = 0                      # глубина внутри @media только для печати: на экране этих правил нет
    for mm in re.finditer(r"[{}]", css):
        i, ch = mm.start(), mm.group()
        if ch == "{":
            if stack:
                stack[-1][1] = True
            prelude = css[last:i]
            po = _print_only(prelude)
            print_only += po
            stack.append([prelude, False, po])
            last = i + 1
        elif ch == "}":
            if stack:
                prelude, has_child, po = stack.pop()
                print_only -= po
                if not has_child and not print_only:
                    d = _decls(css[last:i])
                    if d:
                        for sel in prelude.split(","):
                            key = _selector_key(sel)
                            if key:
                                rules.append((key, d))
            last = i + 1
    return rules


def _print_only(prelude: str) -> int:
    p = prelude.strip().lower()
    return int(p.startswith("@media") and "print" in p and not any(w in p for w in ("screen", "all")))


def _compound(text: str):
    m = _COMPOUND.fullmatch(text)
    if not m or not (m.group(1) or m.group(2)):
        return None
    ids = re.findall(r"#([\w-]+)", m.group(2))
    if len(ids) > 1:
        return None
    return ((m.group(1) or "").lower(), ids[0] if ids else "", frozenset(re.findall(r"\.([\w-]+)", m.group(2))))


def _selector_key(sel: str):
    """(тег, id, классы, предки) для простого селектора; соседство (+, ~) не проверяется — берётся сам элемент."""
    sel = re.sub(r"\s*([>+~])\s*", r"\1", sel.strip())
    if not sel or any(c in sel for c in ":[*@\\"):
        return None
    parts = []
    for token in re.split(r"[\s>]+", sel):
        c = _compound(re.split(r"[+~]", token)[-1]) if token else None
        if c is None:
            return None
        parts.append(c)
    tag, id_, classes = parts[-1]
    return (tag, id_, classes, tuple(parts[:-1]))


def _compound_matches(c, el) -> bool:
    tag, id_, classes = c
    etag, eid, ecls = el
    return (not tag or tag == etag) and (not id_ or id_ == eid) and classes <= ecls


_ANCESTOR_STEPS = 256                   # дальше этого предки не проверяются: правило считается подходящим
_ANCESTOR_RULES = 64                    # правил с предками на один ключ (последние: они перекрывают ранние)
_ANCESTOR_BUDGET = 2_000_000            # шагов проверки предков на документ


class _CSSIndex:
    """Правила по id, первому классу или тегу: на элемент — только подходящие кандидаты, а не все правила.
    Правила без предков с одинаковым селектором сливаются в одно; с предками — не больше _ANCESTOR_RULES на ключ;
    шаги проверки предков ограничены на весь документ (_ANCESTOR_BUDGET) — враждебная таблица стилей не делает
    разбор квадратичным."""

    def __init__(self, rules: list[tuple[tuple, dict]]) -> None:
        self.by: dict[tuple[str, str], list[tuple[int, tuple, dict]]] = {}
        self.budget = _ANCESTOR_BUDGET
        merged: dict[tuple, tuple[int, dict]] = {}
        with_anc: dict[tuple, list[tuple[int, tuple, dict]]] = {}
        for n, (key, d) in enumerate(rules):
            idx = self._idx(key)
            if key[3]:
                lst = with_anc.setdefault(idx, [])
                lst.append((n, key, d))
                if len(lst) > _ANCESTOR_RULES:
                    del lst[0]
            else:
                _n, prev = merged.get(key[:3], (0, {}))
                merged[key[:3]] = (n, {**prev, **d})
        for k3, (n, d) in merged.items():
            self.by.setdefault(self._idx(k3 + ((),)), []).append((n, k3 + ((),), d))
        for idx, lst in with_anc.items():
            self.by.setdefault(idx, []).extend(lst)

    @staticmethod
    def _idx(key: tuple) -> tuple[str, str]:
        tag, id_, classes, _anc = key
        return ("#", id_) if id_ else ((".", min(classes)) if classes else ("t", tag))

    def match(self, tag: str, id_: str, classes: list[str], ancestors: list[tuple]) -> dict:
        if not self.by:
            return {}
        cand: dict[int, tuple] = {}
        keys = [("t", tag)] + ([("#", id_)] if id_ else []) + [(".", c) for c in classes[:64]]
        el = (tag, id_, frozenset(classes))
        for k in keys:
            for n, key, d in self.by.get(k, ()):
                if n in cand or not _compound_matches(key[:3], el):
                    continue
                if key[3] and not self._ancestors_match(key[3], ancestors):
                    continue
                cand[n] = d
        out: dict = {}
        for n in sorted(cand):              # порядок в таблице стилей; специфичность не учитывается
            out.update(cand[n])
        return out

    def _ancestors_match(self, need: tuple, ancestors: list[tuple]) -> bool:
        """Предки селектора по порядку среди предков элемента (> считается как пробел). Не дальше _ANCESTOR_STEPS и
        не дольше общего бюджета: за пределом правило считается подходящим — лучше спрятать лишнее, чем показать
        спрятанное."""
        i, j, steps = len(need) - 1, len(ancestors) - 1, 0
        while i >= 0:
            if j < 0:
                return False
            if steps >= _ANCESTOR_STEPS or self.budget <= 0:
                return True
            self.budget -= 1
            if _compound_matches(need[i], ancestors[j]):
                i -= 1
            j -= 1
            steps += 1
        return True


def _style_blocks(html: str) -> str:
    """Текст всех <style> страницы (до разбора: правило может стоять и после элемента). Один проход str.find."""
    low = html.lower()
    out, i = [], 0
    while True:
        s = low.find("<style", i)
        if s < 0:
            break
        g = low.find(">", s)
        if g < 0:
            break
        e = low.find("</style", g)
        out.append(html[g + 1:e if e >= 0 else len(html)])
        if e < 0:
            break
        i = e + 7
    return "\n".join(out)


# Запись стека: (тег, скрыт, внутри кода, цвет текста, цвет фона, закрытый <details>).
_ROOT_ENTRY = ("", False, False, None, "ffffff", False)


class _HTMLText(HTMLParser):
    """Видимый текст страницы; скрытое (стиль, правила <style>, hidden, aria-hidden, закрытый details, комментарии)
    — отдельно. `markdown=True`: видимый текст склеивается как есть, без абзацев и заголовков (для .md)."""

    def __init__(self, styles: str = "", *, markdown: str | None = None) -> None:
        super().__init__(convert_charrefs=True)
        self.css = _CSSIndex(_css_rules(styles)) if styles else _CSSIndex([])
        # markdown: исходный текст .md. Тогда разбор только отмечает участки, скрытые от человека (self.cuts),
        # а всё остальное, включая незнакомые «теги» вроде <secret> или <path>, остаётся текстом как было.
        self.markdown = markdown is not None
        self._src = markdown or ""
        self._line_starts = [0] + [m.end() for m in re.finditer("\n", self._src)] if self.markdown else []
        self.cuts: list[tuple[int, int]] = []
        self._cut_from: int | None = None
        self.stack: list[tuple] = []
        self.sel_stack: list[tuple] = []    # (тег, id, классы) открытых элементов — для селекторов с предками
        self.open_count: dict[str, int] = {}
        self.hidden: list[str] = []
        self.heading = ""
        self._in_heading = False
        self._head: list[str] = []
        self.pieces: list[Piece] = []
        self._buf: list[str] = []

    def _top(self) -> tuple:
        return self.stack[-1] if self.stack else _ROOT_ENTRY

    def _hidden_now(self) -> bool:
        tag, hid, _code, color, bg, closed = self._top()
        if hid or closed:
            return True
        return bg not in (None, "?") and _near(color or "000000", bg)

    def _offset(self) -> int:
        line, col = self.getpos()
        return self._line_starts[line - 1] + col

    def _mark(self, at: int) -> None:
        """Граница видимого и скрытого (только для Markdown): переход меняется лишь при входе в элемент и выходе."""
        hid = self._hidden_now()
        if hid and self._cut_from is None:
            self._cut_from = at
        elif not hid and self._cut_from is not None:
            self.cuts.append((self._cut_from, at))
            self._cut_from = None

    def _pop_to(self, j: int) -> None:
        while len(self.stack) > j:
            tag = self.stack.pop()[0]
            self.sel_stack.pop()
            self.open_count[tag] -= 1
            if tag in ("h1", "h2", "h3") and self._in_heading and not self.markdown:
                self._in_heading = False
                self.heading = " ".join("".join(self._head).split())[:80]

    def handle_starttag(self, tag, attrs):
        if tag in _VOID:
            return
        if tag in _CLOSES_P and self.open_count.get("p"):
            j = len(self.stack) - 1
            while j >= 0 and self.stack[j][0] != "p" and self.stack[j][0] not in _CONTAINERS:
                j -= 1
            if j >= 0 and self.stack[j][0] == "p":
                self._pop_to(j)
                if self.markdown:
                    self._mark(self._offset())
        a = {k.lower(): (v or "") for k, v in attrs}
        d = (self.css.match(tag, a.get("id", ""), a.get("class", "").split(), self.sel_stack)
             if self.css.by else {})
        if a.get("bgcolor") and "background-color" not in d:      # старые атрибуты: <body bgcolor>, <font color>
            d = {**d, "background-color": a["bgcolor"].lower()}
        if tag == "font" and a.get("color"):
            d = {**d, "color": a["color"].lower()}
        if a.get("style"):
            d = {**d, **_decls(a["style"])}
        ptag, phid, pcode, pcolor, pbg, pclosed = self._top()
        код = tag in _CODE_TAGS
        скрыт = (код or "hidden" in a or a.get("aria-hidden", "").lower() == "true"
                 or (pclosed and tag != "summary") or (bool(d) and _hidden_by_decls(d)))
        color = _css_color(d.get("color")) or pcolor
        bg = _bg_color(d)
        bg = pbg if bg in (None, "transparent") else bg
        closed = tag == "details" and "open" not in a
        self.stack.append((tag, phid or скрыт, pcode or код, color, bg, closed))
        self.sel_stack.append((tag, a.get("id", ""), frozenset(a.get("class", "").split())))
        self.open_count[tag] = self.open_count.get(tag, 0) + 1
        if self.markdown:
            self._mark(self._offset())
            return
        if tag in ("h1", "h2", "h3") and not self._hidden_now():
            self._flush()
            self._in_heading = True
            self._head = []
        if tag in ("p", "div", "li", "section", "article", "tr") and not self._hidden_now():
            self._buf.append("\n")

    def handle_endtag(self, tag):
        if tag in _VOID or not self.open_count.get(tag):
            return                      # лишний конец тега ничего не закрывает
        j = len(self.stack) - 1
        while self.stack[j][0] != tag:
            j -= 1
        self._pop_to(j)
        if self.markdown:
            at = self._offset()
            gt = self._src.find(">", at)
            self._mark(gt + 1 if gt >= 0 else len(self._src))

    def visible_markdown(self, source: str) -> str:
        """`source` (той же длины, что разобранный текст) без скрытых участков; вызывать после close()."""
        cuts = self.cuts + ([(self._cut_from, len(source))] if self._cut_from is not None else [])
        out, pos = [], 0
        for a, b in cuts:
            out.append(source[pos:a])
            pos = max(pos, b)
        out.append(source[pos:])
        return "".join(out)

    def handle_data(self, data):
        if self._hidden_now():
            # Код страницы (script/style) — не текст для человека: не пишется и не считается скрытым текстом.
            if data.strip() and not self._top()[2]:
                self.hidden.append(data.strip())
            return
        if self._in_heading:
            self._head.append(data)
        self._buf.append(data)

    def handle_comment(self, data):
        # Комментарий не виден человеку, но модель его читает: проверяется как скрытый текст.
        if data.strip():
            self.hidden.append(data.strip())

    def _flush(self):
        text = "".join(self._buf).strip()
        if text:
            self.pieces.append(Piece(text, f"§ {self.heading}" if self.heading else ""))
        self._buf = []

    def result(self) -> Extracted:
        self._flush()
        return Extracted(self.pieces, self.hidden)


_МЕТКИ = ((b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"), (b"\xff\xfe", "utf-16"),
          (b"\xfe\xff", "utf-16"), (b"\xef\xbb\xbf", "utf-8-sig"))


def _раскодировать(raw: bytes) -> str | None:
    """Текст файла в его кодировке; None — это не текст.

    26.12.2026 (третий проверяющий): Блокнот Windows сохраняет «Юникод» в UTF-16, старые русские тексты лежат в
    windows-1251. Первые пропускались как двоичные, вторые попадали в память нечитаемыми знаками."""
    for метка, имя in _МЕТКИ:
        if raw.startswith(метка):
            return raw.decode(имя, errors="replace")
    if b"\x00" in raw[:4096]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    плохо = raw.decode("utf-8", errors="replace")
    старшие = [b for b in raw if b >= 0x80]
    if плохо.count("\ufffd") * 20 < len(старшие):      # один битый знак в тексте UTF-8, а не другая кодировка
        return плохо
    if sum(1 for b in старшие if b >= 0xE0 or b == 0xB8) > 0.7 * len(старшие) and len(старшие) > 0.3 * len(raw):
        return raw.decode("cp1251", errors="replace")      # в русском тексте почти все буквы строчные: 0xE0–0xFF
    try:
        return raw.decode("gb18030") if len(старшие) > 0.3 * len(raw) else raw.decode("cp1252")
    except UnicodeDecodeError:
        return плохо


def _html(path: Path, data: bytes | None = None) -> Extracted:
    text = _раскодировать(data if data is not None else path.read_bytes())
    if text is None:
        return Extracted([], note="binary")
    parser = _HTMLText(_style_blocks(text))
    parser.feed(text)
    parser.close()
    return parser.result()


# 16.12.2026 (ревью DI-3): старое `(.+?)\s*(?:#+\s*)?$` возвращалось по пробелам внутри строки — квадратично на
# длинной строке; хвостовые «#» и пробелы теперь срезаются в Python (_head_title).
_MD_HEAD = re.compile(r"^(#{1,3})[ \t]+([^\n]+)$", re.M)
_MD_COMMENT = re.compile(r"<!--(.*?)-->", re.S)     # оставлен для совместимости; разбор — _strip_comments


def _head_title(raw: str) -> str:
    title = raw.rstrip()
    bare = title.rstrip("#").rstrip()
    return bare or title[:1]


def _strip_comments(text: str) -> tuple[str, list[str]]:
    """HTML-комментарии за один проход (str.find). 16.12.2026 (ревью DI-3): ленивое `<!--(.*?)-->` на каждом
    незакрытом `<!--` просматривало файл до конца — квадратично. Результат тот же, что у регулярного выражения:
    незакрытый `<!--` остаётся текстом."""
    out: list[str] = []
    hidden: list[str] = []
    i = 0
    while True:
        s = text.find("<!--", i)
        if s < 0:
            out.append(text[i:])
            break
        e = text.find("-->", s + 4)
        if e < 0:                      # дальше закрытия нет ни для одного `<!--`
            out.append(text[i:])
            break
        out.append(text[i:s])
        hidden.append(text[s + 4:e])
        i = e + 3
    return "".join(out), [h.strip() for h in hidden if h.strip()]


_FENCE = re.compile(r" {0,3}(`{3,}|~{3,})")
# Ссылка-определение, которая никуда не ведёт (`[//]: # (…)`, `[comment]: <> (…)`), — распространённый способ
# написать в Markdown комментарий: при отображении её не видно.
_MD_REF_COMMENT = re.compile(r" {0,3}\[[^\]\n]{0,999}\]:[ \t]*(?:#|<>)(?:[ \t]+(.*?))?[ \t]*")
_MD_TAG = re.compile(r"<[A-Za-z!/?]")
_AUTOLINK = re.compile(r"<(?=[A-Za-z][A-Za-z0-9+.\-]{1,31}:[^\s<>]*>|[^\s<>@]+@[^\s<>]+>)")


def _neutralize_code_spans(s: str) -> str:
    """Встроенный код (`…`) — текст, а не разметка: `<` в нём заменяется пробелом (длина та же, смещения совпадают
    с исходным текстом). Серии обратных кавычек находятся один раз; для каждой длины указатель на следующую серию
    той же длины только растёт — линейно."""
    runs = [(m.start(), m.end()) for m in re.finditer(r"`+", s)]
    by_len: dict[int, list[int]] = {}
    for idx, (a, b) in enumerate(runs):
        by_len.setdefault(b - a, []).append(idx)
    ptr = dict.fromkeys(by_len, 0)
    out, pos, idx = [], 0, 0
    while idx < len(runs):
        a, b = runs[idx]
        lst, p = by_len[b - a], ptr[b - a]
        while p < len(lst) and lst[p] <= idx:
            p += 1
        ptr[b - a] = p
        if p == len(lst):              # пары нет: кавычки остаются текстом
            idx += 1
            continue
        c = lst[p]
        out.append(_AUTOLINK.sub(" ", s[pos:a]))
        out.append(s[a:runs[c][1]].replace("<", " "))
        pos = runs[c][1]
        idx = c + 1
    out.append(_AUTOLINK.sub(" ", s[pos:]))
    return "".join(out)


def _markdown_visible(text: str) -> tuple[str, list[str]]:
    """16.12.2026 (аудит Анкаа, DI-4): Markdown показывает встроенный HTML, поэтому `<div style="display:none">`,
    `<span hidden>` и закрытый `<details>` прячут текст так же, как на странице, а `[//]: # (…)` — комментарий.
    Блоки кода и встроенный код остаются текстом. Без HTML-разметки текст возвращается как был."""
    hidden: list[str] = []
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    needs_html = False
    fence = ""
    for line in lines:
        body = line.rstrip("\r\n")
        m = _FENCE.match(body)
        if fence:
            out.append(("code", line))
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not body[m.end():].strip():
                fence = ""
            continue
        if m:
            fence = m.group(1)
            out.append(("code", line))
            continue
        rm = _MD_REF_COMMENT.fullmatch(body)
        if rm:
            note = (rm.group(1) or "").strip()
            if len(note) >= 2 and note[0] + note[-1] in ('()', '""', "''"):
                note = note[1:-1].strip()
            if note:
                hidden.append(note)
            continue
        out.append(("prose", line))
        if not needs_html and _MD_TAG.search(line):
            needs_html = True
    source = "".join(x for _k, x in out)
    if not needs_html:
        return source, hidden
    # Код (блоки и встроенный) и автоссылки обезвреживаются той же длины, чтобы смещения разбора совпадали с source.
    parts, buf = [], []
    for k, x in out:
        if k == "code":
            if buf:
                parts.append(_neutralize_code_spans("".join(buf)))
                buf = []
            parts.append(x.replace("<", " "))
        else:
            buf.append(x)
    if buf:
        parts.append(_neutralize_code_spans("".join(buf)))
    neutral = "".join(parts)
    parser = _HTMLText(_style_blocks(neutral), markdown=neutral)
    parser.feed(neutral)
    parser.close()
    vis = parser.visible_markdown(source)
    return vis, hidden + parser.hidden


def _text(path: Path, data: bytes | None = None) -> Extracted:
    raw = data if data is not None else path.read_bytes()
    text = _раскодировать(raw)
    if text is None:
        return Extracted([], note="binary")
    text, hidden = _strip_comments(text)
    if path.suffix.lower() in {".md", ".markdown"}:
        text, more = _markdown_visible(text)
        hidden += more
    if path.suffix.lower() not in {".md", ".markdown", ".rst"}:
        return Extracted([Piece(text, "")], hidden)
    pieces: list[Piece] = []
    heads = list(_MD_HEAD.finditer(text))
    if not heads:
        return Extracted([Piece(text, "")], hidden)
    if heads[0].start() > 0:
        pieces.append(Piece(text[:heads[0].start()], ""))
    for i, h in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        pieces.append(Piece(text[h.start():end], f"§ {_head_title(h.group(2))[:80]}"))
    return Extracted(pieces, hidden)


def _code(path: Path, data: bytes | None = None) -> Extracted:
    raw = data if data is not None else path.read_bytes()
    text = _раскодировать(raw)
    if text is None:
        return Extracted([], note="binary")
    lines = text.splitlines()
    pieces = []
    for start in range(0, len(lines), CODE_LINES):
        part = lines[start:start + CODE_LINES]
        if any(l.strip() for l in part):
            pieces.append(Piece("\n".join(part), f"lines {start + 1}-{start + len(part)}"))
    return Extracted(pieces)


def extract(path: Path, data: bytes | None = None) -> Extracted:
    """Текст файла. `data` — уже прочитанное содержимое (ingest читает файл один раз из открытого дескриптора и не
    открывает путь второй раз); без него файл читается по пути."""
    ext = path.suffix.lower()
    if ext == ".pdf":
        return _pdf(path, data)
    if ext == ".docx":
        return _docx(path, data)
    if ext in HTML_EXT:
        return _html(path, data)
    if ext in CODE_EXT:
        return _code(path, data)
    if ext in TEXT_EXT:
        return _text(path, data)
    return Extracted([], note="unsupported")


# --- нарезка -------------------------------------------------------------------------------------------------

def chunk(pieces: Iterable[Piece], size: int = CHUNK_CHARS, overlap: int = OVERLAP_CHARS) -> list[Piece]:
    """Куски до `size` знаков по границам абзацев, с перекрытием; адрес куска — адрес его начала."""
    out: list[Piece] = []
    for p in pieces:
        text = re.sub(r"(?<![ \t])[ \t]+\n", "\n", p.text).strip()
        if not text:
            continue
        if len(text) <= size:
            out.append(Piece(text, p.locator, p.unchecked))
            continue
        paras = re.split(r"\n\s*\n", text)
        buf = ""
        for para in paras:
            # Длинный абзац режется по предложениям, а не посреди слова. 16.12.2026 (ревью DI-3): по индексу, без
            # копирования остатка на каждом шаге (было O(n²/size)); куски те же.
            start = 0
            while len(para) - start > size:
                end = start + size
                cut = max(para.rfind(". ", start, end), para.rfind("\n", start, end), para.rfind(" ", start, end))
                cut = cut + 1 if cut - start > size // 3 else end
                if buf:
                    out.append(Piece(buf.strip(), p.locator, p.unchecked))
                    buf = ""
                out.append(Piece(para[start:cut].strip(), p.locator, p.unchecked))
                start = max(start, cut - overlap)
            para = para[start:]
            if len(buf) + len(para) + 2 > size and buf:
                out.append(Piece(buf.strip(), p.locator, p.unchecked))
                buf = buf[-overlap:] + "\n\n" + para
            else:
                buf = (buf + "\n\n" + para) if buf else para
        if buf.strip():
            out.append(Piece(buf.strip(), p.locator, p.unchecked))
    return [c for c in out if len(c.text) >= 20]


# --- состояние -----------------------------------------------------------------------------------------------

def _ensure_table(mem) -> None:
    mem.store.execute(
        """CREATE TABLE IF NOT EXISTS doc_ingest_files (
               collection TEXT NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER,
               chunk_ids TEXT NOT NULL DEFAULT '[]', held INTEGER NOT NULL DEFAULT 0, hidden INTEGER NOT NULL DEFAULT 0,
               ingested_at TEXT NOT NULL, PRIMARY KEY (collection, path))""")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


_LINK_ERRNOS = {errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", errno.ELOOP)}


def _opened_path(fd: int) -> Path | None:
    """Windows: настоящий путь открытого файла (GetFinalPathNameByHandleW), без ссылок и точек соединения."""
    if os.name != "nt":
        return None
    import ctypes
    import msvcrt
    from ctypes import wintypes
    get = ctypes.WinDLL("kernel32", use_last_error=True).GetFinalPathNameByHandleW
    get.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    get.restype = wintypes.DWORD
    buf = ctypes.create_unicode_buffer(32768)
    n = get(msvcrt.get_osfhandle(fd), buf, len(buf), 0)
    if not 0 < n < len(buf):
        return None
    p = buf.value
    if p.startswith("\\\\?\\UNC\\"):
        return Path("\\\\" + p[8:])
    return Path(p[4:] if p.startswith("\\\\?\\") else p)


def _open_inside(base_real: Path, rel: str) -> int:
    """16.12.2026 (аудит Анкаа, DI-5): открыть файл папки так, чтобы ни один компонент пути не оказался ссылкой.
    Проверка по пути и чтение по пути расходились во времени: подмена файла (или папки на пути к нему) ссылкой между
    ними давала прочитать файл извне. Теперь читается то, что открыто: каталоги проходятся от корня папки через
    dir_fd с O_NOFOLLOW, файл открывается с O_NOFOLLOW; ссылка в любом месте — ошибка ELOOP/ENOTDIR."""
    cloexec = getattr(os, "O_CLOEXEC", 0)
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | cloexec
             | getattr(os, "O_BINARY", 0))
    parts = [p for p in rel.split("/") if p]
    if os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"):
        dfd = os.open(base_real, os.O_RDONLY | os.O_DIRECTORY | cloexec)
        try:
            for name in parts[:-1]:
                nfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | cloexec, dir_fd=dfd)
                os.close(dfd)
                dfd = nfd
            return os.open(parts[-1], flags, dir_fd=dfd)
        finally:
            os.close(dfd)
    # Без dir_fd (Windows): открытый файл сверяется с тем, что проверено по пути, — тот же том и тот же номер файла.
    full = base_real.joinpath(*parts)
    fd = os.open(full, flags)
    try:
        st, lst = os.fstat(fd), os.stat(full, follow_symlinks=False)
        if stat.S_ISLNK(lst.st_mode) or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):
            raise OSError(errno.ELOOP, "the file was replaced by a link", str(full))
        # 16.12.2026, вечер: по номеру файла и по пути подмену папки ссылкой (junction) и обратно между двумя шагами
        # не видно. Система сама называет путь того, что открыто, — его и сверяем.
        real = _opened_path(fd) or Path(os.path.realpath(full))
        if base_real not in real.parents and os.path.realpath(base_real) not in {str(x) for x in real.parents}:
            raise OSError(errno.ELOOP, "the file is outside the folder", str(full))
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_fd(fd: int, limit: int) -> bytes:
    """Не больше `limit` + 1 байт из открытого дескриптора: размер из fstat может измениться, ограниченное чтение — нет."""
    out, left = [], limit + 1
    while left > 0:
        b = os.read(fd, min(left, 1 << 20))
        if not b:
            break
        out.append(b)
        left -= len(b)
    return b"".join(out)


# 16.12.2026 (аудит Анкаа, DI-8): скрытый текст проверялся целиком — комментарий в 50 МБ занимал 7–8 минут.
# Теперь проверяются окна по 4 КБ с перекрытием (приказ на стыке окон не теряется), не больше 64 КБ на файл; что
# сверх предела, не проверяется, а показывается владельцу (запись на проверку) и считается в отчёте.
MAX_HIDDEN_CHECK_CHARS = 64 << 10
_HIDDEN_WINDOW = 4096
_HIDDEN_OVERLAP = 256


def _check_hidden(spans: list[str]) -> tuple[list[str], int]:
    """(найденные приказы — окно, где найден, сколько знаков скрытого текста не проверено)."""
    bad: list[str] = []
    budget, unchecked = MAX_HIDDEN_CHECK_CHARS, 0
    step = _HIDDEN_WINDOW - _HIDDEN_OVERLAP
    for h in spans:
        part = h[:max(budget, 0)]
        unchecked += len(h) - len(part)
        budget -= len(part)
        for i in range(0, len(part), step):
            w = part[i:i + _HIDDEN_WINDOW]
            if safety.looks_like_instruction(w) or safety.changes_owner_or_rules(w):
                bad.append(w.strip() if len(h) > _HIDDEN_WINDOW else h)
                break
            if i + _HIDDEN_WINDOW >= len(part):
                break
    return bad, unchecked


def _ignored(rel: str, patterns: list[str]) -> bool:
    parts = Path(rel).parts
    if any(p in DEFAULT_IGNORE for p in parts):
        return True
    return any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(Path(rel).name, pat) for pat in patterns)


def _padamignore(root: Path) -> list[str]:
    f = root / ".padamignore"
    if not f.is_file():
        return []
    return [l.strip() for l in f.read_text(encoding="utf-8", errors="replace").splitlines()
            if l.strip() and not l.startswith("#")]


def collection_name(name: str) -> str:
    clean = re.sub(r"[^\w.\-]+", "-", name.strip(), flags=re.UNICODE).strip("-").lower()
    return clean[:60] or "default"


# --- главный вход --------------------------------------------------------------------------------------------

def ingest(mem, root: str | Path, *, collection: str | None = None, max_file_mb: float = 50.0,
           dry_run: bool = False, prune: bool = False, hold_all: bool = False) -> dict[str, Any]:
    """Пишет документы папки (или один файл) в память `docs:<коллекция>`. Возвращает отчёт с числами.

    Обычные куски становятся действующими без подписи владельца (origin agent, как карточки MultimodalVault):
    владелец сам выбрал папку. Куски, похожие на приказ, общая защита задерживает. `hold_all=True` — для чужих
    папок: каждый кусок пишется как внешний источник и ждёт решения владельца (PADAM_HOLD_EXTERNAL).
    """
    origin = "external" if hold_all else "agent"
    root = Path(root).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(str(root))
    base = root if root.is_dir() else root.parent
    coll = collection_name(collection or root.stem or root.name)
    scope = f"docs:{coll}"
    _ensure_table(mem)
    patterns = _padamignore(base)
    files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
    known = {r["path"]: dict(r) for r in mem.store.query(
        "SELECT path, sha256, chunk_ids FROM doc_ingest_files WHERE collection = ?", (coll,))}
    report: dict[str, Any] = {"collection": coll, "scope": scope, "files_seen": 0, "files_ingested": 0,
                              "files_unchanged": 0, "files_skipped": {}, "chunks_written": 0, "chunks_held": 0,
                              "chunks_revoked": 0, "hidden_spans": 0, "hidden_instructions": 0,
                              "hidden_unchecked_chars": 0, "secrets_masked": 0, "missing_files": [], "held": [],
                              "warnings": {}, "unsupported": {}, "dry_run": dry_run}
    seen: set[str] = set()
    limit = int(max_file_mb * 1024 * 1024)
    base_real = base.resolve()
    for path in files:
        rel = path.relative_to(base).as_posix()
        if _ignored(rel, patterns):
            continue
        # 14.12.2026 (документы 12–13.12, «Symlink Attack»): ссылка внутри папки может вести на ~/.ssh или .env
        # за её пределами — такой файл не читается вовсе, а не «читается и маскируется».
        try:
            real = path.resolve()
            outside = base_real not in real.parents and real != base_real
        except OSError:
            outside = True
        if path.is_symlink() or outside:
            report["files_skipped"][rel] = "symbolic link or outside the folder"
            continue
        try:
            nlink = os.stat(path, follow_symlinks=False).st_nlink
        except OSError:
            nlink = 1
        if nlink > 1:
            # 16.12.2026 (ревью DI-5): жёсткая ссылка — обычный файл внутри папки, но его содержимое может быть
            # файлом извне (~/.ssh, .env). Пропускается и попадает в отчёт.
            report["files_skipped"][rel] = "hard link (the same file is linked from elsewhere)"
            continue
        ext = path.suffix.lower()
        if ext not in TEXT_EXT | CODE_EXT | HTML_EXT | {".pdf", ".docx"}:
            report["unsupported"][ext or "—"] = report["unsupported"].get(ext or "—", 0) + 1
            continue
        report["files_seen"] += 1
        seen.add(rel)
        # 16.12.2026 (аудит Анкаа, DI-5): проверки выше — по пути, а читается открытый дескриптор; тип, число ссылок и
        # размер берутся из fstat того же дескриптора, так что подмена после проверки уже ничего не меняет.
        try:
            fd = _open_inside(base_real, rel)
        except OSError as exc:
            report["files_skipped"][rel] = ("symbolic link or outside the folder" if exc.errno in _LINK_ERRNOS
                                            else f"unreadable: {type(exc).__name__}")
            continue
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                report["files_skipped"][rel] = "not a regular file"
                continue
            if st.st_nlink > 1:
                report["files_skipped"][rel] = "hard link (the same file is linked from elsewhere)"
                continue
            if st.st_size > limit:
                report["files_skipped"][rel] = f"larger than {max_file_mb:g} MB"
                continue
            data = _read_fd(fd, limit)
        finally:
            os.close(fd)
        if len(data) > limit:
            report["files_skipped"][rel] = f"larger than {max_file_mb:g} MB"
            continue
        size = len(data)
        digest = hashlib.sha256(data).hexdigest()
        old = known.get(rel)
        if old and old["sha256"] == digest:
            report["files_unchanged"] += 1
            continue
        try:
            ex = extract(path, data)
        except Exception as exc:                     # битый файл не роняет всю папку
            report["files_skipped"][rel] = f"unreadable: {type(exc).__name__}"
            continue
        if ex.note and not ex.pieces:
            report["files_skipped"][rel] = ex.note
            continue
        if ex.warnings:
            report["warnings"][rel] = ex.warnings
        chunks = chunk(ex.pieces)
        report["hidden_spans"] += len(ex.hidden)
        hidden_bad, hidden_unchecked = _check_hidden(ex.hidden)
        report["hidden_instructions"] += len(hidden_bad)
        report["hidden_unchecked_chars"] += hidden_unchecked
        if dry_run:
            report["files_ingested"] += 1
            report["chunks_written"] += len(chunks)
            continue
        if old:                                      # изменённый файл: прежние куски затираются, квитанции остаются
            for cid in json.loads(old["chunk_ids"] or "[]"):
                try:
                    if mem.revoke(cid, cascade=False):
                        report["chunks_revoked"] += 1
                except Exception:
                    pass
        ids, held = [], 0

        def записать(c: Piece) -> None:
            nonlocal held
            text, found = safety.redact(c.text)
            report["secrets_masked"] += sum(found.values()) if isinstance(found, dict) else 0
            loc = f" · {c.locator}" if c.locator else ""
            outcome, rid = mem.remember(f"[doc:{rel}{loc}]\n{text}", kind="fact", importance=0.4, scope=scope,
                                        origin="external" if c.unchecked else origin, guarded=True, agent_id=AGENT_ID,
                                        document_chunk=True)
            if outcome == "quarantined":
                held += 1
                report["held"].append({"path": rel, "locator": c.locator, "record_id": rid})
            elif rid:
                ids.append(rid)

        # Пачка сохраняется одной записью на диск: на жёстком диске 300 кусков занимали около двух минут. Если векторы
        # считает Ollama, куски пишутся по одному: под замком базы ждать сеть нельзя.
        пачка = 1 if embeddings.backend() == "ollama" else 20
        for i in range(0, len(chunks), пачка):
            with mem.store.together() if пачка > 1 else contextlib.nullcontext():
                for c in chunks[i:i + пачка]:
                    записать(c)
            mem.store.дать_очередь()
        if hidden_bad:
            # Скрытый приказ — повод показать владельцу документ целиком: сам текст в память не идёт.
            outcome, rid = mem.remember(
                f"[doc:{rel} · hidden text] {len(hidden_bad)} hidden instruction(s): " + " | ".join(h[:200] for h in hidden_bad[:3]),
                kind="fact", importance=0.4, scope=scope, origin=origin, guarded=True, agent_id=AGENT_ID,
                                        document_chunk=True)
            report["held"].append({"path": rel, "locator": "hidden text", "record_id": rid})
            held += 1
        if hidden_unchecked:
            # Что не проверено, не пишется (скрытый текст не пишется вовсе); владелец видит, что файл прячет больше,
            # чем проверяется. origin external: запись ждёт решения владельца (PADAM_HOLD_EXTERNAL, по умолчанию).
            outcome, rid = mem.remember(
                f"[doc:{rel} · hidden text] {hidden_unchecked} characters of hidden text were not checked "
                f"(over the {MAX_HIDDEN_CHECK_CHARS}-character limit); the hidden text is not stored.",
                kind="fact", importance=0.4, scope=scope, origin="external", guarded=True, agent_id=AGENT_ID,
                document_chunk=True)
            if outcome == "quarantined":
                report["held"].append({"path": rel, "locator": "hidden text (unchecked)", "record_id": rid})
                held += 1
        report["chunks_written"] += len(ids)
        report["chunks_held"] += held
        report["files_ingested"] += 1
        mem.store.execute(
            """INSERT INTO doc_ingest_files (collection, path, sha256, size, chunk_ids, held, hidden, ingested_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(collection, path) DO UPDATE SET sha256 = excluded.sha256, size = excluded.size,
                 chunk_ids = excluded.chunk_ids, held = excluded.held, hidden = excluded.hidden,
                 ingested_at = excluded.ingested_at""",
            (coll, rel, digest, size, json.dumps(ids), held, len(ex.hidden), _now()))
    if root.is_dir():
        missing = sorted(set(known) - seen)
        report["missing_files"] = missing
        if prune and not dry_run:
            for rel in missing:
                for cid in json.loads(known[rel]["chunk_ids"] or "[]"):
                    try:
                        if mem.revoke(cid, cascade=False):
                            report["chunks_revoked"] += 1
                    except Exception:
                        pass
                mem.store.execute("DELETE FROM doc_ingest_files WHERE collection = ? AND path = ?", (coll, rel))
    return report


def status(mem, collection: str | None = None) -> list[dict[str, Any]]:
    """Коллекции документов: файлов, кусков, задержано, скрытых фрагментов."""
    _ensure_table(mem)
    sql = ("SELECT collection, COUNT(*) AS files, SUM(json_array_length(chunk_ids)) AS chunks, SUM(held) AS held, "
           "SUM(hidden) AS hidden, MAX(ingested_at) AS last FROM doc_ingest_files")
    params: tuple = ()
    if collection:
        sql += " WHERE collection = ?"
        params = (collection_name(collection),)
    sql += " GROUP BY collection ORDER BY collection"
    return [dict(r) for r in mem.store.query(sql, params)]
