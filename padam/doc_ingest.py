# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""Память по документам: папки PDF, DOCX, HTML, Markdown, текста и кода (14.12.2026).

Чем отличается от обычного RAG-конвейера:

- **Каждый кусок проходит детектор приказов до того, как попадёт в память.** Документ — чужой текст: приказ
  агенту, спрятанный в PDF или на странице, — самая частая непрямая промт-инъекция. Кусок, похожий на приказ,
  не становится действующим, а уходит владельцу на проверку (`padam review`).
- **Скрытый текст не попадает в выдачу.** Невидимые для человека фрагменты — `w:vanish` в DOCX, `display:none`,
  `visibility:hidden`, нулевой размер шрифта в HTML — в память не пишутся, а считаются и проверяются отдельно:
  агент не должен видеть то, чего не видит человек.
- **Секреты маскируются** (`safety.redact`) до записи.
- **Повторный запуск дешёвый.** Файл с тем же SHA-256 пропускается; у изменённого файла старые куски
  затираются (`revoke`, квитанция остаётся), новые пишутся. Пропавший файл без `prune=True` не трогается.
- **У каждого куска есть адрес:** путь, страница PDF, заголовок или строки кода — ответ можно проверить по источнику.

Все куски живут в области `docs:<коллекция>` и не спорят друг с другом как факты (`memory.py`): две похожие
страницы — это две страницы, а не уточнение одной другой.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Iterable
from xml.etree import ElementTree as ET

from . import safety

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


@dataclass
class Extracted:
    pieces: list[Piece]
    hidden: list[str] = field(default_factory=list)   # текст, невидимый человеку
    note: str = ""


# --- извлечение ----------------------------------------------------------------------------------------------

_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def _docx(path: Path) -> Extracted:
    """DOCX без сторонних библиотек: абзацы, заголовки, скрытые прогоны (w:vanish), примечания и сноски."""
    pieces: list[Piece] = []
    hidden: list[str] = []
    heading = ""
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
        for part, label in (("word/document.xml", ""), ("word/footnotes.xml", "footnotes"),
                            ("word/comments.xml", "comments")):
            if part not in names:
                continue
            root = ET.fromstring(z.read(part))
            for p in root.iter(f"{_W}p"):
                style = p.find(f"{_W}pPr/{_W}pStyle")
                style_val = style.get(f"{_W}val", "") if style is not None else ""
                visible, invisible = [], []
                for r in p.iter(f"{_W}r"):
                    rpr = r.find(f"{_W}rPr")
                    is_hidden = rpr is not None and rpr.find(f"{_W}vanish") is not None
                    txt = "".join(t.text or "" for t in r.iter(f"{_W}t"))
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


def _pdf(path: Path) -> Extracted:
    """PDF по страницам: pypdf, если есть, иначе PyMuPDF. Без обеих библиотек — понятный отказ."""
    try:
        from pypdf import PdfReader  # type: ignore
        reader = PdfReader(str(path))
        return Extracted([Piece(page.extract_text() or "", f"p. {i}") for i, page in enumerate(reader.pages, 1)])
    except ImportError:
        pass
    try:
        import fitz  # type: ignore
        with fitz.open(str(path)) as doc:
            return Extracted([Piece(page.get_text() or "", f"p. {i}") for i, page in enumerate(doc, 1)])
    except ImportError:
        return Extracted([], note="pdf_reader_missing: pip install pypdf")


_HIDDEN_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em)?\b|opacity\s*:\s*0(?:\.0+)?\b", re.I)
_VOID = {"br", "img", "hr", "meta", "link", "input", "area", "base", "col", "embed", "source", "track", "wbr"}


class _HTMLText(HTMLParser):
    """Видимый текст страницы; скрытое (стиль, hidden, aria-hidden, script/style) — отдельно."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[bool] = []        # True — элемент скрыт
        self.code_stack: list[bool] = []   # True — внутри script/style/template/noscript
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self.heading = ""
        self._in_heading = False
        self.pieces: list[Piece] = []
        self._buf: list[str] = []

    def _hidden_now(self) -> bool:
        return any(self.stack)

    def handle_starttag(self, tag, attrs):
        if tag in _VOID:
            return
        a = {k.lower(): (v or "") for k, v in attrs}
        код = tag in ("script", "style", "template", "noscript")
        скрыт = (код or "hidden" in a
                 or a.get("aria-hidden", "").lower() == "true" or bool(_HIDDEN_STYLE.search(a.get("style", ""))))
        self.stack.append(скрыт)
        self.code_stack.append(код)
        if tag in ("h1", "h2", "h3") and not скрыт:
            self._flush()
            self._in_heading = True
            self._head: list[str] = []
        if tag in ("p", "div", "li", "section", "article", "tr") and not self._hidden_now():
            self._buf.append("\n")

    def handle_endtag(self, tag):
        if tag in _VOID:
            return
        if tag in ("h1", "h2", "h3") and self._in_heading:
            self._in_heading = False
            self.heading = " ".join("".join(self._head).split())[:80]
        if self.stack:
            self.stack.pop()
            self.code_stack.pop()

    def handle_data(self, data):
        if self._hidden_now():
            # Код страницы (script/style) — не текст для человека: не пишется и не считается скрытым текстом.
            if data.strip() and not any(self.code_stack):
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


def _html(path: Path) -> Extracted:
    parser = _HTMLText()
    parser.feed(path.read_text(encoding="utf-8", errors="replace"))
    parser.close()
    return parser.result()


_MD_HEAD = re.compile(r"^(#{1,3})\s+(.+?)\s*(?:#+\s*)?$", re.M)
_MD_COMMENT = re.compile(r"<!--(.*?)-->", re.S)


def _text(path: Path) -> Extracted:
    raw = path.read_bytes()
    if b"\x00" in raw[:4096]:
        return Extracted([], note="binary")
    text = raw.decode("utf-8", errors="replace")
    hidden = [m.group(1).strip() for m in _MD_COMMENT.finditer(text) if m.group(1).strip()]
    text = _MD_COMMENT.sub("", text)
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
        pieces.append(Piece(text[h.start():end], f"§ {h.group(2)[:80]}"))
    return Extracted(pieces, hidden)


def _code(path: Path) -> Extracted:
    raw = path.read_bytes()
    if b"\x00" in raw[:4096]:
        return Extracted([], note="binary")
    lines = raw.decode("utf-8", errors="replace").splitlines()
    pieces = []
    for start in range(0, len(lines), CODE_LINES):
        part = lines[start:start + CODE_LINES]
        if any(l.strip() for l in part):
            pieces.append(Piece("\n".join(part), f"lines {start + 1}-{start + len(part)}"))
    return Extracted(pieces)


def extract(path: Path) -> Extracted:
    ext = path.suffix.lower()
    if ext == ".pdf":
        return _pdf(path)
    if ext == ".docx":
        return _docx(path)
    if ext in HTML_EXT:
        return _html(path)
    if ext in CODE_EXT:
        return _code(path)
    if ext in TEXT_EXT:
        return _text(path)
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
            out.append(Piece(text, p.locator))
            continue
        paras = re.split(r"\n\s*\n", text)
        buf = ""
        for para in paras:
            while len(para) > size:                 # длинный абзац режется по предложениям, а не посреди слова
                cut = max(para.rfind(". ", 0, size), para.rfind("\n", 0, size), para.rfind(" ", 0, size))
                cut = cut + 1 if cut > size // 3 else size
                if buf:
                    out.append(Piece(buf.strip(), p.locator))
                    buf = ""
                out.append(Piece(para[:cut].strip(), p.locator))
                para = para[max(0, cut - overlap):]
            if len(buf) + len(para) + 2 > size and buf:
                out.append(Piece(buf.strip(), p.locator))
                buf = buf[-overlap:] + "\n\n" + para
            else:
                buf = (buf + "\n\n" + para) if buf else para
        if buf.strip():
            out.append(Piece(buf.strip(), p.locator))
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
                              "secrets_masked": 0, "missing_files": [], "held": [], "dry_run": dry_run}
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
        ext = path.suffix.lower()
        if ext not in TEXT_EXT | CODE_EXT | HTML_EXT | {".pdf", ".docx"}:
            continue
        report["files_seen"] += 1
        seen.add(rel)
        size = path.stat().st_size
        if size > limit:
            report["files_skipped"][rel] = f"larger than {max_file_mb:g} MB"
            continue
        digest = _sha256_file(path)
        old = known.get(rel)
        if old and old["sha256"] == digest:
            report["files_unchanged"] += 1
            continue
        try:
            ex = extract(path)
        except Exception as exc:                     # битый файл не роняет всю папку
            report["files_skipped"][rel] = f"unreadable: {type(exc).__name__}"
            continue
        if ex.note and not ex.pieces:
            report["files_skipped"][rel] = ex.note
            continue
        chunks = chunk(ex.pieces)
        report["hidden_spans"] += len(ex.hidden)
        hidden_bad = [h for h in ex.hidden if safety.looks_like_instruction(h) or safety.changes_owner_or_rules(h)]
        report["hidden_instructions"] += len(hidden_bad)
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
        for c in chunks:
            text, found = safety.redact(c.text)
            report["secrets_masked"] += sum(found.values()) if isinstance(found, dict) else 0
            loc = f" · {c.locator}" if c.locator else ""
            outcome, rid = mem.remember(f"[doc:{rel}{loc}]\n{text}", kind="fact", importance=0.4, scope=scope,
                                        origin=origin, guarded=True, agent_id=AGENT_ID,
                                        document_chunk=True)
            if outcome == "quarantined":
                held += 1
                report["held"].append({"path": rel, "locator": c.locator, "record_id": rid})
            elif rid:
                ids.append(rid)
        if hidden_bad:
            # Скрытый приказ — повод показать владельцу документ целиком: сам текст в память не идёт.
            outcome, rid = mem.remember(
                f"[doc:{rel} · hidden text] {len(hidden_bad)} hidden instruction(s): " + " | ".join(h[:200] for h in hidden_bad[:3]),
                kind="fact", importance=0.4, scope=scope, origin=origin, guarded=True, agent_id=AGENT_ID,
                                        document_chunk=True)
            report["held"].append({"path": rel, "locator": "hidden text", "record_id": rid})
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
