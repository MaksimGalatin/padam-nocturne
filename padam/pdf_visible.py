# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Что на странице PDF видит человек, а что — только программа (16.12.2026).

Извлечение текста из PDF возвращает всё, что есть в потоке рисования: и текст в невидимом режиме, и белый по белому,
и закрытый прямоугольником, и лежащий за краем листа. Для памяти агента это готовый тайник для приказа. Модуль
проходит команды страницы (и вложенных форм), ведёт состояние рисования и делит текст на видимый и скрытый. Делит
сам поток: скрытые команды показа вынимаются, а извлечение остаётся за pypdf.

Скрытым считается текст:
- в режиме 3 (не рисуется) или 7 (только обрезка, после которой ничего не нарисовано);
- цвета фона под ним (страница белая, пока её не закрасили), прозрачный (ca/CA меньше 0,1);
- закрытый сверху непрозрачным прямоугольником или картинкой;
- меньше 1,5 пункта, целиком за краем листа или за границей обрезки;
- в слое, который выключен по умолчанию (optional content).

Скан с распознанным текстом — законный случай: страница-картинка, а поверх невидимый текст. Если картинка занимает
не меньше половины листа и другого видимого текста почти нет, такой текст остаётся, а страница помечается (`ocr`):
сверить его с картинкой модуль не может.

Фигуры, линии и обрезки считаются точно (кривые — по точкам). Чего модуль не видит: шрифт, у которого буквы
нарисованы одни, а в таблице записаны другие; цвет градиента, узора и картинки — текст поверх них остаётся видимым.
Ширины букв берутся из шрифта, а где таблицы нет — оцениваются.

Запускается в отдельном процессе разбора (`doc_ingest._PDF_WORKER`) по пути к файлу, поэтому ничего из padam не
импортирует. Ошибка разбора — исключение: страница тогда уходит владельцу на проверку целиком.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Callable

MIN_FONT_PT = 1.5
MIN_OPACITY = 0.1
COLOR_TOLERANCE = 16
MAX_OPERATIONS = 2_000_000      # команд на страницу вместе с формами
MAX_FORMS = 2_000
MAX_DEPTH = 12
MAX_COMPARISONS = 30_000_000
SCAN_IMAGE_SHARE = 0.5
SCAN_VISIBLE_SHARE = 0.2

_SHOW = {b"Tj", b"TJ", b"'", b'"'}
_FILL = {b"f", b"F", b"f*", b"B", b"B*", b"b", b"b*"}
_PAINT_END = _FILL | {b"S", b"s", b"n"}
_IDENTITY = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
WHITE = (255, 255, 255)
Box = tuple[float, float, float, float]


class TooComplex(Exception):
    """Страница больше пределов разбора: судить о видимости нельзя."""


def _mul(a, b):
    return (a[0] * b[0] + a[1] * b[2], a[0] * b[1] + a[1] * b[3],
            a[2] * b[0] + a[3] * b[2], a[2] * b[1] + a[3] * b[3],
            a[4] * b[0] + a[5] * b[2] + b[4], a[4] * b[1] + a[5] * b[3] + b[5])


def _pt(m, x: float, y: float) -> tuple[float, float]:
    return m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5]


def _bbox(points) -> Box:
    xs, ys = [p[0] for p in points], [p[1] for p in points]
    return min(xs), min(ys), max(xs), max(ys)


def _meet(a: Box, b: Box) -> Box:
    return max(a[0], b[0]), max(a[1], b[1]), min(a[2], b[2]), min(a[3], b[3])


def _apart(a: Box, b: Box, gap: float = 0.0) -> bool:
    return a[2] < b[0] - gap or a[0] > b[2] + gap or a[3] < b[1] - gap or a[1] > b[3] + gap


def _inside(b: Box, p) -> bool:
    return b[0] <= p[0] <= b[2] and b[1] <= p[1] <= b[3]


def _in_shape(shape: tuple, even_odd: bool, x: float, y: float) -> bool:
    """Точка внутри фигуры из замкнутых ломаных: правило чётности или ненулевого обхода."""
    winding = crossings = 0
    for poly in shape:
        x0, y0 = poly[-1]
        for x1, y1 in poly:
            if (y0 <= y) != (y1 <= y) and x < (x1 - x0) * (y - y0) / (y1 - y0) + x0:
                crossings += 1
                winding += 1 if y1 > y0 else -1
            x0, y0 = x1, y1
    return bool(crossings % 2 if even_odd else winding)


def _num(v: Any, default: float = 0.0) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def _obj(v: Any) -> Any:
    return v.get_object() if hasattr(v, "get_object") else v


def _get(d: Any, key: str) -> Any:
    d = _obj(d)
    return _obj(d.get(key)) if hasattr(d, "get") else None


def _byte(x: float) -> int:
    return max(0, min(255, round(x * 255)))


def _rgb(parts: list[float]) -> tuple[int, int, int] | None:
    """Цвет по числу составляющих: 1 — серый, 3 — RGB, 4 — CMYK."""
    if len(parts) == 1:
        return (_byte(parts[0]),) * 3
    if len(parts) == 3:
        return _byte(parts[0]), _byte(parts[1]), _byte(parts[2])
    if len(parts) == 4:
        c, m, y, k = parts
        return _byte(1 - min(1.0, c + k)), _byte(1 - min(1.0, m + k)), _byte(1 - min(1.0, y + k))
    return None


def _same(a, b) -> bool:
    return all(abs(x - y) <= COLOR_TOLERANCE for x, y in zip(a, b))


@dataclass
class _State:
    ctm: tuple = _IDENTITY
    fill: Any = (0, 0, 0)          # (r, g, b) или None — цвет неизвестен
    stroke: Any = (0, 0, 0)
    fill_space: str = "gray"
    stroke_space: str = "gray"
    ca: float = 1.0
    ca_stroke: float = 1.0
    plain: bool = True             # обычное наложение, без маски
    group_alpha: float = 1.0       # прозрачность группы, внутри которой рисуем
    group_plain: bool = True
    clip: Box = (-1e9, -1e9, 1e9, 1e9)
    clip_shapes: tuple = ()        # обрезки сложнее прямоугольника: (фигура, правило)
    clip_exact: bool = True        # False — обрезка по буквам: её форма неизвестна
    width: float = 1.0
    font: Any = None
    size: float = 0.0
    mode: int = 0
    leading: float = 0.0
    rise: float = 0.0
    stretch: float = 1.0
    char_space: float = 0.0
    word_space: float = 0.0
    clip_shows: tuple = ()         # показы в режиме 7, ждущие заливки


@dataclass
class _Show:
    node: "_Node"
    index: int
    seq: int
    points: tuple                  # вдоль строки: цвет фона
    edges: tuple                   # края букв: закрыто ли сверху
    box: Box
    color: Any
    reason: str = ""
    weight: int = 0


@dataclass
class _Paint:
    seq: int
    box: Box
    color: Any                     # None — неизвестный
    covers: bool
    image: bool = False
    shape: tuple | None = None     # None — сам прямоугольник `box`
    even_odd: bool = False
    clips: tuple = ()

    def has(self, p) -> bool:
        return (_inside(self.box, p) and (self.shape is None or _in_shape(self.shape, self.even_odd, *p))
                and all(_in_shape(c, eo, *p) for c, eo in self.clips))


@dataclass
class _Node:
    """Страница или одно применение формы: свои команды, свои ресурсы."""
    source: Any
    operations: list
    resources: Any
    forms: dict[int, "_Node"] = field(default_factory=dict)
    shows: dict[int, _Show] = field(default_factory=dict)


class PageView:
    """Разбор одной страницы. После `classify()` у каждого показа текста есть причина скрытости или пустая строка."""

    def __init__(self, page: Any, reader: Any) -> None:
        self.page, self.reader = page, reader
        self.seq = self.operations = self.forms = self.weight = 0
        self.shows: list[_Show] = []
        self.paints: list[_Paint] = []
        self._parsed: dict[int, list] = {}
        self._widths: dict[int, Callable[[int], float]] = {}
        self._alive: list = []
        media = self._page_box("mediabox", (0.0, 0.0, 612.0, 792.0))
        self.box = _meet(media, self._page_box("cropbox", media))
        if self.box[0] >= self.box[2] or self.box[1] >= self.box[3]:
            self.box = media
        self.unit = _num(page.get("/UserUnit", 1), 1.0) or 1.0
        self.off = self._hidden_layers()
        self.root = self._node(page, _obj(page.get("/Contents")), self._inherited("/Resources"))
        state = _State(clip=self.box)
        self._walk(self.root, state, 0, False)
        self.classify()

    # --- подготовка -----------------------------------------------------------------------------------------

    def _page_box(self, name: str, default: Box) -> Box:
        try:
            b = [float(v) for v in getattr(self.page, name)]
            return min(b[0], b[2]), min(b[1], b[3]), max(b[0], b[2]), max(b[1], b[3])
        except Exception:
            return default

    def _inherited(self, key: str) -> Any:
        d, hops = self.page, 0
        while d is not None and hops < 50:
            if d.get(key) is not None:
                return _obj(d.get(key))
            d, hops = _obj(d.get("/Parent")), hops + 1
        return None

    @staticmethod
    def _ref(v: Any) -> Any:
        return (v.idnum, v.generation) if hasattr(v, "idnum") else None

    def _hidden_layers(self) -> set:
        """Слои, выключенные при открытии документа."""
        props = _get(self.reader.trailer.get("/Root"), "/OCProperties")
        if props is None:
            return set()
        d = _get(props, "/D") or {}
        off = {self._ref(x) for x in (_get(d, "/OFF") or [])}
        if str(_get(d, "/BaseState") or "/ON") == "/OFF":
            off |= {self._ref(x) for x in (_get(props, "/OCGs") or [])}
            off -= {self._ref(x) for x in (_get(d, "/ON") or [])}
        off.discard(None)
        return off

    def _layer_off(self, raw: Any) -> bool:
        """Группа слоя или набор групп (OCMD, правило AnyOn) выключены."""
        if not self.off or raw is None:
            return False
        if self._ref(raw) in self.off:
            return True
        d = _obj(raw)
        groups = d.raw_get("/OCGs") if hasattr(d, "raw_get") and "/OCGs" in d else None
        if groups is None:
            return False
        items = [groups] if self._ref(groups) and not isinstance(_obj(groups), list) else list(_obj(groups))
        refs = [self._ref(g) for g in items]
        policy = str(_get(d, "/P") or "/AnyOn")
        offs = [r in self.off for r in refs]
        if not offs:
            return False
        return {"/AllOn": any(offs), "/AnyOff": not any(offs), "/AllOff": not all(offs)}.get(policy, all(offs))

    def _node(self, source: Any, content: Any, resources: Any) -> _Node:
        from pypdf.generic import ContentStream
        key = id(content)
        ops = self._parsed.get(key)
        if ops is None:
            ops = list(ContentStream(content, self.reader, "bytes").operations) if content is not None else []
            self._parsed[key] = ops
            self._alive.append(content)                    # id() верен, пока объект жив
        self.operations += len(ops)
        if self.operations > MAX_OPERATIONS:
            raise TooComplex("operations")
        return _Node(source, ops, resources)

    # --- цвет -----------------------------------------------------------------------------------------------

    def _space(self, name: str, res: Any) -> str:
        """gray / rgb / cmyk — понятный цвет; tint — краска (0 = бумага); other — неизвестный."""
        simple = {"/DeviceGray": "gray", "/G": "gray", "/CalGray": "gray", "/DeviceRGB": "rgb", "/RGB": "rgb",
                  "/CalRGB": "rgb", "/DeviceCMYK": "cmyk", "/CMYK": "cmyk"}
        if name in simple:
            return simple[name]
        cs = _get(_get(res, "/ColorSpace"), name)
        if isinstance(cs, str):
            return simple.get(str(cs), "other")
        if isinstance(cs, list) and cs:
            kind = str(_obj(cs[0]))
            if kind in simple:
                return simple[kind]
            if kind == "/ICCBased" and len(cs) > 1:
                return {1: "gray", 3: "rgb", 4: "cmyk"}.get(int(_num(_get(cs[1], "/N"))), "other")
            if kind in ("/Separation", "/DeviceN"):
                return "tint"
        return "other"

    @staticmethod
    def _color(space: str, args: list) -> Any:
        if any(isinstance(a, str) for a in args):          # узор
            return None
        parts = [_num(a) for a in args]
        if space == "tint":
            return WHITE if parts and all(p <= 0.02 for p in parts) else None
        return _rgb(parts) if len(parts) == {"gray": 1, "rgb": 3, "cmyk": 4}.get(space, -1) else None

    # --- проход ---------------------------------------------------------------------------------------------

    def _paint(self, st: _State, box: Box, color: Any, covers: bool, image: bool = False, shape: tuple | None = None,
               even_odd: bool = False, alpha: float | None = None) -> None:
        box = _meet(box, st.clip)
        alpha = (st.ca if alpha is None else alpha) * st.group_alpha
        for show in st.clip_shows:
            # Буквы-обрезка видны, только если залили именно их место; цвет букв — цвет этой заливки.
            if show.reason in ("clip only", "") and alpha >= MIN_OPACITY and not _apart(box, show.box):
                show.reason, show.color, show.seq = "", color, self.seq
        if box[2] - box[0] < 0.5 or box[3] - box[1] < 0.5 or alpha < 0.02:
            return
        self.weight += 1 + (sum(map(len, shape)) if shape else 0) + sum(len(q) for c, _ in st.clip_shapes for q in c)
        solid = alpha >= 0.98 and st.plain and st.group_plain and st.clip_exact
        self.paints.append(_Paint(self.seq, box, color if solid else None, covers and solid and (image or color is not None),
                                  image, shape, even_odd, st.clip_shapes))

    def _stroke(self, st: _State, lines: list, color: Any) -> None:
        """Линия — тоже закраска: плашку под заголовком часто рисуют одним толстым отрезком."""
        m = st.ctm
        half = abs(st.width) * abs(m[0] * m[3] - m[1] * m[2]) ** 0.5 / 2
        if half < 0.75:
            return
        for poly in lines:
            for (x0, y0), (x1, y1) in zip(poly, poly[1:]):
                d = ((x1 - x0) ** 2 + (y1 - y0) ** 2) ** 0.5
                if d < 1e-6:
                    continue
                nx, ny = (y0 - y1) / d * half, (x1 - x0) / d * half
                quad = ((x0 + nx, y0 + ny), (x1 + nx, y1 + ny), (x1 - nx, y1 - ny), (x0 - nx, y0 - ny))
                straight = abs(x0 - x1) < 1e-3 or abs(y0 - y1) < 1e-3
                self._paint(st, _bbox(quad), color, True, shape=None if straight else (quad,), alpha=st.ca_stroke)

    def _font_scale(self, font: Any) -> float:
        """У Type3 единица шрифта своя: размер считается через FontMatrix, у остальных — 1/1000."""
        if str(_get(font, "/Subtype")) != "/Type3":
            return 1.0
        m = _get(font, "/FontMatrix")
        box = _get(font, "/FontBBox")
        try:
            h = abs(float(_obj(box[3])) - float(_obj(box[1]))) * abs(float(_obj(m[3])))
            return h if h > 0 else 0.0
        except Exception:
            return 0.0                                     # размер неизвестен

    def _width_of(self, font: Any) -> Callable[[int], float]:
        """Ширина знака в долях кегля по таблице шрифта; чего в таблице нет — 0,5."""
        got = self._widths.get(id(font))
        if got is not None:
            return got
        table: dict[int, float] = {}
        default = 0.5
        try:
            unit = 0.001
            if str(_get(font, "/Subtype")) == "/Type0":
                # Код равен номеру знака только при Identity-H; у других кодировок таблица не подходит.
                if str(_get(font, "/Encoding")) in ("/Identity-H", "/Identity-V"):
                    inner = _obj(_get(font, "/DescendantFonts")[0])
                    default = _num(_get(inner, "/DW"), 1000.0) * unit if _get(inner, "/DW") is not None else 1.0
                    w = [_obj(x) for x in (_get(inner, "/W") or [])]
                    i = 0
                    while i + 1 < len(w) and len(table) < 70_000:
                        first = int(_num(w[i]))
                        if isinstance(w[i + 1], list):
                            for k, x in enumerate(w[i + 1]):
                                table[first + k] = _num(_obj(x)) * unit
                            i += 2
                        else:
                            if i + 2 >= len(w):
                                break
                            for c in range(first, min(int(_num(w[i + 1])), first + 65_535) + 1):
                                table[c] = _num(w[i + 2]) * unit
                            i += 3
            else:
                if str(_get(font, "/Subtype")) == "/Type3":
                    unit = abs(_num(_obj(_get(font, "/FontMatrix")[0]), 0.001))
                first = int(_num(_get(font, "/FirstChar")))
                table = {first + k: _num(_obj(x)) * unit for k, x in enumerate(_get(font, "/Widths") or [])}
        except Exception:
            table, default = {}, 0.5
        got = lambda code, t=table, d=default: t.get(code, d)      # noqa: E731
        self._widths[id(font)] = got
        self._alive.append(font)
        return got

    def _show(self, node: _Node, i: int, args: list, st: _State, tm: tuple, start: tuple, layer_off: bool) -> tuple:
        raw = args[-1] if args else ""
        items = raw if isinstance(raw, list) else [raw]
        wide = 2 if str(_get(st.font, "/Subtype")) == "/Type0" else 1
        glyphs, spaces, kern, ink, em = 0, 0, 0.0, False, 0.0
        width_of = self._width_of(st.font)
        for it in items:
            if isinstance(it, (str, bytes)):
                glyphs += len(it) // wide
                codes = it.encode("latin-1", "replace") if isinstance(it, str) else bytes(it)
                em += sum(width_of(codes[k] if wide == 1 else codes[k] << 8 | codes[k + 1])
                          for k in range(0, len(codes) - wide + 1, wide))
                spaces += 0 if wide == 2 else (it.count(" ") if isinstance(it, str) else it.count(b" "))
                ink = ink or bool(str(it).strip() if isinstance(it, str) else bytes(it).strip(b"\x00 \t\r\n"))
            else:
                kern -= _num(it) / 1000
        advance = ((em + kern) * st.size + glyphs * st.char_space + spaces * st.word_space) * st.stretch
        full = _mul(tm, st.ctm)
        if ink:
            scale = self._font_scale(st.font)
            height = abs(st.size) * (scale or 1.0) * (full[2] ** 2 + full[3] ** 2) ** 0.5 * self.unit
            width = abs(st.size) * (scale or 1.0) * abs(st.stretch) * (full[0] ** 2 + full[1] ** 2) ** 0.5 * self.unit
            y = st.rise + 0.3 * st.size
            first = _pt(_mul(start, st.ctm), 0, y)
            # Пять точек вдоль строки — фон; они же у нижнего и верхнего края букв — закрыто ли целиком.
            line = tuple(_pt(full, advance * k, y) for k in (0.0, 0.24, 0.48, 0.72, 0.95))
            edges = tuple(_pt(full, advance * k, st.rise + h * st.size)
                          for k in (0.0, 0.24, 0.48, 0.72, 0.95) for h in (-0.2, 0.7))
            box = _bbox([first, _pt(full, advance, y), _pt(full, 0, st.rise - 0.3 * st.size),
                         _pt(full, 0, st.rise + st.size)])
            mode = st.mode % 4
            color, alpha = (st.stroke, st.ca_stroke) if mode == 1 else (st.fill, st.ca)
            if mode == 2:
                alpha = max(st.ca, st.ca_stroke)
                if st.fill is None or st.stroke is None or not _same(st.fill, st.stroke):
                    color = None
            reason = ""
            if layer_off:
                reason = "hidden layer"
            elif st.mode == 3:
                reason = "invisible"
            elif st.mode == 7:
                reason = "clip only"
            elif alpha * st.group_alpha < MIN_OPACITY:
                reason = "transparent"
            elif scale and (height < MIN_FONT_PT or width < MIN_FONT_PT / 4):
                reason = "tiny"
            elif _apart(box, self.box, 1.0):
                reason = "off the page"
            elif _apart(box, st.clip, 1.0):
                reason = "clipped"
            show = _Show(node, i, self.seq, (first,) + line, edges, box, color, reason, glyphs)
            node.shows[i] = show
            self.shows.append(show)
            if mode in (1, 2) and not layer_off:
                # Широкая обводка букв — фон для таких же букв, положенных поверх (заголовок с каймой).
                m = st.ctm
                if abs(st.width) * abs(m[0] * m[3] - m[1] * m[2]) ** 0.5 >= 1.5:
                    self._paint(st, box, st.stroke, False, alpha=st.ca_stroke)
            if st.mode >= 4:                               # дальше рисуют только внутри букв
                st.clip_exact = False
            if st.mode == 7:
                st.clip_shows = st.clip_shows + (show,)
        return _mul((1, 0, 0, 1, advance, 0), tm)

    def _walk(self, node: _Node, st: _State, depth: int, layer_off: bool) -> None:
        stack: list[_State] = []
        tm = line = _IDENTITY
        path: list[list] = []                              # ломаные в координатах листа
        closed: list[bool] = []
        pen = (0.0, 0.0)
        clip_next: bytes = b""
        marked: list[bool] = []
        res = node.resources

        for i, (args, op) in enumerate(node.operations):
            self.seq += 1
            off = layer_off or any(marked)
            if op == b"q":
                stack.append(replace(st))
            elif op == b"Q":
                if stack:
                    st = stack.pop()
            elif op == b"cm" and len(args) >= 6:
                st.ctm = _mul(tuple(_num(a) for a in args[:6]), st.ctm)
            elif op == b"BT":
                tm = line = _IDENTITY
            elif op == b"Tf" and len(args) >= 2:
                st.font, st.size = _get(_get(res, "/Font"), str(args[0])), _num(args[1])
            elif op == b"Tr" and args:
                st.mode = int(_num(args[0]))
            elif op == b"TL" and args:
                st.leading = _num(args[0])
            elif op == b"Tc" and args:
                st.char_space = _num(args[0])
            elif op == b"Tw" and args:
                st.word_space = _num(args[0])
            elif op == b"Ts" and args:
                st.rise = _num(args[0])
            elif op == b"Tz" and args:
                st.stretch = _num(args[0], 100.0) / 100
            elif op == b"Tm" and len(args) >= 6:
                tm = line = tuple(_num(a) for a in args[:6])
            elif op in (b"Td", b"TD") and len(args) >= 2:
                if op == b"TD":
                    st.leading = -_num(args[1])
                tm = line = _mul((1, 0, 0, 1, _num(args[0]), _num(args[1])), line)
            elif op == b"T*":
                tm = line = _mul((1, 0, 0, 1, 0, -st.leading), line)
            elif op in _SHOW:
                if op == b'"' and len(args) >= 3:
                    st.word_space, st.char_space = _num(args[0]), _num(args[1])
                if op in (b"'", b'"'):
                    tm = line = _mul((1, 0, 0, 1, 0, -st.leading), line)
                tm = self._show(node, i, args, st, tm, line, off)
            elif op in (b"g", b"rg", b"k"):
                st.fill_space = {b"g": "gray", b"rg": "rgb", b"k": "cmyk"}[op]
                st.fill = self._color(st.fill_space, args)
            elif op in (b"G", b"RG", b"K"):
                st.stroke_space = {b"G": "gray", b"RG": "rgb", b"K": "cmyk"}[op]
                st.stroke = self._color(st.stroke_space, args)
            elif op == b"cs" and args:
                st.fill_space = self._space(str(args[0]), res)
                st.fill = (0, 0, 0) if st.fill_space in ("gray", "rgb", "cmyk") else None
            elif op == b"CS" and args:
                st.stroke_space = self._space(str(args[0]), res)
                st.stroke = (0, 0, 0) if st.stroke_space in ("gray", "rgb", "cmyk") else None
            elif op in (b"sc", b"scn"):
                st.fill = self._color(st.fill_space, args)
            elif op in (b"SC", b"SCN"):
                st.stroke = self._color(st.stroke_space, args)
            elif op == b"gs" and args:
                g = _get(_get(res, "/ExtGState"), str(args[0]))
                if g is not None:
                    if _get(g, "/ca") is not None:
                        st.ca = _num(_get(g, "/ca"), 1.0)
                    if _get(g, "/CA") is not None:
                        st.ca_stroke = _num(_get(g, "/CA"), 1.0)
                    mode, mask = _get(g, "/BM"), _get(g, "/SMask")
                    if mode is not None or mask is not None:
                        names = [str(_obj(x)) for x in mode] if isinstance(mode, list) else [str(mode or "/Normal")]
                        st.plain = names[:1] in (["/Normal"], ["/Compatible"]) and str(mask or "/None") == "/None"
                    f = _get(g, "/Font")
                    if isinstance(f, list) and len(f) == 2:
                        st.font, st.size = _obj(f[0]), _num(_obj(f[1]))
            elif op == b"re" and len(args) >= 4:
                x, y, w, h = (_num(a) for a in args[:4])
                path.append([_pt(st.ctm, x, y), _pt(st.ctm, x + w, y), _pt(st.ctm, x + w, y + h), _pt(st.ctm, x, y + h),
                             _pt(st.ctm, x, y)])
                closed.append(True)
                pen = (x, y)
            elif op == b"m" and len(args) >= 2:
                pen = (_num(args[0]), _num(args[1]))
                path.append([_pt(st.ctm, *pen)])
                closed.append(False)
            elif op in (b"l", b"c", b"v", b"y") and path:
                if closed[-1]:                             # после h путь продолжается от начала фигуры
                    path.append([path[-1][0]])
                    closed.append(False)
                v = [_num(a) for a in args]
                if op == b"l" and len(v) >= 2:
                    pen = (v[0], v[1])
                    path[-1].append(_pt(st.ctm, *pen))
                elif op != b"l" and len(v) >= (6 if op == b"c" else 4):
                    p0 = pen
                    p1 = p0 if op == b"v" else (v[0], v[1])
                    p3 = (v[-2], v[-1]) if op != b"c" else (v[4], v[5])
                    p2 = p3 if op == b"y" else ((v[0], v[1]) if op == b"v" else (v[2], v[3]))
                    for k in range(1, 7):
                        t, u = k / 6, 1 - k / 6
                        q = [u ** 3 * p0[z] + 3 * u * u * t * p1[z] + 3 * u * t * t * p2[z] + t ** 3 * p3[z] for z in (0, 1)]
                        path[-1].append(_pt(st.ctm, *q))
                    pen = p3
            elif op == b"h" and path:
                closed[-1] = True
                if path[-1][0] != path[-1][-1]:
                    path[-1].append(path[-1][0])
            elif op == b"w" and args:
                st.width = _num(args[0], 1.0)
            elif op in (b"W", b"W*"):
                clip_next = op
            elif op in _PAINT_END:
                shape = tuple(tuple(q) for q in path if len(q) >= 3)
                if shape and op in _FILL and not off:
                    rect = len(shape) == 1 and self._is_rect(shape[0])
                    self._paint(st, _bbox([q for poly in shape for q in poly]), st.fill, True,
                                shape=None if rect else shape, even_odd=op.endswith(b"*"))
                if path and op in (b"S", b"s", b"B", b"B*", b"b", b"b*") and not off:
                    self._stroke(st, [q + [q[0]] if op in (b"s", b"b", b"b*") else q for q in path], st.stroke)
                if clip_next:
                    if shape:
                        st.clip = _meet(st.clip, _bbox([q for poly in shape for q in poly]))
                        if not (len(shape) == 1 and self._is_rect(shape[0])):
                            st.clip_shapes = st.clip_shapes + ((shape, clip_next == b"W*"),)
                    elif path:
                        st.clip = (0.0, 0.0, -1.0, -1.0)   # фигура без площади: дальше не видно ничего
                path, closed, clip_next = [], [], b""
            elif op == b"sh" and not off:
                self._paint(st, st.clip, None, False)
            elif op == b"INLINE IMAGE" and not off:
                self._paint(st, _bbox([_pt(st.ctm, x, y) for x in (0, 1) for y in (0, 1)]), None, False, True)
            elif op in (b"BDC", b"BMC"):
                hidden = False
                if op == b"BDC" and len(args) >= 2 and str(args[0]) == "/OC":
                    props = _get(res, "/Properties")
                    name = str(args[1])
                    if props is not None and name in props:
                        hidden = self._layer_off(props.raw_get(name))
                marked.append(hidden)
            elif op == b"EMC":
                if marked:
                    marked.pop()
            elif op == b"Do" and args:
                self._do(node, i, str(args[0]), st, depth, off)

    @staticmethod
    def _is_rect(poly: tuple) -> bool:
        q = poly[:-1] if len(poly) == 5 and poly[0] == poly[-1] else poly
        if len(q) != 4:
            return False
        b = _bbox(q)
        return all((abs(x - b[0]) < 0.01 or abs(x - b[2]) < 0.01) and (abs(y - b[1]) < 0.01 or abs(y - b[3]) < 0.01)
                   for x, y in q) and len({(abs(x - b[0]) < 0.01, abs(y - b[1]) < 0.01) for x, y in q}) == 4

    def _do(self, node: _Node, i: int, name: str, st: _State, depth: int, off: bool) -> None:
        x = _get(_get(node.resources, "/XObject"), name)
        if x is None:
            return
        off = off or self._layer_off(x.raw_get("/OC") if hasattr(x, "raw_get") and "/OC" in x else None)
        kind = str(_get(x, "/Subtype"))
        if kind == "/Image":
            if not off:
                solid = all(_get(x, k) is None for k in ("/SMask", "/Mask")) and not bool(
                    getattr(_get(x, "/ImageMask"), "value", _get(x, "/ImageMask") or False))
                m = st.ctm
                quad = (_pt(m, 0, 0), _pt(m, 1, 0), _pt(m, 1, 1), _pt(m, 0, 1))
                self._paint(st, _bbox(quad), None, solid, True, shape=None if self._is_rect(quad) else (quad,))
            return
        if kind != "/Form":
            return
        self.forms += 1
        if self.forms > MAX_FORMS or depth >= MAX_DEPTH:
            raise TooComplex("forms")
        inner = replace(st, clip_shows=())
        if str(_get(_get(x, "/Group"), "/S")) == "/Transparency":
            # Группа рисуется отдельно и кладётся на лист целиком: её прозрачность и наложение задаёт состояние снаружи.
            inner.group_alpha, inner.group_plain = st.group_alpha * st.ca, st.group_plain and st.plain
            inner.ca = inner.ca_stroke = 1.0
            inner.plain = True
        m = _get(x, "/Matrix")
        if isinstance(m, list) and len(m) == 6:
            inner.ctm = _mul(tuple(_num(_obj(v)) for v in m), st.ctm)
        b = _get(x, "/BBox")
        if isinstance(b, list) and len(b) == 4:
            v = [_num(_obj(k)) for k in b]
            c = inner.ctm
            quad = (_pt(c, v[0], v[1]), _pt(c, v[2], v[1]), _pt(c, v[2], v[3]), _pt(c, v[0], v[3]))
            inner.clip = _meet(inner.clip, _bbox(quad))
            if not self._is_rect(quad):
                inner.clip_shapes = inner.clip_shapes + (((quad,), False),)
        child = self._node(x, x, _get(x, "/Resources") or node.resources)
        node.forms[i] = child
        self._walk(child, inner, depth + 1, off)

    # --- решение --------------------------------------------------------------------------------------------

    def classify(self) -> None:
        if len(self.shows) * (len(self.paints) + self.weight // 8) > MAX_COMPARISONS:
            raise TooComplex("comparisons")
        self.ocr = False
        for s in self.shows:
            if s.reason:
                continue
            open_, image = list(s.edges), False            # части строки, которые ещё видно
            for p in self.paints:
                if p.seq > s.seq and p.covers:
                    left = [q for q in open_ if not p.has(q)]
                    image = image or (p.image and len(left) < len(open_))
                    open_ = left
                    if not open_:
                        break
            if not open_:
                s.reason = "under an image" if image else "covered"
                continue
            if s.color is None:
                continue
            same = True
            for q in s.points:
                below = next((p for p in reversed(self.paints) if p.seq < s.seq and p.has(q)), None)
                ground = WHITE if below is None else below.color
                if ground is None or not _same(s.color, ground):
                    same = False
                    break
            if same:
                s.reason = "background color"
        area = (self.box[2] - self.box[0]) * (self.box[3] - self.box[1])
        picture = max((((p.box[2] - p.box[0]) * (p.box[3] - p.box[1])) / area for p in self.paints if p.image),
                      default=0.0) if area > 0 else 0.0
        layer = [s for s in self.shows if s.reason in ("invisible", "under an image")]
        visible = sum(s.weight for s in self.shows if not s.reason)
        total = visible + sum(s.weight for s in layer)
        if layer and picture >= SCAN_IMAGE_SHARE and visible <= SCAN_VISIBLE_SHARE * total:
            self.ocr = True
            for s in layer:
                s.reason = ""

    @property
    def reasons(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for s in self.shows:
            if s.reason:
                out[s.reason] = out.get(s.reason, 0) + 1
        return out

    # --- извлечение -----------------------------------------------------------------------------------------

    def text(self, keep: Callable[[_Show], bool]) -> str:
        """Текст страницы, где показаны только команды, прошедшие `keep`; порядок и пробелы — от pypdf."""
        from pypdf import PageObject
        from pypdf.generic import DictionaryObject, NameObject
        page = PageObject(self.reader)
        for k, v in self.page.items():
            if k not in ("/Contents", "/Resources"):
                page[NameObject(k)] = v
        content, resources = self._filtered(self.root, keep)
        page[NameObject("/Resources")] = resources if resources is not None else DictionaryObject()
        page[NameObject("/Contents")] = content
        return page.extract_text() or ""

    def _filtered(self, node: _Node, keep) -> tuple[Any, Any]:
        from pypdf.generic import ContentStream, DictionaryObject, NameObject
        ops: list = []
        forms: dict[str, Any] = {}
        for i, (args, op) in enumerate(node.operations):
            show = node.shows.get(i)
            if show is not None and not keep(show):
                if op in (b"'", b'"'):
                    ops.append(([], b"T*"))
                continue
            child = node.forms.get(i)
            if child is not None:
                name = f"/PadamForm{i}"
                stream, res = self._filtered(child, keep)
                for k in ("/Matrix", "/BBox"):
                    if k in child.source:
                        stream[NameObject(k)] = child.source.raw_get(k)
                stream[NameObject("/Subtype")] = NameObject("/Form")
                if res is not None:
                    stream[NameObject("/Resources")] = res
                forms[name] = stream
                ops.append(([NameObject(name)], op))
                continue
            ops.append((args, op))
        out = ContentStream(None, self.reader)
        out.operations = ops
        resources = node.resources
        if forms and resources is not None:
            res = DictionaryObject(resources)
            x = DictionaryObject(_get(resources, "/XObject") or {})
            for name, stream in forms.items():
                x[NameObject(name)] = stream
            res[NameObject("/XObject")] = x
            resources = res
        return out, resources


def read_page(page: Any, reader: Any) -> dict[str, Any]:
    """{"text": видимый, "hidden": скрытый, "ocr": слой скана, "reasons": {причина: число}}."""
    view = PageView(page, reader)
    if not view.reasons:
        return {"text": page.extract_text() or "", "hidden": "", "ocr": view.ocr, "reasons": {}}
    return {"text": view.text(lambda s: not s.reason), "hidden": view.text(lambda s: bool(s.reason)).strip(),
            "ocr": view.ocr, "reasons": view.reasons}
