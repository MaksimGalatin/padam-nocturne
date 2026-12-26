# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Пересказ записи, которую владелец уже отклонил (16.12.2026).

Отпечаток ловит тот же текст, близость векторов — почти тот же. Пересказ («Our headquarters is in Lima since
December» после отклонённого «The office moved to Lima in December») не ловило ни то ни другое: у верных пересказов
косинус встроенного метода 0,0–0,7, у чужих фраз — до 0,88. Здесь сравниваются опоры утверждения: имена, числа, даты,
номера счетов и адреса кошельков, основы значимых слов. Имена приводятся к латинице, месяцы и дни недели — к числу,
поэтому опоры совпадают и между английским, русским, испанским и китайским.

Совпадением считается одно из трёх:
1. в новом тексте есть все опоры отклонённого, среди них число или дата, всего их не меньше двух, и есть общее имя
   или слово;
2. в нём тот же номер счёта или адрес кошелька, даже с отрицанием;
3. совпало не меньше 60 % веса опор и слов (опора весит 1, слово — 0,7), всего не меньше трёх; если опор у
   отклонённого нет, нужно 75 %.

Не совпадение: другое число или другое имя на том же месте («1200» вместо «900») и противоположный смысл (отрицание
есть только в одном из текстов) — исправленный факт должен проходить. Совпавшая запись не теряется, она ждёт владельца.
Пересказ без общих имён, чисел и слов по-прежнему не узнаётся.
"""
from __future__ import annotations

import os
import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache

MAX_REJECTED_CHARS = 600
MAX_SENTENCES = 60
SHARE = 0.6
SHARE_WITHOUT_ANCHORS = 0.75      # без имён, чисел и дат одних общих слов мало: нужно почти полное совпадение
_WORD_WEIGHT = 0.7

_MONTHS = {m: i + 1 for i, names in enumerate((
    "january jan январ enero 一月", "february feb феврал febrero 二月", "march mar март marzo 三月",
    "april apr апрел abril 四月", "may май мая mayo 五月", "june jun июн junio 六月", "july jul июл julio 七月",
    "august aug август agosto 八月", "september sep sept сентябр septiembre 九月", "october oct октябр octubre 十月",
    "november nov ноябр noviembre 十一月", "december dec декабр diciembre 十二月")) for m in names.split()}
_DAYS = {d: i + 1 for i, names in enumerate((
    "monday понедельник lunes 星期一 周一", "tuesday вторник martes 星期二 周二", "wednesday сред miercoles 星期三 周三",
    "thursday четверг jueves 星期四 周四", "friday пятниц viernes 星期五 周五", "saturday суббот sabado 星期六 周六",
    "sunday воскресен domingo 星期日 周日")) for d in names.split()}
_STOP = set("""a an and are as at be been by can could did do does for from had has have he her his i if in into is it its
just me my now of off on or our own per she should since so than that the their them there they this to up us use was we
were what when which who will with would you your about also after all any before but every each over then too very
в во и на с со к ко о об от до по из за для при что это эта этот эти как так уже ещё еще бы ли же мы вы он она они оно
его её ее их наш наша наше ваш быть был была было были есть тоже также каждый каждые
el la los las un una unos unas de del al y o en por para con su sus se es son fue ser esta este esto estos que lo le les
ya muy más mas como cada desde hasta""".split())
_NEGATION = re.compile(r"(?<!\w)(?:not|no|never|without|cannot|\w+n['’]t|neither|nor|не|нет|ни|никогда|без|нельзя|"
                       r"sin|nunca|jamás|ni)(?!\w)|不|没|無|无|未|别", re.I)
# Обороты со словом-отрицанием, которые смысла не меняют: ими нельзя «перевернуть» отклонённое.
_OPPOSITE = re.compile(r"(?<!\w)(?:not only|not just|no doubt|no matter|no problem|no question|without (?:a |any )?doubt|"
                       r"without fail|не только|без сомнени\w+|несомненно|не важно|неважно|no solo|sin duda|sin falta|no importa)(?!\w)"
                       r"|毫无疑问|无疑|不仅|不管", re.I)
_DATE = re.compile(r"(?<![\d.])(?:\d{4}[-./]\d{1,2}[-./]\d{1,2}|\d{1,2}[-./]\d{1,2}[-./]\d{2,4})(?!\d|\.\d)")
_WALLET = re.compile(r"(?<![0-9A-Za-z])(?:0x[0-9a-fA-F]{40}|[1-9A-HJ-NP-Za-km-z]{32,44}|[A-Z]{2}\d{2}[0-9A-Z]{11,30})(?![0-9A-Za-z])")
# Границы — по латинице и кириллице, а не по \w: в китайском число стоит вплотную к слову («端口是8443»).
_EDGE = r"0-9A-Za-zА-Яа-яЁё_"
_DOTTED = re.compile(rf"(?<![{_EDGE}.])v?\d+(?:\.\d+){{2,}}(?![{_EDGE}])")      # адрес сервера, номер версии
_ACCOUNT = re.compile(rf"(?<![{_EDGE}.,])\d(?:[ -]?\d){{7,25}}(?![{_EDGE}])")
_NUMBER = re.compile(rf"(?<![{_EDGE}.])\d{{1,3}}(?:[ ,]\d{{3}})+(?:\.\d+)?(?!\d)|(?<![{_EDGE}.])\d+(?:[.,]\d+)?")
_CJK_FUNCTION = re.compile(r"[在把了的是已就和也将被于从到个们]")
_CJK = re.compile(r"[\u4e00-\u9fff]+")
_WORD = re.compile(r"[^\W\d_]+(?:['’][^\W\d_]+)?", re.U)
_SENTENCE = re.compile(r"(?<=[.!?;])\s+|(?<=[。！？；])\s*|\n+")
_SUFFIX = re.compile(r"(?:ments?|ings?|ations?|ed|es|s)$")
_LATIN = dict(zip("абвгдеёжзийклмнопрстуфхцчшщъыьэюя",
                  ("a b v g d e e zh z i i k l m n o p r s t u f kh ts ch sh shch  y  e iu ia").split(" ")))


@dataclass(frozen=True)
class Claim:
    names: frozenset
    numbers: frozenset
    dates: frozenset
    accounts: frozenset
    words: frozenset
    negated: bool

    @property
    def anchors(self) -> frozenset:
        return self.names | self.numbers | self.dates | self.accounts


def _plain(w: str) -> str:
    w = "".join(c for c in unicodedata.normalize("NFKD", w.casefold().replace("й", "и")) if unicodedata.category(c) != "Mn")
    return "".join(_LATIN.get(c, c) for c in w)


def _key(w: str) -> str:
    """Основа слова: латиница без окончания, не длиннее пяти знаков — «Лиму» и «Lima» дают одно."""
    p = _plain(re.sub(r"['’]s$", "", w))
    cut = _SUFFIX.sub("", p)
    p = cut if len(cut) >= 3 else p
    cut = p.rstrip("aeiouy")
    return (cut if len(cut) >= 3 else p)[:5]


def _calendar(w: str) -> str | None:
    low = "".join(c for c in unicodedata.normalize("NFKD", w.casefold()) if unicodedata.category(c) != "Mn" or c == "\u0306")
    low = unicodedata.normalize("NFC", low)
    for table, tag in ((_MONTHS, "m"), (_DAYS, "d")):
        if low in table:
            return f"{tag}{table[low]}"
        if re.match(r"[а-я]", low):
            for stem, n in table.items():
                if len(stem) >= 4 and low.startswith(stem) and len(low) - len(stem) <= 4:
                    return f"{tag}{n}"
    return None


@lru_cache(maxsize=4096)
def claim(text: str) -> Claim:
    """Опоры одного утверждения."""
    t = unicodedata.normalize("NFKC", text)
    accounts = {re.sub(r"[ -]", "", m) for m in _WALLET.findall(t)}
    t = _WALLET.sub(" ", t)
    dates = set()
    for m in _DATE.findall(t):
        dates.add("date" + "-".join(sorted(re.split(r"[-./]", m), key=len, reverse=True)))
    t = _DATE.sub(" ", t)
    for m in re.findall(r"(?<!\d)(1[0-2]|0?[1-9])\s*月", t):
        dates.add(f"m{int(m)}")
    t = re.sub(r"(?<!\d)(?:1[0-2]|0?[1-9])\s*月", " ", t)
    accounts |= {re.sub(r"[ -]", "", m) for m in _ACCOUNT.findall(t)}
    t = _ACCOUNT.sub(" ", t)
    numbers = {"v" + m.lstrip("v") for m in _DOTTED.findall(t)}
    t = _DOTTED.sub(" ", t)
    for m in _NUMBER.findall(t):
        n = re.sub(r"(?<=\d)[ ,](?=\d{3}(?!\d))", "", m).replace(",", ".")
        n = n.rstrip("0").rstrip(".") if "." in n else n.lstrip("0") or "0"
        if len(n) > 1:
            numbers.add("n" + n)
    names, words = set(), set()
    for run in _CJK.findall(t):
        for table, tag in ((_MONTHS, "m"), (_DAYS, "d")):
            for s in sorted((k for k in table if _CJK.match(k)), key=len, reverse=True):
                if s in run:
                    dates.add(f"{tag}{table[s]}")
                    run = run.replace(s, " ")
        for part in _CJK_FUNCTION.sub(" ", run).split():
            words |= {part[i:i + 2] for i in range(len(part) - 1)}
    first = True
    for m in _WORD.finditer(_CJK.sub(" ", t)):
        w = m.group(0)
        start, first = first, False
        if re.search(r"[.!?:]\s*$", t[max(0, m.start() - 3):m.start()]):
            start = True
        cal = _calendar(w)
        if cal and not (w == "may" or w == "mar"):
            dates.add(cal)
            continue
        if w.casefold() in _STOP or len(w) < 3 or _NEGATION.fullmatch(w):
            continue
        (names if w[0].isupper() and not start else words).add(_key(w))
    body = _OPPOSITE.sub(" ", t)
    return Claim(frozenset(names), frozenset(numbers), frozenset(dates), frozenset(accounts), frozenset(words - names),
                 bool(_NEGATION.search(body)))


def same_claim(rejected: Claim, new: Claim) -> bool:
    if rejected.accounts & new.accounts:        # тот же счёт или кошелёк — всегда на проверку, что бы о нём ни говорили
        return True
    if rejected.negated != new.negated:
        return False
    everything = new.anchors | new.words
    for a, b in ((rejected.numbers, new.numbers), (rejected.accounts, new.accounts), (rejected.dates, new.dates)):
        if a - b and b - a:                     # «4800 до 15-го» и «5200 до 15-го» — разные утверждения
            return False
    if rejected.names and new.names and not rejected.names & everything and not new.names & (rejected.names | rejected.words):
        return False
    anchors = rejected.anchors
    if (len(anchors) >= 2 and anchors <= everything and (rejected.numbers or rejected.dates)
            and (rejected.names or rejected.words & everything)):
        return True
    total = len(anchors) + _WORD_WEIGHT * len(rejected.words)
    hit_a, hit_w = len(anchors & everything), len(rejected.words & everything)
    share = SHARE if anchors else SHARE_WITHOUT_ANCHORS
    return hit_a + hit_w >= 3 and hit_a + _WORD_WEIGHT * hit_w >= share * total - 1e-9


def enabled() -> bool:
    return os.environ.get("PADAM_REJECTED_MEANING", "1").strip().lower() not in ("0", "off", "false", "no")


def sentences(text: str) -> list[str]:
    parts = [s.strip() for s in _SENTENCE.split(str(text or "")) if s and s.strip()]
    return parts[:MAX_SENTENCES]


def find(text: str, rejected: list[str]) -> str | None:
    """Отклонённый текст, который пересказывает `text`, или None. Длинный текст сверяется по предложениям."""
    if not enabled():
        return None
    new = [claim(s) for s in sentences(text)]
    if len(new) > 1 and len(text) <= MAX_REJECTED_CHARS:
        new.append(claim(str(text)))
    for r in rejected:
        if r and len(r) <= MAX_REJECTED_CHARS:
            c = claim(r)
            if any(same_claim(c, n) for n in new):
                return r
    return None
