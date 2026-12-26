# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Гибридное извлечение.

Одна стратегия поиска всегда что-то упускает. Векторная не находит точных
совпадений — номер счёта, модель процессора, дату. Лексическая не понимает
переформулировок. Точное совпадение сущностей ловит идентификаторы, но
слепо к смыслу.

Здесь три стратегии работают параллельно, их результаты объединяются
методом обратного ранга (RRF): запись, попавшая в верх нескольких списков,
поднимается выше той, что заняла первое место в одном.
"""

from __future__ import annotations

import functools
import re
from collections import defaultdict

import numpy as np

from . import embeddings
from .store import unpack

# --- сущности: то, что нужно находить точно ---------------------------

_ENTITY_PATTERNS = [
    r"\b[A-Z]{2,}[A-Z0-9\-]*\b",          # AIFA, GTX, ADA, WCAG
    r"\b[a-z]+\d[\w\-]*\b",                # i7, llama3, nomic-embed
    r"\b\d{4}-\d{2}-\d{2}\b",              # 2026-10-08
    r"\b\d[\d\s.,]*\d\b",                  # 14700, 10 000, 44,919
    r"(?<![\w.\-])[\w.\-]+@[\w.\-]+\b",              # почта
    r"https?://\S+",                       # ссылки
    r"\b[0-9A-F]{4,}-[0-9A-F\-]+\b",       # идентификаторы вроде 01DAF7-8B0717
]
# 0.4.6: аббревиатуры (первый шаблон) — только заглавными. С общим re.IGNORECASE «[A-Z]{2,}» совпадал с любым
# словом от двух букв, и «точные идентификаторы» считали совпадение всех слов подряд, служебных тоже (the, is,
# what) — с весом 1,5. Найдено 09.11.2026 сравнением с базовой линией BM25 на LongMemEval: поиск проигрывал ей
# 91,7 % против 96,0 %. Остальные шаблоны регистр по-прежнему не различают.
_ENTITY_RE = re.compile("(?-i:" + _ENTITY_PATTERNS[0] + ")|" + "|".join(_ENTITY_PATTERNS[1:]), re.IGNORECASE)


def entities(text: str) -> set[str]:
    """Идентификаторы, которые должны совпадать буквально."""
    found = {m.group(0).strip(" .,").lower() for m in _ENTITY_RE.finditer(text)}
    return {e for e in found if len(e) >= 2}


# --- второй проход: слова обратной связи --------------------------------

_СЛОВО_RE = re.compile(r"[^\W\d_][\w'-]{3,}")
_СТОП_СЛОВА = frozenset("""
about above after again against also among another anything because been before being between both could does
doing done down during each either else even ever every from further have having here hers herself himself into
itself just like made make many might more most much must myself never only other ours ourselves over same should
some such than that their theirs them themselves then there these they this those through under until upon very
want were what when where which while whom whose will with within without would your yours yourself yourselves
assistant user really thing things think know going sure help great good well need
этот этого этой этом эти этих того тому чтобы только когда тоже также потому более менее очень можно нужно было
были была будет будут есть если который которая которое которые которых свой своя своё свои своих себя тебя меня
него неё ними всех весь вся всё ещё уже даже между после перед через здесь тогда теперь просто ассистент
пользователь""".split())


def feedback_terms(query: str, contents: list[str], need: int = 2, most: int = 8) -> list[str]:
    """Слова, общие хотя бы для `need` из найденных записей и которых нет в запросе, — не больше `most`.

    Псевдо-обратная связь: первые найденные записи подсказывают, как ещё в памяти говорят о том же, и второй
    поиск с этими словами добирает беседы, где нет слов вопроса. Слово считается один раз на запись;
    из равных по частоте раньше идёт то, что встретилось раньше (итог воспроизводим)."""
    вопрос = {embeddings.fold_diacritics(w).lower() for w in _СЛОВО_RE.findall(query or "")}
    счёт: dict[str, int] = {}
    for text in contents:
        for w in dict.fromkeys(embeddings.fold_diacritics(w).lower() for w in _СЛОВО_RE.findall(text or "")):
            if w not in _СТОП_СЛОВА and w not in вопрос:
                счёт[w] = счёт.get(w, 0) + 1
    частые = sorted(((c, i, w) for i, (w, c) in enumerate(счёт.items()) if c >= need), key=lambda x: (-x[0], x[1]))
    return [w for _, _, w in частые[:most]]


# --- обратный ранг ----------------------------------------------------

RRF_K = 60          # сглаживание: чем больше, тем меньше вес первых мест


def reciprocal_rank_fusion(rankings: dict[str, list[str]],
                           weights: dict[str, float] | None = None
                           ) -> dict[str, float]:
    """rankings: {имя стратегии: [id по убыванию релевантности]}

    Возвращает {id: суммарный балл}. Формула: сумма по стратегиям от
    weight / (K + позиция). Запись, устойчиво попадающая в верх разных
    списков, обгоняет ту, что лидирует в одном.
    """
    weights = weights or {}
    scores: dict[str, float] = defaultdict(float)
    for strategy, ids in rankings.items():
        w = weights.get(strategy, 1.0)
        if w <= 0.0:
            continue
        for pos, rid in enumerate(ids):
            scores[rid] += w / (RRF_K + pos + 1)
    return dict(scores)


# --- стратегии --------------------------------------------------------

MIN_NEURAL_SIM = 0.15


@functools.lru_cache(maxsize=256)
def _query_terms(query: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    q_norm = embeddings.fold_diacritics((query or "").lower())
    raw = [t for t in re.findall(r"\w+", q_norm) if len(t) > 1]
    if not raw:
        return (), ()
    sig = [t for t in raw if t not in _СЛУЖЕБНЫЕ]
    terms = tuple(dict.fromkeys(sig if sig else raw))
    stems = tuple(
        (t[:max(6, len(t) - 3)] if len(t) >= 10 else (t[:max(5, len(t) - 2)] if len(t) > 5 else t))
        for t in terms
    )
    return terms, stems


def _query_terms_and_stems(query: str) -> tuple[list[str], list[str]]:
    """Значимые термины запроса (с нормализацией диакритики) и их основы для охвата и BM25."""
    terms, stems = _query_terms(query)
    return list(terms), list(stems)


_ДЕФИСЫ = "-\u2010\u2011"
_СОСТАВНОЕ_RE = re.compile(rf"[^\W\d_]+(?:[{_ДЕФИСЫ}][^\W\d_]+)+")
_ДЕФИС_В_СЛОВЕ_RE = re.compile(rf"(?<=[^\W\d_])[{_ДЕФИСЫ}](?=[^\W\d_])")


def join_hyphens(text: str) -> str:
    """«Wi-Fi» → «WiFi»: одно слово, записанное через дефис и слитно. Дефисы у цифр не трогаются: «10-2» — не «102»."""
    return _ДЕФИС_В_СЛОВЕ_RE.sub("", text)


@functools.lru_cache(maxsize=256)
def _query_compounds(query: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Слова запроса, написанные через дефис: (слитно, части)."""
    q = embeddings.fold_diacritics((query or "").lower())
    return tuple(dict.fromkeys((join_hyphens(w), tuple(re.findall(r"\w+", w))) for w in _СОСТАВНОЕ_RE.findall(q)))


@functools.lru_cache(maxsize=256)
def _other_spellings(query: str) -> tuple[str, ...]:
    """Выражения FTS5 для другого написания слов запроса: «wifi» ищет и «Wi-Fi», «Wi-Fi» — и «wifi».

    Индекс хранит «Wi-Fi» как два соседних слова, поэтому слитное слово ищется фразами из двух частей. Редкое слово
    находит только своё написание через дефис или пробел: фразы, которой в памяти нет, поиск просто не встретит.
    """
    out = [f'"{joined[:80]}"*' for joined, _ in _query_compounds(query)]
    terms, _ = _query_terms(query)
    if len(terms) <= 4:                      # длинный вопрос и так находит записи по остальным словам
        for t in terms:
            if 4 <= len(t) <= 12 and t.isalpha():
                out += [f'"{t[:i]} {t[i:]}"' for i in range(1, len(t) - 1)
                        if not (t[:i] in _СЛУЖЕБНЫЕ and t[i:] in _СЛУЖЕБНЫЕ)]
    return tuple(dict.fromkeys(out))


def _same_spelling(query: str, terms: tuple[str, ...], text: str, words: list[str]) -> list[str]:
    """Слова текста, приведённые к написанию запроса, чтобы охват считался одинаково для «wifi» и «Wi-Fi»."""
    if any(d in text for d in _ДЕФИСЫ):
        joined = {join_hyphens(w): tuple(re.findall(r"\w+", w)) for w in _СОСТАВНОЕ_RE.findall(text)}
        for t in terms:
            parts = joined.get(t)
            if parts:
                out, i = [], 0
                while i < len(words):
                    if tuple(words[i:i + len(parts)]) == parts:
                        out.append(t)
                        i += len(parts)
                    else:
                        out.append(words[i])
                        i += 1
                words = out
    for whole, parts in _query_compounds(query):
        if whole in words:
            words = [p for w in words for p in (parts if w == whole else (w,))]
    return words


def _positions(terms: tuple[str, ...], doc_words: list[str]) -> list[list[int]]:
    """Где в тексте стоит каждый термин. Слово подходит, если совпадают первые 5 букв (короткий термин — целиком в начале).

    25.12.2026: один проход по тексту. Раньше текст просматривался заново для каждого термина, а вопрос разбирался
    для каждой записи: 22 мс процессора на поиск среди 600 записей.
    """
    by_size: dict[int, dict[str, list[int]]] = {}
    for term in terms:
        start = term[:5]
        by_size.setdefault(len(start), {})[start] = []
    for size, found in by_size.items():
        for idx, w in enumerate(doc_words):
            hit = found.get(w[:size])
            if hit is not None:
                hit.append(idx)
    return [by_size[len(term[:5])][term[:5]] for term in terms]


def _coverage(terms: tuple[str, ...], doc_words: list[str], places: list[list[int]]) -> tuple[float, float]:
    whole = set(doc_words)
    return sum(1 for p in places if p) / len(terms), sum(1 for t in terms if t in whole) / len(terms)


def _proximity(places: list[list[int]], window: int) -> float:
    total_pairs = len(places) - 1
    pair_hits = 0
    for a_pos, b_pos in zip(places, places[1:]):
        if a_pos and b_pos and any(0 < abs(pb - pa) <= window for pa in a_pos[:12] for pb in b_pos[:12]):
            pair_hits += 1
    return pair_hits / total_pairs


def query_match(query: str, content: str, window: int = 4) -> tuple[float, float, float]:
    """(охват терминов, доля точных слов, близость фразы) за один разбор текста."""
    terms, _ = _query_terms(query)
    text = embeddings.fold_diacritics(content.lower()) if terms and content else ""
    doc_words = re.findall(r"\w+", text)
    if not doc_words:
        return 0.0, 0.0, 0.0
    doc_words = _same_spelling(query, terms, text, doc_words)
    places = _positions(terms, doc_words)
    near = _proximity(places, window) if len(terms) >= 2 and len(doc_words) >= 2 else 0.0
    return (*_coverage(terms, doc_words, places), near)


def phrase_proximity_score(query: str, content: str, window: int = 4) -> float:
    """Доля соседних значимых пар запроса, встретившихся в тексте в узком окне (0.0..1.0)."""
    return query_match(query, content, window)[2]


def query_term_coverage(query: str, content: str) -> tuple[float, float]:
    """Возвращает (доля совпавших значимых терминов/основ, доля точных целых слов) в [0.0, 1.0]."""
    return query_match(query, content)[:2]


def _builtin_query_features(query: str) -> set[str]:
    """Набор токенов и 5-буквенных основ запроса для отсечения случайных хеш-коллизий builtin."""
    toks = embeddings._tokens(query or "")
    feats = set(toks)
    for t in toks:
        if len(t) > 5:
            feats.add(t[:5])
    return feats


def _text_has_any_builtin_feature(content: str, q_feats: set[str]) -> bool:
    if not q_feats:
        return True
    if not content:
        return True
    toks = embeddings._tokens(content)
    for t in toks:
        if t in q_feats or (len(t) > 5 and t[:5] in q_feats):
            return True
    return False


def rank_semantic(query_vec: np.ndarray, rows: list, limit: int,
                  query_model: str | None = None,
                  query_text: str = "") -> list[str]:
    """Векторная близость. Понимает переформулировки, слепа к цифрам.

    0.7.2:
    - Строго изолирует несовместимые пространства `embedding_model` (не смешивает `ollama:nomic-embed-text`
      с `builtin:768`, даже если размерность обоих 768).
    - Для `builtin` отсеивает случайные хеш-коллизии `blake2b % 768`, если в тексте записи нет ни одного
      общего токена/основы с запросом.
    - Для нейросетевых моделей отсекает нулевой шум ниже `MIN_NEURAL_SIM`.
    """
    if query_vec is None or not query_vec.size or limit <= 0:
        return []
    q = np.asarray(query_vec, dtype=np.float32)
    is_builtin = bool(query_model and query_model.startswith("builtin"))
    min_sim = 0.0 if (not query_model or is_builtin) else MIN_NEURAL_SIM

    def _finish_quant_hits(qi_obj) -> list[str]:
        fetch_lim = min(qi_obj.count, limit * 4) if (is_builtin and query_text) else limit
        cand_pairs = qi_obj.search_with_scores(q, fetch_lim, min_sim=min_sim)
        if not cand_pairs:
            return []
        if is_builtin and query_text:
            q_feats = _builtin_query_features(query_text)
            if q_feats:
                by_id = getattr(rows, "_by_id", None)
                if by_id is None:
                    by_id = {r["id"]: r for r in rows}
                    try:
                        rows._by_id = by_id
                    except Exception:
                        pass
                filtered: list[str] = []
                for rid, sim_v in cand_pairs:
                    if sim_v >= 0.25:
                        filtered.append(rid)
                    else:
                        rec_d = by_id.get(rid)
                        if rec_d is None or _text_has_any_builtin_feature(rec_d.get("content") or "", q_feats):
                            filtered.append(rid)
                    if len(filtered) >= limit:
                        break
                return filtered
        return [rid for rid, _ in cand_pairs[:limit]]

    from . import config as _cfg
    quant_env_on = _cfg.mcp_quant_index_enabled()
    auto_quant_rows = (not is_builtin) and len(rows) > 2000
    q_meta_fn = getattr(rows, "_qidx_meta_fn", None)
    if (quant_env_on or auto_quant_rows) and callable(q_meta_fn):
        qkey = f"qdisk:{query_model or ''}"
        qmap = getattr(rows, "_quant_by_model", None)
        if qmap is None:
            qmap = {}
            try:
                rows._quant_by_model = qmap
            except Exception:
                pass
        qi = qmap.get(qkey)
        if qi is None:
            meta = q_meta_fn(query_model or "")
            if meta is not None:
                c_path, c_stamp, vec_loader = meta
                if c_path is not None:
                    from .quant_index import QuantizedIndex
                    qi = QuantizedIndex.load_cache(c_path, expected_stamp=c_stamp, vector_loader=vec_loader)
                    if qi is not None and qi.dim == q.shape[0] and ((quant_env_on and qi.count > 400) or (auto_quant_rows and qi.count > 2000)):
                        qmap[qkey] = qi
                    else:
                        qi = None
        if qi is not None:
            return _finish_quant_hits(qi)

    # Выбираем матрицу строго совместимой модели эмбеддингов (плюс legacy-записи с пустой моделью)
    ens = getattr(rows, "ensure_matrices", None)
    if callable(ens):
        ens()
    матрицы_мод = getattr(rows, "матрицы_по_модели", None)
    M = None
    ids = None
    if query_model and isinstance(матрицы_мод, dict):
        parts_M = []
        parts_ids = []
        for mk in (query_model, ""):
            entry = матрицы_мод.get(mk)
            if entry is not None and entry[0] == q.shape[0] and entry[2]:
                parts_M.append(entry[1])
                parts_ids.extend(entry[2])
        if not parts_ids:
            return []
        if len(parts_M) == 1:
            M, ids = parts_M[0], parts_ids
        else:
            M, ids = np.concatenate(parts_M, axis=0), parts_ids
        use_quant_here = (quant_env_on and len(ids) > 400 and not is_builtin) or ((not is_builtin) and len(ids) > 2000)
        if use_quant_here:
            qkey = f"qi:{query_model}"
            qmap = getattr(rows, "_quant_by_model", None)
            if qmap is None:
                qmap = {}
                try:
                    rows._quant_by_model = qmap
                except Exception:
                    pass
            qi = qmap.get(qkey)
            if qi is None:
                from .quant_index import QuantizedIndex
                qi = QuantizedIndex(M, ids)
                qmap[qkey] = qi
                if callable(q_meta_fn):
                    meta = q_meta_fn(query_model or "")
                    if meta is not None and meta[0] is not None:
                        try:
                            qi.save_cache(meta[0], stamp=meta[1])
                        except Exception:
                            pass
            return _finish_quant_hits(qi)
        sims = np.clip(M @ q, -1.0, 1.0)
    else:
        матрица = getattr(rows, "матрица", None)
        if not query_model and матрица is not None and матрица[0] == q.shape[0]:
            _, M, ids = матрица
            if not ids:
                return []
            if (quant_env_on and len(ids) > 400) or ((not is_builtin) and len(ids) > 2000):
                qi = getattr(rows, "quant_index", None)
                if qi is None:
                    from .quant_index import QuantizedIndex
                    qi = QuantizedIndex(M, ids)
                    try:
                        rows.quant_index = qi
                    except Exception:
                        pass
                    if callable(q_meta_fn):
                        meta = q_meta_fn("")
                        if meta is not None and meta[0] is not None:
                            try:
                                qi.save_cache(meta[0], stamp=meta[1])
                            except Exception:
                                pass
                return _finish_quant_hits(qi)
            sims = np.clip(M @ q, -1.0, 1.0)
        else:
            годные = []
            for r in rows:
                rv = r.get("_vec")
                if rv is None and r.get("_raw_emb") is not None:
                    rv = unpack(r["_raw_emb"])
                    r["_vec"] = rv
                if (
                    rv is not None
                    and rv.shape == q.shape
                    and (not query_model or not r.get("embedding_model") or r.get("embedding_model") == query_model)
                ):
                    годные.append((r, rv))
            if not годные:
                return []
            sims = np.clip(np.stack([rv for _, rv in годные]) @ q, -1.0, 1.0)
            ids = [r["id"] for r, _ in годные]

    положительные = np.nonzero(sims > min_sim)[0]
    if not положительные.size:
        return []

    fetch_limit = min(положительные.size, limit * 4) if (is_builtin and query_text) else limit
    if положительные.size > fetch_limit * 2:
        pos_sims = sims[положительные]
        part = np.argpartition(-pos_sims, fetch_limit - 1)[:fetch_limit]
        threshold = pos_sims[part].min()
        tied = положительные[pos_sims >= threshold]
        if tied.size <= fetch_limit * 4:
            порядок = tied[np.argsort(-sims[tied], kind="stable")][:fetch_limit]
        else:
            порядок = положительные[np.argsort(-sims[положительные], kind="stable")][:fetch_limit]
    else:
        порядок = положительные[np.argsort(-sims[положительные], kind="stable")][:fetch_limit]

    cand_pairs = [(ids[i], float(sims[i])) for i in порядок]
    if is_builtin and query_text:
        q_feats = _builtin_query_features(query_text)
        if q_feats:
            by_id = getattr(rows, "_by_id", None)
            if by_id is None:
                by_id = {r["id"]: r for r in rows}
                try:
                    rows._by_id = by_id
                except Exception:
                    pass
            filtered: list[str] = []
            for rid, sim_v in cand_pairs:
                # Высокий косинус (>= 0.25) пропускаем даже без совпадения текста (защита AS-025: подмена content при старом векторе).
                if sim_v >= 0.25:
                    filtered.append(rid)
                else:
                    rec_d = by_id.get(rid)
                    if rec_d is None or _text_has_any_builtin_feature(rec_d.get("content") or "", q_feats):
                        filtered.append(rid)
                if len(filtered) >= limit:
                    break
            return filtered
    return [rid for rid, _ in cand_pairs[:limit]]


class Кандидаты(list):
    """Список кандидатов поиска с матрицей векторов: (размерность, матрица, id в порядке строк)."""
    матрица = None
    матрицы_по_модели = None
    _matrix_builder = None
    _matrices_built = False
    _lazy_emb_query = None
    _lazy_emb_store = None
    _lazy_emb_loaded = False
    _qidx_meta_fn = None

    def ensure_matrices(self) -> None:
        if self._matrices_built:
            return
        self._matrices_built = True
        builder = self._matrix_builder
        if callable(builder):
            builder(self)


_СЛУЖЕБНЫЕ = frozenset("""
a an the and or but if of to in on at by for from with about into over as is are was were be been being am do does
did done have has had having i me my mine we us our you your he him his she her it its they them their this that
these those what which who whom whose when where why how many much there here can could would should will shall may
might must not no yes so than then too very just also any some all each other such own same only
что как где когда это этот эта эти мой моя моё мои мне меня мы нас наш ты тебя твой вы вас ваш он она оно они его её
их был была было были быть есть для на в во по из от до за под над при про о об и или но а же ли не ни да нет так
то тот та те уже ещё сколько какой какая какие который которая которые
""".split())


def rank_lexical(store, user_id: str, scope: str | tuple[str, ...] | list[str], query: str,
                 limit: int, statuses: tuple[str, ...] = ("active",)) -> list[str]:
    """BM25 через FTS5 с нормализацией диакритики и учётом охвата терминов запроса (0.7.2 + 0.9.2 multi-scope)."""
    orig_terms, stems = _query_terms_and_stems(query)
    if not stems:
        return []
    # 15.12.2026: «слово» в 20 000 знаков FTS5 читает как фразу из тысяч токенов; начала в 80 знаков хватает (поиск по префиксу)
    terms = list(dict.fromkeys(s[:80] for s in stems))[:400]
    # OR по терминам: пусть BM25 сам взвесит редкие выше частых, а затем поднимем записи с полным охватом терминов
    match = " OR ".join([*(f'"{t}"*' for t in terms), *_other_spellings(query)])
    st_placeholders = ",".join("?" * len(statuses))
    if isinstance(scope, (tuple, list)):
        scopes_list = [s for s in dict.fromkeys(scope) if s]
        if not scopes_list:
            return []
        scope_cond_plain = f"scope IN ({','.join('?' * len(scopes_list))})"
        scope_cond_join = f"m.scope IN ({','.join('?' * len(scopes_list))})"
        scope_params: tuple = tuple(scopes_list)
    else:
        scope_cond_plain = "scope = ?"
        scope_cond_join = "m.scope = ?"
        scope_params = (scope,)
    try:
        # 0.5.2: сначала отбираем верхние rowid из FTS5 без чтения BLOB-страниц большой таблицы memory;
        # по rowid IN (...) проверяем user_id/scope/status, и только если верхушку заняли чужие записи — полный JOIN.
        pre_limit = min(max(limit * 4, 200), 800) if limit > 0 else 200
        fts_rows = store.query(
            "SELECT rowid, bm25(memory_fts) AS r FROM memory_fts WHERE memory_fts MATCH ? ORDER BY r, rowid LIMIT ?",
            (match, pre_limit),
        )
        if not fts_rows:
            return []
        rank_map = {int(fr["rowid"]): (float(fr["r"]), idx) for idx, fr in enumerate(fts_rows)}
        rowid_ph = ",".join("?" * len(rank_map))
        m_rows = store.query(
            f"""SELECT rowid, id, content FROM memory
               WHERE rowid IN ({rowid_ph}) AND user_id = ? AND {scope_cond_plain}
                 AND status IN ({st_placeholders})""",
            (*rank_map.keys(), user_id, *scope_params, *statuses),
        )
        if len(m_rows) < limit and len(fts_rows) >= pre_limit:
            # 24.12.2026, слово Папы «поиск такой медленный»: прежний JOIN читал из большой таблицы memory КАЖДУЮ
            # совпавшую запись, чтобы узнать её область. В базе Семьи (58 603 записи, 298 в global) это 10–19 тысяч
            # чтений вразброс: на SSD 0,1 с, на занятом жёстком диске больше двух минут. Теперь область, владелец и
            # статус берутся из индекса memory_user_status_scope, а содержимое читается только у победителей.
            # «+» перед rowid не даёт SQLite гонять запрос FTS5 отдельно по каждой строке области.
            fts_rows = store.query(
                f"""SELECT f.rowid AS rowid, bm25(memory_fts) AS r FROM memory_fts f
                   WHERE memory_fts MATCH ? AND +f.rowid IN (
                         SELECT m.rowid FROM memory m
                          WHERE m.user_id = ? AND m.status IN ({st_placeholders}) AND {scope_cond_join})
                   ORDER BY r, f.rowid LIMIT ?""",
                (match, user_id, *statuses, *scope_params, max(limit * 2, limit)),
            )
            rank_map = {int(fr["rowid"]): (float(fr["r"]), idx) for idx, fr in enumerate(fts_rows)}
            m_rows = store.query(
                f"SELECT rowid, id, content FROM memory WHERE rowid IN ({','.join('?' * len(rank_map))})",
                tuple(rank_map),
            ) if rank_map else []

        if len(orig_terms) >= 2:
            # Многословный запрос: записи с большим охватом терминов и плотной фразой (биграммами) выше.
            def _lex_key(mr):
                bm, pos = rank_map[int(mr["rowid"])]
                txt = mr["content"] or ""
                cov, ex, prox = query_match(query, txt)
                return (-round(cov, 4), -round(prox, 3), -round(ex, 4), bm, pos)
            m_sorted = sorted(m_rows, key=_lex_key)
        else:
            # Однословный запрос: точное целое слово выше случайного префикса, внутри — порядок BM25.
            def _lex_key_one(mr):
                bm, pos = rank_map[int(mr["rowid"])]
                _, ex = query_term_coverage(query, mr["content"] or "")
                return (-round(ex, 4), bm, pos)
            m_sorted = sorted(m_rows, key=_lex_key_one)
        return [r["id"] for r in m_sorted[:limit]]
    except Exception:
        return []


def rank_entity(query: str, rows: list, limit: int) -> list[str]:
    """Точное совпадение идентификаторов. Ловит то, что теряют оба выше."""
    q_ent = entities(query)
    if not q_ent or limit <= 0:
        return []
    loader = getattr(rows, "_ents_loader", None)
    q_tup = tuple(q_ent)
    scored = []
    for pos, r in enumerate(rows):
        ents = r.get("_ents")
        if ents is None:
            content = r.get("content") or ""
            c_low = content.lower()
            # Быстрая отсечка на Си: любая сущность из q_ent является подстрокой content.lower()
            if not any(e in c_low for e in q_tup):
                continue
            ents = loader(r["id"], content) if callable(loader) else entities(content)
            r["_ents"] = ents
        overlap = q_ent & ents
        if overlap:
            scored.append((-len(overlap), pos, r["id"]))
    if not scored:
        return []
    scored.sort()       # больше совпадений выше; ничьи — в порядке сохранения
    return [rid for _, _, rid in scored[:limit]]


# --- компактная выдача ------------------------------------------------

COMPACT_HEAD = 700      # реплика человека / начало записи — целиком до этого предела
COMPACT_TAIL = 150      # ответ ассистента в записи-раунде — только начало


def compact_text(text: str, head: int = COMPACT_HEAD, tail: int = COMPACT_TAIL) -> str:
    """Короткий вид записи для выдачи «много записей сразу».

    Вопрос «сколько всего…» требует фактов из многих разговоров, а длинные
    записи-раунды («user: … assistant: …») съедают место: в тот же объём
    влезает втрое меньше записей. Факт обычно сидит в реплике человека,
    поэтому она остаётся целиком (до head), а ответ ассистента — начало.
    Замер 13.10.2026, LongMemEval-S, 15 вопросов-подсчётов, одна и та же
    модель-ответчик: 10 полных записей — 3 из 15, 30 сжатых — 8 из 15.
    Сама запись в базе не меняется — это только вид выдачи.
    """
    text = text or ""
    marker = "\nassistant:"
    if marker in text:
        person, assistant = text.split(marker, 1)
        out = person[:head] + ("…" if len(person) > head else "")
        if assistant.strip():
            out += marker + assistant[:tail] + ("…" if len(assistant) > tail else "")
        return out
    return text[:head] + ("…" if len(text) > head else "")


# --- объединение ------------------------------------------------------

DEFAULT_WEIGHTS = {
    "semantic": 1.0,
    "lexical": 1.0,
    "entity": 1.5,      # точное совпадение идентификатора — сильный сигнал
}
# 0.4.6: встроенный «вектор» — это слова, их пятибуквенные основы и пары слов без учёта редкости, то есть шумный
# двойник лексического поиска, а не смысл. В слиянии он не голосует: LongMemEval-S, все 500 вопросов — с ним
# (вес 1,0) 91,7 % «доказательство в первой пятёрке», с весом 0,5 — 93,2 %, без него — 96,8 % (BM25 без PADAM — 96,0 %);
# на 400 вопросах, на которых веса не подбирались, — 96,5 %. Падежи («сервер» / «сервере») держит лексический поиск
# по основам. Вектор остаётся запасным путём: если ни слова, ни идентификаторы не совпали, поиск идёт по нему.
# С настоящей моделью (model2vec, fastembed, Ollama) вес прежний.
BUILTIN_SEMANTIC_WEIGHT = 0.0


def hybrid_rank(store, user_id: str, scope: str, query: str,
                rows: list, pool: int = 50,
                weights: dict[str, float] | None = None,
                statuses: tuple[str, ...] = ("active",)
                ) -> tuple[dict[str, float], dict[str, list[str]]]:
    """Возвращает (баллы RRF, вклад каждой стратегии) — второе для --explain."""
    qvec, qmodel = embeddings.embed_with_model(query)
    is_builtin_q = bool(qmodel and qmodel.startswith("builtin"))
    if weights is None and is_builtin_q:
        # При builtin и weights=None (BUILTIN_SEMANTIC_WEIGHT=0.0) вектор нужен только как запасной путь,
        # когда ни лексический поиск, ни идентификаторы ничего не нашли — не умножаем матрицу вхолостую.
        lex_ids = rank_lexical(store, user_id, scope, query, pool, statuses)
        ent_ids = rank_entity(query, rows, pool)
        sem_ids = rank_semantic(qvec, rows, pool, query_model=qmodel, query_text=query) if (not lex_ids and not ent_ids) else []
    else:
        sem_ids = rank_semantic(qvec, rows, pool, query_model=qmodel, query_text=query)
        lex_ids = rank_lexical(store, user_id, scope, query, pool, statuses)
        ent_ids = rank_entity(query, rows, pool)
    # 0.7.2: если активна нейросеть, но база в основном старая (builtin) и ничего не нашлось — запасной путь builtin
    if not sem_ids and not lex_ids and not ent_ids and not qmodel.startswith("builtin"):
        bdim = getattr(embeddings.config, "EMBED_DIM", 768)
        btag = f"builtin:{bdim}"
        bvec = embeddings._builtin_embed(query, dim=bdim)
        sem_ids = rank_semantic(bvec, rows, pool, query_model=btag, query_text=query)
        if sem_ids:
            qmodel = btag
    rankings = {
        "semantic": sem_ids,
        "lexical": lex_ids,
        "entity": ent_ids,
    }
    rankings = {k: v for k, v in rankings.items() if v}
    if weights is None:
        weights = dict(DEFAULT_WEIGHTS)
        if qmodel.startswith("builtin"):
            # запасной путь: нет ни лексических, ни точных совпадений — ищем по вектору, иначе вернули бы пустоту
            запасной = not rankings.get("lexical") and not rankings.get("entity")
            weights["semantic"] = 1.0 if запасной else BUILTIN_SEMANTIC_WEIGHT
        else:
            # Для настоящей нейросетевой модели эмбеддингов смысл перевешивает шумные частичные совпадения слов
            weights["semantic"] = 1.4
            weights["lexical"] = 0.8
    scores = reciprocal_rank_fusion(rankings, weights)
    # 0.7.2: стратегия с нулевым весом не голосовала — не загрязняем ею `found_by`
    active_rankings = {k: v for k, v in rankings.items() if weights.get(k, 1.0) > 0.0}
    return scores, active_rankings


# --- Б13: переранжирование верхних кандидатов по переключателю PADAM_RERANK=1 ---

_RERANK_STOP = _СТОП_СЛОВА | frozenset(
    "is are was were am be do did does has had have can could would should may might will shall "
    "the a an in on at to of for from by with as into than that this it its he she they we you my your our their "
    "на по за из от до не да но и в во со с к ко у о об про при без для как что где кто".split()
)
_RERANK_TOK_RE = re.compile(r"[^\W_]{2,}", re.UNICODE)
_RERANK_MODELS: dict[str, object] = {}


def _rerank_tokens(text: str) -> list[str]:
    out: list[str] = []
    for raw in _RERANK_TOK_RE.findall(embeddings.fold_diacritics(text or "").lower()):
        if raw in _RERANK_STOP:
            continue
        out.append(raw[:5] if len(raw) > 4 and not raw.isdigit() else raw)
    return out


def _min_span_score(q_set: set[str], doc_tokens: list[str]) -> float:
    """Минимальное окно в документе, содержащее максимальное число уникальных терминов вопроса."""
    if len(q_set) < 2 or not doc_tokens:
        return 0.0
    hits = [(i, tok) for i, tok in enumerate(doc_tokens) if tok in q_set]
    present = {tok for _, tok in hits}
    if len(present) < 2:
        return 0.0
    need = len(present)
    counts: dict[str, int] = {}
    have = 0
    left = 0
    best_span = len(doc_tokens) + 1
    for right in range(len(hits)):
        _, rtok = hits[right]
        counts[rtok] = counts.get(rtok, 0) + 1
        if counts[rtok] == 1:
            have += 1
        while have == need and left <= right:
            span = hits[right][0] - hits[left][0] + 1
            if span < best_span:
                best_span = span
            _, ltok = hits[left]
            counts[ltok] -= 1
            if counts[ltok] == 0:
                have -= 1
            left += 1
    if best_span <= 0 or best_span > len(doc_tokens):
        return 0.0
    density = len(present) / best_span
    coverage = len(present) / len(q_set)
    return min(1.0, density) * coverage


def _get_onnx_reranker(model_dir: str):
    if not model_dir:
        return None
    if model_dir in _RERANK_MODELS:
        return _RERANK_MODELS[model_dir]
    import glob
    import math
    import os
    try:
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer
    except Exception:
        _RERANK_MODELS[model_dir] = None
        return None
    tok_path = os.path.join(model_dir, "tokenizer.json")
    onnx_files = sorted(glob.glob(os.path.join(model_dir, "**", "*.onnx"), recursive=True))
    if not os.path.exists(tok_path) or not onnx_files:
        _RERANK_MODELS[model_dir] = None
        return None

    class _OnnxCross:
        def __init__(self):
            self.tok = Tokenizer.from_file(tok_path)
            self.tok.enable_truncation(max_length=512)
            self.tok.no_padding()
            so = ort.SessionOptions()
            so.intra_op_num_threads = 2
            so.inter_op_num_threads = 1
            self.sess = ort.InferenceSession(onnx_files[0], so, providers=["CPUExecutionProvider"])
            self.inputs = [i.name for i in self.sess.get_inputs()]

        def score_pairs(self, query: str, docs: list[str]) -> list[float]:
            out: list[float] = []
            for d in docs:
                enc = self.tok.encode(query, d)
                type_ids = getattr(enc, "type_ids", None) or [0] * len(enc.ids)
                feed = {
                    "input_ids": np.array([enc.ids], dtype=np.int64),
                    "attention_mask": np.array([enc.attention_mask], dtype=np.int64),
                    "token_type_ids": np.array([type_ids], dtype=np.int64),
                }
                logits = self.sess.run(None, {k: v for k, v in feed.items() if k in self.inputs})[0]
                val = float(logits.reshape(-1)[0])
                out.append(1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, val)))))
            return out

    try:
        inst = _OnnxCross()
    except Exception:
        inst = None
    _RERANK_MODELS[model_dir] = inst
    return inst


def _pair_relevance(query: str, doc: str, q_tokens: list[str], q_bigrams: list[tuple[str, str]],
                    q_ents: set[str]) -> float:
    if not q_tokens:
        return 0.0
    d_tokens = _rerank_tokens(doc)
    if not d_tokens:
        return 0.0
    q_set = set(q_tokens)
    d_set = set(d_tokens)
    cov = len(q_set & d_set) / len(q_set)
    prox = _min_span_score(q_set, d_tokens)

    bg = 0.0
    if q_bigrams:
        d_pairs = {(d_tokens[i], d_tokens[j]) for i in range(len(d_tokens))
                   for j in (i + 1, i + 2) if j < len(d_tokens)}
        bg = sum(1 for p in q_bigrams if p in d_pairs) / len(q_bigrams)

    if q_ents:
        d_ents = entities(doc)
        ent_cov = len(q_ents & d_ents) / len(q_ents)
        return 0.45 * cov + 0.25 * prox + 0.15 * bg + 0.15 * ent_cov
    return 0.50 * cov + 0.30 * prox + 0.20 * bg


def rerank_records(query: str, records: list, *, top_k: int = 30, model_dir: str = "") -> list:
    """Переранжирует верхние `top_k` записей по парной релевантности (query, content).

    По умолчанию в PADAM выключено (`PADAM_RERANK=0`). Работает детерминированно без сети:
    при указании локальной папки ONNX-модели использует кросс-энкодер, иначе — встроенный
    кросс-парный анализатор (охват терминов, компактность окна, биграммы, точные сущности).
    """
    if len(records) <= 1 or top_k <= 1:
        return list(records)
    head = list(records[:top_k])
    tail = list(records[top_k:])

    max_base = max((getattr(r, "score", 0.0) for r in head), default=0.0)
    if max_base <= 0.0:
        max_base = 1.0

    onnx = _get_onnx_reranker(model_dir)
    if onnx is not None:
        pair_scores = onnx.score_pairs(query, [getattr(r, "content", "") for r in head])
    else:
        q_tokens = _rerank_tokens(query)
        q_bigrams = [(q_tokens[i], q_tokens[i + 1]) for i in range(len(q_tokens) - 1)]
        q_ents = entities(query)
        pair_scores = [_pair_relevance(query, getattr(r, "content", ""), q_tokens, q_bigrams, q_ents) for r in head]

    w_pair = 0.45 if onnx is not None else 0.30
    w_base = 1.0 - w_pair
    rescored = []
    for idx, (rec, pscore) in enumerate(zip(head, pair_scores)):
        base_norm = getattr(rec, "score", 0.0) / max_base
        combined = (w_base * base_norm + w_pair * pscore) * max_base
        rec.score = combined
        strats = getattr(rec, "strategies", ()) or ()
        if "rerank" not in strats:
            rec.strategies = tuple(strats) + ("rerank",)
        rescored.append((combined, -idx, rec))

    rescored.sort(key=lambda x: (x[0], x[1]), reverse=True)
    reordered_head = [x[2] for x in rescored]
    if tail and reordered_head:
        floor = min(getattr(r, "score", 0.0) for r in reordered_head)
        for r in tail:
            if getattr(r, "score", 0.0) >= floor:
                r.score = floor * 0.999
    return reordered_head + tail


def mmr_diversify(records: list, limit: int, *, similarity_threshold: float = 0.84) -> list:
    """Отбирает до `limit` записей, снижая засилье почти-дубликатов в топе выдачи.

    Записи с активным противоречием (`conflict=True`) и первый лидер не отбрасываются;
    слишком похожие на уже отобранные переносятся в резерв и добираются только если
    уникальных релевантных записей меньше `limit`.
    """
    if limit <= 0 or len(records) <= 1:
        return list(records[:max(0, limit)])
    selected: list = []
    selected_tokens: list[set[str]] = []
    deferred: list = []

    for rec in records:
        if len(selected) >= limit:
            break
        if getattr(rec, "conflict", False) or not selected:
            toks = set(_rerank_tokens(getattr(rec, "content", "") or ""))
            selected.append(rec)
            selected_tokens.append(toks)
            continue
        toks = set(_rerank_tokens(getattr(rec, "content", "") or ""))
        is_near_dup = False
        if toks:
            for prev_toks in selected_tokens:
                if not prev_toks:
                    continue
                inter = len(toks & prev_toks)
                union = len(toks | prev_toks)
                if union and (inter / union) >= similarity_threshold:
                    is_near_dup = True
                    break
        if is_near_dup:
            deferred.append(rec)
        else:
            selected.append(rec)
            selected_tokens.append(toks)

    if len(selected) < limit and deferred:
        need = limit - len(selected)
        selected.extend(deferred[:need])
    return selected[:limit]
