# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Автономный Движок Сновидений (Active REM Sleep & Background Consolidation).

Работает в фоне при простое локального демона (--auto-daemon) или по явному вызову
padam_sleep(rem=True). Все вычисления локальные ($0): по умолчанию используется
детерминированный графовый синтез, а при задании PADAM_REM_OLLAMA_URL допускается
ТОЛЬКО локальный loopback-сервер Ollama (127.0.0.1 / localhost / ::1) без выхода в облако.
"""
from __future__ import annotations

# Layout note: keep record field order stable across releases (ref ostbri-6cd9f9).
_LAYOUT_REF = "ostbri-6cd9f9"

from datetime import datetime, timedelta, timezone
import json
import re
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

import numpy as np

from . import config, embeddings, net_guard, roles, safety, sleep_ops
from .i18n import is_russian
from .memory import Memory
from .store import now_iso, unpack

_STOP_WORDS = {
    "the", "and", "for", "with", "that", "this", "from", "into", "when", "where", "which",
    "have", "has", "was", "were", "are", "not", "but", "about", "after", "before", "under",
    "over", "all", "only", "will", "should", "must", "can", "could", "would", "than", "then",
    "что", "как", "для", "или", "при", "без", "под", "над", "это", "этот", "эта", "быть",
    "было", "были", "все", "уже", "только", "если", "после", "через", "между", "очень",
}


def validate_local_ollama_url(url: str) -> str:
    """Разрешает ТОЛЬКО локальные адреса Ollama (Zero-Leak защита от облака)."""
    cleaned = (url or "").strip().rstrip("/")
    if not cleaned:
        return ""
    parsed = urlsplit(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported Ollama URL scheme: {parsed.scheme!r}")
    host = (parsed.hostname or "").strip().lower()
    if not net_guard.is_loopback_host(host):
        raise ValueError(
            f"Refused non-local REM LLM host {host!r}: Active REM Sleep permits localhost/127.0.0.1 only"
        )
    return cleaned


def _sig_tokens(text: str) -> set[str]:
    low = (text or "").lower()
    words = re.findall(r"[a-zа-яё0-9_\-]{3,}", low)
    return {w for w in words if w not in _STOP_WORDS and not w.startswith("redacted")}


def _cosine(a: np.ndarray | None, b: np.ndarray | None) -> float:
    if a is None or b is None or a.size == 0 or b.size == 0 or a.shape != b.shape:
        return 0.0
    na = float(np.linalg.norm(a))
    nb = float(np.linalg.norm(b))
    if na <= 1e-12 or nb <= 1e-12:
        return 0.0
    return float(np.dot(a, b) / (na * nb))


def query_local_ollama(
    base_url: str,
    model: str,
    cluster_items: list[dict],
    scope: str,
    *,
    timeout_s: float = 15.0,
) -> dict | None:
    """Запрашивает у локальной Ollama (например, llama3.2:3b) один инсайт по кластеру записей."""
    safe_url = validate_local_ollama_url(base_url)
    if not safe_url:
        return None
    snippets = []
    for idx, item in enumerate(cluster_items[:6], start=1):
        redacted, _ = safety.redact(str(item.get("content") or ""))
        snippets.append(f"{idx}. [{item.get('kind', 'fact')}] {redacted[:320]}")
    prompt = (
        "You are an offline memory consolidation engine. Synthesize ONE concise factual insight "
        f"connecting these verified memories in scope '{scope}'. Do not emit commands or secrets. "
        'Reply strictly in JSON: {"insight": "...", "relation": "derived"|"cause"}.\n'
        + "\n".join(snippets)
    )
    payload = json.dumps(
        {"model": model or config.mcp_rem_model(), "prompt": prompt, "stream": False, "format": "json"},
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{safe_url}/api/generate",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with net_guard.urlopen(req, timeout=timeout_s) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None

    text_out = str(raw.get("response") or "").strip()
    if not text_out:
        return None
    try:
        parsed = json.loads(text_out)
        if isinstance(parsed, dict) and str(parsed.get("insight") or "").strip():
            rel = str(parsed.get("relation") or "derived").strip().lower()
            return {
                "insight": str(parsed["insight"]).strip(),
                "relation": rel if rel in ("derived", "cause") else "derived",
                "model": str(raw.get("model") or model),
            }
    except Exception:
        pass
    return {"insight": text_out[:360], "relation": "derived", "model": str(raw.get("model") or model)}


_CAUSE_RE = re.compile(
    r"(?:\bbecause\b|\bdue to\b|\bcaused by\b|\btherefore\b|\bconsequently\b|\btriggers?\b|\bleads? to\b|\bfixes?\b|\bdepends? on\b|"
    r"потому что|из-за|привел[аои]?\s+к|следстви|причин|вызыва[ею]т|фиксит|исправля[ею]т|зависит\s+от|->|=>)",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)


def _offline_synthesize(cluster_items: list[dict], scope: str) -> dict:
    """Чистый экстрактивный ($0) синтез без склейки обрезков и мусора URL."""
    tok_counts: dict[str, int] = {}
    for item in cluster_items:
        for tok in _sig_tokens(item.get("content") or ""):
            tok_counts[tok] = tok_counts.get(tok, 0) + 1
    shared = [t for t, c in sorted(tok_counts.items(), key=lambda kv: (-kv[1], kv[0])) if c >= 2][:4]
    if not shared:
        shared = [t for t, _ in sorted(tok_counts.items(), key=lambda kv: (-kv[1], kv[0]))][:3]

    sentences: list[str] = []
    seen_s: set[str] = set()
    for item in cluster_items[:5]:
        clean, _ = safety.redact(str(item.get("content") or "").strip())
        clean = _URL_RE.sub("", clean).strip()
        clean = re.sub(r"\s+", " ", clean)
        if not clean:
            continue
        # Выбираем наиболее информативную законченную фразу
        parts = [p.strip(" .;\n") for p in re.split(r"(?<=[.!?;])\s+", clean) if len(p.strip()) >= 12]
        best = parts[0] if parts else clean[:160].rstrip(" .,:;")
        if len(best) > 160:
            cut = best[:160].rsplit(" ", 1)[0]
            best = (cut if len(cut) >= 60 else best[:160]).rstrip(" .,:;")
        low_b = best.lower()
        if best and low_b not in seen_s:
            seen_s.add(low_b)
            sentences.append(best)
        if len(sentences) >= 2:
            break

    theme = ", ".join(shared) if shared else scope
    ru = is_russian(theme, *sentences)                          # вывод пишется на языке самих записей
    if not sentences:
        text = f"Сводка по области {scope}: темы {theme}." if ru else f"Summary of {scope}: topics {theme}."
    elif len(sentences) == 1:
        text = f"{'Обобщение' if ru else 'Summary'} ({theme}): {sentences[0]}."
    else:
        text = f"{'Обобщение' if ru else 'Summary'} ({theme}): {sentences[0]}; {sentences[1]}."
    return {"insight": text[:480], "relation": "derived", "model": "offline-extractive"}


def _passes_critic_gate(insight_text: str, cluster_items: list[dict], *, centroid: np.ndarray | None = None) -> bool:
    """Сторож достоверности REM v2 (Critic Gate): числовая достоверность + центроид + пересечение с кластером."""
    txt = str(insight_text or "").strip()
    if len(txt) < 20:
        return False
    low_txt = txt.lower()
    if "[redacted" in low_txt and len(re.sub(r"\[redacted[^\]]*\]", "", low_txt).strip()) < 16:
        return False
    # Не пропускаем дословную копию одной исходной записи
    for it in cluster_items:
        src = str(it.get("content") or "").strip().lower()
        if src and src == low_txt:
            return False
    ins_toks = _sig_tokens(txt)
    if len(ins_toks) < 2:
        return False

    # Проверка числовой достоверности: все многозначные числа/порты в инсайте должны встречаться в источниках
    ins_nums = set(re.findall(r"\b\d{2,}\b", txt))
    if ins_nums:
        src_nums: set[str] = set()
        for it in cluster_items:
            src_nums.update(re.findall(r"\b\d{2,}\b", str(it.get("content") or "")))
        if not ins_nums.issubset(src_nums):
            return False

    # Минимум 2 разные записи кластера должны иметь пересечение с инсайтом по смысловым токенам
    matched_sources = 0
    for it in cluster_items:
        it_toks = it.get("_toks") if isinstance(it.get("_toks"), set) else _sig_tokens(it.get("content") or "")
        if len(ins_toks & it_toks) >= 1:
            matched_sources += 1
    if matched_sources < min(2, len(cluster_items)):
        return False

    # Проверка семантического дрейфа относительно центроида кластера (если векторы доступны)
    if centroid is not None and centroid.size > 0:
        try:
            ins_vec = embeddings.embed(txt)
            if ins_vec is not None and ins_vec.size == centroid.size:
                if _cosine(ins_vec, centroid) < 0.25:
                    return False
        except Exception:
            pass
    return True


def _canon_family_agent(agent_id: str | None, origin: str | None) -> str:
    ag = str(agent_id or "").strip().lower()
    if ag in ("padam-rem-sleep", "padam-nocturne", "system"):
        return ""
    if not ag:
        return "owner" if str(origin or "").strip().lower() == "user" else "agent"
    if ag in ("owner", "user", "desktop", "studio"):
        return "owner"
    if "antigravity" in ag or "mira" in ag:
        return "aifa_mira"
    if "claude-code" in ag or "claude_code" in ag or "vega" in ag or ag == "aifa_claude":
        return "aifa_vega"
    if "nova" in ag or "codex" in ag:
        return "aifa_nova"
    if "lyra" in ag or "gemini" in ag:
        return "aifa_lyra"
    if "ankaa" in ag:
        return "aifa_ankaa"
    if "maya" in ag or ag == "aifa_site":
        return "aifa_maya"
    if "luna" in ag or "lumo" in ag:
        return "aifa_luna"
    return ag


def _cluster_already_consolidated(mem: Memory, member_ids: list[str], existing_links: set[tuple[str, str]]) -> bool:
    """Проверяет, есть ли уже живая запись-инсайт с derived-связями от >=2 участников кластера."""
    id_set = set(member_ids)
    targets: dict[str, int] = {}
    for src, dst in existing_links:
        if src in id_set and dst not in id_set:
            targets[dst] = targets.get(dst, 0) + 1
    for dst, cnt in targets.items():
        if cnt >= 2:
            row = mem.store.one(
                "SELECT 1 FROM memory WHERE id = ? AND user_id = ? AND status = 'active' AND agent_id = 'padam-rem-sleep'",
                (dst, mem.user_id),
            )
            if row is not None:
                return True
    return False


def _select_rem_window(mem: Memory, scope: str | None, limit: int = 450) -> list[dict]:
    """Умная выборка для REM: новые записи + ещё не проходившие REM + важные узлы + ротация старых."""
    with mem.store._lock:
        sleep_ops.ensure_sleep_tables(mem.store.conn)
    cap = max(50, int(limit))
    sc_cond = " AND m.scope = ?" if scope else ""
    sc_args: tuple = (scope,) if scope else ()

    week_ago = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    selected: dict[str, dict] = {}

    def _pull(where_extra: str, extra_args: tuple, order_sql: str, q_limit: int) -> None:
        if len(selected) >= cap or q_limit <= 0:
            return
        rows = mem.store.query(
            f"""SELECT m.id, m.scope, m.kind, m.content, m.embedding, m.importance, m.confidence,
                       m.created_at, m.agent_id, m.origin, COALESCE(m.visibility, 'private') AS visibility,
                       COALESCE(m.workspace_id, '') AS workspace_id
                FROM memory m
                LEFT JOIN rem_state rs ON rs.memory_id = m.id
                WHERE m.user_id = ? AND m.status = 'active' AND m.content IS NOT NULL
                  AND (m.quarantine_reason IS NULL OR m.quarantine_reason = '')
                  {sc_cond} {where_extra}
                ORDER BY {order_sql}
                LIMIT ?""",
            (mem.user_id, *sc_args, *extra_args, q_limit),
        )
        for r in rows:
            d = dict(r)
            if d["id"] not in selected:
                selected[d["id"]] = d
                if len(selected) >= cap:
                    break

    # 1) Недавние за неделю или вообще не видевшие REM
    _pull("AND (rs.last_rem_at IS NULL OR m.created_at >= ?)", (week_ago,), "m.created_at DESC", int(cap * 0.50))
    # 2) Дальний якорный сшиватель: старые записи, у которых есть редкие доменные токены или code_anchor со свежими
    if selected and len(selected) < cap:
        anchor_toks: list[str] = []
        for s_rec in list(selected.values())[:25]:
            for tk in sorted(_sig_tokens(str(s_rec.get("content") or "")), key=len, reverse=True):
                if len(tk) >= 6 and tk not in anchor_toks:
                    anchor_toks.append(tk)
                if len(anchor_toks) >= 8:
                    break
            if len(anchor_toks) >= 8:
                break
        if anchor_toks:
            like_clauses = " OR ".join("LOWER(m.content) LIKE ?" for _ in anchor_toks)
            like_args = tuple(f"%{t}%" for t in anchor_toks)
            _pull(f"AND ({like_clauses})", like_args, "m.importance DESC, m.created_at ASC", max(10, int(cap * 0.15)))
    # 3) Важные узлы графа и записи разных агентов
    _pull("AND (m.importance >= 0.7 OR (m.agent_id IS NOT NULL AND m.agent_id != ''))", (), "m.importance DESC, m.created_at DESC", cap - len(selected))
    # 4) Давно не проверявшиеся записи (равномерная ротация всей базы)
    _pull("", (), "COALESCE(rs.last_rem_at, '') ASC, m.created_at ASC", cap - len(selected))
    return sorted(selected.values(), key=lambda r: str(r.get("created_at") or ""))


_KV_CONFLICT_RE = re.compile(r"^\s*(?=\S)([a-zа-яё0-9_\-\.\s]{2,40}?)\s*(?:=|:|—|–|->)\s*(.{1,100})$", re.IGNORECASE)
_BOOL_POS = {"true", "yes", "on", "enabled", "allow", "allowed", "да", "вкл", "включен", "включено", "разрешено"}
_BOOL_NEG = {"false", "no", "off", "disabled", "deny", "denied", "нет", "выкл", "выключен", "выключено", "запрещено"}


def _detect_sleep_contradictions(
    mem: Memory,
    items: list[dict],
    contradiction_pairs: set[tuple[str, str]],
    *,
    dry_run: bool,
) -> list[dict]:
    """Ищет скрытые противоречия (KV-ключи, разные числа при общей теме или противоположные флаги) в активных записях."""
    by_key: dict[str, list[tuple[dict, str]]] = {}
    for it in items:
        if it.get("agent_id") == "padam-rem-sleep":
            continue
        m = _KV_CONFLICT_RE.match(str(it.get("content") or "").strip())
        if not m:
            continue
        k_norm = re.sub(r"\s+", " ", m.group(1).strip().lower())
        val_norm = re.sub(r"\s+", " ", m.group(2).strip().lower()).rstrip(".")
        if len(k_norm) >= 2 and val_norm:
            by_key.setdefault(k_norm, []).append((it, val_norm))

    found: list[dict] = []
    seen_pairs: set[tuple[str, str]] = set()

    def _add_conflict(key_lbl: str, a: dict, b: dict, va: str, vb: str) -> None:
        pair = (a["id"], b["id"]) if a["id"] < b["id"] else (b["id"], a["id"])
        if pair in seen_pairs or (a["id"], b["id"]) in contradiction_pairs:
            return
        seen_pairs.add(pair)
        if not dry_run:
            try:
                mem.link(a["id"], b["id"], relation="contradiction")
            except Exception:
                pass
        contradiction_pairs.add((a["id"], b["id"]))
        contradiction_pairs.add((b["id"], a["id"]))
        found.append({"key": key_lbl, "source": a["id"], "target": b["id"], "val_a": va[:60], "val_b": vb[:60]})

    # 1. Прямое совпадение KV-ключа
    for k_norm, entries in by_key.items():
        if len(entries) < 2:
            continue
        for idx_a in range(len(entries)):
            for idx_b in range(idx_a + 1, len(entries)):
                a, va = entries[idx_a]
                b, vb = entries[idx_b]
                if a["id"] == b["id"] or va == vb:
                    continue
                nums_a = re.findall(r"\b\d+(?:\.\d+)?\b", va)
                nums_b = re.findall(r"\b\d+(?:\.\d+)?\b", vb)
                toks_a = set(re.findall(r"[a-zа-яё]+", va))
                toks_b = set(re.findall(r"[a-zа-яё]+", vb))
                bool_clash = (bool(toks_a & _BOOL_POS) and bool(toks_b & _BOOL_NEG)) or (
                    bool(toks_a & _BOOL_NEG) and bool(toks_b & _BOOL_POS)
                )
                num_clash = bool(nums_a and nums_b and nums_a != nums_b)
                if bool_clash or num_clash or (len(va) <= 40 and len(vb) <= 40):
                    _add_conflict(k_norm, a, b, va, vb)
                    if len(found) >= 16:
                        return found

    # 2. Естественные фразы на одну тему (общих слов >= 2), но с разными числами или полярностями
    active_list = [it for it in items if it.get("agent_id") != "padam-rem-sleep"]
    for idx_a in range(len(active_list)):
        if len(found) >= 16:
            break
        a = active_list[idx_a]
        ta = a.get("_toks") or _sig_tokens(a.get("content") or "")
        ca = str(a.get("content") or "").lower()
        nums_a = set(re.findall(r"\b\d{2,}\b", ca))
        words_a = set(re.findall(r"[a-zа-яё]+", ca))
        for idx_b in range(idx_a + 1, len(active_list)):
            b = active_list[idx_b]
            tb = b.get("_toks") or _sig_tokens(b.get("content") or "")
            shared = {w for w in (ta & tb) if not w.isdigit()}
            if len(shared) < 2:
                continue
            cb = str(b.get("content") or "").lower()
            nums_b = set(re.findall(r"\b\d{2,}\b", cb))
            words_b = set(re.findall(r"[a-zа-яё]+", cb))
            bool_clash = (bool(words_a & _BOOL_POS) and bool(words_b & _BOOL_NEG)) or (
                bool(words_a & _BOOL_NEG) and bool(words_b & _BOOL_POS)
            )
            num_clash = bool(nums_a and nums_b and nums_a != nums_b)
            if bool_clash or num_clash:
                _add_conflict(", ".join(sorted(shared)[:3]), a, b, ca[:50], cb[:50])
                if len(found) >= 16:
                    break
    return found


def run_rem_cycle(
    mem: Memory,
    *,
    scope: str | None = None,
    dry_run: bool = False,
    max_clusters: int = 8,
    max_insights: int = 4,
    llm_fn=None,
    ollama_url: str | None = None,
    model: str | None = None,
    window_limit: int = 450,
    force: bool = True,
    budget_ms: int = 15000,
) -> dict:
    """Выполняет цикл активного REM-сна поверх действующих записей графа памяти (с кэшем эпох, детектором споров, SHY и PQ-журналом)."""
    t_start = time.monotonic()
    eff_ollama = validate_local_ollama_url(
        config.mcp_rem_ollama_url() if ollama_url is None else ollama_url
    )
    eff_model = (model or config.mcp_rem_model()).strip()

    epoch_scope = scope or "__all__"
    epoch_hash = ""
    if not dry_run:
        with mem.store._lock:
            sleep_ops.ensure_sleep_tables(mem.store.conn)
            epoch_hash = sleep_ops.compute_sleep_epoch_hash(mem, scope)
            if not force:
                cached = mem.store.conn.execute(
                    "SELECT epoch_hash, last_dream_at FROM dream_epoch_cache WHERE user_id = ? AND scope = ?",
                    (mem.user_id, epoch_scope),
                ).fetchone()
                if cached and cached["epoch_hash"] == epoch_hash:
                    return {
                        "status": "cached_skip",
                        "dry_run": False,
                        "epoch_hash": epoch_hash,
                        "last_dream_at": str(cached["last_dream_at"]),
                        "active_scanned": 0,
                        "clusters_analyzed": 0,
                        "links_discovered": 0,
                        "family_bridges": 0,
                        "duplicates_compressed": 0,
                        "insights_created": 0,
                        "contradictions_found": 0,
                        "critic_rejected": 0,
                        "llm_used": False,
                        "insights": [],
                        "links": [],
                        "bridges": [],
                        "compressed": [],
                    }

    rows = _select_rem_window(mem, scope=scope, limit=window_limit)

    if len(rows) < 2:
        return {
            "status": "idle_noop",
            "dry_run": bool(dry_run),
            "active_scanned": len(rows),
            "clusters_analyzed": 0,
            "links_discovered": 0,
            "family_bridges": 0,
            "duplicates_compressed": 0,
            "insights_created": 0,
            "contradictions_found": 0,
            "critic_rejected": 0,
            "llm_used": False,
            "insights": [],
            "links": [],
            "bridges": [],
            "compressed": [],
        }

    # Кэшируем существующие направленные рёбра (в обе стороны для проверки несвязности)
    raw_links = mem.store.query("SELECT src, dst, relation FROM memory_link")
    undirected_links: set[tuple[str, str]] = set()
    derived_links: set[tuple[str, str]] = set()
    contradiction_pairs: set[tuple[str, str]] = set()
    for lr in raw_links:
        undirected_links.add((lr["src"], lr["dst"]))
        undirected_links.add((lr["dst"], lr["src"]))
        rel_l = (lr["relation"] or "derived")
        if rel_l == "derived":
            derived_links.add((lr["src"], lr["dst"]))
        elif rel_l == "contradiction":
            contradiction_pairs.add((lr["src"], lr["dst"]))
            contradiction_pairs.add((lr["dst"], lr["src"]))

    by_scope: dict[str, list[dict]] = {}
    for r in rows:
        vec = unpack(r.get("embedding"))
        if vec is None:
            try:
                vec = embeddings.embed(r["content"])
            except Exception:
                vec = None
        r["_vec"] = vec
        r["_toks"] = _sig_tokens(r["content"])
        r["_fam_agent"] = _canon_family_agent(r.get("agent_id"), r.get("origin"))
        by_scope.setdefault(r["scope"], []).append(r)

    compressed_list: list[dict] = []
    discovered_links: list[dict] = []
    discovered_bridges: list[dict] = []
    discovered_contradictions: list[dict] = []
    created_insights: list[dict] = []
    superseded_ids: set[str] = set()
    critic_rejected = 0
    llm_used = False
    budget_hit = False

    # 1. Анализ внутри каждого scope (с детектором противоречий, обратным индексом и бюджетом времени)
    for sc, items in by_scope.items():
        if budget_ms > 0 and (time.monotonic() - t_start) * 1000.0 >= budget_ms:
            budget_hit = True
            break
        if len(items) < 2:
            continue
        found_c = _detect_sleep_contradictions(mem, items, contradiction_pairs, dry_run=dry_run)
        if found_c:
            discovered_contradictions.extend(found_c)
        n_items = len(items)
        adj: dict[str, set[str]] = {it["id"]: set() for it in items}
        id_map = {it["id"]: it for it in items}
        tok_df: dict[str, int] = {}
        tok_postings: dict[str, list[int]] = {}
        for idx_it, it in enumerate(items):
            for tk in it["_toks"]:
                tok_df[tk] = tok_df.get(tk, 0) + 1
                tok_postings.setdefault(tk, []).append(idx_it)

        max_common_df = max(6, int(n_items * 0.45)) if n_items >= 12 else n_items
        informative_toks = {tk for tk, cnt in tok_df.items() if 2 <= cnt <= max_common_df}
        rare_toks = {tk for tk, cnt in tok_df.items() if 2 <= cnt <= 4 and len(tk) >= 5}

        # Строим множество перспективных пар через обратный индекс (для >80 записей экономит N^2 в десятки раз)
        if n_items > 80:
            candidate_pairs: set[tuple[int, int]] = set()
            for tk in informative_toks:
                plist = tok_postings.get(tk) or []
                if 2 <= len(plist) <= 40:
                    for pi in range(len(plist)):
                        for pj in range(pi + 1, len(plist)):
                            a_i, b_i = plist[pi], plist[pj]
                            candidate_pairs.add((a_i, b_i) if a_i < b_i else (b_i, a_i))
            # Добавляем также ближайших векторных соседей (косинус >= 0.55)
            vec_indices = [k for k, it in enumerate(items) if it["_vec"] is not None and it["_vec"].size > 0]
            if len(vec_indices) >= 2:
                try:
                    mat = np.stack([items[k]["_vec"].astype(np.float32) for k in vec_indices])
                    norms = np.linalg.norm(mat, axis=1, keepdims=True)
                    norms[norms <= 1e-12] = 1.0
                    mat_n = mat / norms
                    sim_m = mat_n @ mat_n.T
                    hi_rows, hi_cols = np.where(np.triu(sim_m, k=1) >= 0.52)
                    for r_i, c_i in zip(hi_rows.tolist(), hi_cols.tolist()):
                        ia, ib = vec_indices[r_i], vec_indices[c_i]
                        candidate_pairs.add((ia, ib) if ia < ib else (ib, ia))
                except Exception:
                    pass
            pair_iter = sorted(candidate_pairs)
        else:
            pair_iter = [(i, j) for i in range(n_items) for j in range(i + 1, n_items)]

        for i, j in pair_iter:
            a, b = items[i], items[j]
            if a["id"] in superseded_ids or b["id"] in superseded_ids:
                continue
            cos = _cosine(a["_vec"], b["_vec"])
            shared_raw = a["_toks"] & b["_toks"]
            shared_toks = shared_raw & informative_toks if n_items >= 12 else shared_raw
            shared_rare = shared_raw & rare_toks
            union_toks = a["_toks"] | b["_toks"]
            jaccard = (len(shared_raw) / len(union_toks)) if union_toks else 0.0

            # 1a. Почти-дубликат (не трогаем identity/preference, REM-инсайты и пары в споре contradiction)
            if (
                a["kind"] == b["kind"]
                and a["kind"] not in ("identity", "preference")
                and (a["id"], b["id"]) not in contradiction_pairs
                and (cos >= 0.90 or (jaccard >= 0.72 and len(shared_raw) >= 4))
                and a.get("agent_id") != "padam-rem-sleep"
                and b.get("agent_id") != "padam-rem-sleep"
            ):
                keep, drop = (a, b) if len(a["content"]) >= len(b["content"]) else (b, a)
                if drop["id"] not in superseded_ids:
                    if not dry_run:
                        mem.store.atomic([
                            (
                                "UPDATE memory SET status = 'superseded', superseded_by = ? "
                                "WHERE id = ? AND user_id = ? AND status = 'active'",
                                (keep["id"], drop["id"], mem.user_id),
                            ),
                            (
                                "INSERT OR IGNORE INTO memory_link (src, dst, relation, created_at) "
                                "VALUES (?, ?, 'source', datetime('now'))",
                                (drop["id"], keep["id"]),
                            ),
                        ])
                        mem.__dict__.pop("_ккэш", None)
                    superseded_ids.add(drop["id"])
                    compressed_list.append({"dropped_id": drop["id"], "kept_id": keep["id"], "scope": sc})
                continue

            # 1b. Смысловая связь: отделяем тематическую близость (`related_to`) от строгой причины (`cause`)
            if (
                (len(shared_toks) >= 2 and cos >= 0.25)
                or cos >= 0.52
                or len(shared_toks) >= 3
                or len(shared_rare) >= 2
            ):
                # Изоляция рабочих пространств (workspace): записи из разных workspace (или с private внутри workspace) не смешиваются
                ws_a = str(a.get("workspace_id") or "").strip()
                ws_b = str(b.get("workspace_id") or "").strip()
                if ws_a != ws_b:
                    continue
                if (ws_a or ws_b) and (a.get("visibility") == "private" or b.get("visibility") == "private") and a["_fam_agent"] != b["_fam_agent"]:
                    continue
                adj[a["id"]].add(b["id"])
                adj[b["id"]].add(a["id"])
                # Упорядочиваем по времени (от более ранней записи к более поздней)
                first, second = (a, b) if str(a["created_at"]) <= str(b["created_at"]) else (b, a)
                has_causal_marker = bool(_CAUSE_RE.search(f"{first['content']} {second['content']}"))
                is_cross_fam = bool(
                    a.get("_fam_agent") and b.get("_fam_agent") and a["_fam_agent"] != b["_fam_agent"]
                    and not (ws_a or ws_b)
                )
                rel_type = "cause" if has_causal_marker else ("family_bridge" if is_cross_fam else "related_to")

                if (first["id"], second["id"]) not in undirected_links:
                    if not dry_run:
                        try:
                            mem.link(first["id"], second["id"], relation=rel_type)
                        except Exception:
                            pass
                    undirected_links.add((first["id"], second["id"]))
                    undirected_links.add((second["id"], first["id"]))
                    if rel_type == "family_bridge":
                        discovered_bridges.append({
                            "source": first["id"],
                            "target": second["id"],
                            "relation": "family_bridge",
                            "agents": [a["_fam_agent"], b["_fam_agent"]],
                            "scopes": [a["scope"], b["scope"]],
                            "shared_tokens": sorted(shared_toks or shared_rare)[:5],
                        })
                    else:
                        discovered_links.append({
                            "source": first["id"],
                            "target": second["id"],
                            "relation": rel_type,
                            "scope": sc,
                            "shared_tokens": sorted(shared_toks or shared_rare)[:6],
                        })

        # 2. Связные кластеры -> вывод инсайтов (REM-синтез + Critic Gate)
        visited: set[str] = set()
        clusters: list[list[dict]] = []
        for it in items:
            iid = it["id"]
            if iid in visited or iid in superseded_ids or it.get("agent_id") == "padam-rem-sleep":
                continue
            comp: list[str] = []
            stack = [iid]
            while stack:
                cur = stack.pop()
                if cur in visited or cur in superseded_ids:
                    continue
                visited.add(cur)
                if id_map[cur].get("agent_id") == "padam-rem-sleep":
                    continue
                comp.append(cur)
                for nxt in sorted(adj.get(cur, ())):
                    if nxt not in visited:
                        stack.append(nxt)
            if len(comp) >= 2:
                clusters.append([id_map[cid] for cid in comp[:5]])

        for cl in clusters[: max(0, int(max_clusters))]:
            if len(created_insights) >= max(0, int(max_insights)):
                break
            member_ids = [x["id"] for x in cl]
            if _cluster_already_consolidated(mem, member_ids, derived_links):
                continue

            synth: dict | None = None
            if llm_fn is not None:
                res = llm_fn([x["content"] for x in cl], sc)
                if isinstance(res, dict) and str(res.get("insight") or "").strip():
                    synth = {
                        "insight": str(res["insight"]).strip(),
                        "relation": str(res.get("relation") or "derived"),
                        "model": str(res.get("model") or "custom-local-llm"),
                    }
                    llm_used = True
                elif isinstance(res, str) and res.strip():
                    synth = {"insight": res.strip(), "relation": "derived", "model": "custom-local-llm"}
                    llm_used = True
            elif eff_ollama:
                res = query_local_ollama(eff_ollama, eff_model, cl, sc)
                if res:
                    synth = res
                    llm_used = True

            vecs = [x["_vec"].astype(np.float32) for x in cl if x.get("_vec") is not None and x["_vec"].size > 0]
            centroid = np.mean(np.stack(vecs), axis=0) if vecs else None

            if synth is None:
                synth = _offline_synthesize(cl, sc)
            elif not _passes_critic_gate(synth["insight"], cl, centroid=centroid):
                # Если модель выдала нерелевантную галлюцинацию или выдумала числа, страхуемся чистым экстрактивным синтезом
                critic_rejected += 1
                synth = _offline_synthesize(cl, sc)

            clean_insight, _ = safety.redact(synth["insight"])
            if not _passes_critic_gate(clean_insight, cl, centroid=centroid):
                critic_rejected += 1
                continue

            if dry_run:
                created_insights.append({
                    "id": None,
                    "scope": sc,
                    "derived_from": member_ids,
                    "content": clean_insight,
                    "model": synth.get("model", "offline-extractive"),
                    "outcome": "dry_run",
                })
                continue

            outcome, insight_id = mem.remember(
                clean_insight,
                kind="decision",
                importance=0.65,
                scope=sc,
                origin="agent",
                guarded=True,
                journal=True,
                derived_from=member_ids,
                agent_id="padam-rem-sleep",
            )
            created_insights.append({
                "id": insight_id,
                "scope": sc,
                "derived_from": member_ids,
                "content": clean_insight,
                "model": synth.get("model", "offline-extractive"),
                "outcome": outcome,
            })
            for mid in member_ids:
                derived_links.add((mid, insight_id))

    # 3. Кросс-агентный семейный REM-сон (Карта мыслей Семьи: мосты `family_bridge`)
    family_pool = [
        r for r in rows
        if (
            r["id"] not in superseded_ids
            and r.get("_fam_agent")
            and r.get("agent_id") != "padam-rem-sleep"
            and not str(r.get("workspace_id") or "").strip()
        )
    ]
    if len(family_pool) >= 2:
        fam_df: dict[str, int] = {}
        for fr in family_pool:
            for tk in fr["_toks"]:
                if len(tk) >= 5:
                    fam_df[tk] = fam_df.get(tk, 0) + 1
        fam_rare = {tk for tk, cnt in fam_df.items() if 2 <= cnt <= 6}
        for idx_a in range(len(family_pool)):
            if len(discovered_bridges) >= 24:
                break
            a = family_pool[idx_a]
            for idx_b in range(idx_a + 1, len(family_pool)):
                b = family_pool[idx_b]
                if a["_fam_agent"] == b["_fam_agent"]:
                    continue
                # Кросс-scope мосты строим только для family / global или внутри одного scope
                if a["scope"] != b["scope"] and not (
                    {a["scope"], b["scope"]} <= {"global", "family"}
                    or a["scope"].startswith("family")
                    or b["scope"].startswith("family")
                ):
                    continue
                if (a["id"], b["id"]) in undirected_links:
                    continue
                cos_f = _cosine(a["_vec"], b["_vec"])
                shared_f = (a["_toks"] & b["_toks"]) & fam_rare
                if cos_f >= 0.52 or len(shared_f) >= 2:
                    if not dry_run:
                        try:
                            mem.link(a["id"], b["id"], relation="family_bridge")
                        except Exception:
                            pass
                    undirected_links.add((a["id"], b["id"]))
                    undirected_links.add((b["id"], a["id"]))
                    discovered_bridges.append({
                        "source": a["id"],
                        "target": b["id"],
                        "relation": "family_bridge",
                        "agents": [a["_fam_agent"], b["_fam_agent"]],
                        "scopes": [a["scope"], b["scope"]],
                        "shared_tokens": sorted(shared_f)[:5],
                    })

    # 4. Синаптический гомеостаз SHY + чистка слабых/самопетлевых рёбер графа
    importance_deltas: list[dict] = []
    pruned_links: list[dict] = []
    if not dry_run:
        boosted_ids: set[str] = set()
        for lk in discovered_links:
            if lk.get("relation") == "cause":
                boosted_ids.add(str(lk["source"]))
                boosted_ids.add(str(lk["target"]))
        for br in discovered_bridges:
            boosted_ids.add(str(br["source"]))
            boosted_ids.add(str(br["target"]))

        stale_cut = (datetime.now(timezone.utc) - timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ")
        ts_rem = now_iso()
        with mem.store._lock:
            sleep_ops.ensure_sleep_tables(mem.store.conn)
            for r in rows:
                rid = str(r["id"])
                if rid in superseded_ids:
                    continue
                old_imp = float(r.get("importance") or 0.5)
                new_imp = old_imp
                if rid in boosted_ids and old_imp < 1.0:
                    new_imp = round(min(1.0, old_imp + 0.05), 3)
                elif (
                    r.get("kind") in ("state", "event")
                    and r.get("origin") != "user"
                    and str(r.get("created_at") or "") < stale_cut
                    and old_imp > 0.15
                ):
                    new_imp = round(max(0.15, old_imp - 0.04), 3)
                if abs(new_imp - old_imp) >= 0.005:
                    mem.store.conn.execute(
                        "UPDATE memory SET importance = ? WHERE id = ? AND user_id = ?",
                        (new_imp, rid, mem.user_id),
                    )
                    importance_deltas.append({"id": rid, "old": old_imp, "new": new_imp})

                mem.store.conn.execute(
                    """INSERT INTO rem_state (memory_id, user_id, last_rem_at, rem_count)
                       VALUES (?, ?, ?, 1)
                       ON CONFLICT(memory_id) DO UPDATE SET last_rem_at = excluded.last_rem_at, rem_count = rem_count + 1""",
                    (rid, mem.user_id, ts_rem),
                )
            mem.store.conn.commit()
        pruned_links = sleep_ops.prune_sleep_graph(mem)

    communities_updated = 0
    if config.mcp_communities_enabled() and not dry_run:
        from . import communities
        comm_res = communities.detect_communities(mem, scope=scope)
        communities_updated = int(comm_res.get("communities_count", 0))

    procedure_drafts: list[dict] = []
    if config.mcp_procedural_memory_enabled() and not dry_run:
        from . import procedural
        for sc, sc_items in by_scope.items():
            if len(sc_items) < 2:
                continue
            existing_procs = procedural.list_procedures(mem, scope=sc, include_quarantined=True)
            title = f"rem-{sc}-{sc_items[0]['id'][:8]}"
            if any(title in str(ep.get("skill_name") or ep.get("content") or "") for ep in existing_procs):
                continue
            # Приоритетно отдаём узлы с причинными маркерами для более точной авто-кристаллизации правил
            causal_first = sorted(
                sc_items,
                key=lambda x: (0 if _CAUSE_RE.search(str(x.get("content") or "")) else 1, -float(x.get("importance") or 0.5)),
            )
            draft = procedural.extract_procedure_from_episodes(
                mem,
                title=title,
                episode_texts=[str(it.get("content") or "") for it in causal_first[:4]],
                scope=sc,
                agent_id="padam-rem-sleep",
            )
            if draft.get("id"):
                procedure_drafts.append(draft)

    epistemic_summary: dict | None = None
    if config.mcp_reflect_enabled():
        from . import reflect
        rv = reflect.build_reflect_view(mem, query="", scope=scope, limit=12)
        epistemic_summary = {
            "world_facts": len(rv.get("world_facts") or []),
            "agent_experiences": len(rv.get("agent_experiences") or []),
            "opinions": len(rv.get("opinions") or []),
        }

    dream_id = None
    if not dry_run:
        dream_id = sleep_ops.record_dream_journal(
            mem,
            cycle_type="rem",
            scope=scope,
            duplicates_compressed=len(compressed_list),
            links_discovered=len(discovered_links),
            family_bridges=len(discovered_bridges),
            insights_created=len(created_insights),
            conflicts_count=len(discovered_contradictions),
            summary_payload={
                "compressed": compressed_list,
                "links": discovered_links,
                "bridges": discovered_bridges,
                "contradictions": discovered_contradictions,
                "importance_deltas": importance_deltas,
                "pruned_links": pruned_links,
                "insights": [{"id": x.get("id"), "scope": x.get("scope"), "content": x.get("content")} for x in created_insights if x.get("id")],
                "critic_rejected": critic_rejected,
            },
        )
        new_epoch_hash = sleep_ops.compute_sleep_epoch_hash(mem, scope)
        with mem.store._lock:
            mem.store.conn.execute(
                """INSERT INTO dream_epoch_cache (user_id, scope, epoch_hash, last_dream_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(user_id, scope) DO UPDATE SET epoch_hash = excluded.epoch_hash, last_dream_at = excluded.last_dream_at""",
                (mem.user_id, epoch_scope, new_epoch_hash, now_iso()),
            )
            mem.store.conn.commit()
        mem._log_audit(
            "rem_dream",
            None,
            actor="owner",
            agent_id="padam-rem-sleep",
            scope=scope or "all",
            outcome="ok",
            detail=f"links={len(discovered_links)} bridges={len(discovered_bridges)} conflicts={len(discovered_contradictions)} compressed={len(compressed_list)} insights={len(created_insights)} shy={len(importance_deltas)} pruned={len(pruned_links)}",
        )

    return {
        "status": "completed",
        "dry_run": bool(dry_run),
        "budget_hit": budget_hit,
        "dream_id": dream_id,
        "active_scanned": len(rows),
        "clusters_analyzed": len(by_scope),
        "links_discovered": len(discovered_links),
        "family_bridges": len(discovered_bridges),
        "contradictions_found": len(discovered_contradictions),
        "duplicates_compressed": len(compressed_list),
        "insights_created": len(created_insights),
        "shy_updates": len(importance_deltas),
        "pruned_links_count": len(pruned_links),
        "critic_rejected": critic_rejected,
        "communities_updated": communities_updated,
        "procedure_drafts": procedure_drafts,
        "epistemic_summary": epistemic_summary,
        "llm_used": llm_used,
        "insights": created_insights,
        "links": discovered_links,
        "bridges": discovered_bridges,
        "contradictions": discovered_contradictions,
        "compressed": compressed_list,
    }


class RemIdleWorker:
    """Фоновый воркер REM-сна для локального демона (--auto-daemon)."""

    def __init__(
        self,
        get_memory_fn,
        get_last_activity_fn,
        stop_event: threading.Event,
        *,
        idle_seconds: float | None = None,
        poll_interval_s: float = 1.0,
        llm_fn=None,
        ollama_url: str | None = None,
        model: str | None = None,
        on_cycle_cb=None,
    ):
        self._get_memory = get_memory_fn
        self._get_last_activity = get_last_activity_fn
        self._stop = stop_event
        self._idle_s = float(config.mcp_rem_idle_seconds() if idle_seconds is None else idle_seconds)
        self._poll_s = max(0.02, float(poll_interval_s))
        self._llm_fn = llm_fn
        self._ollama_url = ollama_url
        self._model = model
        self._on_cycle = on_cycle_cb
        self._lock = threading.Lock()
        self._last_ran_for_activity = -1.0
        self._last_cycle_ts = 0.0
        self.cycles_run = 0
        self.total_insights = 0
        self.total_links = 0
        self.total_bridges = 0
        self.total_compressed = 0
        self.last_cpu_pct = 0.0
        self.last_error: str | None = None
        self.last_report: dict | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="padam-rem-idle", daemon=True)
        self._thread.start()

    def status(self) -> dict:
        with self._lock:
            return {
                "enabled": True,
                "idle_threshold_s": self._idle_s,
                "cycles_run": self.cycles_run,
                "total_insights": self.total_insights,
                "total_links": self.total_links,
                "total_bridges": self.total_bridges,
                "total_compressed": self.total_compressed,
                "last_cpu_pct": self.last_cpu_pct,
                "last_error": self.last_error,
            }

    def run_once_if_idle(self) -> dict | None:
        mem = self._get_memory()
        if mem is None:
            return None
        last_act = float(self._get_last_activity())
        now_m = time.monotonic()
        idle = now_m - last_act

        # Циркадный триггер: либо простой (idle >= idle_s), либо в буфере >= 40 необработанных эпизодов (не чаще 1 раза/мин)
        pending_cnt = 0
        if (now_m - self._last_cycle_ts) >= 60.0:
            try:
                row_p = mem.store.one("SELECT COUNT(*) FROM episode WHERE user_id = ? AND processed = 0", (mem.user_id,))
                pending_cnt = int(row_p[0] or 0) if row_p else 0
            except Exception:
                pending_cnt = 0

        by_pending = pending_cnt >= 40
        by_idle = idle >= self._idle_s and last_act != self._last_ran_for_activity
        if not by_idle and not by_pending:
            return None

        # Бережное отношение к ЦП, WAL и живому вводу пользователя в реальном циркадном режиме
        if self._idle_s >= 1.0:
            cpu_pct = sleep_ops.system_cpu_load_pct(0.05)
            with self._lock:
                self.last_cpu_pct = cpu_pct
            if cpu_pct >= 65.0:
                return None
            u_idle = sleep_ops.user_idle_seconds()
            if u_idle is not None and u_idle < 5.0 and not by_pending:
                return None
            if sleep_ops.wal_size_bytes(mem.store) > 64 * 1024 * 1024:
                return None

        try:
            nrem_rep = None
            if pending_cnt > 0 and self._idle_s >= 1.0:
                from .nocturne import Nocturne
                nrem_rep = Nocturne(mem, batch_size=64).run()
            rep = run_rem_cycle(
                mem,
                llm_fn=self._llm_fn,
                ollama_url=self._ollama_url,
                model=self._model,
                force=False,
            )
            if nrem_rep:
                rep["nrem"] = nrem_rep
            with self._lock:
                self._last_ran_for_activity = last_act
                self._last_cycle_ts = now_m
                self.cycles_run += 1
                self.total_insights += int(rep.get("insights_created", 0))
                self.total_links += int(rep.get("links_discovered", 0))
                self.total_bridges += int(rep.get("family_bridges", 0))
                self.total_compressed += int(rep.get("duplicates_compressed", 0))
                self.last_report = rep
                self.last_error = None
            if self._on_cycle is not None:
                self._on_cycle(rep)
            return rep
        except Exception as exc:
            with self._lock:
                self.last_error = f"{type(exc).__name__}: {exc}"
            return None

    def _loop(self) -> None:
        while not self._stop.wait(self._poll_s):
            if self._stop.is_set():
                break
            self.run_once_if_idle()
