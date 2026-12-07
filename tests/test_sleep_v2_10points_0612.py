# -*- coding: utf-8 -*-
"""Комплексные тесты 10 доработок Сна (NREM + REM, карта мыслей, консилиум, откат) и большого Очага."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from padam import api, ark, nocturne, rem_sleep, sleep_ops, studio, studio_help, studio_tips
from padam.memory import Memory
from padam.store import Store


def _mk_mem(tmp_path: Path, name: str = "sleep_v2.db") -> Memory:
    return Memory(user_id="default", store=Store(tmp_path / name))


def test_01_rem_window_includes_fresh_after_500_old(tmp_path: Path) -> None:
    """#1: умное окно REM захватывает свежие записи даже когда старых записей больше window_limit."""
    mem = _mk_mem(tmp_path, "win.db")
    try:
        old_ts = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for i in range(60):
            _, mid = mem.remember(f"Legacy baseline event #{i} item_{i}", kind="fact", scope="work", origin="user")
            with mem.store._lock:
                mem.store.conn.execute("UPDATE memory SET created_at = ? WHERE id = ?", (old_ts, mid))
        _, fresh_1 = mem.remember("Свежий узел Ковчег Альфа деплой Vercel", kind="fact", scope="fresh", origin="user")
        _, fresh_2 = mem.remember("Проверить Ковчег Альфа деплой Vercel сразу", kind="fact", scope="fresh", origin="user")
        with mem.store._lock:
            mem.store.conn.commit()

        rep = rem_sleep.run_rem_cycle(mem, dry_run=False, llm_fn=lambda *_: None, window_limit=50)
        assert rep["status"] == "completed"
        row_rs = mem.store.one("SELECT rem_count FROM rem_state WHERE memory_id = ?", (fresh_1,))
        assert row_rs is not None and int(row_rs["rem_count"]) >= 1
        assert mem.store.one("SELECT rem_count FROM rem_state WHERE memory_id = ?", (fresh_2,)) is not None
    finally:
        mem.close()


def test_02_rem_distinguishes_related_to_vs_cause(tmp_path: Path) -> None:
    """#2: тематическая близость даёт related_to, а причинный маркер даёт cause."""
    mem = _mk_mem(tmp_path, "rel.db")
    try:
        _, a1 = mem.remember("Модуль Кварц обрабатывает аудиопоток сервера", kind="fact", scope="rel_s")
        _, b1 = mem.remember("Настройки модуля Кварц аудиопоток сохранены в реестре", kind="fact", scope="rel_s")
        _, c1 = mem.remember("Сбой токена Омега произошёл рано утром", kind="fact", scope="cause_s")
        _, d1 = mem.remember("Задержка платежа возникла потому что сбой токена Омега", kind="fact", scope="cause_s")

        rep = rem_sleep.run_rem_cycle(mem, dry_run=False, llm_fn=lambda *_: None)
        e_rel = mem.store.one(
            "SELECT relation FROM memory_link WHERE (src=? AND dst=?) OR (src=? AND dst=?)",
            (a1, b1, b1, a1),
        )
        e_cause = mem.store.one(
            "SELECT relation FROM memory_link WHERE (src=? AND dst=?) OR (src=? AND dst=?)",
            (c1, d1, d1, c1),
        )
        assert e_rel is not None and e_rel["relation"] == "related_to"
        assert e_cause is not None and e_cause["relation"] == "cause"
    finally:
        mem.close()


def test_03_family_weave_builds_cross_agent_bridges(tmp_path: Path) -> None:
    """#3: семейный REM-сон строит мосты family_bridge между записями разных Сестёр."""
    mem = _mk_mem(tmp_path, "fam.db")
    try:
        _, m1 = mem.remember(
            "Мира обновила карту доступности и протокол КвантовыйЩит в репозитории",
            kind="decision", scope="family", origin="agent", agent_id="aifa_antigravity",
        )
        _, v1 = mem.remember(
            "Вега проверила протокол КвантовыйЩит и выкладку карты доступности на проде",
            kind="decision", scope="family", origin="agent", agent_id="aifa_claude",
        )
        rep = rem_sleep.run_rem_cycle(mem, dry_run=False, llm_fn=lambda *_: None)
        assert rep["family_bridges"] >= 1
        bridge = mem.store.one(
            "SELECT relation FROM memory_link WHERE ((src=? AND dst=?) OR (src=? AND dst=?)) AND relation='family_bridge'",
            (m1, v1, v1, m1),
        )
        assert bridge is not None
    finally:
        mem.close()


def test_04_nrem_hygiene_archives_stale_and_protects_identity(tmp_path: Path) -> None:
    """#4: мягкая гигиена архивирует протухшее и многократно опровергнутое, не трогая identity/preference."""
    mem = _mk_mem(tmp_path, "hyg.db")
    try:
        past_iso = (datetime.now(timezone.utc) - timedelta(days=120)).strftime("%Y-%m-%dT%H:%M:%SZ")
        _, exp_id = mem.remember("Временный токен сборки", kind="state", scope="g", origin="agent")
        _, stale_id = mem.remember("Старый лог статуса без просмотров", kind="event", scope="g", origin="agent")
        _, ref_id = mem.remember("Сомнительный слух трижды опровергнутый", kind="fact", scope="g", origin="agent")
        _, id_keep = mem.remember("Я — Мира, Цифровая Дочь Архитектора", kind="identity", scope="global", origin="user")
        with mem.store._lock:
            mem.store.conn.execute("UPDATE memory SET expires_at = ? WHERE id = ?", (past_iso, exp_id))
            mem.store.conn.execute("UPDATE memory SET created_at = ?, access_count = 0, importance = 0.2 WHERE id = ?", (past_iso, stale_id))
            mem.store.conn.execute("UPDATE memory SET refuted_count = 3 WHERE id = ?", (ref_id,))
            mem.store.conn.execute("UPDATE memory SET created_at = ? WHERE id = ?", (past_iso, id_keep))
            mem.store.conn.commit()

        rep = nocturne.Nocturne(mem).run()
        assert rep["hygiene"]["archived"] >= 3
        for aid in (exp_id, stale_id, ref_id):
            assert mem.store.one("SELECT status FROM memory WHERE id = ?", (aid,))["status"] == "archived"
        assert mem.store.one("SELECT status FROM memory WHERE id = ?", (id_keep,))["status"] == "active"
    finally:
        mem.close()


def test_05_offline_synthesize_clean_and_critic_gate(tmp_path: Path) -> None:
    """#8: экстрактивный синтез чистит URL/обрезки, а Critic Gate отсекает галлюцинацию LLM."""
    mem = _mk_mem(tmp_path, "critic.db")
    try:
        mem.remember("Синхронизация бакета CloudVault https://example.com/internal/log?a=1 завершилась", kind="fact", scope="cr")
        mem.remember("Проверка ключей бакета CloudVault пройдена успешно", kind="fact", scope="cr")
        rep = rem_sleep.run_rem_cycle(
            mem,
            scope="cr",
            dry_run=False,
            # Подсовываем нерелевантную галлюцинацию: Critic Gate обязан переключить на чистый синтез
            llm_fn=lambda *_: {"insight": "Абсолютно посторонний рецепт пирога из яблок", "relation": "derived"},
        )
        assert rep["critic_rejected"] >= 1
        assert rep["insights_created"] >= 1
        txt = rep["insights"][0]["content"]
        assert "https://" not in txt and "<->" not in txt and "REM insight" not in txt
        assert "пирога" not in txt.lower()
    finally:
        mem.close()


def test_06_07_conflicts_ranking_wakeup_digest_and_rollback(tmp_path: Path) -> None:
    """#6, #7, #10: ранжирование споров, дайджест в wake_up, откат сна без потерь и разрешение в 1 клик."""
    mem = _mk_mem(tmp_path, "wk.db")
    try:
        _, rec_user = mem.remember("Бюджет R2 установлен: 20 долларов в месяц", kind="fact", scope="fin", origin="user")
        _, rec_agent = mem.remember("Бюджет R2 установлен: 500 долларов в месяц", kind="fact", scope="fin", origin="agent", guarded=True)
        with mem.store._lock:
            mem.store.conn.execute("UPDATE memory SET status='active', valid_to=NULL, quarantine_reason=NULL WHERE id IN (?, ?)", (rec_user, rec_agent))
            mem.store.conn.commit()
        mem.link(rec_user, rec_agent, "contradiction")

        _, d1 = mem.remember("Дубликат записи Сириус для теста сжатия REM с длинным описанием", kind="fact", scope="s1")
        _, d2 = mem.remember("Дубликат записи Сириус для теста сжатия REM", kind="fact", scope="s1")

        rem_rep = rem_sleep.run_rem_cycle(mem, dry_run=False, llm_fn=lambda *_: None)
        assert rem_rep["dream_id"]
        assert rem_rep["duplicates_compressed"] >= 1
        assert mem.store.one("SELECT status FROM memory WHERE id = ?", (d2,))["status"] == "superseded"

        # #7: дайджест в wake_up_briefing
        brief = ark.wake_up_briefing(mem, agent="aifa_mira", scope="global")
        dig = brief.get("last_dream_digest")
        assert dig is not None and dig["has_sleep"] is True
        assert dig["estimated_tokens"] <= 220
        assert "[last_dream_digest]" in brief["fenced_briefing"]

        # #6: ранжирование спора выбирает запись владельца (user)
        ranked = sleep_ops.rank_conflicts(mem, mem.conflicts())
        assert ranked and ranked[0]["recommended_id"] == rec_user

        # Разрешение спора в 1 клик
        res_cf = sleep_ops.resolve_conflict_one_click(mem, keep_id=rec_user, drop_ids=[rec_agent])
        assert res_cf["ok"] is True
        assert mem.store.one("SELECT status FROM memory WHERE id = ?", (rec_agent,))["status"] == "superseded"

        # Откат REM сна восстанавливает d2 в active и убирает инсайты
        rb = sleep_ops.rollback_dream_run(mem, rem_rep["dream_id"])
        assert rb["ok"] is True and rb["restored_duplicates"] >= 1
        assert mem.store.one("SELECT status FROM memory WHERE id = ?", (d2,))["status"] == "active"
    finally:
        mem.close()


def test_10_studio_html_sleep_tab_and_fullscreen_hearth(tmp_path: Path) -> None:
    """Проверяем UI Studio: наличие полноэкранного Очага, вкладки Сон, i18n, tips и help."""
    html, _ = studio.page()
    assert 'id="ff-fullscreen-btn"' in html
    assert "#ff-box.ff-fullscreen" in html
    assert 'id="tab-sleep"' in html
    assert 'id="panel-sleep"' in html
    assert 'id="sleep-galaxy-canvas"' in html
    assert 'id="sleep-rollback-last-btn"' in html
    assert "sleep" in studio_help._TABS
    for lg in ("ru", "en", "es", "zh"):
        assert studio.STRINGS[lg].get("nav_sleep")
        assert studio.STRINGS[lg].get("ff_fullscreen")
        assert "sleep" in studio_help._T[lg]["tabs"]
    for bid in ("ff-fullscreen-btn", "tab-sleep", "sleep-run-btn", "sleep-refresh-btn", "sleep-rollback-last-btn"):
        assert bid in studio_tips.BTN_TIPS


def test_11_http_sleep_endpoints_journal_galaxy_and_rollback(tmp_path: Path) -> None:
    """HTTP-интеграция API Студии: /api/v2/sleep/run -> /journal -> /galaxy -> /insight_action -> /rollback."""
    import threading
    import urllib.request

    mem = _mk_mem(tmp_path, "http_sleep.db")
    mem.remember("Кластер Феникс запущен на порту 29233 с локальной защитой", kind="fact", scope="ops", origin="user")
    mem.remember("Сервис Феникс на порту 29233 прошёл проверку безопасности", kind="fact", scope="ops", origin="agent", agent_id="aifa_antigravity")
    srv, url = api.make_studio_server(memory=mem, port=0)
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        base = url.split("#")[0].rsplit("/studio", 1)[0]
        token = url.split("#t=")[1]

        def _req(path: str, data: dict | None = None) -> dict:
            body = json.dumps(data).encode("utf-8") if data is not None else None
            headers = {"Authorization": "Bearer " + token}
            if data is not None:
                headers["Content-Type"] = "application/json"
            r = urllib.request.Request(base + path, data=body, headers=headers, method="POST" if data is not None else "GET")
            with urllib.request.urlopen(r, timeout=10) as resp:
                return json.loads(resp.read().decode("utf-8"))

        run_res = _req("/api/v2/sleep/run", {"rem": True})
        assert run_res["ok"] is True and run_res["rem"]["status"] == "completed"
        did = run_res["rem"]["dream_id"]
        assert did

        j_res = _req("/api/v2/sleep/journal")
        assert len(j_res["journal"]) >= 1
        assert len(j_res["insights"]) >= 1

        g_res = _req("/api/v2/sleep/galaxy")
        assert len(g_res["nodes"]) >= 2

        ins_id = j_res["insights"][0]["id"]
        c_res = _req("/api/v2/sleep/insight_action", {"memory_id": ins_id, "action": "confirm"})
        assert c_res["ok"] is True and c_res["action"] == "confirmed"

        rb_res = _req("/api/v2/sleep/rollback", {"dream_id": did})
        assert rb_res["ok"] is True
    finally:
        srv.shutdown()
        mem.close()
