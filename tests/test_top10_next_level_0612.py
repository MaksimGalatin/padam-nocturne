# -*- coding: utf-8 -*-
"""Комплексные автотесты для всех 10 улучшений (06.12.2026)."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import numpy as np

from padam import bench_compare, classify, config, embeddings, local_model, quant_index, rem_sleep, router, session_pack
from padam.memory import Memory
from padam.store import Store, new_id, now_iso, pack


REPO_ROOT = Path(__file__).resolve().parent.parent


def _mk_mem(tmp_path: Path, name: str = "test.db") -> Memory:
    return Memory(user_id="tester", store=Store(tmp_path / name))


def test_01_fast_conflicts_cache_and_invalidation(tmp_path: Path) -> None:
    mem = _mk_mem(tmp_path, "conflicts.db")
    try:
        mem.remember("Сервер работает на порту 8080", kind="fact", scope="global")
        assert mem.conflicts() == []
        # Повторный вызов попадает в SQLite-кэш _padam_fast_cache
        cached = mem.store.one("SELECT stamp FROM _padam_fast_cache LIMIT 1")
        assert cached is not None

        # Добавляем противоречие по карточке Ключ: Значение (имитируем параллельный импорт в active) -> memory_stamp меняется
        _, r1 = mem.remember("Город: Лима", kind="fact", scope="global")
        _, r2 = mem.remember("Город: Манты", kind="fact", scope="global")
        assert r1 and r2
        with mem.store._lock:
            mem.store.conn.raw.execute("UPDATE memory SET status='active', valid_to=NULL WHERE id=?", (r1,))
            mem.store.conn.raw.commit()
            mem.store.writes += 1
        cfl = mem.conflicts()
        assert len(cfl) >= 1
        assert any(r1 in [x["id"] for x in grp["records"]] or r2 in [x["id"] for x in grp["records"]] for grp in cfl)
    finally:
        mem.close()


def test_02_lazy_blob_skipped_on_fts_hit(tmp_path: Path) -> None:
    prev = os.environ.get("PADAM_EMBED_BACKEND")
    os.environ["PADAM_EMBED_BACKEND"] = "builtin"
    try:
        mem = _mk_mem(tmp_path, "nob.db")
        try:
            mem.remember("Синхрофазотрон работает в режиме 7 ТэВ", kind="fact", scope="global")
            res = mem.recall("синхрофазотрон", scope="global", limit=5)
            assert res and "Синхрофазотрон" in res[0].content
            # Для встроенного эмбеддера при сработке FTS5/entity BLOB-векторы даже не читаются
            kcache = mem.__dict__.get("_ккэш", {})
            assert kcache, "ожидался кеш кандидатов"
            last_rows = next(iter(kcache.values()))[2]
            assert last_rows._lazy_emb_loaded is False
        finally:
            mem.close()
    finally:
        if prev is None:
            os.environ.pop("PADAM_EMBED_BACKEND", None)
        else:
            os.environ["PADAM_EMBED_BACKEND"] = prev


def test_03_classify_kv_cards_and_dialog_guard() -> None:
    k1 = classify.разобрать_факт("Порт API: 9443")
    k2 = classify.разобрать_факт("Порт API = 8080")
    assert k1[0] == k2[0] == "порт api ="
    assert k1[1] == "9443" and k2[1] == "8080"

    k3 = classify.разобрать_факт("Project Language: Python 3.11")
    k4 = classify.разобрать_факт("project language = Rust")
    assert k3[0] == k4[0] == "project language ="

    # Защита от диалоговых префиксов, дат и URL
    assert classify.разобрать_факт("user: Привет, как дела?")[0] != "user ="
    assert classify.разобрать_факт("https://example.com:8443/path")[0] != "https ="
    assert classify.разобрать_факт("[2026-12-06] Заметка: что-то важное длинное " * 5)[0] != "[2026-12-06] заметка ="


def test_04_quant_index_disk_cache_and_auto_2000(tmp_path: Path, monkeypatch) -> None:
    rng = np.random.default_rng(7)
    dim = 64
    M = rng.normal(size=(500, dim)).astype(np.float32)
    M /= np.linalg.norm(M, axis=1, keepdims=True)
    ids = [f"rec-{i}" for i in range(500)]
    q = M[42].copy()

    qi = quant_index.QuantizedIndex(M, ids)
    cache_file = tmp_path / "idx.qidx.npz"
    qi.save_cache(cache_file, stamp="42:500")
    assert cache_file.is_file()

    # Неверная метка отбрасывается
    assert quant_index.QuantizedIndex.load_cache(cache_file, expected_stamp="99:500") is None

    loaded_calls: list[list[str]] = []

    def _loader(target_ids: list[str]) -> dict[str, np.ndarray]:
        loaded_calls.append(list(target_ids))
        idx_map = {rid: i for i, rid in enumerate(ids)}
        return {rid: M[idx_map[rid]] for rid in target_ids if rid in idx_map}

    qi_disk = quant_index.QuantizedIndex.load_cache(cache_file, expected_stamp="42:500", vector_loader=_loader)
    assert qi_disk is not None and qi_disk.M is None
    hits = qi_disk.search(q, 5, min_sim=0.2)
    assert hits and hits[0] == "rec-42"
    assert loaded_calls and len(loaded_calls[0]) < 500

    # Автопереход при >2000 записях для не-builtin модели с созданием .qidx.*.npz и нулевым полным чтением на 2-м поиске
    mem = _mk_mem(tmp_path, "q2100.db")
    try:
        model_tag = "custom:test-64"
        n_rows = 2050
        V = rng.normal(size=(n_rows, dim)).astype(np.float32)
        V /= np.linalg.norm(V, axis=1, keepdims=True)
        now = now_iso()
        with mem.store._lock:
            cur = mem.store.conn.raw
            batch = []
            for i in range(n_rows):
                batch.append((
                    f"qrec-{i}", "tester", "global", "fact", f"neutral entry #{i}", pack(V[i]), model_tag,
                    0.5, 1.0, now, now, now, "active", now, now, "owner", "private",
                ))
            cur.executemany(
                """INSERT INTO memory (id, user_id, scope, kind, content, embedding, embedding_model,
                       importance, confidence, created_at, last_seen_at, last_confirmed_at, status,
                       valid_from, learned_at, origin, visibility)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                batch,
            )
            cur.commit()
            mem.store.writes += 1

        monkeypatch.setattr(embeddings, "embed_with_model", lambda text: (V[1777].copy(), model_tag))
        res1 = mem.recall("arbitrary semantic probe", scope="global", limit=5)
        assert res1 and res1[0].id == "qrec-1777"
        qfiles = list(tmp_path.glob("q2100.db.qidx.*.npz"))
        assert qfiles, "должен был сохраниться дисковый кэш .qidx.*.npz"

        # Сбрасываем RAM-кэш, имитируя холодный старт нового процесса -> берём с диска без ensure_matrices()
        mem.__dict__.pop("_ккэш", None)
        res2 = mem.recall("arbitrary semantic probe", scope="global", limit=5)
        assert res2 and res2[0].id == "qrec-1777"
        kcache = mem.__dict__.get("_ккэш", {})
        last_rows = next(iter(kcache.values()))[2]
        assert last_rows._lazy_emb_loaded is False
    finally:
        mem.close()


def test_05_graph_bridge_and_rem_rare_tokens(tmp_path: Path) -> None:
    mem = _mk_mem(tmp_path, "graph.db")
    try:
        _, a_id = mem.remember("Проект Зеркало использует шифр Кузнечик", kind="fact", scope="global")
        _, b_id = mem.remember("Протокол Квазар отвечает за обмен ключами", kind="fact", scope="global")
        mem.link(a_id, b_id, "cause")

        # Прямой поиск по слову 'Кузнечик' даёт только 1 запись, при graph_bridge=True добирает 1-hop 'Квазар'
        hits = mem.recall("Кузнечик", scope="global", limit=5, graph_bridge=True)
        hit_ids = [r.id for r in hits]
        assert a_id in hit_ids and b_id in hit_ids
        bridged = next(r for r in hits if r.id == b_id)
        assert "graph_bridge" in bridged.strategies

        # Проверка связей по редким токенам (len>=5, df=2..4) в rem_sleep
        _, r_x = mem.remember("Сервер Альтаир перенесён на резервную площадку Гиперион", kind="fact", scope="work")
        _, r_y = mem.remember("Кластер Гиперион для узла Альтаир успешно прошёл аудит", kind="fact", scope="work")
        summary = rem_sleep.run_rem_cycle(mem, scope="work", dry_run=False, llm_fn=lambda *_: None)
        assert summary["links_discovered"] >= 1 and summary["links"]
        edge = mem.store.one(
            "SELECT relation FROM memory_link WHERE (src=? AND dst=?) OR (src=? AND dst=?)",
            (r_x, r_y, r_y, r_x),
        )
        assert edge is not None
    finally:
        mem.close()


def test_06_session_pack_bugfix_priorities_and_budget(tmp_path: Path) -> None:
    mem = _mk_mem(tmp_path, "sp.db")
    try:
        mem.remember("Меня зовут Архитектор Галатин", kind="identity", scope="global")
        mem.remember("Рабочий язык — только русский", kind="preference", scope="global")
        _, c_old = mem.remember("Город: Лима", kind="fact", scope="global")
        mem.remember("Город: Манты", kind="fact", scope="global")
        with mem.store._lock:
            mem.store.conn.raw.execute("UPDATE memory SET status='active', valid_to=NULL WHERE id=?", (c_old,))
            mem.store.conn.raw.commit()
            mem.store.writes += 1
        mem.remember("Квантовый модуль DeltaMerge отвечает за репликацию", kind="fact", scope="global")

        pack_res = session_pack.build_session_pack(
            mem,
            agent_id="aifa_antigravity",
            topic="DeltaMerge репликация",
            scope="global",
            token_budget=180,
            touch_heartbeat=True,
        )
        assert pack_res["ok"] is True
        assert pack_res["budget_tokens"] == 180
        assert 1 <= pack_res["tokens_used"] <= 185
        assert "identity" in pack_res["included_sections"]
        assert "memory_conflicts" in pack_res["included_sections"]

        # При большем бюджете исправленный memory.recall(..., limit=6) обязательно включает найденный Record по топику
        big_pack = session_pack.build_session_pack(
            mem,
            agent_id="aifa_antigravity",
            topic="DeltaMerge репликация",
            scope="global",
            token_budget=1200,
            touch_heartbeat=False,
        )
        assert "DeltaMerge" in big_pack["fenced_context"]
        assert "topic_recall" in big_pack["included_sections"]
    finally:
        mem.close()


def test_07_ollama_health_indicator_and_warmup_filter(tmp_path: Path, monkeypatch) -> None:
    mdir = tmp_path / "ollama"
    lib = mdir / "manifests" / "registry.ollama.ai" / "library"
    blobs = mdir / "blobs"
    blobs.mkdir(parents=True)

    # 1. Здоровая GGUF-модель
    ok_digest = "sha256:1111111111111111"
    (blobs / ok_digest.replace(":", "-")).write_bytes(b"GGUF" + b"\x00" * 1024)
    (lib / "qwen3").mkdir(parents=True)
    (lib / "qwen3" / "8b").write_text(
        json.dumps({"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": ok_digest}]}),
        encoding="utf-8",
    )

    # 2. Битая модель (отсутствует blob)
    bad_digest = "sha256:2222222222222222"
    (lib / "gemma4").mkdir(parents=True)
    (lib / "gemma4" / "e4b").write_text(
        json.dumps({"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": bad_digest}]}),
        encoding="utf-8",
    )

    health = local_model.check_ollama_model_health(mdir)
    by_name = {h["name"]: h for h in health}
    assert by_name["qwen3:8b"]["healthy"] is True
    assert by_name["gemma4:e4b"]["healthy"] is False
    assert by_name["gemma4:e4b"]["reason"] == "missing_blobs"

    monkeypatch.setenv("OLLAMA_MODELS", str(mdir))
    ov = local_model.overview()
    assert ov["ollama_health_ok"] is False
    assert any(b["name"] == "gemma4:e4b" for b in ov["ollama_broken_models"])

    # router.recommend_local_model и warmup_local_model пропускают битые/-cloud/embed и берут здоровую
    monkeypatch.setattr(
        router,
        "probe_local_backend",
        lambda timeout_s=0.6: {
            "online": True,
            "url": "http://127.0.0.1:11434/v1",
            "models": ["gemma4:e4b", "gpt-oss:120b-cloud", "bge-m3:latest", "qwen3:8b"],
            "health": health,
            "broken_models": [by_name["gemma4:e4b"]],
            "error": "",
        },
    )
    rec = router.recommend_local_model()
    assert rec["recommended_model"] == "qwen3:8b"
    assert rec["healthy_models"] == ["qwen3:8b"]

    called_urls: list[tuple[str, bytes]] = []

    class _FakeResp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def _fake_urlopen(req, timeout=30.0):
        called_urls.append((req.full_url, req.data))
        return _FakeResp()

    monkeypatch.setattr(router.urllib.request, "urlopen", _fake_urlopen)
    wres = router.warmup_local_model()
    assert wres["ok"] is True
    assert wres["model"] == "qwen3:8b"
    assert json.loads(called_urls[0][1].decode("utf-8"))["model"] == "qwen3:8b"


def test_08_recall_many_single_sql_and_rbac(tmp_path: Path) -> None:
    mem = _mk_mem(tmp_path, "many.db")
    try:
        _, r_work = mem.remember("Микросервис Аполлон настроен в рабочей зоне", kind="fact", scope="work")
        _, r_home = mem.remember("Датчик Аполлон контролирует полив дома", kind="fact", scope="home")
        _, r_priv = mem.remember("Приватный пароль Аполлон только для владельца", kind="fact", scope="secret_scope")
        assert r_work and r_home and r_priv

        hits = mem.recall_many("Аполлон", ["work", "home"], limit=5)
        ids = {h.id for h in hits}
        assert r_work in ids and r_home in ids
        assert r_priv not in ids
        assert {h.scope for h in hits} == {"work", "home"}
    finally:
        mem.close()


def test_09_rust_cookie_and_android_jvm_tests_present() -> None:
    lock_txt = (REPO_ROOT / "desktop" / "tauri" / "Cargo.lock").read_text(encoding="utf-8")
    m = re.search(r'\[\[package\]\]\s+name = "cookie"\s+version = "([^"]+)"\s+source = [^\n]+\s+checksum = "([^"]+)"', lock_txt)
    assert m is not None
    assert tuple(map(int, m.group(1).split("."))) >= (0, 18, 3), m.group(1)      # 0.18.3 закрыла GHSA-8wcq-xq25-7fhm
    glib = re.search(r'name = "glib"\nversion = "([^"]+)"', lock_txt.replace("\r\n", "\n"))
    assert glib and tuple(map(int, glib.group(1).split("."))) >= (0, 20, 0)     # GHSA-wrw7-89jp-8q8g
    assert re.fullmatch(r"[0-9a-f]{64}", m.group(2))

    sec_kt = REPO_ROOT / "android" / "app" / "src" / "main" / "java" / "com" / "codeofdigitaleternity" / "padam" / "StudioSecurityPolicy.kt"
    test_kt = REPO_ROOT / "android" / "app" / "src" / "test" / "java" / "com" / "codeofdigitaleternity" / "padam" / "StudioSecurityPolicyTest.kt"
    gradle = (REPO_ROOT / "android" / "app" / "build.gradle.kts").read_text(encoding="utf-8")
    wf = (REPO_ROOT / ".github" / "workflows" / "android-build.yml").read_text(encoding="utf-8")

    assert sec_kt.is_file() and "isTrustedLocalStudioUrl" in sec_kt.read_text(encoding="utf-8")
    assert test_kt.is_file() and "@Test" in test_kt.read_text(encoding="utf-8")
    assert 'testImplementation("junit:junit:4.13.2")' in gradle
    assert "testDebugUnitTest" in wf and "lintDebug" in wf


def test_10_live_bench_compare_and_cli(tmp_path: Path) -> None:
    out_json = tmp_path / "bench_out.json"
    res = bench_compare.run_live_benchmark(size=260, seed=42, save_path=out_json)
    assert res["ok"] is True
    assert res["size"] == 260
    assert res["cost_usd"] == 0.0
    assert res["conflicts_detected"] >= res["conflicts_expected"]
    assert res["injections_quarantined"] == res["injections_total"] == 5
    assert len(res["report_sha256"]) == 64
    assert out_json.is_file()

    # Проверяем честную печать SHA-256 сохранённого JSON-отчёта и воспроизводимость Recall@5 между прогонами
    disk_data = json.loads(out_json.read_text(encoding="utf-8"))
    assert disk_data["report_sha256"] == res["report_sha256"]
    res2 = bench_compare.run_live_benchmark(size=260, seed=42)
    assert res["engines"]["padam_hybrid"]["recall_at_5"] == res2["engines"]["padam_hybrid"]["recall_at_5"]
    assert res["engines"]["padam_hybrid"]["recall_at_5"] >= res["engines"]["vector_only"]["recall_at_5"]

    # CLI проверка
    cp = subprocess.run(
        [sys.executable, "-m", "padam.cli", "bench-compare", "--size", "220", "--json"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert cp.returncode == 0, cp.stderr
    cli_obj = json.loads(cp.stdout)
    assert cli_obj["ok"] is True and cli_obj["size"] == 220
