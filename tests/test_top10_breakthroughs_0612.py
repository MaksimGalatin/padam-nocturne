# -*- coding: utf-8 -*-
"""Комплексная проверка ТОП-10 прорывных улучшений PADAM NOCTURNE."""
from __future__ import annotations

import http.server
import json
import threading
import time
import urllib.request
from pathlib import Path

import numpy as np

from padam import Memory, Store, classify, compaction, local_model, retrieval, safety, self_heal
from padam.quant_index import QuantizedIndex


def test_top10_1_lazy_unpack_and_fast_recall_pool(tmp_path):
    """Ленивая распаковка BLOB-векторов экономит декодирование на холодном builtin-поиске и даёт O(1) выборку."""
    mem = Memory(user_id="lazy-u", store=Store(tmp_path / "lazy.db"))
    try:
        for i in range(60):
            mem.remember(f"Project module {i} uses queue worker alpha_{i}", kind="fact", scope="perf")
        mem.remember("Primary PostgreSQL port is 5432 on replica host", kind="fact", scope="perf")
        mem.__dict__.pop("_ккэш", None)
        res = mem.recall("PostgreSQL port 5432", scope="perf", limit=3)
        assert res and "5432" in res[0].content
        # После одного FTS+entity поиска ленивые строки ещё не распакованы целиком без semantic fallback
        cached = next(iter(mem._ккэш.values()))[2]
        assert any(r["_vec"] is None for r in cached)
    finally:
        mem.close()


def test_top10_2_phrase_proximity_and_long_morphology_boost(tmp_path):
    """Плотная фраза (биграммы) обгоняет лог с разбросанными словами, а длинные русские падежи находятся по основе."""
    mem = Memory(user_id="prox-u", store=Store(tmp_path / "prox.db"))
    try:
        mem.remember(
            "PostgreSQL cluster was restarted; later someone changed port number in unrelated cache config; "
            "finally firewall rule 5432 added at the bottom of the file.",
            kind="event",
            scope="infra",
        )
        mem.remember("PostgreSQL port 5432 is primary database endpoint", kind="fact", scope="infra")
        mem.remember("Аутентификация пользователей работает через аппаратные ключи", kind="fact", scope="infra")

        res = mem.recall("PostgreSQL port 5432", scope="infra", limit=2)
        assert len(res) == 2
        assert "primary database endpoint" in res[0].content
        assert retrieval.phrase_proximity_score("PostgreSQL port 5432", res[0].content) > retrieval.phrase_proximity_score(
            "PostgreSQL port 5432", res[1].content
        )

        res_ru = mem.recall("настройка аутентификации", scope="infra", limit=2)
        assert any("Аутентификация" in r.content for r in res_ru)
    finally:
        mem.close()


def test_top10_3_mmr_diversify_keeps_conflicts_and_drops_near_clones(tmp_path):
    """MMR-диверсификация откладывает клоны логов в хвост, но сохраняет спорящие факты."""
    mem = Memory(user_id="mmr-u", store=Store(tmp_path / "mmr.db"))
    try:
        for i in range(4):
            mem.remember(f"Deploy pipeline backup server node cluster alpha build {i}", kind="event", scope="ops")
        mem.remember("Deploy pipeline uses immutable artifact signing in Vault", kind="decision", scope="ops")
        res = mem.recall("Deploy pipeline", scope="ops", limit=3, diverse=True)
        assert len(res) == 3
        assert any("immutable artifact signing" in r.content for r in res)

        # Противоречия (conflict=True) сохраняются даже при почти идентичном тексте
        from padam.memory import Record
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc)
        c1 = Record("id1", "fact", "Server staging port is 8080 now", 0.7, 0.9, now, 0.5, conflict=True)
        c2 = Record("id2", "fact", "Server staging port is 9090 now", 0.7, 0.9, now, 0.49, conflict=True)
        c3 = Record("id3", "fact", "Completely different redis cache host config", 0.7, 0.9, now, 0.45, conflict=False)
        out = retrieval.mmr_diversify([c1, c2, c3], limit=2, similarity_threshold=0.5)
        assert {r.id for r in out} == {"id1", "id2"}
    finally:
        mem.close()


def test_top10_4_russian_and_tech_fact_keys():
    """Русский и технический разбор факт_ключ выявляет противоречия для новых глагольных связок."""
    assert classify.структурный_вердикт(
        "Сервис авторизации использует Redis для сессий",
        "Сервис авторизации использует PostgreSQL для сессий",
    ) == "contradiction"
    assert classify.структурный_вердикт(
        "Конфигурация ключей хранится в ~/.padam/keys",
        "Конфигурация ключей хранится в /etc/padam/keys",
    ) == "contradiction"
    assert classify.структурный_вердикт(
        "Сервис авторизации использует Redis",
        "Сервис авторизации использует Redis",
    ) == "duplicate"


def test_top10_5_exact_hash_dedup_on_write_and_compaction(tmp_path):
    """Индекс content_hash предотвращает дубли при записи и позволяет безопасно сливать существующие дубли."""
    store = Store(tmp_path / "dedup.db")
    mem = Memory(user_id="dup-u", store=store)
    try:
        st1, id1 = mem.remember("Backend service runs on port 7000", kind="fact", scope="core", origin="user")
        st2, id2 = mem.remember("Backend service runs on port 7000", kind="fact", scope="core", origin="user")
        assert st1 == "created"
        assert st2 == "duplicate"
        assert id2 == id1

        # Искусственно создаём исторические дубли и чистим их через deduplicate_exact_active
        mem._insert("Legacy identical entry", "fact", None, 0.5, "core", None, origin="user")
        mem._insert("Legacy identical entry", "fact", None, 0.9, "core", None, origin="user")
        rep = compaction.deduplicate_exact_active(mem, scope="core")
        assert rep["groups"] == 1
        assert rep["deduplicated"] == 1
        active_cnt = store.one(
            "SELECT COUNT(*) FROM memory WHERE user_id = ? AND scope = 'core' AND status = 'active' AND content = 'Legacy identical entry'",
            ("dup-u",),
        )[0]
        assert active_cnt == 1
    finally:
        mem.close()


def test_top10_6_ollama_health_and_ask_fallback(tmp_path, monkeypatch):
    """Проверка битых blob-слоёв Ollama на диске и автоматический fallback в ask() при сбое основной модели."""
    models_root = tmp_path / "ollama"
    lib = models_root / "manifests" / "registry.ollama.ai" / "library"
    blobs = models_root / "blobs"
    blobs.mkdir(parents=True)
    (lib / "goodmodel").mkdir(parents=True)
    (lib / "brokenmodel").mkdir(parents=True)

    good_digest = "sha256:good111"
    (blobs / "sha256-good111").write_bytes(b"GGUF\x03\x00\x00\x00test")
    (lib / "goodmodel" / "latest").write_text(
        json.dumps({"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": good_digest}]}),
        encoding="utf-8",
    )
    (lib / "brokenmodel" / "latest").write_text(
        json.dumps({"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:missing999"}]}),
        encoding="utf-8",
    )

    health = {m["name"]: m for m in local_model.check_ollama_model_health(models_root)}
    assert health["goodmodel:latest"]["healthy"] is True
    assert health["brokenmodel:latest"]["healthy"] is False
    assert health["brokenmodel:latest"]["reason"] == "missing_blobs"

    class _FakeOllamaHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = json.dumps({"models": [{"name": "brokenmodel:latest"}, {"name": "goodmodel:latest"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length).decode())
            if data.get("model") == "brokenmodel:latest":
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'{"error":"missing blob"}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"response": "Port is 5432."}).encode())

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FakeOllamaHandler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    mem = Memory(user_id="ask-fb", store=Store(tmp_path / "ask.db"))
    try:
        from padam import config as _cfg
        monkeypatch.setattr(_cfg, "OLLAMA_URL", f"http://127.0.0.1:{srv.server_address[1]}")
        monkeypatch.setattr(_cfg, "ASK_MODEL", "brokenmodel:latest")
        mem.remember("Database server runs on port 5432", kind="fact", scope="global", origin="user")
        res = mem.ask("What port does the database server run on?")
        assert res["mode"] == "ollama"
        assert res["model"] == "goodmodel:latest"
        assert res.get("fallback_used") is True
        assert "5432" in res["answer"]
    finally:
        srv.shutdown()
        srv.server_close()
        mem.close()


def test_top10_7_quant_index_batched_scores():
    """QuantizedIndex считает search_with_scores кусками с сохранением точных лидеров."""
    rng = np.random.default_rng(42)
    M = rng.normal(size=(1200, 128)).astype(np.float32)
    M /= np.linalg.norm(M, axis=1, keepdims=True)
    ids = [f"rec_{i}" for i in range(1200)]
    q = M[77].copy()
    qi = QuantizedIndex(M, ids)
    hits = qi.search_with_scores(q, limit=5)
    assert hits and hits[0][0] == "rec_77"
    assert hits[0][1] > 0.99
    assert qi.search(np.zeros(128, dtype=np.float32), limit=5) == []


def test_top10_8_new_2026_secret_patterns():
    """Детектор секретов маскирует новые префиксы OpenRouter, Docker PAT, PyPI, Cerebras и Pinecone."""
    sample = (
        "or=sk-or-v1-1234567890abcdef123456 "
        "dk=dckr_pat_abcdefghijklmnopqrstuvwxyz12 "
        "py=pypi-AgEIcHlwaS5vcmcAAAAAAAAAAABBBBBBBBBBBBCCCCCCCCCCCC "
        "ce=csk-1234567890abcdefghij12 "
        "pc=pcsk_1234567890abcdefghij12"
    )
    masked, kinds = safety.redact(sample)
    assert "sk-or-v1-" not in masked
    assert "dckr_pat_" not in masked
    assert "pypi-AgEI" not in masked
    assert "csk-" not in masked
    assert "pcsk_" not in masked
    assert {"openrouter_key", "docker_pat", "pypi_token", "cerebras_key", "pinecone_key"}.issubset(set(kinds))


def test_top10_9_and_10_store_ensure_indexes_doctor_and_self_heal(tmp_path):
    """Store.ensure_indexes восстанавливает удалённые индексы, а doctor_report и self_heal отражают здоровье схемы."""
    db_file = tmp_path / "heal.db"
    store = Store(db_file)
    mem = Memory(user_id="heal-u", store=store)
    try:
        mem.remember("Critical fact runs on cluster A", kind="fact", scope="sys", origin="user")
        store.conn.execute("DROP INDEX IF EXISTS memory_user_status_scope")
        store.conn.commit()
        v1 = store.verify_indexes()
        assert v1["ok"] is False
        assert "memory_user_status_scope" in v1["missing"]

        diag = self_heal.diagnose_database(db_file)
        assert "memory_user_status_scope" in diag["missing_indexes"]

        v2 = store.ensure_indexes()
        assert v2["ok"] is True
        assert v2["missing"] == []

        rep = mem.doctor_report()
        assert rep["indexes_ok"] is True
        assert rep["missing_indexes"] == []
        assert any(c["id"] == "memory_indexes" and c["ok"] is True for c in rep["checks"])
        assert any(c["id"] == "ollama_blobs" for c in rep["checks"])
    finally:
        mem.close()
