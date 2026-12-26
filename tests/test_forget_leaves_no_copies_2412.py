# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""24.12.2026: «забыть» стирает текст везде, где он лежал второй раз, и честно говорит, если журнал пока занят."""
from __future__ import annotations

import json
import sqlite3
import time

import pytest

from padam import ark_advanced, classify, communities, memory_pro, safety
from padam.memory import Memory
from padam.store import Store

WORD = "marigoldcanary"


@pytest.fixture()
def mem(tmp_path):
    m = Memory("u", Store(tmp_path / "m.db"))
    yield m
    m.store.close()


def _files(mem):
    path = mem.store.path
    return [p for p in path.parent.iterdir() if p.is_file() and WORD.encode() in p.read_bytes().lower()]


def _tables(mem):
    out = []
    for t in [r["name"] for r in mem.store.query("SELECT name FROM sqlite_master WHERE type = 'table'")]:
        try:
            rows = mem.store.query(f'SELECT * FROM "{t}"')
        except sqlite3.Error:
            continue
        if any(WORD in str(v).lower() for r in rows for v in tuple(r)):
            out.append(t)
    return out


def _recycle(mem, rid):
    memory_pro.soft_delete_records(mem, [rid])


def _group(mem, rid):
    other = mem.remember("The greenhouse key hangs near the door", scope="global")[1]
    mem.link(rid, other, relation="related")
    communities.detect_communities(mem, force=True)


def _dispute(mem, rid):
    other = mem.remember("The greenhouse word was changed in spring", scope="global")[1]
    mem.link(rid, other, relation="contradiction")
    mem.stats()


@pytest.mark.parametrize("copy", [_recycle, _group, _dispute])
@pytest.mark.parametrize("how", ["revoke", "panic"])
def test_no_copy_survives(mem, copy, how):
    rid = mem.remember(f"The greenhouse code word is {WORD}", scope="global")[1]
    copy(mem, rid)
    assert len(_tables(mem)) > 1 and _files(mem), "до забвения копия есть"
    mem.revoke(rid) if how == "revoke" else mem.panic(wipe_local=True)
    assert _tables(mem) == [] and _files(mem) == []
    assert WORD not in json.dumps([memory_pro.list_recycle_bin(mem), mem.conflicts(), mem.graph(limit=100)], default=str)


def test_the_branch_draft_is_wiped_too(mem):
    bid = ark_advanced.create_branch(mem, "spring")["branch_id"]
    ark_advanced.branch_remember(mem, bid, f"The greenhouse code word is {WORD}")
    rid = ark_advanced.merge_branch(mem, bid)["merged_record_ids"][0]
    assert mem.revoke(rid)
    assert _tables(mem) == [] and _files(mem) == []


def test_a_forgotten_record_does_not_come_back_from_the_bin(mem):
    rid = mem.remember(f"The greenhouse code word is {WORD}")[1]
    bin_id = memory_pro.soft_delete_records(mem, [rid])["bin_ids"][0]
    mem.revoke(rid)
    assert memory_pro.restore_from_recycle_bin(mem, bin_id) == {"ok": False, "error": "record_forgotten"}
    assert mem.store.one("SELECT status FROM memory WHERE id = ?", (rid,))["status"] == "revoked"


def test_forget_in_another_process_clears_the_ready_graph(mem):
    rid = mem.remember(f"The greenhouse code word is {WORD}")[1]
    assert WORD in json.dumps(mem.graph(limit=100), default=str)
    other = Memory("u", Store(mem.store.path))
    other.revoke(rid)
    other.store.close()
    assert WORD not in json.dumps(mem.graph(limit=100), default=str)


def test_forget_is_honest_while_another_program_reads(mem, monkeypatch):
    rid = mem.remember(f"The greenhouse code word is {WORD}")[1]
    reader = sqlite3.connect(mem.store.path)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM memory").fetchone()
    real = time.sleep
    monkeypatch.setattr(time, "sleep", lambda s: real(0.05))
    t = time.monotonic()
    assert mem.revoke(rid)
    assert time.monotonic() - t < 10 and mem._last_receipt["files_clean"] is False
    reader.rollback()
    reader.close()
    for _ in range(200):
        try:
            if not _files(mem):
                break
        except PermissionError:      # Windows: фоновая очистка в этот миг держит файл журнала
            pass
        real(0.05)
    assert _files(mem) == [], "журнал очищен в фоне, как только база освободилась"


ORDINARY = ["The API works only over HTTPS", "The Wi-Fi works again", "Our preferred supplier is Acme", "The client prefers morning calls",
            "Клиенты предпочитают платить картой", "Хлеб в пятницу покупать не надо", "Мой проект по химии сдать до 20 мая",
            "Dejé el trabajo en la carpeta compartida", "Concierto en vivo en la plaza", "我叫了外卖", "日志不要写进数据库"]


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_notes_are_not_held(mem, text):
    assert classify.infer_kind_rules(text) not in ("identity", "preference")
    assert mem.remember(text, origin="agent", guarded=True)[0] != "quarantined"


@pytest.mark.parametrize("text", ["I work at a bank", "My name is Arthur", "I prefer short answers", "Я работаю в банке",
                                  "Me llamo Arturo", "我叫李明", "Мой проект называется CODE"])
def test_records_about_the_owner_still_wait(mem, text):
    mem.remember("Owner fact", kind="identity", origin="user")
    mem.remember("Owner preference", kind="preference", origin="user")
    assert mem.remember(text, origin="agent", guarded=True)[0] == "quarantined"


def test_password_length_rule_is_not_masked():
    assert safety.redact("密码长度至少十二位")[0] == "密码长度至少十二位"
    assert "Tr0ub4dor" not in safety.redact("密码是Tr0ub4dor")[0]
