# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""25.12.2026: после «забыть» не остаётся ни текста, ни вектора, ни отпечатка, по которому текст можно подобрать."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from padam import cloud_sync, erase
from padam.memory import Memory
from padam.store import Store

TEXT = "Backup phone of the neighbour is 0991234567"
PIECE = "0991234567"


def _mem(path: Path, user: str = "u") -> Memory:
    return Memory(user_id=user, store=Store(path))


def _traces(folder: Path, text: str = TEXT, piece: str = PIECE) -> list[str]:
    """Где в файлах базы ещё виден текст или его простой SHA-256."""
    raw = hashlib.sha256(text.encode("utf-8")).digest()
    marks = {"text": piece.encode(), "sha256": raw, "sha256 hex": raw.hex().encode()}
    return [f"{f.name}: {name}" for f in folder.rglob("*") if f.is_file()
            for name, mark in marks.items() if mark in f.read_bytes()]


def _row(m: Memory, rid: str) -> dict:
    return dict(m.store.one("SELECT * FROM memory WHERE id = ?", (rid,)))


def _assert_blank(m: Memory, rid: str) -> None:
    r = _row(m, rid)
    assert [r[k] for k in ("content", "embedding", "content_hash", "owner_sig", "факт_ключ")] == [None] * 5


def test_forget_leaves_neither_text_nor_guessable_fingerprint(tmp_path):
    m = _mem(tmp_path / "m.db")
    _, rid = m.remember(TEXT, kind="fact")
    assert _traces(tmp_path)                       # проба видит следы, пока запись жива
    assert m.revoke(rid)
    _assert_blank(m, rid)
    assert _traces(tmp_path) == []
    m.close()
    assert _traces(tmp_path) == []


def test_receipt_salt_is_given_once_and_never_stored(tmp_path):
    m = _mem(tmp_path / "m.db")
    _, rid = m.remember(TEXT, kind="fact")
    m.revoke(rid)
    rc = m._last_receipt
    salt = bytes.fromhex(rc["content_salt_hex"])
    assert hashlib.sha256(salt + TEXT.encode()).hexdigest() == rc["content_commitment_sha256"]
    assert "content_salt_hex" not in m.forget_receipts()[0]
    m.close()
    for f in tmp_path.rglob("*"):
        if f.is_file():
            assert salt not in f.read_bytes() and salt.hex().encode() not in f.read_bytes()


def test_receipt_says_whether_there_was_a_key(tmp_path):
    m = _mem(tmp_path / "m.db")
    _, plain = m.remember("The bakery opens at seven in the morning", kind="fact")
    _, keyed = m.remember("The dentist works on the third floor", kind="fact")
    m.store.execute("INSERT INTO anchor_key (memory_id, key_ref, created_at) VALUES (?, 'k1:abc', '2026-12-25T00:00:00+00:00')", (keyed,))
    m.revoke(plain)
    assert m._last_receipt["key_state"] == "never_existed"
    m.revoke(keyed)
    assert m._last_receipt["key_state"] == "destroyed"
    assert m.store.one("SELECT key_ref FROM anchor_key WHERE memory_id = ?", (keyed,))[0] == "destroyed"
    assert {r["key_state"] for r in m.forget_receipts()} == {"never_existed", "destroyed"}
    assert "not by an independent witness" in m._last_receipt["does_not_prove"]
    m.close()


def test_forget_from_another_device_is_as_full_as_here(tmp_path):
    m = _mem(tmp_path / "m.db")
    ep = m.observe(TEXT, role="user") if hasattr(m, "observe") else None
    _, rid = m.remember(TEXT, kind="fact")
    if ep:
        m.store.execute("UPDATE memory SET source_episode_id = ? WHERE id = ?", (ep if isinstance(ep, str) else ep[1], rid))
    assert m.erase_by_remote([rid, "no-such-id"]) == 1
    _assert_blank(m, rid)
    assert m.erase_by_remote([rid]) == 0           # повтор ничего не меняет
    m.close()
    assert _traces(tmp_path) == []


def test_forget_of_another_user_is_not_touched(tmp_path):
    m = _mem(tmp_path / "m.db", "a")
    _, rid = m.remember(TEXT, kind="fact")
    other = Memory(user_id="b", store=m.store)
    assert other.erase_by_remote([rid]) == 0
    assert _row(m, rid)["content"] == TEXT
    m.close()


def test_old_base_is_cleaned_once_and_living_records_stay(tmp_path):
    db = tmp_path / "m.db"
    m = _mem(db)
    _, gone = m.remember(TEXT, kind="fact")
    _, alive = m.remember("The library closes at nine in the evening", kind="fact")
    m.revoke(gone)
    m.close()
    raw = hashlib.sha256(TEXT.encode()).digest()
    con = sqlite3.connect(db)                      # так выглядела база прежней версии
    con.execute("UPDATE memory SET content_hash = ? WHERE id = ?", (raw, gone))
    con.execute("UPDATE forget_receipt SET content_hash_sha256 = ?, key_destroyed = 1", (raw.hex(),))
    con.execute("DELETE FROM _meta_rev WHERE k = 'forget_traces'")
    con.commit()
    con.close()
    assert _traces(tmp_path)
    m = _mem(db)
    _assert_blank(m, gone)
    assert _row(m, alive)["content"] and _row(m, alive)["content_hash"]
    assert m.forget_receipts()[0]["key_state"] == "never_existed"
    m.close()
    assert _traces(tmp_path) == []


@pytest.mark.parametrize("value", ["a" * 64, "", None, 5])
def test_plain_hash_from_another_device_is_not_accepted(value):
    assert erase.safe_receipt_hash(value) is None
    assert erase.safe_receipt_hash("c2:" + "a" * 64)


def test_tomb_recognises_the_text_and_hides_the_fingerprint():
    digest = hashlib.sha256(TEXT.encode()).hexdigest()
    t = erase.tomb(digest, "00" * 16)
    assert erase.tomb_matches(t, digest) and not erase.tomb_matches(t, digest[::-1])
    assert digest not in t and not erase.tomb_matches(digest, digest) and not erase.tomb_matches("t1:zz", digest)


def test_forgotten_text_does_not_come_back_from_the_cloud(tmp_path):
    m = _mem(tmp_path / "m.db")
    cloud_sync._ensure_tables(m)
    _, rid = m.remember(TEXT, kind="fact")
    digest = cloud_sync._sha256(TEXT)
    m.store.execute("INSERT INTO ark_cloud_sync_map (user_id, direction, local_id, content_sha256, synced_at, local_hash) "
                    "VALUES ('u', 'push', ?, ?, 1.0, ?)", (rid, digest, digest))
    m.revoke(rid)
    assert digest not in json.dumps([list(r) for r in m.store.query("SELECT content_sha256, local_hash FROM ark_cloud_sync_map")])

    def rpc(url, key, method, params):
        return {"result": {"content": [{"type": "text", "text": json.dumps({"records": [{"content": TEXT, "role": "user"}]})}]}}

    res = cloud_sync.sync_bidirectional(m, api_key="amcp_" + "x" * 24, direction="pull", rpc_fn=rpc)
    assert res["errors"] == [] and res["skipped"] == 1 and res["pulled"] == 0
    assert m.store.one("SELECT COUNT(*) FROM memory WHERE content IS NOT NULL")[0] == 0
    m.close()


def _chat(m: Memory, *messages: str) -> dict:
    from padam import chats
    return chats.save_parsed_thread(m, {
        "title": messages[0][:60], "agent_id": "aifa_claude", "source_kind": "markdown_chat", "source_ref": "file:1",
        "started_at": "2026-12-25T10:00:00+00:00", "last_message_at": "2026-12-25T10:05:00+00:00", "is_worker": 0,
        "messages": [{"role": "user", "content": x, "created_at": f"2026-12-25T10:0{i}:00+00:00"} for i, x in enumerate(messages)],
    }, sync_memory_graph=False)


def test_forgotten_text_leaves_saved_chats_and_does_not_return(tmp_path):
    m = _mem(tmp_path / "m.db")
    _chat(m, TEXT, "The weather is good today", f"By the way: {TEXT}, please call")
    _, rid = m.remember(TEXT, kind="fact")
    m.revoke(rid)
    left = [r[0] for r in m.store.query("SELECT content FROM chat_message ORDER BY seq")]
    assert left == ["", "The weather is good today", f"By the way: {TEXT}, please call"]
    assert m._last_receipt["chat_messages_still_quoting"] == 1
    assert m.store.one("SELECT COUNT(*) FROM chat_thread WHERE instr(title, 'Backup phone') OR instr(summary, 'Backup phone of the neighbour is 0991234567 |')")[0] == 0
    again = _chat(m, TEXT, "The weather is good today", f"By the way: {TEXT}, please call")
    assert again["inserted_messages"] == 0
    m.close()


def test_panic_wipes_saved_chats(tmp_path):
    m = _mem(tmp_path / "m.db")
    _chat(m, TEXT, "The weather is good today")
    m.panic(wipe_local=True)
    assert m.store.one("SELECT COUNT(*) FROM chat_message WHERE content <> ''")[0] == 0
    m.close()
    assert _traces(tmp_path) == []


def test_old_export_does_not_bring_back_copies_and_conclusions(tmp_path):
    m = _mem(tmp_path / "m.db")
    _, rid = m.remember(TEXT, kind="fact")
    m.remember(TEXT, kind="fact", scope="work")
    m.remember(f"So the neighbour {PIECE} can be called at night", kind="fact", derived_from=[rid])
    old = m.export()
    m.revoke(rid, with_derived=True)
    assert m._last_receipt["wiped_count"] == 3
    for overwrite in (False, True):
        m.import_(json.loads(json.dumps(old)), overwrite=overwrite)
        assert m.store.one("SELECT COUNT(*) FROM memory WHERE content IS NOT NULL")[0] == 0
    assert m.import_(json.loads(json.dumps(old)), overwrite=True, restore_forgotten=True) == 3   # явное решение владельца
    m.close()


def test_import_computes_the_fingerprint_itself(tmp_path):
    m = _mem(tmp_path / "a.db")
    m.remember(TEXT, kind="fact")
    old = json.loads(json.dumps(m.export()))
    empty = json.loads(json.dumps(old))
    empty["memory"][0].update(content=None, status="revoked")
    old["memory"][0]["content_hash"] = "ab" * 32
    n, k = _mem(tmp_path / "n.db"), _mem(tmp_path / "k.db")
    n.import_(empty)
    assert n.store.one("SELECT content_hash FROM memory")[0] is None
    k.import_(old)
    assert bytes(k.store.one("SELECT content_hash FROM memory")[0]) == hashlib.sha256(TEXT.encode()).digest()
    for x in (m, n, k):
        x.close()
