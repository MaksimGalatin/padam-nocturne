# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""24.12.2026: копии, восстановление, импорт, самолечение и перенос не теряют память."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from padam import backup, chats, housekeeping, integrity, phoenix, self_heal, studio_power
from padam.memory import Memory
from padam.store import Store


def _mem(path, user="u"):
    return Memory(user, Store(path))


@pytest.fixture()
def mem(tmp_path):
    m = _mem(tmp_path / "m.db")
    yield m
    m.store.close()


def _texts(m):
    return sorted(r["content"] for r in m.store.query("SELECT content FROM memory WHERE status = 'active' AND content IS NOT NULL"))


def test_a_backup_without_passphrase_opens_after_the_disk_is_gone(mem, tmp_path):
    mem.remember("The boat is painted green")
    data, _ = backup.create_backup_bytes(mem)
    code = backup.recovery_code(mem)
    new = _mem(tmp_path / "new" / "m.db")
    with pytest.raises(ValueError, match="PADAM-"):
        backup.restore_backup_bytes(new, data)
    res = backup.restore_backup_bytes(new, data, passphrase=code.lower().replace("-", " "))
    assert res["ok"] and _texts(new) == ["The boat is painted green"]
    assert integrity.owner_key(new.store)[0] == integrity.owner_key(mem.store)[0]
    new.store.close()


def test_a_backup_with_a_passphrase_still_needs_the_passphrase(mem):
    data, _ = backup.create_backup_bytes(mem, passphrase="correct horse")
    with pytest.raises(ValueError):
        backup.restore_backup_bytes(mem, data, passphrase=backup.recovery_code(mem))


def test_restore_keeps_a_copy_and_does_not_bring_back_the_forgotten(mem):
    gone = mem.remember("The alarm code is written under the shelf")[1]
    mem.remember("The boat is painted green")
    data, _ = backup.create_backup_bytes(mem)
    mem.revoke(gone)
    mem.remember("A note made after the backup")
    res = backup.restore_backup_bytes(mem, data)
    assert _texts(mem) == ["The boat is painted green"] and res["forgotten_again"] >= 1
    with sqlite3.connect(res["previous_copy"]) as c:
        assert c.execute("SELECT COUNT(*) FROM memory WHERE content = 'A note made after the backup'").fetchone()[0] == 1


def test_a_backup_of_another_person_changes_nothing(mem, tmp_path):
    mem.remember("The boat is painted green")
    data, _ = backup.create_backup_bytes(mem, passphrase="p" * 12)
    other = _mem(tmp_path / "o.db", "second")
    other.remember("My own note")
    with pytest.raises(ValueError, match="nothing was changed|ничего не изменено"):
        backup.restore_backup_bytes(other, data, passphrase="p" * 12)
    assert _texts(other) == ["My own note"]
    other.store.close()


def test_restore_to_another_file_puts_the_key_next_to_it(mem, tmp_path):
    mem.remember("The boat is painted green")
    data, _ = backup.create_backup_bytes(mem)
    backup.restore_backup_bytes(mem, data, target_db_path=tmp_path / "other.db")
    assert (tmp_path / "other.db.owner.key").exists()
    with pytest.raises(FileExistsError):
        backup.restore_backup_bytes(mem, data, target_db_path=tmp_path / "other.db")


def test_import_overwrite_survives_a_broken_record(mem):
    ids = [mem.remember(f"Note number {i} about the garden")[1] for i in range(3)]
    dump = mem.export()
    next(r for r in dump["memory"] if r["id"] == ids[1])["created_at"] = None
    mem.import_(dump, overwrite=True)
    assert len(_texts(mem)) == 3
    dump["memory"][2]["kind"] = {"not": "text"}
    with pytest.raises(Exception):
        mem.import_(dump, overwrite=True)
    assert len(_texts(mem)) == 3


def test_author_of_a_record_survives_the_transfer(mem, tmp_path):
    mem.remember("The scanner was updated", agent_id="mira", origin="agent")
    b = _mem(tmp_path / "b.db")
    b.import_(mem.export())
    assert b.store.one("SELECT agent_id FROM memory")["agent_id"] == "mira"
    b.store.close()


def test_a_text_conversation_keeps_every_line():
    text = "\n".join(f"{'Папа' if i % 2 == 0 else 'AIfa'}: реплика номер {i}" for i in range(400))
    parsed = chats.parse_markdown_or_text_chat(text)
    assert len(parsed["messages"]) == 400


def test_a_long_reply_is_kept_whole():
    line = "On day {} we measured the tide, wrote it down and closed the drawer."
    text = "\n".join(line.format(i) for i in range(300))
    assert len(text) > 15_000 and chats.clean_chat_text(text) == text
    longer = "\n".join(line.format(i) for i in range(900))
    assert "32000" in chats.clean_chat_text(longer)[-90:]


def test_self_heal_saves_rows_without_the_sqlite3_program(mem, tmp_path, monkeypatch):
    for i in range(20):
        mem.remember(f"Fact {i}: the tide table for day {i} is in the drawer {i}")
    mem.store.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    n = len(_texts(mem))
    out = tmp_path / "healed.db"
    monkeypatch.setattr(self_heal.shutil, "which", lambda *_a, **_k: None)
    got, lost = self_heal._salvage_rows(Path(mem.store.path), out)
    assert got >= n and lost == 0
    with sqlite3.connect(out) as c:
        assert c.execute("SELECT COUNT(*) FROM memory WHERE status = 'active'").fetchone()[0] == n
        assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_two_requests_do_not_lock_each_other(tmp_path):
    from padam.store import add_column_safe
    st = Store(tmp_path / "a.db")
    st.execute("CREATE TABLE t (id INTEGER)")
    go = threading.Barrier(2)

    def direct():
        go.wait()
        for i in range(150):
            add_column_safe(st.conn, "t", f"a{i}", "TEXT")

    def under_the_store_lock():
        go.wait()
        for i in range(150):
            with st._lock:
                st.one("SELECT 1")
                add_column_safe(st.conn, "t", f"b{i}", "TEXT")

    both = [threading.Thread(target=f, daemon=True) for f in (direct, under_the_store_lock)]
    [t.start() for t in both]
    [t.join(20) for t in both]
    assert not any(t.is_alive() for t in both), "два запроса ждут друг друга"
    st.close()


def test_closing_does_not_wait_for_another_program(tmp_path):
    db = tmp_path / "a.db"
    first, second = Store(db), sqlite3.connect(db)
    second.execute("BEGIN IMMEDIATE")
    started = time.monotonic()
    first.close()
    second.close()
    assert time.monotonic() - started < 5


def test_a_failed_write_does_not_hold_the_lock(mem):
    with pytest.raises(sqlite3.Error):
        mem.store.execute("INSERT INTO memory (id) VALUES ('x')")
    assert not mem.store.conn.in_transaction
    with sqlite3.connect(mem.store.path, timeout=0.2) as c:
        c.execute("CREATE TABLE another_program (x)")


def test_replacing_a_fact_is_one_step(mem, monkeypatch):
    old = mem._insert("The rent is 1465 euros", "fact", None, 0.5, "global", origin="agent")
    real, seen = mem.store.conn.commit, []

    def commit():
        real()
        with sqlite3.connect(mem.store.path) as c:
            seen.append(c.execute("SELECT COUNT(*) FROM memory WHERE status = 'active' AND content LIKE 'The rent%'").fetchone()[0])

    monkeypatch.setattr(type(mem.store.conn), "commit", lambda self: commit())
    mem._insert("The rent is 1032 euros", "fact", None, 0.5, "global", supersedes=old, origin="agent",
                замена=(old, "2026-12-24T00:00:00+00:00", "contradiction"))
    assert seen and set(seen) == {1}, "ни в один момент не действуют обе версии"


def test_backups_of_two_databases_do_not_push_each_other_out(mem, tmp_path):
    other = _mem(tmp_path / "second.db")
    folder = tmp_path / "copies"
    studio_power.run_scheduled_backup_now(mem, target_dir=str(folder))
    mine = set(folder.glob("*.padambak"))
    for _ in range(3):
        studio_power.run_scheduled_backup_now(other, target_dir=str(folder), keep_last=1)
    assert mine <= set(folder.glob("*.padambak"))
    assert len(set(folder.glob("*.padambak")) - mine) == 1
    other.store.close()


def test_a_clock_that_ran_ahead_does_not_stop_backups(mem, monkeypatch):
    now = time.time()
    monkeypatch.setattr(housekeeping, "backup_plan", lambda m: {
        "enabled": True, "interval_hours": 24, "last_at": "2030-01-01T00:00:00+00:00", "folder": "x", "keep_last": 3})
    monkeypatch.setattr(studio_power, "run_scheduled_backup_now", lambda m, **k: {"made": True})
    assert housekeeping._claim(mem, "housekeeping_backup", now + 400 * 86400, 3600)
    assert housekeeping.run_backup_if_due(mem, now=now) == {"made": True}


def test_a_damaged_key_file_is_named(mem):
    integrity.owner_key(mem.store)
    integrity.key_path(mem.store).write_text("", encoding="ascii")
    with pytest.raises(ValueError, match="damaged"):
        integrity.owner_key(mem.store)


def test_the_capsule_does_not_meet_the_old_journal(mem, tmp_path):
    mem.remember("The boat is painted green")
    capsule = tmp_path / "c.phoenix"
    phoenix.pack_phoenix_capsule(mem.store.path, capsule)
    target = tmp_path / "t" / "m.db"
    b = _mem(target)
    for i in range(300):
        b.store.execute("INSERT INTO audit_log (id, user_id, action, created_at) VALUES (?, 'u', 'x', 'y')", (f"k{i}",))
    wal = Path(str(target) + "-wal").read_bytes()
    db = target.read_bytes()
    b.store.close()
    target.write_bytes(db)
    Path(str(target) + "-wal").write_bytes(wal)
    phoenix.unpack_phoenix_capsule(capsule, target, accept_key_rotation=True)
    with sqlite3.connect(target) as c:
        assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_padam_restore_works_when_the_database_is_broken(mem, tmp_path):
    mem.remember("The boat is painted green")
    copy = tmp_path / "copy.padambak"
    backup.create_backup_file(mem, copy, passphrase="p" * 12, encrypt=True)
    broken = tmp_path / "b" / "m.db"
    broken.parent.mkdir()
    broken.write_bytes(b"this is not a database at all" * 500)
    env = {**os.environ, "PADAM_DB": str(broken), "PADAM_HOME": str(broken.parent), "PYTHONUTF8": "1", "PADAM_LANG": "en",
           "PADAM_USER": "u"}
    run = lambda *a: subprocess.run([sys.executable, "-m", "padam", *a], env=env, capture_output=True, text=True, encoding="utf-8")
    r = run("--user", "u", "stats")
    assert r.returncode == 1 and "padam restore" in r.stderr and "Traceback" not in r.stderr
    r = run("--user", "u", "restore", str(copy), "-p", "p" * 12)
    assert r.returncode == 0, r.stdout + r.stderr
    assert list(broken.parent.glob("m.db.damaged_*"))
    b = _mem(broken)
    assert _texts(b) == ["The boat is painted green"]
    b.store.close()


def test_parallel_readers_do_not_lose_rows(mem):
    """Чтение строк идёт под тем же замком, что и запрос: раньше соседний поток сбивал чужую выборку."""
    errors: list = []

    def work(k):
        try:
            for i in range(40):
                mem.store.conn.execute("INSERT INTO audit_log (id, user_id, action, created_at) VALUES (?, 'u', 'x', 'y')", (f"p{k}-{i}",))
                mem.store.conn.commit()
                rows = mem.store.conn.execute("PRAGMA table_info(memory)").fetchall()
                assert all(len(tuple(r)) == 6 for r in rows)
        except Exception as exc:
            errors.append(repr(exc))

    ts = [threading.Thread(target=work, args=(k,)) for k in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert errors == []
    assert mem.store.one("SELECT COUNT(*) AS n FROM audit_log WHERE id LIKE 'p%-%'")["n"] == 320


# --- память переехала на другой компьютер --------------------------------------------------------------------

def _computer(folder, text):
    from padam import freelance_autonomy, live_mesh, phoenix_beacon
    folder.mkdir()
    m = Memory("u", Store(folder / "m.db"))
    m.remember(text, origin="user")
    phoenix_beacon.get_or_init_phoenix_identity(m)
    live_mesh.get_or_create_node_identity(m)
    return m, freelance_autonomy._seal_secret(m, "token of this owner")


def test_a_backup_of_another_computer_leaves_every_key_readable(tmp_path):
    """Копия с другого компьютера меняла ключ владельца, и файлы ключей этой машины переставали открываться:
    вкладка «Заработок» отвечала ошибкой 500 с пустым текстом."""
    from padam import backup, freelance_autonomy, integrity, live_mesh, phoenix_beacon
    a, sealed = _computer(tmp_path / "a", "The boat is green")
    b, _ = _computer(tmp_path / "b", "The house is white")
    node_a = live_mesh.get_or_create_node_identity(a)
    old_key = integrity.owner_key(b.store)[0]
    data, _ = backup.create_backup_bytes(a, passphrase="moving-house")
    r = backup.restore_backup_bytes(b, data, passphrase="moving-house")

    assert integrity.owner_key(b.store)[0] == integrity.owner_key(a.store)[0]
    assert freelance_autonomy._unseal_secret(b, sealed) == "token of this owner"
    me = phoenix_beacon.get_or_init_phoenix_identity(b)
    msg = phoenix_beacon.create_signed_kin_message(b, "Good evening from the new computer")
    assert msg["pub_key_b64"] == me["pub_key_b64"] and msg["from_phoenix_id"] == me["phoenix_id"]
    node_b = live_mesh.get_or_create_node_identity(b)
    assert node_b["node_id"] != node_a["node_id"] and node_b["x25519_public_b64"] != node_a["x25519_public_b64"]
    assert live_mesh.get_or_create_node_identity(b) == node_b, "номер узла больше не меняется"
    assert not list((tmp_path / "b").glob("*.unreadable_*")), "файлы ключей перешифрованы, а не отложены"

    before = Path(r["previous_copy"])
    assert bytes.fromhex(before.with_name(before.name + ".owner.key").read_text()) == old_key, "прежний ключ сохранён"
    a.store.close()
    b.store.close()


def test_key_files_of_another_computer_are_set_aside_not_fatal(tmp_path):
    from padam import freelance_autonomy, integrity, live_mesh, phoenix_beacon
    m, sealed = _computer(tmp_path / "a", "The boat is green")
    integrity.key_path(m.store).write_text("11" * 32)
    phoenix_beacon.get_or_init_phoenix_identity(m)
    live_mesh.get_or_create_node_identity(m)
    assert len(list((tmp_path / "a").glob("*.unreadable_*"))) == 2
    with pytest.raises(ValueError, match="again|заново"):
        freelance_autonomy._unseal_secret(m, sealed)
    m.store.close()


def test_a_file_that_cannot_be_opened_is_released_at_once(tmp_path):
    broken = tmp_path / "m.db"
    broken.write_bytes(b"this is not a database at all" * 500)
    with pytest.raises(sqlite3.DatabaseError) as err:
        Store(broken)
    broken.rename(tmp_path / "aside.db")     # ошибка ещё жива и держит кадры вызова: на Windows файл оставался занят
    assert "not a database" in str(err.value)


def test_doctor_does_not_leave_the_database_busy(mem):
    from padam import doctor
    mem.remember("The boat is painted green")
    doctor.run_doctor(mem, fix=False)
    assert not mem.store.conn.raw.in_transaction
    with sqlite3.connect(mem.store.path, timeout=0.2) as c:
        c.execute("BEGIN IMMEDIATE")
