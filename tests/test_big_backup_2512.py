"""Копия большой базы: пишется кусками, проверяется пробным восстановлением, предела в 1 ГБ больше нет (25.12.2026)."""
import os
import sqlite3
import threading
import tracemalloc

import pytest

from padam import backup, housekeeping, restore_drill, studio_power
from padam.memory import Memory
from padam.store import Store


@pytest.fixture
def m(tmp_path, monkeypatch):
    monkeypatch.setattr(backup, "STREAM_FROM", 0)
    monkeypatch.setattr(backup, "CHUNK", 4096)
    m = Memory("owner", store=Store(str(tmp_path / "память с пробелом.db")))
    for i in range(40):
        m.remember(f"запись {i}: {os.urandom(200).hex()}", kind="fact")
    yield m
    m.store.close()


def _тексты(m):
    return sorted(r["content"] for r in m.store.query("SELECT content FROM memory WHERE status = 'active'"))


@pytest.mark.parametrize("пароль", [None, "длинный пароль копии"])
def test_round_trip(m, tmp_path, пароль):
    было = _тексты(m)
    f = tmp_path / "копии" / "a.padambak"
    info = backup.create_backup_file(m, f, passphrase=пароль)
    assert f.read_bytes().startswith(backup.MAGIC2) and info["checksum_verified"] and info["archive_sha256"] == backup.file_sha256(f)
    assert [p.name for p in f.parent.iterdir()] == ["a.padambak"]          # ни снимка открытым текстом, ни .part
    m.remember("записано после копии", kind="fact")
    p = backup.preview_restore(m, f, passphrase=пароль)
    assert p["active_in_copy"] == 40 and p["will_disappear"] == 1
    r = backup.restore_backup_file(m, f, passphrase=пароль)
    assert r["ok"] and r["checksum_match"] and _тексты(m) == было
    assert backup.restore_backup_bytes(m, f.read_bytes(), passphrase=пароль, target_db_path=tmp_path / "x.db")["ok"]


def test_other_computer_needs_the_recovery_code(m, tmp_path):
    f = tmp_path / "a.padambak"
    backup.create_backup_file(m, f)
    (tmp_path / "n").mkdir()
    новый = Memory("owner", store=Store(str(tmp_path / "n" / "p.db")))
    with pytest.raises(ValueError, match="recovery-code"):
        backup.restore_backup_file(новый, f)
    assert backup.restore_backup_file(новый, f, passphrase=backup.recovery_code(m))["ok"]
    assert _тексты(новый) == _тексты(m)


def test_any_damage_is_refused_and_memory_is_untouched(m, tmp_path):
    f = tmp_path / "a.padambak"
    backup.create_backup_file(m, f)
    целый, было = f.read_bytes(), _тексты(m)
    начало = целый.index(b"}") + 1
    к = 4096 + 16
    порчи = {
        "байт в середине": целый[:начало + 3 * к] + bytes([целый[начало + 3 * к] ^ 1]) + целый[начало + 3 * к + 1:],
        "обрезан по границе": целый[:начало + 5 * к],
        "обрезан внутри": целый[:-7],
        "куски местами": целый[:начало + к] + целый[начало + 2 * к:начало + 3 * к] + целый[начало + к:начало + 2 * к] + целый[начало + 3 * к:],
        "лишнее в конце": целый + b"x" * 50,
        "заголовок": целый[:20] + b"?" + целый[21:],
        "только начало": целый[:12],
    }
    for имя, байты in порчи.items():
        f.write_bytes(байты)
        with pytest.raises(ValueError):
            backup.restore_backup_file(m, f)
        assert _тексты(m) == было, имя


def test_failed_copy_leaves_nothing_behind(m, tmp_path, monkeypatch):
    f = tmp_path / "b" / "a.padambak"

    def нет_места(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(backup._Запечатать, "finish", нет_места)
    with pytest.raises(OSError):
        backup.create_backup_file(m, f)
    assert list(f.parent.iterdir()) == []


def test_automatic_copy_checks_the_same_file(m, tmp_path, monkeypatch):
    r = studio_power.run_scheduled_backup_now(m, target_dir=str(tmp_path / "авто"), keep_last=2)
    assert r["drill_ok"]
    создано = []
    настоящее = backup.create_backup_file
    monkeypatch.setattr(backup, "create_backup_file", lambda *a, **k: создано.append(1) or настоящее(*a, **k))
    assert studio_power.run_scheduled_backup_now(m, target_dir=str(tmp_path / "авто"), keep_last=2, passphrase="пароль-копии")["drill_ok"]
    assert len(создано) == 1 and len(list((tmp_path / "авто").iterdir())) == 2


def test_database_over_a_gigabyte_is_copied(m, monkeypatch):
    настоящий = os.path.getsize
    monkeypatch.setattr(housekeeping.os.path, "getsize", lambda p: 3 * 1024 ** 3 if str(p).endswith(".db") else настоящий(p))
    monkeypatch.setattr(housekeeping.shutil, "disk_usage", lambda p: type("d", (), {"free": 200 * 1024 ** 3})())
    план = housekeeping.backup_plan(m)
    assert план["enabled"] and план["reason"] == "" and план["keep_last"] == 1


def test_writers_keep_working_while_the_copy_is_made(m, tmp_path):
    стоп, ошибки, сделано = threading.Event(), [], []

    def писать():
        while not стоп.is_set():
            try:
                сделано.append(m.remember(f"во время копии {len(сделано)} {os.urandom(8).hex()}", kind="fact"))
            except Exception as e:                      # noqa: BLE001
                ошибки.append(e)
    п = threading.Thread(target=писать)
    п.start()
    try:
        for i in range(3):
            info = backup.create_backup_file(m, tmp_path / f"c{i}.padambak")
            assert restore_drill.run_drill(m, info)["ok"]
    finally:
        стоп.set(); п.join()
    assert not ошибки and сделано


def test_big_database_does_not_go_through_memory(tmp_path, monkeypatch):
    m = Memory("owner", store=Store(str(tmp_path / "big.db")))
    m.remember("маленькая", kind="fact")
    m.store.conn.execute("CREATE TABLE тяжесть (b BLOB)")
    m.store.conn.executemany("INSERT INTO тяжесть VALUES (?)", ((os.urandom(1 << 20),) for _ in range(60)))
    m.store.conn.commit()
    monkeypatch.setattr(backup, "STREAM_FROM", 32 * 1024 ** 2)
    tracemalloc.start()
    info = backup.create_backup_file(m, tmp_path / "big.padambak")
    assert restore_drill.run_drill(m, info)["ok"]
    пик = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert info["size_bytes"] > 60 << 20 and пик < 40 << 20, пик


def test_old_copies_still_open(tmp_path):
    m = Memory("owner", store=Store(str(tmp_path / "p.db")))
    m.remember("старая копия", kind="fact")
    f = tmp_path / "v1.padambak"
    backup.create_backup_file(m, f, passphrase="пароль копии")
    assert f.read_bytes().startswith(backup.MAGIC)
    assert backup.restore_backup_file(m, f, passphrase="пароль копии")["ok"]
    assert sqlite3.connect(tmp_path / "p.db").execute("SELECT COUNT(*) FROM memory").fetchone()[0] == 1
