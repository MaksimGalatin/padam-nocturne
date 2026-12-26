"""Обрыв питания, полный диск и необычные имена папок: память остаётся целой, решения владельца действуют (25.12.2026)."""
import errno
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from padam import agentic_shield as ash, atomic_file, backup, hardware_seal as hw, hooks, integrity, live_mesh, phoenix
from padam import phoenix_beacon, setup_clients, studio_power
from padam.memory import Memory
from padam.store import Store

ФРАЗА = "long enough phrase 1"


def память(папка: Path, имя="p.db") -> Memory:
    папка.mkdir(parents=True, exist_ok=True)
    return Memory(user_id="u", store=Store(папка / имя))


def найдено(m, слово: str) -> bool:
    return any(слово in str(getattr(h, "content", h)) for h in m.recall(слово))


def с_забытым(папка: Path) -> Memory:
    """Копия снята, потом одна запись забыта, одна добавлена, нажат СТОП."""
    m = память(папка)
    m.remember("Neutral fact about gardens")
    секрет = m.remember("Zebra-quartz account belongs to Ivan")[1]
    m.remember("The owner wants short letters", kind="preference")
    backup.create_backup_file(m, папка / "copy.padambak", passphrase=ФРАЗА)
    m.revoke(секрет)
    m.remember("Written after the backup")
    ash.trip_kill_switch(m, reason="attack", agent_id="owner")
    return m


def оборвать(код: str, *аргументы) -> None:
    """Запустить работу в другом процессе и убить его там, где код зовёт os._exit(77)."""
    p = subprocess.run([sys.executable, "-X", "utf8", "-c", код, *map(str, аргументы)], capture_output=True, text=True,
                       encoding="utf-8", timeout=120)
    assert p.returncode == 77, p.stderr[-800:]


@pytest.fixture
def полный_диск(monkeypatch):
    def включить():
        def нет_места(fd):
            raise OSError(errno.ENOSPC, "No space left on device")
        monkeypatch.setattr(os, "fsync", нет_места)
    return включить


# --- запись файла целиком или никак ---------------------------------------------------------------------------------------
def test_a_full_disk_keeps_the_previous_file(tmp_path, полный_диск):
    файл = tmp_path / "note.md"
    atomic_file.write(файл, "whole\nnote")
    assert файл.read_text(encoding="utf-8") == "whole\nnote"
    полный_диск()
    with pytest.raises(OSError):
        atomic_file.write(файл, "new")
    assert файл.read_text(encoding="utf-8") == "whole\nnote" and [p.name for p in tmp_path.iterdir()] == ["note.md"]


def test_overwrite_leaves_valid_json_even_between_its_two_steps(tmp_path, monkeypatch):
    файл = tmp_path / "s.json"
    atomic_file.overwrite(файл, json.dumps({"head": "x" * 50}))
    monkeypatch.setattr(os, "ftruncate", lambda *a: None)
    atomic_file.overwrite(файл, json.dumps({"head": "y"}))
    assert json.loads(файл.read_text(encoding="utf-8")) == {"head": "y"}


def test_a_full_disk_does_not_push_out_good_copies(tmp_path, полный_диск, monkeypatch):
    m = память(tmp_path / "m")
    m.remember("The office is in Quito")
    копии = tmp_path / "copies"
    for _ in range(3):
        studio_power.run_scheduled_backup_now(m, target_dir=str(копии), keep_last=3, actor=None)
    хорошие = {p.name for p in копии.iterdir()}
    with monkeypatch.context() as на_время:
        на_время.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(errno.ENOSPC, "No space left on device")))
        for _ in range(4):
            with pytest.raises(OSError):
                studio_power.run_scheduled_backup_now(m, target_dir=str(копии), keep_last=3, actor=None)
    assert {p.name for p in копии.iterdir()} == хорошие
    monkeypatch.setattr(studio_power.restore_drill, "run_drill", lambda *a, **k: {"ok": False})
    r = studio_power.run_scheduled_backup_now(m, target_dir=str(копии), keep_last=3, actor=None)
    assert r["rotated_old_files"] == 0 and хорошие <= {p.name for p in копии.iterdir()}


# --- обрыв восстановления -------------------------------------------------------------------------------------------------
ВОССТАНОВИТЬ = """
import os, sys, pathlib
from padam import {модуль}, backup
from padam.memory import Memory; from padam.store import Store
{модуль}.{имя} = lambda *a, **k: os._exit(77)
m = Memory(user_id='u', store=Store(pathlib.Path(sys.argv[1]) / 'p.db'))
backup.restore_backup_file(m, sys.argv[2], passphrase=sys.argv[3])
"""


@pytest.mark.parametrize("место", ["restore_guard.apply", "phoenix._reapply_forgetting", "backup._собрать"])
def test_a_crash_during_restore_changes_nothing_and_a_second_try_works(tmp_path, место):
    m = с_забытым(tmp_path)
    m.close()
    модуль, имя = место.split(".")
    оборвать(ВОССТАНОВИТЬ.format(модуль=модуль, имя=имя), tmp_path, tmp_path / "copy.padambak", ФРАЗА)
    m = память(tmp_path)
    assert ash.is_lockdown_active(m) and not найдено(m, "Zebra-quartz") and найдено(m, "Written after the backup")
    r = backup.restore_backup_file(m, tmp_path / "copy.padambak", passphrase=ФРАЗА)
    assert r["forgotten_again"] == 1 and ash.is_lockdown_active(m) and not найдено(m, "Zebra-quartz")
    m.close()


def другой_компьютер(tmp_path) -> tuple[Path, bytes]:
    """Копия с одного компьютера, память с узлом сети и маяком — на другом: восстановление меняет ключ владельца."""
    a = с_забытым(tmp_path / "a")
    ключ = integrity.owner_key(a.store)[0]
    a.close()
    b = память(tmp_path / "b")
    b.remember("Local note")
    live_mesh._save_node_secrets(b, {"peers": {"x": {"k": "v"}}})
    phoenix_beacon._write_key(b, b"7" * 32)
    b.close()
    return tmp_path / "a" / "copy.padambak", ключ


@pytest.mark.parametrize("место", ["finish_key_change", "_записать_ключ_второй"])
def test_the_next_start_finishes_a_key_change_cut_by_a_crash(tmp_path, место):
    копия, ключ = другой_компьютер(tmp_path)
    код = ВОССТАНОВИТЬ.format(модуль="integrity", имя=место)
    if место != "finish_key_change":        # гибель внутри смены ключа, перед записью главного файла
        код = код.replace("integrity._записать_ключ_второй = lambda *a, **k: os._exit(77)", """
было = integrity._записать_ключ
integrity._записать_ключ = lambda путь, ключ: os._exit(77) if путь.name == 'p.db.owner.key' and путь.exists() else было(путь, ключ)
""")
    оборвать(код, tmp_path / "b", копия, ФРАЗА)
    m = память(tmp_path / "b")
    assert integrity.owner_key(m.store)[0] == ключ
    запись = m.store.one("SELECT * FROM memory WHERE kind = 'preference'")
    assert integrity.valid(ключ, dict(запись))
    assert live_mesh._load_node_secrets(m)["peers"] == {"x": {"k": "v"}} and phoenix_beacon._read_key(m) == b"7" * 32
    assert not list((tmp_path / "b").glob("*.next")) and not list((tmp_path / "b").glob("*.unreadable*"))
    m.close()


def test_a_key_prepared_for_a_restore_that_never_happened_is_not_used(tmp_path):
    m = память(tmp_path)
    m.remember("The owner wants short letters", kind="preference")
    ключ = integrity.owner_key(m.store)[0]
    integrity._записать_ключ(integrity._новый(integrity.key_path(m.store)), b"\x05" * 32)
    m.close()
    m = память(tmp_path)
    assert integrity.owner_key(m.store)[0] == ключ
    m.close()


# --- запечатывание --------------------------------------------------------------------------------------------------------
dpapi = pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI")


@dpapi
def test_a_crash_while_sealing_never_leaves_an_empty_memory(tmp_path):
    m = память(tmp_path)
    m.remember("The office is in Quito")
    m.close()
    оборвать("""
import os, sys, pathlib
from padam import hardware_seal as hw
было = os.replace
os.replace = lambda a, b: os._exit(77) if str(a).endswith('.tmp') and '.hwseal.' in str(a) and str(b).endswith('p.db') else было(a, b)
hw.seal_database(pathlib.Path(sys.argv[1]) / 'p.db')
""", tmp_path)
    m = память(tmp_path)
    assert найдено(m, "Quito")
    m.close()
    hw.seal_database(tmp_path / "p.db")
    assert hw.is_sealed_database(tmp_path / "p.db") and not hw.leftovers(tmp_path / "p.db")


def test_a_database_left_under_another_name_comes_back(tmp_path):
    m = память(tmp_path)
    m.remember("The office is in Quito")
    m.close()
    os.replace(tmp_path / "p.db", tmp_path / f"p.db.{'a' * 12}.old")
    m = память(tmp_path)
    assert найдено(m, "Quito") and not hw.leftovers(tmp_path / "p.db")
    m.close()


@dpapi
def test_sealed_memory_can_be_saved_without_closing(tmp_path, monkeypatch):
    m = память(tmp_path)
    m.remember("The office is in Quito")
    m.close()
    hw.seal_database(tmp_path / "p.db")
    рабочие = tmp_path / "tmp"
    рабочие.mkdir()
    monkeypatch.setattr(hw.tempfile, "tempdir", str(рабочие))
    брошенная = рабочие / "padam_hw_dead"
    брошенная.mkdir()
    (брошенная / "pid").write_text("999999")
    (брошенная / "p.db").write_bytes(b"open memory")
    память_ключа = hw.HardwareSealedMemory(tmp_path / "p.db", user_id="u")
    живая = память_ключа.open()
    assert not брошенная.exists()
    живая.remember("Saved before the crash")
    память_ключа.save()
    with hw.HardwareSealedMemory(tmp_path / "p.db", user_id="u") as вторая:      # первая папка жива и остаётся
        assert найдено(вторая, "Saved before the crash")
    assert память_ключа._work_db.exists()
    живая.close()


# --- пути и чужие файлы -----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("имя", ["John #1", "100%25 mine", "what (is) & this"])
def test_restore_and_capsule_work_in_a_folder_with_special_signs(tmp_path, имя):
    папка = tmp_path / имя
    m = с_забытым(папка)
    r = backup.restore_backup_file(m, папка / "copy.padambak", passphrase=ФРАЗА)
    assert r["forgotten_again"] == 1 and not найдено(m, "Zebra-quartz")
    m.close()
    phoenix.pack_phoenix_capsule(папка / "p.db", tmp_path / "c.phoenix")
    phoenix.unpack_phoenix_capsule(tmp_path / "c.phoenix", tmp_path / "new" / "n.db")
    n = память(tmp_path / "new", "n.db")
    assert найдено(n, "gardens")
    n.close()
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted([имя, "c.phoenix", "new"])


def test_a_capsule_is_not_made_from_a_file_without_memory(tmp_path):
    (tmp_path / "empty.db").write_bytes(b"")
    with pytest.raises(ValueError):
        phoenix.pack_phoenix_capsule(tmp_path / "empty.db", tmp_path / "c.phoenix")
    assert not (tmp_path / "c.phoenix").exists()


def test_a_capsule_does_not_replace_a_database_another_program_uses(tmp_path):
    m = с_забытым(tmp_path / "a")
    phoenix.pack_phoenix_capsule(tmp_path / "a" / "p.db", tmp_path / "c.phoenix")
    m.remember("Added while Studio is open")
    with pytest.raises(ValueError, match="database open|открыта другой"):
        phoenix.unpack_phoenix_capsule(tmp_path / "c.phoenix", tmp_path / "a" / "p.db")
    assert найдено(m, "Added while Studio is open")
    m.close()


def test_hooks_do_not_wipe_settings_they_cannot_read(tmp_path):
    путь, _ = hooks._client_config_target("claude", tmp_path)
    путь.parent.mkdir(parents=True, exist_ok=True)
    путь.write_text('{"model": "x", // мой комментарий\n}', encoding="utf-8")
    было = путь.read_bytes()
    with pytest.raises(ValueError, match="left unchanged"):
        hooks.install_hooks("claude", project_dir=tmp_path)
    assert путь.read_bytes() == было


def test_a_link_to_the_settings_stays_a_link(tmp_path):
    настоящий, ссылка = tmp_path / "real.json", tmp_path / "link.json"
    настоящий.write_text("{}")
    try:
        ссылка.symlink_to(настоящий)
    except OSError:
        pytest.skip("ссылки недоступны")
    setup_clients._write_config(ссылка, '{"a": 1}')
    assert ссылка.is_symlink() and json.loads(настоящий.read_text()) == {"a": 1}


# --- подмена базы старым файлом ---------------------------------------------------------------------------------------------
def журнал(m) -> dict:
    from padam import audit_chain
    return audit_chain.verify_audit_chain(m)


def test_an_older_file_put_in_place_of_the_database_is_noticed(tmp_path):
    import shutil
    from padam import audit_chain, family_admin
    m = память(tmp_path)
    audit_chain.append_audit(m, "first", {"n": 1})
    m.remember("Neutral fact")
    m.close()
    shutil.copy2(tmp_path / "p.db", tmp_path / "old.db")
    m = память(tmp_path)
    for n in range(3):
        m.remember(f"Later fact number {n} about lakes")
    audit_chain.append_audit(m, "second", {"n": 2})
    assert журнал(m)["ok"] and set(json.loads((tmp_path / "p.db.audit.state.json").read_text())) == {"users", "audit_log_users"}
    m.close()
    shutil.copy2(tmp_path / "old.db", tmp_path / "p.db")
    m = память(tmp_path)
    r = журнал(m)
    assert not r["ok"] and r["reason"] == "chain_older_than_mark" and r["audit_log_reason"] == "audit_log_older_than_mark"
    m.remember("Written after the swap")                    # новая запись не прячет подмену
    assert not журнал(m)["audit_log_ok"]
    family_admin.repair_audit_log_races(m)                  # владелец принял эту базу
    assert журнал(m)["audit_log_ok"]
    m.close()


def test_a_lawful_restore_does_not_look_like_a_swap(tmp_path):
    m = память(tmp_path)
    m.remember("Neutral fact")
    backup.create_backup_file(m, tmp_path / "c.padambak", passphrase=ФРАЗА)
    for n in range(5):
        m.remember(f"Later fact number {n} about lakes")
    backup.restore_backup_file(m, tmp_path / "c.padambak", passphrase=ФРАЗА)
    assert журнал(m)["ok"]
    m.remember("Afterwards")
    m.close()
    m = память(tmp_path)
    assert журнал(m)["ok"]
    phoenix.pack_phoenix_capsule(tmp_path / "p.db", tmp_path / "c.phoenix")
    for n in range(5):
        m.remember(f"Even later fact number {n} about hills")
    m.close()
    phoenix.unpack_phoenix_capsule(tmp_path / "c.phoenix", tmp_path / "p.db")
    m = память(tmp_path)
    assert журнал(m)["ok"]
    m.close()


# --- загрузка выгрузки --------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("поле, значение", [("last_confirmed_at", "вчера"), ("expires_at", "2026-13-40"), ("scope", ["a"]),
                                            ("kind", {"a": 1}), ("content_hash", "zz"), ("access_count", "много")])
def test_a_damaged_export_is_refused_whole_and_names_the_record(tmp_path, поле, значение):
    a, b = память(tmp_path / "a"), память(tmp_path / "b")
    for n in range(4):
        a.remember(f"Fact number {n} about warehouse {n}")
    файл = a.export()
    файл["memory"][2][поле] = значение
    with pytest.raises(ValueError, match=rf"memory\[3\]\.{поле}"):
        b.import_(файл)
    assert b.store.one("SELECT COUNT(*) FROM memory")[0] == 0
    for плохой in ([1, 2], 7, {"format": "padam-export/1", "memory": None}, {"format": "padam-export/1", "memory": {"a": 1}}):
        with pytest.raises(ValueError):
            b.import_(плохой)
    a.close()
    b.close()


def test_export_and_import_keep_every_field(tmp_path):
    a, b = память(tmp_path / "a"), память(tmp_path / "b")
    a.store.conn.execute("INSERT INTO workspace (id, name, owner_user_id, created_at) VALUES ('w', 'Team', 'u', '2026-12-01T00:00:00+00:00')")
    a.store.conn.commit()
    первая = a.remember("The warehouse A keeps 5 boxes")[1]
    a.correct(первая, "The warehouse A keeps 7 boxes")
    a.store.execute("UPDATE memory SET visibility = 'team_read', workspace_id = 'w' WHERE status = 'active'")
    a.store.execute("UPDATE memory SET status = 'archived' WHERE status = 'superseded'")
    b.import_(a.export())
    поля = "id, content, status, visibility, workspace_id, learned_at, invalidated_at, valid_from, valid_to, created_at"
    взять = lambda m: [tuple(r) for r in m.store.query(f"SELECT {поля} FROM memory ORDER BY id")]
    assert взять(a) == взять(b)
    a.close()
    b.close()


def test_a_broken_date_in_the_database_does_not_break_search(tmp_path):
    m = память(tmp_path)
    мид = m.remember("The lighthouse at Cape Verde is white")[1]
    m.store.execute("UPDATE memory SET last_confirmed_at = 'вчера', expires_at = 'завтра', valid_to = 'x' WHERE id = ?", (мид,))
    assert найдено(m, "lighthouse")
    m.close()


def test_two_programs_creating_one_database_agree_on_the_key(tmp_path):
    код = "import sys,pathlib; from padam.store import Store; from padam import integrity; print(integrity.owner_key(Store(pathlib.Path(sys.argv[1])))[0].hex()[:16])"
    пр = [subprocess.Popen([sys.executable, "-c", код, str(tmp_path / "p.db")], stdout=subprocess.PIPE, text=True) for _ in range(4)]
    assert len({p.communicate(timeout=60)[0].strip() for p in пр}) == 1


def test_a_damaged_owner_key_is_named(tmp_path):
    m = память(tmp_path)
    integrity.key_path(m.store).write_bytes(b"\xff\xfe garbage")
    with pytest.raises(ValueError, match="ключа владельца|owner key"):
        integrity.owner_key(m.store)


@pytest.mark.skipif(sys.platform != "win32", reason="предел длины пути Windows")
def test_a_path_too_long_for_the_side_files_is_refused_at_once(tmp_path):
    папка = tmp_path
    while len(str(папка)) < 235:
        папка = папка / "folder"
    try:
        os.makedirs(папка)
        (папка / ("x" * 60)).write_text("")
        pytest.skip("длинные пути включены")
    except OSError:
        pass
    with pytest.raises((ValueError, OSError)):
        память(папка)
