# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""24.12.2026: растущая переписка читается с прошлого места, а не с первого байта каждые 30 секунд."""
from __future__ import annotations

import json
import os

import pytest

from padam import chats
from padam.memory import Memory
from padam.store import Store


def _claude(role, text, n):
    content = text if role == "user" else [{"type": "text", "text": text}]
    return json.dumps({"type": role, "timestamp": f"2026-12-24T10:{n:02d}:00Z", "message": {"content": content}},
                      ensure_ascii=False, separators=(",", ":")) + "\n"


def _noise(kb=400):
    line = json.dumps({"type": "progress", "data": "x" * 1000}, separators=(",", ":")) + "\n"
    return line * kb


@pytest.fixture()
def stand(tmp_path, monkeypatch):
    m = Memory(user_id="u", store=Store(tmp_path / "m.db"))
    root = tmp_path / "projects" / "p"
    root.mkdir(parents=True)
    read = {"bytes": 0}
    real = chats._строки_с_места

    def counted(path, start, метка):
        for line in real(path, start, метка):
            read["bytes"] += len(line.encode("utf-8"))
            yield line

    monkeypatch.setattr(chats, "_строки_с_места", counted)

    class Stand:
        file = root / "s.jsonl"

        def add(self, text):
            with self.file.open("a", encoding="utf-8", newline="") as f:
                f.write(text)
            st = self.file.stat()
            os.utime(self.file, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))

        def sync(self, memory=None, **kw):
            read["bytes"] = 0
            r = chats.sync_family_chats_from_disk(memory or m, claude_projects_dir=tmp_path / "projects", **kw)
            return r["messages_inserted"], read["bytes"]

        def texts(self):
            return [r["content"] for r in m.store.query("SELECT content FROM chat_message ORDER BY seq")]

    s = Stand()
    s.mem = m
    yield s
    m.close()


def test_growing_chat_is_read_from_the_last_position(stand):
    stand.add(_claude("user", "Проверь, пожалуйста, сборку проекта.", 1) + _noise() + _claude("assistant", "Сборка прошла.", 2))
    inserted, read = stand.sync()
    assert inserted == 2 and read > 400_000
    thread = dict(stand.mem.store.one("SELECT title, summary, started_at FROM chat_thread"))
    for n, (role, text) in enumerate([("assistant", "Смотрю тесты."), ("user", "Хорошо, что с тестами?"),
                                      ("assistant", "Тесты зелёные.")], 3):
        stand.add(_claude(role, text, n))
        inserted, read = stand.sync()
        assert inserted == 1 and 0 < read < 1000, (text, inserted, read)
    assert stand.texts() == ["Проверь, пожалуйста, сборку проекта.", "Сборка прошла.", "Смотрю тесты.",
                             "Хорошо, что с тестами?", "Тесты зелёные."]
    assert dict(stand.mem.store.one("SELECT title, summary, started_at FROM chat_thread")) == thread
    assert stand.mem.store.one("SELECT message_count FROM chat_thread")[0] == 5


def test_half_written_line_waits_for_its_end(stand):
    stand.add(_claude("user", "Посчитай строки в отчёте.", 1) + _claude("assistant", "Считаю.", 2))
    stand.sync()
    line = _claude("user", "А теперь слова, пожалуйста.", 3)
    stand.add(line[:40])
    assert stand.sync()[0] == 0
    stand.add(line[40:])
    assert stand.sync()[0] == 1
    assert stand.texts()[-1] == "А теперь слова, пожалуйста."


def test_last_line_without_newline_is_not_lost_or_doubled(stand):
    stand.add(_claude("user", "Привет, как дела?", 1) + _claude("assistant", "Хорошо.", 2).rstrip("\n"))
    assert stand.sync()[0] == 2
    stand.add("\n" + _claude("user", "Продолжай работу.", 3))
    assert stand.sync()[0] == 1
    assert stand.texts() == ["Привет, как дела?", "Хорошо.", "Продолжай работу."]


def test_rewritten_file_is_read_from_the_start(stand):
    stand.add(_claude("user", "Первый разговор о погоде.", 1) + _claude("assistant", "Солнечно.", 2))
    stand.sync()
    stand.file.write_text(_claude("user", "Совсем другой разговор о море.", 5) + _claude("assistant", "Штиль сегодня на море.", 6)
                          + _claude("user", "А завтра что обещают?", 7), encoding="utf-8", newline="")
    assert stand.sync()[0] == 3


def test_owner_without_the_beginning_gets_the_whole_chat(stand):
    """Место чтения общее для базы, а переписка своя у каждого владельца: у кого нет начала, читает файл целиком."""
    stand.add(_claude("user", "Собери список задач.", 1) + _claude("assistant", "Собрала.", 2))
    assert stand.sync()[0] == 2
    stand.add(_claude("user", "Добавь ещё одну.", 3))
    assert stand.sync(Memory(user_id="v", store=stand.mem.store))[0] == 3


def test_one_question_english_chat_is_not_reread_on_every_answer(stand):
    stand.add(_claude("user", "Summarize the build log.", 1) + _noise() + _claude("assistant", "Working on it.", 2))
    assert stand.sync()[0] == 0                       # один вопрос по-английски считается фоновым прогоном
    stand.add(_claude("assistant", "Half done.", 3))
    inserted, read = stand.sync()
    assert inserted == 0 and read < 1000
    stand.add(_claude("user", "Thanks, continue.", 4))
    assert stand.sync()[0] == 3                       # два ответа подряд склеены, вся переписка сохранена
    stand.add(_claude("assistant", "Done.", 5))
    inserted, read = stand.sync()
    assert inserted == 1 and read < 1000


def test_background_run_is_never_reread(stand):
    stand.add(_claude("user", "Отчёт по будильнику: проверь почту", 1) + _noise() + _claude("assistant", "Проверила.", 2))
    assert stand.sync()[0] == 0
    stand.add(_claude("user", "И ещё раз.", 3) + _claude("assistant", "Готово.", 4))
    inserted, read = stand.sync()
    assert inserted == 0 and read < 1000


def test_piece_saved_by_another_program_is_not_saved_twice(stand, monkeypatch):
    stand.add(_claude("user", "Проверь сервер, пожалуйста.", 1) + _claude("assistant", "Проверяю.", 2))
    stand.sync()
    stand.add(_claude("assistant", "Сервер отвечает.", 3))
    real, once = chats._разобрать_файл, []

    def slow(*a, **k):
        ответ = real(*a, **k)
        if not once:
            once.append(1)
            chats.sync_family_chats_from_disk(stand.mem, claude_projects_dir=stand.file.parent.parent)
        return ответ

    monkeypatch.setattr(chats, "_разобрать_файл", slow)
    stand.sync()
    assert stand.texts() == ["Проверь сервер, пожалуйста.", "Проверяю.", "Сервер отвечает."]


def test_state_table_of_096_is_upgraded(stand):
    stand.mem.store.execute("CREATE TABLE chat_sync_state (source_ref TEXT PRIMARY KEY, mtime_ns INTEGER NOT NULL, "
                            "size INTEGER NOT NULL, updated_at TEXT NOT NULL)")
    stand.add(_claude("user", "Старая база, новая программа.", 1) + _claude("assistant", "Работаю.", 2))
    stand.mem.store.execute("INSERT INTO chat_sync_state VALUES (?, 1, 1, 'x')", (str(stand.file),))
    assert stand.sync()[0] == 2
    stand.add(_claude("user", "Дальше, пожалуйста.", 3))
    inserted, read = stand.sync()
    assert inserted == 1 and read < 1000


def test_last_owner_message_is_found_by_index(stand):
    plan = [r[3] for r in stand.mem.store.conn.execute(
        "EXPLAIN QUERY PLAN SELECT MAX(created_at) AS last_ts FROM chat_message WHERE user_id = ? AND role = 'user'", ("u",))]
    assert any("COVERING INDEX chat_message_role_time" in s for s in plan), plan
