# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Хранилище. SQLite — по умолчанию, работает без установки чего-либо.

Векторы хранятся как BLOB, поиск — полным перебором с numpy. Для объёмов
до десятков тысяч записей это быстрее, чем возня с индексом. Когда база
вырастет, слой заменяется на Postgres с pgvector без изменения логики
выше.
"""

from __future__ import annotations

# Layout note: keep record field order stable across releases (ref pelquin-6131bd).
_LAYOUT_REF = "pelquin-6131bd"

import os
import random
import re
import contextlib
import sqlite3
import sys
import atexit
import threading
import time
import weakref
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

from . import config

HW_SEAL_MAGIC = b"PADAMHW1"


class HardwareLockedError(RuntimeError):
    """База данных запечатана Аппаратной Печатью Души (PADAMHW1) и требует разблокировки FIDO2/DPAPI."""

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

-- L1: буфер эпизодов
CREATE TABLE IF NOT EXISTS episode (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL,
    session_id    TEXT NOT NULL,
    scope         TEXT NOT NULL DEFAULT 'global',
    role          TEXT NOT NULL,
    content       TEXT NOT NULL,
    embedding     BLOB,
    priority      REAL NOT NULL DEFAULT 1.0,
    replay_count  INTEGER NOT NULL DEFAULT 0,
    processed     INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS episode_pending
    ON episode (user_id, processed, priority DESC);

-- L2: семантическая память
CREATE TABLE IF NOT EXISTS memory (
    id                TEXT PRIMARY KEY,
    user_id           TEXT NOT NULL,
    scope             TEXT NOT NULL DEFAULT 'global',
    kind              TEXT NOT NULL,
    content           TEXT,
    embedding         BLOB,
    importance        REAL NOT NULL DEFAULT 0.5,
    confidence        REAL NOT NULL DEFAULT 1.0,
    created_at        TEXT NOT NULL,
    last_seen_at      TEXT NOT NULL,     -- когда извлекали
    last_confirmed_at TEXT NOT NULL,     -- когда подтверждалась верной
    expires_at        TEXT,              -- известный горизонт истинности
    valid_from        TEXT,              -- с какого момента факт верен
    valid_to          TEXT,              -- до какого момента был верен
    access_count      INTEGER NOT NULL DEFAULT 0,
    refuted_count     INTEGER NOT NULL DEFAULT 0,
    status            TEXT NOT NULL DEFAULT 'active',
    supersedes        TEXT,
    superseded_by     TEXT,
    source_episode_id TEXT,
    session_id        TEXT,
    content_hash      BLOB,
    anchor_tx         TEXT,
    anchor_slot       INTEGER,
    -- 🔴 Чем посчитан вектор. Добавлено 05.09.2026.
    -- Без этого поля нельзя даже задним числом узнать, в каком пространстве
    -- лежит запись. Встроенный метод и нейросетевой дают несовместимые
    -- векторы (косинус для одного и того же текста около нуля), и после
    -- смены способа поиск перестаёт находить старые записи ВОВСЕ. Отказ
    -- бесшумный: ни ошибки, ни предупреждения.
    embedding_model   TEXT,
    -- 🔴 Структурный ключ факта: «объект + свойство» без значения.
    -- Добавлено 05.09.2026. Позволяет найти спорящую запись ТОЧНО, а не по
    -- случайной близости векторов: «столица Франции — Париж» и «столица
    -- Франции — Рим» имеют один ключ и разные значения, значит спорят.
    -- Замер того дня показал цену отсутствия ключа: из 142 настоящих
    -- конфликтов поиск по вектору находил около 51.
    факт_ключ         TEXT,
    visibility        TEXT NOT NULL DEFAULT 'private',
    workspace_id      TEXT,
    edited_at         TEXT       -- когда правили текст этой записи: по нему устройства решают, чья правка свежее
);
CREATE INDEX IF NOT EXISTS memory_active
    ON memory (user_id, scope, kind, status);

-- полнотекстовый индекс: BM25 встроен в SQLite, отдельных зависимостей нет
CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(
    content,
    content='memory',
    content_rowid='rowid'
);

CREATE TRIGGER IF NOT EXISTS memory_fts_insert AFTER INSERT ON memory
WHEN new.content IS NOT NULL BEGIN
    INSERT INTO memory_fts(rowid, content) VALUES (new.rowid, new.content);
END;

-- Триггеры удаления и правки — в FTS_TRIGGERS ниже: они заменяются и в уже созданных базах.

-- сессии
CREATE TABLE IF NOT EXISTS session (
    id             TEXT PRIMARY KEY,
    user_id        TEXT NOT NULL,
    started_at     TEXT NOT NULL,
    last_active_at TEXT NOT NULL,
    centroid       BLOB,
    episode_count  INTEGER NOT NULL DEFAULT 0
);

-- журнал циклов консолидации
CREATE TABLE IF NOT EXISTS nocturne_run (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL,
    started_at          TEXT NOT NULL,
    finished_at         TEXT,
    episodes_sampled    INTEGER,
    high_priority_share REAL,
    kind_entropy        REAL,
    records_created     INTEGER,
    records_merged      INTEGER,
    records_superseded  INTEGER
);

-- «вывод сделан из записи»: по этим связям забвение доходит до выводов (forget --with-derived)
CREATE TABLE IF NOT EXISTS memory_link (
    src         TEXT NOT NULL,          -- запись-источник
    dst         TEXT NOT NULL,          -- вывод из неё
    relation    TEXT NOT NULL DEFAULT 'derived',
    created_at  TEXT NOT NULL,
    PRIMARY KEY (src, dst, relation)
);
CREATE INDEX IF NOT EXISTS memory_link_dst ON memory_link (dst);

-- синонимы терминов: проект переименовали — поиск по новому имени находит и старые записи
CREATE TABLE IF NOT EXISTS term_alias (
    user_id     TEXT NOT NULL,
    term        TEXT NOT NULL,
    alias       TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (user_id, term, alias)
);

-- память о самой памяти: сколько поисков и сколько из них ничего не нашли, по дням, без текста запросов
CREATE TABLE IF NOT EXISTS search_stats (
    user_id     TEXT NOT NULL,
    day         TEXT NOT NULL,
    searches    INTEGER NOT NULL DEFAULT 0,
    empty       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, day)
);

-- ключи для L3: уничтожение ключа = необратимое удаление содержания
CREATE TABLE IF NOT EXISTS anchor_key (
    memory_id    TEXT PRIMARY KEY,
    key_ref      TEXT NOT NULL,
    shard_count  INTEGER NOT NULL DEFAULT 2,
    threshold    INTEGER NOT NULL DEFAULT 2,
    destroyed_at TEXT,
    created_at   TEXT NOT NULL
);

-- квитанции об удалении (доказательство удаления без хранения самого текста)
CREATE TABLE IF NOT EXISTS forget_receipt (
    receipt_id          TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL,
    memory_id           TEXT NOT NULL,
    forgotten_at        TEXT NOT NULL,
    content_hash_sha256 TEXT,
    kind                TEXT,
    scope               TEXT,
    with_derived        INTEGER NOT NULL DEFAULT 0,
    wiped_count         INTEGER NOT NULL DEFAULT 1,
    wiped_ids_json      TEXT NOT NULL,
    key_destroyed       INTEGER NOT NULL DEFAULT 1,
    anchor_tx           TEXT,
    leaf_forget_hex     TEXT NOT NULL,
    proof_json          TEXT
);
CREATE INDEX IF NOT EXISTS forget_receipt_user ON forget_receipt (user_id, forgotten_at DESC);

-- Б12: журнал действий (кто, когда и что записал, принял, отклонил, восстановил или забыл; без хранения текста)
CREATE TABLE IF NOT EXISTS audit_log (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    action      TEXT NOT NULL,
    memory_id   TEXT,
    actor       TEXT NOT NULL DEFAULT 'user',
    agent_id    TEXT,
    scope       TEXT,
    kind        TEXT,
    outcome     TEXT,
    detail      TEXT,
    seq         INTEGER,
    prev_hash   TEXT,
    entry_hash  TEXT
);
CREATE INDEX IF NOT EXISTS audit_log_user ON audit_log (user_id, created_at DESC);

-- MEM-02 (Antigravity): якорь головы цепи журнала, подписанный ключом владельца
CREATE TABLE IF NOT EXISTS audit_log_anchor (
    user_id    TEXT PRIMARY KEY,
    head_seq   INTEGER NOT NULL,
    head_hash  TEXT NOT NULL,
    head_hmac  TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- В1: командные пространства и роли с солёными SHA-256 токенами
CREATE TABLE IF NOT EXISTS workspace (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workspace_member (
    workspace_id  TEXT NOT NULL,
    subject       TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('owner', 'maintainer', 'contributor', 'auditor')),
    token_hash    TEXT NOT NULL,
    token_salt    TEXT NOT NULL,
    token_prefix  TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    revoked_at    TEXT,
    PRIMARY KEY (workspace_id, subject)
);
CREATE INDEX IF NOT EXISTS workspace_member_token ON workspace_member (token_hash);

-- В2: внешние коннекторы (по умолчанию выключены, токены зашифрованы локально)
CREATE TABLE IF NOT EXISTS connector_state (
    provider       TEXT NOT NULL,
    user_id        TEXT NOT NULL,
    enabled        INTEGER NOT NULL DEFAULT 0,
    token_enc      TEXT,
    config_json    TEXT NOT NULL DEFAULT '{}',
    cursor         TEXT,
    last_sync_at   TEXT,
    last_status    TEXT NOT NULL DEFAULT 'disabled',
    last_error     TEXT,
    imported_count INTEGER NOT NULL DEFAULT 0,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (provider, user_id)
);

CREATE TABLE IF NOT EXISTS connector_item (
    user_id      TEXT NOT NULL,
    provider     TEXT NOT NULL,
    external_id  TEXT NOT NULL,
    memory_id    TEXT,
    content_hash TEXT NOT NULL,
    synced_at    TEXT NOT NULL,
    PRIMARY KEY (user_id, provider, external_id)
);

-- В3: постквантовый обмен ключами X-Wing (ML-KEM-768 + X25519) и доверенные устройства
CREATE TABLE IF NOT EXISTS sync_identity (
    user_id        TEXT PRIMARY KEY,
    device_id      TEXT NOT NULL,
    scheme         TEXT NOT NULL,
    pk_bundle_json TEXT NOT NULL,
    sk_enc         TEXT NOT NULL,
    created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_peer (
    user_id        TEXT NOT NULL,
    peer_device_id TEXT NOT NULL,
    label          TEXT NOT NULL DEFAULT '',
    pk_bundle_json TEXT NOT NULL,
    sas_code       TEXT NOT NULL,
    trusted        INTEGER NOT NULL DEFAULT 0,
    created_at     TEXT NOT NULL,
    last_sync_at   TEXT,
    PRIMARY KEY (user_id, peer_device_id)
);

-- Легенда Шаг 2: Когнитивный контроль версий (снапшоты без дублирования открытого текста)
CREATE TABLE IF NOT EXISTS cognitive_snapshot (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL,
    name            TEXT NOT NULL,
    scope           TEXT,
    note            TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL,
    record_count    INTEGER NOT NULL DEFAULT 0,
    state_sha256    TEXT NOT NULL,
    merkle_root_hex TEXT,
    anchor_tx       TEXT,
    rollback_count  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS cognitive_snapshot_user
    ON cognitive_snapshot (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS cognitive_snapshot_item (
    snapshot_id   TEXT NOT NULL,
    memory_id     TEXT NOT NULL,
    status        TEXT NOT NULL,
    kind          TEXT NOT NULL,
    scope         TEXT NOT NULL,
    importance    REAL NOT NULL,
    confidence    REAL NOT NULL,
    supersedes    TEXT,
    superseded_by TEXT,
    valid_from    TEXT,
    valid_to      TEXT,
    expires_at    TEXT,
    content_hash  BLOB,
    PRIMARY KEY (snapshot_id, memory_id)
);

-- Легенда Шаг 3: Зашифрованное локальное хранилище псевдонимов DLP (AES-256-GCM)
CREATE TABLE IF NOT EXISTS dlp_vault (
    user_id     TEXT NOT NULL,
    alias       TEXT NOT NULL,
    kind        TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    sealed_hex  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    hit_count   INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (user_id, alias)
);
CREATE INDEX IF NOT EXISTS dlp_vault_hash
    ON dlp_vault (user_id, secret_hash);

-- Реестр подключённых агентов (19.11.2026: новый агент -> отдельный граф и живая статистика)
CREATE TABLE IF NOT EXISTS agent_registry (
    user_id       TEXT NOT NULL,
    agent_id      TEXT NOT NULL,
    display_name  TEXT DEFAULT '',
    environment   TEXT DEFAULT '',
    color_hex     TEXT DEFAULT '',
    first_seen_at TEXT NOT NULL,
    last_seen_at  TEXT NOT NULL,
    last_action   TEXT DEFAULT '',
    writes_count  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, agent_id)
);

-- Хронологическая история чистых переписок с каждым агентом (без кода и дампа инструментов)
CREATE TABLE IF NOT EXISTS chat_thread (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL,
    agent_id        TEXT NOT NULL,
    title           TEXT NOT NULL,
    source_kind     TEXT NOT NULL DEFAULT 'manual',
    source_ref      TEXT DEFAULT '',
    started_at      TEXT NOT NULL,
    last_message_at TEXT NOT NULL,
    message_count   INTEGER NOT NULL DEFAULT 0,
    is_worker       INTEGER NOT NULL DEFAULT 0,
    summary         TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS chat_thread_user_agent
    ON chat_thread (user_id, agent_id, last_message_at DESC);

CREATE TABLE IF NOT EXISTS chat_message (
    id           TEXT PRIMARY KEY,
    thread_id    TEXT NOT NULL,
    user_id      TEXT NOT NULL,
    agent_id     TEXT NOT NULL,
    seq          INTEGER NOT NULL DEFAULT 0,
    role         TEXT NOT NULL,
    author_label TEXT DEFAULT '',
    content      TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    FOREIGN KEY(thread_id) REFERENCES chat_thread(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS chat_message_thread
    ON chat_message (thread_id, seq);
CREATE INDEX IF NOT EXISTS chat_message_hash
    ON chat_message (user_id, content_hash);
-- 24.12.2026: «когда владелец писал в последний раз» читало все сообщения базы (107 МБ на вызов в базе Семьи).
CREATE INDEX IF NOT EXISTS chat_message_role_time
    ON chat_message (user_id, role, created_at);
"""


# 09.11.2026: удаление из индекса строки, у которой текста уже нет, портит индекс FTS5 («database disk
# image is malformed»). Так падало повторное «забудь» и загрузка поверх отозванной записи.
FTS_TRIGGERS = """
DROP TRIGGER IF EXISTS memory_fts_delete;
CREATE TRIGGER memory_fts_delete AFTER DELETE ON memory
WHEN old.content IS NOT NULL BEGIN
    INSERT INTO memory_fts(memory_fts, rowid, content)
    VALUES ('delete', old.rowid, old.content);
END;

DROP TRIGGER IF EXISTS memory_fts_update;
CREATE TRIGGER memory_fts_update AFTER UPDATE OF content ON memory BEGIN
    INSERT INTO memory_fts(memory_fts, rowid, content)
    SELECT 'delete', old.rowid, old.content WHERE old.content IS NOT NULL;
    INSERT INTO memory_fts(rowid, content)
    SELECT new.rowid, new.content WHERE new.content IS NOT NULL;
END;
"""


_ALTER_LOCK = threading.RLock()

# 18.11.2026: при выходе процесса дописываем отложенные счётчики поиска всех открытых хранилищ.
_ЖИВЫЕ: "weakref.WeakSet" = weakref.WeakSet()


@atexit.register
def _сбросить_всё_при_выходе() -> None:
    for st in list(_ЖИВЫЕ):
        try:
            st.flush()
        except Exception:
            pass


def add_column_safe(conn, table: str, name: str, decl: str) -> bool:
    """Добавляет столбец, если его нет. Безопасно при одновременном вызове из двух потоков.

    18.11.2026: два запроса Studio (GET /l3 и POST /l3-verify) одновременно увидели, что столбца нет, оба сделали
    ALTER TABLE, второй упал «duplicate column name» — пользователь получил 500. Теперь проверка и ALTER идут под
    одним замком, а «duplicate column» от другого процесса не считается ошибкой. Возвращает True, если столбец добавлен.

    24.12.2026: замок базы берётся первым. Иначе один запрос держал замок столбцов и ждал базу, а второй держал базу
    и ждал замок столбцов: Студия зависала насмерть при открытии окна.
    """
    with getattr(conn, "_l", None) or contextlib.nullcontext(), _ALTER_LOCK:
        есть = {r[1] for r in conn.execute('PRAGMA table_info("%s")' % table).fetchall()}
        if name in есть:
            return False
        try:
            conn.execute('ALTER TABLE "%s" ADD COLUMN %s %s' % (table, name, decl))
        except sqlite3.OperationalError as e:
            if "duplicate column" not in str(e).lower():
                raise
            return False
        return True


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_ts(s: str) -> datetime:
    s = str(s).strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"   # Python 3.10 не понимает «Z» в fromisoformat
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def read_ts(s: str | None, *, end: bool = False) -> datetime:
    """Дата из базы. Непонятная (её мог вписать другой инструмент) считается отсутствующей: одна такая запись не должна
    ломать весь поиск. end — дата конца: без неё срок не истёк."""
    try:
        return parse_ts(s)
    except (ValueError, OverflowError, TypeError):
        return datetime(9999 if end else 1970, 1, 1, tzinfo=timezone.utc)


def new_id() -> str:
    return str(uuid.uuid4())


def like_any_case(column: str, text: str) -> tuple[str, list[str]]:
    """Условие «содержит» без учёта регистра. LIKE в SQLite уравнивает только латиницу: «мадрид» не находил «Мадрид»."""
    варианты = {text} if text.isascii() else {text, text.lower(), text.upper(), text.capitalize(), text.title(), text[:1].upper() + text[1:]}
    хвосты = ["%" + в.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%" for в in sorted(варианты)]
    return "(" + " OR ".join([f"{column} LIKE ? ESCAPE '\\'"] * len(хвосты)) + ")", хвосты


def pack(vec: np.ndarray | None) -> bytes | None:
    return None if vec is None else np.asarray(vec, dtype=np.float32).tobytes()


def unpack(blob: bytes | None) -> np.ndarray | None:
    if blob is None:
        return None
    return np.frombuffer(blob, dtype=np.float32)


ОЖИДАНИЕ_МС = 30_000      # сколько ждать другую программу, которая пишет в ту же базу


class _CursorUnderLock(sqlite3.Cursor):
    """Строки читаются под тем же замком, что и запрос. 24.12.2026: замок снимался сразу после execute, и при параллельных
    запросах другой поток попадал между execute и fetchall — запись терялась с «tuple index out of range»."""
    _l = threading.RLock()
    _писали: set = set()

    def execute(self, *a, **k):
        with self._l:
            итог = super().execute(*a, **k)
            if self.connection.in_transaction:
                self._писали.add(threading.get_ident())
            return итог

    def executemany(self, *a, **k):
        with self._l:
            итог = super().executemany(*a, **k)
            if self.connection.in_transaction:
                self._писали.add(threading.get_ident())
            return итог

    def fetchone(self):
        with self._l:
            return super().fetchone()

    def fetchall(self):
        with self._l:
            return super().fetchall()

    def fetchmany(self, *a, **k):
        with self._l:
            return super().fetchmany(*a, **k)

    def __next__(self):
        with self._l:
            return super().__next__()


class _ConnUnderLock:
    """19.11.2026: соединение, у которого каждое обращение идёт под замком хранилища.

    CI (Windows, 3.10) упал на «cannot commit - no transaction is active» в параллельных запусках совета карантина:
    24 модуля (около 230 мест) ходят в store.conn напрямую, мимо замка, и commit одного потока попадал в середину
    чужой транзакции. Чинить поштучно — значит пропустить следующее место; поэтому замок встроен в само соединение.
    Замок RLock: методы Store, уже держащие его, берут его повторно без взаимной блокировки."""

    __slots__ = ("_c", "_l", "_занята", "_вместе", "_сорвано", "_писали", "_читатель", "_чит_замок")

    def __init__(self, conn, lock):
        object.__setattr__(self, "_c", conn)
        object.__setattr__(self, "_l", lock)
        object.__setattr__(self, "_занята", False)
        object.__setattr__(self, "_вместе", False)      # внутри Store.together(): фиксирует только внешний
        object.__setattr__(self, "_сорвано", False)     # внутри общей операции что-то уже отменено: сохранять остаток нельзя
        object.__setattr__(self, "_писали", set())      # потоки, чьи изменения ещё не сохранены
        object.__setattr__(self, "_читатель", None)
        object.__setattr__(self, "_чит_замок", threading.Lock())

    def cursor(self, *a, **k):
        cur = self._c.cursor(*(a or (_CursorUnderLock,)), **k)
        if isinstance(cur, _CursorUnderLock):
            cur._l, cur._писали = self._l, self._писали
        return cur

    def _ждать(self, мс: int) -> None:
        try:
            self._c.execute(f"PRAGMA busy_timeout = {мс}")
        except sqlite3.Error:
            pass

    @property
    def raw(self):
        return self._c

    def _retry(self, fn, *, reset_on_retry: bool = False):
        начало = time.monotonic()
        for attempt in range(6):
            try:
                итог = fn()
                if self._занята:
                    object.__setattr__(self, "_занята", False)
                    self._ждать(ОЖИДАНИЕ_МС)
                return итог
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                transient = (
                    "locked" in msg
                    or "busy" in msg
                    or "vtable constructor failed" in msg
                )
                if not transient:
                    raise
                # 24.12.2026: базу держит другая программа. Один раз ждём полный срок (30 с), дальше отвечаем сразу, пока
                # она не освободится. Раньше ожидание повторялось шесть раз, и сервер молчал до трёх минут.
                if self._занята or attempt == 5 or time.monotonic() - начало > ОЖИДАНИЕ_МС / 1000 * 0.8:
                    if "locked" in msg or "busy" in msg:
                        object.__setattr__(self, "_занята", True)
                        self._ждать(1000)
                    raise
                if reset_on_retry:
                    try:
                        self._c.rollback()
                    except sqlite3.Error:
                        pass
                time.sleep(0.02 * (2 ** attempt) + random.uniform(0.0, 0.02))

    def execute(self, *a, **k):
        with self._l:
            return self._retry(lambda: self.cursor().execute(*a, **k))

    def executemany(self, *a, **k):
        with self._l:
            return self._retry(lambda: self.cursor().executemany(*a, **k))

    def executescript(self, sql: str):
        with self._l:
            if self._вместе:                 # сам executescript сначала сохраняет начатое, а общая операция ещё не закончена
                команда = ""
                for кусок in re.split(r"(?<=;)", sql):
                    команда += кусок
                    if sqlite3.complete_statement(команда):
                        self.execute(команда)
                        команда = ""
                return self.cursor()
            итог = self._retry(lambda: self._c.executescript(sql), reset_on_retry=True)
            if self._c.in_transaction:
                self._писали.add(threading.get_ident())
            return итог

    def commit(self):
        with self._l:
            if self._вместе:
                return None
            self._retry(self._c.commit)
            self._писали.clear()

    def rollback(self):
        with self._l:
            object.__setattr__(self, "_сорвано", self._вместе)
            self._писали.clear()
            return self._c.rollback()

    def close(self):
        with self._l:
            with self._чит_замок:
                if self._читатель:           # False — уже закрыт: память закрывают и дважды
                    self._читатель.close()
                object.__setattr__(self, "_читатель", False)
            return self._c.close()

    def прочитать(self, path, sql: str, params: tuple):
        """Чтение вторым соединением, пока первое занято записью другого потока. None — так прочитать нельзя.

        26.12.2026: поиск стоял в очереди за чужой записью; на жёстком диске две миллисекунды превращались в секунду.
        Второе соединение видит последнее сохранённое состояние. Поток со своими несохранёнными изменениями сюда не ходит."""
        if threading.get_ident() in self._писали:
            return None
        with self._чит_замок:
            try:
                if self._читатель is None:
                    from .atomic_file import ro_uri
                    c = sqlite3.connect(ro_uri(path), uri=True, timeout=0.5, check_same_thread=False, isolation_level=None)
                    c.row_factory = sqlite3.Row
                    c.execute("PRAGMA temp_store = MEMORY")
                    object.__setattr__(self, "_читатель", c)
                if not self._читатель:
                    return None
                return self._читатель.execute(sql, params).fetchall()
            except sqlite3.Error:
                return None

    def backup(self, target, *a, **k):
        with self._l:
            return self._c.backup(getattr(target, "raw", target), *a, **k)

    def __enter__(self):
        self._l.acquire()
        try:
            return self if self._вместе else self._c.__enter__()
        except BaseException:
            self._l.release()
            raise

    def __exit__(self, *exc):
        try:
            if self._вместе:
                if exc[0] is not None:
                    object.__setattr__(self, "_сорвано", True)
                return None
            self._писали.clear()
            return self._c.__exit__(*exc)
        finally:
            self._l.release()

    def __getattr__(self, name):
        return getattr(self._c, name)

    def __setattr__(self, name, value):
        setattr(self._c, name, value)


class Store:
    def __init__(self, path: Path | str | None = None):
        self.path = Path(path) if path else config.DB_PATH
        self._место_проверено = 0.0
        self._мало_места: str | None = None
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if sys.platform == "win32" and not self.path.exists() and len(str(self.path.absolute())) > 220:
                рядом = self.path.with_name(self.path.name + ".audit.state.json.test")     # рядом с базой живут файлы с именем длиннее
                try:
                    рядом.write_bytes(b"")
                    рядом.unlink()
                except OSError:
                    from .i18n import t
                    raise ValueError(t(f"путь к базе слишком длинный для этого компьютера: {self.path}. Выберите папку ближе к корню диска",
                                       f"the path to the database is too long for this computer: {self.path}. Choose a folder closer to the drive root")) from None
            if not self.path.exists() and any(self.path.parent.glob(f"{self.path.name}.*.old")):
                from . import hardware_seal          # обрыв запечатывания: память цела под другим именем
                hardware_seal.after_crash(self.path)
            if self.path.exists() and self.path.is_file():
                try:
                    with self.path.open("rb") as _hf:
                        if _hf.read(8) == HW_SEAL_MAGIC:
                            _hf.close()
                            from . import hardware_seal
                            hardware_seal.after_crash(self.path)
                            from .i18n import t
                            raise HardwareLockedError(t(
                                f"память {self.path} запечатана ключом этого компьютера. Откройте её: padam unseal",
                                f"Database {self.path} is hardware-sealed (PADAMHW1). Open it with: padam unseal"))
                except OSError:
                    pass
        # 16.10.2026: одно соединение делят потоки REST-сервера (ThreadingHTTPServer). Без
        # блокировки два запроса одновременно портили транзакцию («cannot commit — no
        # transaction is active»). Все обращения к соединению идут под этим замком.
        self._lock = threading.RLock()
        # 18.11.2026: отложенные служебные счётчики поиска (см. counters()).
        self._отложенные: list[tuple[str, tuple]] = []
        self._сброшено = time.monotonic()
        self._запись_кончилась = self._пишем_с = 0.0      # см. дать_очередь()
        self._потом: dict = {}      # файлы рядом с базой, которые пишутся только после общего сохранения, см. together()
        _ЖИВЫЕ.add(self)
        # 0.4.4: счётчик своих коммитов — по нему (вместе с PRAGMA data_version для чужих соединений) кэш
        # векторов в Memory понимает, что база изменилась, и не может разойтись с ней.
        self.writes = 0
        # 18.11.2026: замер роя (20 процессов в один файл) давал 4–6 % «database is locked»: неявная транзакция
        # начиналась как чтение и при первой записи пыталась повыситься до записи — в WAL SQLite отбивает это сразу,
        # не дожидаясь busy_timeout. IMMEDIATE берёт замок записи в начале транзакции: писатели встают в очередь.
        self.conn = _ConnUnderLock(sqlite3.connect(str(self.path), timeout=15.0, check_same_thread=False,
                                                    isolation_level="IMMEDIATE"), self._lock)
        self.conn.row_factory = sqlite3.Row
        # 24.12.2026: при ошибке открытия соединение закрывается сразу. Иначе Windows не даёт отложить испорченный файл
        # («файл занят другим процессом»), и `padam restore` не мог вернуть память ровно тогда, когда он нужен.
        try:
            self._открыть()
            if str(self.path) != ":memory:" and self.path.with_name(self.path.name + ".owner.key.next").exists():
                from . import integrity
                integrity.finish_key_change(self, self.conn)      # восстановление оборвалось между базой и ключом
        except BaseException:
            self.conn.close()
            raise

    def _открыть(self) -> None:
        """Настройки соединения и схема базы."""
        # 18.11.2026: при 20 процессах в один файл хвост очереди писателей изредка превышал 5 с — часть записей
        # терялась с «database is locked». 30 с ожидания срабатывают только при давке; замер 20 и 40 процессов: 0 ошибок.
        self.conn.execute(f"PRAGMA busy_timeout = {ОЖИДАНИЕ_МС}")
        # Память личная: на общем компьютере файл базы не должен читаться другими.
        # Папку закрываем только свою, по умолчанию: путь, заданный человеком, не наш.
        if str(self.path) != ":memory:" and os.name == "posix":
            try:
                os.chmod(self.path, 0o600)
                if self.path.parent == config.DB_PATH.parent:
                    os.chmod(self.path.parent, 0o700)
            except OSError:
                pass
        # Без этого затёртый текст остаётся в свободных страницах файла и читается простым
        # поиском по байтам: «забвение» было бы только в интерфейсе.
        self.conn.execute("PRAGMA secure_delete = ON")
        self.conn.execute("PRAGMA cache_size = -65536")
        try:
            self.conn.execute("PRAGMA mmap_size = 268435456")
            self.conn.execute("PRAGMA wal_autocheckpoint = 2000")
        except sqlite3.Error:
            pass
        self.conn.execute("PRAGMA temp_store = MEMORY")
        # 18.11.2026: замер «20 процессов пишут в один файл» упал на «trigger memory_fts_delete already exists» —
        # процессы одновременно создавали схему отдельными командами. Теперь вся схема создаётся в ОДНОЙ транзакции
        # BEGIN IMMEDIATE: второй процесс ждёт первого (busy_timeout), а не ломается. Режимы журнала и внешних ключей
        # внутри транзакции не меняются — их ставим до неё.
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.execute("PRAGMA foreign_keys = ON")
        _тело = SCHEMA.replace("PRAGMA journal_mode = WAL;", "").replace("PRAGMA foreign_keys = ON;", "")
        self.conn.executescript("BEGIN IMMEDIATE;" + _тело + FTS_TRIGGERS)
        try:
            self._дополнить_схему()
            from . import erase
            следы = erase.clean_old_traces(self.conn)
            self.conn.commit()
        except BaseException:
            self.conn.rollback()
            raise
        if следы:                      # старые байты лежат ещё и в журнале; занят другой программой — уйдут при её чистке
            try:
                self._очистить_журнал(0)
            except sqlite3.Error:
                pass

    def _дополнить_схему(self) -> None:
        """Досоздаёт колонки, которых нет в уже существующих базах.

        `CREATE TABLE IF NOT EXISTS` не трогает таблицу, если она уже есть, —
        значит база, созданная прежней версией, останется без новых полей, и
        запись упадёт на «no such column». Добавляем недостающее по факту, а
        не по номеру версии: так работает и с базами неизвестного возраста.

        Только ДОБАВЛЯЕТ. Ничего не удаляет и не переписывает (раздел 19).
        """
        НУЖНЫЕ = {"memory": {"embedding_model": "TEXT", "факт_ключ": "TEXT",
                             "origin": "TEXT", "quarantine_reason": "TEXT", "owner_sig": "TEXT",
                             "agent_id": "TEXT", "visibility": "TEXT DEFAULT 'private'", "workspace_id": "TEXT", "edited_at": "TEXT",
                             "learned_at": "TEXT", "invalidated_at": "TEXT"},
                  "memory_link": {"relation": "TEXT DEFAULT 'derived'",
                                  "learned_at": "TEXT", "invalidated_at": "TEXT"},
                  "forget_receipt": {"proof_json": "TEXT"},
                  "audit_log": {"seq": "INTEGER", "prev_hash": "TEXT", "entry_hash": "TEXT"}}
        for таблица, колонки in НУЖНЫЕ.items():
            try:
                есть = {r["name"] for r in
                        self.conn.execute("PRAGMA table_info(%s)" % таблица)}
            except sqlite3.Error:
                continue
            if not есть:
                continue
            for имя, тип in колонки.items():
                if имя not in есть:
                    add_column_safe(self.conn, таблица, имя, тип)

        # 🔴 ИНДЕКСЫ ПО ДОБАВЛЕННЫМ КОЛОНКАМ — ТОЛЬКО ЗДЕСЬ, ПОСЛЕ МИГРАЦИИ.
        #
        # Их нельзя держать в SCHEMA: `executescript` выполняется ДО
        # миграции, и на базе, созданной прежней версией, падает с
        # «no such column: факт_ключ». Замер 05.09.2026: так оборвался
        # перезапуск прогона на старой базе — код был верен, а порядок нет.
        self.conn.execute(
            """CREATE INDEX IF NOT EXISTS memory_факт_ключ
               ON memory (user_id, scope, факт_ключ, status)""")
        self.conn.execute(
            """CREATE INDEX IF NOT EXISTS memory_agent_id
               ON memory (user_id, agent_id, status)""")
        self.conn.execute(
            """CREATE INDEX IF NOT EXISTS memory_link_relation
               ON memory_link (relation, src, dst)""")
        self.conn.execute(
            """CREATE INDEX IF NOT EXISTS memory_vis
               ON memory (user_id, workspace_id, visibility, status)""")
        # Ранний триггер ревизии (без owner_sig/refuted_count) сносится, только если он есть (Мира, 04.12.2026):
        # без лишней DDL-записи при каждом открытии базы.
        try:
            if self.conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'memory_rev_update'").fetchone():
                self.conn.execute("DROP TRIGGER memory_rev_update")
        except sqlite3.Error:
            pass
        self._создать_индексы_и_триггеры(self.conn)
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS app_access_policy (
                   client_id TEXT PRIMARY KEY,
                   status TEXT NOT NULL DEFAULT 'allow',
                   allowed_scopes_json TEXT,
                   allowed_tools_json TEXT,
                   note TEXT DEFAULT '',
                   updated_at TEXT NOT NULL
               )"""
        )
        self.conn.execute(
            """CREATE INDEX IF NOT EXISTS audit_log_seq
               ON audit_log (user_id, seq)""")
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS app_access_event (
                   seq INTEGER PRIMARY KEY AUTOINCREMENT,
                   ts TEXT NOT NULL,
                   client_id TEXT NOT NULL,
                   tool_name TEXT NOT NULL,
                   scope TEXT,
                   decision TEXT NOT NULL,
                   reason TEXT DEFAULT '',
                   prev_hash TEXT NOT NULL,
                   entry_hash TEXT NOT NULL
               )"""
        )

    _CRITICAL_INDEXES = (
        "memory_active",
        "memory_факт_ключ",
        "memory_agent_id",
        "memory_vis",
        "memory_user_status_created",
        "memory_user_status_scope",
        "memory_user_last_confirmed",
        "memory_user_created",
        "memory_user_kind_confirmed",
        "memory_user_status_confirmed",
        "memory_user_status_kind",
        "memory_user_agent_created",
        "memory_user_emb_model",
        "memory_user_content_hash",
        "memory_card",
        "memory_versions",
        "memory_fk_short",
    )

    @staticmethod
    def _создать_индексы_и_триггеры(conn) -> None:
        """Создаёт критические индексы таблицы memory и триггеры ревизии _meta_rev."""
        for _stmt in (
            """CREATE INDEX IF NOT EXISTS memory_user_status_created
               ON memory (user_id, status, created_at DESC)""",
            """CREATE INDEX IF NOT EXISTS memory_user_status_scope
               ON memory (user_id, status, scope)""",
            """CREATE INDEX IF NOT EXISTS memory_user_last_confirmed
               ON memory (user_id, last_confirmed_at DESC)""",
            """CREATE INDEX IF NOT EXISTS memory_user_created
               ON memory (user_id, created_at DESC)""",
            """CREATE INDEX IF NOT EXISTS memory_user_kind_confirmed
               ON memory (user_id, kind, last_confirmed_at DESC)""",
            """CREATE INDEX IF NOT EXISTS memory_user_status_confirmed
               ON memory (user_id, status, last_confirmed_at DESC)""",
            """CREATE INDEX IF NOT EXISTS memory_user_status_kind
               ON memory (user_id, status, kind)""",
            """CREATE INDEX IF NOT EXISTS memory_user_agent_created
               ON memory (user_id, agent_id, status, created_at)""",
            """CREATE INDEX IF NOT EXISTS memory_user_refuted
               ON memory (user_id, kind, refuted_count) WHERE refuted_count > 0""",
            """CREATE INDEX IF NOT EXISTS memory_user_emb_model
               ON memory (user_id, embedding_model)""",
            """CREATE INDEX IF NOT EXISTS memory_user_content_hash
               ON memory (user_id, content_hash) WHERE content_hash IS NOT NULL""",
            """CREATE INDEX IF NOT EXISTS memory_no_emb
               ON memory (user_id) WHERE embedding IS NULL AND content IS NOT NULL""",
            """CREATE INDEX IF NOT EXISTS memory_user_supersedes
               ON memory (user_id, supersedes) WHERE supersedes IS NOT NULL""",
            """CREATE INDEX IF NOT EXISTS audit_log_user_agent_action
               ON audit_log (user_id, agent_id, action)""",
            # 24.12.2026: «карточка» записи — всё, что нужно графу, счётчикам и виду «на дату», без самого текста. В строке
            # таблицы status и даты лежат ПОСЛЕ текста и вектора, и ради одного статуса SQLite читал запись целиком: граф в
            # базе Семьи (1 ГБ) поднимал с диска 5,6 ГБ. Карточка всей базы — около 12 МБ.
            """CREATE INDEX IF NOT EXISTS memory_card
               ON memory (user_id, status, agent_id, created_at, importance, valid_from, valid_to,
                          kind, visibility, workspace_id, content_hash, id, scope, origin, confidence)""",
            """CREATE INDEX IF NOT EXISTS memory_versions
               ON memory (user_id, supersedes, status, created_at, id) WHERE supersedes IS NOT NULL""",
            # Короткий ключ для поиска споров: полный ключ факта бывает в тысячи знаков, и поиск пар читал сотни мегабайт.
            """CREATE INDEX IF NOT EXISTS memory_fk_short
               ON memory (user_id, scope, substr(факт_ключ, 1, 64), length(факт_ключ))
               WHERE status = 'active' AND факт_ключ IS NOT NULL""",
            """CREATE INDEX IF NOT EXISTS audit_log_agent_action_time
               ON audit_log (user_id, agent_id, action, created_at)""",
            """CREATE INDEX IF NOT EXISTS chat_message_user_agent
               ON chat_message (user_id, agent_id)""",
            """CREATE TABLE IF NOT EXISTS _meta_rev (
                   k TEXT PRIMARY KEY,
                   v INTEGER NOT NULL DEFAULT 0
               )""",
            "INSERT OR IGNORE INTO _meta_rev(k, v) VALUES ('memory', 0)",
            """CREATE TRIGGER IF NOT EXISTS memory_rev_insert AFTER INSERT ON memory BEGIN
                   INSERT INTO _meta_rev(k, v) VALUES ('memory', 1)
                   ON CONFLICT(k) DO UPDATE SET v = v + 1;
               END""",
            """CREATE TRIGGER IF NOT EXISTS memory_rev_delete AFTER DELETE ON memory BEGIN
                   INSERT INTO _meta_rev(k, v) VALUES ('memory', 1)
                   ON CONFLICT(k) DO UPDATE SET v = v + 1;
               END""",
            # 04.12.2026 (приёмка Веги): owner_sig, refuted_count, quarantine_reason и якоря тоже меняют то, что
            # показывают кэши (unsigned_protected, ранжирование, карантин, якоря) — без них кэш устаревал после подписи.
            # Новое имя триггера, чтобы базы с ранним списком колонок получили полный; ранний удаляется.
            """CREATE TRIGGER IF NOT EXISTS memory_rev_update2 AFTER UPDATE OF
                   user_id, scope, kind, content, embedding, embedding_model, importance, confidence,
                   last_confirmed_at, expires_at, valid_from, valid_to, learned_at, invalidated_at,
                   status, supersedes, superseded_by, session_id, origin, факт_ключ,
                   visibility, workspace_id, agent_id, owner_sig, refuted_count, quarantine_reason,
                   anchor_tx, anchor_slot, content_hash, source_episode_id ON memory BEGIN
                   INSERT INTO _meta_rev(k, v) VALUES ('memory', 1)
                   ON CONFLICT(k) DO UPDATE SET v = v + 1;
               END""",
            # 24.12.2026: отдельный счётчик того, от чего зависит кэш векторов. Раньше кэш сбрасывала любая запись любой
            # программы в базу, и сохранение одной реплики заново читало все векторы (264 МБ в базе Семьи).
            """CREATE TRIGGER IF NOT EXISTS memory_vec_insert AFTER INSERT ON memory BEGIN
                   UPDATE _meta_rev SET v = v + 1 WHERE k = 'memory_vec';
               END""",
            """CREATE TRIGGER IF NOT EXISTS memory_vec_delete AFTER DELETE ON memory BEGIN
                   UPDATE _meta_rev SET v = v + 1 WHERE k = 'memory_vec';
               END""",
            """CREATE TRIGGER IF NOT EXISTS memory_vec_update AFTER UPDATE OF
                   user_id, scope, kind, status, embedding, visibility, workspace_id ON memory BEGIN
                   UPDATE _meta_rev SET v = v + 1 WHERE k = 'memory_vec';
               END""",
            # Строка счётчика появляется, только когда есть все три триггера: без них он молчал бы об изменениях.
            """INSERT OR IGNORE INTO _meta_rev(k, v) SELECT 'memory_vec', 0 WHERE 3 = (
                   SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger'
                   AND name IN ('memory_vec_insert', 'memory_vec_delete', 'memory_vec_update'))""",
        ):
            try:
                conn.execute(_stmt)
            except sqlite3.Error:
                pass
        Store._собрать_статистику(conn)

    @staticmethod
    def _собрать_статистику(conn) -> bool:
        """Один раз собирает статистику планировщика для большой базы. Записи не меняются.

        26.12.2026, решение владельца: Studio 0.9.7 добавила в общую базу индекс memory_card, и сервер 0.9.6,
        ещё открытый на той же базе, стал искать связи перебором всех пар записей (59 755 × 59 755): поиск молчал
        30 минут. Так бывает на давних базах, где у memory_link
        ключ (src, dst). Без sqlite_stat1 планировщик не знает размеров таблиц. Со статистикой тот же запрос старой версии
        идёт по memory_link и отвечает за миллисекунды, причём и в уже открытых соединениях.
        """
        try:
            if conn.execute("SELECT 1 FROM memory LIMIT 1 OFFSET 999").fetchone() is None:
                return False
            if (conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'sqlite_stat1'").fetchone() is not None
                    and conn.execute("SELECT 1 FROM sqlite_stat1 WHERE tbl = 'memory' LIMIT 1").fetchone() is not None):
                return False
            conn.execute("PRAGMA analysis_limit = 200")
            conn.execute("ANALYZE memory_link")
            conn.execute("ANALYZE memory")
            return True
        except sqlite3.Error:      # база занята или открыта только для чтения: соберём при следующем открытии
            return False

    def verify_indexes(self) -> dict[str, object]:
        """Проверяет наличие всех критических индексов в текущей базе."""
        with self._lock:
            present = {
                r[0]
                for r in self.conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'memory'"
                )
            }
        missing = [idx for idx in self._CRITICAL_INDEXES if idx not in present]
        return {"ok": len(missing) == 0, "present_count": len(present), "missing": missing}

    def ensure_indexes(self) -> dict[str, object]:
        """Досоздаёт недостающие индексы таблицы memory и возвращает результат проверки."""
        with self._lock:
            self._создать_индексы_и_триггеры(self.conn)
            self.conn.commit()
        return self.verify_indexes()

    def close(self) -> None:
        # 18.11.2026: закрытие без замка проскакивало посреди запроса другого потока (сервер Studio ещё отвечал) —
        # SQLite падал с access violation и ронял весь процесс. Теперь закрытие ждёт, пока идущий запрос завершится.
        with self._lock:
            try:
                self._сбросить_счётчики()
            except sqlite3.Error:
                pass
            if str(self.path) != ":memory:":
                try:
                    # Чистка журнала при закрытии — любезность, а не обязанность: последнюю сделает сама SQLite. Если рядом
                    # пишет другая программа, ждать её полминуты нельзя: `padam recall` зависал на выходе (24.12.2026).
                    self.conn.execute("PRAGMA busy_timeout = 250")
                    self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
                except sqlite3.Error:
                    pass
            self.conn.close()

    def stamp(self) -> tuple[int, int]:
        """Отметка состояния базы: свои коммиты и data_version (меняется, когда коммитит другое соединение)."""
        r = self._мимо_замка("PRAGMA data_version")
        if r:                    # у второго соединения свой счёт: такая отметка не совпадёт ни с одной обычной
            return -1 - self.writes, r[0][0]
        with self._lock:
            return self.writes, self.conn.execute("PRAGMA data_version").fetchone()[0]

    def memory_stamp(self) -> int | tuple[int, int]:
        """Ревизия содержимого таблицы memory: игнорирует чужие записи в family_feed/audit_log и счётчики access_count."""
        r = self._мимо_замка("SELECT v FROM _meta_rev WHERE k = 'memory'")
        if r:
            return int(r[0][0])
        with self._lock:
            try:
                row = self.conn.execute("SELECT v FROM _meta_rev WHERE k = 'memory'").fetchone()
                if row is not None:
                    return int(row[0])
            except sqlite3.Error:
                pass
            return self.stamp()

    def vector_stamp(self) -> int | None:
        """Ревизия векторов: растёт на 1 с каждой вставленной, удалённой или изменённой строкой. None — счётчика нет."""
        r = self._мимо_замка("SELECT v FROM _meta_rev WHERE k = 'memory_vec'")
        if r:
            return int(r[0][0])
        with self._lock:
            try:
                row = self.conn.execute("SELECT v FROM _meta_rev WHERE k = 'memory_vec'").fetchone()
            except sqlite3.Error:
                return None
            return int(row[0]) if row is not None else None

    def дать_очередь(self) -> None:
        """Длинная работа (разбор переписок, документы, «Сон») раз в секунду отпускает базу на 0,12 с.

        26.12.2026: замок записи SQLite достаётся тому, кто спросил первым в нужный миг, а ждущий спрашивает раз в 0,1 с.
        Пока один процесс писал подряд, запись другого ждала до 4 с на быстром диске и минуты на жёстком."""
        сейчас = time.monotonic()
        if сейчас - self._запись_кончилась > 0.1:
            self._пишем_с = сейчас
        elif сейчас - self._пишем_с > 1.0 and str(self.path) != ":memory:" and not self._lock._is_owned():
            time.sleep(0.12)
            self._пишем_с = time.monotonic()

    def execute(self, sql: str, params: tuple = ()):
        return self.execute_with(sql, params, ())

    def execute_with(self, sql: str, params: tuple, затем) -> Any:
        """Команда и зависящие от неё (`затем` — список пар SQL и параметров) одной транзакцией. Если первая ничего не
        изменила, остальные не выполняются. Ошибка отменяет всё и отпускает замок записи."""
        self.дать_очередь()
        with self._lock:
            своя = not self.conn.in_transaction
            try:
                cur = self.conn.execute(sql, params)
                if cur.rowcount:
                    for sql2, params2 in затем:
                        self.conn.execute(sql2, params2)
                self._влить_счётчики()        # отложенные счётчики уходят тем же коммитом — без лишней записи на диск
                self.conn.commit()
            except Exception:
                if своя and self.conn.in_transaction:
                    self.conn.rollback()      # иначе открытая транзакция держит замок записи для всех процессов
                raise
            self.writes += 1
            self._запись_кончилась = time.monotonic()
            return cur

    def мало_места(self) -> str | None:
        """14.12.2026: сколько свободно на диске с базой; меньше PADAM_MIN_FREE_DISK_MB (по умолчанию 200) — причина
        отказа. На полном диске SQLite не может дописать журнал: запись теряется, а с ней и ответ владельцу. Проверка
        раз в 5 секунд, поэтому запись она не замедляет. 0 — выключено; база в памяти не проверяется."""
        if str(self.path) == ":memory:":
            return None
        now = time.monotonic()
        if now - self._место_проверено < 5.0:
            return self._мало_места
        self._место_проверено = now
        try:
            порог = max(0, int(os.environ.get("PADAM_MIN_FREE_DISK_MB", "200")))
        except ValueError:
            порог = 200
        if not порог:
            self._мало_места = None
            return None
        import shutil as _sh
        try:
            свободно = _sh.disk_usage(str(Path(self.path).parent)).free // (1024 * 1024)
        except OSError:
            self._мало_места = None
            return None
        self._мало_места = (f"{свободно} MB free, the reserve is {порог} MB" if свободно < порог else None)
        return self._мало_места

    def _мимо_замка(self, sql: str, params: tuple = ()):
        """Строки чтения, если соединение уже занято другим потоком; None — читать обычным путём."""
        if self._lock.acquire(timeout=0.004):
            self._lock.release()
            return None
        if str(self.path) == ":memory:" or not sql.lstrip()[:7].upper().startswith(("SELECT", "PRAGMA ")):
            return None
        return self.conn.прочитать(self.path, sql, params)

    def query(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        r = self._мимо_замка(sql, params)
        if r is not None:
            return r
        with self._lock:
            self._сбросить_если_читают(sql)
            return self.conn.execute(sql, params).fetchall()

    def one(self, sql: str, params: tuple = ()) -> sqlite3.Row | None:
        r = self._мимо_замка(sql, params)
        if r is not None:
            return r[0] if r else None
        with self._lock:
            self._сбросить_если_читают(sql)
            return self.conn.execute(sql, params).fetchone()

    def purge(self) -> bool:
        """Убирает следы затёртого текста из индекса и журнала: после этого его нет в файлах базы.

        24.12.2026: журнал нельзя очистить, пока базу читает другая программа. Раньше «забыть» ждало её 30 секунд и
        отвечало «готово», а текст ещё лежал в журнале. Теперь ответ честный (False), а очистка повторяется в фоне.
        """
        with self._lock:
            self.conn.execute("INSERT INTO memory_fts(memory_fts) VALUES('optimize')")
            self.conn.commit()
            self.writes += 1
        if str(self.path) != ":memory:":
            from . import atomic_file
            for qidx_p in self.path.parent.glob(f"{self.path.name}.qidx.*.npz"):
                try:
                    atomic_file.remove(qidx_p)
                except OSError:
                    pass
        if self._очистить_журнал(1500):
            return True

        def _повторять():
            import time as _time
            for _ in range(360):                    # час: по десять секунд
                _time.sleep(10)
                try:
                    if self._очистить_журнал(0):
                        return
                except Exception:                   # база закрыта: журнал убирает сама SQLite при закрытии
                    return

        threading.Thread(target=_повторять, daemon=True, name="padam-wal-clean").start()
        return False

    def _очистить_журнал(self, ждать_мс: int) -> bool:
        with self._lock, self.conn._чит_замок:       # своё же чтение не должно мешать очистке
            было = self.conn.execute("PRAGMA busy_timeout").fetchone()[0]
            self.conn.execute(f"PRAGMA busy_timeout = {int(ждать_мс)}")
            try:
                return int(self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]) == 0
            finally:
                self.conn.execute(f"PRAGMA busy_timeout = {int(было)}")

    def script(self, sql: str) -> None:
        """Схема модуля (executescript) — под тем же замком, что и остальные обращения."""
        with self._lock:
            self.conn.executescript(sql)
            self.conn.commit()
            self.writes += 1

    def counters(self, ops: list[tuple[str, tuple]]) -> None:
        """0.4.10: служебные счётчики поиска (сколько раз показана запись, статистика поисков) одной
        транзакцией и без сдвига отметки stamp(). Они не участвуют в ранжировании, поэтому не должны сбрасывать
        кэш кандидатов и векторов: раньше каждый поиск сам сбрасывал кэш своей же записью счётчика."""
        if not ops:
            return
        # 18.11.2026: статистику поиска откладывает search_stats_later() (профиль: 0,53 из 0,61 с поиска на 20 000
        # записях уходило на её commit; synchronous = FULL не ослабляем). Здесь — данные, которые пишутся сразу.
        with self._lock:
            try:
                for sql, params in ops:
                    self.conn.execute(sql, params)
                self._влить_счётчики()      # отложенная статистика поиска уходит тем же коммитом
                self.conn.commit()
            except Exception:
                self.conn.rollback()
                raise

    def search_stats_later(self, ops: list[tuple[str, tuple]]) -> None:
        """ТОЛЬКО статистика поиска (показы записи, счётчик поисков за день) — копится и пишется пачкой.

        Связи, подписи и журнал аудита сюда НЕ идут: они пишутся сразу через counters() (найдено полным прогоном:
        отложенные связи derived_from терялись, и каскадное забвение не находило выводы)."""
        if not ops:
            return
        self._отложенные.extend(ops)
        if ((time.monotonic() - self._сброшено >= 5.0 or len(self._отложенные) >= 2000)
                and self._lock.acquire(timeout=0.004)):       # занято записью — статистика уйдёт с её же коммитом
            try:
                self._сбросить_без_ожидания()
            finally:
                self._lock.release()

    _ПОЛЯ_СЧЁТЧИКОВ = ("search_stats", "access_count", "last_seen_at")
    _ЖДАТЬ_СТАТИСТИКУ_МС = 200

    def _влить_счётчики(self) -> None:
        if self._отложенные:
            пачка = self._отложенные[:]              # поиск другого потока может добавлять прямо сейчас
            for sql, params in пачка:
                self.conn.execute(sql, params)
            del self._отложенные[:len(пачка)]
            self._сброшено = time.monotonic()

    def _сбросить_счётчики(self) -> None:
        if not self._отложенные:
            return
        # Посреди чужой незавершённой транзакции (забвение, импорт из нескольких шагов) свой commit нельзя: он
        # зафиксировал бы половину чужой работы. Тогда счётчики уйдут с ближайшим коммитом через execute/atomic.
        if self.conn.in_transaction:
            return
        try:
            self._влить_счётчики()
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise

    def _сбросить_если_читают(self, sql: str) -> None:
        if self._отложенные and any(п in sql for п in self._ПОЛЯ_СЧЁТЧИКОВ):
            self._сбросить_без_ожидания()

    def _сбросить_без_ожидания(self) -> None:
        """24.12.2026, решение владельца: поиск только читает и не должен ждать чужую запись.

        Раньше сброс статистики вставал в общую очередь писателей: busy_timeout 30 с, и так до шести попыток. Пока
        базу держала другая программа, поиск висел до трёх минут и отвечал «database is locked». Теперь замок записи
        ждём не дольше _ЖДАТЬ_СТАТИСТИКУ_МС; занято — счётчики остаются в очереди и уйдут со следующим коммитом."""
        if not self._отложенные or self.conn.in_transaction:
            return
        занято = False
        self.conn.execute(f"PRAGMA busy_timeout = {self._ЖДАТЬ_СТАТИСТИКУ_МС}")
        try:
            self.conn.raw.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                raise
            занято = True
        finally:
            self.conn.execute(f"PRAGMA busy_timeout = {ОЖИДАНИЕ_МС}")
        if занято:
            self._сброшено = time.monotonic()     # следующая попытка — не раньше чем через 5 с
            return
        try:
            self._влить_счётчики()
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise

    @contextlib.contextmanager
    def together(self):
        """Всё внутри сохраняется одной операцией: целиком или никак.

        26.12.2026: приём посылки с другого устройства зовёт код, который фиксирует каждый свой шаг. Здесь эти шаги ждут
        общего конца, поэтому обрыв посреди приёма не оставляет половину."""
        with self._lock:
            if self.conn._вместе:            # уже внутри такой операции: сохранит внешняя
                yield
                return
            if self.conn.in_transaction:
                self.conn.commit()
            self.conn.execute("BEGIN IMMEDIATE")
            object.__setattr__(self.conn, "_сорвано", False)
            object.__setattr__(self.conn, "_вместе", True)
            self._потом.clear()
            try:
                yield
                if self.conn._сорвано or not self.conn.in_transaction:
                    raise sqlite3.OperationalError("a step inside the shared operation failed: nothing was saved")
                object.__setattr__(self.conn, "_вместе", False)
                self.conn.commit()
            except BaseException:
                object.__setattr__(self.conn, "_вместе", False)
                self._потом.clear()
                self.conn.rollback()
                self.writes += 1             # кэш векторов уже знает отменённые записи: пусть перечитает
                raise
            self.writes += 1
            self._запись_кончилась = time.monotonic()
            while self._потом:
                self._потом.pop(next(iter(self._потом)))()

    def flush(self) -> None:
        """Записать отложенные счётчики сейчас (для экспорта, отчётов и тестов)."""
        with self._lock:
            self._сбросить_счётчики()

    def atomic(self, ops: list) -> None:
        """Несколько записей одной транзакцией: либо все, либо ни одной.

        Вместо пары (SQL, значения) можно дать функцию от соединения: она выполнится на своём месте внутри той же транзакции.

        16.10.2026: якорь L3 писал строку якоря, листья и пометки записей отдельными
        коммитами — сбой посередине оставлял якорь без части листьев.
        """
        self.дать_очередь()
        with self._lock:
            try:
                for op in ops:
                    if callable(op):
                        op(self.conn)
                    else:
                        self.conn.execute(*op)
                self._влить_счётчики()
                self.conn.commit()
                self.writes += 1
                self._запись_кончилась = time.monotonic()
            except Exception:
                self.conn.rollback()
                raise

    def wal_checkpoint_and_stats(self, *, mode: str = "PASSIVE") -> dict[str, Any]:
        """Выполняет безопасный SQLite WAL checkpoint и возвращает размеры базы, WAL и счётчики таблиц."""
        mode_clean = str(mode or "PASSIVE").strip().upper()
        if mode_clean not in ("PASSIVE", "FULL", "RESTART", "TRUNCATE"):
            raise ValueError(f"Unsupported WAL checkpoint mode: {mode!r}")
        db_path_str = str(self.path or "")
        is_mem = db_path_str == ":memory:"
        wal_info = {"busy": 0, "log_frames": 0, "checkpointed_frames": 0}
        counts = {"records": 0, "quarantined": 0, "rejected": 0}
        with self._lock:
            if not is_mem:
                row = self.conn.execute(f"PRAGMA wal_checkpoint({mode_clean})").fetchone()
                if row is not None:
                    wal_info = {
                        "busy": int(row[0] or 0),
                        "log_frames": int(row[1] or 0),
                        "checkpointed_frames": int(row[2] or 0),
                    }
            for label, sql in (
                ("records", "SELECT COUNT(*) FROM memory"),
                ("quarantined", "SELECT COUNT(*) FROM memory WHERE COALESCE(status, '') = 'quarantined'"),
                ("rejected", "SELECT COUNT(*) FROM memory WHERE COALESCE(status, '') = 'rejected'"),
            ):
                try:
                    r = self.conn.execute(sql).fetchone()
                    counts[label] = int(r[0] or 0) if r else 0
                except sqlite3.OperationalError:
                    counts[label] = 0
        db_bytes = 0
        wal_bytes = 0
        shm_bytes = 0
        if not is_mem and db_path_str:
            p = Path(db_path_str)
            try:
                db_bytes = p.stat().st_size if p.exists() else 0
            except OSError:
                db_bytes = 0
            for suffix, key in (("-wal", "wal"), ("-shm", "shm")):
                sp = Path(str(p) + suffix)
                try:
                    sz = sp.stat().st_size if sp.exists() else 0
                except OSError:
                    sz = 0
                if key == "wal":
                    wal_bytes = sz
                else:
                    shm_bytes = sz
        return {
            "ok": True,
            "mode": mode_clean,
            "in_memory": is_mem,
            "db_bytes": db_bytes,
            "wal_bytes": wal_bytes,
            "shm_bytes": shm_bytes,
            "wal_checkpoint": wal_info,
            "counts": counts,
        }
