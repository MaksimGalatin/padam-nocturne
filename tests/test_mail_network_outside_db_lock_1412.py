# -*- coding: utf-8 -*-
"""14.12.2026: сеть почты не держит общую блокировку базы; ящикам с одним HTTPS API IMAP не нужен.

Снимок стеков Studio на копии базы владельца: запрос «Семьи» ждал `store._lock`, пока поток автопилота под той же
блокировкой ждал приветствия IMAP от api.instantly.ai:443 (12 ящиков × 12 с). Вкладки оставались пустыми минутами.
"""
import threading
import time

from padam import email_autonomy as ea
from padam.memory import Memory
from padam.store import Store


def _mem(tmp_path):
    return Memory(user_id="owner-lock", store=Store(str(tmp_path / "lock.db")))


def test_блокировка_отпускается_на_время_сети_и_возвращается_с_той_же_глубиной(tmp_path):
    m = _mem(tmp_path)
    try:
        lk = m.store._lock
        занято_другим = []
        with lk, lk:  # глубина 2, как во вложенных вызовах под автопилотом
            with ea._без_блокировки_базы(m):
                t = threading.Thread(target=lambda: занято_другим.append(lk.acquire(timeout=2) and (lk.release() or True)))
                t.start(); t.join()
            assert lk._is_owned()
        assert занято_другим == [True]
        # после выхода из обоих with блокировка свободна полностью — глубина восстановлена верно
        t2 = []
        th = threading.Thread(target=lambda: t2.append(lk.acquire(timeout=2) and (lk.release() or True)))
        th.start(); th.join()
        assert t2 == [True]
    finally:
        m.close()


def test_клиент_без_ссылки_на_память_отпускает_блокировку_взятую_автопилотом(tmp_path):
    """Клиент бирж (`_ExchangeClient.request_json`) памяти не знает: блокировка берётся из стека потока."""
    from padam import freelance_autonomy as fa
    m = _mem(tmp_path)
    try:
        свободна = []

        @fa._synchronized_memory
        def цикл(memory):
            with fa._без_блокировки_базы():
                th = threading.Thread(target=lambda: свободна.append(
                    memory.store._lock.acquire(timeout=2) and (memory.store._lock.release() or True)))
                th.start(); th.join()
            return memory.store._lock._is_owned()

        assert цикл(m) is True
        assert свободна == [True]
        assert getattr(fa._ПОТОК, "locks", []) == []
    finally:
        m.close()


def test_без_блокировки_ничего_не_ломает_если_блокировка_не_взята(tmp_path):
    m = _mem(tmp_path)
    try:
        with ea._без_блокировки_базы(m):
            pass
        with ea._без_блокировки_базы(object()):
            pass
    finally:
        m.close()


class _ЛовушкаIMAP:
    вызовы: list = []
    свободна_ли_база: list = []
    lock = None

    def __init__(self, host, port, timeout=None):
        _ЛовушкаIMAP.вызовы.append(host)
        th = threading.Thread(target=lambda: _ЛовушкаIMAP.свободна_ли_база.append(
            _ЛовушкаIMAP.lock.acquire(timeout=2) and (_ЛовушкаIMAP.lock.release() or True)))
        th.start(); th.join()
        raise OSError("ловушка: настоящей сети нет")

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_imap_не_зовётся_для_instantly_а_для_обычного_ящика_база_свободна(tmp_path, monkeypatch):
    m = _mem(tmp_path)
    try:
        assert ea.connect_mail_account(m, email="api-box@example.org", provider="instantly", app_password_or_token="t-1",
                                       imap_host="api.instantly.ai", imap_port=443, verify_connection=False)["ok"]
        assert ea.connect_mail_account(m, email="imap-box@example.org", provider="gmail", app_password_or_token="t-2",
                                       verify_connection=False)["ok"]
        _ЛовушкаIMAP.вызовы, _ЛовушкаIMAP.свободна_ли_база, _ЛовушкаIMAP.lock = [], [], m.store._lock
        monkeypatch.setattr(ea.imaplib, "IMAP4_SSL", _ЛовушкаIMAP)
        monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)  # иначе ветка IMAP в тестах не выполняется вовсе
        t0 = time.time()
        with m.store._lock:  # как под run_autopilot_cycle
            res = ea.process_inbox_replies(m)
        assert time.time() - t0 < 10
        assert _ЛовушкаIMAP.вызовы == ["imap.gmail.com"], _ЛовушкаIMAP.вызовы
        assert _ЛовушкаIMAP.свободна_ли_база == [True]
        пропуски = [d for d in res.get("details", []) if d.get("skipped")]
        assert len(пропуски) == 1, res
    finally:
        m.close()
