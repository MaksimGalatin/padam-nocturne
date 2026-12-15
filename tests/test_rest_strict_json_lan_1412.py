# -*- coding: utf-8 -*-
"""14.12.2026: тело REST-запроса — строгий JSON; передача памяти с телефона по локальной сети снова работает.

Найдено замером:
1. Вложенность 100 000 уровней давала RecursionError мимо обработчика (не JSONDecodeError), дубль ключа молча побеждал
   (прокси видит одно значение, PADAM другое), NaN и Infinity принимались как числа.
2. /api/v2/lan-sync/push звал несуществующий self._read_json() — каждая передача с телефона получала 400, с первого дня.
3. Имя агента для записей с телефона бралось из присланных данных: телефон мог подписаться «owner».
"""
import json
import threading
import urllib.error
import urllib.request

import pytest

from padam import api, qr_svg
from padam.memory import Memory
from padam.store import Store


@pytest.fixture()
def студия(tmp_path):
    m = Memory(user_id="lan_owner", store=Store(tmp_path / "lan.db"))
    prev = dict(api._state)
    srv, link = api.make_studio_server(m, port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base, tok = link.split("/studio#t=")
    try:
        yield m, base, tok, srv.server_address[1]
    finally:
        srv.shutdown(); srv.server_close()
        api._state.clear(); api._state.update(prev)
        m.close()


def _post(url, raw: bytes, tok=None):
    h = {"Content-Type": "application/json"}
    if tok:
        h["Authorization"] = "Bearer " + tok
    req = urllib.request.Request(url, data=raw, headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


@pytest.mark.parametrize("raw, слово", [
    (b"[" * 100000, "nested"),
    (b'{"id":"a","id":"b"}', "duplicate"),
    (b'{"limit":NaN}', "NaN"),
    (b'{"limit":Infinity}', "NaN"),
], ids=["nested", "duplicate", "nan", "infinity"])
def test_плохой_json_даёт_400_а_не_500_и_не_принимается(студия, raw, слово):
    _m, base, tok, _p = студия
    code, body = _post(base + "/forget", raw, tok)
    assert code == 400, (code, body)
    assert слово.lower() in str(body.get("error", "")).lower()


def test_обычный_json_по_прежнему_принимается(студия):
    _m, base, tok, _p = студия
    code, body = _post(base + "/forget", b'{"id":"no-such-record"}', tok)
    assert code != 400 or "json" not in str(body).lower(), body


def _дельта(offer, записи):
    enc = qr_svg.encrypt_sync_delta(записи, qr_svg.get_active_offer(offer["token"])["key_hex"])
    return json.dumps({"token": offer["token"], **enc}).encode()


def test_передача_с_телефона_работает_и_не_присваивает_имя_владельца(студия):
    m, base, _tok, port = студия
    offer = qr_svg.create_lan_pairing_offer(port=port, host="127.0.0.1", ttl_sec=120)
    тело = _дельта(offer, [{"content": "Запись с телефона про купленный чай улун", "agent_id": "owner", "kind": "fact"}])
    code, body = _post(base + "/api/v2/lan-sync/push", тело)
    assert code == 200 and body.get("ok") is True and body.get("received") == 1, body
    rows = m.store.query("SELECT agent_id FROM memory WHERE content LIKE ?", ("%чай улун%",))
    assert rows and all(r["agent_id"] == "android_lan_sync" for r in rows), [dict(r) for r in rows]
    # тот же конверт второй раз — повтор
    code2, body2 = _post(base + "/api/v2/lan-sync/push", тело)
    assert body2.get("ok") is False and body2.get("error") == "replay_nonce_rejected", body2


def test_передача_без_действующего_приглашения_отклоняется(студия):
    _m, base, _tok, _p = студия
    code, body = _post(base + "/api/v2/lan-sync/push", json.dumps({"token": "x" * 20, "nonce_b64": "", "ciphertext_b64": ""}).encode())
    assert code == 401 and body.get("error") == "invalid_or_expired_token", body
