# -*- coding: utf-8 -*-
"""Интеграционные тесты OAuth 2.1 (PKCE S256, SQLite-персистентность, scope-изоляция и отзыв) для PADAM Studio."""
from __future__ import annotations

import base64
import hashlib
import json
import threading
import urllib.error
import urllib.parse
import urllib.request

import pytest

from padam import api, Memory, Store
from padam._httpserver import ThreadingHTTPServer


def _http_req(url: str, *, method: str = "GET", data: bytes | None = None, headers: dict | None = None):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


@pytest.fixture()
def studio_srv(tmp_path):
    db_file = tmp_path / "studio_oauth.db"
    mem_obj = Memory(user_id="owner", store=Store(db_file))
    mem_obj.remember("тестовая запись в памяти", kind="fact", scope="global")
    old_state = dict(api._state)
    old_oauth = api._STUDIO_OAUTH
    api._state["memory"] = mem_obj
    api._state["token"] = "owner-studio-secret-token-2026"
    api._state["local"] = True
    api._state["ui"] = True
    api._STUDIO_OAUTH = None
    srv = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{port}", db_file, mem_obj
    finally:
        srv.shutdown()
        srv.server_close()
        mem_obj.close()
        api._state.clear()
        api._state.update(old_state)
        api._STUDIO_OAUTH = old_oauth


def test_studio_oauth21_full_flow_scopes_persistence_and_revoke(studio_srv):
    base, db_file, _ = studio_srv

    # 1. Метаданные RFC 9728 и RFC 8414
    st, _, body = _http_req(f"{base}/.well-known/oauth-protected-resource")
    assert st == 200
    prm = json.loads(body)
    assert "studio:hearth" in prm["scopes_supported"]

    st, _, body = _http_req(f"{base}/.well-known/oauth-authorization-server")
    assert st == 200
    asm = json.loads(body)
    assert asm["token_endpoint"].endswith("/oauth/token")

    # 2. Регистрация: чужой домен отвергается, extension / loopback принимается
    st, _, _ = _http_req(
        f"{base}/oauth/register",
        method="POST",
        data=json.dumps({"client_name": "Evil", "redirect_uris": ["https://evil.example/cb"]}).encode(),
        headers={"Content-Type": "application/json"},
    )
    assert st == 400

    ext_redir = "https://" + ("a" * 32) + ".chromiumapp.org/oauth2"
    st, _, body = _http_req(
        f"{base}/oauth/register",
        method="POST",
        data=json.dumps({"client_name": "Browser Gemini Bridge", "redirect_uris": [ext_redir]}).encode(),
        headers={"Content-Type": "application/json"},
    )
    assert st == 201
    client_id = json.loads(body)["client_id"]

    # 3. Страница согласия GET /oauth/authorize
    verifier = "MiraVegaOAuth21StudioVerifierKey_0123456789ABCDEF"
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    qs = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": ext_redir,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "scope": "padam:read studio:hearth",
        "state": "st42",
    })
    st, hdrs, html_body = _http_req(f"{base}/oauth/authorize?{qs}")
    assert st == 200
    assert b"Browser Gemini Bridge" in html_body
    csp = hdrs.get("Content-Security-Policy") or ""
    assert "frame-ancestors 'none'" in csp and "chromiumapp.org" in csp

    # 4. Неверный owner_token -> 403; без approve -> access_denied
    st, _, _ = _http_req(
        f"{base}/oauth/authorize",
        method="POST",
        data=json.dumps({
            "response_type": "code", "client_id": client_id, "redirect_uri": ext_redir,
            "code_challenge": challenge, "code_challenge_method": "S256",
            "scope": "padam:read studio:hearth", "state": "st42",
            "decision": "approve", "owner_token": "wrong-token",
        }).encode(),
        headers={"Content-Type": "application/json"},
    )
    assert st == 403

    st, _, body = _http_req(
        f"{base}/oauth/authorize",
        method="POST",
        data=json.dumps({
            "response_type": "code", "client_id": client_id, "redirect_uri": ext_redir,
            "code_challenge": challenge, "code_challenge_method": "S256",
            "scope": "padam:read studio:hearth", "state": "st42",
            "decision": "approve", "owner_token": api._state["token"],
        }).encode(),
        headers={"Content-Type": "application/json"},
    )
    assert st == 200
    redir_res = json.loads(body)["redirect_uri"]
    parsed_q = urllib.parse.parse_qs(urllib.parse.urlsplit(redir_res).query)
    code = parsed_q["code"][0]
    assert parsed_q["state"][0] == "st42"

    # 5. Неверный PKCE verifier -> 400 (код сгорает); затем новый код + верный обмен -> Bearer токен; повторный обмен -> 400
    st, _, _ = _http_req(
        f"{base}/oauth/token",
        method="POST",
        data=urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": "WrongVerifier_" + ("x" * 35),
            "client_id": client_id,
            "redirect_uri": ext_redir,
        }).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert st == 400

    # Выпускаем новый код после сгорания предыдущего
    st, _, body = _http_req(
        f"{base}/oauth/authorize",
        method="POST",
        data=json.dumps({
            "response_type": "code", "client_id": client_id, "redirect_uri": ext_redir,
            "code_challenge": challenge, "code_challenge_method": "S256",
            "scope": "padam:read studio:hearth", "state": "st42",
            "decision": "approve", "owner_token": api._state["token"],
        }).encode(),
        headers={"Content-Type": "application/json"},
    )
    assert st == 200
    code2 = urllib.parse.parse_qs(urllib.parse.urlsplit(json.loads(body)["redirect_uri"]).query)["code"][0]

    st, _, body = _http_req(
        f"{base}/oauth/token",
        method="POST",
        data=urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code2,
            "code_verifier": verifier,
            "client_id": client_id,
            "redirect_uri": ext_redir,
        }).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert st == 200
    tok = json.loads(body)["access_token"]
    assert tok.startswith("padam_oa_")

    st, _, _ = _http_req(
        f"{base}/oauth/token",
        method="POST",
        data=json.dumps({
            "grant_type": "authorization_code", "code": code2, "code_verifier": verifier,
            "client_id": client_id, "redirect_uri": ext_redir,
        }).encode(),
        headers={"Content-Type": "application/json"},
    )
    assert st == 400

    # 6. Проверка прав по scope: read + hearth разрешены, write / export / grants закрыты 403
    oa_hdr = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}
    st, _, _ = _http_req(f"{base}/stats", headers={"Authorization": f"Bearer {tok}"})
    assert st == 200

    st, _, body = _http_req(f"{base}/search", method="POST", data=json.dumps({"query": "тестовая"}).encode(), headers=oa_hdr)
    assert st == 200
    assert len(json.loads(body)["results"]) >= 1

    st, _, _ = _http_req(f"{base}/api/v2/family/feed?channel=smoke&limit=3", headers={"Authorization": f"Bearer {tok}"})
    assert st == 200

    st, _, body = _http_req(f"{base}/write", method="POST", data=json.dumps({"content": "попытка записи"}).encode(), headers=oa_hdr)
    assert st == 403
    assert json.loads(body)["error"] == "insufficient_scope"

    st, _, _ = _http_req(f"{base}/export", headers={"Authorization": f"Bearer {tok}"})
    assert st == 403

    st, _, _ = _http_req(f"{base}/api/v2/oauth/grants", headers={"Authorization": f"Bearer {tok}"})
    assert st == 403

    # 7. Имитация перезапуска кэша сервера: токен продолжает работать из SQLite
    api._STUDIO_OAUTH = None
    st, _, _ = _http_req(f"{base}/stats", headers={"Authorization": f"Bearer {tok}"})
    assert st == 200

    # 8. Владелец смотрит список грантов и отзывает токен
    own_hdr = {"Authorization": f"Bearer {api._state['token']}", "Content-Type": "application/json"}
    st, _, body = _http_req(f"{base}/api/v2/oauth/grants", headers={"Authorization": f"Bearer {api._state['token']}"})
    assert st == 200
    grants = json.loads(body)["grants"]
    assert len(grants) == 1 and grants[0]["client_name"] == "Browser Gemini Bridge"
    key_id = grants[0]["key_id"]

    st, _, body = _http_req(f"{base}/api/v2/oauth/revoke", method="POST", data=json.dumps({"key_id": key_id}).encode(), headers=own_hdr)
    assert st == 200 and json.loads(body)["revoked"] is True

    # Отозванный токен больше не пускает
    st, _, _ = _http_req(f"{base}/stats", headers={"Authorization": f"Bearer {tok}"})
    assert st == 401
