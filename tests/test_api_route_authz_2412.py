# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""24.12.2026: вход и роль на КАЖДОМ маршруте padam/api.py.

Список маршрутов берётся разбором AST (_route_inventory.py), поэтому новый маршрут попадает в проверку сам.
Владелец на маршрутах с require_owner: после успешной проверки роли бросается метка (ответ 500 с её текстом) —
тело обработчика не выполняется, иначе прогон трогал бы сеть, чаты и настройки этого компьютера.
"""
import http.client
import json
import socket
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _route_inventory as inventory  # noqa: E402

from padam import api, config, embeddings, roles
from padam._httpserver import ThreadingHTTPServer
from padam.memory import Memory
from padam.store import Store

METKA = "AUTHZ-PASSED"
OWNER = "test-owner-token-000000000000"

R = {}
for r in inventory.inventory():
    R.setdefault((r["method"], r["path"].rstrip("?")), r)
PRE = sorted(k for k, r in R.items() if r["pre_auth"])
GUARDED = sorted(k for k, r in R.items() if not r["pre_auth"] and r["uncond"])
OTHER = sorted(k for k, r in R.items() if not r["pre_auth"] and not r["uncond"])
AUTHED = sorted(GUARDED + OTHER)
_id = lambda k: f"{k[0]} {k[1]}"

@pytest.fixture(autouse=True)
def _no_net(monkeypatch):
    real = socket.socket.connect
    def connect(s, addr):
        if isinstance(addr, tuple) and addr[0] not in ("127.0.0.1", "::1", "localhost"):
            raise OSError("внешняя сеть в тесте закрыта")
        return real(s, addr)
    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(config, "OLLAMA_URL", "http://127.0.0.1:9")
    monkeypatch.setattr(embeddings, "_check_ollama", lambda: False)


@pytest.fixture(autouse=True)
def _same_memory(_сброс_общей_памяти_api, S):
    """conftest после каждого теста отвязывает базу от сервера; здесь сервер один на весь файл."""
    api._state["memory"] = S.m


@pytest.fixture(scope="module")
def S(tmp_path_factory):
    d = tmp_path_factory.mktemp("routes")
    m = Memory(user_id="routes", store=Store(d / "memory.db"))
    ws, ws2 = m.create_workspace("Team A")["id"], m.create_workspace("Team B")["id"]
    tok = {r: m.add_member(ws, r, r)["token"] for r in roles.MEMBER_ROLES}
    tok["foreign"] = m.add_member(ws2, "foreign", "contributor")["token"]
    tok["owner"] = OWNER
    def rec(text, vis="team_write", **k):
        return m.remember(text, kind="fact", origin="user", visibility=vis,
                          workspace_id=ws if vis != "private" else None, **k)[1]
    ids = {"private": rec("PRIVATE-SECRET zebra quantum harbour", "private"),
           "team": rec("Sprint planning happens every Tuesday morning"),
           "team_read": rec("Release checklist lives in the shared wiki page", "team_read")}
    m.link(ids["private"], ids["team"], relation="cause")
    ids["held"] = rec("HELD-TEXT garden umbrella violin")
    m.store.execute("UPDATE memory SET status='quarantined' WHERE id=?", (ids["held"],))
    ids["rejected"] = rec("REJECTED-TEXT copper lantern bicycle")
    m.store.execute("UPDATE memory SET status='rejected' WHERE id=?", (ids["rejected"],))
    m.store.execute("INSERT INTO session (id,user_id,started_at,last_active_at) VALUES ('SESSION-X','routes','2026-01-01','2026-01-01')")
    st = api._state
    old = dict(st)
    st.update(memory=m, token=OWNER, local=True, ui=True, studio_default=True)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    class Ctx: pass
    c = Ctx(); c.m, c.tok, c.ids, c.ws, c.port = m, tok, ids, ws, srv.server_address[1]
    yield c
    srv.shutdown(); srv.server_close(); st.clear(); st.update(old); m.close()

def call(c, method, path, who=None, body=None, raw=None):
    h = {"Content-Type": "application/json"}
    if who or raw: h["Authorization"] = "Bearer " + (raw or c.tok[who])
    con = http.client.HTTPConnection("127.0.0.1", c.port, timeout=30)
    con.request(method, path, body=json.dumps(body or {}) if method == "POST" else None, headers=h)
    r = con.getresponse(); t = r.read().decode("utf-8", "replace"); con.close()
    return r.status, t

@pytest.fixture()
def marked(monkeypatch):
    real = roles.require_owner
    def req(actor, action):
        real(actor, action)
        raise RuntimeError(METKA)
    monkeypatch.setattr(roles, "require_owner", req)

@pytest.fixture()
def no_token(S, monkeypatch):
    """Режим --no-token без команд: участники временно отозваны."""
    monkeypatch.setitem(api._state, "token", None)
    monkeypatch.setattr(S.m, "has_team_members", lambda: False)

@pytest.fixture()
def desktop(monkeypatch):
    monkeypatch.setenv("PADAM_ALLOW_SHUTDOWN", "1")

# ---------- 1. все маршруты ----------
def test_inventory_is_complete():
    import re
    txt = inventory.SRC.read_text(encoding="utf-8").split("def do_GET")[1]
    lit = set(re.findall(r'(?:self|путь)\.path(?: == |\.startswith\()"([^"]+)"', txt))
    assert {p.rstrip("?") for p in lit} <= {p for _, p in R}
    assert len(PRE) + len(AUTHED) == len(R) >= 320

@pytest.mark.parametrize("k", AUTHED, ids=_id)
def test_without_token_401(S, desktop, k):
    assert call(S, *k)[0] == 401
    assert call(S, *k, raw="padam_tm_not-a-real-token")[0] == 401

@pytest.mark.parametrize("who", roles.MEMBER_ROLES)
@pytest.mark.parametrize("k", GUARDED, ids=_id)
def test_member_403_on_owner_routes(S, marked, k, who):
    code, t = call(S, *k, who=who)
    assert code == 403 and METKA not in t

@pytest.mark.parametrize("k", GUARDED, ids=_id)
def test_owner_passes_owner_routes(S, marked, k):
    code, t = call(S, *k, who="owner")
    assert code == 500 and METKA in t

OPEN_BY_DESIGN = {("GET", "/records"), ("GET", "/stats"), ("GET", "/help"), ("GET", "/timeline/"), ("POST", "/search"),
                  ("POST", "/write"), ("POST", "/confirm"), ("POST", "/refute")}

@pytest.mark.parametrize("k", [k for k in AUTHED
                         if k not in OPEN_BY_DESIGN and k != ("POST", "/api/v2/lan-sync/push")], ids=_id)
def test_no_token_mode_403_on_owner_routes(S, marked, no_token, desktop, k):
    code, t = call(S, *k)
    assert code == 403 and METKA not in t

@pytest.mark.parametrize("p", ["/api/v2/ark/branchesX", "/api/v2/ark/guardian-tickX", "/api/v2/ark/mesh/peersX"])
def test_no_token_prefix_routes(S, marked, no_token, p):
    code, t = call(S, "GET", p)
    assert code in (403, 404) and METKA not in t

# ---------- 2. маршруты до проверки входа ----------
PRE_EXPECT = {"/": 302, "/oauth/authorize": 400, "/api/v2/lan-sync/pull": 401, "/api/v2/lan-sync/push": 401, "/oauth/register": 400,
              "/oauth/token": 400, "/api/v2/ark/freelance/webhook": 403, "/api/v2/ark/stores/webhook": 400}
@pytest.mark.parametrize("who", [None, "contributor", "owner"])
@pytest.mark.parametrize("k", PRE, ids=_id)
def test_public_routes(S, k, who):
    code, t = call(S, *k, who=who)
    assert code == PRE_EXPECT.get(k[1], 200)
    assert OWNER not in t and "PRIVATE-SECRET" not in t

# ---------- 3. маршруты с проверкой внутри ----------
C, A, M, O = "contributor", "auditor", "maintainer", "owner"
def _body(c, name):
    i = c.ids
    return {"/write": {"content": "x"}, "/search": {"query": "Sprint planning"}, "/ask": {"question": "Sprint planning"},
            "/confirm": {"id": i["team"]}, "/refute": {"id": i["team"], "drop": 0.01}, "/link": {"source": i["team"], "target": i["team_read"]},
            "/workspaces": {"name": "N"}, "/workspaces/members": {"workspace_id": c.ws, "subject": "tmp", "role": A},
            "/workspaces/revoke": {"workspace_id": c.ws, "subject": "tmp"}, "/records/visibility": {"id": i["team_read"], "visibility": "team_read", "workspace_id": c.ws},
            }.get(name, {"id": "no-such-record"})
TABLE = {  # маршрут: коды contributor, auditor, maintainer, owner
    ("GET", "/workspaces"): (200,)*4, ("GET", "/records"): (200,)*4, ("GET", "/audit"): (403, 200, 200, 200),
    ("GET", "/stats"): (200,)*4, ("GET", "/api/v2/agents"): (200,)*4, ("GET", "/help"): (200,)*4, ("GET", "/overview"): (200,)*4,
    ("GET", "/graph"): (200,)*4, ("GET", "/entities"): (200,)*4, ("GET", "/forget-preview"): (403, 403, 403, 404),
    ("GET", "/forget-receipts"): (403, 403, 403, 200), ("GET", "/export"): (200,)*4, ("GET", "/timeline/"): (200,)*4,
    ("GET", "/events"): (200,)*4,   # contributor — 403, см. test_events_like_audit
    ("POST", "/ask"): (200,)*4, ("POST", "/search"): (200,)*4, ("POST", "/write"): (200, 403, 200, 200),
    ("POST", "/workspaces"): (403, 403, 403, 200), ("POST", "/workspaces/members"): (403, 403, 403, 200),
    ("POST", "/workspaces/revoke"): (403, 403, 403, 200), ("POST", "/records/visibility"): (403, 403, 403, 200),
    ("POST", "/link"): (200, 403, 200, 200), ("POST", "/confirm"): (200, 403, 200, 200), ("POST", "/refute"): (200, 403, 200, 200),
    ("POST", "/forget"): (403, 403, 403, 200), ("POST", "/approve"): (403, 403, 200, 200), ("POST", "/reject"): (403, 403, 200, 200),
    ("POST", "/restore"): (403, 403, 403, 200), ("POST", "/desktop-window"): (403, 403, 403, None), ("POST", "/shutdown"): (403, 403, 403, None),
    ("POST", "/api/v2/lan-sync/push"): (401,)*4, ("POST", "/backup/restore-file"): (403, 403, 403, 400),
    # Участник вправе прислать только подписанный конверт (action=peer_envelope), остальное здесь — владелец.
    ("POST", "/api/v2/ark/succession"): (403, 403, 403, 200),
}
def test_table_covers_every_inner_route():
    assert set(TABLE) | {("POST", "/api/v2/lan-sync/push")} == set(OTHER) | {("POST", "/api/v2/lan-sync/push")}

@pytest.mark.parametrize("n,who", list(enumerate((C, A, M, O))), ids=[C, A, M, O])
@pytest.mark.parametrize("k", sorted(TABLE), ids=_id)
def test_inner_routes(S, desktop, k, n, who):
    want = TABLE[k][n]
    if want is None: pytest.skip("владелец остановил бы сервер или двигал бы окно — не запускаем")
    if k == ("GET", "/events") and who == C: want = 403
    p = {"/timeline/": "/timeline/" + S.ids["team"], "/forget-preview": "/forget-preview?id=nope", "/events": "/events?once=1"}.get(k[1], k[1])
    code, t = call(S, k[0], p, who, _body(S, k[1]))
    assert code == want, t[:300]
    if who != O and k[1] != "/write": assert "PRIVATE-SECRET" not in t

@pytest.mark.parametrize("act", ["/confirm", "/refute"])
def test_member_cannot_touch_foreign_or_private(S, act):
    assert call(S, "POST", act, C, {"id": S.ids["private"]})[0] == 403
    assert call(S, "POST", act, "foreign", {"id": S.ids["team"]})[0] == 403
    assert call(S, "POST", act, C, {"id": S.ids["team_read"]})[0] == 403

def test_revoked_member_401(S):
    t = S.m.add_member(S.ws, "gone", "contributor")["token"]
    assert call(S, "GET", "/stats", raw=t)[0] == 200
    S.m.revoke_member(S.ws, "gone")
    assert call(S, "GET", "/stats", raw=t)[0] == 401

# ---------- 4. чужое и приватное ----------
def test_events_like_audit(S):
    assert call(S, "GET", "/audit", C)[0] == 403
    assert call(S, "GET", "/events?once=1&replay=100", C)[0] == 403

@pytest.mark.parametrize("view", ["review", "history"])
@pytest.mark.parametrize("who", [C, A])
def test_records_review_and_history_need_moderator(S, who, view):
    assert call(S, "GET", "/records?view=" + view, who)[0] == 403

@pytest.mark.parametrize("view", ["review", "history"])
def test_records_views_for_moderators(S, view):
    assert [call(S, "GET", "/records?view=" + view, w)[0] for w in (M, O)] == [200, 200]

@pytest.mark.parametrize("who", [C, A, M])
def test_ask_does_not_return_private_neighbour(S, who):
    code, t = call(S, "POST", "/ask", who, {"question": "Sprint planning Tuesday"})
    assert code == 200 and S.ids["team"] in t and "PRIVATE-SECRET" not in t

@pytest.mark.parametrize("who", [C, A, M])
def test_graph_center_does_not_return_private_neighbour(S, who):
    code, t = call(S, "GET", "/graph?id=" + S.ids["team"], who)
    assert code == 200 and S.ids["team"] in t and "PRIVATE-SECRET" not in t and S.ids["private"] not in t

@pytest.mark.parametrize("who", [C, A])
def test_timeline_hides_held_text(S, who):
    assert "HELD-TEXT" not in call(S, "GET", "/timeline/" + S.ids["held"], who)[1]

@pytest.mark.parametrize("who", [C, A])
def test_export_hides_held_and_sessions(S, who):
    t = call(S, "GET", "/export", who)[1]
    assert "HELD-TEXT" not in t and "REJECTED-TEXT" not in t and "SESSION-X" not in t

@pytest.mark.parametrize("path", ["/stats", "/overview"])
def test_stats_hide_owner_internals(S, path):
    d = json.loads(call(S, "GET", path, C)[1])
    d = d.get("stats", d)
    assert not d.get("db") and not d.get("self") and not d.get("last_sleep")

def test_member_confirm_capped_like_mcp(S):
    rid = S.m.remember("Kettle repair manual is on the blue shelf", kind="fact", origin="agent", visibility="team_write", workspace_id=S.ws)[1]
    S.m.store.execute("UPDATE memory SET confidence=? WHERE id=?", (config.AGENT_CONFIRM_CAP, rid))
    call(S, "POST", "/confirm", C, {"id": rid})
    assert S.m.store.one("SELECT confidence c FROM memory WHERE id=?", (rid,))["c"] <= config.AGENT_CONFIRM_CAP

def test_a_member_is_not_told_the_id_of_a_private_record(S):
    private = S.m.remember("The office door code is 4471", kind="fact", origin="user", visibility="private")[1]
    shared = S.m.remember("Office door opens at nine", origin="user", visibility="team_write", workspace_id=S.ws)[1]
    S.m.store.execute("UPDATE memory SET факт_ключ = 'office door' WHERE id IN (?, ?)", (private, shared))
    member = roles.ActorContext(role="contributor", subject="contributor", workspace_id=S.ws, via_token=True)
    assert S.m.inspect_write_integrity(shared)["conflict_warning"]["active_count"] == 2
    assert S.m.inspect_write_integrity(shared, member)["conflict_warning"] is None


def test_owner_still_sees_everything(S):
    assert "PRIVATE-SECRET" in call(S, "POST", "/ask", O, {"question": "Sprint planning Tuesday"})[1]
    assert "PRIVATE-SECRET" in call(S, "GET", "/graph?id=" + S.ids["team"], O)[1]
    t = call(S, "GET", "/export", O)[1]
    assert "HELD-TEXT" in t and "SESSION-X" in t
    assert json.loads(call(S, "GET", "/stats", O)[1])["db"]
