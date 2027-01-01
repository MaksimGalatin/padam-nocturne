# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""0.9.8, волна 14, проверка Веги 31.12.2026: права, потерянные подписи, повтор, приём конвертов."""
from __future__ import annotations

import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as K

from padam import ark_advanced, mcp_server, roles
from padam.phoenix_autonomy import autonomous_family_os as o
from tests.test_succession_owner_first_3112 import _pk, family  # noqa: F401

OWN=roles.ActorContext(role='owner',subject='owner',workspace_id=None,via_token=False)
AG=roles.ActorContext(role='contributor',subject='agent-x',workspace_id=None,via_token=True)
D=o.dispatch_family_os_action
def sig(k,m): return k.sign(m.encode()).hex()
def test_1_received_birth_package_is_kept(family):
    m,s,c=family; r=D('peer_envelope',{'envelope':{'kind':'birth_package','delivery_id':'dlv-1','package':{'manifest':{'target_sister_id':'sister-9'},'x':'метка-пакета'}}},memory=m,actor=OWN)
    n=sum('метка-пакета' in str(tuple(x)) for (t,) in [tuple(q) for q in m.store.conn.execute("select name from sqlite_master where type='table'").fetchall()] for x in m.store.conn.execute(f'select * from "{t}"').fetchall())
    assert not r.get('accepted') or n>0, 'ответ «принято», а пакета в базе нет'
def test_2_agent_cannot_take_or_burn_birth_package(family):
    m,s,c=family; k=K.generate(); d=D('birth_outbox',{'sub_action':'enqueue','package':{'manifest':{'target_sister_id':'sister-9'}},'target_ed25519_pk_hex':_pk(k)},memory=m,actor=OWN)['delivery_id']
    pkt={'sub_action':'checkout','delivery_id':d}
    with pytest.raises(PermissionError):
        mcp_server._phx_guard('birth_outbox',pkt,{},AG); D('birth_outbox',pkt,memory=m,actor=AG)
def test_3_agent_cannot_send_to_own_address(family,monkeypatch):
    m,s,c=family; seen=[]; monkeypatch.setattr(o.SisterPeerHttpTransport,'send_envelope',classmethod(lambda cls,u,**k: seen.append((list(u),k['allow_localhost_peers'])) or {}))
    k=K.generate(); d=D('birth_outbox',{'sub_action':'enqueue','package':{'manifest':{'target_sister_id':'sister-9'}},'target_ed25519_pk_hex':_pk(k)},memory=m,actor=OWN)['delivery_id']
    pkt={'sub_action':'dispatch','delivery_id':d,'peer_urls':['http://127.0.0.1:9'],'allow_localhost_peers':True}
    try: mcp_server._phx_guard('birth_outbox',pkt,{},AG); D('birth_outbox',pkt,memory=m,actor=AG)
    except PermissionError: pass
    assert not seen, f'агент отправил пакет на свой адрес: {seen}'
def test_4_old_report_does_not_isolate_again_after_clear(family):
    m,s,c=family; reps=[{'reporter_sister_id':r,'suspect_sister_id':'sister-3','reason':'x','reporter_sig_hex':sig(s[r],f'phoenix-anomaly-v1|{r}|sister-3|x')} for r in('sister-1','sister-2')]
    for r in reps: D('peer_circuit_breaker',r,memory=m,actor=AG)
    D('peer_circuit_breaker',{'sub_action':'clear'},memory=m,actor=OWN); z=None
    try:
        for r in reps: z=D('peer_circuit_breaker',r,memory=m,actor=AG)
    except PermissionError: pass
    assert not (z and z['isolated']), 'старые подписи снова изолировали Сестру после снятия владельцем'
def test_5_threshold_is_not_callers_choice(family):
    m,s,c=family
    for r in('sister-1','sister-2'): D('peer_circuit_breaker',{'reporter_sister_id':r,'suspect_sister_id':'sister-3','reason':'x','reporter_sig_hex':sig(s[r],f'phoenix-anomaly-v1|{r}|sister-3|x')},memory=m,actor=AG)
    assert D('peer_circuit_breaker',{'sub_action':'status','suspect_sister_id':'sister-3','min_reporters':99},memory=m,actor=AG)['isolated'], 'вызывающий сам назначил порог и «снял» изоляцию'
def test_6_parallel_shares_not_lost(family,monkeypatch):
    m,s,c=family; q=D('mandate_collect',{'sub_action':'start','target_sister_id':'sister-9','new_total_shares':5},memory=m,actor=OWN); body=q['mandate_body_utf8']; sid=q['session_id']
    L=o.PersistentAutonomyBlobStore.load_blob.__func__; b=threading.Barrier(2,timeout=1)
    def ld(cls,*a,**k):
        r=L(cls,*a,**k)
        try: b.wait()
        except threading.BrokenBarrierError: pass
        return r
    monkeypatch.setattr(o.PersistentAutonomyBlobStore,'load_blob',classmethod(ld)); er=[]
    def add(n):
        try: D('mandate_collect',{'sub_action':'add_share','session_id':sid,'sister_id':n,'signer_pubkey_hex':_pk(s[n]),'signature_hex':sig(s[n],body)},memory=m,actor=AG)
        except Exception as e: er.append(repr(e))
    t=[threading.Thread(target=add,args=(n,)) for n in('sister-1','sister-2')]; [x.start() for x in t]; [x.join() for x in t]; monkeypatch.undo()
    assert not er, er
    assert D('mandate_collect',{'session_id':sid},memory=m,actor=AG)['shares_count']==2, 'подпись Сестры потерялась'
def test_7_parallel_delta_opened_once(family,monkeypatch):
    m,s,c=family; key=bytes(range(32)); env=o.CrossSisterEncryptedDeltaSync.seal_delta(sender_sister_id='sister-1',sender_sk_hex=s['sister-1'].private_bytes_raw().hex(),shared_family_key=key,lessons=['a'],erased_salted_commitments=[],seq=1)
    L=o.PersistentAutonomyBlobStore.load_blob.__func__; b=threading.Barrier(2,timeout=1)
    def ld(cls,*a,**k):
        r=L(cls,*a,**k)
        try: b.wait()
        except threading.BrokenBarrierError: pass
        return r
    monkeypatch.setattr(o.PersistentAutonomyBlobStore,'load_blob',classmethod(ld)); ok=[]; er=[]
    def op():
        try: D('delta_open',{'envelope':env,'shared_family_key_hex':key.hex()},memory=m,actor=AG); ok.append(1)
        except Exception as e: er.append(repr(e))
    t=[threading.Thread(target=op) for _ in range(2)]; [x.start() for x in t]; [x.join() for x in t]
    assert len(ok)==1, (len(ok),er)
def test_8_agent_cannot_reset_running_session(family):
    m,s,c=family; q=D('mandate_collect',{'sub_action':'start','target_sister_id':'sister-9'},memory=m,actor=OWN); sid=q['session_id']; n='sister-1'
    D('mandate_collect',{'sub_action':'add_share','session_id':sid,'sister_id':n,'signer_pubkey_hex':_pk(s[n]),'signature_hex':sig(s[n],q['mandate_body_utf8'])},memory=m,actor=AG)
    try: D('mandate_collect',{'sub_action':'start','session_id':sid,'target_sister_id':'sister-8'},memory=m,actor=OWN)
    except (PermissionError,ValueError): pass
    assert D('mandate_collect',{'session_id':sid},memory=m,actor=AG)['shares_count']==1, 'повторный start молча стёр собранные подписи'
def test_9_inbox_refuses_family_key_and_garbage(family):
    m,s,c=family
    with pytest.raises(PermissionError,match='family key'):
        D('peer_envelope',{'envelope':{'kind':'delta_sync','delta_envelope':{'a':1},'shared_family_key_hex':'00'}},memory=m,actor=OWN)
    with pytest.raises(ValueError,match='too large'):
        D('peer_envelope',{'envelope':{'kind':'birth_package','x':'я'*200_000}},memory=m,actor=AG)
    with pytest.raises(PermissionError): D('peer_inbox',{},memory=m,actor=AG)
def test_10_interval(monkeypatch):
    import time
    with pytest.raises(ValueError): ark_advanced.start_guardian_scheduler(None,interval_sec=float('nan'))
    try:
        ark_advanced.start_guardian_scheduler(None,interval_sec=float('inf')); time.sleep(.2)
        assert ark_advanced.get_guardian_scheduler_status()['running']
    finally: ark_advanced.stop_guardian_scheduler()
def test_11_new_reports_after_clear_still_work(family):
    m,s,c=family; D('peer_circuit_breaker',{'sub_action':'clear'},memory=m,actor=OWN)
    g=D('peer_circuit_breaker',{'sub_action':'status','suspect_sister_id':'sister-3'},memory=m,actor=AG)['report_generation']
    for r in('sister-1','sister-2'): z=D('peer_circuit_breaker',{'reporter_sister_id':r,'suspect_sister_id':'sister-3','reason':'x','reporter_sig_hex':sig(s[r],f'phoenix-anomaly-v1|{r}|sister-3|x|{g}')},memory=m,actor=AG)
    assert g>0 and z['isolated']
def test_12_peer_sends_with_limited_token_not_owner(family,monkeypatch):
    """Соседний узел стучится по HTTP с токеном contributor: конверт принят, остальное ему закрыто."""
    import json, urllib.error, urllib.request
    from padam import api
    from padam._httpserver import ThreadingHTTPServer
    m,s,c=family; old=dict(api._state); api._state.update(memory=m,token='owner-'+'t'*20,local=True)
    monkeypatch.setattr(api.Handler,'_authorized',lambda self: setattr(self,'_actor',AG) or True)
    srv=ThreadingHTTPServer(('127.0.0.1',0),api.Handler); threading.Thread(target=srv.serve_forever,daemon=True).start()
    def post(b):
        q=urllib.request.Request(f'http://127.0.0.1:{srv.server_address[1]}/api/v2/ark/succession',json.dumps(b).encode(),{'Content-Type':'application/json'})
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(q,timeout=10) as r: return r.status,json.load(r)
        except urllib.error.HTTPError as e: return e.code,None
    try:
        st,r=post({'action':'peer_envelope','envelope':{'kind':'birth_package','package':{}}}); assert st==200 and r['stored'] and not r['verified']
        assert [post({'action':a})[0] for a in('status','architect_ping','peer_inbox')]==[403]*3
    finally:
        srv.shutdown(); srv.server_close(); api._state.clear(); api._state.update(old)


def test_13_succession_overview_reports_blueprint_scheduler_and_inbox(family):
    from padam import studio_power
    m, _, _ = family
    ov0 = studio_power.get_family_succession_overview(m)
    assert len(ov0["autonomy_blueprint"]["connected"]) == 22
    assert ov0["autonomy_blueprint"]["module_count"] == 22
    assert isinstance(ov0["guardian_scheduler"], dict) and "running" in ov0["guardian_scheduler"]
    assert ov0["peer_inbox_count"] == 0
    D("peer_envelope", {"envelope": {"kind": "birth_package", "package": {"sid": "n1"}}}, memory=m, actor=AG)
    ov1 = studio_power.get_family_succession_overview(m)
    assert ov1["peer_inbox_count"] == 1


def test_14_cli_family_os_and_live_readiness(family, tmp_path, capsys):
    import json
    from padam import cli
    m, _, _ = family
    rc_bp = cli.main(["--user", "succession", "--db", str(m.store.path), "phoenix", "family-os", "--action", "blueprint"])
    out_bp = json.loads(capsys.readouterr().out)
    assert rc_bp == 0 and len(out_bp["connected"]) == 22 and out_bp["module_count"] == 22

    bdir = tmp_path / "vps_bundles"
    params = json.dumps({
        "peer_urls": ["https://s1.example.org/api/v2/ark/succession", "https://s2.example.org/api/v2/ark/succession"],
        "nostr_relays": ["wss://relay.example.org"],
        "include_bundle": True,
        "sisters": [{"sister_id": "mira-vps-1", "region": "us-central1"}],
    })
    rc_chk = cli.main([
        "--user", "succession", "--db", str(m.store.path), "phoenix", "family-os",
        "--action", "live_network_checklist", "--params", params, "--write-bundle-dir", str(bdir),
    ])
    out_chk = json.loads(capsys.readouterr().out)
    assert rc_chk == 0 and out_chk["ready"] is True
    assert len(out_chk.get("written_bundle_files") or []) == 1
    assert (bdir / "mira-vps-1.json").exists()

    rc_lr_ok = cli.main([
        "--user", "succession", "--db", str(m.store.path), "phoenix", "live-readiness",
        "--peer-url", "https://s1.example.org/api/v2/ark/succession",
        "--nostr-relay", "wss://relay.example.org",
    ])
    out_lr_ok = json.loads(capsys.readouterr().out)
    assert rc_lr_ok == 0 and out_lr_ok["ready"] is True

    rc_lr = cli.main([
        "--user", "fresh_unconfigured", "--db", str(m.store.path), "phoenix", "live-readiness",
        "--peer-url", "https://s1.example.org/api/v2/ark/succession",
        "--nostr-relay", "wss://relay.example.org",
    ])
    out_lr = json.loads(capsys.readouterr().out)
    assert rc_lr == 1 and out_lr["ready"] is False
    assert "need_at_least_2_independent_vps_hosts" in out_lr["blockers"]


def test_15_vps_deploy_templates_studio_i18n_and_release_notes():
    from pathlib import Path
    from padam import studio
    root = Path(__file__).resolve().parents[1]
    vps_yml = (root / "deploy" / "docker-compose.vps.yml").read_text(encoding="utf-8")
    caddy = (root / "deploy" / "Caddyfile.phoenix").read_text(encoding="utf-8")
    assert "PADAM_DB=/data/phoenix.db" in vps_yml and "PADAM_GUARDIAN_INTERVAL_SEC" in vps_yml
    assert "PADAM_API_TOKEN" in vps_yml and "nostr-strfry" in vps_yml
    assert "reverse_proxy nostr-strfry:7777" in caddy and "reverse_proxy padam-sister:8077" in caddy

    for lang in ("ru", "en", "es", "zh"):
        for k in ("kv_succ_autonomy_modules", "kv_succ_guardian_daemon", "kv_succ_peer_inbox"):
            assert studio.STRINGS[lang].get(k), f"missing {lang}.{k}"

    for rel, draft_word, unverified_marker in (
        ("docs/releases/0.9.8/README.md", "Draft.", "programs/phoenix_registry/src/lib.rs"),
        ("docs/releases/0.9.8/README.ru.md", "Черновик.", "programs/phoenix_registry/src/lib.rs"),
        ("docs/releases/0.9.8/README.es.md", "Borrador.", "programs/phoenix_registry/src/lib.rs"),
        ("docs/releases/0.9.8/README.zh.md", "草稿。", "programs/phoenix_registry/src/lib.rs"),
    ):
        txt = (root / rel).read_text(encoding="utf-8")
        assert draft_word not in txt, rel
        assert unverified_marker in txt, rel
    cl = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "(local release candidate)" not in cl
    assert "programs/phoenix_registry/src/lib.rs" in cl

