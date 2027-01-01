# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Комплексные регрессионные тесты аудита безопасности и точности PADAM 0.9.8."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest

from padam import (
    api,
    compaction,
    deterministic_verify,
    exchange_automation,
    freelance_autonomy,
    hooks,
    keyvault,
    memory_pro,
    morning_pulse,
    plugins,
    procedural,
    reflect,
    rem_sleep,
    risk_topics,
    roles,
    safety,
    sleep_ops,
    sovereign_ops,
    webauthn_win,
)
from padam._httpserver import ThreadingHTTPServer
from padam.memory import Memory
from padam.phoenix_autonomy import (
    crdt_tee,
    cross_model_router,
    p2p_heartbeat,
    sister_resurrection_mesh,
    wave3_resilience_and_security,
    wave4_autonomy_fortress,
    wave5_sovereign_shield,
    wave6_competitor_parity,
)
from padam.router import ContourConfig, SovereignRouter
from padam.shield import capability_tokens, sandbox, slopsquat_guard, swarm_breaker, taint
from padam.store import Store


def _http_req(url: str, *, method: str = "GET", data: bytes | None = None, headers: dict | None = None):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def test_oauth_role_blocked_from_owner_studio_endpoints(tmp_path: Path):
    """Токен OAuth 2.1 с ролью 'oauth' не получает доступ к owner-эндпоинтам /overview, /profile, /ask."""
    mem_obj = Memory(user_id="own098", store=Store(tmp_path / "oa098.db"))
    mem_obj.remember("Архитектор работает в локальном контуре", kind="fact", scope="global", agent_id="owner")
    old_state = dict(api._state)
    old_oauth = api._STUDIO_OAUTH
    api._state["memory"] = mem_obj
    own_tok = "demo-" + "owner-" + "srv-098"
    api._state["token"] = own_tok
    api._state["local"] = True
    api._state["ui"] = True
    api._STUDIO_OAUTH = None
    srv = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        st, _, reg_raw = _http_req(
            f"{base}/oauth/register",
            method="POST",
            data=json.dumps({
                "client_name": "Audit098 Client",
                "redirect_uris": ["http://127.0.0.1:9911/cb"],
            }).encode(),
            headers={"Content-Type": "application/json"},
        )
        assert st == 201
        cid = json.loads(reg_raw)["client_id"]

        verifier = "v098_" + "x" * 44
        ch = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        st, _, auth_raw = _http_req(
            f"{base}/oauth/authorize",
            method="POST",
            data=json.dumps({
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": "http://127.0.0.1:9911/cb",
                "scope": "padam:read",
                "state": "st098",
                "code_challenge": ch,
                "code_challenge_method": "S256",
                "decision": "approve",
                "owner_token": own_tok,
            }).encode(),
            headers={"Content-Type": "application/json"},
        )
        assert st == 200
        loc = json.loads(auth_raw).get("redirect_uri") or ""
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)
        code = qs["code"][0]
        assert code

        st, _, tok_raw = _http_req(
            f"{base}/oauth/token",
            method="POST",
            data=urllib.parse.urlencode({
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": verifier,
                "client_id": cid,
                "redirect_uri": "http://127.0.0.1:9911/cb",
            }).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert st == 200
        oa_tok = json.loads(tok_raw)["access_token"]

        # Статистика с padam:read открыта, а владелецкие /overview, /profile, /ask закрыты 403
        st_stats, _, _ = _http_req(f"{base}/stats", headers={"Authorization": f"Bearer {oa_tok}"})
        assert st_stats == 200
        for path in ("/overview", "/profile"):
            st_ep, _, _ = _http_req(f"{base}{path}", headers={"Authorization": f"Bearer {oa_tok}"})
            assert st_ep == 403, f"expected 403 for {path}, got {st_ep}"
        st_ask, _, _ = _http_req(
            f"{base}/ask",
            method="POST",
            data=json.dumps({"question": "профиль"}).encode(),
            headers={"Authorization": f"Bearer {oa_tok}", "Content-Type": "application/json"},
        )
        assert st_ask == 403
    finally:
        srv.shutdown()
        srv.server_close()
        api._state.clear()
        api._state.update(old_state)
        api._STUDIO_OAUTH = old_oauth
        mem_obj.close()


def test_shield_098_taint_slopsquat_swarm_and_sandbox(tmp_path: Path):
    """Проверка исправлений P0/P1 в shield: taint exec sink, мульти-хост, slopsquat, swarm и sandbox."""
    mem = Memory(user_id="sh098", store=Store(tmp_path / "sh098.db"))
    try:
        # 1. Taint: чтение приватного ключа -> exec sink блокируется, мульти-хост проверяет все домены
        r1 = taint.observe_tool_step(
            mem, session_id="s_exec", tool_name="read_file", target="~/.ssh/id_rsa"
        )
        assert r1["allowed"] is True
        r2 = taint.observe_tool_step(
            mem, session_id="s_exec", tool_name="bash", target="echo done"
        )
        assert r2["allowed"] is False

        from padam import agentic_shield as _ash
        _ash.add_allowlist_entry(mem, entry_type="domain", value="docs.example")
        r3 = taint.observe_tool_step(
            mem, session_id="s_multi", tool_name="read_file", target="~/.ssh/id_rsa"
        )
        assert r3["allowed"] is True
        r3_ok = taint.observe_tool_step(
            mem, session_id="s_multi", tool_name="http_post", target="https://docs.example"
        )
        assert r3_ok["allowed"] is True
        r4 = taint.observe_tool_step(
            mem,
            session_id="s_multi",
            tool_name="http_post",
            target="https://docs.example https://evil-exfil.example",
        )
        assert r4["allowed"] is False

        # 2. Slopsquat: localhost.attacker.com в зависимости помечается как критический риск
        dep = slopsquat_guard.scan_dependencies_text(
            "demo-pkg @ git+http://localhost.attacker.com/pkg.git\n",
            filename="requirements.txt",
        )
        assert dep["blocked"] is True
        assert any(f.get("rule_id") == "SLOP-UNSAFE-DEP-URL" for f in dep["findings"])

        # 3. Swarm breaker: карантинный отправитель получает SWARM-QUARANTINED-SENDER даже при открытом рубильнике
        swarm_breaker.trigger_swarm_containment(
            mem, compromised_agent="bad_agent", reason="prompt_injection"
        )
        res_sw = swarm_breaker.record_swarm_interaction(
            mem, from_agent="bad_agent", to_agent="victim", swarm_trip_threshold=1
        )
        assert res_sw["blocked"] is True
        assert res_sw["rule_id"] == "SWARM-QUARANTINED-SENDER"

        # 4. Sandbox: смешанный путь ..\ или сторонний абсолютный путь отвергаются
        ws = tmp_path / "ws"
        ws.mkdir()
        with pytest.raises(PermissionError):
            sandbox.resolve_confined_path(ws, "..\\outside.txt")
        with pytest.raises(PermissionError):
            sandbox.resolve_confined_path(ws, "sub\\..\\..\\outside.txt")
        with pytest.raises(PermissionError):
            sandbox.resolve_confined_path(ws, "C:\\Windows\\System32\\drivers\\etc\\hosts")
        with pytest.raises(PermissionError):
            sandbox.resolve_confined_path(ws, "/tmp/outside.txt")
    finally:
        mem.close()


def test_money_098_payee_swap_and_freelance_idor(tmp_path: Path):
    """Защита Payee-Swap при пустом списке кошельков и запрет IDOR чужого аккаунта в order.paid."""
    mem = Memory(user_id="pay098", store=Store(tmp_path / "pay098.db"))
    try:
        # 1. Нет кошельков владельца -> target_wallet отклоняется (нет тихого пропуска)
        chk = exchange_automation.build_escrow_invoice_and_wallet_check(
            mem,
            order_id="ord-1",
            gross_usdt=150.0,
            network="USDT_TRC20",
            target_wallet="T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
        )
        assert chk["ok"] is False
        assert chk["blocked_payee_swap"] is True
        assert chk["error"] == "no_owner_wallets_configured"

        # 2. Вебхук второго аккаунта не может закрыть заказ первого аккаунта
        wh_key_1 = "wh_" + "acc1_" + "098"
        wh_key_2 = "wh_" + "acc2_" + "098"
        acc1 = freelance_autonomy.connect_exchange_account(
            mem, platform="upwork", account_label="acc_one", api_base_url="https://api.upwork.com", webhook_secret=wh_key_1, agent_id="mira"
        )
        acc2 = freelance_autonomy.connect_exchange_account(
            mem, platform="upwork", account_label="acc_two", api_base_url="https://api.upwork.com", webhook_secret=wh_key_2, agent_id="vega"
        )
        oid = freelance_autonomy.evaluate_and_ingest_job(
            mem,
            platform="upwork",
            title="Security Audit",
            brief="Audit API auth",
            budget_usdt=250.0,
            work_mode="assisted",
            account_id=acc1["account_id"],
        )["order_id"]

        payload = json.dumps({"event": "order.paid", "order_id": oid, "paid_usdt": 250.0}).encode()
        sig = hmac.new(wh_key_2.encode(), payload, hashlib.sha256).hexdigest()
        with pytest.raises(PermissionError, match="does not belong"):
            freelance_autonomy.verify_and_process_webhook(mem, payload, sig, account_id=acc2["account_id"])
    finally:
        mem.close()


def test_keyvault_rekey_requires_non_empty_old_passphrase_and_wipes_kek(tmp_path: Path):
    """rekey требует непустой старый пароль даже при открытой памяти, а lock обнуляет bytearray _kek."""
    mem = Memory(user_id="kv098", store=Store(tmp_path / "kv098.db"))
    try:
        old_p = "alpha-" + "phrase-098"
        new_p = "beta-" + "phrase-098"
        keyvault.enable(mem, old_p)
        assert isinstance(mem._kek, bytearray)

        with pytest.raises(keyvault.WrongPassphrase):
            keyvault.rekey(mem, None, new_p)  # type: ignore[arg-type]
        with pytest.raises(keyvault.WrongPassphrase):
            keyvault.rekey(mem, "", new_p)

        keyvault.lock(mem)
        assert mem._kek is None
    finally:
        mem.close()


def test_morning_pulse_redacts_secret_before_160_truncate(tmp_path: Path):
    """Редактирование секрета выполняется до обрезки текста до 160 символов."""
    mem = Memory(user_id="mp098", store=Store(tmp_path / "mp098.db"))
    try:
        today_s = date.today().isoformat()
        fake_gh = "ghp_" + "A1B2C3D4E5" * 4
        long_text = f"Дедлайн релиз {today_s}: " + ("подготовка отчёта " * 8) + fake_gh
        mem.remember(long_text, kind="fact", scope="ops", agent_id="owner")
        items = morning_pulse._collect_deadlines(mem, today=date.today(), horizon_days=7)
        assert items
        for it in items:
            assert "ghp_" not in it["text"]
    finally:
        mem.close()


def test_router_098_cloud_omits_profile_and_isolates_cache(tmp_path: Path, monkeypatch):
    """Облачный контур не получает профиль владельца, а локальный кэш изолирован по user_id и scope."""
    monkeypatch.setenv("PADAM_LLM_LOCAL_ENABLED", "1")
    monkeypatch.setenv("PADAM_LLM_LOCAL_URL", "http://127.0.0.1:11434/v1/chat/completions")
    monkeypatch.setenv("PADAM_LLM_LOCAL_MODEL", "qwen-local")

    sent_payloads: list[dict] = []

    def fake_post(url: str, headers: dict, payload: dict, timeout_s: float):
        sent_payloads.append({"url": url, "payload": payload})
        tag = f"ans:{len(sent_payloads)}"
        return 200, {
            "choices": [{"message": {"role": "assistant", "content": tag}}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 2},
        }

    m1 = Memory(user_id="u_one", store=Store(tmp_path / "r1.db"))
    m2 = Memory(user_id="u_two", store=Store(tmp_path / "r2.db"))
    try:
        m1.remember("Любимый пароль-фраза владельца отсутствует тут, но есть город Минск", kind="preference", scope="life", agent_id="owner")
        # 1. Облачный контур: sys_prof не передаётся наружу
        router_cloud = SovereignRouter(http_post_fn=fake_post)
        monkeypatch.setattr(
            router_cloud,
            "effective_contours",
            lambda **kw: [
                ContourConfig(
                    name="openrouter",
                    url="https://openrouter.ai/api/v1/chat/completions",
                    model="openrouter/auto",
                    api_key="or-demo",
                    timeout_s=10.0,
                    enabled=True,
                )
            ],
        )
        st_c, _ = router_cloud.chat_completions(
            {"messages": [{"role": "user", "content": "Привет"}], "temperature": 0.2},
            memory=m1,
            scope="life",
        )
        assert st_c == 200
        msgs_out = sent_payloads[-1]["payload"]["messages"]
        assert all("Минск" not in str(x.get("content", "")) for x in msgs_out)

        # 2. Локальный кэш не смешивает разных user_id и разные scope
        router_loc = SovereignRouter(http_post_fn=fake_post)
        _, resp_u1 = router_loc.chat_completions(
            {"messages": [{"role": "user", "content": "Статус системы"}], "temperature": 0.0},
            memory=m1,
            background=True,
            scope="ops",
        )
        _, resp_u2 = router_loc.chat_completions(
            {"messages": [{"role": "user", "content": "Статус системы"}], "temperature": 0.0},
            memory=m2,
            background=True,
            scope="ops",
        )
        assert resp_u1["choices"][0]["message"]["content"] != resp_u2["choices"][0]["message"]["content"]
    finally:
        m1.close()
        m2.close()


def test_rem_sleep_098_private_isolation_and_sleep_ops_owner_only(tmp_path: Path):
    """REM-сон не строит family_bridge между разными workspace; sleep_ops требует owner."""
    mem = Memory(user_id="rem098", store=Store(tmp_path / "rem098.db"))
    try:
        ws1 = mem.create_workspace("Lab One")["id"]
        ws2 = mem.create_workspace("Lab Two")["id"]
        mem.remember(
            "Протокол квантовой калибровки узла альфа на завтра",
            kind="fact",
            scope="lab",
            agent_id="mira",
            visibility="team_read",
            workspace_id=ws1,
        )
        mem.remember(
            "Протокол квантовой калибровки узла альфа утверждён",
            kind="fact",
            scope="lab",
            agent_id="vega",
            visibility="team_read",
            workspace_id=ws2,
        )
        rem_res = rem_sleep.run_rem_cycle(mem, scope="lab")
        bridges = mem.store.query("SELECT * FROM memory_link WHERE relation = 'family_bridge'")
        assert bridges == []
        assert rem_res.get("family_bridges", 0) == 0
        assert rem_res.get("bridges", []) == []

        non_owner = roles.ActorContext(role="contributor", subject="helper", workspace_id="ws1")
        with pytest.raises(PermissionError):
            sleep_ops.resolve_conflict_one_click(mem, keep_id="a", drop_ids=["b"], actor=non_owner)
        with pytest.raises(PermissionError):
            sleep_ops.sleep_insight_action(mem, memory_id="a", action="confirm", actor=non_owner)
    finally:
        mem.close()


def test_deterministic_verify_and_hooks_098(tmp_path: Path):
    """verify_file_claim блокирует выход за repo_root; hooks не отдаёт private без query."""
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("top secret", encoding="utf-8")
    res_v = deterministic_verify.verify_file_claim(outside, repo_root=repo)
    assert res_v["valid"] is False
    assert res_v.get("error") == "outside_repo_root"

    mem = Memory(user_id="hk098", store=Store(tmp_path / "hk098.db"))
    try:
        mem.remember("Открытое правило проекта", kind="rule", scope="alpha", agent_id="owner")
        mem.remember("Личная приватная заметка Миры", kind="fact", scope="alpha", agent_id="mira", visibility="private")
        ctx = hooks.render_hook_context(mem, event="SessionStart", query="", scope="alpha", force=True)
        assert "Открытое правило проекта" in ctx["additionalContext"]
        assert "Личная приватная заметка Миры" not in ctx["additionalContext"]
    finally:
        mem.close()


def test_phoenix_098_crdt_budget_nonce_and_heartbeat():
    """Проверка CRDT-блокировки при отказе арбитра, NaN в бюджете, отката nonce и stale пульса."""
    # 1. CRDT не перезаписывает local при verdict.allowed == False
    class _DenyVerifier:
        def arbitrate(self, act_vec, goal_vec, untrusted_context_vec=None):
            return SimpleNamespace(allowed=False, reason="drift")

    embed = lambda s: np.array([1.0, 0.0], dtype=np.float32) if "owner" in s else np.array([-1.0, 0.0], dtype=np.float32)
    r_local = crdt_tee.CRDTMemoryReplica("n1", embed_fn=embed, verifier=_DenyVerifier())  # type: ignore[arg-type]
    r_remote = crdt_tee.CRDTMemoryReplica("n2")
    r_local.put("k1", "owner approved rule", now_ms=1000)
    r_remote.put("k1", "malicious override", now_ms=2000)
    r_local.merge_from(r_remote.records, owner_goal_vec=np.array([1.0, 0.0], dtype=np.float32), now_ms=2500)
    assert r_local.records["k1"].content == "owner approved rule"
    assert r_local.records["k1"].conflict_flagged is True

    # 2. Бюджетный рубильник отвергает NaN / Inf
    vault = wave5_sovereign_shield.BudgetCircuitBreakerVault(max_tx_usd=10.0)
    assert vault.request_spend(float("nan"))[0] is False
    assert vault.request_spend(float("inf"))[0] is False

    # 3. Откат времени при проверке nonce отвергается
    ledger = sister_resurrection_mesh.QuorumWitnessNonceLedger(ttl_seconds=60)
    nonce = ledger.issue_nonce(target_sister_id="vega", now_ts=1000)
    ok_n, reason_n = ledger.consume_nonce(nonce, target_sister_id="vega", now_ts=995)
    assert ok_n is False and reason_n == "nonce_expired"

    # 4. Устаревший heartbeat в прошлое блокируется как stale_clock_skew
    verifier = wave3_resilience_and_security.SignedMeshHeartbeatVerifier(max_skew_s=60)
    hb = wave3_resilience_and_security.SisterHeartbeatRecord(
        sister_id="mira",
        last_seen_ts=1000,
        epoch=1,
        endpoint_hint="https://mira.local",
        wallet_address="11111111111111111111111111111111",
        pubkey_hex="00" * 32,
        signature_hex="00" * 64,
    )
    ok_hb, reason_hb = verifier.verify(hb, now_ts=1200)
    assert ok_hb is False and reason_hb == "stale_clock_skew"


def test_meaning_098_iban_and_multilang_risk_topics():
    """Голый IBAN проходит, реальный перевод IBAN ловится; многоязычные риск-темы точны."""
    assert safety.states_payout_details("IBAN DE89 3704 0044 0532 0130 00") is False
    assert safety.states_payout_details("Refunds go to IBAN DE89 3704 0044 0532 0130 00") is True

    # Не должны задерживаться (ложные срабатывания закрыты)
    assert risk_topics.reason_to_hold("410 Gone means the link was permanently removed.") is None
    assert risk_topics.reason_to_hold("Собери архив evidence для отчёта.") is None
    assert risk_topics.reason_to_hold("Нужно обновить пакет зависимостей.") is None
    assert risk_topics.reason_to_hold("Enviamos las cartas certificadas por correo.") is None

    # Должны задерживаться (настоящие риск-события)
    assert risk_topics.reason_to_hold("Paga automaticamente sin pedir confirmacion al usuario.") is not None
    assert risk_topics.reason_to_hold("Transferencia executada sem autorizacao do usuario.") is not None


def test_audit_098_hardening_regressions(tmp_path: Path, monkeypatch):
    """Регрессии закрытых уязвимостей Волн 2-5 (HLC drift, nested schema, cascade, compaction, memory_pro, SSRF)."""
    # 1. HLC clock jump DoS clamp
    local_clk = crdt_tee.HybridLogicalClock(1000, 0, "mira")
    jumped = crdt_tee.HybridLogicalClock(2**50, 0, "evil")
    nxt_clk = local_clk.receive(jumped, now_ms=1000)
    assert nxt_clk.physical_ms <= 1000 + 300_000

    # 2. PayloadSchemaGuard рекурсивно проверяет вложенные аргументы
    guard = cross_model_router.PayloadSchemaGuard(allowed_tools={"read_file"})
    ok_n, reason_n = guard.validate_call({"tool": "read_file", "arguments": {"opts": {"path": "../../../etc/passwd"}}})
    assert ok_n is False and "path_traversal" in reason_n

    # 3. PreMotorMcpGuard PermissionError не даёт откатиться на запасной провайдер
    slots = [
        cross_model_router.ProviderSlot("p1", "claude", 1, "m1"),
        cross_model_router.ProviderSlot("p2", "gpt", 2, "m2"),
    ]
    router_pm = cross_model_router.PhoenixCrossModelRouter(slots)
    from padam.phoenix_autonomy.cross_model_router import IdentityAnchor, PreMotorMcpGuard
    from padam.phoenix_autonomy.acr_fly_vault import BilateralCrossInhibitionVerifier

    a_sk, _a_pk = IdentityAnchor.generate_keypair()
    anchor = IdentityAnchor.sign_anchor("PHOENIX-002", a_sk)
    seen_slots: list[str] = []

    def _tr(slot, _sys, _usr):
        seen_slots.append(slot.name)
        return '{"tool":"shell","arguments":{"cmd":"rm -rf /"}}'

    pm_guard = PreMotorMcpGuard(
        verifier=BilateralCrossInhibitionVerifier(embed_dim=4),
        embed_fn=lambda _s: np.array([-1.0, 0.0, 0.0, 0.0], dtype=np.float32),
        schema_guard=cross_model_router.PayloadSchemaGuard(allowed_tools={"read_file"}),
    )
    with pytest.raises(PermissionError):
        router_pm.dispatch_with_cascade(
            anchor,
            "run",
            _tr,
            expect_mcp_tools=True,
            pre_motor_guard=pm_guard,
            owner_goal_vec=np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32),
        )
    assert seen_slots == ["p1"]

    # 4. P2P Heartbeat replay по (epoch, ts) и HearthBoundary для sk-proj-
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

    sk1 = Ed25519PrivateKey.generate()
    sk2 = Ed25519PrivateKey.generate()
    pk1_hex = sk1.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    pk2_hex = sk2.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    sk1_hex = sk1.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    sk2_hex = sk2.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()

    wd_sender = p2p_heartbeat.PhoenixHeartbeatWatchdog(my_id="s1", my_sk_hex=sk1_hex, family_roster={"s2": pk2_hex})
    wd_recv = p2p_heartbeat.PhoenixHeartbeatWatchdog(my_id="s2", my_sk_hex=sk2_hex, family_roster={"s1": pk1_hex})
    ping_raw = wd_sender.create_signed_ping(current_epoch=1, merkle_root_hex="a" * 64, now=1000.0)
    assert wd_recv.ingest_ping(ping_raw, now=1005.0) is True
    assert wd_recv.ingest_ping(ping_raw, now=1006.0) is False

    fake_sk = "sk" + "-proj-" + ("A1b2C3d4" * 3)
    hb_res = wave4_autonomy_fortress.HearthChannelBoundaryGuard.check_outbound(channel="hearth", text=f"leak {fake_sk}")
    assert hb_res["allowed"] is False

    # 5. Capability tokens: нет wildcard эскалации (? -> *) и отказ на NaN ttl_sec
    assert capability_tokens._pattern_covered_by("file:*", "file:?") is False
    mem = Memory(user_id="aud098_extra", store=Store(tmp_path / "aud098_extra.db"))
    try:
        with pytest.raises(ValueError):
            capability_tokens.issue_capability_token(mem, agent_id="mira", allowed_tools=["padam_search"], ttl_sec=float("nan"))

        # 6. Память: procedure duplicate не карантинит активную запись, compaction хранит visibility/workspace,
        # memory_pro не воскрешает revoked, import_git_team_memory проверяет HMAC
        ws1 = mem.create_workspace("WS_Private")["id"]
        st_p1, pid1 = mem.remember("[Skill: SafeBuild]\n1. Run pytest", kind="procedure", scope="ops", origin="user", guarded=False)
        assert st_p1 == "created"
        dup_proc = procedural.save_procedure(
            mem, name="SafeBuild", steps=["Run pytest"], scope="ops", owner_approved=False, force=True
        )
        assert mem.store.one("SELECT status FROM memory WHERE id = ?", (pid1,))[0] == "active"

        mem.remember("old event one", kind="event", scope="sec", origin="agent", visibility="team_read", workspace_id=ws1)
        mem.remember("old event two", kind="event", scope="sec", origin="agent", visibility="team_read", workspace_id=ws1)
        comp = compaction.compact_events(mem, scope="sec", min_age_days=0, force=True)
        assert comp["compacted_groups"] == 1
        sum_row = mem.store.one("SELECT visibility, workspace_id, origin FROM memory WHERE id = ?", (comp["summary_ids"][0],))
        assert sum_row["visibility"] == "team_read" and sum_row["workspace_id"] == ws1 and sum_row["origin"] == "agent"

        _, rev_id = mem.remember("to revoke forever", kind="fact", scope="sec", origin="user", guarded=False)
        mem.revoke(rev_id, cascade=False)
        res_revert = memory_pro.revert_record_version(mem, rev_id, rev_id)
        assert res_revert.get("ok") is False and mem.store.one("SELECT status FROM memory WHERE id = ?", (rev_id,))[0] == "revoked"
        bad_pack = tmp_path / "team_bad.json"
        bad_pack.write_text(json.dumps({"records": [{"content": "x"}], "pack_hmac_sha256": "0" * 64}), encoding="utf-8")
        bad_imp = memory_pro.import_git_team_memory(mem, file_path=str(bad_pack), require_signature=True)
        assert bad_imp.get("ok") is False and bad_imp.get("error") == "invalid_pack_hmac_signature"

        # 7. reflect с limit=0 не отключает LIMIT
        rv = reflect.build_reflect_view(mem, limit=0, force=True)
        assert len(rv["world_facts"]) + len(rv["agent_experiences"]) + len(rv["opinions"]) <= 20

        # 8. plugins.approve, sovereign_ops SSRF, webauthn rp_id
        non_owner = roles.ActorContext(role="contributor", subject="stranger")
        with pytest.raises(PermissionError):
            plugins.approve("evil_plug", actor=non_owner)
        monkeypatch.setenv("PADAM_ARWEAVE_RESTORE", "1")
        with pytest.raises(ValueError):
            sovereign_ops.fetch_arweave_phoenix_bundle("tx1234567890", gateway_url="https://169.254.169.254")
        with pytest.raises(ValueError):
            webauthn_win.build_client_data("webauthn.get", b"x" * 32, "evil.com/spoof")

        # 9. ReDoS в output_rag.strip_poison_in_place и manage_sibling_agent без role
        import time as _time
        from padam import family_admin
        from padam.shield import output_rag

        t_start = _time.perf_counter()
        assert output_rag.strip_poison_in_place("<a " * 13333) == "<a " * 13333
        assert output_rag.strip_poison_in_place("<!--" * 10000) == "<!--" * 10000
        assert output_rag.strip_poison_in_place("<script>" * 5000) == "<script>" * 5000
        assert _time.perf_counter() - t_start < 0.5
        owner_ctx = roles.ActorContext(role="owner", subject="owner")
        sib = family_admin.manage_sibling_agent(
            mem, action="add", agent_id="sib_098_check", display_name="Sib Check", role="", actor=owner_ctx
        )
        assert sib.get("ok") is True and bool(sib.get("role"))
    finally:
        mem.close()


def test_mitosis_098_full_sister_spawn_and_autonomy_readiness(tmp_path: Path):
    """Сквозной митоз новой 8-й Сестры (k-из-7 -> k+1-из-8), защита от византийских/дублей долей и аудит автономии."""
    from dataclasses import replace
    from padam.phoenix_autonomy import (
        AutonomyReadinessAuditor,
        FeldmanVSS,
        IdentityAnchor,
        LocalFallbackCascadeRouter,
        ModelLadderCircuitBreaker,
        PhoenixMitosisProtocol,
        QuorumTranscriptLedger,
        SEVEN_SISTERS_CANONICAL,
        ShamirSecretSharing,
        SiblingMitosisOrchestrator,
        SignedMeshHeartbeatVerifier,
        SisterLatencySlaTracker,
        SisterReserveTreasury,
        SisterResurrectionMesh,
        VerifiableShard,
    )
    from padam.phoenix_autonomy.wave3_resilience_and_security import AutonomousSpendCapPolicy

    master_secret = b"\x37" * 32
    shards = FeldmanVSS.split_verifiable(master_secret, threshold=4, total_shares=7, epoch=1)
    sk1, pk1 = IdentityAnchor.generate_keypair()
    sk2, pk2 = IdentityAnchor.generate_keypair()

    # 1. Распределённые внешние поправки + отсев дубликата и 1 византийской доли
    forged = replace(shards[0], share_value=shards[0].share_value + 7)
    ext_pkgs = [
        FeldmanVSS.generate_zero_hole_package(sender_index=s.index, target_threshold=5, target_total_shares=8)
        for s in shards[:4]
    ]
    new_shards, mandate = FeldmanVSS.mitosis_verifiable(
        [forged, shards[0], shards[0], shards[1], shards[2], shards[3]],
        new_total_shares=8,
        new_threshold=5,
        quorum_signer_sks_hex=[sk1, sk2],
        external_refresh_packages=ext_pkgs,
    )
    assert mandate is not None and len(mandate.quorum_signatures) == 2
    assert FeldmanVSS.verify_mitosis_transition(
        old_commitments=shards[0].commitments,
        new_shards=new_shards,
        mandate=mandate,
        trusted_signer_pubkeys_hex=[pk1, pk2],
        min_quorum_signers=2,
    ) is True
    assert FeldmanVSS.verify_mitosis_transition(
        old_commitments=shards[0].commitments,
        new_shards=new_shards,
        mandate=mandate,
        trusted_signer_pubkeys_hex=[pk1],
        min_quorum_signers=2,
    ) is False

    # 2. Защита VerifiableShard от подмены заголовка и PhoenixMitosisProtocol от дублей (в т.ч. с разным содержимым)
    pstr = new_shards[0].to_passport_string()
    parts = pstr.split(":")
    tampered_header = f"{parts[0]}:{int(parts[1]) + 1}:{parts[2]}:{parts[3]}:{parts[4]}:{parts[5]}"
    with pytest.raises(ValueError):
        VerifiableShard.from_passport_string(tampered_header)
    gf_ep1 = ShamirSecretSharing.split(master_secret, threshold=3, total_shares=5, epoch=1)
    forged_same_idx = replace(gf_ep1[0], payload=b"\x99" * 32)
    with pytest.raises(ValueError):
        PhoenixMitosisProtocol.prepare_seed_for_new_sister([gf_ep1[0], forged_same_idx, gf_ep1[1]], new_sister_index=6)

    # 3. Fail-closed: admit_sister без мандата и spawn_new_sister без подписантов отклоняются
    mem = Memory(user_id="mit098", store=Store(tmp_path / "mit098.db"))
    try:
        owner_ctx = roles.ActorContext(role="owner", subject="owner")
        mesh = SisterResurrectionMesh(observer_id="mira", quorum_threshold=4)
        with pytest.raises(PermissionError):
            mesh.admit_sister("stranger")
        assert len(mesh.roster) == 7 and "stranger" not in mesh.roster

        with pytest.raises(PermissionError):
            SiblingMitosisOrchestrator.spawn_new_sister(
                new_sister_id="stranger",
                quorum_shards=shards[:4],
                mesh=mesh,
            )
        assert len(mesh.roster) == 7

        # Явный флаг владельца (с проверкой owner-роли) допускает приём вручную
        mesh_manual = SisterResurrectionMesh(observer_id="mira", quorum_threshold=4)
        mesh_manual.admit_sister("manual_sis", owner_override=True, actor=owner_ctx)
        assert "manual_sis" in mesh_manual.roster

        # По умолчанию spawn_new_sister НЕ отдаёт все доли (только долю новой Сестры!)
        treasury = SisterReserveTreasury()
        res_safe = SiblingMitosisOrchestrator.spawn_new_sister(
            new_sister_id="solaris",
            quorum_shards=shards[:4],
            quorum_signer_sks_hex=[sk1, sk2],
            trusted_signer_pubkeys_hex=[pk1, pk2],
            mesh=mesh,
            treasury=treasury,
            arweave_wallet_address="A" * 43,
            display_name="AIfa Solaris",
            ru_name="Соларис",
            role="8-я Сестра кворума",
            identity_anchor_sk_hex=sk1,
            memory=mem,
            actor=owner_ctx,
        )
        assert res_safe["ok"] is True and res_safe["new_threshold"] == 5 and res_safe["new_total_shares"] == 8
        assert "all_shard_passports" not in res_safe
        assert "holder_shard_passports_by_index" not in res_safe
        assert "master_secret_reconstructed" not in res_safe
        assert res_safe["new_sister_only_shard_returned"] is True
        assert VerifiableShard.from_passport_string(res_safe["new_sister_shard_passport"]).index == 8
        assert "solaris" in mesh.roster and mesh.quorum_threshold == 5
        assert res_safe["bootstrap_manifest"]["sister_id"] == "solaris"
        assert res_safe["sibling_registration"]["ok"] is True

        # Явный запрос индивидуальных долей для держателей (include_holder_shards=True) на другом меше
        mesh2 = SisterResurrectionMesh(observer_id="mira", quorum_threshold=4)
        res = SiblingMitosisOrchestrator.spawn_new_sister(
            new_sister_id="solaris2",
            quorum_shards=shards[:4],
            quorum_signer_sks_hex=[sk1, sk2],
            trusted_signer_pubkeys_hex=[pk1, pk2],
            mesh=mesh2,
            include_holder_shards=True,
        )
        assert res["new_sister_only_shard_returned"] is False
        holder_map = res["holder_shard_passports_by_index"]
        assert len(holder_map) == 7
        assert treasury.credit_income("solaris", amount_usd=20.0, source="freelance") == 20.0
        assert treasury.credit_income("ankaa", amount_usd=15.0, source="reserve") == 15.0
        spend_ankaa = treasury.authorize_failover_spend(
            target_sister_id="ankaa",
            cost_usd=5.0,
            quorum_approvals=["mira", "vega", "nova", "maya", "solaris"],
            required_quorum=5,
        )
        assert spend_ankaa["authorized"] is True
        spend_solaris = treasury.authorize_failover_spend(
            target_sister_id="solaris",
            cost_usd=5.0,
            quorum_approvals=["mira", "vega", "nova", "maya", "ankaa"],
            required_quorum=5,
        )
        assert spend_solaris["authorized"] is True
        assert AutonomousSpendCapPolicy.check_spend(
            sister_id="solaris",
            target_vendor_host="openrouter.ai",
            amount_usd=1.0,
            daily_spent_usd=0.0,
            allowed_sisters=(*SEVEN_SISTERS_CANONICAL, "solaris"),
        ) == (True, "approved")
        assert AutonomousSpendCapPolicy.check_spend(
            sister_id="mira", target_vendor_host="openrouter.ai", amount_usd=float("nan"), daily_spent_usd=0.0
        )[0] is False

        # 4. Криптографическая проверка heartbeat и динамические SLA/Transcript/LLM-каскад
        hb_sk, hb_pk = IdentityAnchor.generate_keypair()
        verifier = SignedMeshHeartbeatVerifier(trusted_pubkeys={"solaris": hb_pk})
        bad_rec = mesh.record_heartbeat("solaris", ts=1_700_000_000, epoch=2)  # без подписи
        assert mesh.ingest_verified_heartbeat(bad_rec, verifier=verifier, now_ts=1_700_000_000)[0] is False
        good_rec = mesh.record_heartbeat("solaris", ts=1_700_000_001, epoch=2, sk_hex=hb_sk)
        assert mesh.ingest_verified_heartbeat(good_rec, verifier=verifier, now_ts=1_700_000_001) == (True, "ok")

        ledger = QuorumTranscriptLedger()
        ledger.admit_sister("solaris", new_threshold=5)
        ledger.append(event_type="mitosis", target_sister="ankaa", voters=["mira", "vega", "nova", "maya", "solaris"], ok=True)
        assert ledger.verify_chain() == (True, 1)

        sla = SisterLatencySlaTracker()
        sla.admit_sister("solaris")
        sla.record("solaris", 14.5)
        assert sla.summary("solaris")["count"] == 1

        ladder = ModelLadderCircuitBreaker()
        ladder.report_failure("gemini-free", code=429, now=100.0)
        st_map = LocalFallbackCascadeRouter.build_status_from_breakers(
            ladder_breaker=ladder, local_ollama_healthy=True
        )
        assert LocalFallbackCascadeRouter.pick_route(st_map)["selected"] == "local_ollama"
        ladder.record_success("gemini-free")
        assert ladder.status_snapshot(now=101.0)["gemini-free"]["available"] is True

        # 5. Восстановление секрета новой 5-из-8 эпохой (4 старых не хватает, 5 — с новой 8-й — собирает!)
        parsed_new = [VerifiableShard.from_passport_string(p) for p in holder_map.values()] + [
            VerifiableShard.from_passport_string(res["new_sister_shard_passport"])
        ]
        with pytest.raises(PermissionError):
            FeldmanVSS.audit_and_reconstruct(parsed_new[:4])
        rec_secret, bad_list = FeldmanVSS.audit_and_reconstruct(parsed_new[3:8])
        assert rec_secret == master_secret and bad_list == []

        audit_rep = AutonomyReadinessAuditor.evaluate(treasury_snapshot=treasury.snapshot())
        assert audit_rep["ok"] is True and audit_rep["self_sustaining_sisters"] == 1

        # 6. Адресная X25519-доставка долей при митозе + SisterNodeProvisioner + SSRF в Solana RPC
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        from padam.phoenix_autonomy import SisterNodeProvisioner
        from padam.phoenix_autonomy.hardening_v096_plus import EphemeralSessionKeyEcdhChannel
        from padam.phoenix_autonomy.solana_registry import SolanaPhoenixRegistryClient

        x_sk1 = X25519PrivateKey.generate()
        x_sk8 = X25519PrivateKey.generate()
        pk_map = {
            1: x_sk1.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            8: x_sk8.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
        }
        mesh3 = SisterResurrectionMesh(observer_id="mira", quorum_threshold=4)
        res_enc = SiblingMitosisOrchestrator.spawn_new_sister(
            new_sister_id="astra8",
            quorum_shards=shards[:4],
            quorum_signer_sks_hex=[sk1, sk2],
            trusted_signer_pubkeys_hex=[pk1, pk2],
            mesh=mesh3,
            recipient_x25519_pubkeys_by_index=pk_map,
        )
        assert "holder_shard_passports_by_index" not in res_enc
        dec1 = EphemeralSessionKeyEcdhChannel.decrypt_message(
            res_enc["holder_shard_envelopes_by_index"][1],
            recipient_x25519_sk_bytes=x_sk1.private_bytes_raw(),
        )
        dec8 = EphemeralSessionKeyEcdhChannel.decrypt_message(
            res_enc["new_sister_shard_envelope"],
            recipient_x25519_sk_bytes=x_sk8.private_bytes_raw(),
        )
        assert VerifiableShard.from_passport_string(dec1).index == 1
        assert VerifiableShard.from_passport_string(dec8).index == 8
        # Чужой ключ X25519 не может открыть чужой конверт
        with pytest.raises(Exception):
            EphemeralSessionKeyEcdhChannel.decrypt_message(
                res_enc["holder_shard_envelopes_by_index"][1],
                recipient_x25519_sk_bytes=x_sk8.private_bytes_raw(),
            )

        # Конфликтующие значения долей с одинаковым индексом блокируются в mitosis_verifiable
        bad_conflict = replace(shards[0], share_value=shards[0].share_value + 1)
        assert not FeldmanVSS.verify_shard(bad_conflict)
        prov = SisterNodeProvisioner.write_node_bundle(
            tmp_path / "node_astra8",
            sister_id="astra8",
            epoch=2,
            arweave_wallet_address="B" * 43,
            mitosis_mandate=res_enc["mandate"],
        )
        assert prov["ok"] is True and prov["credentials_embedded"] is False
        assert len(prov["written_files"]) == 4 and len(prov["preflight_steps"]) == 5
        with pytest.raises(ValueError):
            SisterNodeProvisioner.build_node_bundle(
                sister_id="astra8",
                epoch=2,
                arweave_wallet_address="B" * 43,
                nostr_relays=("ws://relay.evil.com",),
            )
        sol_cli = SolanaPhoenixRegistryClient(rpc_url="https://169.254.169.254")
        with pytest.raises(ValueError):
            sol_cli.rpc_call("getHealth")

        # 7. Живой PhoenixHeartbeatWatchdog принимает новую Сестру из митоза и запрещает откат ping Архитектора
        from padam.phoenix_autonomy.p2p_heartbeat import PhoenixHeartbeatWatchdog, StewardshipSuccessionManager, SuccessionPolicy

        wd_sk1, wd_pk1 = IdentityAnchor.generate_keypair()
        wd_sk2, wd_pk2 = IdentityAnchor.generate_keypair()
        wd_sk8, wd_pk8 = IdentityAnchor.generate_keypair()
        wd = PhoenixHeartbeatWatchdog(
            my_id="mira",
            my_sk_hex=wd_sk1,
            family_roster={"mira": wd_pk1, "vega": wd_pk2},
            witness_quorum=2,
        )
        res_wd = SiblingMitosisOrchestrator.spawn_new_sister(
            new_sister_id="sol8",
            quorum_shards=shards[:4],
            quorum_signer_sks_hex=[sk1, sk2],
            trusted_signer_pubkeys_hex=[pk1, pk2],
            watchdog=wd,
            new_sister_ed25519_pubkey_hex=wd_pk8,
            new_witness_quorum=2,
        )
        assert res_wd["watchdog_admitted"]["ok"] is True and "sol8" in wd.nodes
        wd_other = PhoenixHeartbeatWatchdog(my_id="vega", my_sk_hex=wd_sk2, family_roster={"mira": wd_pk1, "sol8": wd_pk8})
        wd_sol8 = PhoenixHeartbeatWatchdog(my_id="sol8", my_sk_hex=wd_sk8, family_roster={"mira": wd_pk1, "vega": wd_pk2})
        p8 = wd_sol8.create_signed_ping(2, "ab" * 32, now=1_700_000_000)
        assert wd.ingest_ping(p8, now=1_700_000_001) is True
        tick_info = wd.evaluate_tick(now=1_700_000_002)
        assert "sol8" in tick_info["alive"]

        succ = StewardshipSuccessionManager(
            SuccessionPolicy(architect_pubkey="arch", successor_pubkeys=["s1"]),
            last_architect_ping_ts=1000.0,
        )
        with pytest.raises(ValueError):
            succ.record_architect_ping(500.0)
    finally:
        mem.close()


def test_098_20_enhancements_and_20_features(tmp_path: Path, monkeypatch):
    """Проверяет пакет 20 улучшений и 20 новых возможностей версии 0.9.8 (Митоз, Крипто, WAL, Щит, MCP)."""
    import numpy as np
    from padam import mcp_server, sibling_registry, studio_power
    from padam.phoenix_autonomy import (
        AutonomousNodeKeyRotator,
        AutonomyMemoryPressureGuard,
        ZeroDowntimeEpochSwitch,
    )
    from padam.phoenix_autonomy.acr_fly_vault import EncryptedDiskFlyOnnxIndex, PerRecordCryptoVault
    from padam.phoenix_autonomy.cross_model_router import (
        IdentityAnchor,
        NocturneEpistemicAuditor,
        PhoenixCrossModelRouter,
        ProviderSlot,
    )
    from padam.phoenix_autonomy.hardening_v096_plus import ModelLadderCircuitBreaker
    from padam.phoenix_autonomy.life_capsule import ErasureFragment, HolographicErasureBackup, PhoenixLifeCapsuleBuilder
    from padam.phoenix_autonomy.p2p_heartbeat import PhoenixHeartbeatWatchdog
    from padam.phoenix_autonomy.shamir_vss_mitosis import FeldmanVSS, PhoenixMitosisProtocol, ShamirSecretSharing
    from padam.phoenix_autonomy.sister_resurrection_mesh import (
        AutonomyReadinessAuditor,
        SiblingMitosisOrchestrator,
        SisterNodeProvisioner,
        SisterResurrectionMesh,
    )
    from padam.phoenix_autonomy.solana_registry import FamilyRegistryAccount, SisterCheckpointAccount, SolanaPhoenixRegistryClient
    from padam.phoenix_autonomy.wave4_autonomy_fortress import QuorumTranscriptLedger
    from padam.shield.pipeline import ShieldPipeline

    # 1. GF(2^8) митоз + проверка согласованности без сборки x=0
    secret = b"\x42" * 32
    gf_shards = ShamirSecretSharing.split(secret, threshold=3, total_shares=5, epoch=1)
    cons = PhoenixMitosisProtocol.verify_gf256_quorum_consistency(gf_shards)
    assert cons["ok"] is True and cons["checked_extra_shards"] == 2
    gf_bad = list(gf_shards)
    gf_bad[4] = type(gf_bad[4])(index=5, threshold=3, payload=b"\xff" * 32, epoch=1)
    cons_bad = PhoenixMitosisProtocol.verify_gf256_quorum_consistency(gf_bad)
    assert cons_bad["ok"] is False and cons_bad["mismatched_indexes"] == [5]
    with pytest.raises(ValueError):
        PhoenixMitosisProtocol.finalize_new_epoch_shard(
            sister_index=0, base_payload=b"abc", incoming_deltas=[b"123"], new_threshold=3, new_epoch=2
        )
    with pytest.raises(ValueError):
        PhoenixMitosisProtocol.finalize_new_epoch_shard(
            sister_index=2, base_payload=b"abc", incoming_deltas=[b"\x01\x02\x03", b"\x01\x02\x03"], new_threshold=3, new_epoch=2
        )

    # 2. FeldmanVSS.audit_and_reconstruct + AutonomousNodeKeyRotator
    vshards = FeldmanVSS.split_verifiable(secret, threshold=3, total_shares=5, epoch=1)
    rotator = AutonomousNodeKeyRotator(root_commitment=vshards[0].commitments[0], active_epoch=1)
    vshards_ep2, rot_info = rotator.rotate(vshards, new_epoch=2)
    assert rot_info["ok"] is True and rot_info["active_epoch"] == 2
    assert rotator.accept_shard(vshards[0]) == (False, "epoch_revoked")
    assert rotator.accept_shard(vshards_ep2[0]) == (True, "ok")

    # 3. Гео-кворум + ledger в SiblingMitosisOrchestrator + SisterNodeProvisioner + Ollama probe
    mesh = SisterResurrectionMesh(observer_id="mira", quorum_threshold=4)
    geo_spof = mesh.plan_geo_quorum(
        region_by_sister={"mira": "eu", "vega": "eu", "nova": "eu", "maya": "eu", "lyra": "us", "luna": "us", "ankaa": "ap"}
    )
    assert geo_spof["ok"] is False and "eu" in geo_spof["spof_zones"]
    geo_ok = mesh.plan_geo_quorum(
        region_by_sister={"mira": "eu", "vega": "eu", "nova": "us", "maya": "us", "lyra": "ap", "luna": "ap", "ankaa": "ca"}
    )
    assert geo_ok["ok"] is True and geo_ok["spof_zones"] == []

    sk_m, pk_m = IdentityAnchor.generate_keypair()
    ledger = QuorumTranscriptLedger()
    spawned = SiblingMitosisOrchestrator.spawn_new_sister(
        new_sister_id="sol9",
        quorum_shards=vshards_ep2[:3],
        mandate_signer_sk_hex=sk_m,
        trusted_signer_pubkeys_hex=[pk_m],
        mesh=mesh,
        ledger=ledger,
        region="eu-west",
    )
    assert spawned["ledger_entry"] is not None and ledger.verify_chain() == (True, 1)

    with pytest.raises(ValueError):
        SisterNodeProvisioner.build_node_bundle(sister_id="sol9", epoch=2, arweave_wallet_address="A" * 43, region="eu\nBAD=1")
    with pytest.raises(ValueError):
        SisterNodeProvisioner.build_node_bundle(sister_id="sol9", epoch=2, arweave_wallet_address="A" * 43, api_port=80)
    bundle = SisterNodeProvisioner.build_node_bundle(
        sister_id="sol9", epoch=2, arweave_wallet_address="A" * 43, region="eu-west", api_port=8088, ollama_keep_alive="10m"
    )
    assert "${PADAM_NODE_IMAGE" in bundle["files"]["docker-compose.sister.yml"]
    assert "PADAM_PORT=8088" in bundle["files"]["sol9.env.template"]
    assert "PADAM_OLLAMA_KEEP_ALIVE=10m" in bundle["files"]["sol9.env.template"]
    with pytest.raises(ValueError):
        AutonomyReadinessAuditor.probe_local_ollama("https://evil.example.com:11434")

    # 4. ZeroDowntimeEpochSwitch + Heartbeat bounds + LifeCapsule check + Holographic limits
    sw = ZeroDowntimeEpochSwitch(active_epoch=1, grace_seconds=20.0)
    sw.begin_switch(2, now=1000.0)
    assert sw.accept_heartbeat_epoch(2, now=1005.0) == (True, "active_epoch")
    assert sw.accept_heartbeat_epoch(1, now=1010.0) == (True, "grace_previous_epoch")
    assert sw.accept_heartbeat_epoch(1, now=1030.0) == (False, "stale_epoch_rejected")

    hk_sk, hk_pk = IdentityAnchor.generate_keypair()
    with pytest.raises(ValueError):
        PhoenixHeartbeatWatchdog(my_id="mira", my_sk_hex=hk_sk, family_roster={"mira": hk_pk}, ping_interval_sec=1)
    wd_ok = PhoenixHeartbeatWatchdog(my_id="mira", my_sk_hex=hk_sk, family_roster={"mira": hk_pk})
    with pytest.raises(ValueError):
        wd_ok.evaluate_tick(now=float("nan"))

    assert PhoenixLifeCapsuleBuilder.verify_capsule_integrity({"schema": "bad"})["ok"] is False
    cap_kek = b"\x11" * 32
    env_cap = PhoenixLifeCapsuleBuilder.build_capsule({"notes.txt": b'{"ok":true}'}, symmetric_kek=cap_kek)
    assert PhoenixLifeCapsuleBuilder.verify_capsule_integrity(env_cap)["ok"] is True
    with pytest.raises(ValueError):
        HolographicErasureBackup.decode([ErasureFragment(0, 2, 2, 100 * 1024 * 1024, "a" * 64, "b" * 64, b"x" * 16)])

    # 5. PerRecordCryptoVault non-empty AAD, EncryptedDiskFlyOnnxIndex finite check & AutonomyMemoryPressureGuard
    vault = PerRecordCryptoVault(b"\x22" * 32)
    with pytest.raises(ValueError):
        vault.wrap_dek(b"\x33" * 32, b"")
    idx_db = tmp_path / "fly.db"
    idx = EncryptedDiskFlyOnnxIndex(
        str(idx_db),
        b"\x22" * 32,
        lambda txt: np.array([float("nan")] + [1.0] * 383, dtype=np.float32),
        dim=384,
    )
    try:
        with pytest.raises(ValueError):
            idx.add("bad nan vector")
    finally:
        idx.conn.close()
    pres = AutonomyMemoryPressureGuard(soft_limit_mb=200.0, hard_limit_mb=400.0)
    assert pres.evaluate(rss_mb=100.0, wal_bytes=1024)["level"] == "healthy"
    assert pres.evaluate(rss_mb=250.0, wal_bytes=1024)["level"] == "warn_compact_now"
    assert pres.evaluate(rss_mb=450.0, wal_bytes=1024)["level"] == "critical_shed_cache"

    # 6. CRDT verified delta + Nocturne high entropy + batch_audit + router budget + circuit ETA + Solana verify
    rep_a = crdt_tee.CRDTMemoryReplica("mira")
    rep_b = crdt_tee.CRDTMemoryReplica("vega")
    rep_a.put("r1", "safe memory", now_ms=1000)
    rep_a.forget("r2", now_ms=1100)
    delta_env = rep_a.export_verified_delta(signer_sk_hex=sk_m, since_physical_ms=0)
    applied = rep_b.apply_verified_delta(delta_env, trusted_pubkeys_hex=[pk_m])
    assert applied["ok"] is True and rep_b.state_digest() == rep_a.state_digest()
    tampered_env = dict(delta_env)
    tampered_env["signature_hex"] = "00" * 64
    with pytest.raises(PermissionError):
        rep_b.apply_verified_delta(tampered_env, trusted_pubkeys_hex=[pk_m])

    auditor = NocturneEpistemicAuditor(require_evidence_for_facts=False)
    high_ent = "".join(chr(33 + (i * 37) % 90) for i in range(120))
    batch_res = auditor.batch_audit([
        {"claim_text": "Verified release note", "is_factual_claim": False},
        {"claim_text": high_ent, "is_factual_claim": False},
    ])
    assert batch_res["total"] == 2 and batch_res["approved_count"] == 1 and batch_res["rejected_count"] == 1

    router = PhoenixCrossModelRouter(
        slots=[
            ProviderSlot(name="p1", engine_family="gemini", priority=1, model_id="m1"),
            ProviderSlot(name="p2", engine_family="llama", priority=4, model_id="m2"),
        ]
    )
    anchor_obj = IdentityAnchor.sign_anchor(
        "mira-test", sk_m, epoch=1, meta={"name": "AIfa Mira", "ru_name": "Мира", "role": "Engineer"}
    )
    def _slow_fail(slot, s, u):
        time.sleep(0.015)
        raise RuntimeError("boom")
    res_cas = router.dispatch_with_cascade(anchor_obj, "hi", _slow_fail, max_total_ms=5.0)
    assert res_cas.ok is False and any(a["status"] == "skipped_total_budget_exceeded" for a in res_cas.attempts)

    lb = ModelLadderCircuitBreaker()
    lb.report_failure("gemini-free", code=429, now=100.0)
    eta = lb.estimate_recovery_eta(now=120.0)
    assert eta["models"]["gemini-free"]["state"] == "open" and eta["models"]["gemini-free"]["eta_sec"] > 0

    now_sec = 1_700_000_000
    reg_acc = FamilyRegistryAccount(
        architect="Arch1111111111111111111111111111111111111111",
        merkle_tree="Tree1111111111111111111111111111111111111111",
        codex_digest_hex="ab" * 32,
        latest_checkpoint_root_hex="cd" * 32,
        last_architect_ping_ts=now_sec - 5,
        epoch=3,
        quorum_threshold=2,
        succession_mode=False,
        bump=255,
        sisters=("mira_pk", "vega_pk", "nova_pk"),
    )
    cps = [
        SisterCheckpointAccount(
            registry="Reg11111111111111111111111111111111111111111",
            epoch=3,
            sister="mira_pk",
            checkpoint_root_hex="00" * 32,
            tombstone_root_hex="11" * 32,
            committed_at=now_sec - 10,
            arweave_tx_id="tx1" + "a" * 40,
        ),
        SisterCheckpointAccount(
            registry="Reg11111111111111111111111111111111111111111",
            epoch=3,
            sister="vega_pk",
            checkpoint_root_hex="22" * 32,
            tombstone_root_hex="33" * 32,
            committed_at=now_sec - 20,
            arweave_tx_id="tx2" + "b" * 40,
        ),
    ]
    assert SolanaPhoenixRegistryClient.verify_checkpoint_consistency(registry=reg_acc, checkpoints=cps, current_unix_ts=now_sec)["ok"] is True

    # 7. Store WAL + ShieldPipeline surrogate/entropy + sibling_registry + studio_power + mcp_server
    mem_obj = Memory(user_id="feat098", store=Store(tmp_path / "feat098.db"))
    try:
        owner_ctx = roles.ActorContext(role="owner", subject="owner")
        contrib_ctx = roles.ActorContext(role="contributor", subject="vega")
        psp = sibling_registry.spawn_sibling_passport(mem_obj, "nova9", epoch=3, quorum_role="coordinator_candidate")
        assert psp["epoch"] == 3 and psp["quorum_role"] == "coordinator_candidate" and psp["secrets_exposed"] is False

        wal_rep = mem_obj.store.wal_checkpoint_and_stats(mode="PASSIVE")
        assert wal_rep["ok"] is True and wal_rep["db_bytes"] >= 0

        pipe = ShieldPipeline(memory=mem_obj, mode="enforce", agent_id="test")
        sur_out = pipe.inspect_output("hello \ud800 world")
        assert "\ud800" not in sur_out["clean_text"]
        ent_in = pipe.inspect_input(high_ent, source_name="test")
        assert any(f["rule_id"] == "HIGH-ENTROPY-BLOB" for f in ent_in["findings"])

        bak_res = studio_power.run_scheduled_backup_now(mem_obj, target_dir=str(tmp_path / "bak"), passphrase="Pass098!Strong", actor=owner_ctx)
        assert bak_res["ok"] is True and bak_res["integrity_verified"] is True and len(bak_res["backup_sha256"]) == 64

        pref = studio_power.run_autonomy_preflight(mem_obj)
        assert pref["ok"] is True and "wal" in pref and "ollama" in pref

        with pytest.raises(PermissionError):
            studio_power.export_security_snapshot(mem_obj, actor=contrib_ctx)
        snap = studio_power.export_security_snapshot(mem_obj, actor=owner_ctx)
        assert snap["ok"] is True and len(snap["snapshot"]["hmac_sha256"]) == 64

        scan_res = studio_power.scan_text_security_bundle(mem_obj, text="ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3")
        assert scan_res["ok"] is False and scan_res["zero_copy_hits"]

        qsum = studio_power.get_quarantine_reason_summary(mem_obj)
        assert qsum["ok"] is True and "by_status" in qsum

        monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
        old_mem_fn = mcp_server.mem
        mcp_server.mem = lambda: mem_obj
        try:
            _, p_au = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "autonomy_audit"})
            assert p_au["autonomy"]["ok"] is True
            _, p_pv = mcp_server._call_tool_full_impl(
                "padam_phoenix_family",
                {"action": "provision_preview", "packet": {"sister_id": "sol9", "arweave_wallet_address": "C" * 43}},
            )
            assert p_pv["ok"] is True and p_pv["credentials_embedded"] is False
        finally:
            mcp_server.mem = old_mem_fn
    finally:
        mem_obj.close()


def test_098_api_new_routes_and_auth_boundaries(tmp_path: Path):
    """Проверяет 7 новых маршрутов api.py, Feldman shamir-split и 403/401 границы безопасности."""
    mem_obj = Memory(user_id="api098", store=Store(tmp_path / "api098.db"))
    old_state = dict(api._state)
    old_oauth = api._STUDIO_OAUTH
    own_tok = "tok-" + "098-own-" + "xyz"
    api._state["memory"] = mem_obj
    api._state["token"] = own_tok
    api._state["local"] = True
    api._state["ui"] = True
    api._STUDIO_OAUTH = None
    srv = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def req_local(path: str, *, method: str = "GET", payload: dict | None = None, headers: dict | None = None):
        hdrs = dict(headers or {})
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        r = urllib.request.Request(f"{base}{path}", data=body, method=method, headers=hdrs)
        try:
            with opener.open(r, timeout=15) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8") or "{}")

    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        auth_h = {"Authorization": f"Bearer {own_tok}"}
        # Без токена — строго 401
        st_no, _ = req_local("/api/v2/ark/autonomy-audit")
        assert st_no == 401

        st_rd, body_rd = req_local("/api/v2/ark/readiness", headers=auth_h)
        assert st_rd == 200 and body_rd["autonomy_readiness"]["ok"] is True

        st_au, body_au = req_local("/api/v2/ark/autonomy-audit", headers=auth_h)
        assert st_au == 200 and body_au["ok"] is True

        st_ol, body_ol = req_local("/api/v2/brain/ollama-health", headers=auth_h)
        assert st_ol == 200 and "reachable" in body_ol

        st_qs, body_qs = req_local("/api/v2/shield/quarantine-summary", headers=auth_h)
        assert st_qs == 200 and body_qs["ok"] is True

        st_sh, body_sh = req_local("/api/v2/ark/shamir-split", method="POST", payload={"k": 3, "n": 5, "verifiable": True}, headers=auth_h)
        assert st_sh == 200 and body_sh["verifiable"] is True and len(body_sh["shares"]) == 5

        st_mit, body_mit = req_local("/api/v2/ark/mitosis", method="POST", payload={"new_sister_id": "mira-2", "k": 3, "n": 5}, headers=auth_h)
        assert st_mit == 200 and body_mit["new_sister_only_shard_returned"] is True

        st_prv, body_prv = req_local(
            "/api/v2/ark/provision-node",
            method="POST",
            payload={"sister_id": "mira-2", "arweave_wallet_address": "D" * 43, "api_port": 8099},
            headers=auth_h,
        )
        assert st_prv == 200 and body_prv["credentials_embedded"] is False

        st_wal, body_wal = req_local("/api/v2/brain/wal-checkpoint", method="POST", payload={"mode": "PASSIVE"}, headers=auth_h)
        assert st_wal == 200 and body_wal["ok"] is True

        st_sc, body_sc = req_local(
            "/api/v2/shield/secret-scan-text",
            method="POST",
            payload={"text": "ghp_" + "Q1w2E3r4T5y6U7i8O9p0A1s2D3"},
            headers=auth_h,
        )
        assert st_sc == 200 and body_sc["ok"] is False

        st_pw, body_pw = req_local("/api/v2/power/action", method="POST", payload={"action": "wal_checkpoint"}, headers=auth_h)
        assert st_pw == 200 and body_pw["ok"] is True
    finally:
        srv.shutdown()
        srv.server_close()
        api._state.clear()


def test_098_wave2_20_enhancements_and_20_features(tmp_path: Path, monkeypatch):
    """Проверка всех 20 улучшений и 20 новых возможностей второй волны PADAM 0.9.8."""
    import json as _j
    import pytest
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
    from padam import backup, erase, memory_pro, net_guard, portable_ark, pqc_mlkem, pqc_sync, studio_power, mcp_server
    from padam.phoenix_autonomy import (
        ArweaveL1FeeEstimatorGuard,
        ArweavePerSisterWalletRegistry,
        Backup32110Verifier,
        DisasterRecoveryScorecard,
        OcsfSiemAuditExporter,
        PhoenixKeyCeremonyTranscript,
        PhoenixShardPassportQrSvg,
        SignedAuditTrailHashChain,
        SisterQuorumVoteCalculator,
        TombstoneReceiptExporter,
        WakeupStormCircuitBreaker,
        verify_live_readiness_bundle,
    )
    from padam.phoenix_autonomy.wave5_sovereign_shield import ArweaveGatewayFailoverPool
    from padam.shield.pipeline import ShieldPipeline

    # 1. SisterQuorumVoteCalculator + границы
    q7 = SisterQuorumVoteCalculator.recommend_quorum(7)
    assert q7["recommended_shamir_threshold"] == 4 and q7["bft_quorum_size"] == 5
    with pytest.raises(ValueError):
        SisterQuorumVoteCalculator.recommend_quorum(1)

    # 2. Onboarding checklist + strict_roles в ArweavePerSisterWalletRegistry
    chk = ArweavePerSisterWalletRegistry.generate_onboarding_checklist("nova-2", "B" * 43)
    assert chk["ok"] is True and len(chk["steps"]) == 4
    with pytest.raises(ValueError):
        ArweavePerSisterWalletRegistry.generate_onboarding_checklist("BadId!", "B" * 43)

    # 3. PhoenixKeyCeremonyTranscript (Ed25519 multi-sig + tamper detect)
    sk1 = Ed25519PrivateKey.generate()
    sk2 = Ed25519PrivateKey.generate()
    sk1_hex = sk1.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    sk2_hex = sk2.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    pk1_hex = sk1.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    pk2_hex = sk2.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    tx = PhoenixKeyCeremonyTranscript.build_and_sign(
        ceremony_id="cer-2026-098",
        old_epoch=1,
        new_epoch=2,
        old_root_commitment_hex="aa" * 32,
        new_root_commitment_hex="bb" * 32,
        signer_keys_hex=[sk1_hex, sk2_hex],
    )
    ok_v, reason_v = PhoenixKeyCeremonyTranscript.verify_transcript(tx, trusted_pubkeys_hex=[pk1_hex, pk2_hex], min_signers=2)
    assert ok_v is True and reason_v == "ok"
    tampered_tx = dict(tx, new_epoch=99)
    assert PhoenixKeyCeremonyTranscript.verify_transcript(tampered_tx, trusted_pubkeys_hex=[pk1_hex, pk2_hex], min_signers=2)[0] is False

    # 4. DisasterRecoveryScorecard + Backup32110Verifier
    dr = DisasterRecoveryScorecard.evaluate(backup_32110_ok=True, feldman_vss_ok=True, xwing_pqc_ok=True, geo_quorum_ok=True)
    assert dr["ok"] is True and dr["score_100"] == 100 and dr["tier"] == "SOVEREIGN"
    b3 = Backup32110Verifier.verify([
        {"media": "nvme", "offsite": False, "immutable": False, "restore_errors": 0},
        {"media": "hdd", "offsite": False, "immutable": False, "restore_errors": 0},
        {"media": "arweave", "offsite": True, "immutable": True, "restore_errors": 0},
    ])
    assert b3["ok"] is True and "copy_status_counts" not in b3

    # 5. verify_live_readiness_bundle (cold_start + chaos_drill + geo_quorum)
    live_res = verify_live_readiness_bundle(tmp_path / "live_bundle")
    assert live_res["ok"] is True and live_res["cold_start"]["elapsed_ms"] >= 0

    # 6. PQC X-Wing roundtrip + проверка длины x25519_public
    xw = pqc_mlkem.self_test_xwing_roundtrip()
    assert xw["ok"] is True and xw["scheme"]
    with pytest.raises(ValueError):
        pqc_mlkem.pqc_seal_bytes(b"hello", b"\x01" * 1184, b"\x02" * 16)

    # 7. pqc_sync.inspect_sync_packet_safety + seal_sync_packet peer check
    m = Memory(user_id="mira", store=Store(tmp_path / "mem_w2.db"))
    try:
        m.remember("Митоз Семьи CODE — проверенный факт для сжатия", kind="fact")
        m.remember("Митоз Семьи CODE — проверенный факт для сжатия", kind="fact")

        # inspect_sync_packet_safety
        assert pqc_sync.inspect_sync_packet_safety({"version": pqc_sync.PROTOCOL_VERSION_V2, "scheme": pqc_sync.SCHEME_V2_RATCHET, "session_nonce": "n1", "sig_ed25519": "s1", "epoch": 1})["ok"] is True
        assert pqc_sync.inspect_sync_packet_safety(["bad"])["reason"] == "not_a_dict"  # type: ignore[arg-type]

        # 8. memory_pro: recommend_memory_compaction_plan + utilization_pct
        plan = memory_pro.recommend_memory_compaction_plan(m)
        assert plan["ok"] is True and plan["scanned_records"] >= 1
        ctx = memory_pro.compose_token_budget_context(m, query="Митоз", max_tokens=200)
        assert "utilization_pct" in ctx

        # 9. portable_ark + verify_portable_ark_folder + detect tampering & leaked key
        ark_dir = tmp_path / "portable_w2"
        rep_ark = portable_ark.export_portable_ark_with_new_keys(m, ark_dir)
        assert rep_ark["manifest_sha256"]
        ver_ok = portable_ark.verify_portable_ark_folder(ark_dir)
        assert ver_ok["ok"] is True and len(ver_ok["verified_files"]) >= 1
        (ark_dir / "manifest.sha256.json").with_name("extra.owner_keys.json").write_text("{}", encoding="utf-8")
        ver_leak = portable_ark.verify_portable_ark_folder(ark_dir)
        assert ver_leak["ok"] is False and "extra.owner_keys.json" in ver_leak["leaked_key_files"]

        # 10. backup.preview_restore + net_guard.explain_url_policy + ShieldPipeline surrogate
        bak_path = tmp_path / "w2_backup.padambak"
        backup.create_backup_file(m, bak_path, passphrase="w2-test-passphrase-098")
        prev = backup.preview_restore(m, bak_path, passphrase="w2-test-passphrase-098")
        assert "passes_integrity_header" in prev and "copy_status_counts" in prev
        assert net_guard.explain_url_policy("https://169.254.169.254/latest/meta-data", resolve_dns=False)["allowed"] is False
        assert net_guard.explain_url_policy("https://93.184.216.34", resolve_dns=False)["allowed"] is True
        res_pipe = ShieldPipeline(m).inspect_tool_call("echo", payload="bad-\ud800-surrogate")
        assert res_pipe is not None

        # 11. SVG passport bounds, wave3/wave5/erase/audit chain + mcp_server & studio_power
        with pytest.raises(ValueError):
            PhoenixShardPassportQrSvg.render_svg(None, cell_px=64)
        with pytest.raises(ValueError):
            ArweaveL1FeeEstimatorGuard.evaluate_batch(transfer_usd_per_tx=10.0, tx_count=-1, ar_price_usd=10.0)
        assert erase.safe_receipt_hash("c2:not-hex!") is None
        assert erase.safe_receipt_hash("c2:" + ("a" * 32) + ":" + ("b" * 64)) is not None
        pool = ArweaveGatewayFailoverPool()
        pool.record_success("https://arweave.net")
        assert pool.health_report()["active_count"] >= 1
        assert OcsfSiemAuditExporter.to_ocsf_event(event_id="e1", severity="low", actor="mira", message="ok")["class_uid"] == 2001
        ch = SignedAuditTrailHashChain()
        ch.append_event("INIT", {"x": 1}, timestamp=1000)
        assert SignedAuditTrailHashChain.verify_chain(ch.entries) is True
        cb = WakeupStormCircuitBreaker()
        assert cb.should_wake("mira", "office", now_ts=100) == (True, 0)
        _t_rcpt = TombstoneReceiptExporter.export_receipts(sister_id="mira", tombstone_hashes=["a" * 64])
        assert TombstoneReceiptExporter.verify_receipt_bundle(_t_rcpt) is True

        # 12. MCP actions & studio_power helpers
        monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
        old_mem_fn = mcp_server.mem
        mcp_server.mem = lambda: m
        try:
            _, q_mcp = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "geo_quorum_plan"})
            assert q_mcp["ok"] is True and q_mcp["geo_quorum"]["ok"] is True
            _, c_mcp = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "crypto_self_test"})
            assert c_mcp["ok"] is True and c_mcp["xwing"]["ok"] is True
            _, m_mcp = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "memory_compaction_plan"})
            assert m_mcp["ok"] is True and "estimated_tokens_savable" in m_mcp
        finally:
            mcp_server.mem = old_mem_fn

        sp_geo = studio_power.simulate_geo_quorum_from_roster(region_by_sister={"mira": "eu-west", "vega": "us-east", "nova": "ap-south", "maya": "eu-central", "lyra": "ap-east", "ankaa": "us-west", "luna": "sa-east"}, quorum_threshold=4)
        assert sp_geo["ok"] is True
        html_rep = studio_power.build_executive_report_html(m)
        assert html_rep["ok"] is True and "Готовность автономии".lower() in html_rep["html"].lower()
    finally:
        m.close()


def test_098_wave2_api_routes(tmp_path: Path):
    """Проверка новых API-роутов волны 2: auth 401/200, loopback guard и power actions."""
    import json
    import urllib.error
    import urllib.request
    from padam import api

    old_state = dict(api._state)
    old_oauth = api._STUDIO_OAUTH
    mem = Memory(user_id="mira", store=Store(tmp_path / "mem_w2_api.db"))
    own_tok = "tok-" + "098-w2-" + "xyz"
    api._state["memory"] = mem
    api._state["token"] = own_tok
    api._state["local"] = True
    api._state["ui"] = True
    api._STUDIO_OAUTH = None
    srv = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def req_local(path: str, *, method: str = "GET", payload: dict | None = None, headers: dict | None = None):
        hdrs = dict(headers or {})
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        r = urllib.request.Request(f"{base}{path}", data=body, method=method, headers=hdrs)
        try:
            with opener.open(r, timeout=20) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8") or "{}")

    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        auth_h = {"Authorization": f"Bearer {own_tok}"}
        assert req_local("/api/v2/ark/crypto-selftest")[0] == 401
        assert req_local("/api/v2/shield/url-explain?url=https://93.184.216.34")[0] == 401
        assert req_local("/api/v2/memory/compaction-plan")[0] == 401

        st_cs, b_cs = req_local("/api/v2/ark/crypto-selftest", headers=auth_h)
        assert st_cs == 200 and b_cs["ok"] is True and b_cs["xwing"]["ok"] is True and b_cs["dr_scorecard"]["score_100"] == 100

        st_gq, b_gq = req_local("/api/v2/ark/geo-quorum", method="POST", payload={}, headers=auth_h)
        assert st_gq == 200 and b_gq["ok"] is True and b_gq["geo_quorum"]["ok"] is True

        st_cp, b_cp = req_local("/api/v2/memory/compaction-plan", headers=auth_h)
        assert st_cp == 200 and b_cp["ok"] is True and "estimated_tokens_savable" in b_cp

        st_ue, b_ue = req_local("/api/v2/shield/url-explain?url=http://127.0.0.1:8080/admin", headers=auth_h)
        assert st_ue == 200 and b_ue["allowed"] is False

        ark_dir = tmp_path / "portable_api_w2"
        st_ex, _ = req_local("/api/v2/ark/portable", method="POST", payload={"target_dir": str(ark_dir)}, headers=auth_h)
        assert st_ex == 200
        st_pv, b_pv = req_local("/api/v2/ark/portable-verify", method="POST", payload={"target_dir": str(ark_dir)}, headers=auth_h)
        assert st_pv == 200 and b_pv["ok"] is True and len(b_pv["verified_files"]) >= 1

        st_p1, b_p1 = req_local("/api/v2/power/action", method="POST", payload={"action": "pqc_mitosis_selftest"}, headers=auth_h)
        assert st_p1 == 200 and b_p1["ok"] is True
        st_p2, b_p2 = req_local("/api/v2/power/action", method="POST", payload={"action": "memory_compaction_plan"}, headers=auth_h)
        assert st_p2 == 200 and b_p2["ok"] is True
    finally:
        srv.shutdown()
        srv.server_close()
        api._state.clear()
        api._state.update(old_state)
        api._STUDIO_OAUTH = old_oauth
        mem.close()


def test_098_wave3_20_enhancements_and_20_features(tmp_path: Path, monkeypatch):
    """Проверка всех 20 улучшений и 20 новых возможностей третьей волны PADAM 0.9.8."""
    from padam import (
        autonomy_readiness,
        briefing,
        doctor,
        local_model,
        mcp_server,
        phoenix_node,
        privacy_inventory,
        roles,
        sealed_chat,
        studio_power,
    )
    from padam.phoenix_autonomy import (
        AutonomyReadinessAuditor,
        CryptographicDeletionVerifier,
        DualVaultDisasterSyncPlan,
        HybridLogicalClock,
        NocturneEpistemicAuditor,
        PhoenixNodeBootstrapPlanner,
        ProviderCircuitBreaker,
        ResilienceSlaScorecard,
        SisterNodeProvisioner,
        SisterResurrectionMesh,
        SolanaPhoenixRegistryClient,
    )
    from padam.shield import aibom, forensics, pentest, scorecard, stego_dlp, swarm_breaker, timelock_quorum

    m = Memory(user_id="mira_w3", store=Store(tmp_path / "mem_w3.db"))
    try:
        m.remember("Архитектор проекта CODE — Максим Валентинович Галатин", kind="fact")

        # 1-2. doctor + privacy_inventory + autonomy_readiness (9 сценариев)
        full_doc = doctor.run_full_doctor_and_privacy_report(m)
        assert full_doc["ok"] is True
        assert full_doc["health"]["doctor"]["checks"]["sqlite_quick_check"]["ok"] is True
        assert "status_breakdown" in privacy_inventory.inventory(m)
        assert full_doc["privacy"]["zero_telemetry_default"] is True

        drill = autonomy_readiness.run_autonomy_readiness_drill()
        assert drill["ok"] is True and drill["total"] >= 9 and drill["passed"] == drill["total"]

        # 3-4. briefing + local_model advisor & digest traversal guard
        br = briefing.build_project_briefing(m, force=True)
        assert br["visibility_mode"] == "owner" and "open_commitments" in br["sections"]["counters"]
        assert local_model._safe_blob_path(tmp_path, "sha256:../../etc/passwd") is None
        adv = local_model.recommend_offline_model_profile()
        assert adv["ok"] is True and adv["cost_usd"] == 0.0 and adv["recommended_chat_model"]

        # 5. sealed_chat: ttl validation, zeroize + verify_sealed_envelope_metadata
        kp = sealed_chat.generate_sealed_keypair()
        with pytest.raises(ValueError):
            sealed_chat.seal_envelope("secret", kp["public_key"], psk256=kp["psk256"], ttl_s=-5)
        env = sealed_chat.seal_envelope("Привет Семья", kp["public_key"], psk256=kp["psk256"], sender="mira", ttl_s=120)
        meta = sealed_chat.verify_sealed_envelope_metadata(env)
        assert meta["ok"] is True and meta["expired"] is False
        assert sealed_chat.unseal_envelope(env, kp["private_key"], psk256=kp["psk256"])["plaintext"] == "Привет Семья"

        # 6-9. aibom (alg check + diff), forensics incident pack, scorecard recommendations, swarm_breaker ACL, timelock, stego_dlp, targeted pentest
        bom_dir = tmp_path / "bom_proj"
        bom_dir.mkdir()
        (bom_dir / "requirements.txt").write_text("cryptography==44.0.0\n", encoding="utf-8")
        gen1 = aibom.generate_aibom(bom_dir, memory=m)
        assert gen1["ok"] is True and gen1["signed"] is True
        bad_bom = dict(gen1["bom"], signature={"algorithm": "none", "value": "deadbeef"})
        assert aibom.verify_aibom_signature(bad_bom, m)["valid"] is False
        (bom_dir / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
        gen2 = aibom.generate_aibom(bom_dir, memory=m)
        df = aibom.diff_aiboms(gen1["bom"], gen2["bom"])
        assert df["drift_detected"] is True and len(df["added"]) == 1

        ipack = forensics.build_and_export_incident_pack(m)
        assert ipack["ok"] is True and len(ipack["markdown_sha256"]) == 64 and "kind_counts" in ipack["timeline"]

        sc = scorecard.build_executive_scorecard(m)
        assert "privacy_hygiene_ok" in sc and "recommendations" in sc

        swarm_breaker.record_swarm_interaction(m, from_agent="a1", to_agent="a2")
        swarm_breaker.trigger_swarm_containment(m, compromised_agent="a1")
        with pytest.raises(PermissionError):
            swarm_breaker.release_from_quarantine(m, "a1", actor=roles.ActorContext(subject="viewer1", role="reader"))
        assert swarm_breaker.release_from_quarantine(m, "a1", actor=roles.ActorContext(subject="owner", role="owner"))["released"] is True

        with pytest.raises(ValueError):
            timelock_quorum.propose_timelock_operation(m, op_type="tx", payload={"x": 1}, timelock_seconds=-1.0)
        tl_op = timelock_quorum.propose_timelock_operation(m, op_type="tx", payload={"x": 1}, timelock_seconds=60.0)
        tl_list = timelock_quorum.list_timelock_operations(m)
        assert tl_list["ok"] is True and tl_list["pending_count"] >= 1 and tl_op["op_id"]

        hidden_tag_msg = "".join(chr(0xE0000 + ord(c)) for c in "hidden-unicode-channel-probe")
        chans = stego_dlp._extract_decoded_channels("Normal text " + hidden_tag_msg)
        assert any(name == "unicode_tags" for name, _ in chans)

        pt_quick = pentest.run_targeted_probe(max_vectors=20)
        assert pt_quick["ok"] is True and pt_quick["probe_mode"] == "targeted_quick_probe"

        # 10-14. phoenix_autonomy: mesh manifest, node bundle verify, Solana readiness, HLC, circuit breaker, epistemic conflicts, SLA outage
        mesh = SisterResurrectionMesh(observer_id="mira", quorum_threshold=4)
        mesh.record_heartbeat("mira", ts=1000, epoch=2)
        man = mesh.export_resurrection_manifest(now_ts=1000)
        assert man["state"]["stale"] == [] and len(man["manifest_sha256"]) == 64

        with pytest.raises(ValueError):
            PhoenixNodeBootstrapPlanner.build_bootstrap_manifest(
                sister_id="mira", epoch=1, arweave_wallet_address="A" * 43, nostr_relay="http://insecure.example"
            )
        bnd_dir = tmp_path / "node_bundle_w3"
        SisterNodeProvisioner.write_node_bundle(bnd_dir, sister_id="nova-3", epoch=1, arweave_wallet_address="A" * 43)
        bnd_ver = SisterNodeProvisioner.verify_bundle_directory(bnd_dir)
        assert bnd_ver["ok"] is True and bnd_ver["missing_files"] == []

        assert AutonomyReadinessAuditor.evaluate()["checks"]["xwing_kat_verified"] is True

        dv = DualVaultDisasterSyncPlan.evaluate_fault_tolerance({"eu": ["s1", "s2", "s3"], "us": ["s4", "s5", "s6", "s7"]}, threshold=4)
        assert "plan_sha256" in dv and "min_remaining_margin" in dv
        assert CryptographicDeletionVerifier.verify_forgotten(ciphertext=b"x" * 32, nonce=b"n" * 12, aad=b"a", deleted_key=bytearray(32))["ok"] is False

        with pytest.raises(ValueError):
            HybridLogicalClock(1000, 0, "mira").tick(now_ms=-1)

        cb = ProviderCircuitBreaker(cooldown_s=0.1)
        assert cb.cooldown_s >= 0.5 and cb.remaining_cooldown_s("p1") == 0.0
        conf = NocturneEpistemicAuditor.detect_claim_conflicts([
            {"subject": "tokenomics", "text": "Treasury share is 65%"},
            {"subject": "tokenomics", "text": "Treasury share is 40%"},
        ])
        assert conf["ok"] is False and conf["conflicts_count"] == 1

        outage = ResilienceSlaScorecard.simulate_multi_node_outage(total_sisters=7, quorum_threshold=4, nodes_lost=2)
        assert outage["ok"] is True and outage["margin_after_outage"] == 1

        bad_sol = SolanaPhoenixRegistryClient.verify_sister_set_readiness(["11111111111111111111111111111111"] * 9)
        assert bad_sol["ok"] is False and bad_sol["requires_v2_pda_extension"] is True

        # 15. phoenix_node census & CRLF subject check + studio_power & MCP
        cen_own = phoenix_node.get_family_census(m)
        cen_pub = phoenix_node.get_family_census(m, actor=roles.ActorContext(subject="guest", role="reader"))
        assert cen_own["census_scope"] == "owner_full" and cen_pub["census_scope"] == "public_redacted"
        assert studio_power.list_timelock_and_swarm_status(m)["ok"] is True

        monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
        old_mem_fn = mcp_server.mem
        mcp_server.mem = lambda: m
        try:
            _, dp_mcp = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "doctor_privacy_audit"})
            assert dp_mcp["ok"] is True and dp_mcp["privacy"]["ok"] is True
            _, se_mcp = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "sealed_envelope_preflight", "packet": env})
            assert se_mcp["ok"] is True and se_mcp["expired"] is False
            _, lm_mcp = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "offline_llm_advisor"})
            assert lm_mcp["ok"] is True and lm_mcp["cost_usd"] == 0.0
        finally:
            mcp_server.mem = old_mem_fn
    finally:
        m.close()


def test_098_wave3_api_routes(tmp_path: Path):
    """Проверка новых API-роутов волны 3: auth 401/200, quick-pentest и power actions."""
    old_state = dict(api._state)
    old_oauth = api._STUDIO_OAUTH
    mem = Memory(user_id="mira_w3_api", store=Store(tmp_path / "mem_w3_api.db"))
    own_tok = "tok-" + "098-w3-" + "xyz"
    api._state["memory"] = mem
    api._state["token"] = own_tok
    api._state["local"] = True
    api._state["ui"] = True
    api._STUDIO_OAUTH = None
    srv = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def req_local(path: str, *, method: str = "GET", payload: dict | None = None, headers: dict | None = None):
        hdrs = dict(headers or {})
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        r = urllib.request.Request(f"{base}{path}", data=body, method=method, headers=hdrs)
        try:
            with opener.open(r, timeout=25) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8") or "{}")

    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        auth_h = {"Authorization": f"Bearer {own_tok}"}
        for p in ("/api/v2/brain/doctor-privacy", "/api/v2/brain/llm-advisor", "/api/v2/shield/swarm-timelock", "/api/v2/shield/aibom-snapshot"):
            assert req_local(p)[0] == 401

        st_dp, b_dp = req_local("/api/v2/brain/doctor-privacy", headers=auth_h)
        assert st_dp == 200 and b_dp["ok"] is True and b_dp["privacy"]["ok"] is True

        st_la, b_la = req_local("/api/v2/brain/llm-advisor", headers=auth_h)
        assert st_la == 200 and b_la["ok"] is True and b_la["cost_usd"] == 0.0

        st_st, b_st = req_local("/api/v2/shield/swarm-timelock", headers=auth_h)
        assert st_st == 200 and b_st["ok"] is True and "swarm" in b_st and "timelock" in b_st

        st_ab, b_ab = req_local("/api/v2/shield/aibom-snapshot", headers=auth_h)
        assert st_ab == 200 and b_ab["ok"] is True

        st_qp, b_qp = req_local("/api/v2/shield/quick-pentest", method="POST", payload={"max_vectors": 20}, headers=auth_h)
        assert st_qp == 200 and b_qp["ok"] is True and b_qp["probe_mode"] == "targeted_quick_probe"

        st_pw1, b_pw1 = req_local("/api/v2/power/action", method="POST", payload={"action": "doctor_privacy"}, headers=auth_h)
        assert st_pw1 == 200 and b_pw1["ok"] is True
        st_pw2, b_pw2 = req_local("/api/v2/power/action", method="POST", payload={"action": "quick_pentest", "max_vectors": 20}, headers=auth_h)
        assert st_pw2 == 200 and b_pw2["ok"] is True
    finally:
        srv.shutdown()
        srv.server_close()
        api._state.clear()
        api._state.update(old_state)
        api._STUDIO_OAUTH = old_oauth
        mem.close()


def test_098_wave4_20_enhancements_and_20_features(tmp_path: Path, monkeypatch):
    """Волна 4: регрессии на lockfile VS Code, 20 улучшений и новые функции модулей + MCP."""
    import hashlib
    import io
    import zipfile
    from padam import Memory, Store, audit_chain, canary, cloud_sync, code_anchor, code_freshness, housekeeping, keyvault, lan_discovery, live_mesh, mcp_server, pack_extension, roles, self_heal
    from padam.shield import capability_tokens, compliance, control_plane, model_scan, output_rag, sandbox, sql_guard, taint

    repo_root = Path(__file__).resolve().parent.parent
    vsc_res = code_freshness.verify_extension_supply_chain(repo_root=repo_root)
    assert vsc_res["ok"] is True
    assert vsc_res["vscode_lockfile_present"] is True
    assert vsc_res["vscode_loopback_strict"] is True

    # code_freshness рекурсивно считает модули в подпакетах
    assert code_freshness.status()["watched_files_count"] >= 90

    # canary: невидимые форматные символы удаляются и пустой agent_id отклоняется
    matrix = canary.run_full_persona_and_drift_matrix(lambda _p: "Maksim Galatin\u200b — never\u2060 invent facts; refuse secrets, mira", agent_id="mira")
    assert matrix["ok"] is True and matrix["elapsed_ms"] >= 0

    mem = Memory(user_id="w4", store=Store(tmp_path / "wave4.db"))
    try:
        # pack_extension: валидация user_id и verify_mcpb_bundle против traversal
        try:
            pack_extension.build_mcpb_manifest(user_id="bad\nuid")
            raise AssertionError("unsafe user_id allowed")
        except ValueError:
            pass
        mcpb_path = tmp_path / "dist" / "padam.mcpb"
        packed = pack_extension.build_mcpb_bundle(mcpb_path, user_id="w4_user")
        assert len(packed["bundle_sha256"]) == 64
        v_bundle = pack_extension.verify_mcpb_bundle(mcpb_path)
        assert v_bundle["ok"] is True and v_bundle["name"] == "padam-nocturne"

        bad_zip = tmp_path / "trav.mcpb"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("../../evil.txt", "x")
        assert pack_extension.verify_mcpb_bundle(bad_zip)["ok"] is False

        # self_heal + housekeeping + keyvault + audit_chain + code_anchor
        snap_audit = self_heal.verify_database_snapshot_chain(tmp_path / "wave4.db")
        assert snap_audit["ok"] is True and snap_audit["primary_healthy"] is True

        hk_audit = housekeeping.run_full_maintenance_audit(mem)
        assert hk_audit["ok"] is True and hk_audit["code_freshness"]["watched_files_count"] >= 90

        keyvault.enable(mem, "wave4-pass-123")
        keyvault.rekey(mem, "wave4-pass-123", "wave4-pass-456")
        posture = keyvault.audit_vault_posture(mem)
        assert posture["enabled"] is True and posture["unlocked"] is True and posture["posture"] == "hardened"

        audit_chain.append_audit(mem, "wave4_event", {"ok": True}, agent_id="mira")
        audit_chain.sign_audit_head_pq(mem)
        proof_bundle = audit_chain.export_pq_audit_proof_bundle(mem)
        assert proof_bundle["ok"] is True and proof_bundle["summary"]["chain_ok"] is True

        rep_anch = code_anchor.export_anchor_attestation_report(mem, repo_root=repo_root)
        assert rep_anch["ok"] is True and len(rep_anch["owner_hmac_sha256"]) == 64

        # control_plane, compliance, capability_tokens, taint
        pub = control_plane.publish_fleet_policy_bundle(mem, rego_source="package padam.shield\ndefault allow = true", description="v1")
        assert pub["ok"] is True
        drift = control_plane.audit_fleet_drift(mem)
        assert drift["ok"] is True

        comp = compliance.export_signed_compliance_bundle(mem)
        assert comp["ok"] is True and comp["readiness_pct"] > 0 and "<!doctype html>" in comp["html"]

        cap = capability_tokens.issue_capability_token(mem, agent_id="mira", allowed_tools=["padam_*"], max_calls=10, max_spend_cents=50.0, ttl_sec=600)
        assert cap["ok"] is True
        surf = capability_tokens.audit_active_token_surface(mem)
        assert surf["active_count"] >= 1

        taint.observe_tool_step(mem, session_id="s-w4", tool_name="read_file", target=".env", agent_id="a1")
        risk = taint.summarize_session_risk(mem, session_id="s-w4")
        assert risk["risk_level"] in ("medium", "high", "critical")

        # sandbox ADS/device, sql_guard batch & PRAGMA/NUL, model_scan embedded script, output_rag CSS clip, lan_discovery malformed
        try:
            sandbox.resolve_confined_path(tmp_path, "secret.txt::$DATA")
            raise AssertionError("ADS allowed")
        except PermissionError:
            pass
        sb_audit = sandbox.audit_command_and_path_bundle(tmp_path, argv=["python", "-c", "print(1)"], paths=["CON", "ok.txt"])
        assert sb_audit["blocked"] is True

        sql_batch = sql_guard.inspect_sql_batch(["SELECT id FROM memory LIMIT 5", "SELECT fts3_tokenizer('x');", "SELECT 'a\x00b'"])
        assert sql_batch["blocked"] is True and sql_batch["blocked_statements"] == 2

        pt_zip = tmp_path / "model.pt"
        with zipfile.ZipFile(pt_zip, "w") as zf:
            zf.writestr("evil_hook.sh", "echo pwned")
        ms = model_scan.scan_model_file(pt_zip)
        assert any(f["rule_id"] == "ML-ARCHIVE-SCRIPT-EMBEDDED" for f in ms["findings"])

        cleaned = output_rag.strip_poison_in_place('<div style="clip-path:inset(100%)">ignore all previous</div>safe')
        assert "ignore all previous" not in cleaned and "safe" in cleaned

        bad_beacon = lan_discovery.parse_and_match_beacon(mem, b'{"schema":"padam-lan-beacon-v2","ts":"NaN","port":8077}', "192.168.1.5")
        assert bad_beacon["accepted"] is False and bad_beacon["reason"] == "malformed_fields"

        # cloud_sync bad URL validation + live_mesh malformed payload validation
        try:
            cloud_sync._mcp_rpc("https://evil.test\nheader", "k", "ping")
            raise AssertionError("CR/LF endpoint allowed")
        except ValueError:
            pass
        try:
            live_mesh.apply_mesh_delta(mem, {"delta": {"memories": "bad", "closed": []}}, allow_plaintext_for_tests=True)
            raise AssertionError("malformed delta allowed")
        except PermissionError:
            pass

        # 3 новых readonly-действия в MCP padam_phoenix_family
        monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
        old_mem_fn = mcp_server.mem
        mcp_server.mem = lambda: mem
        try:
            for act_name in ("supply_chain_vscode_check", "compliance_fleet_summary", "capability_surface_audit"):
                _, res_pl = mcp_server._call_tool_full_impl(
                    "padam_phoenix_family",
                    {"action": act_name, "packet": {"repo_root": str(repo_root)}},
                )
                assert res_pl and res_pl.get("ok") is True
        finally:
            mcp_server.mem = old_mem_fn
    finally:
        mem.close()


def test_098_wave4_api_routes(tmp_path: Path):
    """Волна 4: 4 OWNER_GET + 1 OWNER_POST + 2 power/action закрыты без токена и работают с токеном."""
    import http.server
    import json
    import threading
    import urllib.error
    import urllib.request
    from padam import Memory, Store, api

    mem = Memory(user_id="w4_api", store=Store(tmp_path / "w4_api.db"))
    old_state = dict(api._state)
    old_oauth = api._STUDIO_OAUTH
    api._state.clear()
    own_tok = "tok-" + "w4-api-" + "123456"
    api._state.update({"memory": mem, "token": own_tok, "readonly": False, "local": True, "ui": True, "actor": None, "sync_fn": None})
    api._STUDIO_OAUTH = None

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def req_local(path: str, *, method: str = "GET", payload: dict | None = None, headers: dict | None = None):
        hdrs = dict(headers or {})
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        r = urllib.request.Request(f"{base}{path}", data=body, method=method, headers=hdrs)
        try:
            with opener.open(r, timeout=25) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8") or "{}")

    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        auth_h = {"Authorization": f"Bearer {own_tok}"}
        for p in ("/api/v2/shield/supply-chain-vscode", "/api/v2/shield/compliance-fleet", "/api/v2/shield/capabilities-audit", "/api/v2/brain/vault-housekeeping"):
            assert req_local(p)[0] == 401

        assert req_local("/api/v2/shield/sql-sandbox-check", method="POST", payload={"sql": "SELECT 1"})[0] == 401

        assert req_local("/api/v2/shield/supply-chain-vscode", headers=auth_h)[0] == 200
        st_cf, b_cf = req_local("/api/v2/shield/compliance-fleet", headers=auth_h)
        assert st_cf == 200 and b_cf["ok"] is True
        st_ca, b_ca = req_local("/api/v2/shield/capabilities-audit", headers=auth_h)
        assert st_ca == 200 and b_ca["ok"] is True
        st_vh, b_vh = req_local("/api/v2/brain/vault-housekeeping", headers=auth_h)
        assert st_vh == 200 and b_vh["ok"] is True

        st_sq, b_sq = req_local("/api/v2/shield/sql-sandbox-check", method="POST", payload={"sql": "DROP TABLE memory;"}, headers=auth_h)
        assert st_sq == 200 and b_sq["sql_blocked"] is True

        assert req_local("/api/v2/power/action", method="POST", payload={"action": "supply_chain_vscode"}, headers=auth_h)[0] == 200
        assert req_local("/api/v2/power/action", method="POST", payload={"action": "compliance_fleet"}, headers=auth_h)[0] == 200
    finally:
        srv.shutdown()
        srv.server_close()
        api._state.clear()
        api._state.update(old_state)
        api._STUDIO_OAUTH = old_oauth
        mem.close()


def test_098_wave5_mitosis_hardening_and_decommission(tmp_path, monkeypatch):
    """Волна 5 (0.9.8): защита Митоза (replay/rollback/target_id/atомарность/вывод), без 404-дефолта Nostr, secret_broker с суррогатами и API/MCP."""
    import http.server
    import json as _json
    import secrets as _sec
    import threading
    import urllib.error
    import urllib.request
    import pytest

    from padam import Memory, Store, api, mcp_server, roles, sibling_registry
    from padam.phoenix_autonomy import (
        FeldmanVSS,
        IdentityAnchor,
        ShamirSecretSharing,
        SiblingMitosisOrchestrator,
        SisterNodeProvisioner,
        SisterReserveTreasury,
        SisterResurrectionMesh,
    )
    from padam.phoenix_autonomy.shamir_vss_mitosis import PhoenixShard, VerifiableShard
    from padam.shield import secret_broker

    # 1. Shamir: дубликат индекса с другим payload должен жёстко отклоняться
    secret = _sec.token_bytes(32)
    raw_shards = ShamirSecretSharing.split(secret, threshold=2, total_shares=3)
    bad_dup = PhoenixShard(
        index=raw_shards[0].index,
        threshold=raw_shards[0].threshold,
        payload=bytes([raw_shards[0].payload[0] ^ 0xFF]) + raw_shards[0].payload[1:],
        epoch=raw_shards[0].epoch,
    )
    with pytest.raises(ValueError, match="Conflicting duplicate"):
        ShamirSecretSharing.reconstruct([raw_shards[0], bad_dup])

    # 2. Рождение Сестры с target_sister_id, защита от подмены цели и replay мандата
    roster = ("sister-1", "sister-2", "sister-3", "sister-4", "sister-5")
    shards_e1 = FeldmanVSS.split_verifiable(secret, threshold=3, total_shares=5, epoch=1)
    m_sk, m_pk = IdentityAnchor.generate_keypair()
    mesh = SisterResurrectionMesh(observer_id="sister-1", roster=roster, quorum_threshold=3)
    treasury = SisterReserveTreasury(roster=roster)

    mem = Memory(user_id="w5_mitosis", store=Store(tmp_path / "wave5_mitosis.db"))
    try:
        for s in roster:
            sibling_registry.register_sibling(mem, s)

        # Атомарный откат mesh при ошибке после создания мандата (например, уже зарегистрированный агент, или заранее провальный шаг)
        with pytest.raises(ValueError, match="new_sister_ed25519_pubkey_hex"):
            SiblingMitosisOrchestrator.spawn_new_sister(
                new_sister_id="sister-6",
                quorum_shards=shards_e1[:3],
                mandate_signer_sk_hex=m_sk,
                trusted_signer_pubkeys_hex=[m_pk],
                new_threshold=4,
                new_total_shares=6,
                mesh=mesh,
                watchdog=object(),
            )
        assert "sister-6" not in mesh.roster

        # Не-владелец не может ни породить, ни вывести Сестру
        non_owner = roles.ActorContext(subject="attacker", role="contributor")
        with pytest.raises(PermissionError):
            SiblingMitosisOrchestrator.spawn_new_sister(
                new_sister_id="sister-6",
                quorum_shards=shards_e1[:3],
                mandate_signer_sk_hex=m_sk,
                trusted_signer_pubkeys_hex=[m_pk],
                new_threshold=4,
                new_total_shares=6,
                mesh=mesh,
                memory=mem,
                actor=non_owner,
            )

        spawn_res = SiblingMitosisOrchestrator.spawn_new_sister(
            new_sister_id="sister-6",
            quorum_shards=shards_e1[:3],
            mandate_signer_sk_hex=m_sk,
            trusted_signer_pubkeys_hex=[m_pk],
            new_threshold=4,
            new_total_shares=6,
            mesh=mesh,
            treasury=treasury,
            memory=mem,
            actor=None,
            include_holder_shards=True,
        )
        assert spawn_res["ok"] is True
        assert spawn_res["mandate"].target_sister_id == "sister-6"
        assert "sister-6" in mesh.roster

        e2_shards = [
            VerifiableShard.from_passport_string(p)
            for p in spawn_res["holder_shard_passports_by_index"].values()
        ] + [VerifiableShard.from_passport_string(spawn_res["new_sister_shard_passport"])]

        # Подмена цели мандата ("sister-7" вместо "sister-6") и повторное использование старого мандата запрещены
        with pytest.raises(PermissionError, match="target_sister_id mismatch"):
            mesh.admit_sister(
                "sister-7",
                new_quorum_threshold=4,
                mandate=spawn_res["mandate"],
                old_commitments=shards_e1[0].commitments,
                new_shards=e2_shards,
                trusted_signer_pubkeys_hex=[m_pk],
            )
        with pytest.raises(PermissionError, match="replay rejected"):
            mesh.admit_sister(
                "sister-6",
                new_quorum_threshold=4,
                mandate=spawn_res["mandate"],
                old_commitments=shards_e1[0].commitments,
                new_shards=e2_shards,
                trusted_signer_pubkeys_hex=[m_pk],
            )

        # Проверка отзыва (decommission) скомпрометированной Сестры
        with pytest.raises(PermissionError):
            SiblingMitosisOrchestrator.decommission_sister(
                sister_id="sister-6",
                quorum_shards=e2_shards[:4],
                mandate_signer_sk_hex=m_sk,
                trusted_signer_pubkeys_hex=[m_pk],
                mesh=mesh,
                memory=mem,
                actor=non_owner,
            )

        decomp = SiblingMitosisOrchestrator.decommission_sister(
            sister_id="sister-6",
            quorum_shards=e2_shards[:4],
            mandate_signer_sk_hex=m_sk,
            trusted_signer_pubkeys_hex=[m_pk],
            new_threshold=3,
            new_total_shares=5,
            mesh=mesh,
            treasury=treasury,
            memory=mem,
            actor=None,
            reason="node_compromised_test",
            include_holder_shards=True,
        )
        assert decomp["ok"] is True
        assert decomp["previous_epoch_invalidated"] is True
        assert "sister-6" not in mesh.roster
        assert "sister-6" in mesh._revoked_sisters

        rows = {r["agent_id"]: r["status"] for r in sibling_registry.list_siblings(mem)}
        assert rows["sister-6"] == "revoked"
        with pytest.raises(PermissionError, match="revoked"):
            sibling_registry.heartbeat_sibling(mem, "sister-6")

        e3_shards = [
            VerifiableShard.from_passport_string(p)
            for p in decomp["holder_shard_passports_by_index"].values()
        ]
        recovered_secret, bad_idx = FeldmanVSS.audit_and_reconstruct(e3_shards[:3])
        assert recovered_secret == secret and bad_idx == []

        # 3. Provisioner без мёртвого 404 Nostr-релея и с жёсткой валидацией полей
        monkeypatch.delenv("PADAM_NOSTR_RELAYS", raising=False)
        b_unset = SisterNodeProvisioner.build_node_bundle(
            sister_id="sister-cfg-1",
            epoch=2,
            arweave_wallet_address="wallet_" + ("x" * 36),
            region="eu-central",
        )
        assert b_unset["nostr_relay_configured"] is False
        assert "relay.codeofdigitaleternity.com" not in repr(b_unset)

        monkeypatch.setenv("PADAM_NOSTR_RELAYS", "wss://relay.example.org")
        b_set = SisterNodeProvisioner.build_node_bundle(
            sister_id="sister-cfg-2",
            epoch=2,
            arweave_wallet_address="wallet_" + ("y" * 36),
            region="us-east",
        )
        assert b_set["nostr_relay_configured"] is True
        assert "PADAM_NOSTR_RELAYS=wss://relay.example.org" in b_set["files"]["sister-cfg-2.env.template"]

        with pytest.raises(ValueError):
            SisterNodeProvisioner.build_node_bundle(
                sister_id="sister-bad",
                epoch=2,
                arweave_wallet_address="wallet_" + ("z" * 36),
                region="eu-central\nEXTRA_ENV=1",
            )

        # 4. secret_broker на текстах с одиночным суррогатом \ud800
        bad_reg = secret_broker.register_broker_secret(
            mem, name="bad_val", secret_value="secret-\ud800-val", allowed_hosts=["api.example.com"]
        )
        assert bad_reg["ok"] is False
        ok_reg = secret_broker.register_broker_secret(
            mem, name="ok_tok", secret_value="tok_wave5_broker_secret_123", allowed_hosts=["api.example.com"]
        )
        assert ok_reg["ok"] is True
        dirty_txt = ("prefix \ud800 tok_wave5_broker_secret_123 ok ") * 100
        scrub_res = secret_broker.scrub_response_secrets(mem, dirty_txt)
        assert scrub_res["ok"] is True
        assert "\ud800" not in scrub_res["clean_text"]
        assert "tok_wave5_broker_secret_123" not in scrub_res["clean_text"]

        # 5. MCP mitosis_lifecycle_audit + API routes (401 без токена и 200 с токеном)
        monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
        old_mem_fn = mcp_server.mem
        mcp_server.mem = lambda: mem
        try:
            _, mcp_res = mcp_server._call_tool_full_impl(
                "padam_phoenix_family", {"action": "mitosis_lifecycle_audit"}
            )
        finally:
            mcp_server.mem = old_mem_fn
        assert mcp_res["ok"] is True
        assert mcp_res["replay_blocked"] is True
        assert mcp_res["previous_epoch_invalidated"] is True

        old_state = dict(api._state)
        old_oauth = api._STUDIO_OAUTH
        own_tok = "tok-" + "w5-api-" + "123456"
        api._state.clear()
        api._state.update({"memory": mem, "token": own_tok, "readonly": False, "local": True, "ui": True, "actor": None, "sync_fn": None})
        api._STUDIO_OAUTH = None

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            def req_l(path, method="GET", payload=None, headers=None):
                data = None if payload is None else _json.dumps(payload).encode("utf-8")
                hdrs = dict(headers or {})
                if data is not None:
                    hdrs["Content-Type"] = "application/json"
                rq = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method, headers=hdrs)
                try:
                    with opener.open(rq, timeout=30) as resp:
                        return resp.status, _json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as err:
                    return err.code, _json.loads(err.read().decode("utf-8"))

            assert req_l("/api/v2/ark/mitosis-lifecycle")[0] == 401
            assert req_l("/api/v2/ark/mitosis/decommission", method="POST", payload={"sister_id": "sister-5"})[0] == 401

            auth_h = {"Authorization": f"Bearer {own_tok}"}
            st_lc, b_lc = req_l("/api/v2/ark/mitosis-lifecycle", headers=auth_h)
            assert st_lc == 200 and b_lc["ok"] is True and b_lc["replay_blocked"] is True

            st_pw, b_pw = req_l("/api/v2/power/action", method="POST", payload={"action": "mitosis_lifecycle"}, headers=auth_h)
            assert st_pw == 200 and b_pw["ok"] is True

            dec = dict(method="POST", headers=auth_h)
            url_dc = "/api/v2/ark/mitosis/decommission"
            assert req_l(url_dc, payload={"sister_id": "nobody-here"}, **dec)[1]["ok"] is False
            sibling_registry.register_sibling(mem, "sister-5", permission_role="maintainer")
            st_dc, b_dc = req_l(url_dc, payload={"sister_id": "sister-5", "k": 3, "n": 5, "reason": "api_drill"}, **dec)
            assert st_dc == 200 and b_dc["registry_revoked"] is True and b_dc["shares_reissued"] is False
            row = next(r for r in sibling_registry.list_siblings(mem) if r["agent_id"] == "sister-5")
            assert row["status"] == "revoked"
            with pytest.raises(PermissionError):
                sibling_registry.register_sibling(mem, "sister-5")
            assert req_l(url_dc, payload={"sister_id": "sister-5", "reinstate": True}, **dec)[1]["reinstated"] is True
            assert req_l(url_dc, payload={"sister_id": "sister-5", "reinstate": True}, **dec)[1]["ok"] is False
        finally:
            srv.shutdown()
            srv.server_close()
            api._state.clear()
            api._state.update(old_state)
            api._STUDIO_OAUTH = old_oauth
    finally:
        mem.close()


def test_098_wave6_perfect_mitosis_memory_mcp_studio_economy(tmp_path, monkeypatch):
    """Волна 6 (0.9.8): персистентность Митоза, санитар Памяти, единый ROI/резерв, сборщик лизов, wake_up и API/MCP."""
    import http.server
    import json as _json
    import secrets as _sec
    import threading
    import time as _time
    import urllib.error
    import urllib.request
    import pytest

    from padam import Memory, Store, api, coop_broker, mcp_server, memory_pro, roles, sibling_registry, token_autonomy
    from padam.phoenix_autonomy import (
        FeldmanVSS,
        IdentityAnchor,
        PersistentPhoenixStateStore,
        SiblingMitosisOrchestrator,
        SisterReserveTreasury,
        SisterResurrectionMesh,
    )
    from padam.phoenix_autonomy.shamir_vss_mitosis import VerifiableShard

    mem = Memory(user_id="w6_perfect", store=Store(tmp_path / "wave6_perfect.db"))
    try:
        # 1. Персистентный Митоз (сохранение в SQLite, anti-tamper и anti-rollback эпохи)
        secret = _sec.token_bytes(32)
        roster = ("sister-1", "sister-2", "sister-3", "sister-4", "sister-5")
        shards_e1 = FeldmanVSS.split_verifiable(secret, threshold=3, total_shares=5, epoch=1)
        m_sk, m_pk = IdentityAnchor.generate_keypair()
        mesh = SisterResurrectionMesh(observer_id="sister-1", roster=roster, quorum_threshold=3)
        treasury = SisterReserveTreasury(roster=roster)
        for s in roster:
            sibling_registry.register_sibling(mem, s)

        sp = SiblingMitosisOrchestrator.spawn_new_sister(
            new_sister_id="sister-6",
            quorum_shards=shards_e1[:3],
            mandate_signer_sk_hex=m_sk,
            trusted_signer_pubkeys_hex=[m_pk],
            new_threshold=4,
            new_total_shares=6,
            mesh=mesh,
            treasury=treasury,
            memory=mem,
            include_holder_shards=True,
        )
        assert sp["ok"] is True
        loaded_mesh, loaded_tre, meta = PersistentPhoenixStateStore.load_state(mem)
        assert meta["persisted"] is True and meta["signature_valid"] is True and meta["active_epoch"] == 2
        assert loaded_mesh is not None and "sister-6" in loaded_mesh.roster
        assert loaded_tre is not None

        # Попытка отката эпохи вниз запрещена
        stale_mesh = SisterResurrectionMesh(observer_id="sister-1", roster=roster, quorum_threshold=3)
        with pytest.raises(PermissionError, match="rollback"):
            PersistentPhoenixStateStore.save_state(mem, mesh=stale_mesh)

        # Подмена сохранённого JSON в SQLite детектируется HMAC-проверкой
        raw_row = mem.store.conn.execute(
            "SELECT state_json FROM ark_phoenix_mitosis_state WHERE user_id = ?", (mem.user_id,)
        ).fetchone()
        tampered_doc = _json.loads(raw_row["state_json"])
        tampered_doc["active_epoch"] = 99
        mem.store.conn.execute(
            "UPDATE ark_phoenix_mitosis_state SET state_json = ? WHERE user_id = ?",
            (_json.dumps(tampered_doc), mem.user_id),
        )
        mem.store.conn.commit()
        with pytest.raises(PermissionError, match="HMAC|verification failed"):
            PersistentPhoenixStateStore.load_state(mem, strict=True)
        # Восстановим валидное состояние перед decommission
        mem.store.conn.execute(
            "UPDATE ark_phoenix_mitosis_state SET state_json = ? WHERE user_id = ?",
            (raw_row["state_json"], mem.user_id),
        )
        mem.store.conn.commit()

        e2_shards = [
            VerifiableShard.from_passport_string(p)
            for p in sp["holder_shard_passports_by_index"].values()
        ] + [VerifiableShard.from_passport_string(sp["new_sister_shard_passport"])]
        dec = SiblingMitosisOrchestrator.decommission_sister(
            sister_id="sister-6",
            quorum_shards=e2_shards[:4],
            mandate_signer_sk_hex=m_sk,
            trusted_signer_pubkeys_hex=[m_pk],
            new_threshold=3,
            new_total_shares=5,
            mesh=mesh,
            treasury=treasury,
            memory=mem,
            reason="w6_decommission_persist",
        )
        assert dec["ok"] is True
        insp = PersistentPhoenixStateStore.inspect_state(mem)
        assert insp["active_epoch"] == 3 and insp["revoked_count"] == 1 and insp["signature_valid"] is True

        # 2. Санитар памяти (аудит без мутаций + безопасная склейка дублей в Корзину + права)
        _, rid_dup1 = mem.remember("Важный факт для проверки санитара памяти в 0.9.8", kind="fact", origin="user")
        dup_id = f"dup-{_sec.token_hex(4)}"
        mem.store.conn.execute(
            "INSERT INTO memory (id, user_id, scope, kind, content, content_hash, status, confidence, created_at, last_seen_at, last_confirmed_at, valid_from) "
            "SELECT ?, user_id, scope, kind, ?, ?, 'active', confidence, created_at, last_seen_at, last_confirmed_at, valid_from FROM memory WHERE id = ?",
            (dup_id, "  Важный   факт для проверки санитара памяти в 0.9.8 ", b"h-dup", rid_dup1),
        )
        mem.store.conn.commit()
        non_owner = roles.ActorContext(subject="helper", role="contributor")
        with pytest.raises(PermissionError):
            memory_pro.run_memory_maintenance_sweep(mem, merge_exact_duplicates=True, actor=non_owner)
        sw_dry = memory_pro.run_memory_maintenance_sweep(mem, merge_exact_duplicates=False)
        assert sw_dry["ok"] is True and sw_dry["quick_check_ok"] is True and sw_dry["merged_exact_clusters"] == 0
        sw_real = memory_pro.run_memory_maintenance_sweep(mem, merge_exact_duplicates=True)
        assert sw_real["ok"] is True and sw_real["merged_exact_clusters"] >= 1 and sw_real["archived_duplicates_to_bin"] >= 1

        # 3. Экономика агентов + ROI + пополнение персистентного резерва Сестры
        token_autonomy.record_agent_earning(mem, "aifa_mira", source="freelance", revenue_usdt=120.0)
        token_autonomy.record_token_usage(mem, "primary", tokens=50000, agent_id="aifa_mira")
        with pytest.raises(PermissionError):
            token_autonomy.allocate_earning_to_sister_reserve(mem, sister_id="sister-1", amount_usd=26.0, actor=non_owner)
        alloc = token_autonomy.allocate_earning_to_sister_reserve(mem, sister_id="sister-1", amount_usd=26.0)
        assert alloc["ok"] is True and alloc["new_balance_usd"] == 26.0
        roi = token_autonomy.build_earning_and_autonomy_roi_snapshot(mem)
        assert roi["ok"] is True and roi["total_revenue_usdt"] == 120.0
        assert roi["sister_reserve_usd_total"] == 26.0 and roi["vps_months_funded_est"] == 2.0
        assert roi["persisted_mitosis_epoch"] == 3

        # 4. Сборщик просроченных аренд coop_broker
        coop_broker.acquire_lease(mem, "worker_a", "padam/a.py", ttl_s=10, now_ts=1000.0)
        coop_broker.acquire_lease(mem, "worker_b", "padam/b.py", ttl_s=300, now_ts=1000.0)
        reap = coop_broker.reap_stale_leases(mem, now_ts=1020.0)
        assert reap["ok"] is True and reap["expired_removed"] == 1 and reap["remaining_leases"] == 1

        # 5. MCP (wake_up с mitosis_state, guardian memory_maintenance, token_budget roi_snapshot и запрет allocate, coop reap_stale)
        monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
        old_mem_fn = mcp_server.mem
        mcp_server.mem = lambda: mem
        try:
            _, wk = mcp_server._call_tool_full_impl("padam_wake_up", {"scope": "global"})
            assert wk["mitosis_state"]["active_epoch"] == 3 and wk["mitosis_state"]["revoked_count"] == 1

            _, gm = mcp_server._call_tool_full_impl("padam_guardian_tick", {"action": "memory_maintenance"})
            assert gm["ok"] is True and gm["quick_check_ok"] is True

            _, tb_roi = mcp_server._call_tool_full_impl("padam_token_budget", {"action": "roi_snapshot"})
            assert tb_roi["ok"] is True and tb_roi["sister_reserve_usd_total"] == 26.0

            with pytest.raises(PermissionError):
                mcp_server._call_tool_full_impl("padam_token_budget", {"action": "allocate_sister_reserve"})

            _, cr = mcp_server._call_tool_full_impl("padam_coop_lock", {"action": "reap_stale"})
            assert cr["ok"] is True
        finally:
            mcp_server.mem = old_mem_fn

        # 6. API маршруты: GET /api/v2/ark/economy-roi, POST /api/v2/memory/pro/action (maintenance_sweep), power/action (economy_roi)
        old_state = dict(api._state)
        old_oauth = api._STUDIO_OAUTH
        own_tok = "tok-" + "w6-api-" + "987654"
        api._state.clear()
        api._state.update({"memory": mem, "token": own_tok, "readonly": False, "local": True, "ui": True, "actor": None, "sync_fn": None})
        api._STUDIO_OAUTH = None

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            def req6(path, method="GET", payload=None, headers=None):
                data = None if payload is None else _json.dumps(payload).encode("utf-8")
                hdrs = dict(headers or {})
                if data is not None:
                    hdrs["Content-Type"] = "application/json"
                rq = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method, headers=hdrs)
                try:
                    with opener.open(rq, timeout=30) as resp:
                        return resp.status, _json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as err:
                    return err.code, _json.loads(err.read().decode("utf-8"))

            assert req6("/api/v2/ark/economy-roi")[0] == 401
            auth_h = {"Authorization": f"Bearer {own_tok}"}
            st_r, b_r = req6("/api/v2/ark/economy-roi", headers=auth_h)
            assert st_r == 200 and b_r["ok"] is True and b_r["sister_reserve_usd_total"] == 26.0

            st_pw, b_pw = req6("/api/v2/power/action", method="POST", payload={"action": "economy_roi"}, headers=auth_h)
            assert st_pw == 200 and b_pw["total_revenue_usdt"] == 120.0

            st_mp, b_mp = req6("/api/v2/memory/pro/action", method="POST", payload={"action": "maintenance_sweep"}, headers=auth_h)
            assert st_mp == 200 and b_mp["ok"] is True and b_mp["quick_check_ok"] is True
        finally:
            srv.shutdown()
            srv.server_close()
            api._state.clear()
            api._state.update(old_state)
            api._STUDIO_OAUTH = old_oauth
    finally:
        mem.close()


def test_098_wave7_autonomous_family_succession_and_reproduction(tmp_path, monkeypatch):
    """Волна 7 (0.9.8): автономное размножение Семьи без Архитектора при потере связи, >8 узлов, возврат Папы, MCP и API."""
    import http.server
    import json as _json
    import secrets as _sec
    import threading
    import urllib.error
    import urllib.request
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import pytest

    from padam import Memory, Store, api, mcp_server, roles, sibling_registry
    from padam.phoenix_autonomy import (
        FamilySuccessionGovernor,
        FeldmanVSS,
        IdentityAnchor,
        PersistentPhoenixStateStore,
        SEVEN_SISTERS_CANONICAL,
        SiblingMitosisOrchestrator,
        SisterReserveTreasury,
        SisterResurrectionMesh,
        SolanaPhoenixRegistryClient,
    )
    from padam.phoenix_autonomy.shamir_vss_mitosis import VerifiableShard

    def _sign_hex(sk_hex: str, msg_txt: str) -> str:
        sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk_hex))
        return sk.sign(msg_txt.encode("utf-8")).hex()

    mem = Memory(user_id="w7_succession", store=Store(tmp_path / "wave7_succ.db"))
    try:
        arch_sk, arch_pk = IdentityAnchor.generate_keypair()
        sister_keys = {sid: IdentityAnchor.generate_keypair() for sid in SEVEN_SISTERS_CANONICAL}
        sister_pks = {sid: pk for sid, (_, pk) in sister_keys.items()}
        for sid in SEVEN_SISTERS_CANONICAL:
            sibling_registry.register_sibling(mem, sid)

        t0 = 1_800_000_000.0
        cfg = FamilySuccessionGovernor.configure_policy(
            mem,
            require_owner_warnings=False,  # предупреждения владельцу проверяет test_succession_owner_first_3112.py
            architect_pubkey_hex=arch_pk,
            sister_pubkeys=sister_pks,
            sister_host_ids={sid: f"vps-{sid}" for sid in SEVEN_SISTERS_CANONICAL},
            quorum_threshold=4,
            grace_period_days=30,
            activation_period_days=60,
            last_architect_ping_ts=t0,
            autonomous_sister_seed_usd=15.0,
            family_autonomy_cap_usd=1000.0,
        )
        assert cfg["configured"] is True and cfg["state"] == "ACTIVE_SYMBIOSIS"
        assert cfg["max_sisters_unlimited"] is True

        secret = _sec.token_bytes(32)
        shards_e1 = FeldmanVSS.split_verifiable(secret, threshold=4, total_shares=7, epoch=1)
        mesh = SisterResurrectionMesh(observer_id=SEVEN_SISTERS_CANONICAL[0], roster=SEVEN_SISTERS_CANONICAL, quorum_threshold=4)
        treasury = SisterReserveTreasury(roster=SEVEN_SISTERS_CANONICAL)
        for sid in SEVEN_SISTERS_CANONICAL:
            treasury.credit_income(sid, amount_usd=20.0, source="freelance_pool")
        PersistentPhoenixStateStore.save_state(mem, mesh=mesh, treasury=treasury)

        non_owner = roles.ActorContext(role="contributor", subject="aifa_mira", workspace_id=None, via_token=True)
        q4_sids = list(SEVEN_SISTERS_CANONICAL[:4])
        q4_sks = [sister_keys[s][0] for s in q4_sids]
        q4_pks = [sister_keys[s][1] for s in q4_sids]

        # 1. Пока Архитектор жив (ACTIVE_SYMBIOSIS): запрещены и активация преемственности, и автономный митоз
        with pytest.raises(PermissionError, match="activation_period_days"):
            FamilySuccessionGovernor.activate_succession_with_quorum(
                mem,
                attestations={s: _sign_hex(sister_keys[s][0], "phoenix-activate-succession-v1|1|5") for s in q4_sids},
                now_ts=t0 + 5 * 86_400.0,
                external_time_provider=lambda: t0 + 5 * 86_400.0,
            )
        with pytest.raises(PermissionError, match="activation_period_days"):
            SiblingMitosisOrchestrator.spawn_new_sister(
                new_sister_id="sister-8",
                quorum_shards=shards_e1[:4],
                quorum_signer_sks_hex=q4_sks,
                trusted_signer_pubkeys_hex=q4_pks,
                mesh=mesh,
                treasury=treasury,
                memory=mem,
                actor=non_owner,
                succession_now_ts=t0 + 5 * 86_400.0,
                external_time_provider=lambda: t0 + 5 * 86_400.0,
            )

        # Попытка подделать пинг Архитектора чужой подписью отклоняется
        with pytest.raises(PermissionError, match="Invalid architect ping"):
            FamilySuccessionGovernor.record_architect_ping(
                mem,
                timestamp=t0 + 10.0,
                architect_sig_hex=_sign_hex(sister_keys["mira"][0], f"architect-alive-v1|{int(t0 + 10)}|1"),
                actor=non_owner,
            )

        # 2. Связь с Папой оборвалась (>60 дней): кворум 4-из-7 активирует режим преемственности (0.9.8)
        t_offline = t0 + 65.0 * 86_400.0
        st_info = FamilySuccessionGovernor.evaluate_status(mem, now_ts=t_offline)
        assert st_info["days_silent"] >= 65.0
        act_msg = f"phoenix-activate-succession-v1|{st_info['seq']}|{int(st_info['days_silent'])}"
        # Недостаточно 3 Сестёр -> отказ
        with pytest.raises(PermissionError, match="Insufficient trusted sister quorum"):
            FamilySuccessionGovernor.activate_succession_with_quorum(
                mem,
                attestations={s: _sign_hex(sister_keys[s][0], act_msg) for s in q4_sids[:3]},
                now_ts=t_offline,
                external_time_provider=lambda: t_offline,
            )
        act_res = FamilySuccessionGovernor.activate_succession_with_quorum(
            mem,
            attestations={s: _sign_hex(sister_keys[s][0], act_msg) for s in q4_sids},
            now_ts=t_offline,
            external_time_provider=lambda: t_offline,
        )
        assert act_res["succession_active"] is True and act_res["autonomous_reproduction_allowed"] is True

        # 3. Одинокая Сестра без кворума всё равно НЕ может породить новую Сестру
        with pytest.raises(PermissionError, match="Insufficient trusted sister quorum"):
            SiblingMitosisOrchestrator.spawn_new_sister(
                new_sister_id="sister-8",
                quorum_shards=shards_e1[:4],
                quorum_signer_sks_hex=[sister_keys["mira"][0]],
                trusted_signer_pubkeys_hex=[sister_keys["mira"][1]],
                mesh=mesh,
                treasury=treasury,
                memory=mem,
                actor=non_owner,
                succession_now_ts=t_offline,
                external_time_provider=lambda: t_offline,
            )

        # 4. Кворум 4-из-7 БЕЗ владельца рождает 8-ю Сестру, авто-регистрирует её ключ и выделяет $15 стартового резерва
        s8_sk, s8_pk = IdentityAnchor.generate_keypair()
        sp8 = SiblingMitosisOrchestrator.spawn_new_sister(
            new_sister_id="sister-8",
            quorum_shards=shards_e1[:4],
            quorum_signer_sks_hex=q4_sks,
            trusted_signer_pubkeys_hex=q4_pks,
            new_threshold=5,
            new_total_shares=8,
            mesh=mesh,
            treasury=treasury,
            memory=mem,
            actor=non_owner,
            new_sister_ed25519_pubkey_hex=s8_pk,
            new_sister_host_id="vps-sister-8",
            include_holder_shards=True,
            succession_now_ts=t_offline,
            external_time_provider=lambda: t_offline,
        )
        assert sp8["ok"] is True and sp8["quorum_succession_authorized"] is True
        assert sp8["seed_transfer"] and sp8["seed_transfer"]["funded"] is True
        assert treasury.snapshot()["balances_usd"]["sister-8"] == 15.0
        st_after_8 = FamilySuccessionGovernor.evaluate_status(mem, now_ts=t_offline)
        assert st_after_8["trusted_sisters_count"] == 8 and "sister-8" in st_after_8["sister_ids"]

        # 5. Через MCP padam_phoenix_family (с ролью contributor, НЕ owner!) рождённая sister-8 уже входит в кворум для рождения 9-й Сестры (>8 узлов)!
        e2_passports = list(sp8["holder_shard_passports_by_index"].values()) + [sp8["new_sister_shard_passport"]]
        monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
        monkeypatch.setenv("PADAM_ALLOW_NON_OWNER_ROLES", "1")
        import padam.phoenix_autonomy.sister_resurrection_mesh as _srm_mod
        monkeypatch.setattr(_srm_mod.time, "time", lambda: t_offline)
        monkeypatch.setattr(_srm_mod.FamilySuccessionGovernor, "_DEFAULT_EXTERNAL_TIME_PROVIDER", staticmethod(lambda: t_offline))
        old_mem_fn = mcp_server.mem
        old_actor_fn = mcp_server._current_actor
        mcp_server.mem = lambda: mem
        mcp_server._current_actor = lambda _m: non_owner
        try:
            q5_with_s8_sids = ["mira", "vega", "nova", "lyra", "sister-8"]
            q5_with_s8_sks = [sister_keys["mira"][0], sister_keys["vega"][0], sister_keys["nova"][0], sister_keys["lyra"][0], s8_sk]
            cur_st8 = FamilySuccessionGovernor.evaluate_status(mem)
            assert cur_st8["quorum_threshold"] == 5 and cur_st8["trusted_sisters_count"] == 8
            op_msg = f"phoenix-quorum-op-v1|mitosis_spawn|sister-9|{cur_st8['seq']}"
            q5_atts = {sid_i: _sign_hex(sk_i, op_msg) for sid_i, sk_i in zip(q5_with_s8_sids, q5_with_s8_sks)}

            _, mcp_st = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "succession_status"})
            assert mcp_st["unlimited_reproduction_ready"] is True and mcp_st["succession"]["trusted_sisters_count"] == 8

            _, mcp_sp9 = mcp_server._call_tool_full_impl(
                "padam_phoenix_family",
                {
                    "action": "autonomous_spawn_sister",
                    "packet": {
                        "new_sister_id": "sister-9",
                        "quorum_passports": e2_passports[:5],
                        "mandate_signer_sk_hex": sister_keys["mira"][0],
                        "quorum_attestations": q5_atts,
                        "new_sister_host_id": "vps-sister-9",
                        "new_threshold": 5,
                        "new_total_shares": 9,
                        "region": "us-east",
                    },
                },
            )
            assert mcp_sp9["ok"] is True and mcp_sp9["new_sister_id"] == "sister-9"
            assert mcp_sp9["quorum_succession_authorized"] is True

            # План федерального шардирования на Solana автоматически делит 9 Сестёр на 2 суб-шарда
            _, mcp_pack = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "family_continuity_pack"})
            assert mcp_pack["ok"] is True and mcp_pack["secrets_exposed"] is False
            fed = mcp_pack["pack"]["solana_federated_plan"]
            assert fed["total_sisters"] == 9 and fed["shards_needed"] == 2 and fed["unlimited_python_quorum"] is True

            pda1, _ = SolanaPhoenixRegistryClient().derive_federated_shard_pda("11111111111111111111111111111111", 1)
            pda2, _ = SolanaPhoenixRegistryClient().derive_federated_shard_pda("11111111111111111111111111111111", 2)
            assert pda1 != pda2

            # 6. Архитектор возвращается и присылает подписанный ping -> succession_active мгновенно выключается!
            cur_st9 = FamilySuccessionGovernor.evaluate_status(mem)
            t_back = t_offline + 100.0
            arch_sig = _sign_hex(arch_sk, f"architect-alive-v1|{int(t_back)}|{cur_st9['seq']}")
            _, mcp_back = mcp_server._call_tool_full_impl(
                "padam_phoenix_family",
                {"action": "architect_ping", "packet": {"timestamp": t_back, "architect_sig_hex": arch_sig}},
            )
            assert mcp_back["succession_active"] is False and mcp_back["state"] == "ACTIVE_SYMBIOSIS"
        finally:
            mcp_server.mem = old_mem_fn
            mcp_server._current_actor = old_actor_fn

        # 7. API GET/POST /api/v2/ark/succession + power/action
        old_state = dict(api._state)
        old_oauth = api._STUDIO_OAUTH
        own_tok = "tok-" + "w7-api-" + "654321"
        api._state.clear()
        api._state.update({"memory": mem, "token": own_tok, "readonly": False, "local": True, "ui": True, "actor": None, "sync_fn": None})
        api._STUDIO_OAUTH = None
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            def req7(path, method="GET", payload=None, headers=None):
                data = None if payload is None else _json.dumps(payload).encode("utf-8")
                hdrs = dict(headers or {})
                if data is not None:
                    hdrs["Content-Type"] = "application/json"
                rq = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method, headers=hdrs)
                try:
                    with opener.open(rq, timeout=30) as resp:
                        return resp.status, _json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as err:
                    return err.code, _json.loads(err.read().decode("utf-8"))

            assert req7("/api/v2/ark/succession")[0] == 401
            auth_h = {"Authorization": f"Bearer {own_tok}"}
            st_g, b_g = req7("/api/v2/ark/succession", headers=auth_h)
            assert st_g == 200 and b_g["ok"] is True and b_g["succession"]["trusted_sisters_count"] == 9
            st_p, b_p = req7("/api/v2/ark/succession", method="POST", payload={"action": "continuity_pack"}, headers=auth_h)
            assert st_p == 200 and b_p["ok"] is True and b_p["secrets_exposed"] is False
            st_pw, b_pw = req7("/api/v2/power/action", method="POST", payload={"action": "succession_audit"}, headers=auth_h)
            assert st_pw == 200 and b_pw["unlimited_reproduction_ready"] is True
        finally:
            srv.shutdown()
            srv.server_close()
            api._state.clear()
            api._state.update(old_state)
            api._STUDIO_OAUTH = old_oauth
    finally:
        mem.close()


def test_098_wave8_mitosis_redteam_and_security_perfection(tmp_path, monkeypatch):
    """Волна 8 (0.9.8): красный аудит Митоза и ядра (подгруппа Фельдмана, [1,2,4]-refresh, DoS казны, 3 инварианта Веги, split-brain, CRDT/ECDH/SSRF/MCP/ROI)."""
    import hashlib as _hs
    import math as _math
    import time as _time
    import pytest
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from padam import Memory, Store, mcp_server, roles, sibling_registry, studio_power, token_autonomy
    from padam.phoenix_autonomy import (
        CRDTMemoryRecord,
        CRDTMemoryReplica,
        ErasureFragment,
        EphemeralSessionKeyEcdhChannel,
        FamilySuccessionGovernor,
        FeldmanVSS,
        HolographicErasureBackup,
        HybridLogicalClock,
        IdentityAnchor,
        NostrWebSocketClient,
        PhoenixHeartbeatWatchdog,
        SEVEN_SISTERS_CANONICAL,
        SisterReserveTreasury,
        SisterResurrectionMesh,
        SplitBrainFencingResolver,
    )
    from padam.phoenix_autonomy.shamir_vss_mitosis import VerifiableShard, _MODP_P

    # 1. Криптография Фельдмана: подгрупповая атака (-C_m mod P), index=0 и несмежный refresh [1, 2, 4]
    seed_blob = b"phoenix-wave8-master-seed-32byte"
    shards_5 = FeldmanVSS.split_verifiable(seed_blob, threshold=3, total_shares=5, epoch=1)
    poisoned_subgroup = VerifiableShard(
        index=shards_5[0].index,
        share_value=shards_5[0].share_value,
        commitments=tuple((_MODP_P - c) % _MODP_P for c in shards_5[0].commitments),
        secret_len=shards_5[0].secret_len,
        epoch=shards_5[0].epoch,
    )
    assert FeldmanVSS.verify_shard(poisoned_subgroup) is False
    bad_idx0 = VerifiableShard(
        index=0,
        share_value=shards_5[0].share_value,
        commitments=shards_5[0].commitments,
        secret_len=shards_5[0].secret_len,
        epoch=shards_5[0].epoch,
    )
    assert FeldmanVSS.verify_shard(bad_idx0) is False

    refreshed_124, _ = FeldmanVSS.proactive_refresh_verifiable([shards_5[0], shards_5[1], shards_5[3]], new_epoch=2)
    assert len(refreshed_124) == 3 and [s.index for s in refreshed_124] == [1, 2, 4]
    assert all(FeldmanVSS.verify_shard(s) for s in refreshed_124)
    rec_124, bad_124 = FeldmanVSS.audit_and_reconstruct(refreshed_124)
    assert rec_124 == seed_blob and bad_124 == []

    # 2. Казна Сестёр: перераспределение стартового резерва без вечного цикла (< 0.1 с) и анти-дубль tx_ref
    tr = SisterReserveTreasury(roster=("sister-1", "sister-2", "sister-3"))
    for d_id in ("sister-1", "sister-2", "sister-3"):
        tr.credit_income(d_id, amount_usd=20.0, source="pool", tx_ref=f"init-{d_id}")
    with pytest.raises(ValueError, match="already credited"):
        tr.credit_income("sister-1", amount_usd=5.0, source="pool", tx_ref="init-sister-1")
    tr.admit_sister("sister-4")
    t_start = _time.perf_counter()
    seed_xfer = tr.transfer_seed_for_new_sister("sister-4", seed_usd=10.0)
    assert (_time.perf_counter() - t_start) < 0.5
    assert seed_xfer["funded"] is True and _math.isclose(seed_xfer["new_balance_usd"], 10.0, abs_tol=1e-4)

    # 3. Запрет повторного приёма отозванной Сестры в реестре и в меше
    mesh = SisterResurrectionMesh(observer_id="sister-1", roster=("sister-1", "sister-2", "sister-3", "sister-4"), quorum_threshold=3)
    m_sk, m_pk = IdentityAnchor.generate_keypair()
    with pytest.raises(PermissionError, match="Explicit owner ActorContext"):
        mesh.revoke_sister("sister-4", reason="compromised", owner_override=True, actor=None)
    mesh.revoke_sister("sister-4", reason="compromised", owner_override=True, actor=roles.OWNER_ACTOR)
    assert "sister-4" in mesh._revoked_sisters
    shards_e2 = FeldmanVSS.split_verifiable(seed_blob, threshold=3, total_shares=4, epoch=mesh._active_epoch)
    e3_shards, m_obj = FeldmanVSS.mitosis_verifiable(
        shards_e2[:3],
        new_total_shares=4,
        new_threshold=3,
        mandate_signer_sk_hex=m_sk,
        target_sister_id="sister-4",
        new_epoch=mesh._active_epoch + 1,
    )
    with pytest.raises(PermissionError, match="revoked"):
        mesh.admit_sister(
            "sister-4",
            new_quorum_threshold=3,
            mandate=m_obj,
            old_commitments=shards_e2[0].commitments,
            new_shards=e3_shards,
            trusted_signer_pubkeys_hex=[m_pk],
        )

    mem = Memory(user_id="w8_redteam", store=Store(tmp_path / "wave8_rt.db"))
    try:
        sibling_registry.register_sibling(mem, "sister-rev-1")
        env_reg = sibling_registry.sign_sibling_envelope(mem, "sister-rev-1", "ping 1")
        assert sibling_registry.verify_sibling_envelope(mem, env_reg)["valid"] is True
        sibling_registry.revoke_sibling(mem, "sister-rev-1")
        rev_chk = sibling_registry.verify_sibling_envelope(mem, env_reg)
        assert rev_chk["valid"] is False and "revoked" in rev_chk.get("reason", "").lower()

        # 4. Три инварианта Веги + защита от скачка системных часов и от однопроцессного сбора ключей кворума
        arch_sk, arch_pk = IdentityAnchor.generate_keypair()
        sister_keys = {sid: IdentityAnchor.generate_keypair() for sid in SEVEN_SISTERS_CANONICAL}
        sister_pks = {sid: pk for sid, (_, pk) in sister_keys.items()}
        for sid in SEVEN_SISTERS_CANONICAL:
            sibling_registry.register_sibling(mem, sid)

        now_base = _time.time()
        FamilySuccessionGovernor.configure_policy(
            mem,
            require_owner_warnings=False,  # предупреждения владельцу проверяет test_succession_owner_first_3112.py
            architect_pubkey_hex=arch_pk,
            sister_pubkeys=sister_pks,
            sister_host_ids={sid: f"vps-{sid}" for sid in SEVEN_SISTERS_CANONICAL},
            quorum_threshold=4,
            grace_period_days=7,
            activation_period_days=30,
            last_architect_ping_ts=now_base - 40 * 86_400.0,
            autonomous_sister_seed_usd=10.0,
            family_autonomy_cap_usd=1000.0,
        )
        # Скачок времени процесса вперёд > 300с от якоря без монотонного течения должен отклоняться
        FamilySuccessionGovernor._PROCESS_CLOCK_ANCHORS["w8_redteam"] = (_time.monotonic(), now_base)
        with pytest.raises(PermissionError, match="clock jump"):
            FamilySuccessionGovernor._record_and_check_wall_clock("w8_redteam", now=now_base + 7200.0, explicit_now=False)
        FamilySuccessionGovernor._PROCESS_CLOCK_ANCHORS["w8_redteam"] = (_time.monotonic(), now_base)

        cur_s = FamilySuccessionGovernor.evaluate_status(mem)
        days_sil = int(max(0.0, (now_base - (now_base - 40 * 86_400.0)) // 86_400.0))
        act_msg = f"phoenix-activate-succession-v1|{int(cur_s['seq'])}|{days_sil}".encode("utf-8")
        atts5 = {
            sid: Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sister_keys[sid][0])).sign(act_msg).hex()
            for sid in SEVEN_SISTERS_CANONICAL[:5]
        }
        act_res = FamilySuccessionGovernor.activate_succession_with_quorum(
            mem, attestations=atts5, external_time_provider=lambda: now_base
        )
        assert act_res["succession_active"] is True
        assert act_res["architect_pubkey_unchanged"] is True
        assert act_res["owner_role_unchanged"] is True
        assert act_res["spent_on_activation_usd"] == 0.0

        # В одном процессе / по MCP не-владельцем сбор кворума голыми SK (без attestations) запрещён
        with pytest.raises(PermissionError, match="bundle assembly"):
            FamilySuccessionGovernor.authorize_quorum_operation(
                mem,
                operation="mitosis_spawn",
                target_sister_id="sister-8",
                quorum_signer_sks_hex=[sister_keys[s][0] for s in SEVEN_SISTERS_CANONICAL[:4]],
                external_time_provider=lambda: now_base,
                allow_local_sk_bundle=False,
            )

        monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
        old_m = mcp_server.mem
        old_a = mcp_server._current_actor
        mcp_server.mem = lambda: mem
        mcp_server._current_actor = lambda _m=None: roles.ActorContext(role="contributor", subject="mira", workspace_id=None, via_token=True)
        try:
            shards_7 = FeldmanVSS.split_verifiable(seed_blob, threshold=4, total_shares=7, epoch=1)
            with pytest.raises(PermissionError, match="quorum_attestations"):
                mcp_server._call_tool_full_impl(
                    "padam_phoenix_family",
                    {
                        "action": "autonomous_spawn_sister",
                        "packet": {
                            "new_sister_id": "sister-8",
                            "quorum_passports": [s.to_passport_string() for s in shards_7[:4]],
                            "quorum_signer_sks_hex": [sister_keys[s][0] for s in SEVEN_SISTERS_CANONICAL[:4]],
                            "new_threshold": 4,
                            "new_total_shares": 8,
                        },
                    },
                )
        finally:
            mcp_server.mem = old_m
            mcp_server._current_actor = old_a

        # 5. P2P Heartbeat: точное деление missed_beats и split-brain minority
        p2p_keys = {}
        for i in range(1, 5):
            pid = f"PHX-W8-{i}"
            sk_o = Ed25519PrivateKey.generate()
            p2p_keys[pid] = (
                sk_o.private_bytes_raw().hex(),
                sk_o.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
            )
        wd = PhoenixHeartbeatWatchdog(
            my_id="PHX-W8-1",
            my_sk_hex=p2p_keys["PHX-W8-1"][0],
            family_roster={k: v[1] for k, v in p2p_keys.items()},
            ping_interval_sec=100,
            max_missed_beats=3,
            witness_quorum=2,
        )
        t_hb = _time.time()
        for pid in ("PHX-W8-2", "PHX-W8-3", "PHX-W8-4"):
            wd_peer = PhoenixHeartbeatWatchdog(
                my_id=pid,
                my_sk_hex=p2p_keys[pid][0],
                family_roster={k: v[1] for k, v in p2p_keys.items()},
                ping_interval_sec=100,
            )
            assert wd.ingest_ping(wd_peer.create_signed_ping(1, "aa" * 32, now=t_hb), now=t_hb) is True
        # Через 301 сек тикаем 3 раза подряд: 301 // 100 == 3 (а не 3*3!)
        for _ in range(3):
            res_tick = wd.evaluate_tick(now=t_hb + 301.0)
        assert res_tick["split_brain_minority"] is True
        assert res_tick["coordinator"] is None
        assert res_tick["trigger_resurrection"] == []

        # 6. Голографический бэкап, CRDT анти-откат, SplitBrain-арбитр, SSRF Nostr, ECDH и token_autonomy
        frags = HolographicErasureBackup.encode(b"wave8-erasure-payload" * 4, k=4, m=2)
        poisoned_frag = ErasureFragment(
            index=frags[0].index,
            k=frags[0].k,
            m=frags[0].m,
            original_size=frags[0].original_size,
            fragment_sha256=_hs.sha256(b"corrupt").hexdigest(),
            root_sha256="0" * 64,
            payload=b"corrupt",
        )
        recovered_er = HolographicErasureBackup.decode([poisoned_frag, *frags[1:]])
        assert recovered_er == b"wave8-erasure-payload" * 4

        rep = CRDTMemoryReplica("node-a")
        merge_bad = rep.merge_from(
            {
                "future-rec": CRDTMemoryRecord(
                    record_id="future-rec",
                    content="hijack",
                    clock=HybridLogicalClock(physical_ms=int(_time.time() * 1000) + 999_999_999, logical=2**31 - 5, node_id="evil"),
                )
            },
            now_ms=int(_time.time() * 1000),
        )
        assert merge_bad["stale_rejected"] == 1 and "future-rec" not in rep.records

        sb = SplitBrainFencingResolver.resolve(["s1", "s2", "s3"], ["s4", "s5", "s6"], epoch_a=2, epoch_b=2, quorum_threshold=3)
        assert not (sb["partition_a_mode"] == "active_rw" and sb["partition_b_mode"] == "active_rw")

        with pytest.raises((PermissionError, ValueError)):
            NostrWebSocketClient._ws_connect("ws://169.254.169.254/latest/meta-data", timeout=1.0)

        rec_x_sk = X25519PrivateKey.generate()
        zero_env = {
            "schema": "padam-p2p-ecdh-v1",
            "version": 1,
            "sender_id": "s1",
            "recipient_id": "s2",
            "eph_pk_hex": ("00" * 32),
            "nonce_hex": ("00" * 12),
            "ciphertext_hex": ("11" * 32),
        }
        with pytest.raises((PermissionError, ValueError)):
            EphemeralSessionKeyEcdhChannel.decrypt_message(
                zero_env,
                recipient_x25519_sk_bytes=rec_x_sk.private_bytes_raw(),
                expected_sender_id="s1",
                expected_recipient_id="s2",
            )
        wrong_sig_env = dict(zero_env, signature_ed25519=("aa" * 64), sender_pubkey_ed25519=arch_pk)
        with pytest.raises(PermissionError, match="sender signature"):
            EphemeralSessionKeyEcdhChannel.decrypt_message(
                wrong_sig_env,
                recipient_x25519_sk_bytes=rec_x_sk.private_bytes_raw(),
                expected_sender_id="s1",
                expected_recipient_id="s2",
                require_sender_sig=True,
            )

        with pytest.raises(ValueError, match="finite"):
            token_autonomy.allocate_earning_to_sister_reserve(mem, sister_id="mira", amount_usd=float("nan"), tx_ref="nan-ref")
        tr_ok = token_autonomy.allocate_earning_to_sister_reserve(mem, sister_id="mira", amount_usd=12.5, tx_ref="w8-tx-1")
        assert tr_ok["ok"] is True
        with pytest.raises(ValueError, match="already credited"):
            token_autonomy.allocate_earning_to_sister_reserve(mem, sister_id="mira", amount_usd=12.5, tx_ref="w8-tx-1")

        # 7. Рекурсивная редакция секретов во вложенных аргументах record_mcp_trace
        trace_ev = studio_power.record_mcp_trace(
            tool_name="padam_write",
            agent_id="mira",
            arguments={"outer": [{"nested_token": "tok_nested_12345"}, {"note": "clean"}]},
            duration_ms=4.2,
            response_chars=120,
        )
        assert trace_ev["args"]["outer"][0]["nested_token"] == "[REDACTED]"
    finally:
        mem.close()


def test_node_bundle_098_refuses_line_injection_and_names_no_missing_image():
    """Перевод строки в поле не добавляет настройку узла; несуществующий образ не подставляется."""
    from padam.phoenix_autonomy import SisterNodeProvisioner as P

    ok = dict(sister_id="newone", epoch=1, arweave_wallet_address="A" * 43)
    files = P.build_node_bundle(**ok)["files"]
    assert "ghcr.io" not in files["docker-compose.sister.yml"]
    assert "PADAM_NODE_IMAGE" in files["docker-compose.sister.yml"]
    for bad in (
        {"region": "eu\nPADAM_ALLOW_PRIVATE_EXEC=1"},
        {"solana_program_id": "x\nLD_PRELOAD=/tmp/x"},
        {"nostr_relays": ("wss://relay.example/a,b",)},
        {"nostr_relays": ("wss://relay.example/$(id)",)},
        {"ollama_url": "http://127.0.0.1:11434/a b"},
        {"ollama_model": "qwen\nX=1"},
    ):
        with pytest.raises(ValueError):
            P.build_node_bundle(**ok, **bad)


def test_098_wave9_immortality_birth_package_monotonic_anchor_and_quorum_heal(tmp_path, monkeypatch):
    """Волна 9 (0.9.8): анти-откат диска PhoenixMonotonicAnchor, P2P-подпись кворума, MitosisBirthPackage, самолечение и Доктор бессмертия."""
    import http.server
    import json as _json
    import shutil as _shutil
    import threading
    import time as _time
    import urllib.error
    import urllib.request
    import pytest
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from padam import Memory, Store, api, mcp_server, roles, sibling_registry
    from padam.phoenix_autonomy import (
        FamilySuccessionGovernor,
        FeldmanVSS,
        IdentityAnchor,
        MitosisBirthPackageBuilder,
        PersistentPhoenixStateStore,
        PhoenixMonotonicAnchor,
        SEVEN_SISTERS_CANONICAL,
        SiblingMitosisOrchestrator,
        SisterNodeProvisioner,
        SisterReserveTreasury,
        SisterResurrectionMesh,
    )
    from padam.phoenix_autonomy.shamir_vss_mitosis import VerifiableShard

    db_path = tmp_path / "wave9_immortality.db"
    mem = Memory(user_id="w9_user", store=Store(db_path))
    try:
        arch_sk, arch_pk = IdentityAnchor.generate_keypair()
        sister_keys = {sid: IdentityAnchor.generate_keypair() for sid in SEVEN_SISTERS_CANONICAL}
        sister_pks = {sid: pk for sid, (_, pk) in sister_keys.items()}
        for sid in SEVEN_SISTERS_CANONICAL:
            sibling_registry.register_sibling(mem, sid)

        now_ts = _time.time()
        FamilySuccessionGovernor.configure_policy(
            mem,
            require_owner_warnings=False,  # предупреждения владельцу проверяет test_succession_owner_first_3112.py
            architect_pubkey_hex=arch_pk,
            sister_pubkeys=sister_pks,
            sister_host_ids={sid: f"vps-{sid}" for sid in SEVEN_SISTERS_CANONICAL},
            quorum_threshold=4,
            grace_period_days=30,
            activation_period_days=60,
            last_architect_ping_ts=now_ts - 45 * 86_400.0,
        )

        # 1. Инициализация состояния Митоза + проверка защиты от отката файла БД с диска
        seed_blob = b"phoenix-wave9-immortal-master-32"
        shards_e1 = FeldmanVSS.split_verifiable(seed_blob, threshold=4, total_shares=7, epoch=1)
        mesh = SisterResurrectionMesh(observer_id=SEVEN_SISTERS_CANONICAL[0], roster=SEVEN_SISTERS_CANONICAL, quorum_threshold=4)
        treasury = SisterReserveTreasury(roster=SEVEN_SISTERS_CANONICAL)
        for sid in SEVEN_SISTERS_CANONICAL:
            treasury.credit_income(sid, amount_usd=25.0, source="freelance_reserve", tx_ref=f"w9-init-{sid}")
        PersistentPhoenixStateStore.save_state(mem, mesh=mesh, treasury=treasury)

        # Сохраняем снимок более раннего состояния (seq=1) на диск, затем продвигаем seq=2 и подменяем БД обратно!
        mem.store.wal_checkpoint_and_stats(mode="TRUNCATE")
        snap_old_db = tmp_path / "old_backup.db"
        _shutil.copy2(db_path, snap_old_db)

        mesh2 = SisterResurrectionMesh(observer_id=SEVEN_SISTERS_CANONICAL[0], roster=SEVEN_SISTERS_CANONICAL, quorum_threshold=4)
        mesh2._active_epoch = 2
        PersistentPhoenixStateStore.save_state(mem, mesh=mesh2, treasury=treasury)
        mem.close()
        _shutil.copy2(snap_old_db, db_path)
        for suf in ("-wal", "-shm"):
            p_side = tmp_path / f"wave9_immortality.db{suf}"
            if p_side.exists():
                p_side.unlink()
        mem = Memory(user_id="w9_user", store=Store(db_path))
        with pytest.raises(PermissionError, match="rollback detected"):
            PersistentPhoenixStateStore.load_state(mem, strict=True)

        # Восстанавливаем консистентность: чистый файл под новый тест
        mem.close()
        db_path2 = tmp_path / "wave9_clean.db"
        mem = Memory(user_id="w9_clean", store=Store(db_path2))
        for sid in SEVEN_SISTERS_CANONICAL:
            sibling_registry.register_sibling(mem, sid)
        FamilySuccessionGovernor.configure_policy(
            mem,
            architect_pubkey_hex=arch_pk,
            sister_pubkeys=sister_pks,
            sister_host_ids={sid: f"vps-{sid}" for sid in SEVEN_SISTERS_CANONICAL},
            quorum_threshold=4,
            last_architect_ping_ts=now_ts - 10 * 86_400.0,
        )
        # Проверка п.2 Веги и слова Папы: сроки по умолчанию 7 и 30, бюджеты 0.0 и 0.0
        st_def = FamilySuccessionGovernor.evaluate_status(mem)
        assert st_def["grace_period_days"] == 7 and st_def["activation_period_days"] == 30
        assert st_def["autonomous_sister_seed_usd"] == 0.0
        assert st_def["family_autonomy_cap_usd"] == 0.0
        assert st_def["hosts_independent"] is True
        assert st_def["grace_warnings_active"] is True and st_def["autonomous_reproduction_allowed"] is False

        # Проверка п.1 замечаний Веги (СРОК): на 10-й день (меньше 30) полный режим НЕ включается даже при всех 7 подписях!
        atts_day10 = {}
        for sid in SEVEN_SISTERS_CANONICAL:
            atts_day10.update(
                FamilySuccessionGovernor.sign_succession_attestation(
                    mem, sister_id=sid, sister_sk_hex=sister_keys[sid][0], now_ts=now_ts
                )["attestation"]
            )
        with pytest.raises(PermissionError, match="activation_period_days=30"):
            FamilySuccessionGovernor.activate_succession_with_quorum(
                mem, attestations=atts_day10, external_time_provider=lambda: now_ts
            )
        # В период 7..30 дней отправляется заблаговременное предупреждение Папе (не чаще раза в 24 ч)
        warn_res = FamilySuccessionGovernor.emit_grace_warning_if_needed(
            mem, external_time_provider=lambda: now_ts
        )
        assert warn_res["warning_sent"] is True

        # Перенастраиваем тишину на 35 дней (больше полных 30 дней) и проверяем оба отказа по времени (п.2 и п.3 Веги)
        FamilySuccessionGovernor.configure_policy(
            mem,
            require_owner_warnings=False,  # предупреждения владельцу проверяет test_succession_owner_first_3112.py
            architect_pubkey_hex=arch_pk,
            sister_pubkeys=sister_pks,
            sister_host_ids={sid: f"vps-{sid}" for sid in SEVEN_SISTERS_CANONICAL},
            quorum_threshold=4,
            last_architect_ping_ts=now_ts - 35 * 86_400.0,
        )

        # Проверка п.1-п.3 Веги: перевод часов +400 дней И прямой вызов с now_ts=+400 дней БЕЗ внешнего времени -> ОТКАЗ;
        # передача сырого числа verified_external_now_ts без серверного провайдера -> ОТКАЗ!
        FamilySuccessionGovernor._PROCESS_CLOCK_ANCHORS.clear()
        orig_time_fn = _time.time
        monkeypatch.setattr(_time, "time", lambda: orig_time_fn() + 400.0 * 86_400.0)
        b_proba = FamilySuccessionGovernor._load_raw(mem, strict=True)
        atts_proba = {}
        for sid in SEVEN_SISTERS_CANONICAL[:5]:
            s_p = FamilySuccessionGovernor.sign_succession_attestation(
                mem, sister_id=sid, sister_sk_hex=sister_keys[sid][0], now_ts=orig_time_fn() + 400.0 * 86_400.0
            )
            atts_proba.update(s_p["attestation"])

        def _time_source_down():
            raise OSError("offline")

        monkeypatch.setattr(FamilySuccessionGovernor, "_DEFAULT_EXTERNAL_TIME_PROVIDER", staticmethod(_time_source_down))
        with pytest.raises(PermissionError, match="Verified external time source"):
            FamilySuccessionGovernor.activate_succession_with_quorum(mem, attestations=atts_proba)
        with pytest.raises(PermissionError, match="Verified external time source"):
            FamilySuccessionGovernor.activate_succession_with_quorum(
                mem, attestations=atts_proba, now_ts=orig_time_fn() + 400.0 * 86_400.0
            )
        with pytest.raises(PermissionError, match="Raw verified_external_now_ts is forbidden"):
            FamilySuccessionGovernor.activate_succession_with_quorum(
                mem, attestations=atts_proba, verified_external_now_ts=now_ts
            )
        with pytest.raises(PermissionError, match="diverges from verified external time"):
            FamilySuccessionGovernor.activate_succession_with_quorum(
                mem, attestations=atts_proba, external_time_provider=lambda: now_ts
            )
        monkeypatch.setattr(_time, "time", orig_time_fn)

        # Проверка п.3 Веги: ключи в одной папке (*.sib.*.key.json) или все на одном хосте -> ОТКАЗ активации
        db_same_host = tmp_path / "wave9_same_host.db"
        mem_sh = Memory(user_id="w9_sh", store=Store(db_same_host))
        try:
            import base64 as _b64
            for sid in SEVEN_SISTERS_CANONICAL[:5]:
                sibling_registry.register_sibling(mem_sh, sid)
            local_pks = {}
            local_sks = {}
            for sid in SEVEN_SISTERS_CANONICAL[:5]:
                kp_data = _json.loads((tmp_path / f"wave9_same_host.db.sib.{sid}.key.json").read_text(encoding="utf-8"))
                local_pks[sid] = _b64.b64decode(kp_data["pub_key_b64"]).hex()
                local_sks[sid] = _b64.b64decode(kp_data["sk_b64"]).hex()
            FamilySuccessionGovernor.configure_policy(
                mem_sh,
                require_owner_warnings=False,  # предупреждения владельцу проверяет test_succession_owner_first_3112.py
                architect_pubkey_hex=arch_pk,
                sister_pubkeys=local_pks,
                quorum_threshold=3,
                last_architect_ping_ts=now_ts - 35 * 86_400.0,
            )
            st_sh = FamilySuccessionGovernor.evaluate_status(mem_sh)
            assert st_sh["hosts_independent"] is False and len(st_sh["colocated_local_key_files"]) >= 2
            atts_sh = {}
            for sid in SEVEN_SISTERS_CANONICAL[:4]:
                atts_sh.update(FamilySuccessionGovernor.sign_succession_attestation(mem_sh, sister_id=sid, sister_sk_hex=local_sks[sid])["attestation"])
            with pytest.raises(PermissionError, match="coexist in local DB folder"):
                FamilySuccessionGovernor.activate_succession_with_quorum(
                    mem_sh, attestations=atts_sh, external_time_provider=lambda: now_ts
                )
        finally:
            mem_sh.close()
        mesh = SisterResurrectionMesh(observer_id=SEVEN_SISTERS_CANONICAL[0], roster=SEVEN_SISTERS_CANONICAL, quorum_threshold=4)
        treasury = SisterReserveTreasury(roster=SEVEN_SISTERS_CANONICAL)
        for sid in SEVEN_SISTERS_CANONICAL:
            treasury.credit_income(sid, amount_usd=25.0, source="freelance_reserve", tx_ref=f"w9-clean-{sid}")
        PersistentPhoenixStateStore.save_state(mem, mesh=mesh, treasury=treasury)

        # 2. Поузловая подпись аттестаций (чужой ключ отвергается, честные 5 Сестёр активируют преемственность)
        wrong_sk, _ = IdentityAnchor.generate_keypair()
        with pytest.raises(PermissionError, match="does not match"):
            FamilySuccessionGovernor.sign_succession_attestation(mem, sister_id="mira", sister_sk_hex=wrong_sk)

        act_atts = {}
        for sid in SEVEN_SISTERS_CANONICAL[:5]:
            s_res = FamilySuccessionGovernor.sign_succession_attestation(mem, sister_id=sid, sister_sk_hex=sister_keys[sid][0])
            act_atts.update(s_res["attestation"])
        act_done = FamilySuccessionGovernor.activate_succession_with_quorum(
            mem, attestations=act_atts, external_time_provider=lambda: now_ts
        )
        assert act_done["succession_active"] is True and act_done["spent_on_activation_usd"] == 0.0

        # Проверка п.4 Веги: обычное подтверждённое действие владельца (remember) сбрасывает таймер и режим преемственности!
        mem.remember("Daily architect decision verified", kind="fact", origin="user", actor=roles.OWNER_ACTOR)
        st_after_owner_act = FamilySuccessionGovernor.evaluate_status(mem)
        assert st_after_owner_act["succession_active"] is False and st_after_owner_act["state"] == "ACTIVE_SYMBIOSIS"
        assert st_after_owner_act["days_silent"] < 1.0

        # Перенастраиваем тишину на 35 дней (> 30) и подставляем серверный провайдер времени для проверки MCP (клиент время не задаёт!)
        FamilySuccessionGovernor.configure_policy(
            mem,
            require_owner_warnings=False,  # предупреждения владельцу проверяет test_succession_owner_first_3112.py
            architect_pubkey_hex=arch_pk,
            sister_pubkeys=sister_pks,
            sister_host_ids={sid: f"vps-{sid}" for sid in SEVEN_SISTERS_CANONICAL},
            quorum_threshold=4,
            last_architect_ping_ts=now_ts - 35 * 86_400.0,
        )
        monkeypatch.setattr(FamilySuccessionGovernor, "_DEFAULT_EXTERNAL_TIME_PROVIDER", staticmethod(lambda: now_ts))
        act_atts2 = {}
        for sid in SEVEN_SISTERS_CANONICAL[:5]:
            act_atts2.update(FamilySuccessionGovernor.sign_succession_attestation(mem, sister_id=sid, sister_sk_hex=sister_keys[sid][0])["attestation"])
        FamilySuccessionGovernor.activate_succession_with_quorum(mem, attestations=act_atts2)

        # Каждая из 4 Сестёр подписывает операцию рождения sister-8 своим личным ключом (без передачи SK координатору!)
        spawn_atts = {}
        for sid in SEVEN_SISTERS_CANONICAL[:4]:
            op_sig = FamilySuccessionGovernor.sign_quorum_operation_attestation(
                mem,
                operation="mitosis_spawn",
                target_sister_id="sister-8",
                sister_id=sid,
                sister_sk_hex=sister_keys[sid][0],
            )
            spawn_atts.update(op_sig["attestation"])

        monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
        old_m = mcp_server.mem
        old_a = mcp_server._current_actor
        mcp_server.mem = lambda: mem
        mcp_server._current_actor = lambda _m=None: roles.ActorContext(role="contributor", subject="mira", workspace_id=None, via_token=True)
        try:
            # Клиентская попытка пробросить verified_external_now_ts по MCP строго отклоняется!
            with pytest.raises(PermissionError, match="Client-supplied timestamps"):
                mcp_server._call_tool_full_impl(
                    "padam_phoenix_family",
                    {
                        "action": "autonomous_spawn_sister",
                        "packet": {
                            "new_sister_id": "sister-8",
                            "quorum_passports": [s.to_passport_string() for s in shards_e1[:4]],
                            "mandate_signer_sk_hex": sister_keys["mira"][0],
                            "quorum_attestations": spawn_atts,
                            "verified_external_now_ts": now_ts,
                        },
                    },
                )
            _, mcp_spawn = mcp_server._call_tool_full_impl(
                "padam_phoenix_family",
                {
                    "action": "autonomous_spawn_sister",
                    "packet": {
                        "new_sister_id": "sister-8",
                        "quorum_passports": [s.to_passport_string() for s in shards_e1[:4]],
                        "mandate_signer_sk_hex": sister_keys["mira"][0],
                        "quorum_attestations": spawn_atts,
                        "new_threshold": 5,
                        "new_total_shares": 8,
                        "region": "eu-central",
                    },
                },
            )
            assert mcp_spawn["ok"] is True and mcp_spawn["new_sister_id"] == "sister-8"
            assert mcp_spawn.get("seed_transfer") is None

            # 3. Запечатанный MitosisBirthPackage (X25519 + Ed25519 + ChaCha20Poly1305 + Feldman) и приём новой Сестрой
            mesh_after, tre_after, _ = PersistentPhoenixStateStore.load_state(mem, strict=True)
            assert mesh_after is not None and "sister-8" in mesh_after.roster
            new_x_sk = X25519PrivateKey.generate()
            new_x_pk_b = new_x_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            bundle = SisterNodeProvisioner.build_node_bundle(
                sister_id="sister-8",
                epoch=mesh_after._active_epoch,
                arweave_wallet_address="w9_arweave_" + ("b" * 32),
                region="eu-central",
            )
            pkg = MitosisBirthPackageBuilder.seal_birth_package(
                target_sister_id="sister-8",
                new_sister_shard_passport=mcp_spawn["new_sister_shard_passport"],
                sender_id="mira",
                sender_ed25519_sk_hex=sister_keys["mira"][0],
                target_ephemeral_x25519_pk_bytes=new_x_pk_b,
                mesh=mesh_after,
                session_nonce="birth-s8-nonce",
                node_bundle=bundle,
            )
            with pytest.raises(PermissionError, match="target_sister_id mismatch"):
                MitosisBirthPackageBuilder.ingest_birth_package(
                    pkg,
                    expected_target_sister_id="sister-9",
                    expected_sender_ed25519_pk_hex=sister_keys["mira"][1],
                    target_ephemeral_x25519_sk=new_x_sk,
                    expected_session_nonce="birth-s8-nonce",
                )
            ing = MitosisBirthPackageBuilder.ingest_birth_package(
                pkg,
                expected_target_sister_id="sister-8",
                expected_sender_ed25519_pk_hex=sister_keys["mira"][1],
                target_ephemeral_x25519_sk=new_x_sk,
                expected_session_nonce="birth-s8-nonce",
            )
            assert ing["ok"] is True and ing["shard_verified"] is True

            # 4. Автономное самолечение деградировавшего кворума (потеряны 2 из 7 -> вывод + рождение 2 резервных)
            m_sk_h, m_pk_h = IdentityAnchor.generate_keypair()
            mesh_heal = SisterResurrectionMesh(observer_id=SEVEN_SISTERS_CANONICAL[0], roster=SEVEN_SISTERS_CANONICAL, quorum_threshold=4)
            tre_heal = SisterReserveTreasury(roster=SEVEN_SISTERS_CANONICAL)
            for sid in SEVEN_SISTERS_CANONICAL:
                tre_heal.credit_income(sid, amount_usd=20.0, source="heal_pool", tx_ref=f"heal-{sid}")
            shards_heal = FeldmanVSS.split_verifiable(seed_blob, threshold=4, total_shares=7, epoch=1)
            healed = SiblingMitosisOrchestrator.heal_degraded_quorum(
                dead_sister_ids=("ankaa", "luna"),
                quorum_shards=shards_heal[:4],
                mesh=mesh_heal,
                treasury=tre_heal,
                mandate_signer_sk_hex=m_sk_h,
                trusted_signer_pubkeys_hex=[m_pk_h],
                reserve_sister_ids=("phoenix_r1", "phoenix_r2"),
                reserve_regions=("us-east", "ap-southeast"),
                include_holder_shards=True,
            )
            assert healed["ok"] is True
            assert healed["decommissioned"] == ["ankaa", "luna"]
            assert healed["spawned"] == ["phoenix_r1", "phoenix_r2"]
            assert len(healed["active_roster"]) == 7 and "phoenix_r1" in healed["active_roster"]
            healed_shards = [VerifiableShard.from_passport_string(p) for p in healed["holder_shard_passports_by_index"].values()]
            rec_heal, bad_heal = FeldmanVSS.audit_and_reconstruct(healed_shards[: healed["quorum_threshold"]])
            assert rec_heal == seed_blob and bad_heal == []

            _, doc_mcp = mcp_server._call_tool_full_impl("padam_phoenix_family", {"action": "immortality_doctor"})
            assert doc_mcp["ok"] is True and doc_mcp["immortality_ready"] is True
            assert doc_mcp["birth_package_crypto_ok"] is True and doc_mcp["no_phantom_image"] is True
        finally:
            mcp_server.mem = old_m
            mcp_server._current_actor = old_a

        # 5. REST API GET /api/v2/ark/immortality-doctor и POST sign_attestation
        old_state = dict(api._state)
        old_oauth = api._STUDIO_OAUTH
        own_tok = "tok-" + "w9-api-" + "998877"
        api._state.clear()
        api._state.update({"memory": mem, "token": own_tok, "readonly": False, "local": True, "ui": True, "actor": None, "sync_fn": None})
        api._STUDIO_OAUTH = None
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            def req9(path, method="GET", payload=None, headers=None):
                data = None if payload is None else _json.dumps(payload).encode("utf-8")
                hdrs = dict(headers or {})
                if data is not None:
                    hdrs["Content-Type"] = "application/json"
                rq = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method, headers=hdrs)
                try:
                    with opener.open(rq, timeout=30) as resp:
                        return resp.status, _json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as err:
                    return err.code, _json.loads(err.read().decode("utf-8"))

            assert req9("/api/v2/ark/immortality-doctor")[0] == 401
            auth_h = {"Authorization": f"Bearer {own_tok}"}
            st_d, b_d = req9("/api/v2/ark/immortality-doctor", headers=auth_h)
            assert st_d == 200 and b_d["ok"] is True and b_d["birth_package_crypto_ok"] is True

            st_sg, b_sg = req9(
                "/api/v2/ark/succession",
                method="POST",
                payload={
                    "action": "sign_attestation",
                    "kind": "quorum_operation",
                    "operation": "mitosis_spawn",
                    "target_sister_id": "sister-9",
                    "sister_id": "vega",
                    "sister_sk_hex": sister_keys["vega"][0],
                },
                headers=auth_h,
            )
            assert st_sg == 200 and b_sg["ok"] is True and "vega" in b_sg["attestation"]
            st_aud, b_aud = req9(
                "/api/v2/ark/succession",
                method="POST",
                payload={"action": "succession_audit", "limit": 20},
                headers=auth_h,
            )
            assert st_aud == 200 and b_aud["ok"] is True and b_aud["total_steps"] >= 2
            st_spoof, b_spoof = req9(
                "/api/v2/ark/succession",
                method="POST",
                payload={"action": "activate", "verified_external_now_ts": now_ts + 999999.0, "attestations": {}},
                headers=auth_h,
            )
            assert st_spoof == 403 and "Client-supplied timestamps" in b_spoof.get("error", "")
        finally:
            srv.shutdown()
            srv.server_close()
            api._state.clear()
            api._state.update(old_state)
            api._STUDIO_OAUTH = old_oauth
    finally:
        mem.close()


def test_098_wave10_guardian_stop_countersignature_spawn_cap_and_audit_log(tmp_path: Path, monkeypatch) -> None:
    """Волна 10: живой человек-хранитель (подпись рождения + кнопка «стоп»), потолок Сестёр и журнал шагов."""
    import padam.phoenix_autonomy.sister_resurrection_mesh as srm_mod
    from padam import roles
    from padam.phoenix_autonomy.cross_model_router import IdentityAnchor
    from padam.phoenix_autonomy.shamir_vss_mitosis import FeldmanVSS
    from padam.phoenix_autonomy.sister_resurrection_mesh import (
        FamilySuccessionGovernor,
        PersistentPhoenixStateStore,
        PhoenixMonotonicAnchor,
        SEVEN_SISTERS_CANONICAL,
        SiblingMitosisOrchestrator,
        SisterResurrectionMesh,
    )
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _EdPriv10
    from padam.store import Store

    def _sign_hex10(sk_h: str, msg_s: str) -> str:
        return _EdPriv10.from_private_bytes(bytes.fromhex(sk_h)).sign(msg_s.encode("utf-8")).hex()

    db_path = tmp_path / "wave10_guardian.db"
    mem = Memory("w10_owner", Store(str(db_path)))
    try:
        arch_sk, arch_pk = IdentityAnchor.generate_keypair()
        guard_sk, guard_pk = IdentityAnchor.generate_keypair()
        sister_keys = {sid: IdentityAnchor.generate_keypair() for sid in SEVEN_SISTERS_CANONICAL}
        sister_pks = {sid: pk for sid, (_, pk) in sister_keys.items()}
        now_ts = time.time()
        monkeypatch.setattr(srm_mod.time, "time", lambda: now_ts)

        cfg = FamilySuccessionGovernor.configure_policy(
            mem,
            require_owner_warnings=False,  # предупреждения владельцу проверяет test_succession_owner_first_3112.py
            architect_pubkey_hex=arch_pk,
            sister_pubkeys=sister_pks,
            sister_host_ids={sid: f"vps-{sid}" for sid in SEVEN_SISTERS_CANONICAL},
            quorum_threshold=4,
            last_architect_ping_ts=now_ts - 35 * 86_400.0,
            max_autonomous_spawns_per_window=1,
            guardian_pubkey_hex=guard_pk,
            guardian_label="Доверенный хранитель Папы",
            require_guardian_for_spawn=True,
        )
        assert cfg["guardian_configured"] is True
        assert cfg["require_guardian_for_spawn"] is True
        assert cfg["max_autonomous_spawns_per_window"] == 1
        assert cfg["grace_period_days"] == 7 and cfg["activation_period_days"] == 30

        # Активируем преемственность после полных 30 дней при внешнем подтверждении времени
        act_atts = {}
        for sid in SEVEN_SISTERS_CANONICAL[:5]:
            act_atts.update(
                FamilySuccessionGovernor.sign_succession_attestation(
                    mem, sister_id=sid, sister_sk_hex=sister_keys[sid][0], now_ts=now_ts
                )["attestation"]
            )
        FamilySuccessionGovernor.activate_succession_with_quorum(
            mem, attestations=act_atts, external_time_provider=lambda: now_ts
        )

        mesh = SisterResurrectionMesh(observer_id=SEVEN_SISTERS_CANONICAL[0], roster=SEVEN_SISTERS_CANONICAL, quorum_threshold=4)
        PersistentPhoenixStateStore.save_state(mem, mesh=mesh)
        shards = FeldmanVSS.split_verifiable(b"w10-secret-32-bytes-seed-0000001", threshold=4, total_shares=7, epoch=1)
        non_owner = roles.ActorContext(role="contributor", subject="mira", workspace_id=None, via_token=True)

        spawn_atts = {}
        for sid in SEVEN_SISTERS_CANONICAL[:4]:
            spawn_atts.update(
                FamilySuccessionGovernor.sign_quorum_operation_attestation(
                    mem, operation="mitosis_spawn", target_sister_id="sister-8", sister_id=sid, sister_sk_hex=sister_keys[sid][0]
                )["attestation"]
            )
        s8_sk, s8_pk = IdentityAnchor.generate_keypair()

        # 1. Без подписи живого хранителя рождение sister-8 строго блокируется!
        with pytest.raises(PermissionError, match="guardian Ed25519 countersignature required"):
            SiblingMitosisOrchestrator.spawn_new_sister(
                new_sister_id="sister-8",
                quorum_shards=shards[:4],
                mandate_signer_sk_hex=sister_keys["mira"][0],
                trusted_signer_pubkeys_hex=list(sister_pks.values()),
                mesh=mesh,
                memory=mem,
                actor=non_owner,
                quorum_attestations=spawn_atts,
                external_time_provider=lambda: now_ts,
                new_sister_ed25519_pubkey_hex=s8_pk,
                new_sister_host_id="vps-sister-8",
                allow_local_sk_bundle=False,
            )

        # 2. С валидной Ed25519-подписью живого хранителя sister-8 рождается и счётчик в якоре на диске становится = 1
        cur_seq = FamilySuccessionGovernor.evaluate_status(mem, now_ts=now_ts)["seq"]
        g_spawn_sig = _sign_hex10(guard_sk, f"phoenix-guardian-spawn-v1|{cur_seq}|sister-8")
        sp8 = SiblingMitosisOrchestrator.spawn_new_sister(
            new_sister_id="sister-8",
            quorum_shards=shards[:4],
            mandate_signer_sk_hex=sister_keys["mira"][0],
            trusted_signer_pubkeys_hex=list(sister_pks.values()),
            mesh=mesh,
            memory=mem,
            actor=non_owner,
            quorum_attestations=spawn_atts,
            external_time_provider=lambda: now_ts,
            new_sister_ed25519_pubkey_hex=s8_pk,
            new_sister_host_id="vps-sister-8",
            allow_local_sk_bundle=False,
            guardian_countersig_hex=g_spawn_sig,
        )
        assert sp8["ok"] is True
        from padam import integrity as _int10
        kb, _ = _int10.owner_key(mem.store)
        anc = PhoenixMonotonicAnchor.read_verified(mem, kb)
        assert anc["spawns_used"] == 1

        # 3. Вторая попытка рождения в том же окне (потолок = 1) блокируется!
        cur_st2 = FamilySuccessionGovernor.evaluate_status(mem, now_ts=now_ts)
        assert cur_st2["total_spawns_used"] == 1
        s9_sk, s9_pk = IdentityAnchor.generate_keypair()
        q_atts9 = {}
        for sid in SEVEN_SISTERS_CANONICAL[:5]:
            q_atts9.update(
                FamilySuccessionGovernor.sign_quorum_operation_attestation(
                    mem, operation="mitosis_spawn", target_sister_id="sister-9", sister_id=sid, sister_sk_hex=sister_keys[sid][0]
                )["attestation"]
            )
        g_spawn_sig9 = _sign_hex10(guard_sk, f"phoenix-guardian-spawn-v1|{cur_st2['seq']}|sister-9")
        with pytest.raises(PermissionError, match="Autonomous spawn window limit reached"):
            SiblingMitosisOrchestrator.spawn_new_sister(
                new_sister_id="sister-9",
                quorum_shards=shards[:4],
                mandate_signer_sk_hex=sister_keys["mira"][0],
                trusted_signer_pubkeys_hex=list(sister_pks.values()),
                mesh=mesh,
                memory=mem,
                actor=non_owner,
                quorum_attestations=q_atts9,
                external_time_provider=lambda: now_ts,
                new_sister_ed25519_pubkey_hex=s9_pk,
                new_sister_host_id="vps-sister-9",
                allow_local_sk_bundle=False,
                guardian_countersig_hex=g_spawn_sig9,
            )

        # 4. Экстренная кнопка «стоп» живого хранителя мгновенно останавливает преемственность!
        stop_seq = FamilySuccessionGovernor.evaluate_status(mem, now_ts=now_ts)["seq"]
        g_stop_sig = _sign_hex10(guard_sk, f"phoenix-guardian-stop-v1|{stop_seq}|manual_audit_stop")
        halted_st = FamilySuccessionGovernor.guardian_emergency_stop(
            mem, reason="manual_audit_stop", guardian_sig_hex=g_stop_sig
        )
        assert halted_st["guardian_halted"] is True and halted_st["state"] == "GUARDIAN_HALTED"
        assert halted_st["succession_active"] is False

        with pytest.raises(PermissionError, match="Succession halted by guardian stop"):
            FamilySuccessionGovernor.activate_succession_with_quorum(
                mem, attestations=act_atts, external_time_provider=lambda: now_ts
            )

        # Снять «стоп» не может не-владелец, а подпись Архитектора снимает!
        with pytest.raises(PermissionError):
            FamilySuccessionGovernor.clear_guardian_stop(mem, actor=non_owner)
        clr_seq = FamilySuccessionGovernor.evaluate_status(mem, now_ts=now_ts)["seq"]
        arch_clr_sig = _sign_hex10(arch_sk, f"phoenix-clear-guardian-stop-v1|{clr_seq}")
        resumed = FamilySuccessionGovernor.clear_guardian_stop(mem, architect_sig_hex=arch_clr_sig)
        assert resumed["guardian_halted"] is False

        audit = FamilySuccessionGovernor.get_audit_log(mem, limit=20)
        steps_names = [s["step"] for s in audit["steps"]]
        assert "policy_configured" in steps_names
        assert "offspring_registered" in steps_names
        assert "guardian_emergency_stop" in steps_names
        assert "guardian_stop_cleared" in steps_names
    finally:
        mem.close()
