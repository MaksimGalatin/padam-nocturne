# -*- coding: utf-8 -*-
"""Тесты оффлайн-генератора кошельков (5 сетей), Clickwrap-согласия и инвойсов комиссии CODE (22.11.2026)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import pytest

from padam import agentic_shield, family_admin, freelance_autonomy, terms_gate, wallet_keygen
from padam.api import make_studio_server
from padam.memory import Memory
from padam.store import Store


def _http_json(url: str, *, token: str | None = None, payload: dict | None = None) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers=headers, method=("POST" if payload is not None else "GET"),
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8") or "{}")


def test_offline_wallet_keygen_5_networks_and_binding(tmp_path: Path):
    assert wallet_keygen.keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    mem = Memory(user_id="wal_gen_u", store=Store(tmp_path / "wal.db"))
    try:
        conn_res = freelance_autonomy.connect_exchange_account(
            mem, platform="upwork_api", mode="oauth_api", oauth_token="tok-upwork-demo-001", account_label="MyUpwork",
        )
        assert conn_res["ok"] is True
        for net in ("SOLANA", "USDT_TRC20", "EVM", "BITCOIN", "ARWEAVE"):
            res = family_admin.generate_offline_wallet(
                mem, network=net, label=f"Gen {net}", is_primary=True, bind_to_exchanges=True,
            )
            assert res["ok"] is True
            assert res["network"] == net
            assert res["one_time_secret"]
            v = family_admin.validate_wallet_address(net, res["address"])
            assert v["address"] == res["address"]
            assert "upwork_api" in res["bound_exchanges"]

        # Приватные ключи никогда не утекают в list_wallets, а лежат зашифрованными в БД
        listed = family_admin.list_wallets(mem)
        assert len(listed) == 5
        assert all("one_time_secret" not in w for w in listed)
        sec_rows = mem.store.conn.execute("SELECT secret_enc FROM owner_wallet_secrets").fetchall()
        assert len(sec_rows) == 5
        assert all(str(r["secret_enc"]).startswith("k1:") for r in sec_rows)

        # Последний сгенерированный кошелёк привязан к настройкам выплат и к белому списку Shield
        prefs = freelance_autonomy.get_freelance_prefs(mem)
        assert prefs["payout_wallet_network"] == "ARWEAVE"
        assert prefs["payout_wallet_address"]
        st = agentic_shield.get_shield_status(mem)
        wl_vals = [x.get("value") for x in st.get("allowlist", [])]
        assert prefs["payout_wallet_address"] in wl_vals
    finally:
        mem.close()


def test_terms_clickwrap_cli_setup_and_api_enforcement(tmp_path: Path):
    mem = Memory(user_id="terms_u", store=Store(tmp_path / "terms.db"))
    try:
        assert terms_gate.terms_status(mem)["accepted"] is False
        with pytest.raises(PermissionError):
            terms_gate.require_terms_accepted(mem)
        with pytest.raises(ValueError):
            terms_gate.accept_terms(mem, accept_license=True, accept_commission=False, accept_no_bypass=True)

        # CLI setup без --accept-terms должен отказать в записи конфигов!
        db_cli = tmp_path / "cli_terms.db"
        repo_root = Path(__file__).resolve().parents[1]
        proj = tmp_path / "proj"
        proj.mkdir()
        without_consent = {k: v for k, v in os.environ.items() if k != "PADAM_ACCEPT_LICENSE_SHA256"}
        r_no = subprocess.run(
            [sys.executable, "-m", "padam", "--db", str(db_cli), "setup", "--client", "claude_code", "--project-dir", str(proj)], env=without_consent,
            cwd=str(repo_root), stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
        )
        assert r_no.returncode == 2
        assert "terms_acceptance_required" in r_no.stdout
        assert not (proj / ".mcp.json").exists()

        # С --accept-terms установка разрешается и квитанция пишется в БД
        r_yes = subprocess.run(
            [sys.executable, "-m", "padam", "--db", str(db_cli), "setup", "--client", "claude_code", "--project-dir", str(proj), "--accept-terms"],
            cwd=str(repo_root), capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
        )
        assert r_yes.returncode == 0, r_yes.stderr
        assert (proj / ".mcp.json").is_file()
        m_cli = Memory(user_id="default", store=Store(db_cli))
        try:
            assert terms_gate.terms_status(m_cli)["accepted"] is True
        finally:
            m_cli.close()
    finally:
        mem.close()


def test_code_fee_invoice_autosplit_and_arrears_tamper_guard(tmp_path: Path, monkeypatch):
    # Просрочка блокирует работу, только когда есть адрес, на который комиссию можно заплатить.
    monkeypatch.setenv("PADAM_TREASURY_SOLANA_WALLET", "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin")
    mem = Memory(user_id="fee_inv_u", store=Store(tmp_path / "fee.db"))
    try:
        # 1. Наш канал (aifafocus_mcp) -> автоматический сплит settled
        ev_auto = freelance_autonomy.evaluate_and_ingest_job(
            mem,
            platform="aifafocus_mcp",
            title="Direct Site Audit",
            brief="Audit website",
            budget_usdt=200.0,
            work_mode="autopilot",
        )
        set_auto = freelance_autonomy.settle_paid_order(mem, ev_auto["order_id"], paid_usdt=200.0)
        assert set_auto["code_fee_invoice"]["settlement_rail"] == "auto_split"
        assert set_auto["code_fee_invoice"]["status"] == "auto_split_settled"
        assert set_auto["code_fee_invoice"]["fee_usdt"] == 40.0  # 20% autopilot
        assert freelance_autonomy.fee_arrears_guard(mem)["blocked"] is False

        # 2. Внешняя биржа (upwork_api) -> счёт invoice_due; при просрочке (>14д) блокирует автопилот!
        ev_ext = freelance_autonomy.evaluate_and_ingest_job(
            mem,
            platform="upwork_api",
            title="External React Dashboard",
            brief="Build React app",
            budget_usdt=400.0,
            work_mode="assisted",
        )
        t_start = 1_700_000_000.0
        set_ext = freelance_autonomy.settle_paid_order(mem, ev_ext["order_id"], paid_usdt=400.0, now_ts=t_start)
        inv_id = set_ext["code_fee_invoice"]["invoice_id"]
        assert set_ext["code_fee_invoice"]["status"] == "invoice_due"
        assert set_ext["code_fee_invoice"]["fee_usdt"] == 60.0  # 15% assisted

        # Через 15 дней без погашения срабатывает fee_arrears_guard и блокирует автопилот
        guard_late = freelance_autonomy.fee_arrears_guard(mem, now_ts=t_start + 15 * 86400)
        assert guard_late["blocked"] is True
        assert guard_late["overdue_count"] == 1

        # Активируем автопилот на старых просроченных записях — цикл должен отказаться с code_fee_settlement_required
        mem.store.conn.execute("UPDATE ark_code_fee_invoice SET due_ts = 100.0 WHERE invoice_id = ?", (inv_id,))
        mem.store.conn.commit()
        freelance_autonomy.set_autopilot_state(mem, running=True)
        cyc = freelance_autonomy.run_autopilot_cycle(mem)
        assert cyc["ok"] is False and cyc["reason"] == "code_fee_settlement_required"

        # Погашаем счёт -> блокировка снимается
        freelance_autonomy.mark_code_fee_paid(mem, inv_id, tx_ref="soltx-verified-001")
        assert freelance_autonomy.fee_arrears_guard(mem)["blocked"] is False

        # Подмена адреса казны в таблице мгновенно ловится HMAC/treasury проверкой!
        mem.store.conn.execute("UPDATE ark_code_fee_invoice SET treasury_wallet = 'FakeAttackerWallet111' WHERE invoice_id = ?", (inv_id,))
        mem.store.conn.commit()
        guard_tamper = freelance_autonomy.fee_arrears_guard(mem)
        assert guard_tamper["blocked"] is True
        assert inv_id in guard_tamper["tampered_invoices"]
    finally:
        mem.close()


@pytest.mark.consent_window
def test_studio_terms_and_offline_wallet_gen_playwright(tmp_path: Path):
    """09.12.2026, Р5: при первом запуске Студия закрыта окном с полным текстом Лицензии; галочки открываются
    только после прокрутки до конца; квитанция хранит способ, факт прокрутки, хеш показанного текста и время."""
    pw = pytest.importorskip("playwright.sync_api")
    mem = Memory(user_id="ui_wal_terms_u", store=Store(tmp_path / "ui_wt.db"))
    srv = None
    t_srv = None
    try:
        srv, url = make_studio_server(mem, port=0)
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        with pw.sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            js_errs: list[str] = []
            page.on("pageerror", lambda e: js_errs.append(str(e)))
            page.goto(url, wait_until="networkidle")

            # Окно согласия видно сразу и закрывает Студию; галочки и кнопка выключены до прокрутки
            page.wait_for_selector("#consent-modal:not([hidden])", timeout=15000)
            assert page.inner_text("#consent-license-txt").startswith("PADAM LICENSE 1.3")
            for sel in ("#consent-chk-license", "#consent-chk-commission", "#consent-chk-nobypass", "#consent-accept-btn"):
                assert page.is_disabled(sel), sel

            # «Не принимаю» — Студия остаётся закрытой, согласия нет
            page.click("#consent-decline-btn")
            assert page.inner_text("#consent-status-out").strip()
            assert terms_gate.terms_status(mem)["accepted"] is False

            # Сервер тоже не примет «прочитано» без прокрутки до конца
            with pytest.raises(ValueError):
                terms_gate.accept_terms(mem, accept_license=True, accept_commission=True, accept_no_bypass=True,
                                        read_proof={"via": "studio_window", "scrolled_to_end": False})

            # Прокрутка колесом мыши, как у человека, пока галочки не станут доступны
            page.hover("#consent-license-txt")
            for _ in range(400):
                if not page.is_disabled("#consent-chk-license"):
                    break
                page.mouse.wheel(0, 900)
                page.wait_for_timeout(20)
            assert not page.is_disabled("#consent-chk-license")
            assert "100" in page.inner_text("#consent-progress-out")
            assert page.is_disabled("#consent-accept-btn")
            page.check("#consent-chk-license")
            page.check("#consent-chk-commission")
            assert page.is_disabled("#consent-accept-btn")
            page.check("#consent-chk-nobypass")
            with page.expect_response("**/api/v2/ark/terms", timeout=15000) as r_terms:
                page.click("#consent-accept-btn")
            assert r_terms.value.status == 200
            page.wait_for_selector("#consent-modal", state="hidden", timeout=15000)
            st = terms_gate.terms_status(mem)
            assert st["accepted"] is True and st["signature_verified"] is True
            rp = st["read_proof"]
            assert rp["via"] == "studio_window" and rp["scrolled_to_end"] is True
            assert rp["license_sha256"] == terms_gate.LICENSE_SHA256
            assert rp["read_seconds"] >= 0

            # Во вкладке Заработка соглашение показано принятым
            page.click("#tab-earning")
            page.wait_for_selector("#earn-terms-box", timeout=15000)
            page.wait_for_function("() => document.querySelector('#terms-chk-license').checked", timeout=15000)

            # Генерируем оффлайн USDT_TRC20 кошелёк прямо в браузере и видим разовый секрет + карточку
            page.select_option("#wal-earn-net", "USDT_TRC20")
            page.fill("#wal-earn-lbl", "My Safe TRON")
            with page.expect_response("**/api/v2/wallets", timeout=15000) as r_wal:
                page.click("#wal-earn-gen-btn")
            assert r_wal.value.status == 200
            page.wait_for_function(
                "() => !document.querySelector('#wal-earn-secret-out').hidden && document.querySelector('#wal-earn-secret-out').textContent.includes('USDT_TRC20')",
                timeout=15000,
            )
            page.wait_for_function(
                "() => document.querySelector('#wal-earn-list').textContent.includes('My Safe TRON')",
                timeout=15000,
            )
            assert js_errs == []
            page.close()
            browser.close()
    finally:
        if srv:
            srv.shutdown()
            srv.server_close()
        if t_srv:
            t_srv.join(timeout=2)
        time.sleep(0.1)
        mem.close()


def test_wallet_key_can_be_shown_again_only_to_the_owner(tmp_path: Path):
    """25.12.2026: ключ лежал зашифрованным, а показать его второй раз было нечем."""
    import pytest

    from padam import keyvault, roles
    mem = Memory(user_id="wal_show", store=Store(tmp_path / "w.db"))
    try:
        созданные = {n: family_admin.generate_offline_wallet(mem, network=n) for n in ("SOLANA", "USDT_TRC20", "EVM", "BITCOIN")}
        for r in созданные.values():
            assert family_admin.reveal_wallet_secret(mem, r["wallet_id"])["one_time_secret"] == r["one_time_secret"]
        sol = созданные["SOLANA"]
        assert all(w["key_held"] for w in family_admin.list_wallets(mem))
        чужой = family_admin.add_wallet(mem, network="SOLANA", address="11111111111111111111111111111112")
        assert not next(w for w in family_admin.list_wallets(mem) if w["id"] == чужой["wallet_id"])["key_held"]
        with pytest.raises(ValueError):
            family_admin.reveal_wallet_secret(mem, чужой["wallet_id"])
        агент = roles.ActorContext(subject="agent", role="contributor", workspace_id="ws")
        with pytest.raises(PermissionError):
            family_admin.reveal_wallet_secret(mem, sol["wallet_id"], actor=агент)

        keyvault.enable(mem, "пароль ключей 1")
        новый = family_admin.generate_offline_wallet(mem, network="EVM", label="под паролем")
        for r in (sol, новый):
            with pytest.raises(keyvault.Locked):
                family_admin.reveal_wallet_secret(mem, r["wallet_id"])            # хранилище открыто, но пароль нужен заново
            with pytest.raises(keyvault.WrongPassphrase):
                family_admin.reveal_wallet_secret(mem, r["wallet_id"], passphrase="не тот")
            assert family_admin.reveal_wallet_secret(mem, r["wallet_id"], passphrase="пароль ключей 1")["one_time_secret"] == r["one_time_secret"]
        след = mem.store.query("SELECT details FROM ark_audit_chain WHERE action = 'owner_wallet_secret_shown'")
        assert len(след) == 6 and not any(r["one_time_secret"] in str(x["details"]) for x in след for r in созданные.values())
    finally:
        mem.close()


def test_agents_have_no_way_to_ask_for_a_wallet_key():
    import padam.mcp_server as srv
    текст = Path(srv.__file__).read_text(encoding="utf-8")
    assert "reveal_wallet_secret" not in текст and "wallet-key" not in текст
