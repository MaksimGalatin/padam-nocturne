from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import urllib.request

import pytest

from padam import (
    api,
    browser_session,
    digital_stores,
    freelance_autonomy,
    mcp_server,
    platform_wizard,
)
from padam.memory import Memory
from padam.store import Store
from tests.test_digital_stores_stage1_1811 import _start_mock_stores_server


def _mem(tmp_path: Path, name: str = "e2e_sites.db") -> Memory:
    m = Memory(user_id="owner_sites", store=Store(str(tmp_path / name)))
    m.remember("WCAG 2.2 AA audits, Next.js AI websites, Fetch.ai uAgents", kind="fact")
    return m


def test_six_autopilot_sites_readiness_stores_delivery_and_localhost_sync(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PADAM_FREELANCE_ALLOW_LOCALHOST", "1")
    monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
    srv_mock, base, _ = _start_mock_stores_server()
    mem = _mem(tmp_path)
    prev_mem = mcp_server._memory
    mcp_server._memory = mem
    try:
        # 1. Пока ни одна из 6 площадок автопилота не подключена
        r0 = platform_wizard.autopilot_readiness_summary(mem)
        assert r0["autopilot_platforms_total"] == 6
        assert r0["autopilot_connected_count"] == 0
        assert r0["autopilot_ready_count"] == 0

        # Попытка диспетчера для неподключённой витрины честно просит подключить API-ключ
        platform_wizard.set_platform_autopilot(mem, platform_id="gumroad", autopilot_enabled=True, min_pause_s=0.0)
        no_key = platform_wizard.dispatch_platform_autopilot_action(mem, platform_id="gumroad", title="Test job", brief="Test brief", budget_usdt=19.0)
        assert no_key["ok"] is False and no_key["sent"] is False
        assert no_key["status"] == "store_api_key_required"

        # 2. Засеваем стартовые черновики (есть gumroad/lemonsqueezy/whop со ссылками delivery_url)
        digital_stores.seed_starter_product_drafts(mem)

        # Подключаем 4 витрины с mock API + webhook endpoint path
        st_ls = digital_stores.connect_and_verify_store(
            mem, store_type="lemonsqueezy", api_key="ls_secret_key", api_base_url=f"{base}/ls",
            webhook_secret="ls_wh_sec", allow_localhost=True,
        )["store"]
        st_gum = digital_stores.connect_and_verify_store(
            mem, store_type="gumroad", api_key="gr_secret_key", api_base_url=f"{base}/gr",
            seller_id="seller-gum-1", allow_localhost=True,
        )["store"]
        st_ph = digital_stores.connect_and_verify_store(
            mem, store_type="payhip", api_key="ph_secret_key", api_base_url=f"{base}/ph",
            allow_localhost=True,
        )["store"]
        st_wh = digital_stores.connect_and_verify_store(
            mem, store_type="whop", api_key="wh_secret_key", api_base_url=f"{base}/wh",
            webhook_secret="ws_test_whop_secret_123456", allow_localhost=True,
        )["store"]
        st_sf = digital_stores.connect_and_verify_store(
            mem, store_type="sellfy", api_key="sf_secret_key", api_base_url=f"{base}/sf",
            allow_localhost=True,
        )["store"]

        assert "/api/v2/ark/stores/webhook?store_type=lemonsqueezy" in st_ls["webhook_endpoint_path"]
        assert "/api/v2/ark/stores/webhook?store_type=whop" in st_wh["webhook_endpoint_path"]
        assert st_ph["store_account_id"] and st_sf["store_account_id"]

        # 3. Проверяем dispatch с allow_localhost=True для Gumroad (синхронизирует продажи и подбирает delivery_url)
        res_gum = platform_wizard.dispatch_platform_autopilot_action(
            mem, platform_id="gumroad", title="Test job", brief="Test brief", budget_usdt=29.0, allow_localhost=True,
        )
        assert res_gum["ok"] is True
        assert res_gum["status"] == "store_sales_synced"
        assert res_gum["imported_count"] >= 1

        # И для Payhip: без sales_pull возвращает awaiting_store_webhook с webhook_endpoint_path
        platform_wizard.set_platform_autopilot(mem, platform_id="payhip", autopilot_enabled=True, min_pause_s=0.0)
        res_ph = platform_wizard.dispatch_platform_autopilot_action(
            mem, platform_id="payhip", title="Test job", brief="Test brief", budget_usdt=19.0, allow_localhost=True,
        )
        assert res_ph["ok"] is True
        assert res_ph["status"] == "awaiting_store_webhook"
        assert "/api/v2/ark/stores/webhook?store_type=payhip" in res_ph["webhook_endpoint_path"]

        # Проверяем, что автоподбор ссылки цифровой выдачи сработал
        orders = freelance_autonomy.list_orders(mem, limit=20)
        gum_orders = [o for o in orders if o["platform"] == "gumroad" and o["status"] == "paid"]
        assert gum_orders
        assert any("codeofdigitaleternity.com/catalog/" in (o.get("delivery_preview") or "") for o in gum_orders)

        # 4. Проверяем готовность через MCP padam_freelance_hub
        mcp_res = mcp_server.handle({
            "jsonrpc": "2.0", "id": 11, "method": "tools/call",
            "params": {"name": "padam_freelance_hub", "arguments": {"action": "autopilot_readiness"}},
        })["result"]
        assert mcp_res.get("isError") is False
        rd = json.loads(mcp_res["content"][0]["text"])
        assert rd["autopilot_connected_count"] == 5
        assert rd["by_platform"]["gumroad"]["store_connected"] is True
        assert rd["by_platform"]["fetch_agentverse"]["connected"] is False
        assert rd["by_platform"]["upwork"]["ready_for_autonomous_run"] is False
    finally:
        mcp_server._memory = prev_mem
        srv_mock.shutdown()
        srv_mock.server_close()
        mem.close()


def test_fetch_agentverse_post_search_and_url_audit_autopilot_delivery(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PADAM_FREELANCE_ALLOW_LOCALHOST", "1")
    seen_agentverse: list[tuple[str, str, str]] = []

    class _MockAgentAndSite(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            if self.path == "/site":
                html = b"<!doctype html><html><body><img src='logo.png'><form><input type='text'></form></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
                return
            if self.path.startswith("/agents"):
                seen_agentverse.append(("GET", self.path, self.headers.get("Authorization") or ""))
                raw = json.dumps({"agents": [{"address": "agent1qdemo", "name": "AIfa Auditor"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if self.path.startswith("/almanac/search"):
                seen_agentverse.append(("GET", self.path, ""))
                raw = json.dumps({"agents": [{"address": "agent1qget"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(ln).decode("utf-8")
            if self.path.startswith("/almanac/search"):
                seen_agentverse.append(("POST", self.path, body))
                raw = json.dumps({"agents": [{"address": "agent1qpost", "domain": "audit"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockAgentAndSite)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    mem = _mem(tmp_path, "av_audit.db")
    try:
        # 1. Подключаем fetch_agentverse с api_base_url и проверяем Almanac POST search
        platform_wizard.connect_platform_step(
            mem, platform_id="fetch_agentverse", auth_method="api_key", token_or_session="av_tok_demo_123",
        )
        freelance_autonomy.connect_exchange_account(
            mem, platform="fetch_agentverse", mode="oauth_api", oauth_token="av_tok_demo_123",
            api_base_url=base, account_label="AV Test", allow_localhost=True,
        )
        platform_wizard.set_platform_autopilot(mem, platform_id="fetch_agentverse", autopilot_enabled=True, min_pause_s=0.0)

        disp_av = platform_wizard.dispatch_platform_autopilot_action(
            mem, platform_id="fetch_agentverse", title="WCAG Agent Service", brief="Test brief", allow_localhost=True,
        )
        assert disp_av["ok"] is True
        assert disp_av["status"] == "agentverse_almanac_synced"
        assert disp_av["data"]["agents"][0]["address"] == "agent1qpost"
        assert any(m == "POST" and p == "/almanac/search" for m, p, _ in seen_agentverse)

        # 2. Заказ с реальным URL сайта на аудит WCAG в awarded -> run_autopilot_cycle сам сканирует и упаковывает сдачи
        ing = freelance_autonomy.evaluate_and_ingest_job(
            mem,
            platform="fetch_agentverse",
            title="WCAG Accessibility Audit for Demo Clinic",
            brief=f"Run full accessibility audit on {base}/site and report violations.",
            budget_usdt=120.0,
            work_mode="autopilot",
        )
        oid = ing["order_id"]
        mem.store.conn.execute(
            "UPDATE ark_freelance_order SET status = 'awarded' WHERE user_id = ? AND order_id = ?",
            (mem.user_id, oid),
        )
        mem.store.conn.commit()

        freelance_autonomy.set_autopilot_state(mem, running=True, interval_s=30.0)
        cyc = freelance_autonomy.run_autopilot_cycle(mem, allow_localhost=True)
        assert cyc["ok"] is True
        assert cyc["orders_executed"] >= 1
        assert cyc["deliveries_packaged"] >= 1

        ord_after = freelance_autonomy._get_order(mem, oid)
        assert ord_after["status"] == "delivery_prepared"
        assert f"{base}/site" in ord_after["delivery_preview"]
        assert "Pages scanned:" in ord_after["delivery_preview"]
    finally:
        freelance_autonomy.stop_autopilot_worker()
        srv.shutdown()
        srv.server_close()
        mem.close()


def test_site_scanner_html_parser_fallback_without_playwright(monkeypatch):
    import sys
    from padam import site_scanner

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            html = b"<html><body><img src='a.png'><input type='text'></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/"
    try:
        monkeypatch.setenv("PADAM_FREELANCE_ALLOW_LOCALHOST", "1")
        monkeypatch.setitem(sys.modules, "playwright.sync_api", None)
        res = site_scanner.scan_website_accessibility(url, max_pages=5, allow_localhost=True)
        assert res["ok"] is True
        assert res["engine"] == "html-parser-fallback"
        assert res["pages_scanned"] == 1
        assert res["critical_count"] >= 1
        assert res["total_violations"] >= 4
        assert "Проверено страниц: 1" in res["text_summary"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_studio_autopilot_cards_api_buttons_and_readiness_playwright(tmp_path: Path):
    pw = pytest.importorskip("playwright.sync_api")
    mem = _mem(tmp_path, "studio_wiz_e2e.db")
    srv, url = api.make_studio_server(mem, port=0)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        with pw.sync_playwright() as p:
            browser = p.chromium.launch()
            for vp in ({"width": 1280, "height": 800}, {"width": 390, "height": 844}):
                page = browser.new_page(viewport=vp)
                js_errs = []
                page.on("pageerror", lambda e: js_errs.append(str(e)))
                page.goto(url, wait_until="networkidle")
                page.click("#tab-earning")
                page.wait_for_function(
                    "() => document.querySelectorAll('#earn-wiz-catalog-list .earn-item').length === 34",
                    timeout=15000,
                )
                chk = page.evaluate(
                    """() => ({
                        signups: document.querySelectorAll('[data-wiz-action="signup"]').length,
                        logins: document.querySelectorAll('[data-wiz-action="login"]').length,
                        focusApiBtns: document.querySelectorAll('[data-wiz-action="focus_api"]').length,
                        toggleApBtns: document.querySelectorAll('[data-wiz-action="toggle_autopilot"]').length,
                        sumTxt: (document.querySelector('#earn-wiz-summary') || {}).textContent || '',
                        overflow: document.documentElement.scrollWidth > window.innerWidth,
                    })"""
                )
                assert chk["signups"] == 34
                assert chk["logins"] == 34
                assert chk["focusApiBtns"] >= 6
                assert chk["toggleApBtns"] == 6
                assert "Автопилот готов: 0/6" in chk["sumTxt"] or "0/6" in chk["sumTxt"]
                assert chk["overflow"] is False
                assert js_errs == []

                if vp["width"] == 1280:
                    # Клик по "Настроить API-ключ" на Lemon Squeezy выставляет селектор #earn-store-type = lemonsqueezy
                    page.locator("[data-platform-id='lemonsqueezy'] button[data-wiz-action='focus_api']").click()
                    assert page.input_value("#earn-store-type") == "lemonsqueezy"

                    # Клик по "Включить автопилот 20%" на Gumroad переключает на ВКЛ
                    page.locator("[data-platform-id='gumroad'] button[data-wiz-action='toggle_autopilot']").click()
                    page.wait_for_function(
                        "() => (document.querySelector(\"[data-platform-id='gumroad'] button[data-wiz-action='toggle_autopilot']\")?.textContent || '').includes('ВКЛ')",
                        timeout=15000,
                    )
                page.close()
            browser.close()
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2)
        mem.close()
