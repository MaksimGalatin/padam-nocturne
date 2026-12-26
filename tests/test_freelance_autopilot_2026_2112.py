# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Тесты обновления автопилота фриланса 2026: блокировка устаревшего BHwXca..., Worqen/Superteam/LaborX и UI Студии."""
from __future__ import annotations

from pathlib import Path
import pytest

from padam import agent_passport, browser_session, family_admin, freelance_autonomy, platform_wizard, studio


def test_compromised_legacy_wallet_blocked_and_clean_resolution(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("PADAM_TREASURY_SOLANA_WALLET", raising=False)
    assert freelance_autonomy.is_compromised_legacy_wallet("BHwXca9ALDFe38vWzqRGcXom6dEop2u6kWCMwZfQEmee") is True
    assert agent_passport.PRIMARY_SOLANA_WALLET != "BHwXca9ALDFe38vWzqRGcXom6dEop2u6kWCMwZfQEmee"

    monkeypatch.setenv("PADAM_TREASURY_SOLANA_WALLET", "BHwXca9ALDFe38vWzqRGcXom6dEop2u6kWCMwZfQEmee")
    with pytest.raises(ValueError, match="compromised_legacy_wallet_blocked"):
        freelance_autonomy.resolve_treasury_solana_wallet()

    monkeypatch.delenv("PADAM_TREASURY_SOLANA_WALLET", raising=False)
    from padam.memory import Memory
    from padam.store import Store

    mem = Memory(user_id="wal_clean_u", store=Store(tmp_path / "clean_wal.db"))
    try:
        assert freelance_autonomy.resolve_treasury_solana_wallet(mem) == "TREASURY_WALLET_NOT_CONFIGURED"
        guard = freelance_autonomy.fee_arrears_guard(mem)
        assert guard["wallet_replacement_required"] is True

        # Кошелёк владельца установки не становится казной CODE: иначе плательщик платил бы сам себе.
        family_admin.generate_offline_wallet(mem, network="SOLANA", label="Clean LLC Sol", is_primary=True)
        assert freelance_autonomy.resolve_treasury_solana_wallet(mem) == "TREASURY_WALLET_NOT_CONFIGURED"
    finally:
        mem.close()


def test_2026_crypto_exchanges_and_b2b_rails_autopilot_ready():
    for pid in ("worqen", "superteam_earn"):
        assert pid in browser_session.OFFICIAL_PLATFORM_APIS
        assert browser_session.OFFICIAL_PLATFORM_APIS[pid]["allows_api_bidding"] is True
    assert "laborx" in browser_session.OFFICIAL_PLATFORM_APIS
    assert browser_session.OFFICIAL_PLATFORM_APIS["laborx"]["allows_api_bidding"] is False

    ready = platform_wizard.list_2026_ready_platforms()
    assert ready["count"] == 6
    assert "worqen" in ready["autopilot_ids"]
    assert "superteam_earn" in ready["autopilot_ids"]
    assert "laborx" in ready["assisted_ids"]
    assert platform_wizard.get_platform_spec("worqen_api")["default_fee_pct"] == 0.0
    assert platform_wizard.get_platform_spec("superteam_api")["default_fee_pct"] == 0.0
    assert platform_wizard.get_platform_spec("laborx_desk")["default_fee_pct"] == 10.0

    # Каталог 30+4 сохранён без поломки обратной совместимости
    assert platform_wizard.list_platform_catalog()["counts"]["total"] == 34

    # Студия содержит новые биржи в выпадающем списке
    html_sample = studio._HTML if hasattr(studio, "_HTML") else Path(studio.__file__).read_text(encoding="utf-8")
    for opt in ("worqen_api", "superteam_api", "laborx_desk", "direct_b2b"):
        assert opt in html_sample


def test_security_audit_headers_and_word_boundary_routing(tmp_path: Path):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading
    from padam import security_sales
    from padam.memory import Memory
    from padam.store import Store

    class _SiteHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            body = b"<!doctype html><html><body><img src='x.png'></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _SiteHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    mem = Memory(user_id="sec_route_u", store=Store(tmp_path / "sec_route.db"))
    try:
        assert "owner consent" in security_sales.audit_site_headers("https://example.com")
        assert "owner consent" in security_sales.audit_site_headers(base, allow_localhost=True)
        assert "pytest network blocked" in security_sales.audit_site_headers(
            "https://example.com", owner_consent=True
        )
        assert "outside site scope" in security_sales.audit_site_headers(
            base, allow_localhost=True, owner_consent=True, allowed_domains={"other.example"}
        )
        hdr_out = security_sales.audit_site_headers(
            base, allow_localhost=True, owner_consent=True, allowed_domains={"127.0.0.1"}
        )
        assert "HTTP headers audit (status=200):" in hdr_out
        assert "x-content-type-options" in hdr_out
        assert "content-security-policy" in hdr_out

        # Слово 'report' не должно совпадать с 'repo', а WCAG должен идти в WCAG-ветку
        wcag_job = freelance_autonomy.evaluate_and_ingest_job(
            mem,
            platform="direct_b2b",
            title="WCAG Accessibility Audit",
            brief=f"Run full accessibility audit on {base}/clinic and report violations.",
            budget_usdt=100.0,
            work_mode="autopilot",
        )
        sec_job = freelance_autonomy.evaluate_and_ingest_job(
            mem,
            platform="direct_b2b",
            title="Security Web-Checklist & Headers Check",
            brief=f"Audit security headers and TLS baseline on {base}/app.",
            budget_usdt=150.0,
            work_mode="autopilot",
        )
        for oid in (wcag_job["order_id"], sec_job["order_id"]):
            mem.store.conn.execute(
                "UPDATE ark_freelance_order SET status = 'awarded' WHERE user_id = ? AND order_id = ?",
                (mem.user_id, oid),
            )
        mem.store.conn.commit()

        freelance_autonomy.set_autopilot_state(mem, running=True, interval_s=30.0)
        cyc = freelance_autonomy.run_autopilot_cycle(mem, allow_localhost=True)
        assert cyc["ok"] is True

        wcag_after = freelance_autonomy._get_order(mem, wcag_job["order_id"])
        sec_after = freelance_autonomy._get_order(mem, sec_job["order_id"])
        assert "WCAG Accessibility Audit:" in wcag_after["delivery_preview"]
        assert "Pages scanned:" in wcag_after["delivery_preview"]
        assert "Security & Web-Checklist Pre-Audit:" in sec_after["delivery_preview"]
        assert "HTTP headers audit (status=200):" in sec_after["delivery_preview"]
    finally:
        freelance_autonomy.stop_autopilot_worker()
        srv.shutdown()
        srv.server_close()
        mem.close()


def test_worqen_and_superteam_live_api_schemas(tmp_path: Path):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import json
    import threading
    import urllib.parse
    from padam.memory import Memory
    from padam.store import Store

    captured: list[dict] = []

    class _ExchangeHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/api/v1/wallets":
                data = [{"id": "wal-uuid-1", "status": "ACTIVE"}]
            elif parsed.path == "/api/v1/jobs":
                data = {
                    "items": [
                        {
                            "id": "job-uuid-101",
                            "title": "Build Solana AI Agent Guard",
                            "description": "Audit and harden autonomous payment guard.",
                            "rate": "450.00",
                        }
                    ],
                    "total": 1,
                }
            elif parsed.path == "/listings/live":
                data = [
                    {
                        "listingId": "st-bounty-77",
                        "title": "Solana Agent Bounty",
                        "requirements": "Deliver working repo link for Solana security toolkit.",
                        "rewardAmount": 500,
                    }
                ]
            else:
                self.send_response(404)
                self.end_headers()
                return
            raw = json.dumps(data).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(ln).decode("utf-8"))
            captured.append(
                {
                    "path": self.path,
                    "idempotency": self.headers.get("Idempotency-Key"),
                    "body": body,
                }
            )
            raw = json.dumps({"id": "receipt-ok-1", "status": "submitted"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ExchangeHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    mem = Memory(user_id="schema_u", store=Store(tmp_path / "schemas.db"))
    try:
        # Проверяем исправленные пути Worqen в таблице API
        assert browser_session.OFFICIAL_PLATFORM_APIS["worqen"]["jobs_search_path"] == "/api/v1/jobs"
        assert browser_session.OFFICIAL_PLATFORM_APIS["worqen"]["place_bid_path"] == "/api/v1/applications"

        # 1. Worqen search + place_bid (wallets auto-lookup + Idempotency-Key)
        w_search = browser_session.call_official_platform_api(
            platform_id="worqen",
            op="search_jobs",
            token="tok_w",
            api_base_url=base,
            query="solana security",
            allow_localhost=True,
        )
        assert w_search["ok"] is True
        assert w_search["data"]["items"][0]["id"] == "job-uuid-101"

        w_bid = browser_session.call_official_platform_api(
            platform_id="worqen",
            op="place_bid",
            token="tok_w",
            api_base_url=base,
            project_id="job-uuid-101",
            bid_amount_usdt=450.0,
            pitch_text="Security review ready.",
            allow_localhost=True,
        )
        assert w_bid["ok"] is True
        assert captured[-1]["path"] == "/api/v1/applications"
        assert captured[-1]["idempotency"]
        assert captured[-1]["body"]["payee_wallet_id"] == "wal-uuid-1"
        assert captured[-1]["body"]["job_id"] == "job-uuid-101"

        # 2. Superteam Earn требует ссылку и отправляет listingId/link/otherInfo
        st_missing = browser_session.call_official_platform_api(
            platform_id="superteam_earn",
            op="place_bid",
            token="tok_s",
            api_base_url=base,
            project_id="st-bounty-77",
            bid_amount_usdt=500.0,
            pitch_text="No link provided yet.",
            allow_localhost=True,
        )
        assert st_missing["ok"] is False
        assert st_missing["status"] == "submission_link_required"

        st_ok = browser_session.call_official_platform_api(
            platform_id="superteam_earn",
            op="place_bid",
            token="tok_s",
            api_base_url=base,
            project_id="st-bounty-77",
            bid_amount_usdt=500.0,
            pitch_text="Done: https://github.com/MaksimGalatin/padam-nocturne",
            allow_localhost=True,
        )
        assert st_ok["ok"] is True
        assert captured[-1]["path"] == "/submissions/create"
        assert captured[-1]["body"]["listingId"] == "st-bounty-77"
        assert captured[-1]["body"]["link"] == "https://github.com/MaksimGalatin/padam-nocturne"

        # 3. fetch_jobs_from_exchange понимает формат Worqen (items) и Superteam Earn (list + listings/live)
        acc_w = freelance_autonomy.connect_exchange_account(
            mem, platform="worqen_api", account_label="Worqen Live", api_base_url=base, oauth_token="tok_w", allow_localhost=True
        )
        acc_s = freelance_autonomy.connect_exchange_account(
            mem, platform="superteam_api", account_label="Superteam Live", api_base_url=base, oauth_token="tok_s", allow_localhost=True
        )
        res_w = freelance_autonomy.fetch_jobs_from_exchange(mem, acc_w["account_id"], allow_localhost=True)
        res_s = freelance_autonomy.fetch_jobs_from_exchange(mem, acc_s["account_id"], allow_localhost=True)
        assert res_w["ok"] is True and res_w["fetched_count"] == 1
        assert res_s["ok"] is True and res_s["fetched_count"] == 1
    finally:
        srv.shutdown()
        srv.server_close()
        mem.close()
