# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.2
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

        gen = family_admin.generate_offline_wallet(mem, network="SOLANA", label="Clean LLC Sol", is_primary=True)
        resolved = freelance_autonomy.resolve_treasury_solana_wallet(mem)
        assert resolved == gen["address"]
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
