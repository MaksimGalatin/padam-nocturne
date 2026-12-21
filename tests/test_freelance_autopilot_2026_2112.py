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
