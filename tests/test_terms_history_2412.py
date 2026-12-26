# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""24.12.2026: согласие с Лицензией — прежняя квитанция не теряется, галочка говорит то же, что пункт 4(h)."""
from pathlib import Path

import pytest

from padam import terms_gate as t
from padam.memory import Memory
from padam.store import Store

ALL = dict(accept_license=True, accept_commission=True, accept_no_bypass=True)


def _proof():
    return {"via": "studio_window", "scrolled_to_end": True, "read_seconds": 30, "license_sha256": t.license_full_text()[1]}


@pytest.fixture()
def mem(tmp_path, monkeypatch):
    monkeypatch.setenv("PADAM_HOME", str(tmp_path))
    return Memory(user_id="u", store=Store(str(tmp_path / "m.db")))


def test_accepting_again_without_the_text_keeps_the_reading_proof(mem):
    first = t.accept_terms(mem, **ALL, read_proof=_proof())
    again = t.accept_terms(mem, **ALL)
    assert again["accepted"] and again["read_proof"]["scrolled_to_end"] is True
    assert again["accepted_at"] == first["accepted_at"]


def test_a_new_license_version_keeps_the_old_signed_receipt(mem, monkeypatch):
    t.accept_terms(mem, **ALL, read_proof=_proof())
    old = dict(mem.store.one("SELECT * FROM ark_terms_acceptance"))
    monkeypatch.setattr(t, "CURRENT_TERMS_VERSION", "NEXT")
    assert not t.terms_status(mem)["accepted"]
    t.accept_terms(mem, **ALL, read_proof=_proof())
    assert t.terms_status(mem)["accepted"]
    kept = [dict(r) for r in mem.store.query("SELECT * FROM ark_terms_acceptance_history")]
    assert kept == [old]


def test_checkbox_says_what_section_4h_says():
    lic = t.license_full_text()[0]
    assert "for each licensee" in lic and "each year or part of a year" in lic
    for lang, bad, good in (("ru", "за копию", "на лицензиата"), ("en", "10,000 per copy", "per licensee"),
                            ("es", "10 000 por copia", "por licenciatario"), ("zh", "每份副本 10,000", "按被许可人计")):
        label = t.TERMS_COPY[lang]["checks"][2]["label"]
        assert bad not in label and good in label, lang


def test_earning_button_opens_the_license_window_instead_of_accepting_blindly():
    src = (Path(t.__file__).parent / "studio.py").read_text(encoding="utf-8")
    body = src[src.index("$('terms-accept-btn').onclick"):][:900]
    assert "checkConsentOnBoot()" in body and "accept_license: true" not in body
