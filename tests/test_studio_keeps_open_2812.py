# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""28.12.2026: лента «Семья» обновляется раз в 20 секунд и закрывала раскрытое человеком сообщение."""
from __future__ import annotations

from pathlib import Path

SOURCE = (Path(__file__).resolve().parents[1] / "padam" / "studio.py").read_text(encoding="utf-8")


def _body(name: str) -> str:
    start = SOURCE.index(f"function {name}(")
    return SOURCE[start:SOURCE.index("\n}\n", start)]


def test_opened_message_survives_redraw():
    body = _body("_ffMessage")
    assert "let open = _ffOpen.has(openKey);" in body
    assert "if (open) _ffOpen.add(openKey); else _ffOpen.delete(openKey);" in body
    assert "let open = false" not in body


def test_opened_security_domain_survives_redraw():
    body = _body("_renderAifaSecData")
    assert body.index("details[open]") < body.index("domEl.textContent = '';")
    assert "det.open = openDoms.has(k);" in body
