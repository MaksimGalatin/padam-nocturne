"""Скрытие почты и телефонов (PADAM_MASK_PII=1): знак рядом с адресом его не прячет (25.12.2026)."""
import time

import pytest

from padam import config, safety


@pytest.fixture(autouse=True)
def on(monkeypatch):
    monkeypatch.setattr(config, "MASK_PII", True)


@pytest.mark.parametrize("text", [
    "Write to jane.roe@example.com.", "Пиши на jane.roe@example.com.", "Is it jane.roe@example.com?", "jane.roe@example.com!",
    "jane.roe@example.com, please", "(jane.roe@example.com)", "<jane.roe@example.com>", "«jane.roe@example.com»", "jane.roe@example.com/",
    "jane.roe@example.com...", "jane.roe@example.com。", "-jane.roe@example.com", "/jane.roe@example.com", "_jane.roe@example.com_",
    "**jane.roe@example.com**", "jane.roe@example.com-", "mailto:jane.roe@example.com?subject=hi", "email=jane.roe@example.com&x=1",
    "a.b@example.com/jane.roe@example.com", "https://x.test/?u=jane.roe%40example.com", "jane.roe (at) example.com", "jane.roe[at]example[dot]com",
    "Jane.Roe@EXAMPLE.COM.", "jane.roe@mail.example.co.uk.", "jane.roe@empresa.com.py.", "jane.roe@xn--e1afmkfd.xn--p1ai.",
    "jane.roe@почта.рф.", "x" * 80 + "jane.roe@example.com.",
])
def test_email_is_hidden_with_any_sign_around(text):
    out, counts = safety.redact(text)
    assert "roe" not in out.lower() and counts.get("email"), out


@pytest.mark.parametrize("text", [
    "logo@2x.png", "import a@module.py", "git@github.com:org/repo.git", "npm i react@18.2.0", "@example.com", "see me @ example.com",
    "5 apples @ 2.50 each", "ssh://deploy@host.example.com/x", "decorator @app.route",
])
def test_not_an_address(text):
    assert safety.redact(text)[0] == text


@pytest.mark.parametrize("text", [
    "+1 212 555 0123.", "+593 99 123 4567.", "+33 6 12 34 56 78", "+81 3-1234-5678!", "+44 20 7946 0958/office", "+49 (30) 1234567", "+7 (999) 123-45-67,",
    "8 999 123 45 67 мой номер, звон 8 999 123 45 67", "(212) 555-0123.", "212-555-0123.", "a:+1 212 555 0123/+1 212 555 0124",
    "phone: 099 123 4567.", "Teléfono 0991234567", "мой телефон 0991234567.", "电话:13800138000", "WhatsApp 099-123-4567", "+49 (0) 62 32 / 14 23-4567.",
])
def test_phone_is_hidden_with_any_sign_around(text):
    out, counts = safety.redact(text)
    assert counts.get("phone") and not any(p in out for p in ("4567", "0123", "0124", "5678", "0958", "45-67", "56 78", "8000")), out


@pytest.mark.parametrize("text", [
    "Order number 1234567890", "ISBN 978-3-16-148410-0", "The price is +100 000 000 000", "from 2024-12-25 to 2025-01-04", "phone model 12345678",
    "192.168.100.200", "phone order #12345678", "version 10.0.22631.4460",
])
def test_ordinary_numbers_stay(text):
    assert safety.redact(text)[0] == text


@pytest.mark.parametrize("unit", ["a.", "a@", "a@a.", "+1 ", "1-", "phone 1", "%40a", " (at) a", "a@a-", "(dot) "])
def test_hiding_stays_fast(unit):
    t = time.perf_counter()
    safety._mask_pii(unit * (100_000 // len(unit)), lambda k: f"[{k}]")
    assert time.perf_counter() - t < 3
