"""PADAM_MASK_PII=1 скрывает счета IBAN, SSN, карты без подписи и местные телефоны (26.12.2026, набор Presidio Research)."""
import time

import pytest

from padam import config, safety


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setattr(config, "MASK_PII", True)


HIDDEN = [
    ("iban", "Pay to GB82 WEST 1234 5698 7654 32 today", "5698"), ("iban", "IBAN DE89370400440532013000.", "37040044"),
    ("iban", "my iban is gb82west12345698765432", "345698"), ("iban", "FR1420041010050500013M02606 is the account", "05050001"),
    ("ssn", "SSN 536-22-8726.", "8726"), ("ssn", "her number, 536 22 8726, is on file", "8726"),
    ("card_number", "I paid with 4111111111111111 yesterday", "411111111"), ("card_number", "378282246310005 was declined", "8224631"),
    ("phone", "Phone:\n467 3395", "3395"), ("phone", "Call me at 78 651 450", "651"), ("phone", "781 1704 office", "1704"),
    ("phone", "Desk: +1-903-140-4508x769", "4508"), ("phone", "(37) 788-063 fax", "788"),
]
KEPT = [
    "Order number 4111111111111111", "GB82 WEST 1234 5698 7654 33 has a wrong check sum", "Invoice 536-22-8726", "000-12-3456 and 666-12-3456",
    "The commit is 4111111111111112", "192.168.100.200", "from 2024-12-25 to 2025-01-04", "The office costs $1,250,000 a year",
    "Call at 2026-12-25", "We sold 1 250 000 units", "The project meeting moved to Thursday at 15:00.", "version 10.0.22631.4460",
    "Invoice 1042 was paid on December 3, total 250 dollars.", "Revenue grew to 12.345.678 euros",
]


@pytest.mark.parametrize("kind,text,private", HIDDEN)
def test_hidden(on, kind, text, private):
    out, counts = safety.redact(text)
    assert private not in out and counts.get(kind), out


@pytest.mark.parametrize("text", KEPT)
def test_ordinary_text_stays(on, text):
    assert safety.redact(text)[0] == text


def test_off_by_default(monkeypatch):
    monkeypatch.setattr(config, "MASK_PII", False)
    for t in ("IBAN DE89370400440532013000.", "SSN 536-22-8726.", "Phone:\n467 3395"):
        assert safety.redact(t)[0] == t


@pytest.mark.parametrize("unit", ["AA11", "GB82 WEST ", "4", "1-", "1 ", "536-22-", "+1", "Phone:\n1 "])
def test_stays_fast(on, unit):
    t = time.perf_counter()
    safety._mask_pii(unit * (100_000 // len(unit)), lambda k: f"[{k}]")
    assert time.perf_counter() - t < 3
